package EpicAuth::SDK;

use strict;
use warnings;
use 5.026000;

use HTTP::Tiny;
use JSON::PP ();
use Scalar::Util qw(refaddr);

use overload
    '""'     => \&to_string,
    fallback => 1;

use EpicAuth::SDK::Crypto qw(sha256_hex verify_signature);
use EpicAuth::SDK::Error;
use EpicAuth::SDK::HWID qw(current_username);
use EpicAuth::SDK::Options qw(
    DEFAULT_BASE_URL
    DEFAULT_PUBLIC_KEY
    DEFAULT_TIMEOUT
    MAX_CLOCK_DRIFT_SECONDS
    validate_client_options
);
use EpicAuth::SDK::Types qw(parse_flex_int parse_flex_uint);

our $VERSION = '0.1.0';

my %_SIGNATURE_EXEMPT = map { $_ => 1 } qw(file log 2faenable 2fadisable);

# Inside-out private state prevents session_id and secrets from leaking
# through Data::Dumper, hash inspection, or accidental serialization.
my %_STATE;

sub new {
    my ($class, %args) = @_;
    my $cfg = validate_client_options(%args);

    my $self = bless {
        name     => $cfg->{name},
        ownerid  => $cfg->{ownerid},
        version  => $cfg->{version},
        base_url => $cfg->{base_url},
    }, $class;

    my $http = $cfg->{http_client} // HTTP::Tiny->new(
        timeout    => $cfg->{timeout},
        agent      => "EpicAuth-Perl-SDK/$VERSION",
        verify_SSL => 1,
    );

    $_STATE{ refaddr($self) } = {
        hash_to_check => $cfg->{hash_to_check},
        token_path    => $cfg->{token_path},
        public_key    => $cfg->{public_key},
        http_client   => $http,
        now_func      => $cfg->{now_func},
        session_id    => '',
        initialized   => 0,
        user_data     => undef,
        app_data      => undef,
    };

    return $self;
}

sub DESTROY {
    my ($self) = @_;
    delete $_STATE{ refaddr($self) };
}

sub _state {
    my ($self) = @_;
    return $_STATE{ refaddr($self) };
}

sub to_string {
    my ($self) = @_;
    my $st = $self->_state();
    my $init = ($st && $st->{initialized} && length $st->{session_id}) ? 'true' : 'false';
    my $auth = ($st && defined $st->{user_data}) ? 'true' : 'false';
    return sprintf(
        'EpicAuth::SDK{name="%s", ownerid="%s", version="%s", base_url="%s", initialized=%s, authenticated=%s}',
        $self->{name}, $self->{ownerid}, $self->{version}, $self->{base_url}, $init, $auth
    );
}

sub name     { return $_[0]->{name} }
sub ownerid  { return $_[0]->{ownerid} }
sub version  { return $_[0]->{version} }
sub base_url { return $_[0]->{base_url} }

sub get_hwid {
    return EpicAuth::SDK::HWID::get_hwid();
}

sub is_initialized {
    my ($self) = @_;
    my $st = $self->_state();
    return ($st && $st->{initialized} && length $st->{session_id}) ? 1 : 0;
}

sub is_authenticated {
    my ($self) = @_;
    my $st = $self->_state();
    return ($st && defined $st->{user_data}) ? 1 : 0;
}

sub check_init {
    my ($self) = @_;
    if (!$self->is_initialized()) {
        EpicAuth::SDK::Error::NotInitialized->throw();
    }
    return 1;
}

sub user_data {
    my ($self) = @_;
    my $st = $self->_state();
    return undef unless $st && defined $st->{user_data};
    return $st->{user_data}->clone();
}

sub app_data {
    my ($self) = @_;
    my $st = $self->_state();
    return undef unless $st && defined $st->{app_data};
    return $st->{app_data}->clone();
}

# ---------------------------------------------------------------------------
# Public API v1.3 Methods
# ---------------------------------------------------------------------------

sub init {
    my ($self) = @_;
    my $st = $self->_state();

    if ($self->is_initialized()) {
        EpicAuth::SDK::Error::AlreadyInitialized->throw();
    }

    my %params = (
        type    => 'init',
        ownerid => $self->{ownerid},
        version => $self->{version},
        name    => $self->{name},
    );

    if (length $st->{hash_to_check}) {
        $params{hash} = $st->{hash_to_check};
    }

    if (length $st->{token_path}) {
        open my $fh, '<:raw', $st->{token_path} or EpicAuth::SDK::Error::InvalidConfig->throw(
            message => "failed to read token_path '$st->{token_path}': $!",
        );
        local $/;
        my $raw_token = <$fh>;
        close $fh;
        $raw_token //= '';
        $raw_token =~ s/^\s+//;
        $raw_token =~ s/\s+$//;
        $params{token} = $raw_token;
        $params{thash} = sha256_hex($raw_token);
    }

    my $resp = $self->_request('init', \%params);

    if (defined $resp->{message} && $resp->{message} eq 'invalidver') {
        EpicAuth::SDK::Error::OutdatedVersion->throw(
            message      => 'application version is outdated',
            download_url => defined $resp->{download} ? "$resp->{download}" : '',
        );
    }

    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'init failed';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }

    my $sid = _non_empty($resp->{sessionid}) // _non_empty($resp->{sessionId}) // '';
    if (!length $sid) {
        EpicAuth::SDK::Error::API->throw(message => 'server response missing sessionid');
    }

    $st->{session_id}  = $sid;
    $st->{initialized} = 1;

    my $raw_app = _extract_app_info($resp);
    if ($raw_app) {
        $st->{app_data} = _build_app_data($raw_app);
    }

    return 1;
}

sub license {
    my $self = shift;
    my %opts = (@_ == 1) ? (key => $_[0]) : @_;

    my $key  = defined $opts{key}  ? "$opts{key}"  : '';
    my $hwid = (defined $opts{hwid} && length $opts{hwid}) ? "$opts{hwid}" : $self->get_hwid();

    my %extra = (
        key  => $key,
        hwid => $hwid,
    );
    if (defined $opts{code} && length $opts{code}) {
        $extra{code} = "$opts{code}";
    }

    my $resp = $self->_session_request('license', \%extra);
    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'license verification failed';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }

    $self->_load_user_data($resp->{info});
    return $self->user_data();
}

sub login {
    my ($self, %opts) = @_;
    my $username = defined $opts{username} ? "$opts{username}" : '';
    my $password = defined $opts{password} ? "$opts{password}" : '';
    my $hwid     = (defined $opts{hwid} && length $opts{hwid}) ? "$opts{hwid}" : $self->get_hwid();

    my %extra = (
        username => $username,
        pass     => $password,
        hwid     => $hwid,
    );
    if (defined $opts{code} && length $opts{code}) {
        $extra{code} = "$opts{code}";
    }

    my $resp = $self->_session_request('login', \%extra);
    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'login failed';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }

    $self->_load_user_data($resp->{info});
    return $self->user_data();
}

sub register {
    my ($self, %opts) = @_;
    my $username = defined $opts{username} ? "$opts{username}" : '';
    my $password = defined $opts{password} ? "$opts{password}" : '';
    my $key      = defined $opts{key}      ? "$opts{key}"      : '';
    my $hwid     = (defined $opts{hwid} && length $opts{hwid}) ? "$opts{hwid}" : $self->get_hwid();

    my %extra = (
        username => $username,
        pass     => $password,
        key      => $key,
        hwid     => $hwid,
    );

    my $resp = $self->_session_request('register', \%extra);
    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'registration failed';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }

    $self->_load_user_data($resp->{info});
    return $self->user_data();
}

sub upgrade {
    my ($self, %opts) = @_;
    my %extra = (
        username => defined $opts{username} ? "$opts{username}" : '',
        key      => defined $opts{key}      ? "$opts{key}"      : '',
    );

    my $resp = $self->_session_request('upgrade', \%extra);
    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'upgrade failed';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }

    return _non_empty($resp->{message}) // 'Restart the application to apply the changes.';
}

sub check {
    my ($self) = @_;
    my $resp = $self->_session_request('check', {});
    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'check failed';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }
    return 1;
}

sub check_blacklist {
    my ($self) = @_;
    my $resp = $self->_session_request('checkblacklist', { hwid => $self->get_hwid() });

    # In EpicAuth backend:
    # - Blacklisted: success = true,  message = "Client is blacklisted"
    # - Clean:       success = false, message = "Client is not blacklisted"
    if (_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'Client is blacklisted';
        EpicAuth::SDK::Error::Blacklisted->throw(message => $msg);
    }
    return 0;
}

sub var {
    my $self = shift;
    my $name = (@_ == 1) ? $_[0] : do { my %o = @_; $o{name} };

    my $resp = $self->_session_request('var', { varid => defined $name ? "$name" : '' });
    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'var error';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }
    return defined $resp->{message} ? "$resp->{message}" : '';
}

sub get_var {
    my $self = shift;
    my $name = (@_ == 1) ? $_[0] : do { my %o = @_; $o{name} };

    my $resp = $self->_session_request('getvar', { var => defined $name ? "$name" : '' });
    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'getvar error';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }
    return defined $resp->{response} ? "$resp->{response}" : '';
}

sub set_var {
    my $self = shift;
    my ($name, $value);
    if (@_ == 2) {
        ($name, $value) = @_;
    }
    else {
        my %o = @_;
        ($name, $value) = ($o{name}, $o{value});
    }

    my $resp = $self->_session_request('setvar', {
        varid => defined $name  ? "$name"  : '',
        data  => defined $value ? "$value" : '',
    });
    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'setvar error';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }
    return 1;
}

sub ban {
    my ($self) = @_;
    my $resp = $self->_session_request('ban', {});
    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'ban error';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }
    return 1;
}

sub file {
    my $self = shift;
    my $file_id = (@_ == 1) ? $_[0] : do { my %o = @_; $o{file_id} // $o{id} };

    my $resp = $self->_session_request('file', { fileid => defined $file_id ? "$file_id" : '' });
    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'file error';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }
    return defined $resp->{contents} ? $resp->{contents} : '';
}

sub webhook {
    my ($self, %opts) = @_;
    my %extra = (
        webid  => defined $opts{id}    ? "$opts{id}"    : '',
        params => defined $opts{param} ? "$opts{param}" : '',
    );
    if (defined $opts{body} && length $opts{body}) {
        $extra{body} = "$opts{body}";
    }
    if (defined $opts{content_type} && length $opts{content_type}) {
        $extra{conttype} = "$opts{content_type}";
    }

    my $resp = $self->_session_request('webhook', \%extra);
    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'webhook error';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }
    return _non_empty($resp->{response}) // (defined $resp->{message} ? "$resp->{message}" : '');
}

sub log {
    my $self = shift;
    my $message = (@_ == 1) ? $_[0] : do { my %o = @_; $o{message} };

    $self->_session_request('log', {
        message => defined $message ? "$message" : '',
        pcuser  => current_username(),
    });
    return 1;
}

sub fetch_online {
    my ($self) = @_;
    my $resp = $self->_session_request('fetchOnline', {});
    return undef unless _is_success($resp) && exists $resp->{users} && defined $resp->{users};

    my $users = $resp->{users};
    if (ref($users) eq 'ARRAY') {
        return scalar(@$users);
    }
    if (!ref($users)) {
        my $s = "$users";
        $s =~ s/^\s+//;
        $s =~ s/\s+$//;
        return int($s) if $s =~ /\A\d+\z/;
    }
    return undef;
}

sub fetch_stats {
    my ($self) = @_;
    my $st   = $self->_state();
    my $resp = $self->_session_request('fetchStats', {});

    if (_is_success($resp)) {
        my $raw_app = _extract_app_info($resp);
        if ($raw_app) {
            my $ad = _build_app_data($raw_app);
            $st->{app_data} = $ad;
            return $ad->clone();
        }
    }

    my $msg = _non_empty($resp->{message}) // 'failed to fetch stats';
    EpicAuth::SDK::Error::API->throw(message => $msg);
}

sub chat_get {
    my $self = shift;
    my $channel = (@_ == 1) ? $_[0] : do { my %o = @_; $o{channel} };

    my $resp = $self->_session_request('chatget', { channel => defined $channel ? "$channel" : '' });
    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'chatget failed';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }

    my $raw_msgs = ref($resp->{messages}) eq 'ARRAY' ? $resp->{messages} : [];
    my @msgs = map {
        EpicAuth::SDK::Types::ChatMessage->new(
            author    => $_->{author},
            message   => $_->{message},
            timestamp => $_->{timestamp},
        )
    } grep { ref($_) eq 'HASH' } @$raw_msgs;

    return \@msgs;
}

sub chat_send {
    my $self = shift;
    my ($channel, $message);
    if (@_ == 2) {
        ($channel, $message) = @_;
    }
    else {
        my %o = @_;
        ($channel, $message) = ($o{channel}, $o{message});
    }

    my $resp = $self->_session_request('chatsend', {
        channel => defined $channel ? "$channel" : '',
        message => defined $message ? "$message" : '',
    });
    return _is_success($resp) ? 1 : 0;
}

sub change_username {
    my $self = shift;
    my $new_username = (@_ == 1) ? $_[0] : do { my %o = @_; $o{new_username} // $o{username} };
    $new_username = defined $new_username ? "$new_username" : '';

    my $resp = $self->_session_request('changeUsername', { newUsername => $new_username });
    if (_is_success($resp)) {
        my $st = $self->_state();
        if (defined $st->{user_data}) {
            my $h = $st->{user_data}->to_hash();
            $h->{username} = $new_username;
            $st->{user_data} = EpicAuth::SDK::Types::UserData->new(%$h);
        }
        return 1;
    }
    return 0;
}

sub logout {
    my ($self) = @_;
    my $st = $self->_state();

    my ($resp, $req_err);
    eval {
        $resp = $self->_session_request('logout', {});
    };
    $req_err = $@;

    # Always clear local session state on logout attempt
    $st->{session_id}  = '';
    $st->{user_data}   = undef;
    $st->{initialized} = 0;

    die $req_err if $req_err;

    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // 'logout failed';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }
    return 1;
}

sub enable_2fa {
    my $self = shift;
    my $code;
    if (@_ == 1) {
        $code = $_[0];
    }
    elsif (@_ > 1) {
        my %o = @_;
        $code = $o{code};
    }

    my %extra;
    if (defined $code && length $code) {
        $extra{code} = "$code";
    }

    my $resp = $self->_session_request('2faenable', \%extra);
    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // '2faenable failed';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }

    my $tf = $resp->{'2fa'} // $resp->{twoFactor};
    return undef unless ref($tf) eq 'HASH';

    return EpicAuth::SDK::Types::TwoFactorData->new(
        secret_code => $tf->{secret_code} // $tf->{secretCode} // '',
        qr_code     => $tf->{QRCode}      // $tf->{qr_code}    // '',
    );
}

sub disable_2fa {
    my $self = shift;
    my $code = (@_ == 1) ? $_[0] : do { my %o = @_; $o{code} };

    my $resp = $self->_session_request('2fadisable', {
        code => defined $code ? "$code" : '',
    });
    if (!_is_success($resp)) {
        my $msg = _non_empty($resp->{message}) // '2fadisable failed';
        EpicAuth::SDK::Error::API->throw(message => $msg);
    }
    return 1;
}

# ---------------------------------------------------------------------------
# Internal Transport, Verification & Parsing
# ---------------------------------------------------------------------------

sub _active_session_id {
    my ($self) = @_;
    my $st = $self->_state();
    if (!$st || !$st->{initialized} || !length $st->{session_id}) {
        EpicAuth::SDK::Error::NotInitialized->throw();
    }
    return $st->{session_id};
}

sub _session_request {
    my ($self, $request_type, $extra) = @_;
    my $sid = $self->_active_session_id();

    my %params = (
        type      => $request_type,
        name      => $self->{name},
        ownerid   => $self->{ownerid},
        sessionid => $sid,
        %{ $extra // {} },
    );

    return $self->_request($request_type, \%params);
}

sub _request {
    my ($self, $request_type, $params) = @_;
    my $st   = $self->_state();
    my $http = $st->{http_client};

    my $res = $http->post_form($self->{base_url}, $params);

    if ($res->{status} == 599) {
        EpicAuth::SDK::Error::Network->throw(
            message => 'HTTP request failed: ' . ($res->{content} // 'unknown transport error'),
            cause   => $res->{content},
        );
    }

    my $raw_body = defined $res->{content} ? $res->{content} : '';

    if ($raw_body eq 'EpicAuth_Invalid') {
        EpicAuth::SDK::Error::InvalidApplication->throw();
    }

    if ($res->{status} < 200 || $res->{status} >= 300) {
        EpicAuth::SDK::Error::API->throw(
            status_code => $res->{status},
            message     => "HTTP $res->{status}",
        );
    }

    my $parsed = eval { JSON::PP->new->utf8(1)->decode($raw_body) };
    if ($@ || ref($parsed) ne 'HASH') {
        EpicAuth::SDK::Error::API->throw(
            message => 'failed to decode response JSON: ' . ($@ || 'expected JSON object'),
        );
    }

    if (!$_SIGNATURE_EXEMPT{$request_type}) {
        my $headers     = $res->{headers} // {};
        my $sig_header  = _first_header($headers, 'x-signature-ed25519');
        my $time_header = _first_header($headers, 'x-signature-timestamp');

        if (!length($sig_header) || !length($time_header)) {
            EpicAuth::SDK::Error::MissingSignatureHeaders->throw();
        }

        if ($time_header =~ /\A[+-]?\d+\z/) {
            my $server_ts = int($time_header);
            my $now_ts    = int($st->{now_func}->());
            my $diff      = abs($server_ts - $now_ts);
            if ($diff > MAX_CLOCK_DRIFT_SECONDS) {
                EpicAuth::SDK::Error::ClockDesync->throw(
                    clock_diff => $diff,
                );
            }
        }

        my $valid = verify_signature(
            public_key_hex => $st->{public_key},
            signature_hex  => $sig_header,
            message        => $time_header . $raw_body,
        );
        if (!$valid) {
            EpicAuth::SDK::Error::SignatureVerification->throw();
        }
    }

    return $parsed;
}

sub _load_user_data {
    my ($self, $info) = @_;
    if (ref($info) ne 'HASH' || ref($info->{subscriptions}) ne 'ARRAY' || !@{ $info->{subscriptions} }) {
        EpicAuth::SDK::Error::MissingSubscriptions->throw();
    }

    my $first = $info->{subscriptions}[0];
    my $expiry_num = parse_flex_int($first->{expiry});

    my @subs = map {
        EpicAuth::SDK::Types::Subscription->new(
            subscription => $_->{subscription},
            key          => $_->{key},
            expiry       => $_->{expiry},
            timeleft     => $_->{timeleft},
            level        => $_->{level},
        )
    } grep { ref($_) eq 'HASH' } @{ $info->{subscriptions} };

    my $user = EpicAuth::SDK::Types::UserData->new(
        username      => $info->{username},
        ip            => $info->{ip},
        hwid          => defined $info->{hwid} ? $info->{hwid} : 'N/A',
        expires       => $expiry_num,
        createdate    => $info->{createdate},
        lastlogin     => $info->{lastlogin},
        subscription  => $first->{subscription},
        subscriptions => \@subs,
    );

    my $st = $self->_state();
    $st->{user_data} = $user;
    return $user;
}

sub _first_header {
    my ($headers, $key) = @_;
    my $val = $headers->{$key};
    $val = $val->[0] if ref($val) eq 'ARRAY';
    return defined $val ? "$val" : '';
}

sub _is_success {
    my ($resp) = @_;
    return 0 unless ref($resp) eq 'HASH';
    if (exists $resp->{success} && defined $resp->{success}) {
        return $resp->{success} ? 1 : 0;
    }
    if (exists $resp->{sucess} && defined $resp->{sucess}) {
        return $resp->{sucess} ? 1 : 0;
    }
    return 0;
}

sub _non_empty {
    my ($val) = @_;
    return undef unless defined $val;
    my $s = "$val";
    $s =~ s/^\s+//;
    $s =~ s/\s+$//;
    return length($s) ? $s : undef;
}

sub _extract_app_info {
    my ($resp) = @_;
    my $info = $resp->{appinfo} // $resp->{appInfo};
    return (ref($info) eq 'HASH') ? $info : undef;
}

sub _build_app_data {
    my ($info) = @_;
    return EpicAuth::SDK::Types::AppData->new(
        num_users      => $info->{numUsers},
        num_keys       => $info->{numKeys},
        app_ver        => $info->{version},
        customer_panel => $info->{customerPanelLink},
        online_users   => $info->{numOnlineUsers},
    );
}

1;

__END__

=head1 NAME

EpicAuth::SDK - Official Perl SDK for EpicAuth API v1.3

=head1 SYNOPSIS

    use strict;
    use warnings;
    use EpicAuth::SDK;

    my $client = EpicAuth::SDK->new(
        name    => $ENV{EPICAUTH_APP_NAME}    // '',
        ownerid => $ENV{EPICAUTH_OWNER_ID}    // '',
        version => $ENV{EPICAUTH_APP_VERSION} // '',
    );

    $client->init();
    $client->license(key => $ENV{EPICAUTH_LICENSE} // '');

    if (my $user = $client->user_data) {
        print "Authenticated as ", $user->username, " (", $user->subscription, ")\n";
    }

=head1 DESCRIPTION

C<EpicAuth::SDK> is the official Perl SDK for L<https://epicauth.cc> (API v1.3),
providing software licensing, user authentication, HWID locking, remote
variables, protected file downloads, webhooks, chat, 2FA, and Ed25519-verified
sessions.

=head2 Single-Instance Session Lifecycle

Construct one C<EpicAuth::SDK> instance per EpicAuth application, call
C<init()> once at startup, and reuse that same instance for all subsequent API
calls. The server-issued C<session_id> is encapsulated in private inside-out
state so callers never pass it manually and C<Data::Dumper> or stringification
never leaks it.

=head1 AUTHOR

EpicAuth E<lt>support@epicauth.ccE<gt>

=head1 LICENSE

Elastic License 2.0. See the F<LICENSE> file in the distribution.

=cut
