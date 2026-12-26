package TestHelper;

use strict;
use warnings;
use 5.026000;

use Digest::SHA qw(sha512);
use Exporter 'import';
use IO::Socket::INET;
use JSON::PP qw(encode_json);
use Math::BigInt;

use EpicAuth::SDK::Crypto;

our @EXPORT_OK = qw(
    ed25519_test_keypair
    ed25519_sign_hex
    start_mock_server
    stop_mock_server
    parse_form_body
);

# Deterministic RFC 8032 test seed (32 bytes)
my $DEFAULT_SEED_HEX = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
# Corresponding RFC 8032 public key
my $DEFAULT_PUB_HEX  = 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a';

sub ed25519_test_keypair {
    return ($DEFAULT_SEED_HEX, $DEFAULT_PUB_HEX);
}

sub _bigint_to_le_bytes {
    my ($n, $len) = @_;
    $len //= 32;
    my $hex = $n->as_hex();
    $hex =~ s/\A0x//;
    $hex = ('0' x ($len * 2 - length($hex))) . $hex if length($hex) < $len * 2;
    return scalar reverse pack('H*', $hex);
}

sub _point_compress {
    my ($P) = @_;
    EpicAuth::SDK::Crypto::_init_ed25519_constants();
    my $p = Math::BigInt->new(2)->bpow(255)->bsub(19);
    my ($X, $Y, $Z) = @$P;
    my $zinv = $Z->copy()->bmodinv($p);
    my $x    = $X->copy()->bmul($zinv)->bmod($p);
    my $y    = $Y->copy()->bmul($zinv)->bmod($p);
    my $bytes = _bigint_to_le_bytes($y, 32);
    if ($x->is_odd()) {
        my $last = ord(substr($bytes, 31, 1)) | 0x80;
        substr($bytes, 31, 1, chr($last));
    }
    return $bytes;
}

sub ed25519_sign_hex {
    my ($seed_hex, $message) = @_;
    my $seed = pack('H*', $seed_hex);

    if (eval { require Crypt::PK::Ed25519; 1 }) {
        my $pk = Crypt::PK::Ed25519->new();
        $pk->import_key_raw($seed, 'private');
        return unpack('H*', $pk->sign_message($message));
    }

    # Pure-Perl RFC 8032 signing
    EpicAuth::SDK::Crypto::_init_ed25519_constants();
    my $L = Math::BigInt->new(2)->bpow(252)->badd(
        Math::BigInt->new('27742317777372353535851937790883648493')
    );
    my $p = Math::BigInt->new(2)->bpow(255)->bsub(19);
    my $by = Math::BigInt->new(4)->bmul(Math::BigInt->new(5)->bmodinv($p))->bmod($p);
    my $bx = EpicAuth::SDK::Crypto::_recover_x($by, 0);
    my $B  = [ $bx, $by, Math::BigInt->new(1), $bx->copy()->bmul($by)->bmod($p) ];

    my $h = sha512($seed);
    my $a_bytes = substr($h, 0, 32);
    my $prefix  = substr($h, 32, 32);

    substr($a_bytes, 0,  1, chr(ord(substr($a_bytes, 0,  1)) & 248));
    substr($a_bytes, 31, 1, chr((ord(substr($a_bytes, 31, 1)) & 127) | 64));

    my $a = EpicAuth::SDK::Crypto::_le_bytes_to_bigint($a_bytes);
    my $A_bytes = _point_compress(EpicAuth::SDK::Crypto::_point_mul($a, $B));

    my $r = EpicAuth::SDK::Crypto::_le_bytes_to_bigint(sha512($prefix . $message))->bmod($L);
    my $R_bytes = _point_compress(EpicAuth::SDK::Crypto::_point_mul($r, $B));

    my $k = EpicAuth::SDK::Crypto::_le_bytes_to_bigint(sha512($R_bytes . $A_bytes . $message))->bmod($L);
    my $S = $r->copy()->badd($k->copy()->bmul($a))->bmod($L);
    my $S_bytes = _bigint_to_le_bytes($S, 32);

    return unpack('H*', $R_bytes . $S_bytes);
}

sub parse_form_body {
    my ($body) = @_;
    my %params;
    return \%params unless defined $body && length $body;
    for my $pair (split /&/, $body) {
        my ($k, $v) = split /=/, $pair, 2;
        next unless defined $k;
        $v //= '';
        for ($k, $v) {
            tr/+/ /;
            s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;
        }
        $params{$k} = $v;
    }
    return \%params;
}

# Starts a lightweight local HTTP/1.1 mock server in a forked child process.
# Handler receives ($params_hashref, $raw_body, $request_count) and returns:
# {
#   status  => 200,               # optional, default 200
#   body    => $hashref_or_str,   # hashref is JSON-encoded automatically
#   sign    => 1,                 # optional, default 1 (signs with test keypair)
#   ts      => time(),            # optional timestamp header override
#   sig     => $override_sig_hex, # optional signature header override
#   headers => { ... },           # optional extra headers
# }
my @_ACTIVE_SERVERS;

END {
    for my $s (@_ACTIVE_SERVERS) {
        stop_mock_server($s);
    }
}

sub start_mock_server {
    my ($handler) = @_;

    my $listen = IO::Socket::INET->new(
        LocalAddr => '127.0.0.1',
        LocalPort => 0,
        Proto     => 'tcp',
        Listen    => 16,
        ReuseAddr => 1,
    ) or die "Failed to bind mock HTTP server: $!";

    my $port = $listen->sockport();
    my $pid  = fork();
    die "Failed to fork mock server: $!" unless defined $pid;

    if ($pid == 0) {
        # Child process: accept and serve requests until terminated
        $SIG{TERM} = sub { exit 0 };
        my $count = 0;

        while (my $client = $listen->accept()) {
            $count++;
            $client->autoflush(1);

            my $req_line = <$client>;
            if (!defined $req_line) {
                close $client;
                next;
            }

            my %req_headers;
            while (my $line = <$client>) {
                last if $line =~ /\A\r?\n\z/;
                if ($line =~ /\A([^:]+):\s*(.*?)\r?\n\z/) {
                    $req_headers{ lc($1) } = $2;
                }
            }

            my $len = int($req_headers{'content-length'} // 0);
            my $raw_body = '';
            if ($len > 0) {
                my $remaining = $len;
                while ($remaining > 0) {
                    my $chunk = '';
                    my $n = read($client, $chunk, $remaining);
                    last unless $n;
                    $raw_body .= $chunk;
                    $remaining -= $n;
                }
            }

            my $params = parse_form_body($raw_body);
            my $res = $handler->($params, $raw_body, $count) // {};

            my $status = $res->{status} // 200;
            my $body   = exists $res->{body} ? $res->{body} : { success => JSON::PP::true };
            my $raw_out = ref($body) ? encode_json($body) : "$body";

            my %out_headers = (
                'Content-Type'   => ref($body) ? 'application/json' : 'text/plain',
                'Content-Length' => length($raw_out),
                'Connection'     => 'close',
                %{ $res->{headers} // {} },
            );

            my $should_sign = exists $res->{sign} ? $res->{sign} : 1;
            if ($should_sign) {
                my $ts = exists $res->{ts} ? $res->{ts} : time();
                my $sig = exists $res->{sig}
                    ? $res->{sig}
                    : ed25519_sign_hex($DEFAULT_SEED_HEX, $ts . $raw_out);
                $out_headers{'X-Signature-Timestamp'} = $ts  if defined $ts;
                $out_headers{'X-Signature-Ed25519'}   = $sig if defined $sig;
            }

            print $client "HTTP/1.1 $status OK\r\n";
            for my $hk (keys %out_headers) {
                print $client "$hk: $out_headers{$hk}\r\n";
            }
            print $client "\r\n";
            print $client $raw_out;
            close $client;
        }
        exit 0;
    }

    close $listen;
    my $srv = {
        pid => $pid,
        url => "http://127.0.0.1:$port/",
    };
    push @_ACTIVE_SERVERS, $srv;
    return $srv;
}

sub stop_mock_server {
    my ($server) = @_;
    return unless $server && $server->{pid};
    my $pid = delete $server->{pid};
    kill 'TERM', $pid;
    waitpid($pid, 0);
}

1;
