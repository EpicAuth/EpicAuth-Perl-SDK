package EpicAuth::SDK::Types;

use strict;
use warnings;
use 5.026000;

use Exporter 'import';
use Hash::Util qw(lock_hash);
use Scalar::Util qw(looks_like_number);

our $VERSION = '0.1.0';

our @EXPORT_OK = qw(
    parse_flex_int
    parse_flex_uint
);

sub parse_flex_int {
    my ($val) = @_;
    return 0 unless defined $val;
    return 0 if ref $val;

    my $s = "$val";
    $s =~ s/^\s+//;
    $s =~ s/\s+$//;
    return 0 if !length($s) || lc($s) eq 'n/a' || lc($s) eq 'null';

    if ($s =~ /\A[+-]?\d+\z/) {
        return int($s);
    }
    if (looks_like_number($s)) {
        return int($s);
    }
    return 0;
}

sub parse_flex_uint {
    my ($val) = @_;
    my $n = parse_flex_int($val);
    return $n < 0 ? 0 : $n;
}

package EpicAuth::SDK::Types::Subscription;

use strict;
use warnings;
use Hash::Util qw(lock_hash);

sub new {
    my ($class, %args) = @_;
    my %data = (
        subscription => defined $args{subscription} ? "$args{subscription}" : '',
        key          => defined $args{key}          ? "$args{key}"          : '',
        expiry       => defined $args{expiry}       ? "$args{expiry}"       : '',
        timeleft     => EpicAuth::SDK::Types::parse_flex_int($args{timeleft}),
        level        => defined $args{level}        ? "$args{level}"        : '',
    );
    my $self = bless \%data, $class;
    lock_hash(%$self);
    return $self;
}

sub subscription { return $_[0]->{subscription} }
sub key          { return $_[0]->{key} }
sub expiry       { return $_[0]->{expiry} }
sub timeleft     { return $_[0]->{timeleft} }
sub level        { return $_[0]->{level} }

sub clone {
    my ($self) = @_;
    return ref($self)->new(%$self);
}

sub to_hash {
    my ($self) = @_;
    return {
        subscription => $self->{subscription},
        key          => $self->{key},
        expiry       => $self->{expiry},
        timeleft     => $self->{timeleft},
        level        => $self->{level},
    };
}

package EpicAuth::SDK::Types::UserData;

use strict;
use warnings;
use Hash::Util qw(lock_hash);

sub new {
    my ($class, %args) = @_;
    my $raw_subs = ref($args{subscriptions}) eq 'ARRAY' ? $args{subscriptions} : [];
    my @subs = map {
        ref($_) && eval { $_->isa('EpicAuth::SDK::Types::Subscription') }
            ? $_->clone()
            : EpicAuth::SDK::Types::Subscription->new(ref($_) eq 'HASH' ? %$_ : ())
    } @$raw_subs;

    my %data = (
        username      => defined $args{username}     ? "$args{username}"     : '',
        ip            => defined $args{ip}           ? "$args{ip}"           : '',
        hwid          => defined $args{hwid}         ? "$args{hwid}"         : 'N/A',
        expires       => EpicAuth::SDK::Types::parse_flex_int($args{expires}),
        createdate    => EpicAuth::SDK::Types::parse_flex_int($args{createdate}),
        lastlogin     => EpicAuth::SDK::Types::parse_flex_int($args{lastlogin}),
        subscription  => defined $args{subscription} ? "$args{subscription}" : '',
        subscriptions => \@subs,
    );
    my $self = bless \%data, $class;
    lock_hash(%$self);
    return $self;
}

sub username     { return $_[0]->{username} }
sub ip           { return $_[0]->{ip} }
sub hwid         { return $_[0]->{hwid} }
sub expires      { return $_[0]->{expires} }
sub createdate   { return $_[0]->{createdate} }
sub lastlogin    { return $_[0]->{lastlogin} }
sub subscription { return $_[0]->{subscription} }

sub subscriptions {
    my ($self) = @_;
    return [ map { $_->clone() } @{ $self->{subscriptions} } ];
}

sub clone {
    my ($self) = @_;
    return ref($self)->new(
        username      => $self->{username},
        ip            => $self->{ip},
        hwid          => $self->{hwid},
        expires       => $self->{expires},
        createdate    => $self->{createdate},
        lastlogin     => $self->{lastlogin},
        subscription  => $self->{subscription},
        subscriptions => $self->subscriptions(),
    );
}

sub to_hash {
    my ($self) = @_;
    return {
        username      => $self->{username},
        ip            => $self->{ip},
        hwid          => $self->{hwid},
        expires       => $self->{expires},
        createdate    => $self->{createdate},
        lastlogin     => $self->{lastlogin},
        subscription  => $self->{subscription},
        subscriptions => [ map { $_->to_hash() } @{ $self->{subscriptions} } ],
    };
}

package EpicAuth::SDK::Types::AppData;

use strict;
use warnings;
use Hash::Util qw(lock_hash);

sub new {
    my ($class, %args) = @_;
    my %data = (
        num_users      => EpicAuth::SDK::Types::parse_flex_uint($args{num_users}),
        num_keys       => EpicAuth::SDK::Types::parse_flex_uint($args{num_keys}),
        app_ver        => defined $args{app_ver}        ? "$args{app_ver}"        : '',
        customer_panel => defined $args{customer_panel} ? "$args{customer_panel}" : '',
        online_users   => EpicAuth::SDK::Types::parse_flex_uint($args{online_users}),
    );
    my $self = bless \%data, $class;
    lock_hash(%$self);
    return $self;
}

sub num_users      { return $_[0]->{num_users} }
sub num_keys       { return $_[0]->{num_keys} }
sub app_ver        { return $_[0]->{app_ver} }
sub customer_panel { return $_[0]->{customer_panel} }
sub online_users   { return $_[0]->{online_users} }

sub clone {
    my ($self) = @_;
    return ref($self)->new(%$self);
}

sub to_hash {
    my ($self) = @_;
    return {
        num_users      => $self->{num_users},
        num_keys       => $self->{num_keys},
        app_ver        => $self->{app_ver},
        customer_panel => $self->{customer_panel},
        online_users   => $self->{online_users},
    };
}

package EpicAuth::SDK::Types::ChatMessage;

use strict;
use warnings;
use Hash::Util qw(lock_hash);

sub new {
    my ($class, %args) = @_;
    my %data = (
        author    => defined $args{author}  ? "$args{author}"  : '',
        message   => defined $args{message} ? "$args{message}" : '',
        timestamp => EpicAuth::SDK::Types::parse_flex_int($args{timestamp}),
    );
    my $self = bless \%data, $class;
    lock_hash(%$self);
    return $self;
}

sub author    { return $_[0]->{author} }
sub message   { return $_[0]->{message} }
sub timestamp { return $_[0]->{timestamp} }

sub clone {
    my ($self) = @_;
    return ref($self)->new(%$self);
}

sub to_hash {
    my ($self) = @_;
    return {
        author    => $self->{author},
        message   => $self->{message},
        timestamp => $self->{timestamp},
    };
}

package EpicAuth::SDK::Types::TwoFactorData;

use strict;
use warnings;
use Hash::Util qw(lock_hash);

sub new {
    my ($class, %args) = @_;
    my %data = (
        secret_code => defined $args{secret_code} ? "$args{secret_code}" : '',
        qr_code     => defined $args{qr_code}     ? "$args{qr_code}"     : '',
    );
    my $self = bless \%data, $class;
    lock_hash(%$self);
    return $self;
}

sub secret_code { return $_[0]->{secret_code} }
sub qr_code     { return $_[0]->{qr_code} }

sub clone {
    my ($self) = @_;
    return ref($self)->new(%$self);
}

sub to_hash {
    my ($self) = @_;
    return {
        secret_code => $self->{secret_code},
        qr_code     => $self->{qr_code},
    };
}

1;

__END__

=head1 NAME

EpicAuth::SDK::Types - Immutable read-only snapshot types for EpicAuth::SDK

=head1 DESCRIPTION

Provides read-only snapshot objects backed by locked hashes (via L<Hash::Util>)
so callers cannot accidentally mutate internal SDK state:

=over 4

=item * C<EpicAuth::SDK::Types::UserData>

=item * C<EpicAuth::SDK::Types::Subscription>

=item * C<EpicAuth::SDK::Types::AppData>

=item * C<EpicAuth::SDK::Types::ChatMessage>

=item * C<EpicAuth::SDK::Types::TwoFactorData>

=back

Each snapshot also provides C<clone()> and C<to_hash()> for safe copying and
serialization.

=cut
