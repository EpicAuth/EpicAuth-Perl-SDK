package EpicAuth::SDK::Options;

use strict;
use warnings;
use 5.026000;

use Exporter 'import';
use Scalar::Util qw(looks_like_number);

use EpicAuth::SDK::Error;

our $VERSION = '0.1.0';

use constant {
    DEFAULT_BASE_URL        => 'https://epicauth.cc/api/1.3/',
    DEFAULT_PUBLIC_KEY      => '95b38710f40927b16528a073b87d942e03bd4578d49963a19ebae177945f89ac',
    DEFAULT_TIMEOUT         => 15,
    MAX_CLOCK_DRIFT_SECONDS => 25,
};

our @EXPORT_OK = qw(
    DEFAULT_BASE_URL
    DEFAULT_PUBLIC_KEY
    DEFAULT_TIMEOUT
    MAX_CLOCK_DRIFT_SECONDS
    validate_client_options
);

sub _trim {
    my ($val) = @_;
    return '' unless defined $val;
    my $s = "$val";
    $s =~ s/^\s+//;
    $s =~ s/\s+$//;
    return $s;
}

sub validate_client_options {
    my (%args) = @_;

    my $name    = _trim($args{name});
    my $ownerid = _trim($args{ownerid});
    my $version = _trim($args{version});

    if (!length $name) {
        EpicAuth::SDK::Error::InvalidConfig->throw(
            message => 'name is required',
        );
    }
    if (!length $ownerid) {
        EpicAuth::SDK::Error::InvalidConfig->throw(
            message => 'ownerid is required',
        );
    }
    if (!length $version) {
        EpicAuth::SDK::Error::InvalidConfig->throw(
            message => 'version is required',
        );
    }

    my $base_url = _trim($args{base_url});
    $base_url = DEFAULT_BASE_URL unless length $base_url;
    if ($base_url !~ m{\Ahttps?://[^\s/]+}i) {
        EpicAuth::SDK::Error::InvalidConfig->throw(
            message => "invalid base_url: '$base_url'",
        );
    }

    my $public_key = _trim($args{public_key});
    $public_key = DEFAULT_PUBLIC_KEY unless length $public_key;

    my $timeout = defined $args{timeout} ? $args{timeout} : DEFAULT_TIMEOUT;
    if (!looks_like_number($timeout) || $timeout <= 0) {
        EpicAuth::SDK::Error::InvalidConfig->throw(
            message => 'timeout must be a positive number',
        );
    }

    my $now_func = $args{now_func};
    if (defined $now_func && ref($now_func) ne 'CODE') {
        EpicAuth::SDK::Error::InvalidConfig->throw(
            message => 'now_func must be a coderef',
        );
    }

    return {
        name          => $name,
        ownerid       => $ownerid,
        version       => $version,
        hash_to_check => defined $args{hash_to_check} ? "$args{hash_to_check}" : '',
        base_url      => $base_url,
        token_path    => defined $args{token_path} ? "$args{token_path}" : '',
        public_key    => $public_key,
        timeout       => 0 + $timeout,
        http_client   => $args{http_client},
        now_func      => $now_func // sub { return time() },
    };
}

1;

__END__

=head1 NAME

EpicAuth::SDK::Options - Configuration defaults and option validation for EpicAuth::SDK

=head1 DESCRIPTION

Defines official EpicAuth API v1.3 defaults (C<DEFAULT_BASE_URL>,
C<DEFAULT_PUBLIC_KEY>, C<DEFAULT_TIMEOUT>, C<MAX_CLOCK_DRIFT_SECONDS>) and
validates constructor parameters for L<EpicAuth::SDK>.

=cut
