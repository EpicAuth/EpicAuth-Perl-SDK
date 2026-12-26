package EpicAuth::SDK::Error;

use strict;
use warnings;
use 5.026000;

use overload
    '""'     => \&as_string,
    fallback => 1;

our $VERSION = '0.1.0';

sub new {
    my ($class, %args) = @_;
    my $self = {
        code         => $args{code}         // 'epicauth_error',
        message      => $args{message}      // 'EpicAuth error',
        status_code  => $args{status_code},
        download_url => $args{download_url},
        clock_diff   => $args{clock_diff},
        cause        => $args{cause},
    };
    return bless $self, $class;
}

sub throw {
    my ($class, %args) = @_;
    die $class->new(%args);
}

sub code         { return $_[0]->{code} }
sub message      { return $_[0]->{message} }
sub status_code  { return $_[0]->{status_code} }
sub download_url { return $_[0]->{download_url} }
sub clock_diff   { return $_[0]->{clock_diff} }
sub cause        { return $_[0]->{cause} }

sub as_string {
    my ($self) = @_;
    if (defined $self->{download_url} && length $self->{download_url}) {
        return "epicauth: application is outdated; download update at: $self->{download_url}";
    }
    if (defined $self->{clock_diff} && $self->{code} eq 'clock_desync') {
        return "epicauth: time difference is too large ($self->{clock_diff}s); sync your system clock";
    }
    if (defined $self->{status_code} && (!defined $self->{message} || !length $self->{message})) {
        return "epicauth: HTTP $self->{status_code}";
    }
    return "epicauth: $self->{message}";
}

package EpicAuth::SDK::Error::InvalidConfig;
our @ISA = ('EpicAuth::SDK::Error');
sub new {
    my ($class, %args) = @_;
    return $class->SUPER::new(
        code    => 'invalid_config',
        message => 'invalid configuration',
        %args,
    );
}

package EpicAuth::SDK::Error::InvalidApplication;
our @ISA = ('EpicAuth::SDK::Error');
sub new {
    my ($class, %args) = @_;
    return $class->SUPER::new(
        code    => 'invalid_application',
        message => 'this application does not exist',
        %args,
    );
}

package EpicAuth::SDK::Error::OutdatedVersion;
our @ISA = ('EpicAuth::SDK::Error');
sub new {
    my ($class, %args) = @_;
    return $class->SUPER::new(
        code    => 'outdated_version',
        message => 'application version is outdated',
        %args,
    );
}

package EpicAuth::SDK::Error::NotInitialized;
our @ISA = ('EpicAuth::SDK::Error');
sub new {
    my ($class, %args) = @_;
    return $class->SUPER::new(
        code    => 'not_initialized',
        message => 'client is not initialized; call init() first',
        %args,
    );
}

package EpicAuth::SDK::Error::AlreadyInitialized;
our @ISA = ('EpicAuth::SDK::Error');
sub new {
    my ($class, %args) = @_;
    return $class->SUPER::new(
        code    => 'already_initialized',
        message => 'client is already initialized',
        %args,
    );
}

package EpicAuth::SDK::Error::Signature;
our @ISA = ('EpicAuth::SDK::Error');
sub new {
    my ($class, %args) = @_;
    return $class->SUPER::new(
        code    => 'signature_error',
        message => 'response signature error',
        %args,
    );
}

package EpicAuth::SDK::Error::MissingSignatureHeaders;
our @ISA = ('EpicAuth::SDK::Error::Signature');
sub new {
    my ($class, %args) = @_;
    return $class->SUPER::new(
        code    => 'missing_signature_headers',
        message => 'missing signature or timestamp in response headers',
        %args,
    );
}

package EpicAuth::SDK::Error::ClockDesync;
our @ISA = ('EpicAuth::SDK::Error::Signature');
sub new {
    my ($class, %args) = @_;
    return $class->SUPER::new(
        code    => 'clock_desync',
        message => 'clock drift exceeds allowed window',
        %args,
    );
}

package EpicAuth::SDK::Error::SignatureVerification;
our @ISA = ('EpicAuth::SDK::Error::Signature');
sub new {
    my ($class, %args) = @_;
    return $class->SUPER::new(
        code    => 'signature_verification_failed',
        message => 'signature verification failed',
        %args,
    );
}

package EpicAuth::SDK::Error::MissingSubscriptions;
our @ISA = ('EpicAuth::SDK::Error');
sub new {
    my ($class, %args) = @_;
    return $class->SUPER::new(
        code    => 'missing_subscriptions',
        message => 'missing or invalid user subscriptions',
        %args,
    );
}

package EpicAuth::SDK::Error::Blacklisted;
our @ISA = ('EpicAuth::SDK::Error');
sub new {
    my ($class, %args) = @_;
    return $class->SUPER::new(
        code    => 'blacklisted',
        message => 'client is blacklisted',
        %args,
    );
}

package EpicAuth::SDK::Error::API;
our @ISA = ('EpicAuth::SDK::Error');
sub new {
    my ($class, %args) = @_;
    return $class->SUPER::new(
        code    => 'api_error',
        message => 'API error',
        %args,
    );
}

package EpicAuth::SDK::Error::Network;
our @ISA = ('EpicAuth::SDK::Error');
sub new {
    my ($class, %args) = @_;
    return $class->SUPER::new(
        code    => 'network_error',
        message => 'HTTP request failed',
        %args,
    );
}

1;

__END__

=head1 NAME

EpicAuth::SDK::Error - Structured exception hierarchy for EpicAuth::SDK

=head1 SYNOPSIS

    use EpicAuth::SDK;

    eval {
        $client->init();
    };
    if (my $err = $@) {
        if (eval { $err->isa('EpicAuth::SDK::Error::OutdatedVersion') }) {
            warn "Please update: " . ($err->download_url // 'N/A');
        }
        elsif (eval { $err->isa('EpicAuth::SDK::Error') }) {
            warn sprintf("[%s] %s\n", $err->code, $err->message);
        }
        else {
            die $err;
        }
    }

=head1 DESCRIPTION

All errors thrown by L<EpicAuth::SDK> are blessed objects inheriting from
C<EpicAuth::SDK::Error>, with overloaded stringification and structured fields
(C<code>, C<message>, C<status_code>, C<download_url>, C<clock_diff>, C<cause>).

=head1 EXCEPTION CLASSES

=over 4

=item * C<EpicAuth::SDK::Error::InvalidConfig>

=item * C<EpicAuth::SDK::Error::InvalidApplication>

=item * C<EpicAuth::SDK::Error::OutdatedVersion>

=item * C<EpicAuth::SDK::Error::NotInitialized>

=item * C<EpicAuth::SDK::Error::AlreadyInitialized>

=item * C<EpicAuth::SDK::Error::Signature>

=item * C<EpicAuth::SDK::Error::MissingSignatureHeaders>

=item * C<EpicAuth::SDK::Error::ClockDesync>

=item * C<EpicAuth::SDK::Error::SignatureVerification>

=item * C<EpicAuth::SDK::Error::MissingSubscriptions>

=item * C<EpicAuth::SDK::Error::Blacklisted>

=item * C<EpicAuth::SDK::Error::API>

=item * C<EpicAuth::SDK::Error::Network>

=back

=cut
