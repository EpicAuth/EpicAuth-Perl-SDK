package EpicAuth::SDK::HWID;

use strict;
use warnings;
use 5.026000;

use Config;
use Digest::SHA qw(sha256_hex);
use Exporter 'import';
use Sys::Hostname qw(hostname);

our $VERSION = '0.1.0';

our @EXPORT_OK = qw(
    get_hwid
    current_username
);

sub current_username {
    return $ENV{USERNAME} if defined $ENV{USERNAME} && length $ENV{USERNAME};
    return $ENV{USER}     if defined $ENV{USER}     && length $ENV{USER};
    my $pw = eval { scalar getpwuid($<) };
    return $pw if defined $pw && length $pw;
    return 'unknown_user';
}

sub _read_file_trimmed {
    my ($path) = @_;
    return '' unless -r $path;
    open my $fh, '<', $path or return '';
    local $/;
    my $content = <$fh>;
    close $fh;
    return '' unless defined $content;
    $content =~ s/^\s+//;
    $content =~ s/\s+$//;
    return $content;
}

sub _platform_hwid {
    if ($^O eq 'MSWin32') {
        # 1. Primary: Registry MachineGuid
        my $out = eval { `reg query "HKLM\\SOFTWARE\\Microsoft\\Cryptography" /v MachineGuid 2>NUL` };
        if (defined $out && length $out) {
            for my $line (split /\r?\n/, $out) {
                if ($line =~ /MachineGuid\s+\S+\s+(\S+)/i) {
                    return $1 if length $1;
                }
            }
        }

        # 2. Fallback: Windows user SID via wmic
        my $user = $ENV{USERNAME};
        if (defined $user && length $user && $user =~ /\A[\w\.\-\s]+\z/) {
            my $wmic = eval { `wmic useraccount where "name='$user'" get sid 2>NUL` };
            if (defined $wmic && length $wmic) {
                my @lines = grep { length $_ } map { s/^\s+|\s+$//gr } split /\r?\n/, $wmic;
                if (@lines >= 2 && length($lines[1]) > 10) {
                    return $lines[1];
                }
            }
        }
        return '';
    }

    if ($^O eq 'linux') {
        for my $path ('/etc/machine-id', '/var/lib/dbus/machine-id') {
            my $id = _read_file_trimmed($path);
            return $id if length($id) > 10;
        }
        return '';
    }

    if ($^O eq 'darwin') {
        my $out = eval { `ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null` };
        if (defined $out && length $out) {
            for my $line (split /\r?\n/, $out) {
                if ($line =~ /"IOPlatformSerialNumber"\s*=\s*"([^"]+)"/) {
                    return $1 if length $1;
                }
            }
        }
        return '';
    }

    return '';
}

sub _fallback_hwid {
    my $host = eval { hostname() } // '';
    $host = $ENV{COMPUTERNAME} // $ENV{HOSTNAME} // 'unknown_host' unless length $host;
    my $user = current_username();
    my $arch = $Config{archname} // $^O;
    my $digest = sha256_hex("$host|$user|$arch");
    return substr($digest, 0, 32);
}

sub get_hwid {
    my $id = _platform_hwid();
    return $id if defined $id && length $id;
    return _fallback_hwid();
}

1;

__END__

=head1 NAME

EpicAuth::SDK::HWID - Cross-platform hardware identifier (HWID) resolution

=head1 DESCRIPTION

Resolves a stable machine HWID across Windows (Registry C<MachineGuid> / WMIC
SID), Linux (C</etc/machine-id>), and macOS (C<IOPlatformSerialNumber>), with
a deterministic SHA-256 fallback fingerprint.

=cut
