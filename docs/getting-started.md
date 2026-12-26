# Getting Started with `EpicAuth::SDK`

## Requirements

- Perl `v5.26+` (recommended `v5.32+`)
- `IO::Socket::SSL` (for HTTPS requests to `https://epicauth.cc/api/1.3/`)
- Recommended: `CryptX` (`Crypt::PK::Ed25519`) for fast C-accelerated Ed25519 verification (falls back automatically to the built-in RFC 8032 pure-Perl verifier if not installed)

## Installation

### Using `cpanm` (CPAN / MetaCPAN)

```bash
cpanm EpicAuth::SDK
```

With recommended native crypto acceleration:

```bash
cpanm CryptX EpicAuth::SDK
```

### From GitHub

```bash
cpanm https://github.com/EpicAuth/EpicAuth-Perl-SDK.git
```

## Obtaining Credentials

1. Sign in to the EpicAuth Dashboard at **https://epicauth.cc/app**.
2. Collect your application credentials:
   - **`name`**: Manage Applications → Application Name
   - **`ownerid`**: Account Settings → OwnerID
   - **`version`**: Your configured application version (e.g., `1.0.0`)
3. Export them as environment variables (never commit real secrets to git):

```bash
export EPICAUTH_APP_NAME="MyApp"
export EPICAUTH_OWNER_ID="AbCdEf1234"
export EPICAUTH_APP_VERSION="1.0.0"
export EPICAUTH_LICENSE="KEY-XXXX-YYYY"
```

## Minimal Example

```perl
use strict;
use warnings;
use EpicAuth::SDK;

my $client = EpicAuth::SDK->new(
    name    => $ENV{EPICAUTH_APP_NAME}    // '',
    ownerid => $ENV{EPICAUTH_OWNER_ID}    // '',
    version => $ENV{EPICAUTH_APP_VERSION} // '',
);

eval {
    $client->init();
    $client->license(key => $ENV{EPICAUTH_LICENSE} // '');

    my $user = $client->user_data;
    print "Welcome, ", $user->username, "!\n";
    print "Subscription: ", $user->subscription, "\n";
};
if (my $err = $@) {
    if (eval { $err->isa('EpicAuth::SDK::Error::OutdatedVersion') }) {
        die "Update required: " . ($err->download_url // 'check dashboard') . "\n";
    }
    die "$err\n";
}
```
