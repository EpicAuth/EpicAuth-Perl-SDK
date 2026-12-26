# EpicAuth Perl SDK (`EpicAuth::SDK`)

[![MetaCPAN](https://img.shields.io/metacpan/v/EpicAuth-SDK?label=MetaCPAN&color=blue)](https://metacpan.org/pod/EpicAuth::SDK)
[![CI](https://github.com/EpicAuth/EpicAuth-Perl-SDK/actions/workflows/ci.yml/badge.svg)](https://github.com/EpicAuth/EpicAuth-Perl-SDK/actions/workflows/ci.yml)
[![License: Elastic 2.0](https://img.shields.io/badge/License-Elastic%202.0-orange.svg)](LICENSE)

Official Perl SDK for [EpicAuth](https://epicauth.cc) (API v1.3) — software licensing, user authentication, HWID locking, remote variables, protected file downloads, webhooks, chat, 2FA, and Ed25519-verified sessions.

## Features

- **Idiomatic Modern Perl** (`use strict; use warnings;`, Perl `v5.26+`, standard CPAN distribution layout).
- **Encapsulated Single-Instance Session Lifecycle**: `session_id` is stored in private inside-out state — callers never pass `session_id` manually, and neither stringification (`"$client"`) nor `Data::Dumper` exposes it.
- **Immutable Read-Only Snapshots**: `user_data()` and `app_data()` return locked-hash read-only snapshots (`Hash::Util::lock_hash`) cloned on every read.
- **Ed25519 + Anti-Replay Verification**: Verifies `X-Signature-Ed25519` and `X-Signature-Timestamp` (25-second drift window) on all signed endpoints. Uses `Crypt::PK::Ed25519` (`CryptX`) or `Crypt::NaCl::Sodium` when installed, with a built-in RFC 8032 pure-Perl `Math::BigInt` fallback.
- **Structured Exceptions**: Typed `EpicAuth::SDK::Error::*` exception hierarchy with `code`, `message`, `status_code`, `download_url`, and `clock_diff`.
- **Full API v1.3 Coverage**: `init`, `license`, `login`, `register`, `upgrade`, `check`, `check_blacklist`, `var`, `get_var`, `set_var`, `ban`, `file`, `webhook`, `log`, `fetch_online`, `fetch_stats`, `chat_get`, `chat_send`, `change_username`, `logout`, `enable_2fa`, `disable_2fa`.

## Installation

### From CPAN / MetaCPAN

```bash
cpanm EpicAuth::SDK
```

For fast native C Ed25519 verification, install the recommended `CryptX` distribution as well:

```bash
cpanm CryptX EpicAuth::SDK
```

### From GitHub

```bash
cpanm https://github.com/EpicAuth/EpicAuth-Perl-SDK.git
```

### From a Local Checkout

```bash
perl Makefile.PL
make
make test
make install
```

## Quickstart

Obtain your `name`, `ownerid`, and `version` from **https://epicauth.cc/app** and store them in environment variables:

```perl
use strict;
use warnings;
use EpicAuth::SDK;

my $client = EpicAuth::SDK->new(
    name    => $ENV{EPICAUTH_APP_NAME}    // '',
    ownerid => $ENV{EPICAUTH_OWNER_ID}    // '',
    version => $ENV{EPICAUTH_APP_VERSION} // '',
);

# 1. Initialize once at startup
$client->init();

# 2. Authenticate with a license key on the same instance
$client->license(key => $ENV{EPICAUTH_LICENSE} // '');

if (my $user = $client->user_data) {
    print "Authenticated as ", $user->username, " (", $user->subscription, ")\n";
}

# 3. Reuse the same client for subsequent calls
$client->check();
$client->logout();
```

## Runnable Examples

- [examples/license_auth.pl](examples/license_auth.pl) — License key authentication CLI.
- [examples/login_user.pl](examples/login_user.pl) — Username/password login with optional 2FA and app stats.
- [examples/console_auth.pl](examples/console_auth.pl) — Interactive console menu (license, login, register, upgrade).

Run an example from a checkout:

```bash
export EPICAUTH_APP_NAME="YourAppName"
export EPICAUTH_OWNER_ID="YourOwnerID"
export EPICAUTH_APP_VERSION="1.0.0"
export EPICAUTH_LICENSE="YOUR-LICENSE-KEY"

perl -Ilib examples/license_auth.pl
```

## Documentation

- [Getting Started](docs/getting-started.md)
- [Session Lifecycle & Security](docs/session-lifecycle.md)
- [API Reference](docs/api-reference.md)
- [AI Assistant Integration Guide](AGENTS.md)
- [LLM Index](llms.txt)

## Development & Testing

```bash
perl -Ilib -c lib/EpicAuth/SDK.pm
prove -lr t
perl Makefile.PL && make disttest
```

## Publishing to CPAN / MetaCPAN (PAUSE)

1. Bump `$VERSION` in `lib/EpicAuth/SDK.pm` (and companion modules) and update `Changes`.
2. Tag and push `vX.Y.Z` to trigger `.github/workflows/release.yml`, which runs all tests, builds `EpicAuth-SDK-X.Y.Z.tar.gz`, and attaches it to a GitHub Release.
3. Upload the generated `EpicAuth-SDK-X.Y.Z.tar.gz` to **PAUSE** (`https://pause.perl.org`) via the web UI or `cpan-upload`:
   ```bash
   cpan-upload -u YOUR_PAUSE_ID EpicAuth-SDK-X.Y.Z.tar.gz
   ```
   MetaCPAN automatically indexes the release shortly after PAUSE processes the upload.

## License

Elastic License 2.0 — see [LICENSE](LICENSE).
