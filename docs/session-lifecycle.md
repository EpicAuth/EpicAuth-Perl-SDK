# Session Lifecycle & Security

## Single-Instance Rule

Create **one** `EpicAuth::SDK` instance per EpicAuth application at startup, call `$client->init()` once, and reuse that same instance for the entire lifetime of your application:

```perl
my $client = EpicAuth::SDK->new(
    name    => $ENV{EPICAUTH_APP_NAME},
    ownerid => $ENV{EPICAUTH_OWNER_ID},
    version => $ENV{EPICAUTH_APP_VERSION},
);

$client->init();              # Establishes session_id internally
$client->license(key => ...); # Automatically attaches session_id
$client->check();             # Automatically attaches session_id
$client->logout();            # Invalidates session and resets local state
```

Calling any session-bound method before `init()` throws `EpicAuth::SDK::Error::NotInitialized`. Calling `init()` on an already-initialized client throws `EpicAuth::SDK::Error::AlreadyInitialized`. After `logout()`, local state is always cleared (even if the remote request fails) and you may call `init()` again to start a fresh session.

## Private Inside-Out State & Redaction

`EpicAuth::SDK` stores `session_id`, `initialized`, `user_data`, `app_data`, and internal transport configuration in a lexical inside-out table keyed by `Scalar::Util::refaddr($self)` (cleaned up in `DESTROY`):

- **`Data::Dumper::Dumper($client)`** only sees public metadata (`name`, `ownerid`, `version`, `base_url`) — `session_id` is never present in the blessed hashref.
- **Overloaded stringification** (`"$client"`) renders:
  ```text
  EpicAuth::SDK{name="MyApp", ownerid="...", version="1.0.0", base_url="https://epicauth.cc/api/1.3/", initialized=true, authenticated=true}
  ```

## Immutable Read-Only Snapshots

`$client->user_data` and `$client->app_data` return cloned snapshot objects backed by `Hash::Util::lock_hash`:

- Attempting to mutate a field on a returned snapshot (e.g., `$user->{username} = 'x'`) dies immediately with a read-only hash error.
- `$user->subscriptions` returns a fresh arrayref of cloned `EpicAuth::SDK::Types::Subscription` objects so mutating the list cannot corrupt cached SDK state.

## Ed25519 Signature & Anti-Replay Verification

Every API v1.3 response (except the signature-exempt endpoints `file`, `log`, `2faenable`, and `2fadisable`) is verified before its payload is trusted:

1. Requires both `X-Signature-Ed25519` and `X-Signature-Timestamp` response headers (throws `EpicAuth::SDK::Error::MissingSignatureHeaders` if absent).
2. Enforces a maximum **25-second** clock drift between `X-Signature-Timestamp` and local UTC time (throws `EpicAuth::SDK::Error::ClockDesync` with `clock_diff` if exceeded).
3. Verifies the Ed25519 signature over `timestamp . raw_response_body` against the configured public key (defaulting to the official EpicAuth public key), throwing `EpicAuth::SDK::Error::SignatureVerification` on mismatch.

### Ed25519 Backend Selection

`EpicAuth::SDK::Crypto` selects the fastest available backend automatically:

1. `Crypt::PK::Ed25519` (from `CryptX`, recommended in `cpanfile` / `Makefile.PL`)
2. `Crypt::NaCl::Sodium`
3. Built-in RFC 8032 pure-Perl verifier (`Math::BigInt` + `Digest::SHA`)
