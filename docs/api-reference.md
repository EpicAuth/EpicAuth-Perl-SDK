# API Reference (`EpicAuth::SDK`)

## Constructor

```perl
my $client = EpicAuth::SDK->new(
    name          => $name,          # required
    ownerid       => $ownerid,       # required
    version       => $version,       # required
    hash_to_check => $sha256_hex,    # optional binary integrity hash
    base_url      => $url,           # optional (default: https://epicauth.cc/api/1.3/)
    token_path    => $path,          # optional local token file sent on init()
    public_key    => $ed25519_hex,   # optional hex Ed25519 public key override
    timeout       => 15,             # optional HTTP timeout in seconds (default: 15)
    http_client   => $http_tiny,     # optional custom HTTP::Tiny-compatible client
    now_func      => sub { time() }, # optional clock provider for testing
);
```

Throws `EpicAuth::SDK::Error::InvalidConfig` if required fields are missing or invalid.

## State & Metadata Methods

| Method | Returns | Description |
|---|---|---|
| `name()` | `Str` | Configured application name. |
| `ownerid()` | `Str` | Configured EpicAuth OwnerID. |
| `version()` | `Str` | Configured application version. |
| `base_url()` | `Str` | Configured EpicAuth API endpoint URL. |
| `get_hwid()` | `Str` | Cross-platform machine HWID. |
| `is_initialized()` | `Bool` | True if `init()` succeeded and session is active. |
| `is_authenticated()` | `Bool` | True if a user is currently authenticated. |
| `check_init()` | `1` | Returns `1` if initialized; throws `NotInitialized` otherwise. |
| `user_data()` | `UserData \| undef` | Cloned read-only snapshot of authenticated user. |
| `app_data()` | `AppData \| undef` | Cloned read-only snapshot of application statistics. |
| `to_string()` | `Str` | Safe redacted summary (also used by `""` overload). |

## API v1.3 Methods

| Method | Signature | Returns |
|---|---|---|
| `init` | `$client->init()` | `1` (populates `app_data` if returned) |
| `license` | `$client->license(key => $k, code => $otp, hwid => $h)` | `UserData` snapshot |
| `login` | `$client->login(username => $u, password => $p, code => $otp, hwid => $h)` | `UserData` snapshot |
| `register` | `$client->register(username => $u, password => $p, key => $k, hwid => $h)` | `UserData` snapshot |
| `upgrade` | `$client->upgrade(username => $u, key => $k)` | `Str` server message |
| `check` | `$client->check()` | `1` if session is active |
| `check_blacklist` | `$client->check_blacklist()` | `0` if clean; throws `Error::Blacklisted` if blacklisted |
| `var` | `$client->var($name)` | `Str` global variable value |
| `get_var` | `$client->get_var($name)` | `Str` user-scoped variable value |
| `set_var` | `$client->set_var($name, $value)` | `1` |
| `ban` | `$client->ban()` | `1` |
| `file` | `$client->file($file_id)` | Raw file bytes (`Str`) |
| `webhook` | `$client->webhook(id => $id, param => $p, body => $b, content_type => $ct)` | `Str` webhook response |
| `log` | `$client->log($message)` | `1` |
| `fetch_online` | `$client->fetch_online()` | `Int \| undef` online user count |
| `fetch_stats` | `$client->fetch_stats()` | `AppData` snapshot (also updates `app_data`) |
| `chat_get` | `$client->chat_get($channel)` | `ArrayRef[ChatMessage]` |
| `chat_send` | `$client->chat_send($channel, $message)` | `Bool` |
| `change_username` | `$client->change_username($new_username)` | `Bool` (updates cached `user_data`) |
| `logout` | `$client->logout()` | `1` (always clears local session state) |
| `enable_2fa` | `$client->enable_2fa($optional_code)` | `TwoFactorData \| undef` |
| `disable_2fa` | `$client->disable_2fa($code)` | `1` |

## Snapshot Types (`EpicAuth::SDK::Types`)

- **`UserData`**: `username`, `ip`, `hwid`, `expires`, `createdate`, `lastlogin`, `subscription`, `subscriptions`, `clone`, `to_hash`
- **`Subscription`**: `subscription`, `key`, `expiry`, `timeleft`, `level`, `clone`, `to_hash`
- **`AppData`**: `num_users`, `num_keys`, `app_ver`, `customer_panel`, `online_users`, `clone`, `to_hash`
- **`ChatMessage`**: `author`, `message`, `timestamp`, `clone`, `to_hash`
- **`TwoFactorData`**: `secret_code`, `qr_code`, `clone`, `to_hash`

## Exception Hierarchy (`EpicAuth::SDK::Error`)

All exceptions inherit from `EpicAuth::SDK::Error` and expose `code()`, `message()`, `status_code()`, `download_url()`, `clock_diff()`, and `cause()`:

- `EpicAuth::SDK::Error::InvalidConfig`
- `EpicAuth::SDK::Error::InvalidApplication`
- `EpicAuth::SDK::Error::OutdatedVersion`
- `EpicAuth::SDK::Error::NotInitialized`
- `EpicAuth::SDK::Error::AlreadyInitialized`
- `EpicAuth::SDK::Error::Signature`
  - `EpicAuth::SDK::Error::MissingSignatureHeaders`
  - `EpicAuth::SDK::Error::ClockDesync`
  - `EpicAuth::SDK::Error::SignatureVerification`
- `EpicAuth::SDK::Error::MissingSubscriptions`
- `EpicAuth::SDK::Error::Blacklisted`
- `EpicAuth::SDK::Error::API`
- `EpicAuth::SDK::Error::Network`
