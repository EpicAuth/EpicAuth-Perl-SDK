# AI Assistant Integration Guide (`EpicAuth::SDK` Perl SDK)

This document defines strict rules for AI coding assistants (Cursor, Antigravity, GitHub Copilot, Claude, ChatGPT, etc.) integrating `EpicAuth::SDK` (`github.com/EpicAuth/EpicAuth-Perl-SDK`) into a user's Perl project.

---

## 1. Mandatory Rule: Ask the User for Real Credentials First

**NEVER silently hardcode fake or placeholder credentials and present the integration as ready-to-run.**

Before generating final working integration code, you **MUST ask the user** for their EpicAuth application credentials:

1. **`name`** — Application Name (`EpicAuth::SDK->new(name => ...)`)
2. **`ownerid`** — Owner ID (`EpicAuth::SDK->new(ownerid => ...)`)
3. **`version`** — Application Version (e.g., `'1.0.0'`, `EpicAuth::SDK->new(version => ...)`)

*(Note: EpicAuth API v1.3 used by this Perl SDK does **not** require a `secret` field.)*

If the user has not provided real credentials yet, you may show a structural skeleton reading from `$ENV{...}` accompanied by an explicit note asking them to supply their real values from **https://epicauth.cc/app**, but never present it as ready-to-run without asking first.

Direct the user to obtain these values from the EpicAuth Dashboard:

> **https://epicauth.cc/app**
> - **App Name (`name`)**: Manage Applications → Application Name
> - **Owner ID (`ownerid`)**: Account Settings → OwnerID
> - **Version (`version`)**: Your application's configured version (e.g., `1.0.0`)

### Credential Storage Best Practice

- **Prefer environment variables** rather than committing credentials to source control:
  - App config: `EPICAUTH_APP_NAME`, `EPICAUTH_OWNER_ID`, `EPICAUTH_APP_VERSION`
  - Auth inputs: `EPICAUTH_LICENSE` (license flows), or `EPICAUTH_USERNAME` / `EPICAUTH_PASSWORD` / `EPICAUTH_2FA_CODE` (login flows)
- Ensure `.env` is listed in `.gitignore`.

---

## 2. Mandatory Rule: Single-Instance Session Lifecycle

`EpicAuth::SDK` encapsulates server-side session state (`session_id`, `initialized`, `user_data`, `app_data`) privately in inside-out state keyed by the client instance.

- **Construct once, `init()` once**: Create `EpicAuth::SDK` once at startup via `EpicAuth::SDK->new(...)`, call `$client->init()` once, and reuse that **same** instance for every subsequent call (`license`, `login`, `register`, `var`, `get_var`, `set_var`, `file`, `check`, `logout`, etc.).
- **Never recreate `EpicAuth::SDK` per request or per subroutine call**: Constructing a new instance starts an uninitialized client with no session ID. Re-running `$client->init()` creates duplicate server sessions and risks rate-limiting or session invalidation.
- **Multi-app exception**: The single-instance rule means **one `EpicAuth::SDK` per EpicAuth application**. Only construct separate instances if the same process intentionally connects to *different* EpicAuth applications.
- **Never pass `session_id` manually**: `session_id` is private and automatically attached to every session-bound request.

---

## 3. Verified Perl API Quick-Check (Avoid Common Hallucinations)

Always verify your generated Perl code against these exact names and signatures:

| Concept | Correct Perl API | Common Mistake to Avoid |
|---|---|---|
| Import | `use EpicAuth::SDK;` | `use EpicAuth;` or `use EpicAuth::Client;` |
| Client construction | `EpicAuth::SDK->new(name => ..., ownerid => ..., version => ...)` | Passing `owner_id` or `secret` |
| Initialize session | `$client->init();` | Calling `$client->init()` before every request |
| License auth | `$client->license(key => $ENV{EPICAUTH_LICENSE} // '')` | Passing `session_id => ...` |
| User login + 2FA | `$client->login(username => ..., password => ..., code => ...)` | Passing `pass => ...` instead of `password => ...` |
| Reading user data | `$client->user_data` (returns read-only `UserData` snapshot or `undef`) | Mutating `$client->user_data->{username}` |
| Reading app stats | `$client->app_data` (returns read-only `AppData` snapshot or `undef`) | Accessing `$client->{app_data}` directly |
| Checking init state | `$client->is_initialized` or `$client->check_init()` | Accessing `$client->{session_id}` |
| Error handling | `eval { ... }; if (my $err = $@) { if (eval { $err->isa('EpicAuth::SDK::Error::API') }) { ... } }` | Calling `eval { $@->isa(...) }` without saving `$@` first |

---

## 4. Reference Integration Template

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

# 2. Authenticate on the same instance
$client->license(key => $ENV{EPICAUTH_LICENSE} // '');

if (my $user = $client->user_data) {
    print "Logged in as ", $user->username, " (subscription: ", $user->subscription, ")\n";
}

# 3. Reuse the same client for subsequent API calls
$client->check();
```

For full details, see [docs/getting-started.md](docs/getting-started.md), [docs/session-lifecycle.md](docs/session-lifecycle.md), and [docs/api-reference.md](docs/api-reference.md).
