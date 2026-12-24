# The `meros-client` command-line helper

`meros-client` puts every client in this crate behind one command, for apps
not written in Rust. Each call:

- reads one JSON object, the command's input, from stdin (or from
  `--input <file>`);
- prints one JSON object on stdout;
- exits with one of the codes below.

The helper keeps nothing in memory between calls. What it keeps lives in a
state directory the caller chooses.

Build it with the `cli` feature:

```sh
cargo build --release --features cli --bin meros-client
```

```sh
echo '{"state_dir": "/var/lib/example/meros"}' | meros-client device.identity
```

`meros-client commands` lists the commands, and `meros-client --version`
prints the version.

## Prebuilt binaries

Each `vX.Y.Z` tag publishes a GitHub release of this repository with:

| File | Platform |
|---|---|
| `meros-client-windows-x64.exe` | Windows x64 |
| `meros-client-windows-arm64.exe` | Windows ARM64 |
| `meros-client-macos-universal` | macOS, Apple silicon and Intel |
| `meros-client-linux-x64` | Linux x64, static (musl): any distribution |
| `meros-client-linux-arm64` | Linux ARM64, static (musl) |
| `SHA256SUMS` | Checksums of the five |
| `SHA256SUMS.sigstore.json` | The checksums' Sigstore signature |

Pin a release, download the binary for the platform with `SHA256SUMS` and
its bundle, and check both before use. On macOS and Linux, mark the binary
executable after downloading.

```sh
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json   --certificate-oidc-issuer https://token.actions.githubusercontent.com   --certificate-identity-regexp '^https://github.com/meros-co/meros-client/\.github/workflows/release\.yml@refs/tags/v'
sha256sum --check --ignore-missing SHA256SUMS
```

The signature is keyless: it proves the checksums came from this
repository's release workflow at a version tag, with no key to keep.
Each binary also carries a build-provenance attestation
(`gh attestation verify <file> --repo meros-co/meros-client`).

The binaries aren't code-signed for Windows SmartScreen or macOS
Gatekeeper. Products that ship the helper inside a signed app sign it with
the app.

## Output and exit codes

Success prints `{"ok": true, ...}` with the command's fields. Failure prints:

```json
{"ok": false, "error": {"code": "unknown_license_key", "message": "…", "status": 404}}
```

`code` is the service's own error code, unchanged. `message` is meant for
people. `status` (the HTTP status), `retry_after` (seconds, on 429) and
`head_version` (on a document `version_conflict`) appear when they apply.

| Exit | Meaning | Typical codes |
|---|---|---|
| 0 | Done | |
| 1 | The service refused | the service's code, e.g. `unknown_license_key`, `no_seats_available`, `access_denied`, `version_conflict` |
| 2 | No connection to the service | `network` |
| 3 | Wrong command or input | `unknown_command`, `bad_input` |
| 4 | Local state is missing or doesn't verify | `no_sign_in`, `verify_failed`, `token_rejected`, `not_activated`, `state_error`, `no_device_identity` |

Codes 0 to 4 are stable. New service codes can appear under exit 1.

## Common input

Every command takes the fields it needs from one flat object. Pass the same
settings on every call, and add the command's own fields.

| Field | Used by | Meaning |
|---|---|---|
| `state_dir` | all but `--version`/`commands` | The state directory (below). Created if missing, except by the read-only commands |
| `issuer` | service calls | The service origin, e.g. the staging or production one. No trailing slash needed. Nothing is built in. `fake:` runs against a fake service instead (see Fake mode) |
| `product` | server, cloud, support, events | The product id |
| `app_name`, `app_version` | licensing, events | Used in the default device name and reported to the service |
| `client_id`, `scopes` | sign-in | The product's public OAuth client for people and the scopes it asks for (array or space-separated string). Refresh tokens need `offline_access` |
| `server_client_id` | server sign-in | A server product's client for the instance itself, the only one allowed `licenses:activate` (see Clients and sessions) |
| `keys` | licensing, events with a local hub | The product's signing keys, `{"kid": "base64url Ed25519 public key"}`. Statements and tokens are verified against them before they're stored or reported |
| `device_base_url` | device licensing, device support | The product's device base. Default `{issuer}/app/{product}`, where Meros serves both |
| `model`, `device_name` | licensing | How the device appears on the service. `model` defaults to the OS and architecture |
| `account_id` | cloud, server login | A team account; omitted means the user's default |
| `session` | sign-in, cloud, server login, account support, events | Which identity to act as: a handle the caller picks (letters, digits, `_`, `-`). Default `default`; a new browser or password sign-in defaults to one session per person (see Clients and sessions) |
| `sub` | the same | Act as whichever session is signed in as this subject, instead of naming the `session` |
| `key_file` | all | Seal every stored file with the key in this file (below). Made on first use; must be outside the state directory |
| `key_source`, `keychain_service`, `keychain_account` | all | `keychain` keeps the sealing key in the OS keychain instead (below); `file` (the default with `key_file`) uses `key_file` |

## The state directory

| File | Holds |
|---|---|
| `device.json` | The device id and its Ed25519 key seed. Made on first use; never sent anywhere except as signatures and the public key |
| `sessions/{session}.json` | One identity's Sign in with Meros session: refresh token, user, current access token, and login-token requests waiting to be redeemed |
| `sessions/{session}.signin.json` | That identity's device sign-in in progress |
| `signin/` | Browser sign-ins waiting for their callbacks, two-factor steps waiting for their codes, and the page a loopback sign-in is waiting on |
| `server.json` | The Server statement and its feature token |
| `device-registration.json` | The device's registration and the session that made it |
| `members.json` | The last good members statement (Cloud-managed users) and its version |
| `key-source.json` | Which key source the state directory was set up with (see Sealing with the OS keychain); nothing secret |
| `license.json` | The device entitlement token |
| `events-hub.json` | The local hub `events.configure` chose, and where the event commands stand with it: its address, certificate and short-lived events token, or until when it is left alone |
| `events/` | The local event log, the install's identity, and undelivered events (`outbox.json`) |
| `cache/` | The last entitlements answer (per session) and the latest copy of each pack, for offline use. A session's entries are cleared when it signs out |
| `lock` | Held for the length of each call |

On Unix the directory is `0700` and every file `0600`, owned by the calling
user. On Windows they inherit the directory's ACL, so put the state directory
in a location only the app's user can read (its profile, or a directory with
an explicit ACL). Files are replaced atomically.

Each call holds an exclusive lock on `lock`, so concurrent calls run one
after another. That matters because refresh tokens rotate, and a refresh
token used twice ends the session: Meros revokes the whole family. The new
refresh token is stored before the access token is used.

### Sealing with `key_file`

Without `key_file`, secrets are protected by the file permissions above:
another user on the machine can't read them, but anyone who copies the
state directory (a backup, a support bundle, a shared drive) carries them
along.

With `key_file`, every file the helper writes is sealed with
ChaCha20-Poly1305 under a 32-byte key kept in that file (64 hex digits,
`0600`, made on first use). That covers the device key, sessions, statements,
tokens and caches. Keep the key file outside the state directory; the helper
refuses one inside it.
- Copying the state directory alone then carries no secret.
- Tampering is detected: a sealed file that doesn't open is an error
  (`state_error`), never silently replaced by a new key or session.

This matches the at-rest encryption products already use for stored
refresh tokens. Like theirs, it doesn't protect against someone who can read
both the directory and the key file. That would need a passphrase typed at
start, which unattended devices can't have.

### Sealing with the OS keychain

Desktop apps keep the key where they kept their tokens before: with
`"key_source": "keychain"`, the helper makes the key on first use and keeps
it in the OS keychain:
- Windows Credential Manager;
- the macOS Keychain;
- the Secret Service on Linux (GNOME Keyring, KWallet).

The entry is `keychain_service` (default `meros-client`) and
`keychain_account` (default `state-` and a hash of the state directory's
path, so each state directory has its own key).

When the machine has no keychain (a headless Linux box with no Secret
Service, say), the key goes in a file instead: `key_file` if given, else
`{state_dir}.key` beside the state directory. The first call that writes
records which one the state directory uses, in `key-source.json` (nothing
secret), and it stays that way:
- a state directory set up on the keychain never falls back to a file. If
  the keychain isn't available later, calls exit 4 with `state_error`
  rather than start over with a new key;
- one set up on the file keeps using it, even once a keychain appears.

`device.identity` and `signin.status` report which one is in use as
`key_source`: `keychain`, `file` or `none`. Set `MEROS_CLIENT_KEYCHAIN=off`
in the environment to use the file on a machine whose keychain prompts or
hangs. Switching an existing state directory between sources isn't
automatic: sign out and start a new state directory.

### Several identities

Each `session` handle is one identity, with its own client and scopes, its
own rotating refresh token, and its own pending device grant. A console can keep its own session and any number of people's
sessions side by side. Sessions never appear in anything the app exports:
they live only in the state directory.

The helper never decides who a person is locally: it reports `sub`, `name`,
`email` and `email_verified`. Key people on `sub`, never on email. To match a
first sign-in to an account that already exists by email, require
`"email_verified": true`: Meros also signs in people who haven't confirmed
their email. It is false when the service doesn't say, and for a session
stored before the helper kept it, until the next sign-in.

**Read-only commands** (`server.status`, `server.verify`, `license.status`,
`signin.status`, `signin.list`) create nothing: no directory, no key, no lock file. They
take only a shared lock when the lock file exists, so a privileged process
(an update installer running as root, say) can ask about a service user's
state directory without leaving root-owned files there. They verify the
stored statement or token against `keys` on every call and trust no cached
result.

## Device

### `device.identity`

Returns `{device_id, pubkey, key_source}` and makes the key on first use.

### `device.register` and `device.unregister`

For products whose devices hold no license seat. `device.register` records
this device under the account of the user signed in to `session`: their
team if they're on one, else their personal account. The default session
is `server`, the instance's own; a console passes the session it signed in
with. meros.co accepts the product's Server client or its console password
client, with scope `devices:write`. A registered device counts as known to
meros.co: its pushed sign-ins may use public host names, and members of its
account see no security warning.

- Input: `product`, plus optional `device_name` and `model` (default: the
  OS and architecture).
- Returns `{product, device_id, account_id, account_name, registered_at}`.
  Registering again with the same key updates the name and model.
- The request carries the session's token. Like a pushed sign-in, it is a
  form signed with the device key over
  `POST|{path}|{device_id}|{ts}|{sha256 hex of the body before &sig=}`,
  with a fresh random `nonce` in the body each time.
- Refusals:
  - `device_id_in_use` (409): registered to another account, or the device
    holds a license seat;
  - `bad_signature` (401): includes an id registered with another key;
  - `forbidden` (403): a client that may not register for this product;
  - `insufficient_scope`, `invalid_request`, `rate_limited` and
    `unauthenticated`;
  - exit 4 `no_sign_in` without a session.

`device.unregister` removes it and returns `{unregistered}`, false when it
wasn't registered. Signing the registering session out
(`signin.signout`) unregisters the device first.

## Sign in with Meros

How a person signs in depends on where the product runs:

| Product | Sign-in | Commands |
|---|---|---|
| A server with a web UI | The browser goes to meros.co's sign-in page and comes back to the server | `signin.browser.begin`, `signin.browser.finish` |
| A desktop app | The same, back to a loopback address the helper listens on | `signin.browser.loopback` |
| A console without easy typing | Email and password on the console, two-factor included; a code approved on another device as the alternative | `signin.password`, `signin.password.two_factor`; `signin.start`, `signin.poll` |

Browser sign-ins are authorization code with PKCE (S256), a nonce and a
single-use state. Every sign-in's id_token must be for the client, carry
the sign-in's nonce and a subject, be unexpired and come from the issuer,
and a refresh token must come with it. Otherwise the tokens are revoked and
the call exits 1 with `invalid_response`.

### Clients and sessions

- `client` picks the OAuth client:
  - `browser` (the default) is the product's client for people, `client_id`;
  - `server` is the instance's own client, `server_client_id`. It's the only
    one allowed `licenses:activate`, so a server signs itself in with it for
    `server.activate_login`.
- `session` picks where the sign-in is kept. By default:
  - for people, `by_user`: one session per person, the one already signed in
    as that `sub` under the same client, else a new `user-{sub}` (with a
    suffix when another client's session has that name). A person's
    sign-in never lands in the instance's session, or any other client's,
    even for the same `sub`. Later calls act as them with `sub`;
  - for the server client, `server`.

  Any other handle is used as given.
- A session refreshes and revokes with the client its tokens belong to,
  whatever `client_id` a later call passes.

### `signin.browser.begin`

For servers. Input:
- `redirect_uri`: the server's callback, built from the address the browser
  used to reach it, such as `https://rack.lan:8443/auth/meros/callback`.
  It must be https with no fragment or userinfo, or plain http to a loopback
  address;
- optional `client`, `session`, `scopes`;
- optional `acr_values` (`urn:meros:acr:mfa` for a two-factor sign-in),
  `login_hint` (the email to fill in) and `prompt` (`login` to ask for the
  password again).

Returns `{authorize_url, state, expires_at}`. Set a short-lived cookie with
`state` and redirect the browser to `authorize_url`. Up to 32 sign-ins wait
at once, each for ten minutes; the oldest goes first.

An https redirect is pushed to meros.co first (RFC 9126), signed with the
instance's device key. The authorize URL then carries only the client and a
single-use `request_uri` that lasts 90 seconds, so the redirect never comes
from the browser. meros.co checks the redirect:
- https only, exact, no public IP address;
- an instance holding an active license for the product may use local
  hosts and public DNS names;
- an instance not activated yet (signing in for `server.activate_login`)
  may use local-network hosts only: private IPv4, IPv6 ULA, `.local`,
  `.lan`, `.internal`, `.home.arpa` and single-label names.

Refusals include `invalid_redirect_uri`, `unauthorized_client`,
`bad_signature` and `rate_limited`. `"par": false` sends the parameters on
the authorize URL instead, for an issuer or client without pushed requests.

### `signin.browser.finish`

When the browser comes back, check the cookie against `state`, then pass
the full `callback_url` (or `code`, `state` and `iss` from it, plus `error`
when there is one). The helper checks:
- the state is waiting here (each finishes once);
- `iss` is the issuer (RFC 9207), required when the issuer says it sends it;
- the code exchanges with the stored verifier and redirect;
- the id_token, as above.

Returns:

```json
{"status": "signed_in", "session": "user-u1",
 "user": {"id": "u1", "name": "Pat", "email": "pat@example.com",
          "email_verified": true},
 "replaced_previous": false, "acr": "urn:meros:acr:pwd", "amr": ["pwd"]}
```

Refusals: the issuer's `error` (`access_denied` when the person canceled),
exit 4 `unknown_request` (not begun here, expired or already finished),
`issuer_mismatch`, `state_mismatch`, `invalid_grant` and `invalid_response`.
Offline, the sign-in keeps waiting, so the call can be retried.

### `signin.browser.loopback`

For desktop apps: one call that signs in through the browser.
1. It listens on `http://127.0.0.1:{free port}/callback`.
2. It opens the system browser at meros.co's sign-in page, unless
   `"open": false`.
3. It waits up to `timeout_s` seconds (default 300) for the browser to come
   back.
4. It finishes as `signin.browser.finish` does, and returns the same result.

The page to open is also written to stderr as `{"authorize_url": …}`, and
to `signin/loopback.json` while the call waits, for apps that show it
themselves. Input: optional `client`, `session`, `scopes`, `acr_values`,
`login_hint` and `prompt`. Exit 1 `timeout` when the browser doesn't come
back in time.

### `signin.password`

For consoles. Input: `email` and `password`, plus optional `client`,
`session` and `scopes`. The request is signed with the device key, and the
client must be allowed the password grant.

Pass the password in the stdin JSON only, never in arguments or the
environment. The helper sends it once and never stores or logs it.

Returns the same result as `signin.browser.finish`, or, when the account
has two-factor on:

```json
{"status": "two_factor", "challenge": "…", "methods": ["totp", "recovery"],
 "expires_at": 1792239000}
```

Refusals: `bad_credentials` (one message for an unknown email and a wrong
password), `email_not_verified`, `team_requires_two_factor`,
`account_locked` (status 423, after ten failures in 15 minutes),
`rate_limited`, `unauthorized_client` and `bad_signature`.

### `signin.password.two_factor`

Input: `challenge` and `code` (an authenticator code or a recovery code;
spaces are ignored). Returns the signed-in result. `bad_code` may be tried
again, up to five tries; `invalid_challenge` and exit 4 `unknown_request`
mean signing in again.

### Signing in with a code (consoles only)

The device authorization grant (RFC 8628) stays for consoles where typing
is hard, as the alternative to the password. The person approves a code on
another device.

### `signin.start`

Asks for a code. Returns:

```json
{"user_code": "WDJB-0001", "verification_uri": "https://…/link",
 "verification_uri_complete": "https://…/link?user_code=WDJB-0001",
 "interval": 5, "expires_at": 1792239000}
```

Show `user_code` and `verification_uri`, or `verification_uri_complete` as a
QR code.

Optional `acr_values`, such as `urn:meros:acr:mfa`, asks for a two-factor
sign-in: the step-up after a `mfa_required` refusal. It is kept with the
pending grant. When the poll completes on a session already signed in as
the same user, that session is upgraded in place: same handle, same user,
new tokens.

### `signin.poll`

Call it every `interval` seconds:

- `{"status": "pending", "interval": 5}`: wait and poll again. The interval
  goes up when the service says to slow down; use the new value. A poll that
  couldn't reach the service is pending too, until the code expires.
- `{"status": "signed_in", "user": {"id", "name", "email",
  "email_verified"}}`: done. The session is stored. When the grant asked for `acr_values`, they're echoed
  back as `acr_values`.
- Exit 1 with `access_denied` or `expired_token`: the sign-in is forgotten;
  start again.
- Exit 4 with `no_sign_in`: nothing was started.

### `signin.status`

`{"signed_in": false}` or `{"signed_in": true, "user": {...}}`, plus
`key_source` (`keychain`, `file` or `none`). Read-only.

### `signin.list`

`{"sessions": [{"session", "signed_in", "user"}]}`, every identity in the
state directory. Read-only.

### `signin.cancel`

Forgets the session's pending device grant.

### `signin.redeem.begin` and `signin.redeem.complete`

Signs a user in from a login token minted elsewhere (see
`signin.login_token`), as this session's client.

1. `signin.redeem.begin` returns `{request_id, code_challenge,
   code_challenge_method, nonce, expires_at}`. Pass the challenge and nonce
   to whoever mints the token. Up to 16 requests wait at once, each for five
   minutes.
2. `signin.redeem.complete` takes `request_id` and `login_token`, and
   returns `{user, replaced_previous}`.

The redeem uses the `urn:meros:params:oauth:grant-type:sso-ticket` grant
with the PKCE verifier and the configured scopes. The id_token must:
- be for this client;
- carry the request's nonce and a subject;
- be unexpired;
- come from the issuer;
- arrive with a refresh token.

If any check fails, the tokens are revoked and the call exits 1 with
`invalid_response`. A different user already signed in to the session is
revoked first, and `replaced_previous` is `true`. Other refusals: the
service's `invalid_grant` (the token was used, expired or for another
client), and exit 4 `unknown_request` (not begun here, or expired). Offline,
the request is kept, so the call can be retried.

A refused refresh (`invalid_grant`) ends the session: the identity is
forgotten rather than retried. Sign-out revokes with the session's client
id, without which Meros revokes nothing.

### `signin.token`

`{"access_token": "…"}` for calling other Meros APIs directly. The token is
reused until a minute before it runs out. `"force": true` refreshes it now,
after an API refused it.

### `signin.signout`

Revokes the session on the service and forgets it locally, even offline.
Returns `{revoked}`:
- `true` when the service revoked it;
- `false` when the service couldn't be reached, or there was no session. In
  that case the refresh token stays valid on the service until it idles
  out; sign out again online to revoke it.

It also clears the session's entries in `cache/`. When this session
registered the device (`device.register`), the device is unregistered first,
and the answer adds `device_registration: {unregistered, error?}`. If that
fails, the registration is kept so `device.unregister` can be run after
signing in again.

### `signin.login_token`

Mints a single-use login token for a connected service, so that service can
sign the same user in as its own client.

- Input: `audience` (the service), plus optional `code_challenge` (the
  service's S256 PKCE challenge), `nonce`, and `acr_values` (such as
  `urn:meros:acr:mfa` to require a two-factor sign-in).
- Returns `{login_token, token_type, expires_in, audience, client_id}`. The
  token lasts 120 seconds and is redeemed by `client_id`.
- Refusals include `invalid_target` and `mfa_required`.

## Server licenses

Perpetual, online-only activation for Server editions.

### `server.activate`

Input: `license_key`, optional `device_name`. Returns `{licence, token}`:

- `licence` is the verified statement's payload: `product`, `edition`,
  `account_id`, `account_name`, `license_id`, `seat_id`, `device_id`,
  `licence` (`perpetual`), `updates_until` (`YYYY-MM-DD`), `features`;
- `token` is the 30-day feature token as issued.

Codes include `unknown_license_key`, `license_key_disabled`,
`no_seats_available` (another instance holds the key; the message names it),
`device_id_in_use` and `bad_signature`.

### `server.activate_login`

Activates with the signed-in user's license. Sign the instance in with the
server client first (`signin.browser.begin` with `"client": "server"`, which
keeps it in session `server`) and pass `"session": "server"`. Input: optional `account_id` and `device_name`. Call it after every
sign-in on an activated instance too: a key no account owns is adopted into
the user's account. Codes include `no_licence` (the message has the buy
link), `device_id_in_use`, `forbidden`, `insufficient_scope` and
`unauthenticated`. Without a session it exits 4 with `no_sign_in`.

### `server.renew`

Renew at least daily while online. Optional `device_info` object is reported
with the renewal. Always exits 0 unless the input is wrong:

| `result` | Meaning | Do |
|---|---|---|
| `renewed` | A fresh statement and token, returned as `licence` and `token` | Nothing |
| `revoked` | The seat is gone (revoked, refunded, released or moved). Deactivated | Stop Server features; activation is allowed again |
| `suspended` | The key is suspended (`error` says why) | Keep running; show the message |
| `kept` | Anything else, offline included (`error` says what) | Keep running |

### `server.release`

Frees the seat so the license can move, and deactivates the instance.

### `server.status`

`{"active": false}`, or `{"active": true, "licence", "token"}` when the
stored statement verifies. With `build_date` (`YYYY-MM-DD`) it adds
`covers_build`: whether a build released that day may be installed under
the statement. Read-only, and it verifies on every call.

### `server.verify`

Verifies `statement` against `keys`, for `product` and the device (this
state directory's, or `device_id` and `device_pubkey` given). Returns
`{licence}`; exit 4 `verify_failed` otherwise. Read-only.

## Cloud-managed users

A Server instance owned by a team can take its users from Meros Cloud
instead of managing them locally. The instance asks as itself: the request is
a form signed with the device key, like a pushed sign-in, with no person's
token. The instance must be known to Meros (activated, or registered).

### `instance.members`

Input: `product`, `keys` (the product's statement keys). Returns:

```json
{"enabled": true, "reason": null, "account_id": "...", "account_name": "Crew",
 "roles": [{"name": "admin", "label": "Administrator"},
           {"name": "operator", "label": "Operator"},
           {"name": "viewer", "label": "Viewer"}],
 "default_role": "operator", "admin_role": "admin",
 "members": [{"sub": "...", "name": "Pat", "email": "pat@example.com",
              "team_role": "owner", "role": "admin"}],
 "version": "...", "issued_at": 1793470000, "expires_at": 1794074800,
 "expired": false, "unchanged": false, "cached": false}
```

- `enabled` false comes with no members: cloud users can't be used here
  now. `reason` says why: `personal_account`, or `not_entitled` (the team
  lacks the add-on).
- A member's `role` is one of the `roles` names, or null for no access.
  Accept a person only when their `sub` is a member with a role, and apply
  that role. By default owners and admins get `admin_role`, members
  `default_role`, and billing no access; team admins can change it per
  product.
- The answer comes with a statement signed with the product key, issued to
  this instance (its device id and key) and lasting seven days. It is
  verified before anything is reported and kept in `members.json`.
- The kept version is sent each time: when nothing changed, the answer is
  the same list with `unchanged: true` and a fresh statement.
- Call it at each sign-in and after reconnecting, never on a timer.
  `instance.channel` makes the call after each reconnect itself.
- Offline, the kept statement is reported with `cached: true`; with none
  kept, the call exits 2. Run sessions on it only while `expired` is false.
- Refusals: exit 1 `unknown_device` (403: not activated or registered),
  `bad_signature`, `invalid_request` (also an unknown product),
  `rate_limited`, `not_configured` (503); exit 4 `verify_failed` for a
  statement that doesn't verify.

### `instance.members.verify`

Verifies `statement`, or the kept one, offline, against `keys`, the product
and this instance: a statement issued to another instance doesn't verify.
Returns the same view (without `unchanged` and `cached`). Exit 4
`not_cached` with nothing kept, `verify_failed` for a statement that doesn't
verify. Read-only.

### `instance.channel`

Keeps the instance on its channel, so a role change reaches it at once
instead of at the next sign-in. It runs until the process ends, or for
`duration` seconds when given, and prints one JSON object per line as things
happen, then `{"ok": true, "event": "stopped"}`. Input: `product`, `keys`,
`duration?`, `relay?`.

It finds the socket in the issuer's discovery (`meros_instance_channel`),
connects (Pusher protocol 7), joins the instance's private channel with a
signed `channel-auth` call, and after every connect asks
`POST /v1/instance/members` with the kept version, since messages sent while
it was away aren't replayed. It reconnects on its own, backing off up to a
minute. The state directory is locked only while something is written, so
other calls run meanwhile.

**Through the venue's relay.** With `relay` `"auto"` (the default) it first
looks for a relay on the LAN (DNS-SD `_meros-relay._tcp`, up to 3 seconds).
When one is found it hands the relay the grant kept for it (making one, and
reporting `grant.made`, when there is none or it's within seven days of
expiring), connects to the relay's own socket, joins
`private-relay.{product}.{device_id}` with the relay's `channel-auth`, and
catches up through the relay, which passes the signed members call to
meros.co unchanged; the instance needs no way to meros.co of its own. The
relay forwards meros.co's messages unchanged and they're verified exactly as
direct ones. When no relay is found, or it refuses (an expired or revoked
grant is renewed once first), it reports `disconnected` and goes direct at
once, looking for the relay again after five minutes. `"off"` never looks;
`{"id", "host", "port", "path", "key"}` uses that relay without looking.
The relay's certificate isn't checked: only what's signed is trusted.

| `event` | Fields | Means |
|---|---|---|
| `connected` | `socket_id`, `channel`, `relay` | Joined the channel: direct (`relay` null), or through the relay with that device id |
| `grant.made` | As `instance.relay.grant` | A grant was made for the relay found, and kept |
| `relay.status` | `grant_id`, `status` | The relay's own, unsigned word: `joined` (a catch-up follows), `grant_expired` or `grant_revoked` (a new grant follows), `disconnected` (the relay lost meros.co and rejoins by itself) |
| `members` | The `instance.members` view, `via`, `unchanged`, `kept` | A verified statement: `via` is `catch_up`, `members.updated` (the members or roles changed) or `statement.renewed` (the same list, good for seven more days). It's kept in `members.json` unless a newer one is (`kept`) |
| `relay.revoked` | `grant_id`, `relay_device_id` | A relay grant was revoked; it's dropped from the kept grants. `relay_device_id` is null when the relay never used the grant |
| `ignored` | `type` | A verified message of a type this helper doesn't know |
| `refused` | `reason` | A message that didn't verify (signature, type, product or instance), dropped |
| `disconnected` | `error`, `retry_in` (seconds) | The connection ended or couldn't be made. `error.code` `not_configured` means the issuer has no channel yet; it tries again every five minutes |

Every message is the signed `instance_message` envelope: the product key's
signature, `typ`, `product`, and this instance's `device_id` are checked
before anything is reported. Bad input exits 3 before anything runs.

### `instance.channel_info`

The issuer's discovery entry `meros_instance_channel`: `{"available": true,
"channel": {url, auth_endpoint, relay_auth_endpoint,
relay_grant_revoke_endpoint, activity_timeout}}`, or `{"available": false}`
while the issuer has no channel. Needs only `issuer`. Read-only.

### `instance.relay_auth`

For a relay: has the issuer check the grants it holds. That joins the
instances' channels for one socket of its own, and says whose events it may
take. Input: `product` (the relay's), `socket_id?` (from its own socket's
`pusher:connection_established`; needed only to join channels, and left out
of the call when not given), `grants` (each grant body, exactly as the
instance gave it). Sends `POST /v1/instance/relay-auth`,
signed with this state directory's device key, the grants as `grants[0]`,
`grants[1]`, and so on, and returns the issuer's answer unchanged:

```json
{"grants": [{"grant_id": "...", "product": "...", "device_id": "...",
             "uses": ["channel", "events"],
             "channel": "private-instance....", "auth": "key:hmac",
             "statement": "...", "statement_expires_at": 1794074800},
            {"grant_id": "...", "error": "grant_expired",
             "error_description": "..."}]}
```

One entry per grant, in order. `channel` and `auth` come for a grant that
allows the channel, when `socket_id` was sent (without it, a grant that
allows only the channel is `socket_required`); `statement` and
`statement_expires_at` for one that allows events. Call it again with every grant after each
reconnect. Refusals of the whole call: exit 1 `not_a_relay` (403),
`unknown_device`, `bad_signature`, `invalid_request` (no grants, or more
than 200), `rate_limited`, `channel_unavailable`.

### `instance.relay.events_sign`

For a relay that takes instances' events: signs the answer that gives an
instance its events token, so the instance can tell it came from the relay
its grant names. Input: `for_product` and `for_device_id` (the instance's),
`grant_id`, `nonce` (from the instance's call), `cert_sha256` (lowercase hex
SHA-256 of the relay's own certificate, DER), `expires_at` (unix seconds),
`token_sha256` (lowercase hex SHA-256 of the token; the token itself is never
given here). Returns `{"sig": "..."}`: base64url Ed25519 with this state
directory's device key over

`meros-events-auth|1|{for_product}|{for_device_id}|{grant_id}|{nonce}|{cert_sha256}|{expires_at}|{token_sha256}`

A field holding a `|` is refused (exit 3, `bad_input`). Nothing is sent.

### `instance.message`

Verifies one channel message (`message`, the token from an event's `data`)
and acts on it as `instance.channel` would, for a message that arrived some
other way, such as through a relay. Returns the same line `instance.channel`
would print. Exit 4 `verify_failed` for a message that doesn't verify.

### Relay grants

An instance can let its venue's relay join its channel for it.
The grant is the instance's own signed form body, naming the relay by its
device id and lasting up to 30 days; it's handed to the relay unchanged, and
never sent to Meros by the instance.

- `instance.relay.grant`: input `relay_device_id`, `renew?`, `lifetime?`
  (seconds, at most 30 days). Returns the grant kept for that relay, or
  makes one when there is none, it's within seven days of expiring, or
  `renew` is true (do that at once when the relay reports `grant_expired` or
  `grant_revoked`):

  ```json
  {"grant_id": "...", "relay_device_id": "...", "issued_at": 1796300000,
   "expires_at": 1798892000, "renew_at": 1798287200, "due": false,
   "expired": false, "grant": "product=...&sig=...", "made": true}
  ```

  Give the relay `grant`, exactly as it is. Grants are kept in
  `relay-grants.json`, one per relay.
- `instance.relay.revoke`: input `grant_id`, or `relay_device_id` for the
  kept one. Meros refuses the grant from then on and tells the channel
  `relay.revoked`, so the relay leaves. Returns `{"revoked": true,
  grant_id, via}`: `via` is `direct`, or `relay` when meros.co couldn't be
  reached and the relay holding the grant (found on the LAN) passed the
  signed call on. Exit 1 `invalid_request` (403) for another instance's
  grant.
- `instance.relay.list`: the kept grants, as above, under `grants`.
  Read-only.

`instance.channel` makes and hands over the grant itself when it finds a
relay. `instance.message` verifies a message however it arrived.

## Device licenses

For apps that activate per device with a key or an account.

| Command | Input | Returns |
|---|---|---|
| `license.activate` | `license_key`, `device_name?` | `{entitlement, token}` (the verified token payload and the token) |
| `license.renew` | `device_info?` | `{renewed, entitlement?, token?}`. Quiet on failure: grace covers outages |
| `license.release` | | `{}` |
| `license.status` | | `{active: false}` or `{active: true, valid, in_grace, validity, entitlement, token}` (below). Read-only |
| `license.offline_request` | `license_key`, `device_name?` | `{blob}`, to paste into the offline activation page |
| `license.offline_import` | `blob` (the token from that page) | `{entitlement, token}`. An expired license, or one of a version the helper doesn't know, is refused with `token_rejected` |
| `license.manage_url` | | `{url}`, the license management page for this device |
| `license.claim` | `device_name?` | Claims a seat on the signed-in user's account: `{entitlement, token}` |
| `license.adopt` | `device_name?` | After sign-in: `{result}` `claimed`, `kept_current` or `not_licensed` |
| `license.seats` | | `{seats: [{seat_id, device_id, name, model, activated_at, last_seen_at, account_id, account_name, account_type, can_release}]}` |
| `license.release_seat` | `seat_id` | `{}` |

A license stays good for 14 days after its `exp`, so a missed renewal stops
nothing:

- `valid` is true until `exp`.
- `in_grace` is true for the 14 days after it. Keep the license's features
  on, and keep renewing.
- `validity` is the same in one word: `valid`, `grace` or `expired`.

When meros.co answers `unknown_device` to a license command, or to a support
command signed by the device, the stored license is dropped: it isn't one
the service knows.

## Meros Cloud

All need a session (exit 4 `no_sign_in` without one). `account_id` picks a
team account; omitted means the personal one.

| Command | Input | Returns |
|---|---|---|
| `cloud.accounts` | | `{accounts: [{id, name, team, role, is_default}]}` |
| `cloud.entitlements` | `product` | `{account_id, features, tier, expires_at, held, in_grace, lapsed, fetched_at, cached}` (below) |
| `cloud.inventory.get` | `product` | `{product, count, updated_at, devices}` |
| `cloud.inventory.put` | `product`, `devices` (the full set; each needs `id`) | `{product, count, updated_at}`. Devices left out are deleted; `[]` clears |
| `cloud.profile.get` | `namespace` | `{keys, updated}` |
| `cloud.profile.put` | `namespace`, `keys` (a null value deletes a key) | `{keys, updated}` |
| `cloud.profile.delete` | `namespace` | `{}` |
| `cloud.docs.list` | `product`, `collection` | `{docs: [{key, head_version, updated}]}` |
| `cloud.docs.get` | `product`, `collection`, `key`, `version?` | `{key, version, head_version, body, content_hash}` |
| `cloud.docs.put` | `product`, `collection`, `key`, `body`, `base_version?` | `{version, content_hash, unchanged}`. Exit 1 `version_conflict` with `head_version`, `head_content_hash` and `head_updated_at` (when the other copy was saved) when someone saved different content first; an identical copy is `unchanged: true` with the head's version, and nothing is written |
| `cloud.docs.delete` | `product`, `collection`, `key` | `{}` |
| `cloud.docs.versions` | `product`, `collection`, `key` | `{versions: [{version, created, size_bytes}]}` |
| `cloud.files.list` | `product`, `collection` | `{files: [{sha256, size, status, created, download_url}]}` |
| `cloud.files.put` | `product`, `collection`, `content_base64` or `path` | `{file}` |
| `cloud.files.get` | `product`, `collection`, `sha256`, `path?` | `{sha256, size, content_base64}`, or writes `path` |
| `cloud.files.delete` | `product`, `collection`, `sha256` | `{}` |

### Entitlements, grace and `held`

- `features` lists what the service says the account has.
- `expires_at` is the soonest expiry across the product's entitlements (null
  when none expires).
- Offline, the last answer comes back with `cached: true` and its
  `fetched_at`; with none cached, exit 2.
- A cached answer is honored for 30 days past `expires_at`: `in_grace` is
  true during those days, and after them `lapsed` is true.
- `held` is the honest answer to "does the account hold this now": the
  features, or nothing once lapsed. Gate features on `held`. Whether a
  missing feature actually withholds anything is the product's decision.

### Documents and `content_hash`

`content_hash` is the sha256 of the body's canonical JSON:
- object keys sorted recursively, array order kept;
- no whitespace;
- `/` and non-ASCII left unescaped.

It is the same value Meros computes, so two machines holding the same
document agree without asking. The version number decides conflicts; the
hash only tells an identical copy from a real one. Floating-point numbers
may render differently across languages, so keep them out of documents that
rely on this.

## Signed data packs

Packs need the product's `keys` and no session unless the pack is entitled.
They are verified on every call, from the cache too.

### `cloud.feed`

Input: `product`, `pack`, optional `version`. Returns:

```json
{"product": "…", "pack": "…", "version": 3, "kid": "…", "issued_at": "…",
 "payload": {…}, "from_cache": false, "fetched_at": 1792238400}
```

`payload` is read from the verified signed bytes. The latest version is
cached with its `ETag`:

- an unchanged pack costs a `304` and comes from the cache;
- offline, the cached copy is returned with `from_cache: true`.

An entitled pack answers exit 1 with `http_401` without a session, and
`not_entitled` without the entitlement. A pack that doesn't verify against
`keys` is exit 4 `verify_failed`.

With `"cache_only": true` no request is made at all, and no `issuer` is
needed: the cached latest copy is verified and returned, or the call exits 4
with `not_cached`. Use it where waiting on the network isn't acceptable, and
refresh with a normal call when it is.

### `cloud.feed_versions`

Input: `product`, `pack`. Returns the service's list of versions.

## Support

`via` picks how the app is known: `device` (default) signs with the device
key and needs an activated device license; `account` uses the signed-in user
(scope `support:write`).

| Command | Input | Returns |
|---|---|---|
| `support.create` | `subject`, `message`, `diagnostics?` | `{ticket}` |
| `support.list` | | `{tickets: [{id, subject, status, created_at, last_message_at}]}` |
| `support.thread` | `ticket_id` | `{ticket, messages: [{author, body, at}]}` (`author` is `you` or `support`) |
| `support.reply` | `ticket_id`, `message` | `{ticket}` |

`status` is `open` (waiting on support), `pending` (support answered) or
`closed`. Expect `rate_limited` and `too_many_open_tickets` refusals.

`via: device` needs the product's device base, which Meros serves only for
products with device licenses. A Server product has none: its instances
file tickets with `via: account`, as the signed-in user.

## Events

Meros Event Envelope v1, logged in `events/` and delivered to collectors.

### `events.configure`

Sends the app's events to a local hub, a server of the user's own on the LAN,
while there is one, and to the cloud otherwise. Call it once, when the user
chooses; it's kept in the state directory, and `events.send` and
`events.flush` follow it from then on. Without it they work as described
below, with no hub.

- Input: `hub`:
  - `"auto"` finds the hub on the LAN (DNS-SD `_meros-relay._tcp`, up to 3
    seconds, only when there is something to send and no hub is known);
  - `{"id", "host", "port"?, "path"?}` uses that hub without looking: `id`
    is the relay's device id, `port` defaults to 443 and `path` to
    `/relay/v1`;
  - `"off"` (or null) goes back to no hub.
- Returns `{hub}`. Without `hub` it changes nothing and returns the choice.
- Needs `product` and `keys`, the product's signing keys: a hub gets events
  only once it proves, with them, that it is in the same account.
- Choosing again, even the same hub, forgets the token and any wait, so the
  next delivery looks for the hub at once.

With a hub configured:

- Every batch goes to one place: the hub, or, while it is away (not found,
  not reached, `5xx`, refusing this instance or failing a check), the cloud.
  An away hub is left alone for five minutes, then tried again. `429` from
  the hub keeps the batch for it. The queue is the same either way, and
  events keep their ids and sequence numbers.
- The cloud is the call's `collectors`: at most one, by default the issuer
  with the session. `[]` means no cloud: events wait for the hub. One with
  `auth` `token` is refused (exit 3), as an endpoint with its own token never
  has a fallback; turn the hub off to use it. With nobody signed in, events
  still go to the hub, and those it doesn't take wait, with
  `delivery_error.code` `no_sign_in`.
- The helper starts afresh for each call, so what it knows of the hub is kept
  in `events-hub.json`, sealed like every other file when there is a key:
  the next call goes on with the same token, to the same certificate only,
  and with what is left of the five minutes. Give the same `state_dir`,
  `product` and `keys` in every call.
- `events.send` and `events.flush` also return `hub: {relay_device_id,
  away}`. `away` is null, or `{until, code, message, status}` while events
  go to the cloud: why, and until when (unix seconds).
- `events.relay` is refused (exit 3): a hub takes only this product's own
  events. So is configuring a hub while other products' events wait here.

### `events.send`

Input: `events`, an array of:

```json
{"type": "product.subject.verb", "severity": "info",
 "occurred_at": "2026-10-30T19:42:07.125Z",
 "subject": {"kind": "show", "id": "s1", "name": "Main"},
 "actor": {"kind": "user", "id": "u1"},
 "attrs": {"key": "value"}, "trace": "…"}
```

- Only `type` is required. `severity` is `debug`, `info` (default),
  `notice`, `warning`, `error` or `critical`.
- `occurred_at` (RFC 3339) stamps when it happened, for apps that batch
  events before calling. It defaults to the time of the call.
- The helper adds the id (a ULID, so a resent batch is recognized as
  duplicates), time, sequence and source.
- Limits follow the envelope: attributes over 16 KiB keep as many keys as
  fit, an event over 64 KiB is dropped (and reported in a
  `{product}.events.dropped` event), batches go 500 at a time, and at most
  10,000 events wait.
- It delivers at once unless `"flush": false`.
- Optional: `edition`, `site`, and `collectors`
  (`[{"url": …, "auth": "signin" | "token" | "none"}]`; default: the issuer
  with the session). `signin` sends the session's token. `token` sends the
  collector's own, given beside it as `"token": "…"` in every call: the
  helper never writes it to the state directory, a log or an error.

Returns `{instance, pending, delivered, accepted, duplicates, rejected,
failed, refused}`, plus `delivery_error: {code, message, status,
retry_after?}` when a collector didn't take the batch: `network` offline,
else its refusal.

- With no response, `401`, `408`, `429` or `5xx`, the batch stays in
  `events/outbox.json` and goes with the next `events.send` or
  `events.flush`, under the same ids. A collector that already took one
  counts it as a duplicate. Wait before trying again: `retry_after` seconds
  when it is there, else longer after each failure.
- Any other `4xx` (such as `insufficient_scope`) would refuse the batch
  again, so it is dropped: `refused` counts its events, and a
  `{product}.events.dropped` event reports them. Events queued behind it go
  with the next delivery.
- `wrong_product` (403) is one of those, and means a wrong setup: the token
  belongs to another product than the events. The helper also says so on
  stderr.

### `events.relay`

Forwards other products' events unchanged, for an app that collects events
locally and passes them on.

- Input: `events`, an array of complete Envelope v1 events (`envelope`, `id`,
  `occurred_at`, `seq`, `source`, `type`, `severity`, and the optional
  fields).
- They go on exactly as given: same id, time, sequence and source. A
  collector that already has one counts it as a duplicate.
- They wait in the outbox, retry and clear like the app's own events, but
  aren't written to its local log.
- An event that isn't Envelope v1, lacks `id`, `occurred_at` or `type`, or
  is over 64 KiB, is exit 3 (`bad_input`, naming its index).
- `account_id?` names the account the events are for: it goes as
  `X-Meros-Account` with every delivery of this call to a `signin`
  collector, and to no other. The service refuses the batch when the
  signed-in user can't use that account: `delivery_error.code` is
  `forbidden`, `account_inactive` or `unknown_account`. Like any batch
  refused for good, it isn't kept here, so the caller keeps its own copy.
- Same output as `events.send`; `"flush": false` queues without sending.

### `events.flush`

Delivers what's waiting. Same output.

### `events.clear`

Drops every event waiting in `events/outbox.json` without sending it. Use it
when the app's user turns event reporting off, so nothing queued earlier
leaves later. Returns `{cleared, pending: 0}`. Needs no `issuer` or
`product`. The local log is kept.

## Fake mode

With `"issuer": "fake:"`, every command runs against an in-memory copy of
the Meros services instead of the network. Its state lives in
`{state_dir}/fake.json` between calls, so a product can test against the
real binary without writing its own fake.

- The fake answers as `https://fake.meros.test`. Use the keys from
  `fake.keys` for `keys`.
- Calls at once take turns (a lock on `fake.lock` is held from loading the
  fake to saving it), so none loses another's changes.
- Delete `fake.json` to start over.

### Seeded data

| What | Value |
|---|---|
| The signed-in user | `sub` `u1`, name `Pat`, email `pat@example.com`, verified |
| Their personal account | `acct-personal` |
| The clock | 2026-10-17 12:00 UTC, moved with `fake.advance` |
| Browser sign-in | Pushed requests and `iss` on; `fake.authorize` answers the sign-in page, and `signin.browser.loopback` is approved at once |
| Password sign-in | Refused until `credentials` is set; `totp` turns on two-factor |
| Device sign-in | 10-minute codes, a 5-second interval; approve with `fake.approve_device` |
| Tokens | Access tokens last an hour; refresh tokens rotate and work once |
| Entitlement tokens and Server statements | Signed with the keys in `fake.keys`. Entitlement tokens carry real time (or the clock, once it is moved past the present), since devices refuse an expired one |
| Everything else | Empty: no license keys, features, packs or documents |

### Controls

| Command | Input | Does |
|---|---|---|
| `fake.keys` | | Returns `{server, entitlement}` key tables (kid → key) and the `issuer` |
| `fake.state` | | Returns the whole state, to check what arrived (`events`, `tickets`, `docs`, `seats`, `inventory`) |
| `fake.set` | `patch` | Sets state fields, e.g. `{"license_keys": ["KEY-1"], "server_keys": {"SRV-1": "acct-personal"}, "features": ["my-product.sync"], "free_seats": 2, "team": "acct-team"}`. An unknown field is refused |
| `fake.authorize` | `authorize_url`, `deny?` | Answers the sign-in page as the person would: returns `{callback_url}`, approved, or canceled with `"deny": true` |
| `fake.approve_device` / `fake.deny_device` | `user_code` | Decides a pending device sign-in |
| `fake.publish_pack` | `product`, `pack`, `payload`, `entitled?` | Publishes the next version of a pack |
| `fake.support_reply` | `ticket_id`, `message` | Support answers a ticket |
| `fake.advance` | `seconds` | Moves the clock, e.g. past a device code's expiry |
| `fake.members_updated` | `product`, `device_id`, `type?` | Sends the instance its current statement as `members.updated` (or `statement.renewed`) on its channel. Returns `{sent}`: false when no `instance.channel` is connected, and then the message is lost, as on Meros |
| `fake.instance_message` | `product`, `device_id`, `type`, `body?` | Sends any message type, signed, to the instance's channel. Returns `{sent}` |
| `fake.channel_drop` | | Closes every channel connection, as a dropped network does |
| `fake.relay_status` | `product`, `device_id`, `status` | The fake relay's own `relay.grant` event (`joined`, `grant_expired`, `grant_revoked`, `disconnected`) to an instance on its socket; the two refusals also drop the grant there. Returns `{sent}` |

Useful knobs for `fake.set`:

- licensing:
  - `license_keys` (device keys that activate);
  - `server_keys` (Server key → owning account);
  - `unowned_keys`;
  - `suspended_keys` and `revoked_keys`;
  - `free_seats`, `team`, `features`;
  - `entitlement_expires_at` (RFC 3339);
- sign-in:
  - `device_grant` (false hides the grant), `par`, `authorize_iss`;
  - `browser_user` (`[sub, name, email]`), `email_verified` (null leaves it
    out of the answers);
  - `credentials` (`[email, password]`), `totp` (the code that passes),
    `password_clients`, `password_refusal` (`[status, code]`);
  - `id_token_overrides` (claims laid over every id_token);
- cloud-managed users: `members_enabled` (with `team` set: a personal
  instance gets none), `member_roles`, `instance_members` (the version
  follows their content), `devices` (id → pubkey: the instance must be
  known), `channel` (false: no channel in discovery), `revoked_grants`,
  `relay_products` (the products allowed to call `relay-auth`),
  `relay_auth_refusal` (a code `relay-auth` refuses every grant with),
  `relay_advertised` (a relay device id: a relay on the LAN at
  `relay.fake.test`, which `instance.channel` finds), `relay_up` (false: the
  relay answers `relay_unavailable`), `relay_takes_events` (the relay is also
  a local hub for events), `meros_unreachable` (every call but
  the relay's fails as offline);
  - `sso_audiences`, `sso_sub`;
- device registration: `registered_devices` (id → `[pubkey, account]`),
  `devices_scope` (false refuses with `insufficient_scope`);
- refusals: `support_rate_limited`, `open_ticket_cap`, `unknown_products`,
  `event_refusals` (the event collector's next answers, each `[status, code,
  retry_after]`), `event_account_refusal` (a code events naming an account
  are refused with);
- limits: `event_batch_cap`, `file_cap` and `file_quota`.

## Testing

The helper's tests run every command against `FakeMeros` (`cargo test
--features cli,fake --test cli`). There is no built-in host: without
`issuer`, every service command refuses before sending anything, and a test
checks that no host is written into the helper. Point manual runs at a
staging issuer, never production.
