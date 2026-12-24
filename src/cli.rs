//! The `meros-client` command-line helper (feature `cli`): every client in
//! this crate behind one JSON-in, JSON-out command, for apps not written in
//! Rust. See `docs/cli.md` for the commands and their output.
//!
//! Each call reads one JSON object (the command's input) and writes one JSON
//! object: `{"ok": true, ...}` or `{"ok": false, "error": {...}}`, with the
//! exit code in [`exit`]. Everything kept between calls (the device key, the
//! sign-in session, the license statement and token, undelivered events)
//! lives in the caller's state directory, which only the calling user can
//! read. A call holds a lock on that directory, so concurrent calls run one
//! after another and a rotating refresh token is never used twice.
//!
//! Several identities can be signed in at once, each under a `session`
//! handle the caller picks (its own client id, scopes and rotating refresh
//! token), and with `key_file` every stored secret is sealed with a key kept
//! outside the state directory.
//!
//! The [`READ_ONLY`] commands change nothing: they create no directory, key
//! or lock file and take only a shared lock, so a privileged process can ask
//! about another user's state directory without leaving files there. They
//! verify what is stored on every call and trust no cached answer.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use meros_entitlement::{Item, ServerStatement, Storage, Store, StoredDevice, Validity};
use serde_json::{Map, Value, json};

pub use crate::cloud::ENTITLEMENT_GRACE_SECS;
use crate::cloud::{EntitlementAnswer, EntitlementCache};
use crate::device::EntitlementDevice;
use crate::events::{Actor, Collector, Emitter, EmitterConfig, Envelope, Event, Severity, Subject};
use crate::http::{BoxFuture, parse_rfc3339, unix_now};
use crate::hub::{HubOptions, LocalHub};
use crate::{
    AccessTokenSource, AccountSupportApi, AuthConfig, BrowserSignInOptions, DeviceIdentity,
    DeviceSignIn, DeviceSigner, Error, FeedResponse, LicenseClient, LicenseConfig, LicenseDevice,
    MerosAuth, MerosCloud, MerosFeeds, MerosUser, NewSession, PasswordStep, ServerConfig,
    ServerDevice, ServerLicenseClient, ServerRenewal, SignInClaim, StaticToken, SupportApi,
    SupportThread, SupportTicket, TokenStore, Transport, verify_licence, verify_pack_for,
};

/// Exit codes.
pub mod exit {
    /// Done; the output has `"ok": true`.
    pub const OK: i32 = 0;
    /// The service refused: `error.code` is its code, unchanged.
    pub const REFUSED: i32 = 1;
    /// No connection to the service.
    pub const OFFLINE: i32 = 2;
    /// The command or its input is wrong (`unknown_command`, `bad_input`).
    pub const USAGE: i32 = 3;
    /// The state directory or a stored statement or token is unusable
    /// (`state_error`, `verify_failed`, `no_device_identity`,
    /// `token_rejected`, `not_activated`, `no_sign_in`).
    pub const LOCAL: i32 = 4;
}

/// What a call produced: the JSON to print and the process exit code.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub exit: i32,
    pub output: Value,
}

/// Every command, for `meros-client commands`.
pub const COMMANDS: &[&str] = &[
    "device.identity",
    "device.register",
    "device.unregister",
    "instance.members",
    "instance.members.verify",
    "instance.channel",
    "instance.channel_info",
    "instance.message",
    "instance.relay.grant",
    "instance.relay.revoke",
    "instance.relay.list",
    "instance.relay_auth",
    "instance.relay.events_sign",
    "signin.start",
    "signin.poll",
    "signin.status",
    "signin.token",
    "signin.signout",
    "signin.list",
    "signin.cancel",
    "signin.redeem.begin",
    "signin.redeem.complete",
    "signin.login_token",
    "signin.browser.begin",
    "signin.browser.finish",
    "signin.browser.loopback",
    "signin.password",
    "signin.password.two_factor",
    "server.activate",
    "server.activate_login",
    "server.renew",
    "server.release",
    "server.status",
    "server.verify",
    "license.activate",
    "license.renew",
    "license.release",
    "license.status",
    "license.offline_request",
    "license.offline_import",
    "license.manage_url",
    "license.claim",
    "license.adopt",
    "license.seats",
    "license.release_seat",
    "cloud.accounts",
    "cloud.entitlements",
    "cloud.feed",
    "cloud.feed_versions",
    "cloud.inventory.get",
    "cloud.inventory.put",
    "cloud.profile.get",
    "cloud.profile.put",
    "cloud.profile.delete",
    "cloud.docs.list",
    "cloud.docs.get",
    "cloud.docs.put",
    "cloud.docs.delete",
    "cloud.docs.versions",
    "cloud.files.list",
    "cloud.files.put",
    "cloud.files.get",
    "cloud.files.delete",
    "support.create",
    "support.list",
    "support.thread",
    "support.reply",
    "events.configure",
    "events.send",
    "events.relay",
    "events.flush",
    "events.clear",
    "fake.keys",
    "fake.state",
    "fake.set",
    "fake.authorize",
    "fake.approve_device",
    "fake.deny_device",
    "fake.publish_pack",
    "fake.support_reply",
    "fake.advance",
    "fake.instance_message",
    "fake.members_updated",
    "fake.channel_drop",
    "fake.relay_status",
];

/// Commands that run until stopped and report as they go: one JSON object
/// per line (see [`run_stream`]).
pub const STREAMING: &[&str] = &["instance.channel"];

/// Commands that only read the state directory.
pub const READ_ONLY: &[&str] = &[
    "server.status",
    "server.verify",
    "license.status",
    "signin.status",
    "signin.list",
    "instance.members.verify",
    "instance.channel_info",
    "instance.relay.list",
];

const LOCAL_CODES: &[&str] = &[
    "unknown_request",
    "not_cached",
    "state_error",
    "verify_failed",
    "no_device_identity",
    "token_rejected",
    "not_activated",
    "no_sign_in",
    "signed_out",
];

/// Runs one command against `transport`. A [`STREAMING`] command's lines
/// come back together in `events`.
pub async fn run(command: &str, input: Value, transport: Arc<dyn Transport>) -> Outcome {
    if STREAMING.contains(&command) {
        let mut events = Vec::new();
        let mut outcome = run_stream(command, input, transport, &mut |v| events.push(v)).await;
        if outcome.exit == exit::OK {
            outcome.output["events"] = Value::Array(events);
        }
        return outcome;
    }
    let Value::Object(input) = input else {
        return failure(bad_input("The input must be a JSON object."));
    };
    if !COMMANDS.contains(&command) {
        return failure(Error::new(
            None,
            "unknown_command",
            format!("Unknown command: {command}. Run `meros-client commands` for the list."),
        ));
    }
    let mut input = input;
    let fake = match fake_mode(&mut input) {
        Ok(f) => f,
        Err(e) => return failure(e),
    };
    if command.starts_with("fake.") {
        let Some((fake, path, _)) = &fake else {
            return failure(bad_input("fake.* commands need `\"issuer\": \"fake:\"`."));
        };
        let result = fake_command(command, &input, fake);
        if let Err(e) = save_fake(fake, path) {
            return failure(e);
        }
        return match result {
            Ok(v) => success(v),
            Err(e) => failure(e),
        };
    }
    let transport: Arc<dyn Transport> = match &fake {
        Some((f, ..)) => f.clone(),
        None => transport,
    };
    let fake_service = fake.as_ref().map(|(f, ..)| f.clone());
    let ctx = match Ctx::open(input, transport, fake_service, READ_ONLY.contains(&command)) {
        Ok(c) => c,
        Err(e) => return failure(e),
    };
    let result = ctx.dispatch(command).await;
    drop(ctx);
    if let Some((f, path, _)) = &fake
        && let Err(e) = save_fake(f, path)
    {
        return failure(e);
    }
    match result {
        Ok(v) => success(v),
        Err(e) => failure(e),
    }
}

fn success(v: Value) -> Outcome {
    match v {
        Value::Object(mut out) => {
            out.insert("ok".into(), json!(true));
            Outcome {
                exit: exit::OK,
                output: Value::Object(out),
            }
        }
        other => Outcome {
            exit: exit::OK,
            output: json!({"ok": true, "result": other}),
        },
    }
}

// ───────────────────────────── Fake mode ─────────────────────────────

/// The issuer that selects fake mode, and the origin the fake answers as.
pub const FAKE_ISSUER: &str = "fake:";
const FAKE_ORIGIN: &str = "https://fake.meros.test";

/// The fake service, where it is kept, and the lock held until it's saved.
type FakeService = (Arc<crate::fake::FakeMeros>, PathBuf, File);

/// With `"issuer": "fake:"`, the service is a [`FakeMeros`] kept in
/// `{state_dir}/fake.json`, so products can test the real binary with no
/// network. Its issuer becomes [`FAKE_ORIGIN`]. The lock on `fake.lock` is
/// held from the load to the save, so calls at once take turns rather than
/// lose each other's changes.
fn fake_mode(input: &mut Map<String, Value>) -> Result<Option<FakeService>, Error> {
    if input.get("issuer").and_then(|v| v.as_str()) != Some(FAKE_ISSUER) {
        return Ok(None);
    }
    let dir = input
        .get("state_dir")
        .and_then(|v| v.as_str())
        .filter(|d| !d.is_empty())
        .ok_or_else(|| bad_input("Fake mode keeps its service in `state_dir`; give one."))?;
    create_private_dir(Path::new(dir)).map_err(state_error)?;
    // Its own lock file: the state directory's `lock` is taken again by the
    // command itself.
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(Path::new(dir).join("fake.lock"))
        .map_err(state_error)?;
    lock.lock().map_err(state_error)?;
    let path = Path::new(dir).join("fake.json");
    let state = match fs::read(&path) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map_err(|e| state_error(format!("fake.json: {e}")))?
        }
        Err(_) => {
            // Seeded for the helper: real signed tokens, so they verify
            // against `fake.keys`.
            let mut s = crate::fake::FakeState::default();
            s.signed_tokens = true;
            s
        }
    };
    input.insert("issuer".into(), json!(FAKE_ORIGIN));
    Ok(Some((
        crate::fake::FakeMeros::with_state(state),
        path,
        lock,
    )))
}

fn save_fake(fake: &crate::fake::FakeMeros, path: &Path) -> Result<(), Error> {
    let bytes = serde_json::to_vec_pretty(&*fake.state()).map_err(state_error)?;
    write_private(path, &bytes).map_err(state_error)
}

/// The fake's controls, for tests driving the binary.
fn fake_command(
    command: &str,
    input: &Map<String, Value>,
    fake: &crate::fake::FakeMeros,
) -> Result<Value, Error> {
    let text = |k: &str| {
        input
            .get(k)
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| bad_input(format!("Missing input field `{k}`.")))
    };
    let table = |keys: Vec<(&str, String)>| -> Value {
        keys.into_iter()
            .map(|(k, v)| (k.to_string(), json!(v)))
            .collect::<Map<_, _>>()
            .into()
    };
    match command {
        "fake.keys" => Ok(json!({
            "server": table(crate::fake::server_keys()),
            "entitlement": table(crate::fake::entitlement_keys()),
            "issuer": FAKE_ORIGIN,
        })),
        "fake.state" => {
            Ok(json!({"state": serde_json::to_value(&*fake.state()).map_err(state_error)?}))
        }
        "fake.set" => {
            let Some(Value::Object(patch)) = input.get("patch") else {
                return Err(bad_input("`patch` must be an object of state fields."));
            };
            let mut st = fake.state();
            let mut current = serde_json::to_value(&*st).map_err(state_error)?;
            for (k, v) in patch {
                if current.get(k).is_none() {
                    return Err(bad_input(format!("The fake has no field `{k}`.")));
                }
                current[k] = v.clone();
            }
            let mint = st.mint.take();
            let requests = std::mem::take(&mut st.requests);
            *st = serde_json::from_value(current)
                .map_err(|e| bad_input(format!("The patch doesn't fit the fake: {e}")))?;
            st.mint = mint;
            st.requests = requests;
            Ok(json!({}))
        }
        "fake.authorize" => {
            let approved = input.get("deny").and_then(|v| v.as_bool()) != Some(true);
            let callback = fake
                .authorize(&text("authorize_url")?, approved)
                .map_err(|e| bad_input(format!("The fake can't answer that: {e}.")))?;
            Ok(json!({"callback_url": callback}))
        }
        "fake.approve_device" | "fake.deny_device" => {
            let code = text("user_code")?;
            if !fake
                .state()
                .device_sign_ins
                .values()
                .any(|d| d.user_code == code)
            {
                return Err(bad_input(format!("No device sign-in shows {code}.")));
            }
            if command == "fake.approve_device" {
                fake.approve_device(&code);
            } else {
                fake.deny_device(&code);
            }
            Ok(json!({}))
        }
        "fake.publish_pack" => {
            let entitled = input.get("entitled").and_then(|v| v.as_bool()) == Some(true);
            fake.publish_pack(
                &text("product")?,
                &text("pack")?,
                input.get("payload").cloned().unwrap_or(json!({})),
                entitled,
            );
            Ok(json!({}))
        }
        "fake.support_reply" => {
            fake.support_replies(&text("ticket_id")?, &text("message")?);
            Ok(json!({}))
        }
        "fake.instance_message" => {
            let body = input.get("body").cloned().unwrap_or(json!({}));
            let sent = fake.push_instance_message(
                &text("product")?,
                &text("device_id")?,
                &text("type")?,
                body,
            );
            Ok(json!({"sent": sent}))
        }
        "fake.members_updated" => {
            let kind = input
                .get("type")
                .and_then(|v| v.as_str())
                .unwrap_or("members.updated")
                .to_string();
            let sent = fake.push_members(&text("product")?, &text("device_id")?, &kind);
            Ok(json!({"sent": sent}))
        }
        "fake.relay_status" => {
            let sent = fake.state().send_relay_status(
                &text("product")?,
                &text("device_id")?,
                &text("status")?,
            );
            Ok(json!({"sent": sent}))
        }
        "fake.channel_drop" => {
            fake.drop_channel_sockets();
            Ok(json!({}))
        }
        "fake.advance" => {
            let secs = input
                .get("seconds")
                .and_then(|v| v.as_i64())
                .ok_or_else(|| bad_input("`seconds` must be an integer."))?;
            fake.state().clock += secs;
            Ok(json!({"clock": fake.state().clock}))
        }
        _ => unreachable!("checked against COMMANDS"),
    }
}

fn failure(e: Error) -> Outcome {
    let exit = if e.code == "network" {
        exit::OFFLINE
    } else if e.code == "unknown_command" || e.code == "bad_input" {
        exit::USAGE
    } else if LOCAL_CODES.contains(&e.code.as_str()) {
        exit::LOCAL
    } else {
        exit::REFUSED
    };
    let mut error = json!({"code": e.code, "message": e.message});
    if let Some(s) = e.status {
        error["status"] = json!(s);
    }
    if let Some(r) = e.retry_after {
        error["retry_after"] = json!(r);
    }
    if let Some(v) = e.head_version {
        error["head_version"] = json!(v);
    }
    if let Some(h) = &e.head {
        if let Some(c) = &h.content_hash {
            error["head_content_hash"] = json!(c);
        }
        if let Some(t) = &h.updated_at {
            error["head_updated_at"] = json!(t);
        }
    }
    Outcome {
        exit,
        output: json!({"ok": false, "error": error}),
    }
}

fn bad_input(message: impl Into<String>) -> Error {
    Error::new(None, "bad_input", message)
}

fn state_error(e: impl std::fmt::Display) -> Error {
    Error::new(None, "state_error", format!("State directory: {e}"))
}

// ───────────────────────────── State directory ─────────────────────────────

/// The caller's state directory, locked for the call.
struct State {
    dir: PathBuf,
    read_only: bool,
    /// Seals every file written, when the caller gives a key source.
    key: Option<chacha20poly1305::Key>,
    /// Where the key came from: `keychain`, `file` or `none`.
    key_source: &'static str,
    _lock: Option<File>,
}

/// Where the sealing key lives.
enum KeySource {
    /// No key: files are protected by their permissions only.
    None,
    /// `key_file`.
    File(String),
    /// The OS keychain (Windows Credential Manager, the macOS Keychain, the
    /// Secret Service on Linux), under `service` and `account`; `fallback`
    /// is the key file used when this machine has no keychain.
    Keychain {
        service: String,
        account: String,
        fallback: String,
    },
}

impl KeySource {
    /// From `key_source`, `keychain_service`, `keychain_account` and
    /// `key_file`.
    fn from_input(input: &Map<String, Value>, dir: &str) -> Result<KeySource, Error> {
        let text = |k: &str| {
            input
                .get(k)
                .and_then(|v| v.as_str())
                .filter(|v| !v.is_empty())
                .map(str::to_string)
        };
        let key_file = text("key_file");
        match text("key_source").as_deref() {
            None | Some("file") => Ok(match key_file {
                Some(f) => KeySource::File(f),
                None if text("key_source").is_some() => {
                    return Err(bad_input("`key_source: \"file\"` needs `key_file`."));
                }
                None => KeySource::None,
            }),
            Some("keychain") => {
                let dir = Path::new(dir);
                let canonical = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
                let account = text("keychain_account").unwrap_or_else(|| {
                    let hash = <sha2::Sha256 as sha2::Digest>::digest(
                        canonical.to_string_lossy().as_bytes(),
                    );
                    format!("state-{}", hex(&hash[..8]))
                });
                // Beside the state directory, never inside it.
                let fallback = key_file.unwrap_or_else(|| {
                    let mut name = dir.file_name().unwrap_or_default().to_os_string();
                    name.push(".key");
                    dir.with_file_name(name).to_string_lossy().to_string()
                });
                Ok(KeySource::Keychain {
                    service: text("keychain_service").unwrap_or_else(|| "meros-client".into()),
                    account,
                    fallback,
                })
            }
            Some(other) => Err(bad_input(format!(
                "`key_source` is `keychain` or `file`, not `{other}`."
            ))),
        }
    }
}

/// Which key source a state directory was set up with, kept in
/// `key-source.json` (nothing secret), so a keychain that's unavailable
/// later is an error rather than a reason to start over with a new key.
const KEY_SOURCE_FILE: &str = "key-source.json";

fn parse_key(text: &str) -> Option<chacha20poly1305::Key> {
    let text = text.trim();
    if text.len() != 64 {
        return None;
    }
    let bytes: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok())
        .collect::<Option<_>>()?;
    Some(*chacha20poly1305::Key::from_slice(&bytes))
}

/// The key in `key_file`: 32 random bytes as hex, made on first use.
fn load_key(path: &str, dir: &Path, create: bool) -> Result<chacha20poly1305::Key, Error> {
    let path = PathBuf::from(path);
    let within = |p: &Path| {
        let canon = |q: &Path| q.canonicalize().unwrap_or_else(|_| q.to_path_buf());
        p.parent()
            .is_some_and(|parent| canon(parent).starts_with(canon(dir)))
    };
    if within(&path) {
        return Err(bad_input(
            "Keep `key_file` outside the state directory, or it protects nothing.",
        ));
    }
    match fs::read_to_string(&path) {
        Ok(text) => parse_key(&text).ok_or_else(|| state_error("key_file is not 64 hex digits")),
        Err(_) if create => {
            let bytes: [u8; 32] = rand::random();
            write_private(&path, hex(&bytes).as_bytes()).map_err(state_error)?;
            Ok(*chacha20poly1305::Key::from_slice(&bytes))
        }
        Err(e) => Err(state_error(format!("key_file: {e}"))),
    }
}

/// What the keychain answered.
enum Keychain {
    Key(chacha20poly1305::Key),
    /// It works but holds no key for this state directory.
    Empty,
    /// This machine has no usable keychain (no Secret Service on a headless
    /// Linux box, say), or it is turned off with `MEROS_CLIENT_KEYCHAIN=off`.
    Unavailable(String),
}

/// The key in the OS keychain, made on first use when `create`.
#[cfg(feature = "keychain")]
fn keychain_key(service: &str, account: &str, create: bool) -> Result<Keychain, Error> {
    use keyring::Error as K;
    if std::env::var("MEROS_CLIENT_KEYCHAIN").is_ok_and(|v| v == "off") {
        return Ok(Keychain::Unavailable(
            "turned off by MEROS_CLIENT_KEYCHAIN".into(),
        ));
    }
    let unavailable = |e: &K| {
        matches!(
            e,
            K::NoDefaultStore | K::PlatformFailure(_) | K::NoStorageAccess(_)
        )
    };
    let entry = match keyring::Entry::new(service, account) {
        Ok(e) => e,
        Err(e) if unavailable(&e) => return Ok(Keychain::Unavailable(e.to_string())),
        Err(e) => return Err(state_error(format!("keychain: {e}"))),
    };
    match entry.get_password() {
        Ok(text) => parse_key(&text)
            .map(Keychain::Key)
            .ok_or_else(|| state_error("the keychain entry is not 64 hex digits")),
        Err(K::NoEntry) if create => {
            let bytes: [u8; 32] = rand::random();
            match entry.set_password(&hex(&bytes)) {
                Ok(()) => Ok(Keychain::Key(*chacha20poly1305::Key::from_slice(&bytes))),
                Err(e) if unavailable(&e) => Ok(Keychain::Unavailable(e.to_string())),
                Err(e) => Err(state_error(format!("keychain: {e}"))),
            }
        }
        Err(K::NoEntry) => Ok(Keychain::Empty),
        Err(e) if unavailable(&e) => Ok(Keychain::Unavailable(e.to_string())),
        Err(e) => Err(state_error(format!("keychain: {e}"))),
    }
}

#[cfg(not(feature = "keychain"))]
fn keychain_key(_service: &str, _account: &str, _create: bool) -> Result<Keychain, Error> {
    Ok(Keychain::Unavailable(
        "built without the `keychain` feature".into(),
    ))
}

impl State {
    fn open(dir: &str, source: &KeySource) -> Result<State, Error> {
        let dir = PathBuf::from(dir);
        create_private_dir(&dir).map_err(state_error)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("lock"))
            .map_err(state_error)?;
        lock.lock().map_err(state_error)?;
        // Under the lock, so two first calls don't make two keys.
        let (key, key_source) = load_source(&dir, source, true)?;
        Ok(State {
            dir,
            read_only: false,
            key,
            key_source,
            _lock: Some(lock),
        })
    }

    /// Opens without creating anything: a shared lock when a writer has
    /// made the lock file, so a read never sees a half-finished call.
    fn open_read_only(dir: &str, source: &KeySource) -> Result<State, Error> {
        let dir = PathBuf::from(dir);
        let lock = match File::open(dir.join("lock")) {
            Ok(f) => {
                f.lock_shared().map_err(state_error)?;
                Some(f)
            }
            Err(_) => None,
        };
        let (key, key_source) = load_source(&dir, source, false)?;
        Ok(State {
            dir,
            read_only: true,
            key,
            key_source,
            _lock: lock,
        })
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// A stored JSON file, unsealed if it was sealed. A sealed file without
    /// the right key reads as missing.
    fn read_json(&self, name: &str) -> Option<Value> {
        let bytes = fs::read(self.path(name)).ok()?;
        let value: Value = serde_json::from_slice(&bytes).ok()?;
        if value.get("sealed").is_none() {
            return Some(value);
        }
        use chacha20poly1305::aead::{Aead, KeyInit};
        let key = self.key.as_ref()?;
        let nonce = URL_SAFE_NO_PAD.decode(value["nonce"].as_str()?).ok()?;
        let data = URL_SAFE_NO_PAD.decode(value["data"].as_str()?).ok()?;
        if nonce.len() != 12 {
            return None;
        }
        let plain = chacha20poly1305::ChaCha20Poly1305::new(key)
            .decrypt(chacha20poly1305::Nonce::from_slice(&nonce), data.as_slice())
            .ok()?;
        serde_json::from_slice(&plain).ok()
    }

    /// Like [`read_json`](Self::read_json), but a file that exists and
    /// can't be read (sealed without the right key, damaged) is an error
    /// rather than missing, so it is never replaced by a fresh one.
    fn read_json_strict(&self, name: &str) -> Result<Option<Value>, Error> {
        if !self.path(name).exists() {
            return Ok(None);
        }
        self.read_json(name).map(Some).ok_or_else(|| {
            state_error(format!(
                "{name} can't be read: it is sealed with another key_file, or damaged"
            ))
        })
    }

    fn write_json(&self, name: &str, value: &Value) -> Result<(), Error> {
        if self.read_only {
            return Err(state_error("this command only reads the state directory"));
        }
        let bytes = serde_json::to_vec_pretty(value).map_err(state_error)?;
        let bytes = match &self.key {
            None => bytes,
            Some(key) => {
                use chacha20poly1305::aead::{Aead, KeyInit};
                let nonce: [u8; 12] = rand::random();
                let data = chacha20poly1305::ChaCha20Poly1305::new(key)
                    .encrypt(
                        chacha20poly1305::Nonce::from_slice(&nonce),
                        bytes.as_slice(),
                    )
                    .map_err(|_| state_error("sealing failed"))?;
                serde_json::to_vec(&json!({
                    "sealed": 1,
                    "nonce": URL_SAFE_NO_PAD.encode(nonce),
                    "data": URL_SAFE_NO_PAD.encode(data),
                }))
                .map_err(state_error)?
            }
        };
        write_private(&self.path(name), &bytes).map_err(state_error)
    }

    fn remove(&self, name: &str) {
        if !self.read_only {
            let _ = fs::remove_file(self.path(name));
        }
    }
}

/// The sealing key from `source`, and which source gave it (`keychain`,
/// `file` or `none`). With the keychain, the first call that writes records
/// the choice in [`KEY_SOURCE_FILE`]: the keychain when it answered, else
/// the fallback file. A state directory set up on the keychain never falls
/// back later.
fn load_source(
    dir: &Path,
    source: &KeySource,
    create: bool,
) -> Result<(Option<chacha20poly1305::Key>, &'static str), Error> {
    let from_file = |path: &str| -> Result<Option<chacha20poly1305::Key>, Error> {
        // Read-only and no key file yet: nothing was ever sealed with it.
        if !create && !Path::new(path).exists() {
            return Ok(None);
        }
        load_key(path, dir, create).map(Some)
    };
    let (service, account, fallback) = match source {
        KeySource::None => return Ok((None, "none")),
        KeySource::File(path) => return Ok((from_file(path)?, "file")),
        KeySource::Keychain {
            service,
            account,
            fallback,
        } => (service, account, fallback),
    };
    let marker: Option<Value> = fs::read(dir.join(KEY_SOURCE_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let set_up = marker
        .as_ref()
        .and_then(|m| m["source"].as_str().map(str::to_string));
    let mark = |v: Value| -> Result<(), Error> {
        if create && set_up.is_none() {
            write_private(&dir.join(KEY_SOURCE_FILE), v.to_string().as_bytes())
                .map_err(state_error)?;
        }
        Ok(())
    };
    if set_up.as_deref() == Some("file") {
        let path = marker
            .as_ref()
            .and_then(|m| m["key_file"].as_str())
            .unwrap_or(fallback);
        return Ok((from_file(path)?, "file"));
    }
    match keychain_key(service, account, create)? {
        Keychain::Key(k) => {
            mark(json!({"source": "keychain", "service": service, "account": account}))?;
            Ok((Some(k), "keychain"))
        }
        Keychain::Empty => Ok((None, "keychain")),
        Keychain::Unavailable(why) if set_up.as_deref() == Some("keychain") => Err(state_error(
            format!("this state's key is in the OS keychain, which isn't available: {why}"),
        )),
        Keychain::Unavailable(why) => {
            let key = from_file(fallback)?;
            if key.is_some() {
                mark(json!({"source": "file", "key_file": fallback, "keychain_unavailable": why}))?;
            }
            Ok((key, "file"))
        }
    }
}

fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    {
        // Elsewhere the directory inherits the caller's profile ACLs.
        fs::create_dir_all(dir)
    }
}

/// Writes `bytes` to `path` readable by the owner only, replacing it
/// atomically.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut options = OpenOptions::new();
        options.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)
}

/// One identity's session in `sessions/{handle}.json`.
struct FileTokenStore {
    state: Arc<State>,
    name: String,
    values: Mutex<HashMap<String, String>>,
}

impl FileTokenStore {
    fn open(state: Arc<State>, name: String) -> Result<FileTokenStore, Error> {
        let values = state
            .read_json_strict(&name)?
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        Ok(FileTokenStore {
            state,
            name,
            values: Mutex::new(values),
        })
    }
}

impl TokenStore for FileTokenStore {
    fn read(&self, key: &str) -> BoxFuture<'_, Option<String>> {
        let v = self.values.lock().unwrap().get(key).cloned();
        Box::pin(async move { v })
    }

    fn write(&self, key: &str, value: Option<String>) -> BoxFuture<'_, ()> {
        let mut values = self.values.lock().unwrap();
        match value {
            Some(v) => values.insert(key.to_string(), v),
            None => values.remove(key),
        };
        if !self.state.read_only
            && let Ok(v) = serde_json::to_value(&*values)
        {
            let _ = self.state.write_json(&self.name, &v);
        }
        Box::pin(async {})
    }
}

// ───────────────────────────── Device ─────────────────────────────

/// The state directory as an entitlement [`Store`]'s storage: `device.json`,
/// `license.json` and `server.json`, sealed like every other file.
struct DeviceStorage(Arc<State>);

impl DeviceStorage {
    fn write(&self, name: &str, value: &Value) -> Result<(), String> {
        self.0.write_json(name, value).map_err(|e| e.message)
    }
}

impl Storage for DeviceStorage {
    fn device(&self) -> Result<StoredDevice, String> {
        let Some(d) = self
            .0
            .read_json_strict("device.json")
            .map_err(|e| e.message)?
        else {
            return Ok(StoredDevice::default());
        };
        let seed: [u8; 32] = d["seed"]
            .as_str()
            .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| state_error("device.json has no usable key").message)?;
        let id = d["id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| state_error("device.json has no device id").message)?;
        Ok(StoredDevice {
            id: Some(id.to_string()),
            seed: Some(seed),
        })
    }

    fn save_device(&self, id: &str, seed: &[u8; 32]) -> Result<(), String> {
        self.write(
            "device.json",
            &json!({"id": id, "seed": URL_SAFE_NO_PAD.encode(seed)}),
        )
    }

    fn new_device_id(&self, uuid: &str) -> String {
        uuid.to_string()
    }

    fn read(&self, item: Item) -> Option<String> {
        match item {
            Item::Token => Some(self.0.read_json("license.json")?["token"].as_str()?.into()),
            Item::ServerStatement => Some(self.0.read_json("server.json")?.to_string()),
            Item::MaxTime => None,
        }
    }

    fn write(&self, item: Item, value: &str) -> Result<(), String> {
        match item {
            Item::Token => self.write("license.json", &json!({"token": value})),
            Item::ServerStatement => {
                let v: Value = serde_json::from_str(value).map_err(|e| e.to_string())?;
                self.write("server.json", &v)
            }
            // Read-only commands may not write, so the helper keeps no
            // record of the latest time seen.
            Item::MaxTime => Ok(()),
        }
    }

    fn remove(&self, item: Item) {
        match item {
            Item::Token => self.0.remove("license.json"),
            Item::ServerStatement => self.0.remove("server.json"),
            Item::MaxTime => {}
        }
    }
}

/// The call's device: an entitlement [`Store`] over the state directory,
/// with the keys given in the input. Statements and tokens are verified
/// before they are stored, and again whenever they are read.
struct FileDevice {
    store: Arc<Store<Value>>,
    device: EntitlementDevice<Value>,
    id: String,
    seed: [u8; 32],
    product: String,
}

impl FileDevice {
    fn open(
        state: Arc<State>,
        keys: Vec<(String, String)>,
        product: String,
        model: String,
        name: Option<String>,
    ) -> Result<FileDevice, Error> {
        if state.read_only && !state.path("device.json").exists() {
            return Err(Error::new(
                None,
                "not_activated",
                "This state directory has no device key yet.",
            ));
        }
        let store = Arc::new(Store::with_keys(keys, || Value::Null));
        store.init_with(Arc::new(DeviceStorage(state)));
        let (id, seed) = store
            .try_device_identity()
            .map_err(|e| Error::new(None, "state_error", e))?;
        Ok(FileDevice {
            device: EntitlementDevice::shared(store.clone(), model, name),
            store,
            id,
            seed,
            product,
        })
    }

    fn pubkey(&self) -> String {
        meros_entitlement::public_key(&self.seed)
    }

    fn need_keys(&self) -> Result<(), String> {
        if self.store.keys().is_empty() {
            Err("no product keys given (input `keys`)".into())
        } else {
            Ok(())
        }
    }

    fn verify_server(&self, licence: &str) -> Result<(), String> {
        verify_licence(
            &self.store.keys(),
            licence,
            &self.product,
            &self.id,
            &self.pubkey(),
        )
        .map(|_| ())
    }

    /// The stored Server statement, verified, and its feature token.
    fn server(&self) -> Option<(Value, String)> {
        let s = self.store.server_statement()?;
        self.verify_server(&s.licence).ok()?;
        Some((payload_of(&s.licence)?, s.token))
    }

    /// The stored entitlement: its token, the token's payload as it was
    /// signed, and whether it is valid, in its grace or expired. None unless
    /// it verifies and was issued to this device.
    fn entitlement(&self) -> Option<(Value, String, Validity)> {
        let (validity, p) = self.store.current()?;
        if p.device_id != self.id || p.device_pubkey != self.pubkey() {
            return None;
        }
        let token = self.store.stored_token()?;
        Some((payload_of(&token)?, token, validity))
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The JSON payload of a `base64url(payload).base64url(signature)` token.
fn payload_of(token: &str) -> Option<Value> {
    let (p, _) = token.trim().split_once('.')?;
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).ok()?).ok()
}

impl DeviceSigner for FileDevice {
    fn identity(&self) -> Option<DeviceIdentity> {
        self.device.identity()
    }

    fn sign(&self, method: &str, path: &str, ts: i64) -> Option<String> {
        self.device.sign(method, path, ts)
    }

    fn sign_message(&self, message: &str) -> Option<String> {
        self.device.sign_message(message)
    }
}

impl ServerDevice for FileDevice {
    fn apply(&self, licence: &str, token: &str) -> Result<(), String> {
        self.need_keys()?;
        self.verify_server(licence)?;
        self.store.save_server_statement(&ServerStatement {
            licence: licence.into(),
            token: token.into(),
        })
    }

    fn clear(&self) {
        self.store.clear_server_statement();
    }

    fn model(&self) -> String {
        self.device.model()
    }

    fn name(&self) -> Option<String> {
        self.device.name()
    }
}

impl LicenseDevice for FileDevice {
    fn apply_token(&self, token: &str) -> Result<(), String> {
        self.need_keys()?;
        self.device.apply_token(token)
    }

    fn clear_token(&self) {
        self.device.clear_token();
    }

    fn has_entitlement(&self) -> bool {
        self.entitlement()
            .is_some_and(|(_, _, v)| v != Validity::Expired)
    }

    fn model(&self) -> String {
        self.device.model()
    }

    fn name(&self) -> Option<String> {
        self.device.name()
    }
}

/// The last entitlements answers, per session, product and account.
struct StateCache {
    state: Arc<State>,
    session: String,
}

impl StateCache {
    fn name(&self, product: &str, account: Option<&str>) -> String {
        format!(
            "cache/{}-entitlements-{}-{}.json",
            self.session,
            file_safe(product),
            file_safe(account.unwrap_or("default"))
        )
    }
}

impl EntitlementCache for StateCache {
    fn read(&self, product: &str, account: Option<&str>) -> Option<EntitlementAnswer> {
        let v = self.state.read_json(&self.name(product, account))?;
        serde_json::from_value(v).ok()
    }

    fn write(
        &self,
        product: &str,
        account: Option<&str>,
        answer: &EntitlementAnswer,
    ) -> Result<(), Error> {
        create_private_dir(&self.state.path("cache")).map_err(state_error)?;
        let v = serde_json::to_value(answer).map_err(state_error)?;
        self.state.write_json(&self.name(product, account), &v)
    }
}

// ───────────────────────────── Commands ─────────────────────────────

struct Ctx {
    input: Map<String, Value>,
    transport: Arc<dyn Transport>,
    state: Option<Arc<State>>,
    /// The fake service in fake mode.
    fake: Option<Arc<crate::fake::FakeMeros>>,
}

impl Ctx {
    fn open(
        input: Map<String, Value>,
        transport: Arc<dyn Transport>,
        fake: Option<Arc<crate::fake::FakeMeros>>,
        read_only: bool,
    ) -> Result<Ctx, Error> {
        let state = match input.get("state_dir").and_then(|v| v.as_str()) {
            Some(d) if !d.is_empty() => {
                let source = KeySource::from_input(&input, d)?;
                Some(Arc::new(if read_only {
                    State::open_read_only(d, &source)?
                } else {
                    State::open(d, &source)?
                }))
            }
            _ => None,
        };
        Ok(Ctx {
            input,
            transport,
            state,
            fake,
        })
    }

    fn opt(&self, k: &str) -> Option<String> {
        match self.input.get(k) {
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            Some(Value::Number(n)) => Some(n.to_string()),
            _ => None,
        }
    }

    fn req(&self, k: &str) -> Result<String, Error> {
        self.opt(k)
            .ok_or_else(|| bad_input(format!("Missing input field `{k}`.")))
    }

    fn opt_i64(&self, k: &str) -> Result<Option<i64>, Error> {
        match self.input.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v
                .as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                .map(Some)
                .ok_or_else(|| bad_input(format!("`{k}` must be an integer."))),
        }
    }

    fn object(&self, k: &str) -> Result<Map<String, Value>, Error> {
        match self.input.get(k) {
            Some(Value::Object(m)) => Ok(m.clone()),
            None | Some(Value::Null) => Ok(Map::new()),
            _ => Err(bad_input(format!("`{k}` must be an object."))),
        }
    }

    fn state(&self) -> Result<Arc<State>, Error> {
        self.state
            .clone()
            .ok_or_else(|| bad_input("Missing input field `state_dir`."))
    }

    fn issuer(&self) -> Result<String, Error> {
        Ok(self.req("issuer")?.trim_end_matches('/').to_string())
    }

    fn keys(&self) -> Result<Vec<(String, String)>, Error> {
        match self.input.get("keys") {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Object(m)) => m
                .iter()
                .map(|(k, v)| {
                    v.as_str()
                        .map(|v| (k.clone(), v.to_string()))
                        .ok_or_else(|| bad_input("`keys` maps each kid to a base64url key."))
                })
                .collect(),
            _ => Err(bad_input("`keys` must be an object of kid → key.")),
        }
    }

    fn device(&self) -> Result<Arc<FileDevice>, Error> {
        let model = self
            .opt("model")
            .unwrap_or_else(|| format!("{} {}", std::env::consts::OS, std::env::consts::ARCH));
        Ok(Arc::new(FileDevice::open(
            self.state()?,
            self.keys()?,
            self.opt("product").unwrap_or_default(),
            model,
            self.opt("device_name"),
        )?))
    }

    /// The identity this call acts as: `session` (a handle the caller
    /// picks), else the session signed in as `sub`, else `default`.
    fn session(&self) -> Result<String, Error> {
        self.session_or("default")
    }

    /// [`session`](Self::session), with another default handle.
    fn session_or(&self, default: &str) -> Result<String, Error> {
        if let Some(h) = self.opt("session") {
            return Ok(file_safe(&h).replace('.', "_"));
        }
        let Some(sub) = self.opt("sub") else {
            return Ok(default.into());
        };
        self.sessions()?
            .into_iter()
            .find(|(_, u)| u.as_ref().is_some_and(|u| u.id == sub))
            .map(|(h, _)| h)
            .ok_or_else(|| {
                Error::new(
                    None,
                    "no_sign_in",
                    format!("No session is signed in as {sub}."),
                )
            })
    }

    /// Every stored session and who is signed in to it.
    fn sessions(&self) -> Result<Vec<(String, Option<MerosUser>)>, Error> {
        let state = self.state()?;
        let mut out = Vec::new();
        let Ok(entries) = fs::read_dir(state.path("sessions")) else {
            return Ok(out);
        };
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let Some(handle) = name.strip_suffix(".json") else {
                continue;
            };
            if handle.contains('.') {
                continue; // a pending grant, not a session
            }
            let user = state.read_json(&format!("sessions/{name}")).and_then(|v| {
                let s = v.get("meros.user")?.as_str()?.to_string();
                v.get("meros.refresh_token")?;
                serde_json::from_str::<MerosUser>(&s).ok()
            });
            out.push((handle.to_string(), user));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    /// `scopes`, an array or a space-separated string.
    fn scopes(&self) -> Vec<String> {
        match self.input.get("scopes") {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect(),
            Some(Value::String(s)) => s.split_whitespace().map(str::to_string).collect(),
            _ => Vec::new(),
        }
    }

    fn auth(&self) -> Result<Arc<MerosAuth>, Error> {
        self.auth_for(&self.session()?)
    }

    /// The session `handle`.
    fn auth_for(&self, handle: &str) -> Result<Arc<MerosAuth>, Error> {
        let state = self.state()?;
        if !state.read_only {
            create_private_dir(&state.path("sessions")).map_err(state_error)?;
        }
        let config = AuthConfig {
            issuer: self.issuer()?,
            client_id: self.opt("client_id").unwrap_or_default(),
            redirect_uri: String::new(),
            scopes: self.scopes(),
        };
        let store = Arc::new(FileTokenStore::open(
            state.clone(),
            format!("sessions/{handle}.json"),
        )?);
        Ok(Arc::new(
            MerosAuth::new(config, self.transport.clone(), store).keep_access_token(),
        ))
    }

    /// The signed-in session, or `no_sign_in`.
    async fn signed_in(&self) -> Result<Arc<MerosAuth>, Error> {
        let auth = self.auth()?;
        auth.load().await;
        if !auth.signed_in() {
            return Err(Error::new(
                None,
                "no_sign_in",
                "Not signed in. Run signin.start, then signin.poll.",
            ));
        }
        Ok(auth)
    }

    fn server_client(&self, device: Arc<FileDevice>) -> Result<ServerLicenseClient, Error> {
        Ok(ServerLicenseClient::new(
            ServerConfig {
                base_url: self.issuer()?,
                product: self.req("product")?,
                app_name: self.opt("app_name").unwrap_or_else(|| "App".into()),
                app_version: self.opt("app_version").unwrap_or_default(),
            },
            self.transport.clone(),
            device,
        ))
    }

    /// The product's device base: `device_base_url`, else
    /// `{issuer}/app/{product}`, where Meros serves device licensing and
    /// device-signed support.
    fn device_base(&self) -> Result<String, Error> {
        Ok(match self.opt("device_base_url") {
            Some(b) => b.trim_end_matches('/').to_string(),
            None => format!("{}/app/{}", self.issuer()?, self.req("product")?),
        })
    }

    fn license_client(&self, device: Arc<FileDevice>) -> Result<LicenseClient, Error> {
        let base = self.device_base()?;
        Ok(LicenseClient::new(
            LicenseConfig {
                base_url: base,
                app_name: self.opt("app_name").unwrap_or_else(|| "App".into()),
                app_version: self.opt("app_version").unwrap_or_default(),
            },
            self.transport.clone(),
            device,
        ))
    }

    async fn cloud(&self) -> Result<MerosCloud, Error> {
        let auth = self.signed_in().await?;
        Ok(MerosCloud::new(
            self.issuer()?,
            self.transport.clone(),
            auth,
        ))
    }

    async fn dispatch(&self, command: &str) -> Result<Value, Error> {
        match command {
            "device.identity" => {
                let d = self.device()?;
                Ok(json!({
                    "device_id": d.id,
                    "pubkey": d.pubkey(),
                    "key_source": self.state()?.key_source,
                }))
            }
            "device.register" | "device.unregister" => self.registration(&command[7..]).await,
            c if c.starts_with("instance.") => self.instance(&c[9..]).await,
            c if c.starts_with("signin.") => self.signin(&c[7..]).await,
            c if c.starts_with("server.") => self.server(&c[7..]).await,
            c if c.starts_with("license.") => self.license(&c[8..]).await,
            c if c.starts_with("cloud.") => self.cloud_command(&c[6..]).await,
            c if c.starts_with("support.") => self.support(&c[8..]).await,
            c if c.starts_with("events.") => self.events(&c[7..]).await,
            _ => unreachable!("checked against COMMANDS"),
        }
    }

    // ── Sign in with Meros (device grant) ──

    async fn signin(&self, op: &str) -> Result<Value, Error> {
        let state = self.state()?;
        let pending = format!("sessions/{}.signin.json", self.session()?);
        let pending = pending.as_str();
        match op {
            "start" => {
                let auth = self.auth()?;
                let acr = self.opt("acr_values");
                let s = auth.begin_device_sign_in_with(acr.as_deref()).await?;
                state.write_json(
                    pending,
                    &json!({
                        "acr_values": acr,
                        "device_code": s.device_code,
                        "user_code": s.user_code,
                        "verification_uri": s.verification_uri,
                        "verification_uri_complete": s.verification_uri_complete,
                        "interval": s.interval,
                        "expires_at": s.expires_at,
                    }),
                )?;
                Ok(json!({
                    "user_code": s.user_code,
                    "verification_uri": s.verification_uri,
                    "verification_uri_complete": s.verification_uri_complete,
                    "interval": s.interval,
                    "expires_at": s.expires_at,
                }))
            }
            "poll" => {
                let p = state.read_json(pending).ok_or_else(|| {
                    Error::new(None, "no_sign_in", "No sign-in started. Run signin.start.")
                })?;
                let text = |k: &str| p[k].as_str().unwrap_or_default().to_string();
                let mut s = DeviceSignIn {
                    device_code: text("device_code"),
                    user_code: text("user_code"),
                    verification_uri: text("verification_uri"),
                    verification_uri_complete: p["verification_uri_complete"]
                        .as_str()
                        .map(str::to_string),
                    interval: p["interval"].as_u64().unwrap_or(5),
                    expires_at: p["expires_at"].as_i64().unwrap_or(0),
                };
                let auth = self.auth()?;
                match auth.poll_device_sign_in(&mut s).await {
                    Ok(None) => {
                        let mut kept = p.clone();
                        kept["interval"] = json!(s.interval);
                        state.write_json(pending, &kept)?;
                        Ok(json!({"status": "pending", "interval": s.interval}))
                    }
                    Ok(Some(user)) => {
                        state.remove(pending);
                        let mut out = json!({"status": "signed_in", "user": user_json(&user)});
                        if !p["acr_values"].is_null() {
                            out["acr_values"] = p["acr_values"].clone();
                        }
                        Ok(out)
                    }
                    Err(e) => {
                        if e.code == "expired_token" || e.code == "access_denied" {
                            state.remove(pending);
                        }
                        Err(e)
                    }
                }
            }
            "status" => {
                let auth = self.auth()?;
                auth.load().await;
                let mut out = match auth.user() {
                    Some(u) => json!({"signed_in": true, "user": user_json(&u)}),
                    None => json!({"signed_in": false}),
                };
                out["key_source"] = json!(state.key_source);
                Ok(out)
            }
            "token" => {
                let auth = self.signed_in().await?;
                let force = self.input.get("force").and_then(|v| v.as_bool()) == Some(true);
                Ok(json!({"access_token": auth.access_token(force).await?}))
            }
            "signout" => {
                let auth = self.auth()?;
                let handle = self.session()?;
                let registration = self.unregister_before_sign_out(&handle, auth.clone()).await;
                let revoked = auth.sign_out().await;
                state.remove(pending);
                let prefix = format!("{}-", self.session()?);
                if let Ok(entries) = fs::read_dir(state.path("cache")) {
                    for e in entries.flatten() {
                        if e.file_name().to_string_lossy().starts_with(&prefix) {
                            let _ = fs::remove_file(e.path());
                        }
                    }
                }
                let mut out = json!({"revoked": revoked});
                if let Some(r) = registration {
                    out["device_registration"] = r;
                }
                Ok(out)
            }
            "list" => Ok(
                json!({"sessions": self.sessions()?.into_iter().map(|(h, u)| json!({
                "session": h,
                "signed_in": u.is_some(),
                "user": u.as_ref().map(user_json),
            })).collect::<Vec<_>>()}),
            ),
            "cancel" => {
                state.remove(pending);
                Ok(json!({}))
            }
            "redeem.begin" => {
                let r = self.auth()?.begin_login_token_sign_in().await;
                Ok(json!({
                    "request_id": r.request_id,
                    "code_challenge": r.code_challenge,
                    "code_challenge_method": "S256",
                    "nonce": r.nonce,
                    "expires_at": r.expires_at,
                }))
            }
            "redeem.complete" => {
                let (user, replaced) = self
                    .auth()?
                    .complete_login_token_sign_in(
                        &self.req("request_id")?,
                        &self.req("login_token")?,
                    )
                    .await?;
                Ok(json!({"user": user_json(&user), "replaced_previous": replaced}))
            }
            op if op.starts_with("browser.") || op.starts_with("password") => {
                self.person_signin(op).await
            }
            "login_token" => {
                let cloud = self.cloud().await?;
                cloud
                    .login_token(
                        &self.req("audience")?,
                        self.opt("code_challenge").as_deref(),
                        self.opt("nonce").as_deref(),
                        self.opt("acr_values").as_deref(),
                    )
                    .await
            }
            _ => unreachable!(),
        }
    }

    // ── Cloud-managed users ──

    /// `instance.members` (asks the service as the instance, keeps the last
    /// good statement) and `instance.members.verify` (checks a statement
    /// offline).
    async fn instance(&self, op: &str) -> Result<Value, Error> {
        if op == "channel_info" {
            let client = crate::InstanceClient::new(
                self.issuer()?,
                self.opt("product").unwrap_or_default(),
                Vec::new(),
                self.transport.clone(),
                Arc::new(MemSigner::none()),
            );
            return Ok(match client.discover_channel().await? {
                Some(info) => json!({"available": true, "channel": info}),
                None => json!({"available": false}),
            });
        }
        if op == "relay_auth" {
            // The relay's own call: nothing to verify, so no keys.
            let socket_id = self.opt("socket_id");
            let grants: Vec<String> = match self.input.get("grants") {
                Some(Value::Array(a)) if !a.is_empty() => a
                    .iter()
                    .map(|g| g.as_str().map(str::to_string))
                    .collect::<Option<_>>()
                    .ok_or_else(|| bad_input("`grants` holds each grant body as a string."))?,
                _ => {
                    return Err(bad_input(
                        "`grants` must be a non-empty array of grant bodies.",
                    ));
                }
            };
            let client = crate::InstanceClient::new(
                self.issuer()?,
                self.req("product")?,
                Vec::new(),
                self.transport.clone(),
                self.device()?,
            );
            return client.relay_auth(socket_id.as_deref(), &grants).await;
        }
        if op == "relay.events_sign" {
            // The relay's own signature: nothing to verify or send.
            let (product, device_id) = (self.req("for_product")?, self.req("for_device_id")?);
            let (grant_id, nonce) = (self.req("grant_id")?, self.req("nonce")?);
            let (cert_sha256, token_sha256) = (self.req("cert_sha256")?, self.req("token_sha256")?);
            let proof = crate::EventsProof {
                product: &product,
                device_id: &device_id,
                grant_id: &grant_id,
                nonce: &nonce,
                cert_sha256: &cert_sha256,
                expires_at: self
                    .opt_i64("expires_at")?
                    .ok_or_else(|| bad_input("Missing input field `expires_at`."))?,
                token_sha256: &token_sha256,
            };
            let client = crate::InstanceClient::new(
                self.issuer().unwrap_or_default(),
                self.opt("product").unwrap_or_default(),
                Vec::new(),
                self.transport.clone(),
                self.device()?,
            );
            return Ok(json!({"sig": client.sign_events_proof(&proof)?}));
        }
        let product = self.req("product")?;
        let keys = self.keys()?;
        if keys.is_empty() {
            return Err(bad_input(
                "Members statements are verified against `keys`; give the product's keys.",
            ));
        }
        let state = self.state()?;
        let device = self.device()?;
        let cached = state.read_json(MEMBERS);
        let verify = |statement: &str| -> Result<crate::MembersStatement, Error> {
            let table: Vec<(&str, &str)> =
                keys.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            crate::verify_members(&table, statement, &product, &device.id, &device.pubkey())
                .map_err(|e| {
                    Error::new(
                        None,
                        "verify_failed",
                        format!("The members statement: {e}."),
                    )
                })
        };
        match op {
            "members" => {
                let version = cached
                    .as_ref()
                    .and_then(|c| c["version"].as_str())
                    .map(str::to_string);
                let client = crate::InstanceClient::new(
                    self.issuer()?,
                    product.clone(),
                    keys.clone(),
                    self.transport.clone(),
                    device.clone(),
                );
                match client.members(version.as_deref()).await {
                    Ok(a) => {
                        state.write_json(
                            MEMBERS,
                            &json!({"statement": a.statement, "version": a.members.version}),
                        )?;
                        let mut out = members_view(&a.members);
                        out["unchanged"] = json!(a.unchanged);
                        out["cached"] = json!(false);
                        Ok(out)
                    }
                    // Offline: the last good statement, while it lasts.
                    Err(e) if e.offline() => {
                        let Some(statement) = cached.as_ref().and_then(|c| c["statement"].as_str())
                        else {
                            return Err(e);
                        };
                        let mut out = members_view(&verify(statement)?);
                        out["cached"] = json!(true);
                        Ok(out)
                    }
                    Err(e) => Err(e),
                }
            }
            "message" | "relay.grant" | "relay.revoke" | "relay.list" => {
                let client = crate::InstanceClient::new(
                    self.issuer().unwrap_or_default(),
                    product.clone(),
                    keys.clone(),
                    self.transport.clone(),
                    device.clone(),
                );
                self.relay_and_message(op, &client, &state).await
            }
            "members.verify" => {
                let statement = match self.opt("statement") {
                    Some(s) => s,
                    None => cached
                        .as_ref()
                        .and_then(|c| c["statement"].as_str())
                        .map(str::to_string)
                        .ok_or_else(|| {
                            Error::new(None, "not_cached", "No members statement is kept here yet.")
                        })?,
                };
                Ok(members_view(&verify(&statement)?))
            }
            _ => unreachable!(),
        }
    }

    /// `instance.message` (a message from the channel, however it arrived:
    /// verified, and acted on), and the relay grants: `instance.relay.grant`
    /// (the grant for a relay, made or renewed when due), `.revoke` and
    /// `.list`.
    async fn relay_and_message(
        &self,
        op: &str,
        client: &crate::InstanceClient,
        state: &State,
    ) -> Result<Value, Error> {
        let mut grants = state
            .read_json(RELAY_GRANTS)
            .and_then(|v| {
                serde_json::from_value::<Vec<crate::RelayGrant>>(v["grants"].clone()).ok()
            })
            .unwrap_or_default();
        let save = |grants: &Vec<crate::RelayGrant>| {
            state.write_json(RELAY_GRANTS, &json!({"grants": grants}))
        };
        let now = unix_now();
        match op {
            "message" => {
                let out = message_line(client.accept_message(&self.req("message")?)?, state)?;
                if out["event"] == "relay.revoked" {
                    let before = grants.len();
                    grants.retain(|g| out["grant_id"].as_str() != Some(g.grant_id.as_str()));
                    if grants.len() != before {
                        save(&grants)?;
                    }
                }
                Ok(out)
            }
            "relay.grant" => {
                let relay = self.req("relay_device_id")?;
                let renew = self.input.get("renew").and_then(|v| v.as_bool()) == Some(true);
                let lifetime = self
                    .opt_i64("lifetime")?
                    .unwrap_or(crate::instance::RELAY_GRANT_MAX_LIFETIME);
                let held = grants.iter().position(|g| g.relay_device_id == relay);
                let (grant, made) = match held {
                    Some(i)
                        if !renew
                            && !grants[i].due(now)
                            && grants[i].uses.covers(crate::RelayUses::Channel) =>
                    {
                        (grants[i].clone(), false)
                    }
                    _ => {
                        // The relay keeps one grant, so the new one allows
                        // what the old one did.
                        let uses = held.map_or(crate::RelayUses::Channel, |i| {
                            grants[i].uses.with(crate::RelayUses::Channel)
                        });
                        let g = client.relay_grant_for(&relay, uses, lifetime)?;
                        grants.retain(|x| x.relay_device_id != relay);
                        grants.push(g.clone());
                        save(&grants)?;
                        (g, true)
                    }
                };
                Ok(grant_view(&grant, now, Some(made)))
            }
            "relay.revoke" => {
                let grant_id = match (self.opt("grant_id"), self.opt("relay_device_id")) {
                    (Some(id), _) => id,
                    (None, Some(relay)) => grants
                        .iter()
                        .find(|g| g.relay_device_id == relay)
                        .map(|g| g.grant_id.clone())
                        .ok_or_else(|| {
                            Error::new(None, "not_cached", format!("No grant is held for {relay}."))
                        })?,
                    (None, None) => {
                        return Err(bad_input("Give `grant_id` or `relay_device_id`."));
                    }
                };
                // Direct, or, with no way to the issuer, through the relay
                // holding the grant.
                let via = match client.revoke_relay_grant(&grant_id).await {
                    Ok(()) => "direct",
                    Err(e) if e.offline() => {
                        let relay_id = grants
                            .iter()
                            .find(|g| g.grant_id == grant_id)
                            .map(|g| g.relay_device_id.clone())
                            .or_else(|| self.opt("relay_device_id"))
                            .ok_or(e.clone())?;
                        let (finder, transport): (
                            Arc<dyn crate::channel::RelayFinder>,
                            Arc<dyn Transport>,
                        ) = match &self.fake {
                            Some(f) => (f.relay_finder(), self.transport.clone()),
                            None => (
                                Arc::new(crate::channel::MdnsRelayFinder {
                                    timeout: std::time::Duration::from_secs(3),
                                    relay_device_id: Some(relay_id.clone()),
                                }),
                                crate::channel::lan_transport(),
                            ),
                        };
                        let ep = finder
                            .find()
                            .await
                            .filter(|ep| ep.relay_device_id == relay_id)
                            .ok_or(e)?;
                        client
                            .revoke_relay_grant_through(&ep.link(transport), &grant_id)
                            .await?;
                        "relay"
                    }
                    Err(e) => return Err(e),
                };
                grants.retain(|g| g.grant_id != grant_id);
                save(&grants)?;
                Ok(json!({"revoked": true, "grant_id": grant_id, "via": via}))
            }
            "relay.list" => Ok(json!({
                "grants": grants.iter().map(|g| grant_view(g, now, None)).collect::<Vec<_>>(),
            })),
            _ => unreachable!(),
        }
    }

    // ── Device registration (devices without a license seat) ──

    /// `device.register` and `device.unregister`, as any signed-in session
    /// (`session`, default `server`) with its own client's token: the
    /// instance's Server session, or the session a console signed in with.
    async fn registration(&self, op: &str) -> Result<Value, Error> {
        let state = self.state()?;
        let handle = self.session_or("server")?;
        let product = self.req("product")?;
        let device = self.device()?;
        let auth = self.auth_for(&handle)?;
        auth.load().await;
        if !auth.signed_in() {
            return Err(Error::new(
                None,
                "no_sign_in",
                format!("The {handle} session isn't signed in. Sign in first."),
            ));
        }
        let cloud = MerosCloud::new(self.issuer()?, self.transport.clone(), auth);
        if op == "register" {
            let model = self
                .opt("model")
                .unwrap_or_else(|| format!("{} {}", std::env::consts::OS, std::env::consts::ARCH));
            let r = cloud
                .register_device(
                    &product,
                    device.as_ref(),
                    self.opt("device_name").as_deref(),
                    Some(&model),
                )
                .await?;
            let out = json!({
                "device_id": r.device_id,
                "account_id": r.account_id,
                "account_name": r.account_name,
                "registered_at": r.registered_at,
            });
            let mut kept = out.clone();
            kept["session"] = json!(handle);
            kept["product"] = json!(product);
            state.write_json(REGISTRATION, &kept)?;
            Ok(out)
        } else {
            let was = cloud.unregister_device(&product, device.as_ref()).await?;
            state.remove(REGISTRATION);
            Ok(json!({"unregistered": was}))
        }
    }

    /// Before the session that registered this device signs out: removes
    /// the registration, best effort. None when it registered nothing.
    async fn unregister_before_sign_out(
        &self,
        handle: &str,
        auth: Arc<MerosAuth>,
    ) -> Option<Value> {
        let state = self.state().ok()?;
        let kept = state.read_json(REGISTRATION)?;
        if kept["session"].as_str() != Some(handle) {
            return None;
        }
        let product = kept["product"].as_str().unwrap_or_default().to_string();
        let device = match self.device() {
            Ok(d) => d,
            Err(e) => return Some(json!({"unregistered": false, "error": e.message})),
        };
        let issuer = self.issuer().ok()?;
        let cloud = MerosCloud::new(issuer, self.transport.clone(), auth);
        Some(
            match cloud.unregister_device(&product, device.as_ref()).await {
                Ok(_) => {
                    state.remove(REGISTRATION);
                    json!({"unregistered": true})
                }
                // Kept, so device.unregister can try again after signing in.
                Err(e) => json!({"unregistered": false, "error": e.message}),
            },
        )
    }

    // ── Sign in with Meros (browser and password) ──

    /// The client a sign-in uses: `client` `browser` (the default: people,
    /// `client_id`) or `server` (the instance itself, `server_client_id`,
    /// the only one allowed `licenses:activate`).
    fn sign_in_client(&self) -> Result<(String, String), Error> {
        match self.opt("client").as_deref().unwrap_or("browser") {
            "browser" => Ok(("browser".into(), self.req("client_id")?)),
            "server" => Ok(("server".into(), self.req("server_client_id")?)),
            other => Err(bad_input(format!(
                "`client` is `browser` or `server`, not `{other}`."
            ))),
        }
    }

    /// Where a new sign-in goes: `session`, else `server` for the server
    /// client and `by_user` (one session per person) for people.
    fn sign_in_target(&self, kind: &str) -> String {
        match self.opt("session") {
            Some(s) if s == "by_user" => s,
            Some(s) => file_safe(&s).replace('.', "_"),
            None if kind == "server" => "server".into(),
            None => "by_user".into(),
        }
    }

    /// The session a completed sign-in is kept in: `target`, or with
    /// `by_user` the session already signed in as that person, else a new
    /// `user-{sub}`.
    ///
    /// Only a session of the same client is reused, so a person's sign-in
    /// never replaces the instance's own (Server-client) session, or one
    /// under another client, even for the same `sub`.
    fn session_for(
        &self,
        target: &str,
        user: &MerosUser,
        client_id: &str,
    ) -> Result<String, Error> {
        if target != "by_user" {
            return Ok(target.to_string());
        }
        let state = self.state()?;
        let client_of = |h: &str| {
            state
                .read_json(&format!("sessions/{h}.json"))
                .and_then(|v| v.get("meros.client_id")?.as_str().map(str::to_string))
        };
        let sessions = self.sessions()?;
        if let Some((h, _)) = sessions.iter().find(|(h, u)| {
            u.as_ref().is_some_and(|u| u.id == user.id)
                && client_of(h).as_deref() == Some(client_id)
        }) {
            return Ok(h.clone());
        }
        let sub: String = user
            .id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .take(64)
            .collect();
        let handle = format!("user-{sub}");
        // That name may be taken by a session of another client.
        if sessions.iter().any(|(h, u)| *h == handle && u.is_some()) {
            let tag: String = <sha2::Sha256 as sha2::Digest>::digest(client_id.as_bytes())
                .iter()
                .take(4)
                .map(|b| format!("{b:02x}"))
                .collect();
            return Ok(format!("{handle}-{tag}"));
        }
        Ok(handle)
    }

    /// A MerosAuth over the session `handle`, as `client_id`.
    fn auth_as(&self, client_id: &str, store: &str) -> Result<Arc<MerosAuth>, Error> {
        let state = self.state()?;
        create_private_dir(&state.path("sessions")).map_err(state_error)?;
        create_private_dir(&state.path("signin")).map_err(state_error)?;
        let config = AuthConfig {
            issuer: self.issuer()?,
            client_id: client_id.to_string(),
            redirect_uri: String::new(),
            scopes: self.scopes(),
        };
        let store = Arc::new(FileTokenStore::open(state, store.to_string())?);
        Ok(Arc::new(
            MerosAuth::new(config, self.transport.clone(), store).keep_access_token(),
        ))
    }

    /// The browser sign-ins waiting for their callbacks, kept apart from
    /// any session: which session one lands in is known only when it
    /// finishes.
    fn pending_auth(&self, client_id: &str) -> Result<Arc<MerosAuth>, Error> {
        self.auth_as(client_id, "signin/pending.json")
    }

    /// Keeps a finished sign-in in its session and describes it.
    async fn keep_sign_in(&self, s: NewSession, target: &str) -> Result<Value, Error> {
        let handle = self.session_for(target, &s.user, &s.client_id)?;
        // The session file refreshes with the client the tokens belong to.
        let auth = self.auth_as(
            &self.opt("client_id").unwrap_or_else(|| s.client_id.clone()),
            &format!("sessions/{handle}.json"),
        )?;
        let kept = auth.adopt(s).await;
        Ok(json!({
            "status": "signed_in",
            "session": handle,
            "user": user_json(&kept.user),
            "replaced_previous": kept.replaced_previous,
            "acr": kept.acr,
            "amr": kept.amr,
        }))
    }

    fn browser_options(&self, redirect_uri: String) -> BrowserSignInOptions {
        BrowserSignInOptions {
            redirect_uri,
            acr_values: self.opt("acr_values"),
            login_hint: self.opt("login_hint"),
            prompt: self.opt("prompt"),
            device: None,
            context: None,
        }
    }

    async fn person_signin(&self, op: &str) -> Result<Value, Error> {
        match op {
            "browser.begin" => {
                let redirect = self.req("redirect_uri")?;
                let loopback = check_redirect(&redirect)?;
                let (kind, client) = self.sign_in_client()?;
                let target = self.sign_in_target(&kind);
                let mut options = self.browser_options(redirect);
                options.context = Some(json!({"session": target, "client": kind}).to_string());
                // Server products push their sign-ins, signed with the
                // instance's key; a loopback redirect is a desktop app's.
                let par = match self.input.get("par") {
                    Some(Value::Bool(b)) => *b,
                    _ => !loopback,
                };
                if par {
                    options.device = Some(self.device()?);
                }
                let b = self
                    .pending_auth(&client)?
                    .begin_browser_sign_in(&options)
                    .await?;
                Ok(json!({
                    "authorize_url": b.authorize_url,
                    "state": b.state,
                    "expires_at": b.expires_at,
                }))
            }
            "browser.finish" => {
                let callback = match self.opt("callback_url") {
                    Some(c) => c,
                    None => {
                        // The parts the caller took from its own callback.
                        let mut u = url::Url::parse("https://callback.invalid/").unwrap();
                        {
                            let mut q = u.query_pairs_mut();
                            for k in ["code", "state", "iss", "error", "error_description"] {
                                if let Some(v) = self.opt(k) {
                                    q.append_pair(k, &v);
                                }
                            }
                        }
                        if self.opt("state").is_none() {
                            return Err(bad_input("Give `callback_url`, or `code` and `state`."));
                        }
                        u.to_string()
                    }
                };
                let client = self.opt("client_id").unwrap_or_default();
                let s = self
                    .pending_auth(&client)?
                    .finish_browser_sign_in(&callback)
                    .await?;
                let ctx: Value = s
                    .context
                    .as_deref()
                    .and_then(|c| serde_json::from_str(c).ok())
                    .unwrap_or(Value::Null);
                let target = ctx["session"].as_str().unwrap_or("by_user").to_string();
                self.keep_sign_in(s, &target).await
            }
            "browser.loopback" => {
                let (kind, client) = self.sign_in_client()?;
                let target = self.sign_in_target(&kind);
                let listener = crate::loopback::LoopbackRedirect::bind().await?;
                let options = self.browser_options(listener.redirect_uri().to_string());
                let pending = self.pending_auth(&client)?;
                let b = pending.begin_browser_sign_in(&options).await?;
                let state = self.state()?;
                state.write_json(
                    "signin/loopback.json",
                    &json!({"authorize_url": b.authorize_url, "expires_at": b.expires_at}),
                )?;
                let timeout = self.opt_i64("timeout_s")?.unwrap_or(300).clamp(1, 3600) as u64;
                let callback = if let Some(fake) = &self.fake {
                    // The fake's browser approves at once.
                    fake.authorize(&b.authorize_url, true)
                        .map_err(|e| state_error(format!("fake: {e}")))?
                } else {
                    eprintln!("{}", json!({"authorize_url": b.authorize_url}));
                    if self.input.get("open").and_then(|v| v.as_bool()) != Some(false) {
                        open_browser(&b.authorize_url);
                    }
                    let waited = listener.wait(std::time::Duration::from_secs(timeout)).await;
                    state.remove("signin/loopback.json");
                    waited?
                };
                state.remove("signin/loopback.json");
                let s = pending.finish_browser_sign_in(&callback).await?;
                self.keep_sign_in(s, &target).await
            }
            "password" => {
                let (kind, client) = self.sign_in_client()?;
                let target = self.sign_in_target(&kind);
                let device = self.device()?;
                let auth = self.pending_auth(&client)?;
                let step = auth
                    .password_sign_in(device.as_ref(), &self.req("email")?, &self.req("password")?)
                    .await?;
                match step {
                    PasswordStep::SignedIn(s) => self.keep_sign_in(s, &target).await,
                    PasswordStep::TwoFactor(c) => {
                        // Where the sign-in goes once the code is in.
                        let state = self.state()?;
                        let mut waiting = state
                            .read_json("signin/two_factor.json")
                            .unwrap_or_else(|| json!({}));
                        let now = unix_now();
                        if let Some(m) = waiting.as_object_mut() {
                            m.retain(|_, v| v["expires_at"].as_i64().is_some_and(|e| e > now));
                            m.insert(
                                c.challenge.clone(),
                                json!({"session": target, "client": client, "expires_at": c.expires_at}),
                            );
                        }
                        state.write_json("signin/two_factor.json", &waiting)?;
                        Ok(json!({
                            "status": "two_factor",
                            "challenge": c.challenge,
                            "methods": c.methods,
                            "expires_at": c.expires_at,
                        }))
                    }
                }
            }
            "password.two_factor" => {
                let challenge = self.req("challenge")?;
                let state = self.state()?;
                let mut waiting = state
                    .read_json("signin/two_factor.json")
                    .unwrap_or_else(|| json!({}));
                let entry = waiting[&challenge].clone();
                let Some(client) = entry["client"].as_str().map(str::to_string) else {
                    return Err(Error::new(
                        None,
                        "unknown_request",
                        "This two-factor step was not begun here, or it expired. Sign in again.",
                    ));
                };
                let target = entry["session"].as_str().unwrap_or("by_user").to_string();
                let device = self.device()?;
                let result = self
                    .pending_auth(&client)?
                    .two_factor_sign_in(device.as_ref(), &challenge, &self.req("code")?)
                    .await;
                // A wrong code may be tried again; anything else ends it.
                if !matches!(&result, Err(e) if e.code == "bad_code" || e.offline()) {
                    if let Some(m) = waiting.as_object_mut() {
                        m.remove(&challenge);
                    }
                    state.write_json("signin/two_factor.json", &waiting)?;
                }
                self.keep_sign_in(result?, &target).await
            }
            _ => unreachable!(),
        }
    }

    // ── Server licenses ──

    async fn server(&self, op: &str) -> Result<Value, Error> {
        let device = match self.device() {
            Err(e) if e.code == "not_activated" && op == "status" => {
                return Ok(json!({"active": false}));
            }
            other => other?,
        };
        let activated = |device: &FileDevice| -> Result<Value, Error> {
            let (licence, token) = device.server().ok_or_else(|| {
                Error::new(
                    None,
                    "verify_failed",
                    "The stored statement doesn't verify.",
                )
            })?;
            Ok(json!({"licence": licence, "token": token}))
        };
        match op {
            "activate" => {
                let key = self.req("license_key")?;
                self.server_client(device.clone())?
                    .activate(&key, self.opt("device_name").as_deref())
                    .await?;
                activated(&device)
            }
            "activate_login" => {
                let auth = self.signed_in().await?;
                self.server_client(device.clone())?
                    .activate_with_login(
                        auth.as_ref(),
                        self.opt("account_id").as_deref(),
                        self.opt("device_name").as_deref(),
                    )
                    .await?;
                activated(&device)
            }
            "renew" => {
                let info = self.object("device_info")?;
                let r = self.server_client(device.clone())?.renew(info).await;
                Ok(match r {
                    ServerRenewal::Renewed => {
                        let mut out = activated(&device)?;
                        out["result"] = json!("renewed");
                        out
                    }
                    ServerRenewal::Revoked => json!({"result": "revoked"}),
                    ServerRenewal::Suspended(e) => {
                        json!({"result": "suspended", "error": failure(e).output["error"]})
                    }
                    ServerRenewal::Kept(e) => {
                        json!({"result": "kept", "error": failure(e).output["error"]})
                    }
                })
            }
            "release" => {
                self.server_client(device)?.release().await?;
                Ok(json!({}))
            }
            "status" => {
                let Some((licence, token)) = device.server() else {
                    return Ok(json!({"active": false}));
                };
                let mut out = json!({"active": true, "licence": licence, "token": token});
                if let Some(build) = self.opt("build_date") {
                    let until = licence["updates_until"].as_str().unwrap_or_default();
                    out["covers_build"] = json!(build.as_str() <= until);
                }
                Ok(out)
            }
            "verify" => {
                let statement = self.req("statement")?;
                let device_id = self.opt("device_id").unwrap_or_else(|| device.id.clone());
                let pubkey = self.opt("device_pubkey").unwrap_or_else(|| device.pubkey());
                verify_licence(
                    &device.store.keys(),
                    &statement,
                    &self.req("product")?,
                    &device_id,
                    &pubkey,
                )
                .map_err(|e| Error::new(None, "verify_failed", e))?;
                Ok(json!({"licence": payload_of(&statement)}))
            }
            _ => unreachable!(),
        }
    }

    // ── Device licenses ──

    async fn license(&self, op: &str) -> Result<Value, Error> {
        let device = match self.device() {
            Err(e) if e.code == "not_activated" && op == "status" => {
                return Ok(json!({"active": false}));
            }
            other => other?,
        };
        let entitled = |device: &FileDevice| -> Result<Value, Error> {
            let (payload, token, _) = device.entitlement().ok_or_else(|| {
                Error::new(None, "verify_failed", "The stored token doesn't verify.")
            })?;
            Ok(json!({"entitlement": payload, "token": token}))
        };
        let client = self.license_client(device.clone())?;
        match op {
            "activate" => {
                client
                    .activate(
                        &self.req("license_key")?,
                        self.opt("device_name").as_deref(),
                    )
                    .await?;
                entitled(&device)
            }
            "renew" => {
                let renewed = client.renew(self.object("device_info")?).await;
                let mut out = json!({"renewed": renewed});
                if let Some((payload, token, _)) = device.entitlement() {
                    out["entitlement"] = payload;
                    out["token"] = json!(token);
                }
                Ok(out)
            }
            "release" => {
                client.release().await?;
                Ok(json!({}))
            }
            "status" => Ok(match device.entitlement() {
                Some((payload, token, validity)) => json!({
                    "active": true,
                    "valid": validity == Validity::Valid,
                    "in_grace": validity == Validity::Grace,
                    "validity": validity.as_str(),
                    "entitlement": payload,
                    "token": token,
                }),
                None => json!({"active": false}),
            }),
            "offline_request" => Ok(json!({
                "blob": client.offline_request_blob(
                    &self.req("license_key")?,
                    self.opt("device_name").as_deref(),
                )?
            })),
            "offline_import" => {
                client.import_offline_token(&self.req("blob")?)?;
                entitled(&device)
            }
            "manage_url" => Ok(json!({"url": client.manage_url()?})),
            "claim" => {
                let auth = self.signed_in().await?;
                client
                    .claim_with_account(auth.as_ref(), self.opt("device_name").as_deref())
                    .await?;
                entitled(&device)
            }
            "adopt" => {
                let auth = self.signed_in().await?;
                let r = client
                    .adopt_after_sign_in(auth.as_ref(), self.opt("device_name").as_deref())
                    .await?;
                Ok(json!({"result": match r {
                    SignInClaim::Claimed => "claimed",
                    SignInClaim::KeptCurrent => "kept_current",
                    SignInClaim::NotLicensed => "not_licensed",
                }}))
            }
            "seats" => {
                let auth = self.signed_in().await?;
                let seats = client.seats(auth.as_ref()).await?;
                Ok(json!({"seats": seats.iter().map(|s| json!({
                    "seat_id": s.seat_id,
                    "device_id": s.device_id,
                    "name": s.name,
                    "model": s.model,
                    "activated_at": s.activated_at,
                    "last_seen_at": s.last_seen_at,
                    "account_id": s.account_id,
                    "account_name": s.account_name,
                    "account_type": s.account_type,
                    "can_release": s.can_release,
                })).collect::<Vec<_>>()}))
            }
            "release_seat" => {
                let auth = self.signed_in().await?;
                let seat = self
                    .opt_i64("seat_id")?
                    .ok_or_else(|| bad_input("Missing input field `seat_id`."))?;
                client.release_seat(auth.as_ref(), seat).await?;
                Ok(json!({}))
            }
            _ => unreachable!(),
        }
    }

    // ── Meros Cloud ──

    async fn cloud_command(&self, op: &str) -> Result<Value, Error> {
        if op == "feed" || op == "feed_versions" {
            return self.feed(op).await;
        }
        let cloud = self.cloud().await?;
        let account = self.opt("account_id");
        let account = account.as_deref();
        match op {
            "accounts" => Ok(
                json!({"accounts": cloud.accounts().await?.iter().map(|a| json!({
                "id": a.id, "name": a.name, "team": a.team, "role": a.role, "is_default": a.is_default,
            })).collect::<Vec<_>>()}),
            ),
            "entitlements" => {
                let cache = StateCache {
                    state: self.state()?,
                    session: self.session()?,
                };
                let held = cloud
                    .with_entitlement_cache(Arc::new(cache))
                    .held_entitlements(&self.req("product")?, account)
                    .await?;
                let mut out = serde_json::to_value(&held.answer).map_err(state_error)?;
                out["held"] = json!(held.held());
                out["in_grace"] = json!(held.in_grace);
                out["lapsed"] = json!(held.lapsed);
                out["cached"] = json!(held.cached);
                Ok(out)
            }
            "inventory.get" => cloud.inventory(&self.req("product")?, account).await,
            "inventory.put" => {
                let devices = match self.input.get("devices") {
                    Some(Value::Array(a)) => a.clone(),
                    _ => return Err(bad_input("`devices` must be an array.")),
                };
                cloud
                    .put_inventory(&self.req("product")?, devices, account)
                    .await
            }
            "profile.get" => {
                let p = cloud.profile(&self.req("namespace")?).await?;
                Ok(json!({"keys": p.keys, "updated": p.updated}))
            }
            "profile.put" => {
                let p = cloud
                    .put_profile(&self.req("namespace")?, self.object("keys")?)
                    .await?;
                Ok(json!({"keys": p.keys, "updated": p.updated}))
            }
            "profile.delete" => {
                cloud.delete_profile(&self.req("namespace")?).await?;
                Ok(json!({}))
            }
            "docs.list" => {
                let docs = cloud
                    .list_docs(&self.req("product")?, &self.req("collection")?, account)
                    .await?;
                Ok(json!({"docs": docs.iter().map(|d| json!({
                    "key": d.key, "head_version": d.head_version, "updated": d.updated,
                })).collect::<Vec<_>>()}))
            }
            "docs.get" => {
                let d = cloud
                    .get_doc(
                        &self.req("product")?,
                        &self.req("collection")?,
                        &self.req("key")?,
                        self.opt_i64("version")?,
                        account,
                    )
                    .await?;
                let hash = crate::content_hash(&Value::Object(d.body.clone()));
                Ok(json!({
                    "key": d.key, "version": d.version, "head_version": d.head_version,
                    "body": d.body, "content_hash": hash,
                }))
            }
            "docs.put" => {
                let body = self.object("body")?;
                let hash = crate::content_hash(&Value::Object(body.clone()));
                match cloud
                    .put_doc(
                        &self.req("product")?,
                        &self.req("collection")?,
                        &self.req("key")?,
                        body,
                        self.opt_i64("base_version")?,
                        account,
                    )
                    .await
                {
                    Ok(version) => {
                        Ok(json!({"version": version, "content_hash": hash, "unchanged": false}))
                    }
                    // The head moved, but to exactly this content: already
                    // current, and nothing for anyone to resolve.
                    Err(e)
                        if e.code == "version_conflict"
                            && e.head.as_ref().and_then(|h| h.content_hash.as_deref())
                                == Some(hash.as_str()) =>
                    {
                        Ok(
                            json!({"version": e.head_version, "content_hash": hash, "unchanged": true}),
                        )
                    }
                    Err(e) => Err(e),
                }
            }
            "docs.delete" => {
                cloud
                    .delete_doc(
                        &self.req("product")?,
                        &self.req("collection")?,
                        &self.req("key")?,
                        account,
                    )
                    .await?;
                Ok(json!({}))
            }
            "docs.versions" => {
                let v = cloud
                    .doc_versions(
                        &self.req("product")?,
                        &self.req("collection")?,
                        &self.req("key")?,
                        account,
                    )
                    .await?;
                Ok(json!({"versions": v.iter().map(|v| json!({
                    "version": v.version, "created": v.created, "size_bytes": v.size_bytes,
                })).collect::<Vec<_>>()}))
            }
            "files.list" => {
                let files = cloud
                    .list_files(&self.req("product")?, &self.req("collection")?, account)
                    .await?;
                Ok(json!({"files": files.iter().map(file_json).collect::<Vec<_>>()}))
            }
            "files.put" => {
                let bytes = match (self.opt("content_base64"), self.opt("path")) {
                    (Some(b), _) => STANDARD
                        .decode(b.as_bytes())
                        .map_err(|_| bad_input("`content_base64` is not base64."))?,
                    (None, Some(p)) => {
                        fs::read(&p).map_err(|e| bad_input(format!("Can't read `path`: {e}")))?
                    }
                    (None, None) => {
                        return Err(bad_input("Give `content_base64` or `path`."));
                    }
                };
                let f = cloud
                    .put_file(
                        &self.req("product")?,
                        &self.req("collection")?,
                        &bytes,
                        account,
                    )
                    .await?;
                Ok(json!({"file": file_json(&f)}))
            }
            "files.get" => {
                let (product, collection, sha) = (
                    self.req("product")?,
                    self.req("collection")?,
                    self.req("sha256")?,
                );
                let bytes = cloud
                    .download_file(&product, &collection, &sha, account)
                    .await?;
                match self.opt("path") {
                    Some(p) => {
                        fs::write(&p, &bytes)
                            .map_err(|e| bad_input(format!("Can't write `path`: {e}")))?;
                        Ok(json!({"sha256": sha, "size": bytes.len(), "path": p}))
                    }
                    None => Ok(json!({
                        "sha256": sha, "size": bytes.len(), "content_base64": STANDARD.encode(&bytes),
                    })),
                }
            }
            "files.delete" => {
                cloud
                    .delete_file(
                        &self.req("product")?,
                        &self.req("collection")?,
                        &self.req("sha256")?,
                        account,
                    )
                    .await?;
                Ok(json!({}))
            }
            _ => unreachable!(),
        }
    }

    // ── Signed data packs ──

    /// A pack verified against `keys`, cached with its `ETag`: a current
    /// cached copy answers `304`, and offline the cached copy stands.
    async fn feed(&self, op: &str) -> Result<Value, Error> {
        let (product, pack) = (self.req("product")?, self.req("pack")?);
        let cache_only = self.input.get("cache_only").and_then(|v| v.as_bool()) == Some(true);
        if cache_only && op == "feed" {
            return self.cached_feed(&product, &pack);
        }
        let issuer = self.issuer()?;
        let account = self.opt("account_id");
        let auth = match &self.state {
            Some(_) => {
                let a = self.auth()?;
                a.load().await;
                a.signed_in().then_some(a)
            }
            None => None,
        };
        let token = auth.map(|a| a as Arc<dyn AccessTokenSource>);
        let feeds = MerosFeeds::new(issuer, self.transport.clone(), token);
        if op == "feed_versions" {
            return feeds.versions(&product, &pack, account.as_deref()).await;
        }
        let keys = self.keys()?;
        let table: Vec<(&str, &str)> = keys.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        if table.is_empty() {
            return Err(bad_input("Give the product's `keys` to verify packs."));
        }
        let version = self.opt_i64("version")?;
        let state = self.state()?;
        let cache = format!(
            "cache/feed-{}-{}.json",
            file_safe(&product),
            file_safe(&pack)
        );
        // Only the latest version is cached.
        let cached = if version.is_none() {
            state.read_json(&cache)
        } else {
            None
        };
        let answer = |c: &Value, from_cache: bool| -> Result<Value, Error> {
            let signed = c["signed"].as_str().unwrap_or_default();
            let signature = c["signature"].as_str().unwrap_or_default();
            let (header, payload) = verify_pack_for(&table, &product, &pack, signed, signature)
                .map_err(|e| Error::new(None, "verify_failed", format!("Pack: {e}")))?;
            Ok(json!({
                "product": header["product"], "pack": header["pack"],
                "version": header["version"], "kid": header["kid"],
                "issued_at": header["issued_at"], "payload": payload,
                "from_cache": from_cache, "fetched_at": c["fetched_at"],
            }))
        };
        let etag = cached
            .as_ref()
            .and_then(|c| c["etag"].as_str())
            .map(str::to_string);
        match feeds
            .fetch(
                &product,
                &pack,
                version,
                etag.as_deref(),
                account.as_deref(),
            )
            .await
        {
            Ok(FeedResponse::NotModified) => match &cached {
                Some(c) => answer(c, true),
                None => Err(Error::new(
                    Some(304),
                    "bad_response",
                    "Not modified, but nothing cached.",
                )),
            },
            Ok(FeedResponse::Pack(p, etag)) => {
                let c = json!({
                    "signed": p.signed, "signature": p.signature, "etag": etag,
                    "fetched_at": unix_now(),
                });
                let out = answer(&c, false)?;
                if version.is_none() {
                    create_private_dir(&state.path("cache")).map_err(state_error)?;
                    state.write_json(&cache, &c)?;
                }
                Ok(out)
            }
            Err(e) if e.offline() => match &cached {
                Some(c) => answer(c, true),
                None => Err(e),
            },
            Err(e) => Err(e),
        }
    }

    /// The cached latest pack, verified, with no network at all; exit 4
    /// `not_cached` when there is none.
    fn cached_feed(&self, product: &str, pack: &str) -> Result<Value, Error> {
        let keys = self.keys()?;
        let table: Vec<(&str, &str)> = keys.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        if table.is_empty() {
            return Err(bad_input("Give the product's `keys` to verify packs."));
        }
        let state = self.state()?;
        let cache = format!("cache/feed-{}-{}.json", file_safe(product), file_safe(pack));
        let c = state.read_json(&cache).ok_or_else(|| {
            Error::new(
                None,
                "not_cached",
                format!("No copy of {product}/{pack} is cached."),
            )
        })?;
        let (header, payload) = verify_pack_for(
            &table,
            product,
            pack,
            c["signed"].as_str().unwrap_or_default(),
            c["signature"].as_str().unwrap_or_default(),
        )
        .map_err(|e| Error::new(None, "verify_failed", format!("Pack: {e}")))?;
        Ok(json!({
            "product": header["product"], "pack": header["pack"],
            "version": header["version"], "kid": header["kid"],
            "issued_at": header["issued_at"], "payload": payload,
            "from_cache": true, "fetched_at": c["fetched_at"],
        }))
    }

    // ── Support ──

    async fn support(&self, op: &str) -> Result<Value, Error> {
        enum Api {
            Device(SupportApi),
            Account(AccountSupportApi),
        }
        let api = match self.opt("via").as_deref().unwrap_or("device") {
            "device" => {
                let device = self.device()?;
                let base = self.device_base()?;
                let dropped = device.clone();
                let api = SupportApi::new(
                    base,
                    self.opt("app_version").unwrap_or_default(),
                    self.transport.clone(),
                    device,
                );
                // Like the license commands: a device the service doesn't
                // know holds no license of it.
                Api::Device(api.on_device_rejected(move |code| {
                    if code == "unknown_device" {
                        dropped.clear_token();
                    }
                }))
            }
            "account" => {
                let auth: Arc<dyn AccessTokenSource> = self.signed_in().await?;
                Api::Account(AccountSupportApi::new(
                    self.issuer()?,
                    self.req("product")?,
                    self.transport.clone(),
                    auth,
                ))
            }
            other => {
                return Err(bad_input(format!(
                    "`via` is `device` or `account`, not `{other}`."
                )));
            }
        };
        match op {
            "create" => {
                let (subject, message) = (self.req("subject")?, self.req("message")?);
                let diag = self.opt("diagnostics");
                let t = match &api {
                    Api::Device(a) => a.create(&subject, &message, diag.as_deref()).await?,
                    Api::Account(a) => a.create(&subject, &message, diag.as_deref()).await?,
                };
                Ok(json!({"ticket": ticket_json(&t)}))
            }
            "list" => {
                let t = match &api {
                    Api::Device(a) => a.list().await?,
                    Api::Account(a) => a.list().await?,
                };
                Ok(json!({"tickets": t.iter().map(ticket_json).collect::<Vec<_>>()}))
            }
            "thread" => {
                let id = self.req("ticket_id")?;
                let t = match &api {
                    Api::Device(a) => a.thread(&id).await?,
                    Api::Account(a) => a.thread(&id).await?,
                };
                Ok(thread_json(&t))
            }
            "reply" => {
                let (id, message) = (self.req("ticket_id")?, self.req("message")?);
                let t = match &api {
                    Api::Device(a) => a.reply(&id, &message).await?,
                    Api::Account(a) => a.reply(&id, &message).await?,
                };
                Ok(json!({"ticket": ticket_json(&t)}))
            }
            _ => unreachable!(),
        }
    }

    // ── Events ──

    async fn events(&self, op: &str) -> Result<Value, Error> {
        let state = self.state()?;
        let outbox = state.path("events").join("outbox.json");
        if op == "clear" {
            // Drops what's waiting without sending it: nothing leaves.
            let waiting = fs::read(&outbox)
                .ok()
                .and_then(|b| serde_json::from_slice::<Vec<Value>>(&b).ok())
                .map_or(0, |v| v.len());
            if outbox.exists() {
                write_private(&outbox, b"[]").map_err(state_error)?;
            }
            return Ok(json!({"cleared": waiting, "pending": 0}));
        }
        let own = |e: &Value| e["source"]["product"].as_str() == self.opt("product").as_deref();
        if op == "configure" {
            let hub = match self.input.get("hub") {
                None => {
                    let kept = state.read_json_strict(EVENTS_HUB)?;
                    return Ok(json!({"hub": kept.map_or(json!("off"), |k| k["hub"].clone())}));
                }
                Some(Value::Null) => json!("off"),
                Some(h) => h.clone(),
            };
            if hub == "off" {
                state.remove(EVENTS_HUB);
            } else {
                self.local_hub(&hub, None)?;
                let waiting: Vec<Value> = fs::read(&outbox)
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok())
                    .unwrap_or_default();
                if !waiting.iter().all(own) {
                    return Err(bad_input(
                        "Other products' events wait here, and a local hub takes only this \
                         product's: run events.flush or events.clear first.",
                    ));
                }
                state.write_json(EVENTS_HUB, &json!({"hub": hub}))?;
            }
            return Ok(json!({"hub": hub}));
        }
        let configured = state.read_json_strict(EVENTS_HUB)?;
        if configured.is_some() && op == "relay" {
            return Err(bad_input(
                "events.relay can't be used with a local hub configured: it takes only this \
                 product's own events.",
            ));
        }
        let account = match (op, self.opt("account_id")) {
            ("relay", Some(id)) => {
                if !id.bytes().all(|b| b.is_ascii_graphic()) {
                    return Err(bad_input(
                        "`account_id` has no spaces or control characters.",
                    ));
                }
                Some(id)
            }
            _ => None,
        };
        let mut collectors = self.collectors(account, configured.is_some()).await?;
        let mut hub = None;
        if let Some(c) = &configured {
            let same = c["for"] == self.hub_is_for()?;
            let kept = same.then_some(&c["kept"]);
            hub = Some((Arc::new(self.local_hub(&c["hub"], kept)?), collectors.pop()));
        }
        let emitter = Emitter::open(
            EmitterConfig {
                dir: state.path("events"),
                product: self.req("product")?,
                version: self.opt("app_version").unwrap_or_default(),
                edition: self.opt("edition"),
                site: self.opt("site"),
            },
            collectors,
            self.transport.clone(),
        )
        .map_err(state_error)?;
        if let Some((hub, cloud)) = &hub {
            emitter.connect_hub(self.opt("site"), hub.clone(), cloud.clone());
        }
        let kept: Vec<Envelope> = fs::read(&outbox)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        emitter.requeue(kept);
        if op == "relay" {
            let events = match self.input.get("events") {
                Some(Value::Array(a)) => a.clone(),
                _ => return Err(bad_input("`events` must be an array of envelopes.")),
            };
            for (i, e) in events.into_iter().enumerate() {
                let envelope: Envelope = serde_json::from_value(e).map_err(|err| {
                    bad_input(format!("events[{i}] is not an Envelope v1 event: {err}"))
                })?;
                emitter
                    .relay(envelope)
                    .map_err(|err| bad_input(format!("events[{i}]: {err}")))?;
            }
        }
        if op == "send" {
            let events = match self.input.get("events") {
                Some(Value::Array(a)) => a.clone(),
                _ => return Err(bad_input("`events` must be an array.")),
            };
            for e in &events {
                emitter.emit(event_from(e)?);
            }
        }
        let flush =
            op == "flush" || self.input.get("flush").and_then(|v| v.as_bool()) != Some(false);
        let report = if flush {
            Some(emitter.flush().await)
        } else {
            None
        };
        let left = emitter.pending_events();
        let bytes = serde_json::to_vec(&left).map_err(state_error)?;
        write_private(&outbox, &bytes).map_err(state_error)?;
        let mut out = json!({"instance": emitter.instance(), "pending": left.len()});
        if let (Some((hub, _)), Some(c)) = (&hub, &configured) {
            let now = hub.state().await;
            out["hub"] = json!({
                "relay_device_id": now.relay_device_id(),
                "away": now.away().map(|(until, e)| json!({
                    "until": until, "code": e.code, "message": e.message, "status": e.status,
                })),
            });
            let next = json!({"hub": c["hub"], "for": self.hub_is_for()?, "kept": now});
            if next != *c {
                state.write_json(EVENTS_HUB, &next)?;
            }
        }
        if let Some(r) = report {
            out["delivered"] = json!(r.delivered);
            out["accepted"] = json!(r.accepted);
            out["duplicates"] = json!(r.duplicates);
            out["rejected"] = json!(r.rejected);
            out["failed"] = json!(r.failed);
            out["refused"] = json!(r.refused);
            if let Some(e) = &r.error {
                out["delivery_error"] = json!({
                    "code": self.without_tokens(&e.code),
                    "message": self.without_tokens(&e.message),
                    "status": e.status,
                });
                if let Some(s) = e.retry_after {
                    out["delivery_error"]["retry_after"] = json!(s);
                }
            }
        }
        Ok(out)
    }

    /// Who the kept hub state is about: another product or device starts
    /// afresh.
    fn hub_is_for(&self) -> Result<Value, Error> {
        Ok(json!([self.req("product")?, self.device()?.id]))
    }

    /// The local hub `events.configure` was given, going on from `kept`.
    fn local_hub(&self, hub: &Value, kept: Option<&Value>) -> Result<LocalHub, Error> {
        let known =
            match hub {
                Value::String(s) if s == "auto" => None,
                Value::Object(r) => Some(relay_from_input(r).ok_or_else(|| {
                    bad_input("`hub` needs `id` and `host` (and `port`, `path`).")
                })?),
                _ => {
                    return Err(bad_input(
                        "`hub` is \"auto\", \"off\" or the hub's {id, host, port, path}.",
                    ));
                }
            };
        let keys = self.keys()?;
        if keys.is_empty() {
            return Err(bad_input(
                "A local hub is checked against `keys`; give the product's keys.",
            ));
        }
        let client = crate::InstanceClient::new(
            self.issuer().unwrap_or_default(),
            self.req("product")?,
            keys,
            self.transport.clone(),
            self.device()?,
        );
        let mut options = HubOptions::lan(Arc::new(HeldGrants(self.state()?)));
        if let Some(fake) = &self.fake {
            options.finder = fake.relay_finder();
            options.connector = fake.hub_connector();
        }
        if known.is_some() {
            options.finder = Arc::new(crate::channel::KnownRelay(known));
        }
        let kept = kept
            .and_then(|k| serde_json::from_value(k.clone()).ok())
            .unwrap_or_default();
        Ok(LocalHub::new(Arc::new(client), options).resume(kept))
    }

    /// `s` with no collector's token in it, should a collector's answer
    /// repeat the one it was sent.
    fn without_tokens(&self, s: &str) -> String {
        let list = self.input.get("collectors").and_then(|v| v.as_array());
        list.into_iter()
            .flatten()
            .filter_map(|c| c["token"].as_str().filter(|t| !t.is_empty()))
            .fold(s.to_string(), |s, t| s.replace(t, "***"))
    }

    /// `collectors`: `[{"url": ..., "auth": "signin" | "token" | "none"}]`,
    /// with the collector's own `token` for `token`; default the issuer with
    /// the signed-in session. The token is used from the input only: nothing
    /// here stores or repeats it. `account` goes with every delivery to a
    /// `signin` collector. With a `hub` there is at most one, the cloud: it
    /// takes no `token`, and a missing sign-in matters only once it is used.
    async fn collectors(
        &self,
        account: Option<String>,
        hub: bool,
    ) -> Result<Vec<Collector>, Error> {
        let list = match self.input.get("collectors") {
            Some(Value::Array(a)) => a.clone(),
            None | Some(Value::Null) => vec![json!({"url": self.issuer()?, "auth": "signin"})],
            _ => return Err(bad_input("`collectors` must be an array.")),
        };
        if hub && (list.len() > 1 || list.iter().any(|c| c["auth"] == "token")) {
            return Err(bad_input(
                "With a local hub configured, `collectors` names at most one, the cloud. For an \
                 endpoint with its own token, turn the hub off with events.configure.",
            ));
        }
        let mut out = Vec::new();
        for c in list {
            let url = c["url"]
                .as_str()
                .ok_or_else(|| bad_input("Each collector needs a `url`."))?
                .to_string();
            let token: Option<Arc<dyn AccessTokenSource>> = match c["auth"]
                .as_str()
                .unwrap_or("signin")
            {
                "signin" => Some(match (self.signed_in().await, &account) {
                    (Ok(auth), Some(id)) => Arc::new(ForAccount(auth, id.clone())),
                    (Ok(auth), None) => auth,
                    (Err(e), _) if hub => Arc::new(NoSignIn(e)),
                    (Err(e), _) => return Err(e),
                }),
                "token" => {
                    let token = c["token"]
                            .as_str()
                            .filter(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_graphic()))
                            .ok_or_else(|| {
                                bad_input("A collector with `auth` `token` needs its `token`, with no spaces.")
                            })?;
                    Some(Arc::new(StaticToken(token.to_string())))
                }
                "none" => None,
                other => {
                    return Err(bad_input(format!(
                        "Collector `auth` is `signin`, `token` or `none`, not `{other}`."
                    )));
                }
            };
            out.push(Collector { url, token });
        }
        Ok(out)
    }
}

/// The signed-in user's token, for events sent for one of their accounts.
struct ForAccount(Arc<MerosAuth>, String);

impl AccessTokenSource for ForAccount {
    fn access_token(&self, force: bool) -> BoxFuture<'_, Result<String, Error>> {
        Box::pin(self.0.access_token(force))
    }

    fn events_account(&self) -> Option<String> {
        Some(self.1.clone())
    }
}

/// The cloud beside a local hub while nobody is signed in: events the hub
/// doesn't take wait.
struct NoSignIn(Error);

impl AccessTokenSource for NoSignIn {
    fn access_token(&self, _force: bool) -> BoxFuture<'_, Result<String, Error>> {
        Box::pin(async { Err(self.0.clone()) })
    }
}

/// `s` as a file-name part: anything but letters, digits, `.`, `_` and `-`
/// becomes `_`.
/// Where `instance.members` keeps the last good members statement.
const MEMBERS: &str = "members.json";

/// Where `events.configure` keeps the local hub, and the event commands
/// where they stand with it.
const EVENTS_HUB: &str = "events-hub.json";

/// Where `instance.relay.grant` keeps the grants it made.
const RELAY_GRANTS: &str = "relay-grants.json";

/// A relay grant as the helper reports it; `made` says whether this call
/// made it.
fn grant_view(g: &crate::RelayGrant, now: i64, made: Option<bool>) -> Value {
    let mut v = json!({
        "grant_id": g.grant_id,
        "relay_device_id": g.relay_device_id,
        "issued_at": g.issued_at,
        "expires_at": g.expires_at,
        "renew_at": g.renew_at(),
        "due": g.due(now),
        "expired": now >= g.expires_at,
        "grant": g.body,
    });
    if let Some(m) = made {
        v["made"] = json!(m);
    }
    v
}

/// Keeps a statement unless a newer one is held; whether it was kept.
fn keep_members(state: &State, a: &crate::MembersAnswer) -> Result<bool, Error> {
    let held = state
        .read_json(MEMBERS)
        .and_then(|c| payload_of(c["statement"].as_str()?))
        .and_then(|p| p["iat"].as_i64());
    if held.is_some_and(|iat| iat > a.members.iat) {
        return Ok(false);
    }
    state.write_json(
        MEMBERS,
        &json!({"statement": a.statement, "version": a.members.version}),
    )?;
    Ok(true)
}

/// A members statement as a channel line.
fn members_line(a: &crate::MembersAnswer, via: &str, kept: bool) -> Value {
    let mut out = members_view(&a.members);
    out["event"] = json!("members");
    out["via"] = json!(via);
    out["unchanged"] = json!(a.unchanged);
    out["kept"] = json!(kept);
    out
}

/// A verified channel message as a line, its statement kept.
fn message_line(m: crate::ChannelMessage, state: &State) -> Result<Value, Error> {
    use crate::ChannelMessage as M;
    Ok(match m {
        M::MembersUpdated(a) => members_line(&a, "members.updated", keep_members(state, &a)?),
        M::StatementRenewed(a) => members_line(&a, "statement.renewed", keep_members(state, &a)?),
        M::RelayRevoked {
            grant_id,
            relay_device_id,
        } => {
            json!({"event": "relay.revoked", "grant_id": grant_id, "relay_device_id": relay_device_id})
        }
        M::Other(m) => json!({"event": "ignored", "type": m.kind, "id": m.id}),
    })
}

// ───────────────────────────── The instance channel ─────────────────────────────

/// A device key held in memory, so a long-running command doesn't hold the
/// state directory's lock.
struct MemSigner {
    id: String,
    seed: Option<[u8; 32]>,
}

impl MemSigner {
    /// No key: for calls that sign nothing.
    fn none() -> MemSigner {
        MemSigner {
            id: String::new(),
            seed: None,
        }
    }
}

impl DeviceSigner for MemSigner {
    fn identity(&self) -> Option<DeviceIdentity> {
        Some(DeviceIdentity {
            id: self.id.clone(),
            pubkey: meros_entitlement::public_key(self.seed.as_ref()?),
        })
    }

    fn sign(&self, method: &str, path: &str, ts: i64) -> Option<String> {
        let seed = self.seed.as_ref()?;
        Some(meros_entitlement::sign_request(
            seed, method, path, &self.id, ts,
        ))
    }

    fn sign_message(&self, message: &str) -> Option<String> {
        Some(meros_entitlement::sign_message(
            self.seed.as_ref()?,
            message,
        ))
    }
}

/// Runs `f` on the fake kept in `dir`, under its lock, and saves it.
fn with_fake_file<R>(
    dir: &Path,
    f: impl FnOnce(&mut crate::fake::FakeState) -> R,
) -> Result<R, Error> {
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("fake.lock"))
        .map_err(state_error)?;
    lock.lock().map_err(state_error)?;
    let path = dir.join("fake.json");
    let mut state: crate::fake::FakeState = match fs::read(&path) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map_err(|e| state_error(format!("fake.json: {e}")))?
        }
        Err(_) => {
            let mut s = crate::fake::FakeState::default();
            s.signed_tokens = true;
            s
        }
    };
    let r = f(&mut state);
    let bytes = serde_json::to_vec_pretty(&state).map_err(state_error)?;
    write_private(&path, &bytes).map_err(state_error)?;
    Ok(r)
}

/// Relay grants in the state directory's `relay-grants.json`, locked only
/// for each read or write.
struct FileGrants {
    dir: String,
    input: Map<String, Value>,
}

/// The same grants, for a call that holds the lock for its whole length.
struct HeldGrants(Arc<State>);

/// Whichever way the state directory is held.
trait GrantsFile: Send + Sync {
    fn with(&self, f: impl FnOnce(&mut Vec<crate::RelayGrant>) -> bool);
}

impl GrantsFile for FileGrants {
    fn with(&self, f: impl FnOnce(&mut Vec<crate::RelayGrant>) -> bool) {
        let Ok(source) = KeySource::from_input(&self.input, &self.dir) else {
            return;
        };
        if let Ok(state) = State::open(&self.dir, &source) {
            HeldGrants(Arc::new(state)).with(f);
        }
    }
}

impl GrantsFile for HeldGrants {
    fn with(&self, f: impl FnOnce(&mut Vec<crate::RelayGrant>) -> bool) {
        let state = &self.0;
        let mut grants: Vec<crate::RelayGrant> = state
            .read_json(RELAY_GRANTS)
            .and_then(|v| serde_json::from_value(v["grants"].clone()).ok())
            .unwrap_or_default();
        if f(&mut grants) {
            let _ = state.write_json(RELAY_GRANTS, &json!({"grants": grants}));
        }
    }
}

impl<T: GrantsFile> crate::channel::GrantStore for T {
    fn get(&self, relay_device_id: &str) -> Option<crate::RelayGrant> {
        let mut found = None;
        self.with(|g| {
            found = g
                .iter()
                .find(|x| x.relay_device_id == relay_device_id)
                .cloned();
            false
        });
        found
    }

    fn put(&self, grant: crate::RelayGrant) {
        self.with(|g| {
            g.retain(|x| x.relay_device_id != grant.relay_device_id);
            g.push(grant);
            true
        });
    }

    fn remove(&self, grant_id: &str) {
        self.with(|g| {
            let before = g.len();
            g.retain(|x| x.grant_id != grant_id);
            g.len() != before
        });
    }
}

/// The fake kept in a state directory, loaded and saved for each request,
/// so other calls can change it while a stream runs.
struct FileFake {
    dir: PathBuf,
}

impl Transport for FileFake {
    fn send(
        &self,
        request: crate::HttpRequest,
    ) -> BoxFuture<'_, Result<crate::HttpResponse, Error>> {
        let r = with_fake_file(&self.dir, |st| {
            let fake = crate::fake::FakeMeros::with_state(std::mem::take(st));
            let response = fake.answer(request);
            *st = std::mem::take(&mut *fake.state());
            response
        });
        Box::pin(async move { r? })
    }
}

/// Runs a [`STREAMING`] command, handing each line to `line` as it comes,
/// and returns the final outcome: for `instance.channel`, `{"event":
/// "stopped"}` after `duration` seconds (when given; otherwise it runs until
/// the process ends).
///
/// `instance.channel` keeps the instance on its channel: lines are
/// `connected`, `members` (with `via`: `catch_up`, `members.updated` or
/// `statement.renewed`; the statement is kept as `instance.members` keeps
/// it), `relay.revoked`, `ignored` (a type this helper doesn't know),
/// `refused` (a message that didn't verify) and `disconnected` (with the
/// error and `retry_in` seconds). The state directory is locked only while
/// something is written to it.
pub async fn run_stream(
    command: &str,
    input: Value,
    transport: Arc<dyn Transport>,
    line: &mut dyn FnMut(Value),
) -> Outcome {
    if !STREAMING.contains(&command) {
        return failure(bad_input(format!("{command} doesn't stream.")));
    }
    let Value::Object(mut input) = input else {
        return failure(bad_input("The input must be a JSON object."));
    };
    match channel_stream(&mut input, transport, line).await {
        Ok(v) => success(v),
        Err(e) => failure(e),
    }
}

/// A relay the caller names: `{id, host, port?, path?, key?}`.
fn relay_from_input(r: &Map<String, Value>) -> Option<crate::channel::RelayEndpoint> {
    let text = |k: &str| {
        let v = r.get(k).and_then(|v| v.as_str());
        v.unwrap_or_default().to_string()
    };
    let mut txt: HashMap<String, String> = ["id", "key", "path"]
        .map(|k| (k.to_string(), text(k)))
        .into();
    txt.insert("v".into(), "1".into());
    txt.insert("events".into(), "1".into());
    let port = match r.get("port") {
        None | Some(Value::Null) => 443,
        Some(p) => u16::try_from(p.as_u64()?).ok()?,
    };
    crate::channel::RelayEndpoint::from_events_record(&text("host"), port, &txt)
}

async fn channel_stream(
    input: &mut Map<String, Value>,
    transport: Arc<dyn Transport>,
    line: &mut dyn FnMut(Value),
) -> Result<Value, Error> {
    use crate::channel::{ChannelUpdate, InstanceChannel, WsConnector};
    let dir = input
        .get("state_dir")
        .and_then(|v| v.as_str())
        .filter(|d| !d.is_empty())
        .map(str::to_string)
        .ok_or_else(|| bad_input("Missing input field `state_dir`."))?;
    let duration = match input.get("duration") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_f64()
                .filter(|d| *d > 0.0)
                .map(std::time::Duration::from_secs_f64)
                .ok_or_else(|| bad_input("`duration` is a number of seconds."))?,
        ),
    };
    let fake = input.get("issuer").and_then(|v| v.as_str()) == Some(FAKE_ISSUER);
    // `relay`: "auto" (the default: the venue's relay when one is found),
    // "off", or the relay itself.
    let known_relay = match input.get("relay") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s == "auto" => None,
        Some(Value::String(s)) if s == "off" => Some(None),
        Some(Value::Object(r)) => {
            let ep = relay_from_input(r)
                .filter(|ep| !ep.key.is_empty())
                .ok_or_else(|| {
                    bad_input("`relay` needs `id`, `host` and `key` (and `port`, `path`).")
                })?;
            Some(Some(ep))
        }
        _ => {
            return Err(bad_input(
                "`relay` is \"auto\", \"off\" or the relay's {id, host, port, path, key}.",
            ));
        }
    };
    type Parts = (
        Arc<dyn Transport>,
        Arc<dyn crate::channel::Connector>,
        Arc<dyn crate::channel::RelayFinder>,
        Arc<dyn Transport>,
        Arc<dyn crate::channel::Connector>,
    );
    let (transport, connector, finder, relay_transport, relay_connector): Parts = if fake {
        create_private_dir(Path::new(&dir)).map_err(state_error)?;
        input.insert("issuer".into(), json!(FAKE_ORIGIN));
        let at = PathBuf::from(&dir);
        let access: crate::fake::FakeStateAccess =
            Arc::new(move |f: &mut dyn FnMut(&mut crate::fake::FakeState)| {
                let _ = with_fake_file(&at, |st| f(st));
            });
        let file: Arc<dyn Transport> = Arc::new(FileFake {
            dir: PathBuf::from(&dir),
        });
        let sockets = crate::fake::fake_connector(access.clone());
        (
            file.clone(),
            sockets.clone(),
            crate::fake::fake_relay_finder(access),
            file,
            sockets,
        )
    } else {
        (
            transport,
            Arc::new(WsConnector::new()),
            Arc::new(crate::channel::MdnsRelayFinder::new()),
            crate::channel::lan_transport(),
            Arc::new(WsConnector::lan()),
        )
    };
    let path = match known_relay {
        Some(None) => crate::channel::ChannelPath::Direct,
        found => crate::channel::ChannelPath::Relay(Arc::new(crate::channel::RelayOptions {
            finder: match found {
                Some(Some(ep)) => Arc::new(crate::channel::KnownRelay(Some(ep))),
                _ => finder,
            },
            transport: relay_transport,
            connector: relay_connector,
            grants: Arc::new(FileGrants {
                dir: dir.clone(),
                input: input.clone(),
            }),
            retry_after: std::time::Duration::from_secs(300),
        })),
    };
    let source = KeySource::from_input(input, &dir)?;

    // What the run needs from the state directory, then let it go.
    let (client, version) = {
        let ctx = Ctx::open(input.clone(), transport.clone(), None, false)?;
        let product = ctx.req("product")?;
        let keys = ctx.keys()?;
        if keys.is_empty() {
            return Err(bad_input(
                "Members statements are verified against `keys`; give the product's keys.",
            ));
        }
        let device = ctx.device()?;
        let signer = MemSigner {
            id: device.id.clone(),
            seed: Some(device.seed),
        };
        let version = ctx
            .state()?
            .read_json(MEMBERS)
            .and_then(|c| c["version"].as_str().map(str::to_string));
        let client =
            crate::InstanceClient::new(ctx.issuer()?, product, keys, transport, Arc::new(signer));
        (Arc::new(client), version)
    };

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let channel = InstanceChannel::new(client, connector).with_path(path);
    let task = tokio::spawn(async move { channel.run(version, tx).await });
    let deadline = duration.map(|d| tokio::time::Instant::now() + d);
    loop {
        let update = match deadline {
            Some(at) => match tokio::time::timeout_at(at, rx.recv()).await {
                Ok(u) => u,
                Err(_) => break,
            },
            None => rx.recv().await,
        };
        let Some(update) = update else { break };
        let out = match update {
            ChannelUpdate::Connected {
                socket_id,
                channel,
                relay,
            } => {
                json!({"event": "connected", "socket_id": socket_id, "channel": channel, "relay": relay})
            }
            ChannelUpdate::RelayStatus { grant_id, status } => {
                json!({"event": "relay.status", "grant_id": grant_id, "status": status})
            }
            ChannelUpdate::GrantMade { grant } => {
                let mut v = grant_view(&grant, unix_now(), Some(true));
                v["event"] = json!("grant.made");
                v
            }
            ChannelUpdate::Members { answer, via } => {
                let state = State::open(&dir, &source)?;
                members_line(&answer, via.as_str(), keep_members(&state, &answer)?)
            }
            ChannelUpdate::RelayRevoked {
                grant_id,
                relay_device_id,
            } => {
                let state = State::open(&dir, &source)?;
                if let Some(v) = state.read_json(RELAY_GRANTS) {
                    let mut grants: Vec<crate::RelayGrant> =
                        serde_json::from_value(v["grants"].clone()).unwrap_or_default();
                    let before = grants.len();
                    grants.retain(|g| g.grant_id != grant_id);
                    if grants.len() != before {
                        state.write_json(RELAY_GRANTS, &json!({"grants": grants}))?;
                    }
                }
                json!({"event": "relay.revoked", "grant_id": grant_id, "relay_device_id": relay_device_id})
            }
            ChannelUpdate::Ignored { kind } => json!({"event": "ignored", "type": kind}),
            ChannelUpdate::Refused { reason } => json!({"event": "refused", "reason": reason}),
            ChannelUpdate::Disconnected { error, retry_in } => json!({
                "event": "disconnected",
                "error": failure(error).output["error"].clone(),
                "retry_in": retry_in.as_secs_f64(),
            }),
        };
        line(out);
    }
    drop(rx);
    let _ = task.await;
    Ok(json!({"event": "stopped"}))
}

/// A verified members statement as the helper reports it.
fn members_view(s: &crate::MembersStatement) -> Value {
    json!({
        "enabled": s.enabled,
        "reason": s.reason,
        "account_id": s.account_id,
        "account_name": s.account_name,
        "roles": s.roles,
        "default_role": s.default_role,
        "admin_role": s.admin_role,
        "members": s.members,
        "version": s.version,
        "issued_at": s.iat,
        "expires_at": s.exp,
        "expired": s.expired(unix_now()),
    })
}

/// Where `device.register` keeps the registration and the session that
/// made it.
const REGISTRATION: &str = "device-registration.json";

/// Checks a browser sign-in's redirect: absolute, with no fragment or
/// userinfo; https, or plain http to a loopback address for a desktop app.
/// Returns whether it is a loopback redirect.
fn check_redirect(uri: &str) -> Result<bool, Error> {
    let u =
        url::Url::parse(uri).map_err(|_| bad_input("`redirect_uri` must be an absolute URL."))?;
    if u.fragment().is_some() || !u.username().is_empty() || u.password().is_some() {
        return Err(bad_input(
            "`redirect_uri` may have no fragment or userinfo.",
        ));
    }
    let loopback = match u.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    match u.scheme() {
        "https" => Ok(loopback),
        "http" if loopback => Ok(true),
        _ => Err(bad_input(
            "`redirect_uri` must be https, or http to a loopback address.",
        )),
    }
}

/// Opens `url` in the system browser, best effort.
fn open_browser(url: &str) {
    let mut command = if cfg!(windows) {
        let mut c = std::process::Command::new("rundll32");
        c.args(["url.dll,FileProtocolHandler", url]);
        c
    } else if cfg!(target_os = "macos") {
        let mut c = std::process::Command::new("open");
        c.arg(url);
        c
    } else {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(url);
        c
    };
    let _ = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

fn file_safe(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_start_matches('.')
        .to_string()
}

fn user_json(u: &MerosUser) -> Value {
    json!({
        "id": u.id, "name": u.name, "email": u.email, "email_verified": u.email_verified,
    })
}

fn file_json(f: &crate::MerosFile) -> Value {
    json!({
        "sha256": f.sha256, "size": f.size, "status": f.status,
        "created": f.created, "download_url": f.download_url,
    })
}

fn ticket_json(t: &SupportTicket) -> Value {
    let status = match t.status {
        crate::support::TicketStatus::Open => "open",
        crate::support::TicketStatus::Pending => "pending",
        crate::support::TicketStatus::Closed => "closed",
    };
    json!({
        "id": t.id, "subject": t.subject, "status": status,
        "created_at": t.created_at, "last_message_at": t.last_message_at,
    })
}

fn thread_json(t: &SupportThread) -> Value {
    json!({
        "ticket": ticket_json(&t.ticket),
        "messages": t.messages.iter().map(|m| json!({
            "author": if m.from_support { "support" } else { "you" },
            "body": m.body,
            "at": m.at,
        })).collect::<Vec<_>>(),
    })
}

fn event_from(e: &Value) -> Result<Event, Error> {
    let kind = e["type"]
        .as_str()
        .ok_or_else(|| bad_input("Each event needs a `type`."))?;
    let severity: Severity = serde_json::from_value(
        e.get("severity").cloned().unwrap_or(json!("info")),
    )
    .map_err(|_| bad_input("`severity` is debug, info, notice, warning, error or critical."))?;
    let mut event = Event::new(kind, severity);
    if let Some(s) = e.get("subject").filter(|v| !v.is_null()) {
        event.subject = Some(
            serde_json::from_value::<Subject>(s.clone())
                .map_err(|_| bad_input("`subject` needs `kind` and `id`."))?,
        );
    }
    if let Some(a) = e.get("actor").filter(|v| !v.is_null()) {
        event.actor = Some(
            serde_json::from_value::<Actor>(a.clone())
                .map_err(|_| bad_input("`actor` needs `kind`."))?,
        );
    }
    if let Some(Value::Object(attrs)) = e.get("attrs") {
        event.attrs = attrs.clone();
    }
    event.trace = e["trace"].as_str().map(str::to_string);
    if let Some(t) = e.get("occurred_at").filter(|v| !v.is_null()) {
        let t = t
            .as_str()
            .filter(|t| parse_rfc3339(t).is_some())
            .ok_or_else(|| bad_input("`occurred_at` must be an RFC 3339 time."))?;
        event.occurred_at = Some(t.to_string());
    }
    Ok(event)
}
