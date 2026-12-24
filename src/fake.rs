//! A fake of the Meros services, in memory, as a [`Transport`]: hand it to
//! the clients in an app's tests and nothing leaves the process.
//!
//! It answers OAuth with PKCE and rotating refresh tokens, the device license
//! API (activate, renew, release, offline activate, App Store redeem, sign-in
//! claim with TOTP, claim with the app's sign-in, seats and seat release),
//! profiles, versioned documents, files through a signed-URL bucket, accounts,
//! entitlements, support tickets, push tokens and event ingest. Device
//! signatures are checked for real. Knobs on [`FakeState`] make it refuse:
//! no free seats, a claim refusal, expired access tokens, a full file quota,
//! damaged uploads, a revoked seat.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use meros_entitlement::testing::mint;
use meros_entitlement::{public_key, sign_message};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::Error;
use crate::cloud::file_hash;
use crate::events::{ACCOUNT_HEADER, rfc3339_ms};
use crate::http::{BoxFuture, HttpRequest, HttpResponse, Transport, unix_now};
use crate::instance::RelayUses;

/// Where the fake's signed upload and download URLs point.
pub const BUCKET_HOST: &str = "bucket.test";
/// The `kid` the fake signs Server statements with.
pub const SERVER_KID: &str = "fake-server-1";
const SERVER_SEED: [u8; 32] = [9; 32];

/// The fake's Server statement key table, for [`crate::verify_licence`].
pub fn server_keys() -> Vec<(&'static str, String)> {
    vec![(SERVER_KID, public_key(&SERVER_SEED))]
}

/// The `kid` the fake signs entitlement tokens with when
/// [`FakeState::signed_tokens`] is on.
pub const ENTITLEMENT_KID: &str = "fake-entitlement-1";
const ENTITLEMENT_SEED: [u8; 32] = [7; 32];

/// The fake's entitlement token key table.
pub fn entitlement_keys() -> Vec<(&'static str, String)> {
    vec![(ENTITLEMENT_KID, public_key(&ENTITLEMENT_SEED))]
}

/// How long the fake's signed entitlement tokens last.
pub const ENTITLEMENT_LIFETIME: i64 = 30 * 86_400;

/// The personal account's id.
pub const PERSONAL: &str = "acct-personal";

/// One stored document version.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocVersion {
    pub version: i64,
    pub body: Value,
}

/// A support ticket in the fake.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FakeTicket {
    pub id: String,
    pub device_id: String,
    pub subject: String,
    pub status: String,
    pub created_at: i64,
    pub last_message_at: i64,
    /// `(author, body, at)`, author `you` or `support`.
    pub messages: Vec<(String, String, i64)>,
    pub diagnostics: Option<String>,
}

/// Makes an entitlement token for a device id.
pub type Mint = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// Everything the fake knows, and the knobs that change its answers. It
/// serializes, so a fake can be kept between processes (the command-line
/// helper's fake mode); `mint` and `requests` aren't kept.
#[derive(Serialize, Deserialize)]
#[serde(default)]
pub struct FakeState {
    /// Feature flags `/v1/entitlements` reports.
    pub features: BTreeSet<String>,
    /// A team the user belongs to, if any.
    pub team: Option<String>,
    /// Licenses free for devices to claim.
    pub free_seats: i64,
    /// Whether the user may release seats.
    pub can_release: bool,
    /// Devices holding licenses, as `GET …/v1/account/seats` lists them.
    pub seats: Vec<Value>,
    /// Device ids whose seats were released or revoked; they get
    /// `410 seat_revoked` at their next renewal, once. Activating or
    /// claiming again is allowed.
    pub released: HashSet<String>,
    /// License keys that activate.
    pub license_keys: HashSet<String>,
    /// The account each key belongs to; unlisted keys are the personal
    /// account's.
    pub key_accounts: HashMap<String, String>,
    /// Suspended keys (reversible): activation and renewal are refused with
    /// `403 license_key_disabled`, and a device keeps its token.
    pub suspended_keys: HashSet<String>,
    /// Server keys and the account owning each (`UNOWNED` for a guest
    /// store purchase). One instance at a time per key; no offline
    /// activation.
    pub server_keys: HashMap<String, String>,
    /// Which instance holds each Server key.
    pub server_key_holders: HashMap<String, String>,
    /// Whether login tokens carry `licenses:activate`; without it
    /// `/v1/server/activate` answers `403 insufficient_scope`.
    pub licenses_scope: bool,
    /// The `updates_until` Server statements carry.
    pub updates_until: String,
    /// Keys no account owns yet (a guest purchase). A device activated with
    /// one, or through the App Store, holds an unowned seat that the next
    /// account claim adopts into the signed-in account.
    pub unowned_keys: HashSet<String>,
    /// Revoked or refunded keys: activation is refused with
    /// `403 license_key_disabled`; renewal answers `410 seat_revoked`.
    pub revoked_keys: HashSet<String>,
    /// The key each device activated with.
    pub device_keys: HashMap<String, String>,
    /// Activated devices: id → public key.
    pub devices: HashMap<String, String>,
    /// `(email, password)` that sign in for the seat claim.
    pub credentials: Option<(String, String)>,
    /// Whether that sign-in asks for a TOTP, and the code that passes.
    pub totp: Option<String>,
    /// Refuses the next claims with this status and code, such as
    /// `(403, "email_not_verified")`.
    pub claim_refusal: Option<(u16, String)>,
    /// Makes entitlement tokens for a device id; default `ent-{id}-{n}`.
    #[serde(skip)]
    pub mint: Option<Mint>,
    /// Stored files, by `account/product/collection/sha256`.
    pub files: BTreeMap<String, Vec<u8>>,
    /// The largest file accepted.
    pub file_cap: usize,
    /// The most an account may store in files, in all.
    pub file_quota: usize,
    /// Damages every upload in the bucket.
    pub damage_uploads: bool,
    /// Collections that take files.
    pub file_collections: BTreeSet<String>,
    pub profiles: BTreeMap<String, Map<String, Value>>,
    pub profile_times: BTreeMap<String, i64>,
    /// `account/product/collection/key` → versions, oldest first.
    pub docs: BTreeMap<String, Vec<DocVersion>>,
    pub deleted: BTreeSet<String>,
    pub tickets: Vec<FakeTicket>,
    /// `(device_id, platform, token)`.
    pub push_tokens: Vec<(String, String, String)>,
    /// Refuses support requests with `429 rate_limited`.
    pub support_rate_limited: bool,
    /// Products the signed-in ticket API refuses as `unknown_product`.
    pub unknown_products: BTreeSet<String>,
    /// Whether signed-in tokens carry `support:write`; without it the
    /// signed-in ticket API answers `403 insufficient_scope`.
    pub support_scope: bool,
    /// Tickets a device may have open (not closed).
    pub open_ticket_cap: usize,
    /// Events ingested, as received.
    pub events: Vec<Value>,
    /// The batch cap event ingest enforces.
    pub event_batch_cap: usize,
    /// Answers of the event collector before it works again, oldest first:
    /// `(status, code, Retry-After seconds)`; an empty code sends no body.
    pub event_refusals: VecDeque<(u16, String, Option<u64>)>,
    /// Refuses events that name an account (`X-Meros-Account`) with this
    /// code, such as `forbidden` or `account_inactive`, until cleared.
    /// Without it, an account other than the user's own or their team's is
    /// `unknown_account`.
    pub event_account_refusal: Option<String>,
    /// Every request, in order.
    #[serde(skip)]
    pub requests: Vec<HttpRequest>,
    /// The fake's clock, unix seconds.
    pub clock: i64,
    /// Whether the issuer publishes a discovery document.
    pub discovery: bool,
    /// Whether entitlement tokens are real signed tokens (see
    /// [`entitlement_keys`]) rather than opaque strings. A
    /// [`mint`](Self::mint) set takes precedence.
    pub signed_tokens: bool,
    /// Whether discovery lists a `device_authorization_endpoint`.
    pub device_grant: bool,
    /// Device sign-ins (RFC 8628) by device code.
    pub device_sign_ins: HashMap<String, FakeDeviceSignIn>,
    /// Published data packs by `"{product}/{pack}"`: whether the pack needs
    /// the product's entitlement, and each version's payload.
    pub packs: HashMap<String, (bool, Vec<Value>)>,
    /// Device inventories by product.
    pub inventory: BTreeMap<String, Vec<Value>>,
    /// Services the user's login tokens may be minted for.
    pub sso_audiences: BTreeSet<String>,
    /// The subject a redeemed login token signs in.
    pub sso_sub: String,
    /// Minted login tokens: token → (S256 challenge, nonce, redeeming client).
    pub login_tokens: HashMap<String, (String, String, String)>,
    /// When the product's entitlement runs out (RFC 3339), listed in the
    /// entitlements answer; None lists it without an expiry.
    pub entitlement_expires_at: Option<String>,
    /// Whether discovery lists a PAR endpoint (RFC 9126).
    pub par: bool,
    /// Whether authorization responses carry `iss` (RFC 9207).
    pub authorize_iss: bool,
    /// The user a browser or password sign-in signs in: `(sub, name, email)`.
    pub browser_user: (String, String, String),
    /// The signed-in user's `email_verified`; None leaves it out.
    pub email_verified: Option<bool>,
    /// Clients allowed the password grant; empty allows every client.
    pub password_clients: BTreeSet<String>,
    /// Refuses the next password sign-ins with this status and code, such
    /// as `(403, "email_not_verified")`.
    pub password_refusal: Option<(u16, String)>,
    /// Failed password sign-ins by email; ten lock the account.
    pub password_failures: HashMap<String, u32>,
    /// Pushed authorization requests by `request_uri`: the parameters and
    /// when it runs out.
    pub par_requests: HashMap<String, (HashMap<String, String>, i64)>,
    /// Two-factor challenges: challenge → (email, tries left, expiry).
    pub challenges: HashMap<String, (String, u32, i64)>,
    /// Device signatures already taken; each is accepted once.
    pub used_signatures: HashSet<String>,
    /// Devices registered without a seat: id → (public key, account).
    /// They count as known for pushed sign-ins.
    pub registered_devices: HashMap<String, (String, String)>,
    /// Whether signed-in tokens carry `devices:write`; without it device
    /// registration answers `403 insufficient_scope`.
    pub devices_scope: bool,
    /// Cloud-managed users, as `POST /v1/instance/members` reports them for
    /// a known instance of a team (`team`): whether the gate is on, the
    /// product's roles and the team's members. The version follows their
    /// content.
    pub members_enabled: bool,
    pub member_roles: Vec<Value>,
    pub instance_members: Vec<Value>,
    /// Whether discovery lists `meros_instance_channel`.
    pub channel: bool,
    /// The socket URL discovery gives; None is the in-memory one
    /// ([`CHANNEL_HOST`]).
    pub channel_url: Option<String>,
    /// Channels a socket is subscribed to now: a message sent to any other
    /// is lost, as on meros.co, where messages aren't replayed.
    pub channel_subscribed: BTreeSet<String>,
    /// Messages sent and not yet read by their socket: `(channel, event,
    /// data)`.
    pub channel_outbox: Vec<(String, String, String)>,
    /// Raised by [`FakeMeros::drop_channel_sockets`]: sockets opened before
    /// close.
    pub channel_epoch: u64,
    /// Relay grants seen at relay-auth or revoked: grant id to (product,
    /// instance device id, relay device id).
    pub relay_grants: BTreeMap<String, (String, String, String)>,
    /// Revoked relay grant ids.
    pub revoked_grants: BTreeSet<String>,
    /// The products that may relay instance channels
    /// (`/v1/instance/relay-auth`); their own channels can't be relayed.
    pub relay_products: BTreeSet<String>,
    /// Refuses every grant at relay-auth with this code, such as
    /// `different_account` or `not_configured`, until cleared.
    pub relay_auth_refusal: Option<String>,
    /// A relay on the LAN ([`RELAY_HOST`]), by its device id: found by
    /// [`FakeMeros::relay_finder`] and answering its LAN calls and socket.
    /// None: no relay.
    pub relay_advertised: Option<String>,
    /// Whether the relay is connected to meros.co; false answers
    /// `relay_unavailable` (503).
    pub relay_up: bool,
    /// Instances the relay has joined for: device id to grant id.
    pub relay_joined: BTreeMap<String, String>,
    /// Whether the relay takes events, as a local hub: it is found by
    /// `find_for_events` and answers `events-auth` and `/v1/events`.
    pub relay_takes_events: bool,
    /// The relay can't be reached from the instance.
    pub relay_unreachable: bool,
    /// The relay's certificate, as lowercase hex SHA-256.
    pub relay_certificate: String,
    /// The relay's next refusals: `(call, status, code, Retry-After
    /// seconds)`, `call` being `grant`, `events-auth` or `events`. The first
    /// for a call is used up by it.
    pub relay_refusals: VecDeque<(String, u16, String, Option<u64>)>,
    /// The grants the relay took events with: device id to what it keeps.
    pub relay_event_grants: BTreeMap<String, FakeEventGrant>,
    /// The events tokens the relay gave: token to (device id, grant id,
    /// expiry).
    pub relay_event_tokens: BTreeMap<String, (String, String, i64)>,
    /// Events the relay ingested, as received.
    pub relay_ingested: Vec<Value>,
    /// Relay channels a relay socket is subscribed to.
    pub relay_subscribed: BTreeSet<String>,
    /// The relay's own `relay.grant` events not yet read: `(relay channel,
    /// data)`.
    pub relay_events: Vec<(String, String)>,
    /// meros.co can't be reached: every request but the relay's answers
    /// with a network error (the relay still reaches it).
    pub meros_unreachable: bool,
    /// Claims laid over every id_token, to test a client's checks (a
    /// foreign `aud`, a wrong `nonce`, an old `exp`).
    pub id_token_overrides: Map<String, Value>,
    codes: HashMap<String, FakeCode>,
    /// The product a device-API request named, for the statements it gets.
    request_product: String,
    refresh: HashSet<String>,
    access: HashSet<String>,
    /// Each access token's refresh token, so a revocation takes both.
    pairs: HashMap<String, String>,
    sessions: HashMap<String, (String, bool)>,
    pending_files: HashMap<String, usize>,
    bucket: HashMap<String, Vec<u8>>,
    n: u64,
}

impl Default for FakeState {
    fn default() -> Self {
        FakeState {
            features: BTreeSet::new(),
            team: None,
            free_seats: 0,
            can_release: true,
            seats: Vec::new(),
            released: HashSet::new(),
            license_keys: HashSet::new(),
            key_accounts: HashMap::new(),
            suspended_keys: HashSet::new(),
            revoked_keys: HashSet::new(),
            unowned_keys: HashSet::new(),
            server_keys: HashMap::new(),
            server_key_holders: HashMap::new(),
            licenses_scope: true,
            updates_until: "2027-10-17".into(),
            device_keys: HashMap::new(),
            devices: HashMap::new(),
            credentials: None,
            totp: None,
            claim_refusal: None,
            mint: None,
            files: BTreeMap::new(),
            file_cap: 16 * 1024 * 1024,
            file_quota: 500 * 1024 * 1024,
            damage_uploads: false,
            file_collections: ["luts".to_string()].into(),
            profiles: BTreeMap::new(),
            profile_times: BTreeMap::new(),
            docs: BTreeMap::new(),
            deleted: BTreeSet::new(),
            tickets: Vec::new(),
            push_tokens: Vec::new(),
            support_rate_limited: false,
            unknown_products: BTreeSet::new(),
            support_scope: true,
            open_ticket_cap: 10,
            events: Vec::new(),
            event_batch_cap: 500,
            event_refusals: VecDeque::new(),
            event_account_refusal: None,
            requests: Vec::new(),
            clock: 1_792_238_400, // 2026-10-17 12:00 UTC
            discovery: true,
            signed_tokens: false,
            device_grant: true,
            device_sign_ins: HashMap::new(),
            packs: HashMap::new(),
            inventory: BTreeMap::new(),
            sso_audiences: ["service-a".to_string()].into(),
            sso_sub: "u1".into(),
            login_tokens: HashMap::new(),
            entitlement_expires_at: None,
            par: true,
            authorize_iss: true,
            browser_user: ("u1".into(), "Pat".into(), "pat@example.com".into()),
            email_verified: Some(true),
            password_clients: BTreeSet::new(),
            password_refusal: None,
            password_failures: HashMap::new(),
            par_requests: HashMap::new(),
            challenges: HashMap::new(),
            used_signatures: HashSet::new(),
            id_token_overrides: Map::new(),
            members_enabled: true,
            member_roles: vec![
                json!({"name": "admin", "label": "Administrator"}),
                json!({"name": "operator", "label": "Operator"}),
                json!({"name": "viewer", "label": "Viewer"}),
            ],
            instance_members: vec![
                json!({"sub": "u1", "name": "Pat", "email": "pat@example.com", "team_role": "owner", "role": "admin"}),
            ],
            registered_devices: HashMap::new(),
            devices_scope: true,
            channel: true,
            channel_url: None,
            channel_subscribed: BTreeSet::new(),
            channel_outbox: Vec::new(),
            channel_epoch: 0,
            relay_grants: BTreeMap::new(),
            revoked_grants: BTreeSet::new(),
            relay_products: BTreeSet::new(),
            relay_auth_refusal: None,
            relay_advertised: None,
            relay_up: true,
            relay_joined: BTreeMap::new(),
            relay_takes_events: false,
            relay_unreachable: false,
            relay_certificate: file_hash(b"the relay's certificate"),
            relay_refusals: VecDeque::new(),
            relay_event_grants: BTreeMap::new(),
            relay_event_tokens: BTreeMap::new(),
            relay_ingested: Vec::new(),
            relay_subscribed: BTreeSet::new(),
            relay_events: Vec::new(),
            meros_unreachable: false,
            codes: HashMap::new(),
            request_product: "example-app".into(),
            refresh: HashSet::new(),
            access: HashSet::new(),
            pairs: HashMap::new(),
            sessions: HashMap::new(),
            pending_files: HashMap::new(),
            bucket: HashMap::new(),
            n: 0,
        }
    }
}

impl FakeState {
    fn next(&mut self) -> u64 {
        self.n += 1;
        self.n
    }

    fn time(&self) -> String {
        rfc3339_ms(self.clock * 1000)
    }

    /// Makes every live access token stale, as when they expire.
    pub fn expire_access_tokens(&mut self) {
        self.access.clear();
    }

    /// Revokes one token and its pair (an access token's refresh token, or
    /// a refresh token's access tokens).
    pub fn revoke_token(&mut self, token: &str) {
        if let Some(r) = self.pairs.remove(token) {
            self.refresh.remove(&r);
        }
        self.access.remove(token);
        if self.refresh.remove(token) {
            let paired: Vec<String> = self
                .pairs
                .iter()
                .filter(|(_, r)| r.as_str() == token)
                .map(|(a, _)| a.clone())
                .collect();
            for a in paired {
                self.pairs.remove(&a);
                self.access.remove(&a);
            }
        }
    }

    /// Revokes every token, as a sign-out elsewhere or a reuse detection.
    pub fn revoke_session(&mut self) {
        self.access.clear();
        self.refresh.clear();
    }

    fn version_cap(&self, product: &str) -> usize {
        if self.features.contains(&format!("{product}.backup.history")) {
            100
        } else {
            1
        }
    }

    fn mint_token(&mut self, device_id: &str) -> String {
        if let Some(m) = &self.mint {
            return m(device_id);
        }
        let n = self.next();
        if !self.signed_tokens {
            return format!("ent-{device_id}-{n}");
        }
        let seat = self
            .seats
            .iter()
            .find(|x| x["device_id"] == device_id)
            .cloned()
            .unwrap_or(Value::Null);
        let features: Map<String, Value> = self
            .features
            .iter()
            .map(|f| (f.clone(), json!(true)))
            .collect();
        // Entitlement tokens carry real time, like the id_tokens, since
        // devices refuse an expired one by their own clocks. A clock moved
        // past the present is followed.
        let now = self.clock.max(unix_now());
        let payload = json!({
            "v": 1,
            "kid": ENTITLEMENT_KID,
            "jti": format!("jti-{n}"),
            "account_id": seat["account_id"],
            "account_type": seat["account_type"],
            "account_name": seat["account_name"],
            "seat_id": seat["seat_id"],
            "device_id": device_id,
            "device_pubkey": self.devices.get(device_id).cloned().unwrap_or_default(),
            "iat": now,
            "exp": now + ENTITLEMENT_LIFETIME,
            "features": features,
        });
        mint(&ENTITLEMENT_SEED, &payload.to_string())
    }

    /// An id_token for the browser user. id_tokens carry real time, so
    /// clients check them on their own clocks; the signature is a
    /// placeholder, since clients take an id_token from the token endpoint
    /// without verifying it.
    fn id_token(&self, issuer: &str, client: &str, nonce: &str, amr: &[&str]) -> String {
        let now = unix_now();
        let (sub, name, email) = &self.browser_user;
        let acr = if amr.contains(&"mfa") {
            "urn:meros:acr:mfa"
        } else {
            "urn:meros:acr:pwd"
        };
        let mut claims = json!({
            "iss": issuer, "aud": client, "sub": sub, "name": name, "email": email,
            "nonce": nonce, "iat": now, "exp": now + 3600, "amr": amr, "acr": acr,
        });
        if let Some(verified) = self.email_verified {
            claims["email_verified"] = json!(verified);
        }
        for (k, v) in &self.id_token_overrides {
            claims[k] = v.clone();
        }
        format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        )
    }

    fn tokens(&mut self) -> Value {
        let a = format!("at{}", self.next());
        let r = format!("rt{}", self.next());
        self.access.insert(a.clone());
        self.refresh.insert(r.clone());
        self.pairs.insert(a.clone(), r.clone());
        json!({"access_token": a, "token_type": "Bearer", "expires_in": 3600, "refresh_token": r})
    }
}

/// An authorization code waiting to be exchanged.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct FakeCode {
    challenge: String,
    redirect_uri: String,
    client_id: String,
    nonce: String,
    acr_values: Option<String>,
}

/// How long a pushed authorization request's `request_uri` lasts.
pub const PAR_LIFETIME: i64 = 90;

/// A grant that allows events, as the fake's relay keeps it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FakeEventGrant {
    pub grant_id: String,
    pub product: String,
    pub statement: String,
    pub statement_expires_at: i64,
}

/// A device sign-in (RFC 8628) waiting at the fake.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FakeDeviceSignIn {
    pub user_code: String,
    pub scope: String,
    /// The `acr_values` asked for, such as a two-factor step-up.
    pub acr_values: Option<String>,
    /// `None` while waiting; `Some(true)` approved, `Some(false)` declined.
    pub approved: Option<bool>,
    pub expires_at: i64,
    /// Seconds a poll must wait after the last; `slow_down` raises it by 5.
    pub interval: i64,
    pub last_poll: Option<i64>,
}

/// How long the fake's device codes last, and its polling interval.
pub const DEVICE_CODE_LIFETIME: i64 = 600;
pub const DEVICE_POLL_INTERVAL: i64 = 5;

/// The fake. Share it with `Arc` and pass it as the clients' transport.
#[derive(Default)]
pub struct FakeMeros {
    state: Mutex<FakeState>,
}

fn reply(status: u16, body: Value) -> HttpResponse {
    HttpResponse::json(status, &body)
}

fn err(status: u16, code: &str) -> HttpResponse {
    reply(
        status,
        json!({"error": code, "message": format!("Refused: {code}.")}),
    )
}

fn s(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

impl FakeMeros {
    pub fn new() -> Arc<FakeMeros> {
        Arc::new(FakeMeros::default())
    }

    /// A fake picking up from `state`, such as one saved with
    /// `serde_json::to_value(&*fake.state())`.
    pub fn with_state(state: FakeState) -> Arc<FakeMeros> {
        Arc::new(FakeMeros {
            state: Mutex::new(state),
        })
    }

    /// The fake's state, to set knobs and inspect what happened.
    pub fn state(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().unwrap()
    }

    /// What the browser does on the authorize page: approve, and redirect
    /// back with a code.
    /// With a pushed request (`request_uri`), its parameters are used, once.
    pub fn approve(&self, authorize_url: &str) -> String {
        self.authorize(authorize_url, true)
            .expect("an authorize URL the fake can answer")
    }

    /// The person cancels on the authorize page: the redirect carries
    /// `error=access_denied`.
    pub fn deny(&self, authorize_url: &str) -> String {
        self.authorize(authorize_url, false)
            .expect("an authorize URL the fake can answer")
    }

    /// The authorize page's answer: the redirect back, approved or
    /// canceled; why it can't answer otherwise.
    pub fn authorize(&self, authorize_url: &str, approved: bool) -> Result<String, String> {
        let u = url::Url::parse(authorize_url).map_err(|_| "not a URL".to_string())?;
        let issuer = u.origin().ascii_serialization();
        let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
        let mut st = self.state();
        let q = match q.get("request_uri") {
            Some(uri) => {
                let (params, expires) = st
                    .par_requests
                    .remove(uri)
                    .ok_or("no pushed request has that request_uri, or it was used")?;
                if st.clock >= expires {
                    return Err("the request_uri expired".into());
                }
                if params.get("client_id") != q.get("client_id") {
                    return Err("the request_uri is another client's".into());
                }
                params
            }
            None => q,
        };
        let (Some(redirect), Some(state)) = (q.get("redirect_uri"), q.get("state")) else {
            return Err("no redirect_uri or state".into());
        };
        let mut back = url::Url::parse(redirect).map_err(|_| "a bad redirect_uri".to_string())?;
        {
            let mut pairs = back.query_pairs_mut();
            if approved {
                let code = format!("code{}", st.next());
                let get = |k: &str| q.get(k).cloned().unwrap_or_default();
                st.codes.insert(
                    code.clone(),
                    FakeCode {
                        challenge: get("code_challenge"),
                        redirect_uri: get("redirect_uri"),
                        client_id: get("client_id"),
                        nonce: get("nonce"),
                        acr_values: q.get("acr_values").cloned(),
                    },
                );
                pairs.append_pair("code", &code);
            } else {
                pairs.append_pair("error", "access_denied");
            }
            pairs.append_pair("state", state);
            if st.authorize_iss {
                pairs.append_pair("iss", &issuer);
            }
        }
        Ok(back.to_string())
    }

    /// Publishes `payload` as the next version of a pack. `entitled` packs
    /// need a token and one of the product's features.
    pub fn publish_pack(&self, product: &str, pack: &str, payload: Value, entitled: bool) {
        let mut st = self.state();
        let entry = st
            .packs
            .entry(format!("{product}/{pack}"))
            .or_insert((entitled, Vec::new()));
        entry.0 = entitled;
        entry.1.push(payload);
    }

    /// The person approves the device sign-in showing `user_code`.
    pub fn approve_device(&self, user_code: &str) {
        self.decide_device(user_code, true);
    }

    /// The person declines the device sign-in showing `user_code`.
    pub fn deny_device(&self, user_code: &str) {
        self.decide_device(user_code, false);
    }

    fn decide_device(&self, user_code: &str, approved: bool) {
        let mut st = self.state();
        let d = st
            .device_sign_ins
            .values_mut()
            .find(|d| d.user_code == user_code)
            .expect("a device sign-in with that code");
        d.approved = Some(approved);
    }

    /// Support answers a ticket: it becomes `pending` (answered).
    pub fn support_replies(&self, ticket_id: &str, body: &str) {
        let mut st = self.state();
        let clock = st.clock;
        if let Some(t) = st.tickets.iter_mut().find(|t| t.id == ticket_id) {
            t.status = "pending".into();
            t.last_message_at = clock;
            t.messages.push(("support".into(), body.into(), clock));
        }
    }

    /// Requests whose path ends with `suffix`.
    pub fn requests_to(&self, suffix: &str) -> Vec<HttpRequest> {
        self.state()
            .requests
            .iter()
            .filter(|r| {
                url::Url::parse(&r.url)
                    .map(|u| u.path().ends_with(suffix))
                    .unwrap_or(false)
            })
            .cloned()
            .collect()
    }

    pub(crate) fn handle(&self, r: HttpRequest) -> HttpResponse {
        let mut st = self.state();
        st.requests.push(r.clone());
        let Ok(u) = url::Url::parse(&r.url) else {
            return err(400, "bad_url");
        };
        if u.host_str() == Some(BUCKET_HOST) {
            return bucket(&mut st, &r, &u);
        }
        if u.host_str() == Some(RELAY_HOST) {
            return relay_lan(&mut st, &r, u.path());
        }
        let segs: Vec<String> = u
            .path_segments()
            .map(|s| {
                s.map(|p| {
                    url::form_urlencoded::parse(p.as_bytes())
                        .map(|(k, v)| {
                            if v.is_empty() {
                                k.into_owned()
                            } else {
                                format!("{k}={v}")
                            }
                        })
                        .collect::<String>()
                })
                .collect()
            })
            .unwrap_or_default();
        let segs: Vec<&str> = segs.iter().map(String::as_str).collect();
        let query: HashMap<String, String> = u.query_pairs().into_owned().collect();
        let issuer = u.origin().ascii_serialization();
        match segs.as_slice() {
            [
                ".well-known",
                "openid-configuration" | "oauth-authorization-server",
            ] if st.discovery => {
                let mut d = json!({
                    "issuer": issuer,
                    "authorization_endpoint": format!("{issuer}/oauth/authorize"),
                    "token_endpoint": format!("{issuer}/oauth/token"),
                    "userinfo_endpoint": format!("{issuer}/oauth/userinfo"),
                    "revocation_endpoint": format!("{issuer}/oauth/revoke"),
                    "grant_types_supported": ["authorization_code", "refresh_token",
                        "urn:meros:params:oauth:grant-type:password"],
                    "authorization_response_iss_parameter_supported": st.authorize_iss,
                });
                if st.channel {
                    d["meros_instance_channel"] = json!({
                        "url": st.channel_url.clone().unwrap_or_else(|| format!(
                            "wss://{CHANNEL_HOST}/app/{CHANNEL_KEY}?protocol=7&client=meros-client&version=1")),
                        "auth_endpoint": format!("{issuer}/v1/instance/channel-auth"),
                        "relay_auth_endpoint": format!("{issuer}/v1/instance/relay-auth"),
                        "relay_grant_revoke_endpoint": format!("{issuer}/v1/instance/relay-grant/revoke"),
                        "activity_timeout": 30,
                    });
                }
                if st.par {
                    d["pushed_authorization_request_endpoint"] =
                        json!(format!("{issuer}/oauth/par"));
                }
                if st.device_grant {
                    d["device_authorization_endpoint"] =
                        json!(format!("{issuer}/oauth/device/code"));
                    d["grant_types_supported"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!("urn:ietf:params:oauth:grant-type:device_code"));
                }
                reply(200, d)
            }
            [".well-known", ..] => HttpResponse::new(404, Vec::new()),
            ["oauth", "device", "code"] if st.device_grant => {
                let f: HashMap<String, String> = r.form_fields().into_iter().collect();
                if f.get("client_id").is_none_or(|c| c.is_empty()) {
                    return err(400, "invalid_client");
                }
                let n = st.next();
                let device_code = format!("dc{n}");
                let user_code = format!("WDJB-{n:04}");
                let clock = st.clock;
                st.device_sign_ins.insert(
                    device_code.clone(),
                    FakeDeviceSignIn {
                        user_code: user_code.clone(),
                        scope: f.get("scope").cloned().unwrap_or_default(),
                        acr_values: f.get("acr_values").cloned(),
                        approved: None,
                        expires_at: clock + DEVICE_CODE_LIFETIME,
                        interval: DEVICE_POLL_INTERVAL,
                        last_poll: None,
                    },
                );
                reply(
                    200,
                    json!({
                        "device_code": device_code,
                        "user_code": user_code,
                        "verification_uri": format!("{issuer}/link"),
                        "verification_uri_complete": format!("{issuer}/link?user_code={user_code}"),
                        "expires_in": DEVICE_CODE_LIFETIME,
                        "interval": DEVICE_POLL_INTERVAL,
                    }),
                )
            }
            ["oauth", "par"] if st.par && r.method == "POST" => par(&mut st, &r),
            ["oauth", "token"] => oauth_token(&mut st, &r, &issuer),
            ["v1", "instance", "members"] if r.method == "POST" => instance_members(&mut st, &r),
            ["v1", "instance", "channel-auth"] if r.method == "POST" => channel_auth(&mut st, &r),
            ["v1", "instance", "relay-auth"] if r.method == "POST" => relay_auth(&mut st, &r),
            ["v1", "instance", "relay-grant", "revoke"] if r.method == "POST" => {
                revoke_relay_grant(&mut st, &r)
            }
            ["v1", "device", op @ ("register" | "unregister")] if r.method == "POST" => {
                device_registration(&mut st, &r, op)
            }
            ["v1", "feeds", product, pack, rest @ ..] if r.method == "GET" => {
                let signed_in = r
                    .header_value("Authorization")
                    .map(|t| t.trim_start_matches("Bearer "))
                    .is_some_and(|t| st.access.contains(t));
                feed(&st, &r, product, pack, rest, &query, signed_in)
            }
            // RFC 7009: the token and its pair, only with the client's id;
            // always 200.
            ["oauth", "revoke"] => {
                let f: HashMap<String, String> = r.form_fields().into_iter().collect();
                if let (Some(t), Some(_)) = (f.get("token"), f.get("client_id")) {
                    st.revoke_token(t);
                }
                HttpResponse::new(200, Vec::new())
            }
            // The device API, at `/app/{product}/v1/…` or a service's own
            // root.
            ["app", _, "v1", rest @ ..] | ["v1", rest @ ..]
                if matches!(
                    rest.first(),
                    Some(&("device" | "offline" | "apple" | "account" | "server"))
                ) || rest.starts_with(&["support", "tickets"]) =>
            {
                device_api(&mut st, &r, rest)
            }
            _ => {
                let token = r
                    .header_value("Authorization")
                    .unwrap_or("")
                    .trim_start_matches("Bearer ")
                    .to_string();
                if !st.access.contains(&token) {
                    return err(401, "invalid_token");
                }
                let account = r
                    .header_value("X-Meros-Account")
                    .unwrap_or(PERSONAL)
                    .to_string();
                cloud(&mut st, &r, &segs, &query, &account)
            }
        }
    }
}

impl Transport for FakeMeros {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, Error>> {
        let response = self.answer(request);
        Box::pin(async move { response })
    }
}

impl FakeMeros {
    /// The answer, or a network error for meros.co while
    /// [`FakeState::meros_unreachable`] is set.
    pub(crate) fn answer(&self, r: HttpRequest) -> Result<HttpResponse, Error> {
        let to_relay = url::Url::parse(&r.url)
            .ok()
            .is_some_and(|u| u.host_str() == Some(RELAY_HOST));
        if !to_relay && self.state().meros_unreachable {
            return Err(Error::network("The fake meros.co can't be reached"));
        }
        Ok(self.handle(r))
    }
}

fn oauth_token(st: &mut FakeState, r: &HttpRequest, issuer: &str) -> HttpResponse {
    let f: HashMap<String, String> = r.form_fields().into_iter().collect();
    match f.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            let Some(c) = f.get("code").and_then(|c| st.codes.remove(c)) else {
                return err(400, "invalid_grant");
            };
            let verifier = f.get("code_verifier").cloned().unwrap_or_default();
            let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            if expected != c.challenge
                || f.get("redirect_uri") != Some(&c.redirect_uri)
                || f.get("client_id") != Some(&c.client_id)
            {
                return err(400, "invalid_grant");
            }
            let mut t = st.tokens();
            if !c.nonce.is_empty() {
                let mfa = c.acr_values.as_deref() == Some("urn:meros:acr:mfa");
                let amr: &[&str] = if mfa {
                    &["pwd", "otp", "mfa"]
                } else {
                    &["pwd"]
                };
                t["id_token"] = json!(st.id_token(issuer, &c.client_id, &c.nonce, amr));
            }
            reply(200, t)
        }
        Some("refresh_token") => {
            // Rotation: each refresh token works once.
            if !f.get("refresh_token").is_some_and(|t| st.refresh.remove(t)) {
                return err(400, "invalid_grant");
            }
            let t = st.tokens();
            reply(200, t)
        }
        Some("urn:meros:params:oauth:grant-type:sso-ticket") => {
            // Single use; the client and PKCE verifier must match the mint.
            let Some((challenge, nonce, client)) =
                f.get("login_token").and_then(|t| st.login_tokens.remove(t))
            else {
                return err(400, "invalid_grant");
            };
            let verifier = f.get("code_verifier").cloned().unwrap_or_default();
            let expected = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            if f.get("client_id") != Some(&client)
                || (!challenge.is_empty() && expected != challenge)
            {
                return err(400, "invalid_grant");
            }
            let mut t = st.tokens();
            // id_tokens carry real time, so clients check them on their own
            // clocks. The signature is a placeholder: clients take an
            // id_token from the token endpoint without verifying it.
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let mut claims = json!({
                "iss": issuer, "aud": client, "sub": st.sso_sub, "name": "Pat",
                "email": "pat@example.com", "nonce": nonce, "iat": now, "exp": now + 3600,
            });
            if let Some(verified) = st.email_verified {
                claims["email_verified"] = json!(verified);
            }
            t["id_token"] = json!(format!(
                "{}.{}.sig",
                URL_SAFE_NO_PAD.encode(r#"{"alg":"RS256","typ":"JWT"}"#),
                URL_SAFE_NO_PAD.encode(claims.to_string())
            ));
            reply(200, t)
        }
        Some("urn:meros:params:oauth:grant-type:password") => password_grant(st, r, &f, issuer),
        Some("urn:ietf:params:oauth:grant-type:device_code") => {
            let code = f.get("device_code").cloned().unwrap_or_default();
            let clock = st.clock;
            let Some(d) = st.device_sign_ins.get_mut(&code) else {
                return err(400, "invalid_grant");
            };
            if clock >= d.expires_at {
                st.device_sign_ins.remove(&code);
                return err(400, "expired_token");
            }
            let too_soon = d.last_poll.is_some_and(|t| clock - t < d.interval);
            d.last_poll = Some(clock);
            match d.approved {
                Some(true) => {
                    st.device_sign_ins.remove(&code);
                    let t = st.tokens();
                    reply(200, t)
                }
                Some(false) => {
                    st.device_sign_ins.remove(&code);
                    err(400, "access_denied")
                }
                None if too_soon => {
                    d.interval += 5;
                    err(400, "slow_down")
                }
                None => err(400, "authorization_pending"),
            }
        }
        _ => err(400, "unsupported_grant_type"),
    }
}

/// An OAuth-style refusal, as `/oauth/*` sends them.
fn oauth_err(status: u16, code: &str, description: &str) -> HttpResponse {
    reply(
        status,
        json!({"error": code, "error_description": description}),
    )
}

/// Checks a signed sign-in request: `sig` over
/// `POST|{path}|{device_id}|{ts}|{hex sha256 of the body before sig}`, each
/// signature once. A known (activated) device must sign with its stored key.
/// Returns whether the device is known.
fn signed_body(st: &mut FakeState, r: &HttpRequest, path: &str) -> Result<bool, HttpResponse> {
    let body = String::from_utf8_lossy(&r.body).to_string();
    let bad = |why: &str| oauth_err(401, "bad_signature", why);
    let Some((before, sig)) = body.rsplit_once("&sig=") else {
        return Err(bad("unsigned"));
    };
    let f: HashMap<String, String> = url::form_urlencoded::parse(before.as_bytes())
        .into_owned()
        .collect();
    let id = f.get("device_id").cloned().unwrap_or_default();
    let pubkey = f.get("device_pubkey").cloned().unwrap_or_default();
    let ts: i64 = f.get("ts").and_then(|t| t.parse().ok()).unwrap_or(0);
    let known = st
        .devices
        .get(&id)
        .cloned()
        .or_else(|| st.registered_devices.get(&id).map(|(k, _)| k.clone()));
    if known.as_ref().is_some_and(|k| *k != pubkey) {
        return Err(bad("another key"));
    }
    let hash: String = Sha256::digest(before.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let verified = (|| {
        let key: [u8; 32] = URL_SAFE_NO_PAD.decode(&pubkey).ok()?.try_into().ok()?;
        let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(sig).ok()?).ok()?;
        VerifyingKey::from_bytes(&key)
            .ok()?
            .verify(format!("POST|{path}|{id}|{ts}|{hash}").as_bytes(), &sig)
            .ok()
    })()
    .is_some();
    if id.is_empty() || !verified {
        return Err(bad("bad signature"));
    }
    if (ts - st.clock).abs() > 600 && (ts - unix_now()).abs() > 600 {
        return Err(bad("stale"));
    }
    if !st.used_signatures.insert(sig.to_string()) {
        return Err(bad("replayed"));
    }
    Ok(known.is_some())
}

/// `POST /v1/device/register` and `/unregister`, as meros.co: the user's
/// bearer token (with `devices:write`), and a form signed with the device key
/// like `/oauth/par` carrying `product`, a 16 to 64 character `nonce`, and
/// for register an optional `name` and `model`. An id registered with
/// another key is `401 bad_signature`; one registered to another account, or
/// holding a seat, is `409 device_id_in_use`.
fn device_registration(st: &mut FakeState, r: &HttpRequest, op: &str) -> HttpResponse {
    let token = r
        .header_value("Authorization")
        .unwrap_or("")
        .trim_start_matches("Bearer ")
        .to_string();
    if !st.access.contains(&token) {
        return oauth_err(401, "unauthenticated", "Sign in first.");
    }
    if !st.devices_scope {
        return oauth_err(403, "insufficient_scope", "devices:write is required.");
    }
    let f: HashMap<String, String> = r.form_fields().into_iter().collect();
    let nonce_ok = f.get("nonce").is_some_and(|n| {
        (16..=64).contains(&n.len())
            && n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    if !nonce_ok {
        return oauth_err(
            400,
            "invalid_request",
            "A random nonce of 16 to 64 URL-safe characters is required.",
        );
    }
    if let Err(e) = signed_body(st, r, &format!("/v1/device/{op}")) {
        return e;
    }
    let id = f.get("device_id").cloned().unwrap_or_default();
    let pubkey = f.get("device_pubkey").cloned().unwrap_or_default();
    let product = f
        .get("product")
        .cloned()
        .unwrap_or_else(|| st.request_product.clone());
    if op == "unregister" {
        let was = st.registered_devices.remove(&id).is_some();
        return reply(200, json!({"unregistered": was}));
    }
    let account = st.team.clone().unwrap_or_else(|| PERSONAL.to_string());
    if st.devices.contains_key(&id)
        || st
            .registered_devices
            .get(&id)
            .is_some_and(|(_, a)| *a != account)
    {
        return oauth_err(
            409,
            "device_id_in_use",
            "This device is registered to another account. Remove it there first.",
        );
    }
    st.registered_devices
        .insert(id.clone(), (pubkey, account.clone()));
    let (name, _) = account_label(st, &account);
    reply(
        200,
        json!({"product": product, "device_id": id, "account_id": account,
               "account_name": name, "registered_at": st.time()}),
    )
}

/// `POST /v1/instance/members`, as meros.co: a form signed with the device
/// key from a known instance (an activated seat or a registered device), with
/// no person's token. It answers with the members and a statement signed with
/// the Server key that lasts seven days, or `{"unchanged": true}` and a fresh
/// statement when the asked `version` is current. A personally owned
/// instance, or one whose gate is off, gets `enabled: false` and no members.
fn instance_members(st: &mut FakeState, r: &HttpRequest) -> HttpResponse {
    let f: HashMap<String, String> = r.form_fields().into_iter().collect();
    if f.get("product").is_none_or(|p| p.is_empty()) {
        return oauth_err(400, "invalid_request", "Unknown product.");
    }
    if f.get("nonce").is_none_or(|n| n.len() < 16) {
        return oauth_err(400, "invalid_request", "A random nonce is required.");
    }
    let known = match signed_body(st, r, "/v1/instance/members") {
        Ok(k) => k,
        Err(e) => return e,
    };
    if !known {
        return oauth_err(
            403,
            "unknown_device",
            "This instance is not activated or registered.",
        );
    }
    let answer = members_answer(
        st,
        &f["product"],
        f.get("device_id").map(String::as_str).unwrap_or_default(),
        f.get("device_pubkey")
            .map(String::as_str)
            .unwrap_or_default(),
    );
    if f.get("version").map(String::as_str) == answer["version"].as_str() {
        return reply(
            200,
            json!({"unchanged": true, "version": answer["version"],
                   "expires_at": answer["expires_at"], "statement": answer["statement"]}),
        );
    }
    reply(200, answer)
}

/// The members answer for an instance, with its statement signed with the
/// Server key for seven days: what `/v1/instance/members` answers and
/// `members.updated` carries.
fn members_answer(st: &FakeState, product: &str, device_id: &str, pubkey: &str) -> Value {
    let account = st.team.clone().unwrap_or_else(|| PERSONAL.to_string());
    let (account_name, _) = account_label(st, &account);
    let enabled = st.members_enabled && st.team.is_some();
    let reason = match (enabled, st.team.is_some()) {
        (true, _) => None,
        (false, true) => Some("not_entitled"),
        (false, false) => Some("personal_account"),
    };
    let members = if enabled {
        st.instance_members.clone()
    } else {
        Vec::new()
    };
    let content = json!({"product": product, "account_id": account, "account_name": account_name,
        "enabled": enabled, "reason": reason, "roles": st.member_roles,
        "default_role": "operator", "admin_role": "admin", "members": members});
    let version: String = Sha256::digest(content.to_string().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()[..32]
        .to_string();
    // Real time, like id_tokens, so clients judge expiry on their own clocks.
    let now = unix_now();
    let expires = now + 7 * 86_400;
    let payload = json!({
        "v": 1, "typ": "instance_members", "kid": SERVER_KID,
        "device_id": device_id, "device_pubkey": pubkey,
        "product": product, "account_id": account, "account_name": account_name,
        "enabled": enabled, "reason": reason, "roles": st.member_roles,
        "default_role": "operator", "admin_role": "admin", "members": members,
        "version": version, "iat": now, "exp": expires,
    });
    let statement = mint(&SERVER_SEED, &payload.to_string());
    json!({"enabled": enabled, "reason": reason, "account_id": account,
           "account_name": account_name, "roles": st.member_roles,
           "default_role": "operator", "admin_role": "admin", "members": members,
           "version": version, "statement": statement, "expires_at": expires})
}

/// Whether a redirect host is on the local network: private IPv4, IPv6
/// ULA, `.local`, `.lan`, `.internal`, `.home.arpa` or a single label.
fn local_host(host: &url::Host<&str>) -> bool {
    match host {
        url::Host::Ipv4(ip) => ip.is_private() || ip.is_loopback(),
        url::Host::Ipv6(ip) => (ip.segments()[0] & 0xfe00) == 0xfc00 || ip.is_loopback(),
        url::Host::Domain(d) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            !d.contains('.')
                || [".local", ".lan", ".internal", ".home.arpa"]
                    .iter()
                    .any(|s| d.ends_with(s))
        }
    }
}

/// `POST /oauth/par` (RFC 9126), device-signed. https redirects only, exact,
/// no fragment or userinfo, no public IP literal; an unknown device may use
/// local-network hosts only.
fn par(st: &mut FakeState, r: &HttpRequest) -> HttpResponse {
    let known = match signed_body(st, r, "/oauth/par") {
        Ok(k) => k,
        Err(e) => return e,
    };
    let f: HashMap<String, String> = r.form_fields().into_iter().collect();
    for k in [
        "client_id",
        "redirect_uri",
        "state",
        "nonce",
        "code_challenge",
    ] {
        if f.get(k).is_none_or(|v| v.is_empty()) {
            return oauth_err(400, "invalid_request", &format!("{k} is required."));
        }
    }
    let refused = |why: &str| oauth_err(400, "invalid_redirect_uri", why);
    let Ok(u) = url::Url::parse(&f["redirect_uri"]) else {
        return refused("not a URL");
    };
    if u.scheme() != "https" || u.fragment().is_some() || !u.username().is_empty() {
        return refused("https only, with no fragment or userinfo");
    }
    let Some(host) = u.host() else {
        return refused("no host");
    };
    let ip_literal = !matches!(host, url::Host::Domain(_));
    if ip_literal && !local_host(&host) {
        return refused("public IP addresses are refused");
    }
    if !known && !local_host(&host) {
        return refused("an unknown device may use local-network addresses only");
    }
    let uri = format!("urn:ietf:params:oauth:request_uri:par{}", st.next());
    let expires = st.clock + PAR_LIFETIME;
    st.par_requests.insert(uri.clone(), (f, expires));
    reply(201, json!({"request_uri": uri, "expires_in": PAR_LIFETIME}))
}

/// The password grant, device-signed: email and password, then the
/// two-factor code when the account has it on (`totp`).
fn password_grant(
    st: &mut FakeState,
    r: &HttpRequest,
    f: &HashMap<String, String>,
    issuer: &str,
) -> HttpResponse {
    if let Err(e) = signed_body(st, r, "/oauth/token") {
        return e;
    }
    let client = f.get("client_id").cloned().unwrap_or_default();
    if !st.password_clients.is_empty() && !st.password_clients.contains(&client) {
        return oauth_err(400, "unauthorized_client", "Not allowed for this client.");
    }
    let nonce = f.get("nonce").cloned().unwrap_or_default();
    let clock = st.clock;
    let signed_in = |st: &mut FakeState, amr: &[&str]| {
        let mut t = st.tokens();
        t["id_token"] = json!(st.id_token(issuer, &client, &nonce, amr));
        reply(200, t)
    };
    if let Some(challenge) = f.get("challenge") {
        let Some((email, tries, expires)) = st.challenges.get(challenge).cloned() else {
            return oauth_err(400, "invalid_challenge", "Start again.");
        };
        if clock >= expires || tries == 0 {
            st.challenges.remove(challenge);
            return oauth_err(400, "invalid_challenge", "Start again.");
        }
        if st.totp.as_deref() != f.get("code").map(String::as_str) {
            st.challenges
                .insert(challenge.clone(), (email, tries - 1, expires));
            return oauth_err(400, "bad_code", "That code is not right.");
        }
        st.challenges.remove(challenge);
        return signed_in(st, &["pwd", "otp", "mfa"]);
    }
    let email = f
        .get("email")
        .map(|e| e.trim().to_lowercase())
        .unwrap_or_default();
    if st.password_failures.get(&email).copied().unwrap_or(0) >= 10 {
        return oauth_err(423, "account_locked", "Too many tries. Try again later.");
    }
    let good = st
        .credentials
        .as_ref()
        .is_some_and(|(e, p)| e.to_lowercase() == email && Some(p) == f.get("password"));
    if !good {
        *st.password_failures.entry(email).or_default() += 1;
        return oauth_err(400, "bad_credentials", "Email or password is incorrect.");
    }
    st.password_failures.remove(&email);
    if let Some((status, code)) = st.password_refusal.clone() {
        return oauth_err(status, &code, "Refused.");
    }
    if st.totp.is_some() {
        let challenge = format!("ch{}", st.next());
        st.challenges
            .insert(challenge.clone(), (email, 5, clock + 300));
        return reply(
            400,
            json!({
                "error": "two_factor_required",
                "error_description": "Enter the code from your authenticator app.",
                "challenge": challenge, "expires_in": 300, "methods": ["totp", "recovery"],
            }),
        );
    }
    signed_in(st, &["pwd"])
}

/// `GET /v1/feeds/{product}/{pack}[/versions]`: packs signed with the
/// entitlement key, `ETag` `"v{version}"`.
fn feed(
    st: &FakeState,
    r: &HttpRequest,
    product: &str,
    pack: &str,
    rest: &[&str],
    query: &HashMap<String, String>,
    signed_in: bool,
) -> HttpResponse {
    let Some((entitled, versions)) = st.packs.get(&format!("{product}/{pack}")) else {
        return err(404, "unknown_pack");
    };
    if *entitled {
        if !signed_in {
            return reply(401, json!({"message": "Unauthenticated."}));
        }
        if !st
            .features
            .iter()
            .any(|f| f.starts_with(&format!("{product}.")))
        {
            return err(403, "not_entitled");
        }
    }
    if rest == ["versions"] {
        let list: Vec<Value> = (1..=versions.len())
            .map(|v| json!({"version": v, "issued_at": st.time()}))
            .collect();
        return reply(
            200,
            json!({"product": product, "pack": pack, "versions": list}),
        );
    }
    let version = match query.get("version") {
        Some(v) => match v.parse::<usize>() {
            Ok(v) if v >= 1 && v <= versions.len() => v,
            _ => return err(404, "unknown_version"),
        },
        None => versions.len(),
    };
    let etag = format!("\"v{version}\"");
    if r.header_value("If-None-Match") == Some(etag.as_str()) {
        return HttpResponse::new(304, Vec::new());
    }
    let header = json!({
        "product": product, "pack": pack, "version": version,
        "kid": ENTITLEMENT_KID, "issued_at": st.time(),
    });
    let payload = &versions[version - 1];
    let signed = format!(
        "MEROSPACK1.{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(payload.to_string())
    );
    let sig = sign_message(&ENTITLEMENT_SEED, &signed);
    let mut response = reply(
        200,
        json!({
            "product": product, "pack": pack, "version": version, "kid": ENTITLEMENT_KID,
            "issued_at": st.time(), "payload": payload,
            "signature": sig, "signed": signed,
        }),
    );
    response.headers.push(("etag".into(), etag));
    response
}

fn bucket(st: &mut FakeState, r: &HttpRequest, u: &url::Url) -> HttpResponse {
    let id = u.path().trim_start_matches('/').to_string();
    if r.method == "PUT" {
        let mut bytes = r.body.clone();
        if st.damage_uploads && !bytes.is_empty() {
            bytes[0] ^= 0xff;
        }
        st.bucket.insert(id, bytes);
        return HttpResponse::new(200, Vec::new());
    }
    match st.files.get(&id) {
        Some(b) => HttpResponse::new(200, b.clone()),
        None => HttpResponse::new(404, Vec::new()),
    }
}

/// Checks a device signature: `"{method}|{path}|{device_id}|{ts}"`.
fn signed(pubkey: &str, method: &str, path: &str, device_id: &str, ts: i64, sig: &str) -> bool {
    let (Ok(key), Ok(sig)) = (URL_SAFE_NO_PAD.decode(pubkey), URL_SAFE_NO_PAD.decode(sig)) else {
        return false;
    };
    let (Ok(key), Ok(sig)) = (
        <[u8; 32]>::try_from(key.as_slice()),
        Signature::from_slice(&sig),
    ) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&key) else {
        return false;
    };
    key.verify(format!("{method}|{path}|{device_id}|{ts}").as_bytes(), &sig)
        .is_ok()
}

/// The account id of a seat no account owns yet.
pub const UNOWNED: &str = "";

/// An account's display name and type, as the seats list shows them.
fn account_label(st: &FakeState, account: &str) -> (String, &'static str) {
    if account == UNOWNED {
        (String::new(), "")
    } else if account == PERSONAL {
        ("Pat".into(), "person")
    } else if st.team.as_deref() == Some(account) {
        ("Crew".into(), "org")
    } else {
        (account.to_string(), "org")
    }
}

/// The account a sign-in claim lands on: the user's team, else their own.
fn claim_account(st: &FakeState) -> String {
    st.team.clone().unwrap_or_else(|| PERSONAL.into())
}

/// Gives the device a seat on `account`. A device holding a seat on another
/// account moves here (that seat is freed and its push tokens dropped),
/// unless the request is signed with a different key than the device
/// registered: then `409 device_id_in_use`.
fn seat_for(st: &mut FakeState, device: &Value, account: &str) -> Result<(), HttpResponse> {
    let id = s(device, "id");
    let pubkey = s(device, "pubkey");
    let held = st.seats.iter().position(|x| x["device_id"] == id);
    if let Some(i) = held {
        if st.seats[i]["account_id"] == account {
            return Ok(());
        }
        // An unowned seat is adopted by the account claiming it: same seat,
        // no new one taken.
        if st.seats[i]["account_id"] == UNOWNED && account != UNOWNED {
            let (name, kind) = account_label(st, account);
            let seat = &mut st.seats[i];
            seat["account_id"] = json!(account);
            seat["account_name"] = json!(name);
            seat["account_type"] = json!(kind);
            return Ok(());
        }
        let registered = st.devices.get(&id).cloned().unwrap_or_default();
        if !pubkey.is_empty() && pubkey != registered {
            return Err(reply(
                409,
                json!({
                    "error": "device_id_in_use",
                    "message": "This device is licensed on another account. Release it there first.",
                }),
            ));
        }
    }
    if st.free_seats <= 0 {
        return Err(err(409, "no_seats_available"));
    }
    if let Some(i) = held {
        st.seats.remove(i);
        st.free_seats += 1;
        st.push_tokens.retain(|(d, _, _)| *d != id);
    }
    st.free_seats -= 1;
    let seat_id = (st.seats.len() + st.released.len() + 1) as i64;
    let (account_name, account_type) = account_label(st, account);
    let time = st.time();
    st.seats.push(json!({
        "seat_id": seat_id,
        "device_id": id,
        "name": device.get("name"),
        "model": device.get("model"),
        "activated_at": time,
        "last_seen_at": time,
        "account_id": account,
        "account_name": account_name,
        "account_type": account_type,
        "can_release": st.can_release,
    }));
    if !pubkey.is_empty() {
        st.devices.entry(id.clone()).or_insert(pubkey);
    }
    st.released.remove(&id);
    Ok(())
}

/// Puts the instance on `key`'s seat for `account`, replacing any seat it
/// held.
fn server_seat(st: &mut FakeState, device: &Value, account: &str, key: &str) {
    let id = s(device, "id");
    let pubkey = s(device, "pubkey");
    st.seats.retain(|x| x["device_id"] != id);
    st.server_key_holders.retain(|_, h| *h != id);
    let (account_name, account_type) = account_label(st, account);
    let seat_id = (st.seats.len() + st.released.len() + 1) as i64;
    let time = st.time();
    st.seats.push(json!({
        "seat_id": seat_id,
        "device_id": id,
        "name": device.get("name"),
        "model": device.get("model"),
        "activated_at": time,
        "last_seen_at": time,
        "account_id": account,
        "account_name": account_name,
        "account_type": account_type,
        "can_release": st.can_release,
    }));
    st.server_key_holders.insert(key.to_string(), id.clone());
    st.device_keys.insert(id.clone(), key.to_string());
    if !pubkey.is_empty() {
        st.devices.entry(id.clone()).or_insert(pubkey);
    }
    st.released.remove(&id);
}

/// `/v1/server/activate` for `account`: the key the instance holds if it's
/// that account's, an unowned key adopted, or the account's first free key.
fn server_activate(st: &mut FakeState, device: &Value, account: &str) -> HttpResponse {
    let id = s(device, "id");
    let pubkey = s(device, "pubkey");
    let registered = st.devices.get(&id).cloned();
    let held =
        st.device_keys.get(&id).cloned().filter(|k| {
            st.server_keys.contains_key(k) && st.server_key_holders.get(k) == Some(&id)
        });
    if let Some(key) = held {
        let owner = st.server_keys[&key].clone();
        let same_install = registered.as_deref() == Some(pubkey.as_str());
        if owner == account {
            server_seat(st, device, account, &key);
            return server_reply(st, &id);
        }
        if !same_install {
            return reply(
                409,
                json!({"error": "device_id_in_use", "message": "This device is using a license on another account. Release it there first."}),
            );
        }
        if owner == UNOWNED {
            // A guest purchase moves to the account: the same key and seat.
            st.server_keys.insert(key.clone(), account.to_string());
            server_seat(st, device, account, &key);
            return server_reply(st, &id);
        }
    }
    let free = st
        .server_keys
        .iter()
        .filter(|(k, owner)| owner.as_str() == account && !st.server_key_holders.contains_key(*k))
        .map(|(k, _)| k.clone())
        .min();
    let Some(key) = free else {
        return reply(
            404,
            json!({"error": "no_licence", "message": "This account has no free Server license. Buy one, or release one, at https://store.example.test."}),
        );
    };
    server_seat(st, device, account, &key);
    server_reply(st, &id)
}

/// `{token, entitlement_token, licence}` for an instance holding a seat.
fn server_reply(st: &mut FakeState, device_id: &str) -> HttpResponse {
    let token = st.mint_token(device_id);
    let seat = st
        .seats
        .iter()
        .find(|x| x["device_id"] == device_id)
        .cloned()
        .unwrap_or(Value::Null);
    let key = st.device_keys.get(device_id).cloned().unwrap_or_default();
    let jti = st.next();
    let payload = json!({
        "v": 1,
        "typ": "server_licence",
        "kid": SERVER_KID,
        "jti": format!("jti-{jti}"),
        "product": st.request_product,
        "edition": "server",
        "account_id": seat["account_id"],
        "account_type": seat["account_type"],
        "account_name": seat["account_name"],
        "license_id": format!("lic-{key}"),
        "seat_id": seat["seat_id"],
        "device_id": device_id,
        "device_pubkey": st.devices.get(device_id).cloned().unwrap_or_default(),
        "iat": st.clock,
        "licence": "perpetual",
        "updates_until": st.updates_until,
        "features": {},
    });
    let licence = mint(&SERVER_SEED, &payload.to_string());
    reply(
        200,
        json!({"token": token, "entitlement_token": token, "licence": licence}),
    )
}

fn entitlement(st: &mut FakeState, device_id: &str) -> HttpResponse {
    let token = st.mint_token(device_id);
    reply(200, json!({"token": token, "entitlement_token": token}))
}

/// `/app/{product}/v1/…`: the device license API, seats with the app's
/// sign-in, and support.
fn device_api(st: &mut FakeState, r: &HttpRequest, rest: &[&str]) -> HttpResponse {
    let path = format!("/v1/{}", rest.join("/"));
    let body = r.json_body().unwrap_or(Value::Null);
    st.request_product = match s(&body, "product") {
        p if p.is_empty() => "example-app".into(),
        p => p,
    };
    let ts = body.get("ts").and_then(|v| v.as_i64()).unwrap_or(0);
    let sig = s(&body, "sig");
    let bearer = r
        .header_value("Authorization")
        .map(|a| a.trim_start_matches("Bearer ").to_string());

    // Self-signed requests carry their public key.
    let self_signed = |sign_path: &str| {
        let d = body.get("device").cloned().unwrap_or(Value::Null);
        signed(&s(&d, "pubkey"), "POST", sign_path, &s(&d, "id"), ts, &sig)
    };
    // The rest are checked against the key stored at activation.
    let known = |st: &FakeState, method: &str, id: &str, ts: i64, sig: &str| {
        st.devices
            .get(id)
            .is_some_and(|k| signed(k, method, &path, id, ts, sig))
    };

    match (r.method.as_str(), rest) {
        ("POST", ["device", "activate"]) | ("POST", ["offline", "activate"])
            if st.server_keys.contains_key(&s(&body, "license_key")) =>
        {
            let key = s(&body, "license_key");
            if st.suspended_keys.contains(&key) || st.revoked_keys.contains(&key) {
                return err(403, "license_key_disabled");
            }
            if rest[0] == "offline" {
                return reply(
                    403,
                    json!({"error": "offline_not_allowed", "message": "A Server license must be activated online."}),
                );
            }
            if !self_signed("/v1/device/activate") {
                return err(401, "bad_signature");
            }
            let d = body["device"].clone();
            let id = s(&d, "id");
            if let Some(holder) = st.server_key_holders.get(&key).filter(|h| **h != id) {
                return reply(
                    409,
                    json!({"error": "no_seats_available", "message": format!("This license is in use on {holder}.")}),
                );
            }
            let owner = st.server_keys[&key].clone();
            server_seat(st, &d, &owner, &key);
            server_reply(st, &id)
        }
        ("POST", ["server", "activate"]) => {
            if !bearer.as_ref().is_some_and(|b| st.access.contains(b)) {
                return reply(401, json!({"message": "Unauthenticated."}));
            }
            if !st.licenses_scope {
                return err(403, "insufficient_scope");
            }
            if st.unknown_products.contains(&s(&body, "product")) {
                return err(404, "unknown_product");
            }
            if !self_signed(&path) {
                return err(401, "bad_signature");
            }
            let account = match body.get("account_id").and_then(|a| a.as_str()) {
                Some(a) if a != PERSONAL && Some(a) != st.team.as_deref() => {
                    return err(403, "forbidden");
                }
                Some(a) => a.to_string(),
                None => claim_account(st),
            };
            server_activate(st, &body["device"].clone(), &account)
        }
        ("POST", ["device", "activate"]) | ("POST", ["offline", "activate"]) => {
            let key = s(&body, "license_key");
            if !st.license_keys.contains(&key) {
                return err(404, "unknown_license_key");
            }
            if st.suspended_keys.contains(&key) || st.revoked_keys.contains(&key) {
                return err(403, "license_key_disabled");
            }
            if !self_signed("/v1/device/activate") {
                return err(401, "bad_signature");
            }
            let d = body["device"].clone();
            st.free_seats += 1; // a key always has room
            let account = if st.unowned_keys.contains(&key) {
                UNOWNED.to_string()
            } else {
                st.key_accounts
                    .get(&key)
                    .cloned()
                    .unwrap_or_else(|| PERSONAL.into())
            };
            if let Err(e) = seat_for(st, &d, &account) {
                return e;
            }
            st.device_keys.insert(s(&d, "id"), key);
            entitlement(st, &s(&d, "id"))
        }
        ("POST", ["apple", "redeem"]) => {
            if s(&body, "signed_transaction").is_empty() {
                return err(422, "invalid_transaction");
            }
            if !self_signed(&path) {
                return err(401, "bad_signature");
            }
            let d = body["device"].clone();
            st.free_seats += 1;
            // An App Store purchase belongs to no account until a sign-in
            // claim adopts it.
            if let Err(e) = seat_for(st, &d, UNOWNED) {
                return e;
            }
            entitlement(st, &s(&d, "id"))
        }
        ("POST", ["device", "renew"]) | ("POST", ["device", "release"]) => {
            let id = s(&body, "device_id");
            if !st.devices.contains_key(&id) {
                return err(404, "unknown_device");
            }
            if !known(st, "POST", &id, ts, &sig) {
                return err(401, "bad_signature");
            }
            if rest[1] == "release" {
                st.seats.retain(|x| x["device_id"] != id);
                st.server_key_holders.retain(|_, h| *h != id);
                st.devices.remove(&id);
                return reply(200, json!({"released": true}));
            }
            if st.released.remove(&id) || !st.seats.iter().any(|x| x["device_id"] == id) {
                return err(410, "seat_revoked");
            }
            let key = st.device_keys.get(&id).cloned().unwrap_or_default();
            if st.revoked_keys.contains(&key) {
                st.seats.retain(|x| x["device_id"] != id);
                return err(410, "seat_revoked");
            }
            if st.suspended_keys.contains(&key) {
                return err(403, "license_key_disabled");
            }
            if st.server_keys.contains_key(&key) {
                return server_reply(st, &id);
            }
            entitlement(st, &id)
        }
        ("POST", ["account", "authenticate"]) => {
            if !self_signed(&path) {
                return err(401, "bad_signature");
            }
            let ok = st
                .credentials
                .as_ref()
                .is_some_and(|(e, p)| *e == s(&body, "email") && *p == s(&body, "password"));
            if !ok {
                return err(401, "bad_credentials");
            }
            let d = body["device"].clone();
            let session = format!("sess{}", st.next());
            let needs_totp = st.totp.is_some();
            st.sessions
                .insert(session.clone(), (s(&d, "id"), !needs_totp));
            st.devices
                .entry(s(&d, "id"))
                .or_insert_with(|| s(&d, "pubkey"));
            reply(
                200,
                json!({
                    "status": if needs_totp { "totp_required" } else { "authenticated" },
                    "session": session,
                    "account_name": "Pat",
                    "account_type": "person",
                    "seats_available": st.free_seats,
                }),
            )
        }
        ("POST", ["account", "authenticate", "totp"]) => {
            let id = s(&body, "device_id");
            if !known(st, "POST", &id, ts, &sig) {
                return err(401, "bad_signature");
            }
            let session = s(&body, "session");
            if st.sessions.get(&session).is_none_or(|(d, _)| *d != id) {
                return err(401, "session_expired");
            }
            if st.totp.as_deref() != Some(s(&body, "code").as_str()) {
                return err(401, "bad_totp");
            }
            st.sessions.insert(session.clone(), (id, true));
            reply(200, json!({"status": "authenticated", "session": session}))
        }
        ("POST", ["account", "claim"]) if bearer.is_none() => {
            let id = s(&body, "device_id");
            if !known(st, "POST", &id, ts, &sig) {
                return err(401, "bad_signature");
            }
            let session = s(&body, "session");
            if st
                .sessions
                .remove(&session)
                .is_none_or(|(d, ok)| d != id || !ok)
            {
                return err(401, "session_expired");
            }
            let pubkey = st.devices.get(&id).cloned().unwrap_or_default();
            let account = claim_account(st);
            if let Err(e) = seat_for(st, &json!({"id": id, "pubkey": pubkey}), &account) {
                return e;
            }
            entitlement(st, &id)
        }
        (_, ["account", ..]) => {
            if !bearer.as_ref().is_some_and(|b| st.access.contains(b)) {
                // The claim answers in licensing's words; the seats API's
                // guard, as Laravel's, with only a message.
                if rest.last() != Some(&"claim") {
                    return reply(401, json!({"message": "Unauthenticated."}));
                }
                return err(401, "unauthenticated");
            }
            account_api(st, r, rest, &body, ts, &sig)
        }
        ("POST", ["device", "push-token"]) => {
            let id = s(&body, "device_id");
            if !known(st, "POST", &id, ts, &sig) {
                return err(401, "unknown_device");
            }
            st.push_tokens
                .push((id, s(&body, "platform"), s(&body, "token")));
            reply(200, json!({"registered": true}))
        }
        (method, ["support", "tickets", ..]) => support_api(st, r, method, rest, &body, &path),
        _ => err(404, "not_found"),
    }
}

fn account_api(
    st: &mut FakeState,
    r: &HttpRequest,
    rest: &[&str],
    body: &Value,
    ts: i64,
    sig: &str,
) -> HttpResponse {
    match (r.method.as_str(), rest) {
        ("POST", ["account", "claim"]) => {
            let d = body.get("device").cloned().unwrap_or(Value::Null);
            let id = s(&d, "id");
            if id.is_empty() || !signed(&s(&d, "pubkey"), "POST", "/v1/account/claim", &id, ts, sig)
            {
                return err(401, "bad_signature");
            }
            if let Some((status, code)) = st.claim_refusal.clone() {
                return err(status, &code);
            }
            let account = claim_account(st);
            if let Err(e) = seat_for(st, &d, &account) {
                return e;
            }
            entitlement(st, &id)
        }
        ("GET", ["account", "seats"]) => reply(200, json!({"seats": st.seats})),
        ("POST", ["account", "seats", id, "release"]) => {
            let id: i64 = id.parse().unwrap_or(-1);
            let Some(i) = st.seats.iter().position(|x| x["seat_id"] == id) else {
                return err(404, "not_found");
            };
            if st.seats[i]["can_release"] != true {
                return err(403, "forbidden");
            }
            let seat = st.seats.remove(i);
            st.released.insert(s(&seat, "device_id"));
            st.free_seats += 1;
            reply(200, json!({"seat_id": id, "released": true}))
        }
        _ => err(404, "not_found"),
    }
}

fn ticket_json(t: &FakeTicket) -> Value {
    json!({
        "id": t.id, "subject": t.subject, "status": t.status,
        "created_at": t.created_at, "last_message_at": t.last_message_at,
    })
}

fn support_api(
    st: &mut FakeState,
    r: &HttpRequest,
    method: &str,
    rest: &[&str],
    body: &Value,
    path: &str,
) -> HttpResponse {
    let (id, ts, sig) = if method == "GET" {
        (
            r.header_value("X-Device-Id").unwrap_or("").to_string(),
            r.header_value("X-Ts")
                .and_then(|t| t.parse().ok())
                .unwrap_or(0),
            r.header_value("X-Sig").unwrap_or("").to_string(),
        )
    } else {
        (
            s(body, "device_id"),
            body.get("ts").and_then(|v| v.as_i64()).unwrap_or(0),
            s(body, "sig"),
        )
    };
    let Some(key) = st.devices.get(&id).cloned() else {
        return err(401, "unknown_device");
    };
    if !signed(&key, method, path, &id, ts, &sig) {
        return err(401, "bad_signature");
    }
    tickets(st, &id, method, &rest[2..], body)
}

/// The ticket store both support APIs share; `owner` is the device id or,
/// for the signed-in API, the user and product.
fn tickets(
    st: &mut FakeState,
    owner: &str,
    method: &str,
    rest: &[&str],
    body: &Value,
) -> HttpResponse {
    let id = owner.to_string();
    let clock = st.clock;
    match (method, rest) {
        _ if st.support_rate_limited => reply(
            429,
            json!({"error": "rate_limited", "message": "Too many requests. Try again later."}),
        ),
        ("POST", []) => {
            let subject = s(body, "subject");
            let message = s(body, "message");
            if subject.chars().any(char::is_control) {
                return err(422, "invalid_subject");
            }
            // An identical resend returns the first ticket.
            if let Some(t) = st.tickets.iter().find(|t| {
                t.device_id == id
                    && t.subject == subject
                    && t.messages.first().map(|m| &m.1) == Some(&message)
            }) {
                return reply(200, json!({"ticket": ticket_json(t)}));
            }
            let open = st
                .tickets
                .iter()
                .filter(|t| t.device_id == id && t.status != "closed")
                .count();
            if open >= st.open_ticket_cap {
                return err(429, "too_many_open_tickets");
            }
            let n = st.next();
            let t = FakeTicket {
                id: format!("tkt_{n}"),
                device_id: id,
                subject: s(body, "subject"),
                status: "open".into(),
                created_at: clock,
                last_message_at: clock,
                messages: vec![("you".into(), s(body, "message"), clock)],
                diagnostics: body
                    .get("app_diagnostics")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
            };
            let j = ticket_json(&t);
            st.tickets.push(t);
            reply(200, json!({"ticket": j}))
        }
        ("GET", []) => {
            let list: Vec<Value> = st
                .tickets
                .iter()
                .filter(|t| t.device_id == id)
                .map(ticket_json)
                .collect();
            reply(200, json!({"tickets": list}))
        }
        ("GET", [tid]) => match st
            .tickets
            .iter()
            .find(|t| t.id == *tid && t.device_id == id)
        {
            Some(t) => reply(
                200,
                json!({
                    "ticket": ticket_json(t),
                    "messages": t.messages.iter().map(|(a, b, at)| json!({"author": a, "body": b, "at": at})).collect::<Vec<_>>(),
                }),
            ),
            None => err(404, "unknown_ticket"),
        },
        ("POST", [tid, "messages"]) => match st
            .tickets
            .iter_mut()
            .find(|t| t.id == *tid && t.device_id == id)
        {
            Some(t) => {
                t.status = "open".into();
                t.last_message_at = clock;
                t.messages.push(("you".into(), s(body, "message"), clock));
                let j = ticket_json(t);
                reply(200, json!({"ticket": j}))
            }
            None => err(404, "unknown_ticket"),
        },
        _ => err(404, "not_found"),
    }
}

fn cloud(
    st: &mut FakeState,
    r: &HttpRequest,
    segs: &[&str],
    query: &HashMap<String, String>,
    account: &str,
) -> HttpResponse {
    let body = r.json_body().unwrap_or(Value::Null);
    match (r.method.as_str(), segs) {
        ("GET", ["oauth", "userinfo"]) => {
            let (sub, name, email) = &st.browser_user;
            let mut user = json!({"sub": sub, "name": name, "email": email});
            if let Some(verified) = st.email_verified {
                user["email_verified"] = json!(verified);
            }
            reply(200, user)
        }
        ("GET", ["v1", "inventory", product]) => {
            if !st.features.contains(&format!("{product}.inventory")) {
                return err(403, "not_entitled");
            }
            let devices = st.inventory.get(*product).cloned().unwrap_or_default();
            reply(
                200,
                json!({"product": product, "count": devices.len(), "updated_at": st.time(), "devices": devices}),
            )
        }
        ("PUT", ["v1", "inventory", product]) => {
            if !st.features.contains(&format!("{product}.inventory")) {
                return err(403, "not_entitled");
            }
            let Some(devices) = body.get("devices").and_then(|d| d.as_array()).cloned() else {
                return err(400, "bad_request");
            };
            if let Some(i) = devices
                .iter()
                .position(|d| d.get("id").and_then(|v| v.as_str()).is_none())
            {
                return reply(
                    422,
                    json!({"error": "invalid_inventory", "message": format!("devices[{i}].id is required.")}),
                );
            }
            let count = devices.len();
            st.inventory.insert(product.to_string(), devices);
            reply(
                200,
                json!({"product": product, "count": count, "updated_at": st.time()}),
            )
        }
        ("POST", ["oauth", "sso", "ticket"]) => {
            let audience = s(&body, "audience");
            if !st.sso_audiences.contains(&audience) {
                return err(403, "invalid_target");
            }
            let n = st.next();
            st.login_tokens.insert(
                format!("lt{n}"),
                (
                    s(&body, "code_challenge"),
                    s(&body, "nonce"),
                    format!("{audience}-client"),
                ),
            );
            reply(
                200,
                json!({
                    "login_token": format!("lt{n}"),
                    "token_type": "urn:meros:params:oauth:token-type:sso-ticket",
                    "expires_in": 120,
                    "audience": audience,
                    "client_id": format!("{audience}-client"),
                }),
            )
        }
        ("GET", ["v1", "accounts"]) => {
            let mut list = vec![
                json!({"id": PERSONAL, "type": "person", "name": "Pat", "role": "owner", "default": st.team.is_none()}),
            ];
            if let Some(t) = &st.team {
                list.push(json!({"id": t, "type": "org", "name": "Crew", "role": "member", "default": true}));
            }
            reply(200, json!({"accounts": list}))
        }
        ("GET", ["v1", "entitlements"]) => {
            if let Some(a) = query.get("account_id")
                && a != PERSONAL
                && Some(a) != st.team.as_ref()
            {
                return err(403, "forbidden");
            }
            let mut f: Map<String, Value> = st
                .features
                .iter()
                .map(|k| (k.clone(), json!(true)))
                .collect();
            f.insert(
                "tier".into(),
                json!(if st.features.is_empty() {
                    "free"
                } else {
                    "pro"
                }),
            );
            let account = query
                .get("account_id")
                .cloned()
                .unwrap_or_else(|| PERSONAL.into());
            let entitlements = if st.features.is_empty() {
                json!([])
            } else {
                json!([{"sku": "pro", "kind": "subscription", "status": "active",
                        "expires_at": st.entitlement_expires_at}])
            };
            reply(
                200,
                json!({"product": query.get("product"), "account_id": account,
                       "features": f, "entitlements": entitlements}),
            )
        }
        (_, ["v1", "profiles", ns]) => profiles(st, &r.method, ns, &body),
        (_, ["v1", "docs", product, collection, rest @ ..]) => {
            if account != PERSONAL && Some(account) != st.team.as_deref() {
                return err(403, "forbidden");
            }
            docs(
                st,
                &r.method,
                &format!("{account}/{product}/{collection}"),
                product,
                rest,
                query,
                &body,
            )
        }
        (_, ["v1", "files", product, collection, rest @ ..]) => {
            if !st.file_collections.contains(*collection) {
                return err(404, "not_found");
            }
            files(
                st,
                &r.method,
                account,
                &format!("{account}/{product}/{collection}"),
                rest,
                &body,
            )
        }
        ("POST", ["v1", "events"]) => {
            if let Some(id) = r.header_value(ACCOUNT_HEADER) {
                let refusal = st.event_account_refusal.clone().or_else(|| {
                    (id != PERSONAL && st.team.as_deref() != Some(id))
                        .then(|| "unknown_account".to_string())
                });
                if let Some(code) = refusal {
                    return err(if code == "unknown_account" { 404 } else { 403 }, &code);
                }
            }
            ingest(st, &body)
        }
        (method, ["v1", "support", product, "tickets", rest @ ..]) => {
            if !st.support_scope {
                return err(403, "insufficient_scope");
            }
            if st.unknown_products.contains(*product) {
                return err(404, "unknown_product");
            }
            tickets(st, &format!("user:u1/{product}"), method, rest, &body)
        }
        _ => err(404, "not_found"),
    }
}

fn profiles(st: &mut FakeState, method: &str, ns: &str, body: &Value) -> HttpResponse {
    if method == "DELETE" {
        st.profiles.remove(ns);
        return reply(200, json!({"deleted": true}));
    }
    let clock = st.clock;
    let mut p = st.profiles.get(ns).cloned().unwrap_or_default();
    if method == "PUT" {
        let keys = body
            .get("keys")
            .and_then(|k| k.as_object())
            .cloned()
            .unwrap_or_default();
        let mut merged = p.clone();
        merged.extend(keys.clone());
        if serde_json::to_vec(&merged).map(|v| v.len()).unwrap_or(0) > 256 * 1024 {
            return err(413, "profile_too_large");
        }
        for (k, v) in keys {
            if v.is_null() {
                p.remove(&k);
            } else {
                p.insert(k.clone(), v);
            }
            st.profile_times.insert(format!("{ns}/{k}"), clock);
        }
        st.profiles.insert(ns.to_string(), p.clone());
    }
    let meta: Map<String, Value> = p
        .keys()
        .map(|k| {
            let t = st
                .profile_times
                .get(&format!("{ns}/{k}"))
                .copied()
                .unwrap_or(clock);
            (k.clone(), json!(rfc3339_ms(t * 1000)))
        })
        .collect();
    reply(
        200,
        json!({"namespace": ns, "keys": p, "key_meta": meta, "updated_at": st.time()}),
    )
}

fn docs(
    st: &mut FakeState,
    method: &str,
    base: &str,
    product: &str,
    rest: &[&str],
    query: &HashMap<String, String>,
    body: &Value,
) -> HttpResponse {
    let time = st.time();
    if rest.is_empty() {
        let list: Vec<Value> = st
            .docs
            .iter()
            .filter(|(k, _)| k.starts_with(&format!("{base}/")) && !st.deleted.contains(*k))
            .map(|(k, v)| json!({"key": &k[base.len() + 1..], "head_version": v.last().map(|d| d.version), "updated_at": time}))
            .collect();
        return reply(200, json!({"documents": list}));
    }
    let key = rest[0];
    let id = format!("{base}/{key}");
    if rest.get(1) == Some(&"versions") {
        let Some(v) = st.docs.get(&id) else {
            return err(404, "not_found");
        };
        let list: Vec<Value> = v
            .iter()
            .rev()
            .map(|d| json!({"version": d.version, "created_at": time, "size_bytes": 10}))
            .collect();
        return reply(200, json!({"versions": list}));
    }
    match method {
        "GET" => {
            let Some(versions) = st.docs.get(&id).filter(|_| !st.deleted.contains(&id)) else {
                return err(404, "not_found");
            };
            let want: Option<i64> = query.get("version").and_then(|v| v.parse().ok());
            let found = match want {
                None => versions.last(),
                Some(w) => versions.iter().find(|d| d.version == w),
            };
            match found {
                Some(d) => reply(
                    200,
                    json!({"key": key, "version": d.version, "head_version": versions.last().unwrap().version, "body": d.body}),
                ),
                None => err(404, "not_found"),
            }
        }
        "PUT" => {
            let head = st
                .docs
                .get(&id)
                .and_then(|v| v.last())
                .map(|d| d.version)
                .unwrap_or(0);
            if let Some(b) = body.get("base_version").and_then(|v| v.as_i64())
                && b != head
            {
                return reply(
                    409,
                    json!({"error": "version_conflict", "message": "Stale.", "head": {
                        "version": head,
                        "content_hash": st.docs.get(&id).and_then(|l| l.last()).map(|d| crate::cloud::content_hash(&d.body)),
                        "updated_at": st.time(),
                    }}),
                );
            }
            let cap = st.version_cap(product);
            let list = st.docs.entry(id.clone()).or_default();
            list.push(DocVersion {
                version: head + 1,
                body: body.get("body").cloned().unwrap_or(json!({})),
            });
            while list.len() > cap {
                list.remove(0);
            }
            st.deleted.remove(&id);
            reply(
                201,
                json!({"key": key, "version": head + 1, "head_version": head + 1}),
            )
        }
        "DELETE" => {
            if !st.docs.contains_key(&id) {
                return err(404, "not_found");
            }
            st.deleted.insert(id);
            HttpResponse::new(204, Vec::new())
        }
        _ => err(405, "method_not_allowed"),
    }
}

fn describe(sha: &str, size: usize, status: &str, time: &str) -> Value {
    json!({"sha256": sha, "size": size, "status": status, "created_at": time})
}

fn files(
    st: &mut FakeState,
    method: &str,
    account: &str,
    base: &str,
    rest: &[&str],
    body: &Value,
) -> HttpResponse {
    let time = st.time();
    if rest.is_empty() {
        if method == "GET" {
            let list: Vec<Value> = st
                .files
                .iter()
                .filter(|(k, _)| k.starts_with(&format!("{base}/")))
                .map(|(k, v)| {
                    describe(k.rsplit('/').next().unwrap_or(""), v.len(), "stored", &time)
                })
                .collect();
            return reply(200, json!({"files": list}));
        }
        let sha = s(body, "sha256");
        let size = body.get("size").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let id = format!("{base}/{sha}");
        if st.files.contains_key(&id) {
            let mut d = describe(&sha, size, "stored", &time);
            d["upload"] = Value::Null;
            return reply(200, d);
        }
        if size > st.file_cap {
            return err(413, "file_too_large");
        }
        let used: usize = st
            .files
            .iter()
            .filter(|(k, _)| k.starts_with(&format!("{account}/")))
            .map(|(_, v)| v.len())
            .sum();
        if used + size > st.file_quota {
            return err(413, "quota_exceeded");
        }
        st.pending_files.insert(id.clone(), size);
        let mut d = describe(&sha, size, "pending", &time);
        d["upload"] = json!({
            "url": format!("https://{BUCKET_HOST}/{id}"),
            "headers": {"Content-Type": "application/octet-stream"},
            "expires_at": rfc3339_ms((st.clock + 900) * 1000),
        });
        return reply(201, d);
    }
    let sha = rest[0];
    let id = format!("{base}/{sha}");
    if rest.get(1) == Some(&"complete") {
        let (Some(bytes), Some(size)) = (st.bucket.remove(&id), st.pending_files.get(&id).copied())
        else {
            return err(409, "not_uploaded");
        };
        st.pending_files.remove(&id);
        if bytes.len() != size || file_hash(&bytes) != sha {
            return err(422, "file_mismatch");
        }
        st.files.insert(id, bytes);
        return reply(200, describe(sha, size, "stored", &time));
    }
    let Some(len) = st.files.get(&id).map(Vec::len) else {
        return err(404, "not_found");
    };
    if method == "DELETE" {
        st.files.remove(&id);
        return reply(200, json!({"sha256": sha, "deleted": true}));
    }
    let mut d = describe(sha, len, "stored", &time);
    d["download"] = json!({"url": format!("https://{BUCKET_HOST}/{id}"), "expires_at": rfc3339_ms((st.clock + 900) * 1000)});
    reply(200, d)
}

fn ingest(st: &mut FakeState, body: &Value) -> HttpResponse {
    if let Some((status, code, after)) = st.event_refusals.pop_front() {
        let mut r = match code.as_str() {
            "" => HttpResponse::new(status, Vec::new()),
            code => err(status, code),
        };
        if let Some(s) = after {
            r.headers.push(("Retry-After".into(), s.to_string()));
        }
        return r;
    }
    let events: Vec<Value> = match body {
        Value::Array(a) => a.clone(),
        Value::Object(_) => vec![body.clone()],
        _ => return err(422, "invalid_body"),
    };
    if events.len() > st.event_batch_cap {
        return reply(
            413,
            json!({"error": "batch_too_large", "max": st.event_batch_cap}),
        );
    }
    store_events(&mut st.events, events)
}

/// Adds the events that are valid and new to `stored`.
fn store_events(stored: &mut Vec<Value>, events: Vec<Value>) -> HttpResponse {
    let (mut accepted, mut duplicates, mut rejected) = (0, 0, 0);
    let mut errors = Vec::new();
    for e in events {
        let ok = e.get("envelope") == Some(&json!(1))
            && ["id", "occurred_at", "type", "severity"]
                .iter()
                .all(|k| e.get(*k).is_some_and(|v| v.is_string()))
            && e.pointer("/source/instance").is_some_and(|v| v.is_string());
        if !ok {
            rejected += 1;
            errors.push(json!("invalid envelope"));
            continue;
        }
        let dup = stored
            .iter()
            .any(|x| x["id"] == e["id"] && x["source"]["instance"] == e["source"]["instance"]);
        if dup {
            duplicates += 1;
        } else {
            accepted += 1;
            stored.push(e);
        }
    }
    reply(
        202,
        json!({"accepted": accepted, "duplicates": duplicates, "rejected": rejected, "errors": errors}),
    )
}

// ───────────────────────────── The instance channel ─────────────────────────────

/// The host of the fake's channel socket (in-memory, from
/// [`FakeMeros::connector`]).
pub const CHANNEL_HOST: &str = "ws.fake.meros.test";
/// The fake's Pusher app key.
pub const CHANNEL_KEY: &str = "fake-key";
const CHANNEL_SECRET: &str = "fake-secret";

/// An instance's private channel, as meros.co names it.
pub fn channel_name(product: &str, device_id: &str) -> String {
    let hash: String = Sha256::digest(format!("{product}|{device_id}").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("private-instance.{product}.{}", &hash[..40])
}

/// The fake's channel authorization: `key:hex sha256(secret|socket:channel)`
/// (meros.co uses an HMAC; only the fake checks this one).
pub fn channel_signature(socket_id: &str, channel: &str) -> String {
    let hash: String = Sha256::digest(format!("{CHANNEL_SECRET}|{socket_id}:{channel}").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{CHANNEL_KEY}:{hash}")
}

fn socket_id_ok(id: &str) -> bool {
    id.split_once('.').is_some_and(|(a, b)| {
        !a.is_empty() && !b.is_empty() && (a.to_string() + b).bytes().all(|c| c.is_ascii_digit())
    })
}

/// `POST /v1/instance/channel-auth`, as meros.co: a known instance's signed
/// call with its socket id.
fn channel_auth(st: &mut FakeState, r: &HttpRequest) -> HttpResponse {
    let f: HashMap<String, String> = r.form_fields().into_iter().collect();
    let product = f.get("product").cloned().unwrap_or_default();
    if product.is_empty() {
        return oauth_err(400, "invalid_request", "Unknown product.");
    }
    match signed_body(st, r, "/v1/instance/channel-auth") {
        Ok(true) => {}
        Ok(false) => {
            return oauth_err(
                403,
                "unknown_device",
                "This instance is not activated or registered.",
            );
        }
        Err(e) => return e,
    }
    if !st.channel {
        return oauth_err(
            503,
            "channel_unavailable",
            "The instance channel is not configured on this server.",
        );
    }
    let socket_id = f.get("socket_id").cloned().unwrap_or_default();
    if !socket_id_ok(&socket_id) {
        return oauth_err(
            400,
            "invalid_request",
            "socket_id must be the id the socket gave.",
        );
    }
    let channel = channel_name(&product, &f["device_id"]);
    let auth = channel_signature(&socket_id, &channel);
    reply(200, json!({"channel": channel, "auth": auth}))
}

/// `POST /v1/instance/relay-auth`, as meros.co: a relay's signed call
/// with `grants[]` and, to join channels, `socket_id`, each grant checked on
/// its own (its signature, that it names this relay, its expiry, revocation,
/// and that the instance is known with that key). The fake has no accounts
/// for relays, so it answers `different_account` only when
/// [`FakeState::relay_auth_refusal`] says so.
fn relay_auth(st: &mut FakeState, r: &HttpRequest) -> HttpResponse {
    let fields = r.form_fields();
    let f: HashMap<String, String> = fields.iter().cloned().collect();
    if !f
        .get("product")
        .is_some_and(|p| st.relay_products.contains(p))
    {
        return oauth_err(
            403,
            "not_a_relay",
            "Only a relay product relays instance channels.",
        );
    }
    match signed_body(st, r, "/v1/instance/relay-auth") {
        Ok(true) => {}
        Ok(false) => {
            return oauth_err(
                403,
                "unknown_device",
                "This instance is not activated or registered.",
            );
        }
        Err(e) => return e,
    }
    let (relay, relay_pubkey) = (f["device_id"].clone(), f["device_pubkey"].clone());
    let socket_id = f.get("socket_id").cloned();
    if socket_id.as_ref().is_some_and(|id| !socket_id_ok(id)) {
        return oauth_err(
            400,
            "invalid_request",
            "socket_id must be the id the socket gave.",
        );
    }
    let grants: Vec<String> = fields
        .iter()
        .filter(|(k, _)| k.starts_with("grants["))
        .map(|(_, v)| v.clone())
        .collect();
    if grants.is_empty() || grants.len() > 200 {
        return oauth_err(
            400,
            "invalid_request",
            "grants must hold between 1 and 200 relay grants.",
        );
    }
    let answers: Vec<Value> = grants
        .iter()
        .map(|g| match check_grant(st, g, &relay) {
            Ok(g) if g.uses == RelayUses::Channel && socket_id.is_none() => {
                json!({"grant_id": g.grant_id, "error": "socket_required",
                       "error_description": "Refused: socket_required."})
            }
            Ok(g) => {
                st.relay_grants.insert(
                    g.grant_id.clone(),
                    (g.product.clone(), g.device_id.clone(), relay.clone()),
                );
                let mut v = json!({"grant_id": g.grant_id, "product": g.product,
                    "device_id": g.device_id, "uses": uses_list(g.uses)});
                if g.uses.covers(RelayUses::Channel)
                    && let Some(socket_id) = &socket_id
                {
                    let channel = channel_name(&g.product, &g.device_id);
                    v["auth"] = json!(channel_signature(socket_id, &channel));
                    v["channel"] = json!(channel);
                }
                if g.uses.covers(RelayUses::Events) {
                    let (statement, expires) = relay_statement(&g, &relay, &relay_pubkey);
                    v["statement"] = json!(statement);
                    v["statement_expires_at"] = json!(expires);
                }
                v
            }
            Err((grant_id, code)) => {
                let mut v =
                    json!({"error": code, "error_description": format!("Refused: {code}.")});
                if let Some(id) = grant_id {
                    v["grant_id"] = json!(id);
                }
                v
            }
        })
        .collect();
    reply(200, json!({"grants": answers}))
}

/// `uses` as the services list it.
fn uses_list(uses: RelayUses) -> Vec<&'static str> {
    uses.as_str().split(',').collect()
}

/// meros.co's statement that a relay may take an instance's events, signed
/// with the product's (the Server) key, and when it expires: with the grant,
/// or after seven days.
fn relay_statement(g: &CheckedGrant, relay: &str, relay_pubkey: &str) -> (String, i64) {
    // Real time, like the members statement.
    let now = unix_now();
    let expires = g.expires_at.min(now + 7 * 86_400);
    let payload = json!({
        "v": 1, "typ": "relay_statement", "kid": SERVER_KID, "grant_id": g.grant_id,
        "product": g.product, "device_id": g.device_id, "device_pubkey": g.pubkey,
        "relay_device_id": relay, "relay_device_pubkey": relay_pubkey,
        "iat": now, "exp": expires,
    });
    (mint(&SERVER_SEED, &payload.to_string()), expires)
}

type GrantRefusal = (Option<String>, String);

/// A relay grant that passed every check.
struct CheckedGrant {
    grant_id: String,
    product: String,
    device_id: String,
    pubkey: String,
    expires_at: i64,
    uses: RelayUses,
}

/// One relay grant, or the refusal.
fn check_grant(st: &FakeState, body: &str, relay: &str) -> Result<CheckedGrant, GrantRefusal> {
    let checked = verify_grant(st, body, relay).map_err(|(id, code)| (id, code.to_string()))?;
    match &st.relay_auth_refusal {
        Some(code) => Err((Some(checked.grant_id), code.clone())),
        None => Ok(checked),
    }
}

fn verify_grant(
    st: &FakeState,
    body: &str,
    relay: &str,
) -> Result<CheckedGrant, (Option<String>, &'static str)> {
    let Some((signed, sig)) = body.rsplit_once("&sig=") else {
        return Err((None, "invalid_grant"));
    };
    let f: HashMap<String, String> = url::form_urlencoded::parse(signed.as_bytes())
        .into_owned()
        .collect();
    let field = |k: &str| f.get(k).cloned().unwrap_or_default();
    let grant_id = field("grant_id");
    let id_ok = |v: &str| {
        (16..=64).contains(&v.len())
            && v.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    };
    let gid = id_ok(&grant_id).then(|| grant_id.clone());
    let (product, device_id, pubkey) =
        (field("product"), field("device_id"), field("device_pubkey"));
    let ts: Option<i64> = field("ts").parse().ok();
    let expires: Option<i64> = field("expires_at").parse().ok();
    let (Some(ts), Some(expires)) = (ts, expires) else {
        return Err((gid, "invalid_grant"));
    };
    if gid.is_none()
        || device_id.is_empty()
        || !id_ok(&field("nonce"))
        || product.is_empty()
        || st.relay_products.contains(&product)
    {
        return Err((gid, "invalid_grant"));
    }
    let uses = match f.get("uses") {
        None => RelayUses::Channel,
        Some(u) => match RelayUses::parse(u) {
            Some(u) => u,
            None => return Err((gid, "invalid_grant")),
        },
    };
    let hash: String = Sha256::digest(signed.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let verified = (|| {
        let key: [u8; 32] = URL_SAFE_NO_PAD.decode(&pubkey).ok()?.try_into().ok()?;
        let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(sig).ok()?).ok()?;
        VerifyingKey::from_bytes(&key)
            .ok()?
            .verify(
                format!("POST|/v1/instance/relay-grant|{device_id}|{ts}|{hash}").as_bytes(),
                &sig,
            )
            .ok()
    })()
    .is_some();
    if !verified {
        return Err((gid, "bad_signature"));
    }
    let now = unix_now();
    if ts > now + 600 || expires > ts + 30 * 86_400 {
        return Err((gid, "invalid_grant"));
    }
    if expires <= now {
        return Err((gid, "grant_expired"));
    }
    if field("relay_device_id") != relay {
        return Err((gid, "wrong_relay"));
    }
    let known = st.devices.get(&device_id).cloned().or_else(|| {
        st.registered_devices
            .get(&device_id)
            .map(|(k, _)| k.clone())
    });
    let Some(known) = known else {
        return Err((gid, "unknown_device"));
    };
    if known != pubkey {
        return Err((gid, "bad_signature"));
    }
    if st
        .relay_grants
        .get(&grant_id)
        .is_some_and(|(p, d, _)| *p != product || *d != device_id)
    {
        return Err((gid, "invalid_grant"));
    }
    if st.revoked_grants.contains(&grant_id) {
        return Err((gid, "grant_revoked"));
    }
    Ok(CheckedGrant {
        grant_id,
        product,
        device_id,
        pubkey,
        expires_at: expires,
        uses,
    })
}

/// `POST /v1/instance/relay-grant/revoke`, as meros.co: the instance's
/// signed call; the grant is refused from then on and the channel is sent
/// `relay.revoked`.
fn revoke_relay_grant(st: &mut FakeState, r: &HttpRequest) -> HttpResponse {
    let f: HashMap<String, String> = r.form_fields().into_iter().collect();
    let product = f.get("product").cloned().unwrap_or_default();
    match signed_body(st, r, "/v1/instance/relay-grant/revoke") {
        Ok(true) => {}
        Ok(false) => {
            return oauth_err(
                403,
                "unknown_device",
                "This instance is not activated or registered.",
            );
        }
        Err(e) => return e,
    }
    let device_id = f["device_id"].clone();
    let grant_id = f.get("grant_id").cloned().unwrap_or_default();
    if !(16..=64).contains(&grant_id.len())
        || !grant_id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    {
        return oauth_err(
            400,
            "invalid_request",
            "grant_id must be the grant's 16 to 64 URL-safe characters.",
        );
    }
    let relay = match st.relay_grants.get(&grant_id) {
        Some((p, d, _)) if *p != product || *d != device_id => {
            return oauth_err(
                403,
                "invalid_request",
                "That grant belongs to another instance.",
            );
        }
        Some((_, _, relay)) => Some(relay.clone()),
        None => None,
    };
    st.revoked_grants.insert(grant_id.clone());
    send_message(
        st,
        &product,
        &device_id,
        "relay.revoked",
        json!({"grant_id": grant_id, "relay_device_id": relay}),
    );
    reply(200, json!({"revoked": true}))
}

/// Seals a message in the `instance_message` envelope with the Server key
/// and sends it to the instance's channel. Lost, like on meros.co, when no
/// socket is subscribed; true when one is.
fn send_message(
    st: &mut FakeState,
    product: &str,
    device_id: &str,
    kind: &str,
    body: Value,
) -> bool {
    let channel = channel_name(product, device_id);
    if !st.channel_subscribed.contains(&channel) {
        return false;
    }
    let n = st.next();
    let payload = json!({
        "v": 1, "typ": "instance_message", "kid": SERVER_KID, "id": format!("01FAKE{n:020}"),
        "type": kind, "product": product, "device_id": device_id, "iat": unix_now(), "body": body,
    });
    let token = mint(&SERVER_SEED, &payload.to_string());
    let data = json!({"message": token}).to_string();
    st.channel_outbox.push((channel, kind.to_string(), data));
    true
}

impl FakeState {
    /// Sends `kind` with `body` to the instance's channel, sealed; false
    /// when no socket is subscribed to it (the message is lost).
    pub fn send_instance_message(
        &mut self,
        product: &str,
        device_id: &str,
        kind: &str,
        body: Value,
    ) -> bool {
        send_message(self, product, device_id, kind, body)
    }

    /// Sends the instance its current members statement as `kind`
    /// (`members.updated` or `statement.renewed`), as meros.co does when the
    /// team or the roles change. False when the instance is unknown or no
    /// socket is subscribed.
    pub fn send_members(&mut self, product: &str, device_id: &str, kind: &str) -> bool {
        let pubkey = self.devices.get(device_id).cloned().or_else(|| {
            self.registered_devices
                .get(device_id)
                .map(|(k, _)| k.clone())
        });
        let Some(pubkey) = pubkey else { return false };
        let a = members_answer(self, product, device_id, &pubkey);
        let body = json!({"version": a["version"], "expires_at": a["expires_at"], "statement": a["statement"]});
        send_message(self, product, device_id, kind, body)
    }

    /// Closes every open channel socket, as a dropped connection does.
    pub fn drop_channel_sockets(&mut self) {
        self.channel_epoch += 1;
        self.channel_subscribed.clear();
    }
}

impl FakeMeros {
    /// See [`FakeState::send_instance_message`].
    pub fn push_instance_message(
        &self,
        product: &str,
        device_id: &str,
        kind: &str,
        body: Value,
    ) -> bool {
        self.state()
            .send_instance_message(product, device_id, kind, body)
    }

    /// See [`FakeState::send_members`].
    pub fn push_members(&self, product: &str, device_id: &str, kind: &str) -> bool {
        self.state().send_members(product, device_id, kind)
    }

    /// See [`FakeState::drop_channel_sockets`].
    pub fn drop_channel_sockets(&self) {
        self.state().drop_channel_sockets()
    }

    /// Whether a socket is subscribed to the instance's channel now.
    pub fn channel_subscribed(&self, product: &str, device_id: &str) -> bool {
        self.state()
            .channel_subscribed
            .contains(&channel_name(product, device_id))
    }

    /// The fake's channel sockets, in memory, for
    /// [`InstanceChannel`](crate::channel::InstanceChannel).
    #[cfg(feature = "channel")]
    pub fn connector(self: &Arc<Self>) -> Arc<dyn crate::channel::Connector> {
        let fake = self.clone();
        fake_connector(Arc::new(move |f: &mut dyn FnMut(&mut FakeState)| {
            f(&mut fake.state())
        }))
    }
}

/// Runs a function on the fake's state, wherever that is kept.
pub type FakeStateAccess = Arc<dyn Fn(&mut dyn FnMut(&mut FakeState)) + Send + Sync>;

/// Channel sockets on a fake whose state `access` reaches (the helper's
/// fake mode keeps it in a file).
#[cfg(feature = "channel")]
pub fn fake_connector(access: FakeStateAccess) -> Arc<dyn crate::channel::Connector> {
    Arc::new(FakeConnector { access })
}

#[cfg(feature = "channel")]
struct FakeConnector {
    access: FakeStateAccess,
}

#[cfg(feature = "channel")]
struct FakeSocket {
    access: FakeStateAccess,
    /// The relay's socket rather than meros.co's.
    relay: bool,
    /// On the relay's socket: the instance's meros.co channel it forwards,
    /// and the relay channel it forwards to.
    forward: Option<(String, String)>,
    socket_id: String,
    epoch: u64,
    subscribed: Option<String>,
    queue: std::collections::VecDeque<String>,
}

#[cfg(feature = "channel")]
impl crate::channel::Connector for FakeConnector {
    fn connect<'a>(
        &'a self,
        url: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn crate::channel::Socket>, Error>> {
        Box::pin(async move {
            let host = url::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string));
            let relay = host.as_deref() == Some(RELAY_HOST);
            if host.as_deref() != Some(CHANNEL_HOST) && !relay {
                return Err(Error::network(format!("The fake has no socket at {url}")));
            }
            let (mut up, mut n, mut epoch) = (true, 0, 0);
            (self.access)(&mut |st| {
                up = if relay {
                    st.relay_advertised.is_some()
                } else {
                    st.channel && !st.meros_unreachable
                };
                n = st.next();
                epoch = st.channel_epoch;
            });
            if !up {
                return Err(Error::network("The fake's channel is off"));
            }
            let socket_id = format!("{n}.{}", n * 7 + 1);
            let mut queue = std::collections::VecDeque::new();
            queue.push_back(
                json!({"event": "pusher:connection_established",
                       "data": json!({"socket_id": socket_id, "activity_timeout": 30}).to_string()})
                .to_string(),
            );
            Ok(Box::new(FakeSocket {
                access: self.access.clone(),
                relay,
                forward: None,
                socket_id,
                epoch,
                subscribed: None,
                queue,
            }) as Box<dyn crate::channel::Socket>)
        })
    }
}

#[cfg(feature = "channel")]
impl crate::channel::Socket for FakeSocket {
    fn send(&mut self, text: String) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
            match v["event"].as_str() {
                Some("pusher:ping") => self
                    .queue
                    .push_back(json!({"event": "pusher:pong", "data": "{}"}).to_string()),
                Some("pusher:subscribe") => {
                    let channel = v["data"]["channel"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    let mut ok = v["data"]["auth"].as_str()
                        == Some(channel_signature(&self.socket_id, &channel).as_str());
                    // The relay's socket carries only relay channels, for
                    // instances it has joined.
                    let forward = if self.relay {
                        let parts: Vec<&str> = channel.splitn(3, '.').collect();
                        match parts.as_slice() {
                            ["private-relay", product, device] => {
                                Some((channel_name(product, device), device.to_string()))
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    ok &= self.relay == forward.is_some();
                    let mut live = true;
                    if ok {
                        (self.access)(&mut |st| {
                            live = st.channel_epoch == self.epoch;
                            match &forward {
                                Some((_, device)) => {
                                    ok = st.relay_joined.contains_key(device);
                                    if live && ok {
                                        st.relay_subscribed.insert(channel.clone());
                                    }
                                }
                                None if live => {
                                    st.channel_subscribed.insert(channel.clone());
                                }
                                None => {}
                            }
                        });
                    }
                    if ok {
                        if live {
                            self.subscribed = Some(channel.clone());
                            self.forward = forward.map(|(instance, _)| (instance, channel.clone()));
                        }
                        self.queue.push_back(
                            json!({"event": "pusher_internal:subscription_succeeded",
                                   "channel": channel, "data": "{}"})
                            .to_string(),
                        );
                    } else {
                        self.queue.push_back(
                            json!({"event": "pusher:subscription_error", "channel": channel,
                                   "data": json!({"type": "AuthError", "error": "Invalid signature", "status": 401}).to_string()})
                            .to_string(),
                        );
                    }
                }
                _ => {}
            }
            Ok(())
        })
    }

    fn recv(&mut self) -> BoxFuture<'_, Result<Option<String>, Error>> {
        Box::pin(async move {
            loop {
                let mut closed = false;
                (self.access)(&mut |st| {
                    if st.channel_epoch != self.epoch {
                        closed = true;
                        return;
                    }
                    let Some(ch) = &self.subscribed else { return };
                    // What this socket delivers: its own channel, or on the
                    // relay, the instance's meros.co channel under the relay
                    // channel's name.
                    let (source, shown) = match &self.forward {
                        Some((instance, relay)) => (instance.clone(), relay.clone()),
                        None => (ch.clone(), ch.clone()),
                    };
                    let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut st.channel_outbox)
                        .into_iter()
                        .partition(|(c, _, _)| *c == source);
                    st.channel_outbox = rest;
                    for (_, event, data) in mine {
                        // The relay leaves an instance's channel when its
                        // grant is revoked.
                        if self.forward.is_some() && event == "relay.revoked" {
                            st.channel_subscribed.remove(&source);
                            let device =
                                shown.splitn(3, '.').nth(2).unwrap_or_default().to_string();
                            st.relay_joined.remove(&device);
                        }
                        self.queue.push_back(
                            json!({"event": event, "channel": shown, "data": data}).to_string(),
                        );
                    }
                    if self.forward.is_some() {
                        let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut st.relay_events)
                            .into_iter()
                            .partition(|(c, _)| *c == shown);
                        st.relay_events = rest;
                        for (_, data) in mine {
                            self.queue.push_back(
                                json!({"event": "relay.grant", "channel": shown, "data": data})
                                    .to_string(),
                            );
                        }
                    }
                });
                if closed {
                    return Ok(None);
                }
                if let Some(frame) = self.queue.pop_front() {
                    return Ok(Some(frame));
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
    }
}

// ───────────────────────────── The relay on the LAN ─────────────────────────────

/// The fake relay's host, port and socket key.
pub const RELAY_HOST: &str = "relay.fake.test";
pub const RELAY_PORT: u16 = 8443;
pub const RELAY_KEY: &str = "relay-key";

/// The relay channel an instance's messages come on through the relay.
pub fn relay_channel(product: &str, device_id: &str) -> String {
    format!("private-relay.{product}.{device_id}")
}

fn relay_err(status: u16, grant_id: Option<&str>, code: &str) -> HttpResponse {
    let mut v = json!({"error": code, "error_description": format!("Refused: {code}.")});
    if let Some(id) = grant_id {
        v["grant_id"] = json!(id);
    }
    reply(status, v)
}

/// The key the fake relay signs events proofs with.
const RELAY_SEED: [u8; 32] = [21; 32];

/// The next refusal of a relay's call, if one is set.
fn relay_refusal(st: &mut FakeState, call: &str) -> Option<HttpResponse> {
    let i = st.relay_refusals.iter().position(|r| r.0 == call)?;
    let (_, status, code, after) = st.relay_refusals.remove(i)?;
    let mut r = relay_err(status, None, &code);
    if let Some(s) = after {
        r.headers.push(("Retry-After".into(), s.to_string()));
    }
    Some(r)
}

/// `POST /relay/v1/events-auth`: a token for the relay's own `/v1/events`,
/// with the statement kept for the grant and the relay's proof.
fn relay_events_auth(st: &mut FakeState, r: &HttpRequest) -> HttpResponse {
    if let Err(e) = signed_body(st, r, "/relay/v1/events-auth") {
        return e;
    }
    let f: HashMap<String, String> = r.form_fields().into_iter().collect();
    let field = |k: &str| f.get(k).cloned().unwrap_or_default();
    let (device, grant_id) = (field("device_id"), field("grant_id"));
    if grant_id.is_empty() || field("cert_sha256").len() != 64 {
        return relay_err(400, None, "invalid_request");
    }
    let Some(held) = st.relay_event_grants.get(&device).cloned() else {
        let joined = st.relay_joined.get(&device) == Some(&grant_id);
        let code = if joined {
            "events_not_granted"
        } else {
            "no_grant"
        };
        return relay_err(403, None, code);
    };
    if held.grant_id != grant_id || held.product != field("product") {
        return relay_err(403, None, "no_grant");
    }
    if st.revoked_grants.contains(&grant_id) {
        return relay_err(403, Some(&grant_id), "grant_revoked");
    }
    let certificate = st.relay_certificate.clone();
    if field("cert_sha256") != certificate {
        return relay_err(403, None, "certificate_mismatch");
    }
    let now = unix_now();
    if held.statement_expires_at <= now {
        return relay_err(503, None, "events_unavailable");
    }
    let expires_at = held.statement_expires_at.min(now + 3600);
    let token = format!("relay-events-{}", st.next());
    st.relay_event_tokens.insert(
        token.clone(),
        (device.clone(), grant_id.clone(), expires_at),
    );
    let message = crate::EventsProof {
        product: &held.product,
        device_id: &device,
        grant_id: &grant_id,
        nonce: &field("nonce"),
        cert_sha256: &certificate,
        expires_at,
        token_sha256: &file_hash(token.as_bytes()),
    }
    .message();
    let Ok(message) = message else {
        return relay_err(400, None, "invalid_request");
    };
    reply(
        200,
        json!({"token": token, "expires_at": expires_at, "statement": held.statement,
               "cert_sha256": certificate, "sig": sign_message(&RELAY_SEED, &message)}),
    )
}

/// `POST /v1/events` at the relay, with a token from `events-auth`.
fn relay_ingest(st: &mut FakeState, r: &HttpRequest) -> HttpResponse {
    let held = r
        .header_value("Authorization")
        .and_then(|a| a.strip_prefix("Bearer "))
        .and_then(|t| st.relay_event_tokens.get(t))
        .filter(|(_, _, expires)| unix_now() < *expires)
        .and_then(|(device, grant_id, _)| {
            st.relay_event_grants
                .get(device)
                .filter(|g| g.grant_id == *grant_id && !st.revoked_grants.contains(grant_id))
        });
    let Some(held) = held else {
        return relay_err(401, None, "unauthenticated");
    };
    let events: Vec<Value> = match r.json_body() {
        Some(Value::Array(a)) => a,
        Some(v @ Value::Object(_)) => vec![v],
        _ => return err(422, "invalid_body"),
    };
    if events
        .iter()
        .any(|e| e["source"]["product"] != held.product.as_str())
    {
        return relay_err(403, None, "wrong_product");
    }
    if events.len() > st.event_batch_cap {
        return reply(
            413,
            json!({"error": "batch_too_large", "max": st.event_batch_cap}),
        );
    }
    store_events(&mut st.relay_ingested, events)
}

/// The relay's LAN calls, as the relay contract has them: `grant`
/// (presented to meros.co at once), `channel-auth` for its own socket,
/// `events-auth` and `/v1/events` when it takes events, and `members` and
/// `revoke` passed to meros.co unchanged.
fn relay_lan(st: &mut FakeState, r: &HttpRequest, path: &str) -> HttpResponse {
    let Some(relay) = st.relay_advertised.clone() else {
        return HttpResponse::new(404, Vec::new());
    };
    let call = match path {
        "/v1/events" => "events",
        p => p.strip_prefix("/relay/v1/").unwrap_or_default(),
    };
    if let Some(refusal) = relay_refusal(st, call) {
        return refusal;
    }
    if st.relay_takes_events {
        match call {
            "events-auth" => return relay_events_auth(st, r),
            "events" => return relay_ingest(st, r),
            _ => {}
        }
    }
    let f: HashMap<String, String> = r.form_fields().into_iter().collect();
    let device = f.get("device_id").cloned().unwrap_or_default();
    let joined = st.relay_joined.contains_key(&device);
    if call != "grant" && call != "channel-auth" && !st.relay_up {
        return relay_err(503, None, "relay_unavailable");
    }
    match call {
        "grant" => {
            let body = String::from_utf8_lossy(&r.body).to_string();
            if !st.relay_up {
                return relay_err(
                    503,
                    f.get("grant_id").map(String::as_str),
                    "relay_unavailable",
                );
            }
            match check_grant(st, &body, &relay) {
                Ok(g) => {
                    let events = g.uses.covers(RelayUses::Events) && st.relay_takes_events;
                    let mut works = uses_list(g.uses);
                    works.retain(|u| *u != "events" || events);
                    // A new grant replaces the one before.
                    st.relay_event_grants.remove(&g.device_id);
                    st.relay_joined.remove(&g.device_id);
                    if events {
                        let (statement, statement_expires_at) =
                            relay_statement(&g, &relay, &public_key(&RELAY_SEED));
                        st.relay_event_grants.insert(
                            g.device_id.clone(),
                            FakeEventGrant {
                                grant_id: g.grant_id.clone(),
                                product: g.product.clone(),
                                statement,
                                statement_expires_at,
                            },
                        );
                    }
                    let CheckedGrant {
                        grant_id,
                        product,
                        device_id,
                        expires_at,
                        uses,
                        ..
                    } = g;
                    st.relay_grants.insert(
                        grant_id.clone(),
                        (product.clone(), device_id.clone(), relay.clone()),
                    );
                    if uses.covers(RelayUses::Channel) {
                        st.relay_joined.insert(device_id.clone(), grant_id.clone());
                        st.channel_subscribed
                            .insert(channel_name(&product, &device_id));
                        st.send_relay_status(&product, &device_id, "joined");
                    }
                    reply(
                        200,
                        json!({"grant_id": grant_id, "product": product, "device_id": device_id,
                               "expires_at": expires_at, "uses": works}),
                    )
                }
                Err((grant_id, code)) => relay_err(
                    if code == "invalid_grant" { 400 } else { 403 },
                    grant_id.as_deref(),
                    &code,
                ),
            }
        }
        "channel-auth" => {
            if let Err(e) = signed_body(st, r, "/relay/v1/channel-auth") {
                return e;
            }
            if !joined {
                return relay_err(403, None, "no_grant");
            }
            let socket_id = f.get("socket_id").cloned().unwrap_or_default();
            if !socket_id_ok(&socket_id) {
                return relay_err(400, None, "invalid_request");
            }
            let channel = relay_channel(
                f.get("product").map(String::as_str).unwrap_or_default(),
                &device,
            );
            let auth = channel_signature(&socket_id, &channel);
            reply(200, json!({"channel": channel, "auth": auth}))
        }
        "members" if joined => instance_members(st, r),
        "revoke" if joined => revoke_relay_grant(st, r),
        "members" | "revoke" => relay_err(403, None, "no_grant"),
        _ => HttpResponse::new(404, Vec::new()),
    }
}

impl FakeState {
    /// The relay's own `relay.grant` event for an instance it has joined
    /// (`joined`, `grant_expired`, `grant_revoked`, `disconnected`), sent if
    /// a relay socket is on its relay channel. For `grant_expired` and
    /// `grant_revoked`, the relay drops the grant and leaves the instance's
    /// channel, as the relay does when meros.co refuses it.
    pub fn send_relay_status(&mut self, product: &str, device_id: &str, status: &str) -> bool {
        let Some(grant_id) = self.relay_joined.get(device_id).cloned() else {
            return false;
        };
        if matches!(status, "grant_expired" | "grant_revoked") {
            self.relay_joined.remove(device_id);
            self.channel_subscribed
                .remove(&channel_name(product, device_id));
        }
        let channel = relay_channel(product, device_id);
        if !self.relay_subscribed.contains(&channel) {
            return false;
        }
        let data = json!({"grant_id": grant_id, "status": status}).to_string();
        self.relay_events.push((channel, data));
        true
    }
}

impl FakeMeros {
    /// Finds the fake relay while [`FakeState::relay_advertised`] is set.
    #[cfg(feature = "channel")]
    pub fn relay_finder(self: &Arc<Self>) -> Arc<dyn crate::channel::RelayFinder> {
        let fake = self.clone();
        fake_relay_finder(Arc::new(move |f: &mut dyn FnMut(&mut FakeState)| {
            f(&mut fake.state())
        }))
    }
}

#[cfg(feature = "channel")]
impl FakeMeros {
    /// Connections to the fake relay, for a
    /// [`LocalHub`](crate::hub::LocalHub).
    pub fn hub_connector(self: &Arc<Self>) -> Arc<dyn crate::hub::HubConnector> {
        Arc::new(FakeHubConnector(self.clone()))
    }
}

#[cfg(feature = "channel")]
struct FakeHubConnector(Arc<FakeMeros>);

/// Takes only the first certificate it sees, as a real connection does.
#[cfg(feature = "channel")]
struct FakeHubConnection {
    fake: Arc<FakeMeros>,
    first: crate::channel::FirstCertificate,
}

#[cfg(feature = "channel")]
impl crate::hub::HubConnector for FakeHubConnector {
    fn open(&self) -> Result<Arc<dyn crate::hub::HubConnection>, Error> {
        Ok(Arc::new(FakeHubConnection {
            fake: self.0.clone(),
            first: Default::default(),
        }))
    }

    fn reopen(&self, certificate: &str) -> Result<Arc<dyn crate::hub::HubConnection>, Error> {
        Ok(Arc::new(FakeHubConnection {
            fake: self.0.clone(),
            first: Arc::new(certificate.to_string().into()),
        }))
    }
}

#[cfg(feature = "channel")]
impl crate::hub::HubConnection for FakeHubConnection {
    fn certificate(&self) -> Option<String> {
        self.first.get().cloned()
    }
}

#[cfg(feature = "channel")]
impl Transport for FakeHubConnection {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, Error>> {
        Box::pin(async move {
            let (unreachable, seen) = {
                let st = self.fake.state();
                (st.relay_unreachable, st.relay_certificate.clone())
            };
            if unreachable || *self.first.get_or_init(|| seen.clone()) != seen {
                return Err(Error::network("The fake relay can't be reached"));
            }
            self.fake.answer(request)
        })
    }
}

/// The fake relay, when advertised, on a fake whose state `access` reaches.
#[cfg(feature = "channel")]
pub fn fake_relay_finder(access: FakeStateAccess) -> Arc<dyn crate::channel::RelayFinder> {
    Arc::new(FakeRelayFinder { access })
}

#[cfg(feature = "channel")]
fn fake_relay_endpoint(relay_device_id: String) -> crate::channel::RelayEndpoint {
    crate::channel::RelayEndpoint {
        relay_device_id,
        host: RELAY_HOST.into(),
        port: RELAY_PORT,
        path: "/relay/v1".into(),
        key: RELAY_KEY.into(),
    }
}

#[cfg(feature = "channel")]
struct FakeRelayFinder {
    access: FakeStateAccess,
}

#[cfg(feature = "channel")]
impl crate::channel::RelayFinder for FakeRelayFinder {
    fn find(&self) -> BoxFuture<'_, Option<crate::channel::RelayEndpoint>> {
        let mut id = None;
        (self.access)(&mut |st| id = st.relay_advertised.clone());
        Box::pin(async move { Some(fake_relay_endpoint(id?)) })
    }

    fn find_for_events(&self) -> BoxFuture<'_, Option<crate::channel::RelayEndpoint>> {
        let mut id = None;
        (self.access)(&mut |st| {
            id = st
                .relay_advertised
                .clone()
                .filter(|_| st.relay_takes_events)
        });
        Box::pin(async move { Some(fake_relay_endpoint(id?)) })
    }
}
