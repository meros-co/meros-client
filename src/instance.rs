//! Cloud-managed users: an instance asks meros.co, as itself, which members
//! of its owning team may use it and with which role
//! (`POST /v1/instance/members`, signed with the device key). The answer
//! carries a members statement signed with the product key, which lasts
//! seven days and is enough on its own offline: sessions keep running on the
//! last good statement while meros.co can't be reached.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::device::DeviceSigner;
use crate::http::{Transport, unix_now};

/// A role a product declares on meros.co: its `name` (what a member's
/// `role` holds) and a `label` to show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRole {
    pub name: String,
    #[serde(default)]
    pub label: String,
}

/// A member of the owning team, and their role here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub sub: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub email: String,
    /// Their role in the team: `owner`, `admin`, `billing` or `member`.
    #[serde(default)]
    pub team_role: String,
    /// Their role in this product (a [`MemberRole::name`]); `None` is no
    /// access.
    pub role: Option<String>,
}

/// A verified members statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembersStatement {
    pub v: u32,
    pub typ: String,
    pub kid: String,
    /// The instance it was issued to: a statement relayed or copied can't
    /// be used by another.
    pub device_id: String,
    pub device_pubkey: String,
    pub product: String,
    /// The account holding the instance's license.
    pub account_id: String,
    #[serde(default)]
    pub account_name: String,
    /// Whether cloud-managed users may be used here now: false for a
    /// personally owned instance or when the team's add-on has lapsed, and
    /// then `members` is empty.
    pub enabled: bool,
    /// Why not, when `enabled` is false: `personal_account`, or
    /// `not_entitled` (the team lacks the add-on).
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub roles: Vec<MemberRole>,
    /// The role team members get by default, and the one owners and admins
    /// get.
    #[serde(default)]
    pub default_role: Option<String>,
    #[serde(default)]
    pub admin_role: Option<String>,
    #[serde(default)]
    pub members: Vec<Member>,
    /// Opaque; sent back to ask whether anything changed.
    pub version: String,
    pub iat: i64,
    pub exp: i64,
}

impl MembersStatement {
    /// Past its seven days: no session should run on it any more.
    pub fn expired(&self, now: i64) -> bool {
        now >= self.exp
    }

    /// The member with `sub` who has a role here, if any.
    pub fn member(&self, sub: &str) -> Option<&Member> {
        self.members
            .iter()
            .find(|m| m.sub == sub && m.role.is_some())
    }
}

/// Verifies a members statement: the product key's Ed25519 signature over
/// the exact payload bytes, the type, and that it was issued to this product
/// and instance (device id and key). Whether it has expired is the caller's
/// to decide (see [`MembersStatement::expired`]).
pub fn verify_members(
    keys: &[(&str, &str)],
    statement: &str,
    product: &str,
    device_id: &str,
    device_pubkey: &str,
) -> Result<MembersStatement, String> {
    let s: MembersStatement = crate::signed::verified_payload(
        keys,
        statement,
        "malformed statement",
        |s: &MembersStatement| &s.kid,
    )?;
    if s.v != 1 || s.typ != "instance_members" {
        return Err("not a members statement".into());
    }
    if s.product != product || s.device_id != device_id || s.device_pubkey != device_pubkey {
        return Err("statement is for another product or instance".into());
    }
    Ok(s)
}

/// What a members fetch returned: the statement as issued and verified, and
/// whether the version was unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembersAnswer {
    pub statement: String,
    pub members: MembersStatement,
    pub unchanged: bool,
}

/// Asks meros.co for the instance's members, as the instance.
pub struct InstanceClient {
    /// The issuer, such as the staging or production meros.co origin.
    pub base_url: String,
    pub product: String,
    keys: Vec<(String, String)>,
    transport: Arc<dyn Transport>,
    device: Arc<dyn DeviceSigner>,
}

impl InstanceClient {
    /// `keys` are the product's statement keys (kid → base64url key).
    pub fn new(
        base_url: impl Into<String>,
        product: impl Into<String>,
        keys: Vec<(String, String)>,
        transport: Arc<dyn Transport>,
        device: Arc<dyn DeviceSigner>,
    ) -> Self {
        InstanceClient {
            base_url: base_url.into(),
            product: product.into(),
            keys,
            transport,
            device,
        }
    }

    /// `POST /v1/instance/members`, device-signed. With `version` (the last
    /// one seen), an unchanged list comes back as a fresh statement for the
    /// same version. The statement is verified before it is returned; one
    /// that doesn't verify is `verify_failed`. Refusals: `unknown_device`
    /// (403: not activated or registered for the product), `bad_signature`,
    /// `invalid_request` (also an unknown product), `rate_limited`, and
    /// `not_configured` (503: the product has no signing key there yet).
    pub async fn members(&self, version: Option<&str>) -> Result<MembersAnswer, Error> {
        self.members_on(None, version).await
    }

    /// [`members`](Self::members) through a relay (`POST {relay}/members`):
    /// the same call, signed for meros.co, which the relay passes on
    /// unchanged and whose answer it returns unchanged. For the catch-up
    /// when the instance is on the relay's socket, or has no way to meros.co
    /// of its own. The relay refuses with `no_grant` (403) when it holds no
    /// grant from this instance, and `relay_unavailable` (503) while it
    /// isn't connected to meros.co.
    pub async fn members_through(
        &self,
        relay: &RelayLink,
        version: Option<&str>,
    ) -> Result<MembersAnswer, Error> {
        self.members_on(Some((relay, "/members")), version).await
    }

    async fn members_on(
        &self,
        relay: Option<(&RelayLink, &str)>,
        version: Option<&str>,
    ) -> Result<MembersAnswer, Error> {
        let mut fields = Vec::new();
        if let Some(v) = version.filter(|v| !v.is_empty()) {
            fields.push(("version", v));
        }
        let r = self
            .send_signed("/v1/instance/members", &fields, relay)
            .await?;
        if !r.ok() {
            return Err(Error::from_response(&r));
        }
        let body = r.value();
        let statement = body["statement"]
            .as_str()
            .ok_or_else(|| {
                Error::new(
                    Some(r.status),
                    "bad_response",
                    "The members answer has no statement.",
                )
            })?
            .to_string();
        let id = self.device.identity().ok_or_else(Error::no_identity)?;
        let keys: Vec<(&str, &str)> = self
            .keys
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let members = verify_members(&keys, &statement, &self.product, &id.id, &id.pubkey)
            .map_err(|e| {
                Error::new(
                    None,
                    "verify_failed",
                    format!("The members statement: {e}."),
                )
            })?;
        Ok(MembersAnswer {
            statement,
            members,
            unchanged: body["unchanged"].as_bool() == Some(true),
        })
    }
}

// ───────────────────────────── The instance channel ─────────────────────────────

/// Where an instance's channel is: the discovery document's
/// `meros_instance_channel`. Absent while meros.co has no channel
/// configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelInfo {
    /// The Pusher protocol 7 WebSocket URL.
    pub url: String,
    /// `POST /v1/instance/channel-auth`.
    pub auth_endpoint: String,
    /// `POST /v1/instance/relay-auth`, for the relay.
    pub relay_auth_endpoint: String,
    /// `POST /v1/instance/relay-grant/revoke`.
    pub relay_grant_revoke_endpoint: String,
    /// Seconds of quiet before the client pings.
    #[serde(default = "default_activity_timeout")]
    pub activity_timeout: u64,
}

fn default_activity_timeout() -> u64 {
    30
}

/// A private channel's Pusher authorization for one socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelAuth {
    /// The channel to subscribe to, exactly as returned
    /// (`private-instance.{product}.{40 hex}`).
    pub channel: String,
    /// `{key}:{hex hmac}`.
    pub auth: String,
}

/// The longest a relay grant may last.
pub const RELAY_GRANT_MAX_LIFETIME: i64 = 30 * 86_400;
/// A relay grant is renewed when it has this long left.
pub const RELAY_GRANT_RENEW_BEFORE: i64 = 7 * 86_400;
/// The path a relay grant is signed over. It is never POSTed there: the
/// instance hands the grant to its relay, which presents it at
/// `/v1/instance/relay-auth`.
pub const RELAY_GRANT_PATH: &str = "/v1/instance/relay-grant";

/// What a relay grant allows: the form's `uses`, exactly as spelled here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RelayUses {
    /// Joining the instance's channel. A grant that says nothing means this.
    #[default]
    #[serde(rename = "channel")]
    Channel,
    /// Taking the instance's events.
    #[serde(rename = "events")]
    Events,
    #[serde(rename = "channel,events")]
    ChannelAndEvents,
}

impl RelayUses {
    pub fn as_str(self) -> &'static str {
        match self {
            RelayUses::Channel => "channel",
            RelayUses::Events => "events",
            RelayUses::ChannelAndEvents => "channel,events",
        }
    }

    /// From a grant's `uses`; None for anything but the three values.
    pub fn parse(s: &str) -> Option<RelayUses> {
        [
            RelayUses::Channel,
            RelayUses::Events,
            RelayUses::ChannelAndEvents,
        ]
        .into_iter()
        .find(|u| u.as_str() == s)
    }

    /// Whether it allows everything `other` does.
    pub fn covers(self, other: RelayUses) -> bool {
        self == RelayUses::ChannelAndEvents || self == other
    }

    /// What allows both.
    pub fn with(self, other: RelayUses) -> RelayUses {
        if self == other {
            self
        } else {
            RelayUses::ChannelAndEvents
        }
    }
}

/// A relay grant: the instance's own signed form body letting one relay
/// (by its device id) join the instance's channel for it.
/// Passed to the relay unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayGrant {
    pub grant_id: String,
    pub relay_device_id: String,
    /// When it was signed (its `ts`), unix seconds.
    pub issued_at: i64,
    pub expires_at: i64,
    /// What it allows.
    #[serde(default)]
    pub uses: RelayUses,
    /// The signed form body, `sig` last.
    pub body: String,
}

impl RelayGrant {
    /// When it should be renewed: [`RELAY_GRANT_RENEW_BEFORE`] before it
    /// expires.
    pub fn renew_at(&self) -> i64 {
        self.expires_at - RELAY_GRANT_RENEW_BEFORE
    }

    /// Whether it is due for renewal at `now`.
    pub fn due(&self, now: i64) -> bool {
        now >= self.renew_at()
    }
}

/// What a relay signs with its device key when it gives an instance an
/// events token, so the instance knows the token came from the relay its
/// grant names, over a connection nobody else ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventsProof<'a> {
    /// The instance's product and device id.
    pub product: &'a str,
    pub device_id: &'a str,
    pub grant_id: &'a str,
    /// The nonce of the instance's call.
    pub nonce: &'a str,
    /// Lowercase hex SHA-256 of the relay's own certificate (DER).
    pub cert_sha256: &'a str,
    /// When the token expires, unix seconds.
    pub expires_at: i64,
    /// Lowercase hex SHA-256 of the token.
    pub token_sha256: &'a str,
}

impl EventsProof<'_> {
    /// The string signed, its fields joined with `|`; the reason when a
    /// field holds one itself, which would make it ambiguous.
    pub fn message(&self) -> Result<String, String> {
        for (name, value) in [
            ("product", self.product),
            ("device_id", self.device_id),
            ("grant_id", self.grant_id),
            ("nonce", self.nonce),
            ("cert_sha256", self.cert_sha256),
            ("token_sha256", self.token_sha256),
        ] {
            if value.contains('|') {
                return Err(format!("{name} can't contain `|`"));
            }
        }
        Ok(format!(
            "meros-events-auth|1|{}|{}|{}|{}|{}|{}|{}",
            self.product,
            self.device_id,
            self.grant_id,
            self.nonce,
            self.cert_sha256,
            self.expires_at,
            self.token_sha256
        ))
    }
}

/// A relay's calls: the base of its LAN API (`https://{host}:{port}{path}`,
/// `path` from its DNS-SD record, usually `/relay/v1`) and the transport to
/// reach it. A relay may use a self-signed certificate: what it passes on
/// is trusted only because it is signed, so its transport needn't check the
/// certificate.
#[derive(Clone)]
pub struct RelayLink {
    pub base_url: String,
    pub transport: Arc<dyn crate::Transport>,
}

impl RelayLink {
    pub fn url(&self, call: &str) -> String {
        format!("{}{call}", self.base_url.trim_end_matches('/'))
    }
}

impl std::fmt::Debug for RelayLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayLink")
            .field("base_url", &self.base_url)
            .finish()
    }
}

/// A relay's answer to a grant it accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantAccepted {
    pub grant_id: String,
    pub product: String,
    pub device_id: String,
    #[serde(default)]
    pub expires_at: i64,
    /// What works at the relay now: `channel`, `events`.
    #[serde(default)]
    pub uses: Vec<String>,
}

/// A relay statement: meros.co's word, signed with the product's key, that
/// at `iat` the instance and the relay were in the same account and the
/// grant allowed events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayStatement {
    pub v: u32,
    pub typ: String,
    pub kid: String,
    pub grant_id: String,
    pub product: String,
    pub device_id: String,
    pub device_pubkey: String,
    pub relay_device_id: String,
    pub relay_device_pubkey: String,
    pub iat: i64,
    pub exp: i64,
}

/// How far ahead of this clock a relay statement may have been signed.
const STATEMENT_CLOCK_SKEW: i64 = 600;

/// Verifies a relay statement at `now`: the product key's Ed25519 signature
/// over the exact payload bytes, the version and type, that it was issued
/// for this product and instance (device id and key), for `grant` and the
/// relay it names, and its times. A key id that isn't in `keys` proves
/// nothing.
pub fn verify_relay_statement(
    keys: &[(&str, &str)],
    statement: &str,
    product: &str,
    device: &crate::DeviceIdentity,
    grant: &RelayGrant,
    now: i64,
) -> Result<RelayStatement, String> {
    let s: RelayStatement = crate::signed::verified_payload(
        keys,
        statement,
        "malformed statement",
        |s: &RelayStatement| &s.kid,
    )?;
    if s.v != 1 || s.typ != "relay_statement" {
        return Err("not a relay statement".into());
    }
    if s.product != product || s.device_id != device.id || s.device_pubkey != device.pubkey {
        return Err("statement is for another product or instance".into());
    }
    if s.grant_id != grant.grant_id {
        return Err("statement is for another grant".into());
    }
    if s.relay_device_id != grant.relay_device_id {
        return Err("statement is for another relay".into());
    }
    if s.iat > now + STATEMENT_CLOCK_SKEW {
        return Err("statement is from the future".into());
    }
    if now >= s.exp {
        return Err("statement has expired".into());
    }
    Ok(s)
}

/// A token a relay gave this instance for its events, every check passed.
#[derive(Clone, PartialEq, Eq)]
pub struct EventsToken {
    pub token: String,
    /// Unix seconds.
    pub expires_at: i64,
}

impl std::fmt::Debug for EventsToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventsToken")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Whether `sig` is `pubkey`'s (both base64url) over `message`.
fn signed_by(pubkey: &str, message: &str, sig: &str) -> bool {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signature, VerifyingKey};
    let key = URL_SAFE_NO_PAD
        .decode(pubkey)
        .ok()
        .and_then(|k| <[u8; 32]>::try_from(k).ok())
        .and_then(|k| VerifyingKey::from_bytes(&k).ok());
    let sig = URL_SAFE_NO_PAD
        .decode(sig)
        .ok()
        .and_then(|s| Signature::from_slice(&s).ok());
    matches!((key, sig), (Some(k), Some(s)) if k.verify_strict(message.as_bytes(), &s).is_ok())
}

/// A verified `instance_message` envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InstanceMessage {
    pub v: u32,
    pub typ: String,
    pub kid: String,
    /// A ULID, unique per message.
    pub id: String,
    /// The message type, which is also the Pusher event name.
    #[serde(rename = "type")]
    pub kind: String,
    pub product: String,
    pub device_id: String,
    pub iat: i64,
    #[serde(default)]
    pub body: serde_json::Value,
}

/// The message types this client acts on.
pub mod message_type {
    pub const MEMBERS_UPDATED: &str = "members.updated";
    pub const STATEMENT_RENEWED: &str = "statement.renewed";
    pub const RELAY_REVOKED: &str = "relay.revoked";
}

/// A message from the instance channel, verified and decoded.
#[derive(Debug, Clone, PartialEq)]
pub enum ChannelMessage {
    /// The members or roles changed: a new statement.
    MembersUpdated(MembersAnswer),
    /// The same members, with a statement good for another seven days.
    StatementRenewed(MembersAnswer),
    /// A relay grant was revoked (by this instance); the relay leaves the
    /// channel.
    RelayRevoked {
        grant_id: String,
        relay_device_id: Option<String>,
    },
    /// A type this client doesn't know, to be ignored.
    Other(InstanceMessage),
}

/// Verifies an `instance_message` token, `base64url(payload).base64url(sig)`:
/// the product key's Ed25519 signature over the exact payload bytes, `v` and
/// `typ`, and that it was sent to this product and instance. The same check
/// whether the message came direct or through a relay.
pub fn verify_message(
    keys: &[(&str, &str)],
    token: &str,
    product: &str,
    device_id: &str,
) -> Result<InstanceMessage, String> {
    let m: InstanceMessage = crate::signed::verified_payload(
        keys,
        token,
        "malformed message",
        |m: &InstanceMessage| &m.kid,
    )?;
    if m.v != 1 || m.typ != "instance_message" {
        return Err("not an instance message".into());
    }
    if m.product != product || m.device_id != device_id {
        return Err("message is for another product or instance".into());
    }
    Ok(m)
}

impl InstanceClient {
    fn key_table(&self) -> Vec<(&str, &str)> {
        self.keys
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect()
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{path}", self.base_url.trim_end_matches('/'))
    }

    /// A signed instance call: `product`, a nonce and `fields`, refusals as
    /// errors.
    async fn call(&self, url: &str, fields: &[(&str, &str)]) -> Result<serde_json::Value, Error> {
        let r = self.send_to(url, fields, None).await?;
        if !r.ok() {
            return Err(Error::from_response(&r));
        }
        Ok(r.value())
    }

    /// A call signed for `url` (`product`, a nonce, `fields`), sent there,
    /// or to `send_to` through another transport with the body unchanged.
    async fn send_to(
        &self,
        url: &str,
        fields: &[(&str, &str)],
        send_to: Option<(&dyn crate::Transport, String)>,
    ) -> Result<crate::HttpResponse, Error> {
        self.send_with_nonce(url, &crate::device::nonce(), fields, send_to)
            .await
    }

    /// [`send_to`](Self::send_to) with the caller's own nonce, for an
    /// answer that is tied to it.
    async fn send_with_nonce(
        &self,
        url: &str,
        nonce: &str,
        fields: &[(&str, &str)],
        send_to: Option<(&dyn crate::Transport, String)>,
    ) -> Result<crate::HttpResponse, Error> {
        let mut all = vec![("product", self.product.as_str()), ("nonce", nonce)];
        all.extend_from_slice(fields);
        let mut request = crate::device::signed_form(self.device.as_ref(), url, &all, unix_now())?
            .header("Accept", "application/json");
        match send_to {
            None => self.transport.send(request).await,
            Some((transport, to)) => {
                request.url = to;
                transport.send(request).await
            }
        }
    }

    /// A meros.co instance call at `path`, sent to meros.co, or through
    /// `relay` to its `{base}{relay_path}` with the body unchanged.
    async fn send_signed(
        &self,
        path: &str,
        fields: &[(&str, &str)],
        relay: Option<(&RelayLink, &str)>,
    ) -> Result<crate::HttpResponse, Error> {
        let via = relay.map(|(r, p)| (r.transport.as_ref() as &dyn crate::Transport, r.url(p)));
        self.send_to(&self.endpoint(path), fields, via).await
    }

    /// The channel's discovery entry, or None while meros.co has no channel.
    pub async fn discover_channel(&self) -> Result<Option<ChannelInfo>, Error> {
        let request =
            crate::HttpRequest::new("GET", self.endpoint("/.well-known/openid-configuration"))
                .header("Accept", "application/json");
        let r = self.transport.send(request).await?;
        if !r.ok() {
            return Err(Error::from_response(&r));
        }
        match r.value().get("meros_instance_channel") {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(v) => serde_json::from_value(v.clone()).map(Some).map_err(|e| {
                Error::new(
                    Some(r.status),
                    "bad_response",
                    format!("meros_instance_channel: {e}"),
                )
            }),
        }
    }

    /// `POST /v1/instance/channel-auth`: the private channel to join and its
    /// authorization for `socket_id` (from `pusher:connection_established`).
    /// Refusals: `unknown_device`, `bad_signature`, `invalid_request`,
    /// `rate_limited`, `channel_unavailable` (503).
    pub async fn channel_auth(
        &self,
        info: &ChannelInfo,
        socket_id: &str,
    ) -> Result<ChannelAuth, Error> {
        let v = self
            .call(&info.auth_endpoint, &[("socket_id", socket_id)])
            .await?;
        serde_json::from_value(v).map_err(|e| {
            Error::new(
                None,
                "bad_response",
                format!("The channel authorization: {e}."),
            )
        })
    }

    /// Makes a relay grant for the relay with device id `relay_device_id`
    /// (the `id` in its mDNS TXT record), lasting `lifetime` seconds (at most 30
    /// days). Signed here; nothing is sent. It allows the channel; see
    /// [`relay_grant_for`](Self::relay_grant_for).
    pub fn relay_grant(&self, relay_device_id: &str, lifetime: i64) -> Result<RelayGrant, Error> {
        self.relay_grant_for(relay_device_id, RelayUses::Channel, lifetime)
    }

    /// [`relay_grant`](Self::relay_grant) for `uses`. A relay keeps one
    /// grant of an instance, so one grant has to allow everything the
    /// instance uses that relay for.
    pub fn relay_grant_for(
        &self,
        relay_device_id: &str,
        uses: RelayUses,
        lifetime: i64,
    ) -> Result<RelayGrant, Error> {
        if relay_device_id.is_empty() {
            return Err(Error::new(
                None,
                "bad_input",
                "A relay grant names its relay.",
            ));
        }
        let now = unix_now();
        let expires_at = now + lifetime.clamp(60, RELAY_GRANT_MAX_LIFETIME);
        let grant_id = crate::device::nonce();
        let nonce = crate::device::nonce();
        let expires = expires_at.to_string();
        let mut fields = vec![
            ("product", self.product.as_str()),
            ("relay_device_id", relay_device_id),
            ("grant_id", grant_id.as_str()),
            ("expires_at", expires.as_str()),
            ("nonce", nonce.as_str()),
        ];
        // A grant without `uses` allows the channel.
        if uses != RelayUses::Channel {
            fields.push(("uses", uses.as_str()));
        }
        let request = crate::device::signed_form(
            self.device.as_ref(),
            &self.endpoint(RELAY_GRANT_PATH),
            &fields,
            now,
        )?;
        Ok(RelayGrant {
            grant_id,
            relay_device_id: relay_device_id.to_string(),
            issued_at: now,
            expires_at,
            uses,
            body: String::from_utf8(request.body).unwrap_or_default(),
        })
    }

    /// `POST /v1/instance/relay-grant/revoke`: meros.co refuses the grant
    /// from then on and tells the channel `relay.revoked`, so the relay
    /// leaves. `invalid_request` (403) when the grant is another instance's.
    pub async fn revoke_relay_grant(&self, grant_id: &str) -> Result<(), Error> {
        self.revoke_on(None, grant_id).await
    }

    /// [`revoke_relay_grant`](Self::revoke_relay_grant) through the relay
    /// holding the grant (`POST {relay}/revoke`), for an instance with no
    /// way to meros.co of its own: the relay passes the signed call on
    /// unchanged and returns meros.co's answer.
    pub async fn revoke_relay_grant_through(
        &self,
        relay: &RelayLink,
        grant_id: &str,
    ) -> Result<(), Error> {
        self.revoke_on(Some((relay, "/revoke")), grant_id).await
    }

    async fn revoke_on(
        &self,
        relay: Option<(&RelayLink, &str)>,
        grant_id: &str,
    ) -> Result<(), Error> {
        let r = self
            .send_signed(
                "/v1/instance/relay-grant/revoke",
                &[("grant_id", grant_id)],
                relay,
            )
            .await?;
        if !r.ok() {
            return Err(Error::from_response(&r));
        }
        if r.value()["revoked"].as_bool() == Some(true) {
            Ok(())
        } else {
            Err(Error::new(
                None,
                "bad_response",
                "The revocation wasn't confirmed.",
            ))
        }
    }

    /// `POST /v1/instance/relay-auth`, for a relay (this client's product
    /// is the relay's): one socket joins the channels of every instance
    /// whose grant it holds. `grants` are the bodies exactly as the
    /// instances signed them, sent as `grants[0]`, `grants[1]`, and so on.
    /// `socket_id` is needed only to join channels; None leaves it out.
    /// The answer is meros.co's, unchanged: `{"grants": [...]}`, one entry
    /// per grant in order: `{grant_id, product, device_id, uses}` with
    /// `channel` and `auth` for the channel, and `statement` and
    /// `statement_expires_at` for events; or
    /// `{grant_id?, error, error_description}`.
    pub async fn relay_auth<'a>(
        &self,
        socket_id: impl Into<Option<&'a str>>,
        grants: &[String],
    ) -> Result<serde_json::Value, Error> {
        let keys: Vec<String> = (0..grants.len()).map(|i| format!("grants[{i}]")).collect();
        let mut fields: Vec<(&str, &str)> = Vec::new();
        if let Some(id) = socket_id.into() {
            fields.push(("socket_id", id));
        }
        fields.extend(
            keys.iter()
                .map(String::as_str)
                .zip(grants.iter().map(String::as_str)),
        );
        self.call(&self.endpoint("/v1/instance/relay-auth"), &fields)
            .await
    }

    /// Signs, for a relay (this client's device is the relay's), that it
    /// gave an instance an events token on a connection with its own
    /// certificate: base64url Ed25519 over [`EventsProof::message`].
    pub fn sign_events_proof(&self, proof: &EventsProof) -> Result<String, Error> {
        let message = proof
            .message()
            .map_err(|e| Error::new(None, "bad_input", e))?;
        self.device.identity().ok_or_else(Error::no_identity)?;
        self.device.sign_message(&message).ok_or_else(|| {
            Error::new(
                None,
                "device_unavailable",
                "This device's key can't sign these requests.",
            )
        })
    }

    /// Hands a relay this instance's grant (`POST {relay}/grant`, the body
    /// exactly as signed for meros.co). The relay presents it to meros.co
    /// at once and answers with meros.co's result: accepted, the relay has
    /// joined the instance's channel; otherwise meros.co's error for the
    /// grant (`grant_expired`, `grant_revoked`, `wrong_relay`,
    /// `different_account`, ...), or `relay_unavailable` (503).
    pub async fn present_grant(
        &self,
        relay: &RelayLink,
        grant: &RelayGrant,
    ) -> Result<GrantAccepted, Error> {
        let mut request = crate::HttpRequest::new("POST", relay.url("/grant"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json");
        request.body = grant.body.clone().into_bytes();
        let r = relay.transport.send(request).await?;
        if !r.ok() {
            return Err(Error::from_response(&r));
        }
        r.parse()
    }

    /// Asks a relay that accepted `grant` for a token to send it events with
    /// (`POST {relay}/events-auth`, signed over the relay's path).
    /// `certificate` is the lowercase hex SHA-256 of the certificate (DER)
    /// the relay showed on the connection `relay`'s transport uses, and the
    /// token may be sent only over connections with that certificate.
    ///
    /// Before the token is returned, in this order: the statement is
    /// verified ([`verify_relay_statement`]), then the relay's signature
    /// ([`EventsProof`]) with the key the statement names, then that the
    /// certificate is the relay's own. Anything that fails is
    /// `verify_failed`, and the token is dropped. Refusals:
    /// `invalid_request`, `bad_signature`, `no_grant`, `events_not_granted`,
    /// `certificate_mismatch`, meros.co's own codes for the grant,
    /// `rate_limited`, `events_unavailable` (503).
    pub async fn relay_events_token(
        &self,
        relay: &RelayLink,
        grant: &RelayGrant,
        certificate: &str,
    ) -> Result<EventsToken, Error> {
        #[derive(Deserialize)]
        struct Answer {
            token: String,
            expires_at: i64,
            statement: String,
            cert_sha256: String,
            sig: String,
        }
        let id = self.device.identity().ok_or_else(Error::no_identity)?;
        let nonce = crate::device::nonce();
        let url = relay.url("/events-auth");
        let r = self
            .send_with_nonce(
                &url,
                &nonce,
                &[
                    ("grant_id", grant.grant_id.as_str()),
                    ("cert_sha256", certificate),
                ],
                Some((relay.transport.as_ref(), url.clone())),
            )
            .await?;
        if !r.ok() {
            return Err(Error::from_response(&r));
        }
        // Not `parse`: its error would quote a value, which may be the token.
        let a: Answer = serde_json::from_slice(&r.body)
            .ok()
            .filter(|a: &Answer| {
                !a.token.is_empty() && a.token.bytes().all(|b| b.is_ascii_graphic())
            })
            .ok_or_else(|| {
                Error::new(
                    Some(r.status),
                    "bad_response",
                    "The relay's events token isn't readable.",
                )
            })?;
        let failed = |e: String| {
            Error::new(
                None,
                "verify_failed",
                format!("The relay's events token: {e}."),
            )
        };
        let statement = verify_relay_statement(
            &self.key_table(),
            &a.statement,
            &self.product,
            &id,
            grant,
            unix_now(),
        )
        .map_err(failed)?;
        let message = EventsProof {
            product: &self.product,
            device_id: &id.id,
            grant_id: &grant.grant_id,
            nonce: &nonce,
            cert_sha256: &a.cert_sha256,
            expires_at: a.expires_at,
            token_sha256: &crate::cloud::file_hash(a.token.as_bytes()),
        }
        .message()
        .map_err(failed)?;
        if !signed_by(&statement.relay_device_pubkey, &message, &a.sig) {
            return Err(failed("it isn't signed by the relay".into()));
        }
        if a.cert_sha256 != certificate {
            return Err(failed(
                "the certificate on this connection isn't the relay's".into(),
            ));
        }
        Ok(EventsToken {
            token: a.token,
            expires_at: a.expires_at.min(statement.exp),
        })
    }

    /// The relay's own authorization for its socket
    /// (`POST {relay}/channel-auth`, signed over the relay's path):
    /// `private-relay.{product}.{device_id}`, the channel the relay delivers
    /// this instance's messages on. Use the name exactly as returned.
    pub async fn relay_channel_auth(
        &self,
        relay: &RelayLink,
        socket_id: &str,
    ) -> Result<ChannelAuth, Error> {
        let url = relay.url("/channel-auth");
        let r = self
            .send_to(
                &url,
                &[("socket_id", socket_id)],
                Some((relay.transport.as_ref(), url.clone())),
            )
            .await?;
        if !r.ok() {
            return Err(Error::from_response(&r));
        }
        r.parse()
    }

    /// Verifies a message from the channel (the `message` of its event
    /// data), however it arrived, and decodes the types this client knows.
    /// A statement it carries is verified as [`members`](Self::members)
    /// verifies one. Anything that doesn't verify is `verify_failed`.
    pub fn accept_message(&self, token: &str) -> Result<ChannelMessage, Error> {
        let failed = |e: String| Error::new(None, "verify_failed", format!("The message: {e}."));
        let id = self.device.identity().ok_or_else(Error::no_identity)?;
        let keys = self.key_table();
        let m = verify_message(&keys, token, &self.product, &id.id).map_err(failed)?;
        let statement = || -> Result<MembersAnswer, Error> {
            let statement = m.body["statement"]
                .as_str()
                .ok_or_else(|| failed("no statement".into()))?
                .to_string();
            let members = verify_members(&keys, &statement, &self.product, &id.id, &id.pubkey)
                .map_err(|e| failed(format!("its statement: {e}")))?;
            Ok(MembersAnswer {
                statement,
                members,
                unchanged: false,
            })
        };
        Ok(match m.kind.as_str() {
            message_type::MEMBERS_UPDATED => ChannelMessage::MembersUpdated(statement()?),
            message_type::STATEMENT_RENEWED => ChannelMessage::StatementRenewed(statement()?),
            message_type::RELAY_REVOKED => ChannelMessage::RelayRevoked {
                grant_id: m.body["grant_id"]
                    .as_str()
                    .ok_or_else(|| failed("no grant_id".into()))?
                    .to_string(),
                relay_device_id: m.body["relay_device_id"].as_str().map(str::to_string),
            },
            _ => ChannelMessage::Other(m),
        })
    }
}
