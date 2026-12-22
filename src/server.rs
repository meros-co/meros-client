//! Server licenses: perpetual, online-only activation for Pro and Server
//! editions. An instance activates with a license key, or with a Meros login
//! (which also adopts an unowned key into the signed-in account), renews at
//! least daily while online, and can be released and moved.
//!
//! Every Server route is at the service root with `product` in the body.
//! Activation and renewal return the 30-day feature token and a signed
//! Server statement (`licence`), which never expires: an instance never stops
//! working because a token lapsed. Only `410 seat_revoked` at renewal ends
//! it. Server keys can't be activated offline.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::Error;
use crate::auth::AccessTokenSource;
use crate::device::DeviceSigner;
use crate::http::{HttpRequest, HttpResponse, Transport, unix_now};
use crate::requests::{
    DeviceBlock, NameStyle, RetryRule, send_as_user, signed_json, signed_out, with_bearer,
};

/// The instance as the license service sees it. The key stays with
/// whatever already holds it; the client only asks for an id, a public key
/// and signatures.
pub trait ServerDevice: DeviceSigner {
    /// Verifies and stores a Server statement and its feature token (see
    /// [`verify_licence`]); the reason on refusal.
    fn apply(&self, licence: &str, token: &str) -> Result<(), String>;

    /// Drops the stored statement and token: the instance is deactivated.
    fn clear(&self);

    /// A short model string ("Linux x86_64", an appliance model).
    fn model(&self) -> String {
        "Server".into()
    }

    /// The instance's own name; None or empty uses "{app} ({model})".
    fn name(&self) -> Option<String> {
        None
    }
}

/// Which service and product this client speaks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// The service root (the issuer origin), no trailing slash. The app
    /// supplies it.
    pub base_url: String,
    /// The product's id, sent in every body.
    pub product: String,
    /// Used in the default instance name.
    pub app_name: String,
    /// Reported as `device.app_version`.
    pub app_version: String,
}

/// How a renewal went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerRenewal {
    /// A fresh statement and token were applied.
    Renewed,
    /// `410 seat_revoked`: the key was revoked or refunded, or the seat was
    /// released, revoked or moved elsewhere. The instance is deactivated and
    /// may activate again with any key, the same one included.
    Revoked,
    /// `403 license_key_disabled`: the key is suspended. Keep running on the
    /// statement already held, and show the message.
    Suspended(Error),
    /// Any other failure (offline included): keep running.
    Kept(Error),
}

/// The Server license client.
pub struct ServerLicenseClient {
    pub config: ServerConfig,
    transport: Arc<dyn Transport>,
    device: Arc<dyn ServerDevice>,
    now: Arc<dyn Fn() -> i64 + Send + Sync>,
    retry: RetryRule,
    on_changed: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl ServerLicenseClient {
    pub fn new(
        config: ServerConfig,
        transport: Arc<dyn Transport>,
        device: Arc<dyn ServerDevice>,
    ) -> Self {
        ServerLicenseClient {
            config,
            transport,
            device,
            now: Arc::new(unix_now),
            retry: RetryRule::Unexplained401,
            on_changed: None,
        }
    }

    /// Called whenever the activation changes (activated, renewed,
    /// released, revoked).
    pub fn on_changed(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
        self.on_changed = Some(Arc::new(hook));
        self
    }

    /// Which refusals of the user's token to try again with a fresh one;
    /// only a `401` that gives no reason unless set.
    pub fn with_retry(mut self, rule: RetryRule) -> Self {
        self.retry = rule;
        self
    }

    /// Replaces the clock (unix seconds), for tests.
    pub fn with_clock(mut self, now: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        self.now = Arc::new(now);
        self
    }

    fn changed(&self) {
        if let Some(h) = &self.on_changed {
            h();
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.config.base_url)
    }

    /// `fields` for this product, signed by the instance and naming it by id.
    fn signed(&self, path: &str, fields: Value) -> Result<Value, Error> {
        self.sign(path, None, fields)
    }

    /// Like [`signed`](Self::signed), with the whole `device{…}` block.
    fn self_signed(
        &self,
        path: &str,
        device_name: Option<&str>,
        fields: Value,
    ) -> Result<Value, Error> {
        let block = DeviceBlock {
            app_name: &self.config.app_name,
            app_version: &self.config.app_version,
            model: self.device.model(),
            names: [device_name.map(str::to_string), self.device.name()],
            style: NameStyle::ModelOnly,
        };
        self.sign(path, Some(block), fields)
    }

    fn sign(
        &self,
        path: &str,
        block: Option<DeviceBlock>,
        mut fields: Value,
    ) -> Result<Value, Error> {
        fields["product"] = json!(self.config.product);
        signed_json(
            self.device.as_ref(),
            ("POST", path),
            (self.now)(),
            block,
            fields,
        )
    }

    async fn post(&self, path: &str, body: &Value) -> Result<HttpResponse, Error> {
        self.transport
            .send(HttpRequest::new("POST", self.url(path)).json(body))
            .await
    }

    fn apply(&self, r: &HttpResponse) -> Result<(), Error> {
        let body = r.value();
        let text = |k: &str| body.get(k).and_then(|v| v.as_str());
        let (Some(licence), Some(token)) = (
            text("licence"),
            text("entitlement_token").or_else(|| text("token")),
        ) else {
            return Err(Error::new(
                Some(r.status),
                "bad_response",
                "No Server statement returned.",
            ));
        };
        self.device
            .apply(licence, token)
            .map_err(|e| Error::new(None, "token_rejected", format!("Statement rejected: {e}")))?;
        self.changed();
        Ok(())
    }

    /// Activates the instance with a Server key. Codes include
    /// `unknown_license_key`, `license_key_disabled`, `no_seats_available`
    /// (another instance holds the key; its message names it),
    /// `device_id_in_use` and `bad_signature`.
    pub async fn activate(
        &self,
        license_key: &str,
        device_name: Option<&str>,
    ) -> Result<(), Error> {
        let path = "/v1/device/activate";
        let fields = json!({"license_key": license_key.trim()});
        let body = self.self_signed(path, device_name, fields)?;
        let r = self.post(path, &body).await?;
        if r.status != 200 {
            return Err(Error::from_response(&r));
        }
        self.apply(&r)
    }

    /// Activates the instance with the signed-in user's license (Sign in
    /// with Meros, scope `licenses:activate`): the license the instance
    /// already holds if it's on that account, else the account's first free
    /// Server key. `account_id` picks a team; None uses the user's team if
    /// they're on one, else their own account.
    ///
    /// Call it after every login on an activated instance too: a key no
    /// account owns (a guest purchase) is adopted into the account, the same
    /// seat. Codes include `no_licence` (none free on the account; the
    /// message has the buy link), `device_id_in_use` (another account's
    /// license, a different key; show its message), `forbidden`,
    /// `insufficient_scope`, `unknown_product` and `unauthenticated`.
    pub async fn activate_with_login(
        &self,
        token: &dyn AccessTokenSource,
        account_id: Option<&str>,
        device_name: Option<&str>,
    ) -> Result<(), Error> {
        let path = "/v1/server/activate";
        let mut fields = json!({});
        if let Some(a) = account_id {
            fields["account_id"] = json!(a);
        }
        let body = self.self_signed(path, device_name, fields)?;
        let r = send_as_user(self.transport.as_ref(), Some(token), self.retry, |access| {
            with_bearer(HttpRequest::new("POST", self.url(path)), access)
                .header("Accept", "application/json")
                .json(&body)
        })
        .await?;
        if let Some(e) = signed_out(&r) {
            return Err(e);
        }
        if r.status != 200 {
            return Err(Error::from_response(&r));
        }
        self.apply(&r)
    }

    /// Renews at least daily while online. `device_info` adds optional
    /// fields reported with the renewal.
    pub async fn renew(&self, device_info: Map<String, Value>) -> ServerRenewal {
        let path = "/v1/device/renew";
        let mut info = Map::new();
        info.insert("app_version".into(), json!(self.config.app_version));
        info.extend(device_info);
        let body = match self.signed(path, json!({"device_info": info})) {
            Ok(b) => b,
            Err(e) => return ServerRenewal::Kept(e),
        };
        let r = match self.post(path, &body).await {
            Ok(r) => r,
            Err(e) => return ServerRenewal::Kept(e),
        };
        match r.status {
            200 => match self.apply(&r) {
                Ok(()) => ServerRenewal::Renewed,
                Err(e) => ServerRenewal::Kept(e),
            },
            410 => {
                self.device.clear();
                self.changed();
                ServerRenewal::Revoked
            }
            _ => {
                let e = Error::from_response(&r);
                if e.license_key_disabled() {
                    ServerRenewal::Suspended(e)
                } else {
                    ServerRenewal::Kept(e)
                }
            }
        }
    }

    /// Releases the instance's seat (idempotent) and deactivates it, so the
    /// license can move to another instance.
    pub async fn release(&self) -> Result<(), Error> {
        let path = "/v1/device/release";
        let body = self.signed(path, json!({}))?;
        let r = self.post(path, &body).await?;
        if r.status != 200 {
            return Err(Error::from_response(&r));
        }
        self.device.clear();
        self.changed();
        Ok(())
    }
}

/// A verified Server statement.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct ServerLicence {
    pub v: u32,
    pub typ: String,
    pub kid: String,
    pub jti: String,
    pub product: String,
    #[serde(default)]
    pub edition: String,
    #[serde(default)]
    pub account_id: String,
    #[serde(default)]
    pub account_type: String,
    #[serde(default)]
    pub account_name: String,
    /// The key's id, never the key itself.
    #[serde(default, deserialize_with = "string_or_number")]
    pub license_id: String,
    #[serde(default, deserialize_with = "string_or_number")]
    pub seat_id: String,
    pub device_id: String,
    pub device_pubkey: String,
    pub iat: i64,
    /// `perpetual`.
    pub licence: String,
    /// `YYYY-MM-DD`: only builds released after this date are refused.
    pub updates_until: String,
    #[serde(default)]
    pub features: Map<String, Value>,
}

fn string_or_number<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::String(s) => s,
        Value::Null => String::new(),
        other => other.to_string(),
    })
}

impl ServerLicence {
    /// Whether a build released on `build_date` (`YYYY-MM-DD`) may be
    /// installed under this statement.
    pub fn covers_build(&self, build_date: &str) -> bool {
        build_date <= self.updates_until.as_str()
    }
}

/// Verifies a Server statement (`base64url(payload).base64url(signature)`,
/// Ed25519 over the exact payload bytes) against the product's
/// `(kid, base64url public key)` table, and checks that it is a Server
/// statement for this product, device and key. There is no expiry.
pub fn verify_licence(
    keys: &[(&str, &str)],
    statement: &str,
    product: &str,
    device_id: &str,
    device_pubkey: &str,
) -> Result<ServerLicence, String> {
    let l: ServerLicence = crate::signed::verified_payload(
        keys,
        statement,
        "malformed statement",
        |l: &ServerLicence| &l.kid,
    )?;
    if l.v != 1 || l.typ != "server_licence" {
        return Err("not a Server statement".into());
    }
    if l.product != product || l.device_id != device_id || l.device_pubkey != device_pubkey {
        return Err("statement is for another product or device".into());
    }
    Ok(l)
}
