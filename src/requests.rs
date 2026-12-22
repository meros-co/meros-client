//! The two kinds of request every client sends: signed by the device, and
//! as the signed-in user.

use serde_json::{Value, json};

use crate::Error;
use crate::auth::AccessTokenSource;
use crate::device::{DeviceIdentity, DeviceSigner};
use crate::http::{HttpRequest, HttpResponse, Transport};

/// Which refusals of the user's token are worth one more try with a fresh
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryRule {
    /// Any `401`.
    Any401,
    /// Only a `401` that carries no error code. One that names its reason,
    /// such as `bad_signature`, isn't about the token.
    Unexplained401,
}

impl RetryRule {
    fn applies(self, r: &HttpResponse) -> bool {
        r.status == 401 && (self == RetryRule::Any401 || r.error_code().is_none())
    }
}

/// Sends `request`, built from the user's access token, and once more with a
/// fresh token when `rule` says so. With no token source, `request` gets None
/// and is sent once.
pub(crate) async fn send_as_user(
    transport: &dyn Transport,
    token: Option<&dyn AccessTokenSource>,
    rule: RetryRule,
    request: impl Fn(Option<String>) -> HttpRequest,
) -> Result<HttpResponse, Error> {
    let Some(source) = token else {
        return transport.send(request(None)).await;
    };
    let r = transport
        .send(request(Some(source.access_token(false).await?)))
        .await?;
    if !rule.applies(&r) {
        return Ok(r);
    }
    transport
        .send(request(Some(source.access_token(true).await?)))
        .await
}

/// `r` with the user's token, when there is one.
pub(crate) fn with_bearer(r: HttpRequest, token: Option<String>) -> HttpRequest {
    match token {
        Some(t) => r.header("Authorization", format!("Bearer {t}")),
        None => r,
    }
}

/// A bare `401` (the service's sign-in guard says only "Unauthenticated.").
pub(crate) fn signed_out(r: &HttpResponse) -> Option<Error> {
    (r.status == 401 && r.error_code().is_none()).then(|| {
        Error::new(
            Some(401),
            "unauthenticated",
            "Sign in with Meros again to continue.",
        )
    })
}

/// The name a device gets when neither the user nor the platform gives one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameStyle {
    /// "{app} {os} ({model})", for devices.
    WithOs,
    /// "{app} ({model})", for Server instances.
    ModelOnly,
}

/// How a request describes its device.
pub(crate) struct DeviceBlock<'a> {
    pub app_name: &'a str,
    pub app_version: &'a str,
    pub model: String,
    /// The name given for this request, then the device's own.
    pub names: [Option<String>; 2],
    pub style: NameStyle,
}

impl DeviceBlock<'_> {
    fn json(self, id: &DeviceIdentity) -> Value {
        let model = self.model;
        let given = self
            .names
            .into_iter()
            .flatten()
            .map(|n| n.trim().to_string())
            .find(|n| !n.is_empty());
        let name = given.unwrap_or_else(|| match self.style {
            NameStyle::WithOs => {
                format!("{} {} ({model})", self.app_name, std::env::consts::OS)
            }
            NameStyle::ModelOnly => format!("{} ({model})", self.app_name),
        });
        json!({
            "id": id.id,
            "pubkey": id.pubkey,
            "name": name,
            "model": model,
            "app_version": self.app_version,
        })
    }
}

/// `fields` with the device (its whole `device` block when given, else its
/// `device_id`), the time and the signature over `method` and `path`.
pub(crate) fn signed_json(
    device: &dyn DeviceSigner,
    (method, path): (&str, &str),
    ts: i64,
    block: Option<DeviceBlock>,
    mut fields: Value,
) -> Result<Value, Error> {
    let id = device.identity().ok_or_else(Error::no_identity)?;
    let sig = device
        .sign(method, path, ts)
        .ok_or_else(Error::no_identity)?;
    match block {
        Some(b) => fields["device"] = b.json(&id),
        None => fields["device_id"] = json!(id.id),
    }
    fields["ts"] = json!(ts);
    fields["sig"] = json!(sig);
    Ok(fields)
}
