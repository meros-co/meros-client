//! Reading the signed statements meros.co issues: one signature check
//! (meros-entitlement's), under each format's own checks and words.

use meros_entitlement::{SignedError, SignedToken};
use serde::de::DeserializeOwned;

/// The payload of a signed token, once its signature verifies with the key
/// its `kid` names. `malformed` is the caller's word for text that is no
/// token at all. The caller checks what the payload says.
pub(crate) fn verified_payload<T: DeserializeOwned>(
    keys: &[(&str, &str)],
    token: &str,
    malformed: &str,
    kid: impl FnOnce(&T) -> &str,
) -> Result<T, String> {
    let token = SignedToken::decode(token).map_err(|e| match e {
        SignedError::Separator => malformed.to_string(),
        other => other.to_string(),
    })?;
    let payload: T =
        serde_json::from_slice(&token.payload).map_err(|e| format!("invalid payload: {e}"))?;
    token
        .verify(keys, kid(&payload))
        .map_err(|e| e.to_string())?;
    Ok(payload)
}
