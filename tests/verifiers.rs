//! Every signed format's verifier: what it takes, and the exact reason it
//! gives for each refusal. Apps and the command-line helper show these.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer, SigningKey};
use meros_client::{verify_licence, verify_members, verify_message, verify_pack, verify_pack_for};
use serde_json::{Value, json};

const SEED: [u8; 32] = [21; 32];

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn sign(message: &str) -> String {
    b64(SigningKey::from_bytes(&SEED)
        .sign(message.as_bytes())
        .to_bytes())
}

fn token(payload: &Value) -> String {
    let p = payload.to_string();
    format!("{}.{}", b64(&p), sign(&p))
}

fn key() -> String {
    b64(SigningKey::from_bytes(&SEED).verifying_key().to_bytes())
}

fn licence() -> Value {
    json!({
        "v": 1, "typ": "server_licence", "kid": "k", "jti": "j", "product": "example-app",
        "seat_id": 7, "license_id": null, "device_id": "d", "device_pubkey": "pk", "iat": 1,
        "licence": "perpetual", "updates_until": "2027-10-17",
    })
}

fn members() -> Value {
    json!({
        "v": 1, "typ": "instance_members", "kid": "k", "product": "example-app",
        "device_id": "d", "device_pubkey": "pk", "account_id": "a", "account_name": "Ada",
        "enabled": true, "reason": null, "roles": [], "default_role": "operator",
        "admin_role": "admin", "members": [], "version": "v1", "iat": 1, "exp": 2,
    })
}

fn message() -> Value {
    json!({
        "v": 1, "typ": "instance_message", "kid": "k", "id": "m1", "type": "ping",
        "product": "example-app", "device_id": "d", "iat": 1, "body": {},
    })
}

type Verify = fn(&[(&str, &str)], &str) -> Result<(), String>;

/// Each token verifier, a payload it takes, and its own words: for text that
/// is no token, for another type, and for another product or device.
fn verifiers() -> Vec<(Verify, Value, &'static str, &'static str, &'static str)> {
    vec![
        (
            |k, t| verify_licence(k, t, "example-app", "d", "pk").map(|_| ()),
            licence(),
            "malformed statement",
            "not a Server statement",
            "statement is for another product or device",
        ),
        (
            |k, t| verify_members(k, t, "example-app", "d", "pk").map(|_| ()),
            members(),
            "malformed statement",
            "not a members statement",
            "statement is for another product or instance",
        ),
        (
            |k, t| verify_message(k, t, "example-app", "d").map(|_| ()),
            message(),
            "malformed message",
            "not an instance message",
            "message is for another product or instance",
        ),
    ]
}

#[test]
fn token_verifiers_take_their_own_and_say_why_they_refuse() {
    let key = key();
    let keys = [("k", key.as_str())];
    for (verify, payload, malformed, other_type, elsewhere) in verifiers() {
        let good = token(&payload);
        let refused = |keys: &[(&str, &str)], t: &str| verify(keys, t).unwrap_err();
        assert_eq!(verify(&keys, &good), Ok(()));
        assert_eq!(verify(&keys, &format!("\n {good} \n")), Ok(()));

        let (p, s) = good.split_once('.').unwrap();
        assert_eq!(refused(&keys, "no-dot"), malformed);
        assert_eq!(refused(&keys, &format!("!!.{s}")), "payload not base64url");
        assert_eq!(
            refused(&keys, &format!("{p}.!!")),
            "signature not base64url"
        );
        assert_eq!(
            refused(&keys, &format!("{p}.AAAA")),
            "signature must be 64 bytes"
        );
        assert!(refused(&keys, &format!("{}.{s}", b64("[]"))).starts_with("invalid payload: "));

        assert_eq!(
            refused(&[("other", key.as_str())], &good),
            "unknown signing key: k"
        );
        assert_eq!(
            refused(&[("k", "AAAA")], &good),
            "product key must be 32 bytes of base64url"
        );
        let off_curve = "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            refused(&[("k", off_curve)], &good),
            "product key is not a valid Ed25519 point"
        );
        let mut changed = payload.clone();
        changed["iat"] = json!(2);
        assert_eq!(
            refused(&keys, &format!("{}.{s}", b64(changed.to_string()))),
            "signature verification failed"
        );

        for (field, value, why) in [
            ("typ", json!("else"), other_type),
            ("v", json!(2), other_type),
            ("product", json!("other-app"), elsewhere),
            ("device_id", json!("d2"), elsewhere),
        ] {
            let mut p = payload.clone();
            p[field] = value;
            assert_eq!(refused(&keys, &token(&p)), why, "{field}");
        }
    }
}

#[test]
fn packs_verify_over_the_signed_text_and_say_why_they_refuse() {
    let key = key();
    let keys = [("k", key.as_str())];
    let signed = format!(
        "MEROSPACK1.{}.{}",
        b64(r#"{"kid":"k","version":3}"#),
        b64(r#"{"n":1}"#)
    );
    let sig = sign(&signed);
    let (header, payload) = verify_pack(&keys, &signed, &sig).unwrap();
    assert_eq!(
        (header["version"].clone(), payload["n"].clone()),
        (json!(3), json!(1))
    );

    let refused = |keys: &[(&str, &str)], signed: &str, sig: &str| {
        verify_pack(keys, signed, sig).unwrap_err()
    };
    assert_eq!(refused(&keys, "OTHER.a.b", &sig), "not a MEROSPACK1 pack");
    assert_eq!(refused(&keys, "MEROSPACK1.!!.e30", &sig), "not base64url");
    assert!(refused(&keys, "MEROSPACK1.AAAA.e30", &sig).starts_with("invalid JSON: "));
    assert_eq!(refused(&[], &signed, &sig), "unknown signing key: k");
    assert_eq!(
        refused(&[("k", "AAAA")], &signed, &sig),
        "product key must be 32 bytes of base64url"
    );
    assert_eq!(refused(&keys, &signed, "!!"), "signature not base64url");
    assert_eq!(
        refused(&keys, &signed, "AAAA"),
        "signature must be 64 bytes"
    );
    assert_eq!(
        refused(&keys, &signed, &sign("else")),
        "signature verification failed"
    );
}

#[test]
fn a_genuine_pack_of_another_product_or_name_is_refused() {
    let key = key();
    let keys = [("k", key.as_str())];
    let signed = |header: &str| format!("MEROSPACK1.{}.{}", b64(header), b64(r#"{"n":1}"#));
    let check = |signed: &str, signature: &str| {
        verify_pack_for(&keys, "example-app", "regions", signed, signature)
    };
    let ours = signed(r#"{"kid":"k","product":"example-app","pack":"regions","version":3}"#);
    let (header, payload) = check(&ours, &sign(&ours)).unwrap();
    assert_eq!((&header["version"], &payload["n"]), (&json!(3), &json!(1)));
    for (header, why) in [
        (
            r#"{"kid":"k","product":"other-app","pack":"regions"}"#,
            "this pack is other-app/regions, not example-app/regions",
        ),
        (
            r#"{"kid":"k","product":"example-app","pack":"history"}"#,
            "this pack is example-app/history, not example-app/regions",
        ),
        (r#"{"kid":"k"}"#, "this pack is /, not example-app/regions"),
    ] {
        let s = signed(header);
        assert_eq!(check(&s, &sign(&s)).unwrap_err(), why);
    }
    // The signature comes first.
    assert_eq!(
        check(&ours, &sign("else")).unwrap_err(),
        "signature verification failed"
    );
}
