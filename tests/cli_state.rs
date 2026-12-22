//! The files the command-line helper keeps, as existing state directories
//! have them.

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use ed25519_dalek::SigningKey;
use meros_client::cli::{self, Outcome, exit};
use meros_client::fake::{
    ENTITLEMENT_KID, FakeMeros, PERSONAL, SERVER_KID, entitlement_keys, server_keys,
};
use meros_client::{BoxFuture, Error, HttpRequest, HttpResponse, Transport};
use serde_json::{Value, json};

struct Env {
    fake: Arc<FakeMeros>,
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Env {
        let fake = FakeMeros::new();
        {
            let mut st = fake.state();
            st.signed_tokens = true;
            st.license_keys.insert("KEY-1".into());
            st.server_keys.insert("SRV-1".into(), PERSONAL.into());
            st.clock = meros_client::http::unix_now();
        }
        Env {
            fake,
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn input(&self, extra: Value) -> Value {
        let mut input = json!({
            "state_dir": self.dir.path().to_str().unwrap(),
            "issuer": ISSUER,
            "product": "example-app",
            "client_id": "client-1",
            "scopes": ["openid", "offline_access"],
            "keys": {
                SERVER_KID: server_keys()[0].1,
                ENTITLEMENT_KID: entitlement_keys()[0].1,
            },
        });
        for (k, v) in extra.as_object().unwrap() {
            input[k] = v.clone();
        }
        input
    }

    async fn run(&self, command: &str, extra: Value) -> Outcome {
        cli::run(command, self.input(extra), self.fake.clone()).await
    }

    async fn ok(&self, command: &str, extra: Value) -> Value {
        let o = self.run(command, extra).await;
        assert_eq!(o.exit, exit::OK, "{command}: {}", o.output);
        o.output
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn json(&self, name: &str) -> Value {
        serde_json::from_slice(&std::fs::read(self.file(name)).unwrap()).unwrap()
    }
}

#[tokio::test]
async fn an_existing_state_directory_keeps_its_device() {
    let env = Env::new();
    let seed = [17u8; 32];
    let device = json!({"id": "0000-existing", "seed": URL_SAFE_NO_PAD.encode(seed)});
    std::fs::write(env.file("device.json"), device.to_string()).unwrap();
    let me = env.ok("device.identity", json!({})).await;
    let pubkey = URL_SAFE_NO_PAD.encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
    assert_eq!(
        (me["device_id"].clone(), me["pubkey"].clone()),
        (json!("0000-existing"), json!(pubkey))
    );
    env.ok("license.activate", json!({"license_key": "KEY-1"}))
        .await;
    assert_eq!(env.json("device.json"), device);
}

#[tokio::test]
async fn new_state_is_one_file_per_thing_with_bare_uuids() {
    let env = Env::new();
    let l = env
        .ok("license.activate", json!({"license_key": "KEY-1"}))
        .await;
    let s = env
        .ok("server.activate", json!({"license_key": "SRV-1"}))
        .await;
    let device = env.json("device.json");
    let id = device["id"].as_str().unwrap();
    assert_eq!((id.len(), id.matches('-').count()), (36, 4));
    assert_eq!(device.as_object().unwrap().len(), 2);
    assert_eq!(env.json("license.json"), json!({"token": l["token"]}));
    let kept = env.json("server.json");
    assert_eq!(kept["token"], s["token"]);
    assert!(kept["licence"].as_str().unwrap().contains('.'));
    assert_eq!(kept.as_object().unwrap().len(), 2);
    let mut files: Vec<String> = std::fs::read_dir(env.dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(
        files,
        ["device.json", "license.json", "lock", "server.json"]
    );
}

#[tokio::test]
async fn a_damaged_device_file_is_an_error_and_never_replaced() {
    let env = Env::new();
    for (text, says) in [
        ("not json", "device.json can't be read"),
        (r#"{"id":"d"}"#, "device.json has no usable key"),
        (
            r#"{"id":"","seed":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
            "device.json has no device id",
        ),
    ] {
        std::fs::write(env.file("device.json"), text).unwrap();
        let o = env.run("device.identity", json!({})).await;
        assert_eq!(
            (o.exit, &o.output["error"]["code"]),
            (exit::LOCAL, &json!("state_error"))
        );
        let message = o.output["error"]["message"].as_str().unwrap();
        assert!(message.contains(says), "{message}");
        assert_eq!(
            std::fs::read_to_string(env.file("device.json")).unwrap(),
            text
        );
    }
}

/// What is stored is verified on every call: a license or statement copied
/// from another device counts for nothing.
#[tokio::test]
async fn state_copied_from_another_device_is_not_believed() {
    let (a, b) = (Env::new(), Env::new());
    a.ok("license.activate", json!({"license_key": "KEY-1"}))
        .await;
    a.ok("server.activate", json!({"license_key": "SRV-1"}))
        .await;
    b.ok("device.identity", json!({})).await;
    for name in ["license.json", "server.json"] {
        std::fs::copy(a.file(name), b.file(name)).unwrap();
    }
    for command in ["license.status", "server.status"] {
        assert_eq!(a.ok(command, json!({})).await["active"], true, "{command}");
        assert_eq!(b.ok(command, json!({})).await["active"], false, "{command}");
    }
    let blob = a.json("license.json")["token"].clone();
    let o = b.run("license.offline_import", json!({"blob": blob})).await;
    assert_eq!(
        o.output["error"]["message"],
        "Token rejected: token is for another device"
    );
}

struct Offline;

impl Transport for Offline {
    fn send(&self, _request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, Error>> {
        Box::pin(async { Err(Error::new(None, "network", "No connection: test.")) })
    }
}

/// The entitlements answer, exactly, and the cache an earlier version wrote.
#[tokio::test]
async fn an_existing_entitlement_cache_answers_offline() {
    let env = Env::new();
    let start = env.ok("signin.start", json!({})).await;
    env.fake
        .approve_device(start["user_code"].as_str().unwrap());
    env.ok("signin.poll", json!({})).await;
    env.fake.state().features.insert("example-app.sync".into());
    let live = env.ok("cloud.entitlements", json!({})).await;
    let mut fields: Vec<&str> = live
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort();
    assert_eq!(
        fields,
        [
            "account_id",
            "cached",
            "expires_at",
            "features",
            "fetched_at",
            "held",
            "in_grace",
            "lapsed",
            "ok",
            "tier"
        ]
    );

    let name = "cache/default-entitlements-example-app-default.json";
    let mut kept = env.json(name);
    assert_eq!(kept.as_object().unwrap().len(), 5);
    kept["expires_at"] = json!("2020-01-01T00:00:00Z");
    kept["fetched_at"] = json!(1_577_000_000);
    kept["tier"] = json!("pro");
    std::fs::write(env.file(name), kept.to_string()).unwrap();
    let offline = cli::run(
        "cloud.entitlements",
        env.input(json!({})),
        Arc::new(Offline),
    )
    .await;
    assert_eq!(
        offline.output,
        json!({
            "ok": true, "account_id": kept["account_id"], "tier": "pro",
            "features": ["example-app.sync"], "held": [], "expires_at": "2020-01-01T00:00:00Z",
            "fetched_at": 1_577_000_000, "cached": true, "in_grace": false, "lapsed": true,
        })
    );
}
