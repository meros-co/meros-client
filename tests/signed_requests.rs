//! The device-signed requests of both license clients: the name each gives a
//! device that has none, and when each asks for a fresh sign-in token.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use meros_client::testing::TestDevice;
use meros_client::{
    AccessTokenSource, BoxFuture, DeviceIdentity, DeviceSigner, Error, HttpRequest, HttpResponse,
    LicenseClient, LicenseConfig, RetryRule, ServerConfig, ServerDevice, ServerLicenseClient,
    Transport,
};
use serde_json::{Value, json};
use std::sync::Mutex;

/// Answers every request the same way, and keeps them.
struct Answer {
    status: u16,
    body: Value,
    sent: Mutex<Vec<HttpRequest>>,
}

impl Answer {
    fn new(status: u16, body: Value) -> Arc<Answer> {
        Arc::new(Answer {
            status,
            body,
            sent: Mutex::default(),
        })
    }
    fn sent(&self) -> Vec<HttpRequest> {
        self.sent.lock().unwrap().clone()
    }
}

impl Transport for Answer {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, Error>> {
        self.sent.lock().unwrap().push(request);
        Box::pin(async { Ok(HttpResponse::json(self.status, &self.body)) })
    }
}

/// `at-0`, then `at-1` once a fresh one is asked for, and so on.
#[derive(Default)]
struct Tokens(AtomicUsize);

impl AccessTokenSource for Tokens {
    fn access_token(&self, force: bool) -> BoxFuture<'_, Result<String, Error>> {
        if force {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
        let n = self.0.load(Ordering::SeqCst);
        Box::pin(async move { Ok(format!("at-{n}")) })
    }
}

struct Instance(TestDevice);

impl DeviceSigner for Instance {
    fn identity(&self) -> Option<DeviceIdentity> {
        self.0.identity()
    }
    fn sign(&self, method: &str, path: &str, ts: i64) -> Option<String> {
        self.0.sign(method, path, ts)
    }
}

impl ServerDevice for Instance {
    fn apply(&self, _licence: &str, _token: &str) -> Result<(), String> {
        Ok(())
    }
    fn clear(&self) {}
    fn model(&self) -> String {
        "Rack".into()
    }
}

fn license(t: &Arc<Answer>, d: TestDevice) -> LicenseClient {
    LicenseClient::new(
        LicenseConfig {
            base_url: BASE.into(),
            app_name: "Example".into(),
            app_version: "2.0.1".into(),
        },
        t.clone(),
        Arc::new(d),
    )
    .with_clock(|| 1_790_000_000)
}

fn server(t: &Arc<Answer>) -> ServerLicenseClient {
    ServerLicenseClient::new(
        ServerConfig {
            base_url: ISSUER.into(),
            product: "example-app".into(),
            app_name: "Example Server".into(),
            app_version: "2.0.1".into(),
        },
        t.clone(),
        Arc::new(Instance(TestDevice::new("inst-1"))),
    )
    .with_clock(|| 1_790_000_000)
}

fn body(t: &Answer) -> Value {
    t.sent().last().unwrap().json_body().unwrap()
}

#[tokio::test]
async fn each_client_names_a_nameless_device_its_own_way() {
    let t = Answer::new(200, json!({}));
    let _ = license(&t, TestDevice::new("dev-1"))
        .activate("K", None)
        .await;
    assert_eq!(
        body(&t)["device"]["name"],
        format!("Example {} (SM-X518U)", std::env::consts::OS)
    );
    let mut named = TestDevice::new("dev-1");
    named.name = Some(" Desk ".into());
    let c = license(&t, named);
    let _ = c.activate("K", Some("  ")).await;
    assert_eq!(body(&t)["device"]["name"], "Desk");
    let _ = c.activate("K", Some(" Studio ")).await;
    assert_eq!(body(&t)["device"]["name"], "Studio");

    let s = server(&t);
    let _ = s.activate("K", None).await;
    assert_eq!(body(&t)["device"]["name"], "Example Server (Rack)");
}

/// The whole signed body, so nothing is added, lost or signed differently.
#[tokio::test]
async fn signed_bodies_carry_exactly_these_fields() {
    let t = Answer::new(200, json!({}));
    let d = TestDevice::new("dev-1");
    let id = d.identity().unwrap();
    let sig = |path: &str| d.sign("POST", path, 1_790_000_000).unwrap();
    let device = |name: String, model: &str, id: &DeviceIdentity| json!({"id": id.id, "pubkey": id.pubkey, "name": name, "model": model, "app_version": "2.0.1"});
    let c = license(&t, TestDevice::new("dev-1"));
    let _ = c.activate(" K ", Some("Desk")).await;
    assert_eq!(
        body(&t),
        json!({"license_key": "K", "device": device("Desk".into(), "SM-X518U", &id),
               "ts": 1_790_000_000, "sig": sig("/v1/device/activate")})
    );
    let _ = c.claim("s1").await;
    assert_eq!(
        body(&t),
        json!({"device_id": "dev-1", "session": "s1", "ts": 1_790_000_000, "sig": sig("/v1/account/claim")})
    );
    assert!(!c.renew(Default::default()).await);
    assert_eq!(
        body(&t),
        json!({"device_id": "dev-1", "ts": 1_790_000_000, "sig": sig("/v1/device/renew"),
               "device_info": {"app_version": "2.0.1"}})
    );

    let i = TestDevice::new("inst-1");
    let me = i.identity().unwrap();
    let _ = server(&t).activate(" K ", None).await;
    assert_eq!(
        body(&t),
        json!({"product": "example-app", "license_key": "K",
               "device": device("Example Server (Rack)".into(), "Rack", &me),
               "ts": 1_790_000_000, "sig": i.sign("POST", "/v1/device/activate", 1_790_000_000)})
    );
    let _ = server(&t).release().await;
    assert_eq!(
        body(&t),
        json!({"product": "example-app", "device_id": "inst-1",
               "ts": 1_790_000_000, "sig": i.sign("POST", "/v1/device/release", 1_790_000_000)})
    );
}

/// The device client asks again after any 401; the Server client only when
/// the 401 names no reason of its own.
#[tokio::test]
async fn each_client_keeps_its_rule_for_a_refused_sign_in() {
    let bearers = |t: &Answer| -> Vec<String> {
        t.sent()
            .iter()
            .map(|r| r.header_value("authorization").unwrap().to_string())
            .collect()
    };
    let both = ["Bearer at-0", "Bearer at-1"];
    let bare = json!({"message": "Unauthenticated."});
    let coded = json!({"error": "bad_signature", "message": "Bad."});

    for (answer, code) in [(&bare, "unauthenticated"), (&coded, "bad_signature")] {
        let t = Answer::new(401, answer.clone());
        let e = license(&t, TestDevice::new("dev-1"))
            .claim_with_account(&Tokens::default(), None)
            .await
            .unwrap_err();
        assert_eq!(
            (e.code.as_str(), bearers(&t)),
            (code, both.map(String::from).to_vec())
        );
    }

    let t = Answer::new(401, bare);
    let e = server(&t)
        .activate_with_login(&Tokens::default(), None, None)
        .await
        .unwrap_err();
    assert_eq!(
        (e.code.as_str(), bearers(&t)),
        ("unauthenticated", both.map(String::from).to_vec())
    );
    let t = Answer::new(401, coded);
    let e = server(&t)
        .activate_with_login(&Tokens::default(), None, None)
        .await
        .unwrap_err();
    assert_eq!(
        (e.code.as_str(), bearers(&t)),
        ("bad_signature", vec!["Bearer at-0".to_string()])
    );
}

/// The rule is a setting on both clients.
#[tokio::test]
async fn either_client_can_take_the_other_rule() {
    let coded = json!({"error": "bad_signature", "message": "Bad."});
    let t = Answer::new(401, coded.clone());
    let _ = license(&t, TestDevice::new("dev-1"))
        .with_retry(RetryRule::Unexplained401)
        .claim_with_account(&Tokens::default(), None)
        .await;
    assert_eq!(t.sent().len(), 1);
    let t = Answer::new(401, coded);
    let _ = server(&t)
        .with_retry(RetryRule::Any401)
        .activate_with_login(&Tokens::default(), None, None)
        .await;
    assert_eq!(t.sent().len(), 2);
}
