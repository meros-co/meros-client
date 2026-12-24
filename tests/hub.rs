//! Events to a local hub, against the fake: found, granted, its token
//! checked, one destination at a time, and the cloud while it is away.

mod common;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::ISSUER;
use meros_client::channel::{GrantStore, KnownRelay, MemoryGrants, RelayEndpoint};
use meros_client::fake::{FakeMeros, server_keys};
use meros_client::hub::{HubConnection, HubConnector, HubOptions, LocalHub};
use meros_client::testing::TestDevice;
use meros_client::{
    BoxFuture, Collector, DeviceSigner, Emitter, EmitterConfig, Error, Event, EventsProof,
    HttpRequest, HttpResponse, InstanceClient, RelayGrant, RelayUses, Severity, StaticToken,
    Transport, verify_relay_statement,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PRODUCT: &str = "example-app";
const DEVICE: &str = "rack-1";
const HUB: &str = "hub-1";
const CLOUD_TOKEN: &str = "cloud-token";
const DAY: i64 = 86_400;

fn now() -> i64 {
    meros_client::http::unix_now()
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `payload` as a statement signed by `signer`.
fn sealed(signer: &TestDevice, payload: &Value) -> String {
    let payload = payload.to_string();
    let sig = signer.sign_message(&payload).unwrap();
    format!("{}.{sig}", URL_SAFE_NO_PAD.encode(payload))
}

/// The product's own signing key, for statements the tests make.
fn product_key() -> TestDevice {
    TestDevice::new("the-product-key")
}

fn hub_key() -> TestDevice {
    TestDevice::new(HUB)
}

struct Setup {
    fake: Arc<FakeMeros>,
    client: Arc<InstanceClient>,
    grants: Arc<MemoryGrants>,
    emitter: Emitter,
    _dir: tempfile::TempDir,
}

/// The cloud on the fake, taking a user's token.
fn cloud() -> Collector {
    Collector {
        url: ISSUER.into(),
        token: Some(Arc::new(StaticToken(CLOUD_TOKEN.into()))),
    }
}

/// Sends everything on, recording what the cloud was sent: the fake's own
/// sign-in isn't what these tests are about.
struct Cloud(Arc<FakeMeros>);

impl Transport for Cloud {
    fn send(&self, mut r: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, Error>> {
        assert_eq!(
            r.header_value("Authorization"),
            Some(format!("Bearer {CLOUD_TOKEN}").as_str()),
            "the cloud gets the cloud's token only"
        );
        r.headers.retain(|(k, _)| k != "Authorization");
        let fake = self.0.clone();
        Box::pin(async move {
            let auth = common::signed_in(&fake).await;
            let token = meros_client::AccessTokenSource::access_token(&*auth, false).await?;
            fake.send(r.header("Authorization", format!("Bearer {token}")))
                .await
        })
    }
}

impl Setup {
    fn new() -> Setup {
        let fake = FakeMeros::new();
        let device = Arc::new(TestDevice::new(DEVICE));
        {
            let mut st = fake.state();
            st.devices
                .insert(DEVICE.into(), device.identity().unwrap().pubkey);
            st.relay_advertised = Some(HUB.into());
            st.relay_takes_events = true;
        }
        let mut keys: Vec<(String, String)> = server_keys()
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        keys.push((
            "example-key".into(),
            product_key().identity().unwrap().pubkey,
        ));
        let client = Arc::new(InstanceClient::new(
            ISSUER,
            PRODUCT,
            keys,
            fake.clone(),
            device,
        ));
        let dir = tempfile::tempdir().unwrap();
        let emitter = Emitter::open(
            EmitterConfig {
                dir: dir.path().to_path_buf(),
                product: PRODUCT.into(),
                version: "0.1.0".into(),
                edition: None,
                site: None,
            },
            Vec::new(),
            Arc::new(Cloud(fake.clone())),
        )
        .unwrap();
        Setup {
            fake,
            client,
            grants: Arc::default(),
            emitter,
            _dir: dir,
        }
    }

    fn hub(&self, connector: Arc<dyn HubConnector>, retry_after: Duration) -> Arc<LocalHub> {
        Arc::new(LocalHub::new(
            self.client.clone(),
            HubOptions {
                finder: self.fake.relay_finder(),
                connector,
                grants: self.grants.clone(),
                retry_after,
            },
        ))
    }

    /// Sends to the fake's hub, or the cloud, looking again after
    /// `retry_after`.
    fn connect(&self, retry_after: Duration) {
        let hub = self.hub(self.fake.hub_connector(), retry_after);
        self.emitter.connect_hub(None, hub, Some(cloud()));
    }

    fn emit(&self, kind: &str) {
        self.emitter
            .emit(Event::new(&format!("example-app.{kind}"), Severity::Notice));
    }

    fn at_hub(&self) -> Vec<Value> {
        self.fake.state().relay_ingested.clone()
    }

    fn at_cloud(&self) -> Vec<Value> {
        self.fake.state().events.clone()
    }

    /// How often a call was made to the hub.
    fn calls(&self, call: &str) -> usize {
        self.fake.requests_to(&format!("/relay/v1/{call}")).len()
    }

    fn hub_posts(&self) -> Vec<HttpRequest> {
        let all = self.fake.requests_to("/v1/events");
        all.into_iter()
            .filter(|r| r.url.starts_with("https://relay.fake.test"))
            .collect()
    }

    fn refuse(&self, call: &str, status: u16, code: &str) {
        self.fake
            .state()
            .relay_refusals
            .push_back((call.into(), status, code.into(), None));
    }

    fn held(&self) -> RelayGrant {
        self.grants.get(HUB).unwrap()
    }
}

const LONG: Duration = Duration::from_secs(300);

fn kinds(events: &[Value]) -> Vec<&str> {
    events.iter().map(|e| e["type"].as_str().unwrap()).collect()
}

fn form(r: &HttpRequest) -> std::collections::HashMap<String, String> {
    r.form_fields().into_iter().collect()
}

#[tokio::test]
async fn events_go_to_a_local_hub_and_not_the_cloud() {
    let s = Setup::new();
    s.connect(LONG);
    s.emit("a.one");
    s.emit("a.two");
    let sent = s.emitter.pending_events();
    let report = s.emitter.flush().await;
    assert_eq!((report.delivered, report.accepted), (2, 2), "{report:?}");
    let got = s.at_hub();
    assert_eq!(got.len(), 2);
    for (e, sent) in got.iter().zip(&sent) {
        assert_eq!(e["id"], json!(sent.id));
        assert_eq!(e["seq"], json!(sent.seq));
    }
    assert!(s.at_cloud().is_empty());

    // The grant allows events only and is handed over as it was signed.
    let handed = s.fake.requests_to("/relay/v1/grant").pop().unwrap();
    assert_eq!(handed.body, s.held().body.into_bytes());
    let g = form(&handed);
    assert_eq!(g["uses"], "events");
    assert_eq!(g["relay_device_id"], HUB);
    assert!(g["expires_at"].parse::<i64>().unwrap() <= now() + 30 * DAY);
    // The token was asked for with that grant and the certificate seen.
    let asked = s.fake.requests_to("/relay/v1/events-auth").pop().unwrap();
    let a = form(&asked);
    assert_eq!(a["grant_id"], g["grant_id"]);
    assert_eq!(a["cert_sha256"], s.fake.state().relay_certificate);
    assert!((16..=64).contains(&a["nonce"].len()));
    let body = String::from_utf8(asked.body).unwrap();
    assert!(body.rsplit_once('&').unwrap().1.starts_with("sig="));

    // One connection, one grant, one token from then on.
    s.emit("a.three");
    assert_eq!(s.emitter.flush().await.delivered, 1);
    assert_eq!((s.calls("grant"), s.calls("events-auth")), (1, 1));
}

#[tokio::test]
async fn a_configured_hub_needs_no_search_and_no_socket_key() {
    let s = Setup::new();
    s.fake.state().relay_takes_events = false; // not advertised as one
    let txt = [("v", "1"), ("id", HUB), ("events", "1")]
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .into();
    let ep = RelayEndpoint::from_events_record("relay.fake.test", 8443, &txt).unwrap();
    let known = KnownRelay(Some(ep));
    use meros_client::channel::RelayFinder;
    assert!(known.find().await.is_none(), "no socket to join");
    s.fake.state().relay_takes_events = true;
    let hub = LocalHub::new(
        s.client.clone(),
        HubOptions {
            finder: Arc::new(known),
            connector: s.fake.hub_connector(),
            grants: s.grants.clone(),
            retry_after: LONG,
        },
    );
    s.emitter.connect_hub(None, Arc::new(hub), None);
    s.emit("a.one");
    assert_eq!(s.emitter.flush().await.delivered, 1);
    assert_eq!(s.at_hub().len(), 1);
}

#[tokio::test]
async fn no_hub_or_one_that_takes_no_events_leaves_the_cloud() {
    for setup in [
        |s: &Setup| s.fake.state().relay_advertised = None,
        |s: &Setup| s.fake.state().relay_takes_events = false,
        |s: &Setup| s.fake.state().relay_unreachable = true,
    ] {
        let s = Setup::new();
        setup(&s);
        s.connect(LONG);
        s.emit("a.one");
        let report = s.emitter.flush().await;
        assert_eq!((report.delivered, report.failed), (1, 0), "{report:?}");
        assert_eq!(s.at_cloud().len(), 1);
        assert!(s.at_hub().is_empty());
        assert_eq!(s.calls("events-auth"), 0);
    }
}

/// Each refusal of the grant and of the token, from the hub or passed on
/// from meros.co: the cloud has the events, and the hub is left alone until
/// the wait is over.
#[tokio::test]
async fn every_refusal_sends_events_to_the_cloud_until_the_hub_is_tried_again() {
    let cases = [
        ("grant", 400, "invalid_grant"),
        ("grant", 403, "bad_signature"),
        ("grant", 403, "wrong_relay"),
        ("grant", 403, "unknown_device"),
        ("grant", 403, "different_account"),
        ("grant", 403, "socket_required"),
        ("grant", 503, "not_configured"),
        ("grant", 503, "relay_unavailable"),
        ("events-auth", 400, "invalid_request"),
        ("events-auth", 401, "bad_signature"),
        ("events-auth", 403, "certificate_mismatch"),
        ("events-auth", 403, "different_account"),
        ("events-auth", 403, "unknown_device"),
        ("events-auth", 403, "invalid_grant"),
        ("events-auth", 403, "wrong_relay"),
        ("events-auth", 403, "not_configured"),
        ("events-auth", 503, "events_unavailable"),
        ("events", 500, "server_error"),
        ("events", 503, "events_unavailable"),
    ];
    for (call, status, code) in cases {
        let s = Setup::new();
        let wait = Duration::from_millis(400);
        s.connect(wait);
        s.refuse(call, status, code);
        s.emit("a.one");
        let report = s.emitter.flush().await;
        assert_eq!((report.delivered, report.failed), (1, 0), "{call} {code}");
        assert_eq!(kinds(&s.at_cloud()), ["example-app.a.one"], "{call} {code}");
        assert!(s.at_hub().is_empty(), "{call} {code}");

        // Not asked again yet.
        let before = (s.calls("grant"), s.calls("events-auth"));
        s.emit("a.two");
        s.emitter.flush().await;
        assert_eq!((s.calls("grant"), s.calls("events-auth")), before);
        assert_eq!(s.at_cloud().len(), 2, "{call} {code}");

        // Then it is, and has the next ones, alone.
        tokio::time::sleep(wait).await;
        s.emit("a.three");
        s.emitter.flush().await;
        assert_eq!(kinds(&s.at_hub()), ["example-app.a.three"], "{call} {code}");
        assert_eq!(s.at_cloud().len(), 2, "{call} {code}");
    }
}

#[tokio::test]
async fn an_expired_or_revoked_grant_is_made_anew_once() {
    for call in ["grant", "events-auth"] {
        for code in ["grant_expired", "grant_revoked"] {
            let s = Setup::new();
            s.connect(LONG);
            let old = s.client.relay_grant_for(HUB, RelayUses::Events, 30 * DAY);
            let old = old.unwrap();
            s.grants.put(old.clone());
            s.refuse(call, 403, code);
            s.emit("a.one");
            assert_eq!(s.emitter.flush().await.delivered, 1);
            assert_eq!(s.at_hub().len(), 1, "{call} {code}");
            assert_ne!(s.held().grant_id, old.grant_id);
            assert_eq!(s.calls("grant"), 2);

            // Refused twice: the cloud.
            let s = Setup::new();
            s.connect(LONG);
            s.refuse(call, 403, code);
            s.refuse(call, 403, code);
            s.emit("a.one");
            assert_eq!(s.emitter.flush().await.delivered, 1);
            assert_eq!((s.at_hub().len(), s.at_cloud().len()), (0, 1));
            assert_eq!(s.calls(call), 2, "{call} {code}");
        }
    }
}

#[tokio::test]
async fn a_grant_the_hub_lost_or_had_replaced_is_handed_over_again_once() {
    for code in ["no_grant", "events_not_granted"] {
        // On a connection that is already open.
        let s = Setup::new();
        s.connect(LONG);
        s.emit("a.one");
        s.emitter.flush().await;
        let grant = s.held();
        s.fake.state().relay_event_tokens.clear();
        s.refuse("events-auth", 403, code);
        s.emit("a.two");
        assert_eq!(s.emitter.flush().await.delivered, 1);
        assert_eq!(s.at_hub().len(), 2, "{code}");
        assert_eq!((s.held(), s.calls("grant")), (grant, 2));

        // Refused right after it was handed over: the cloud.
        let s = Setup::new();
        s.connect(LONG);
        s.refuse("events-auth", 403, code);
        s.emit("a.one");
        s.emitter.flush().await;
        assert_eq!((s.at_hub().len(), s.at_cloud().len()), (0, 1), "{code}");
        assert_eq!(s.calls("grant"), 1);
    }
}

#[tokio::test]
async fn a_refused_token_is_renewed_once_and_then_the_cloud_has_the_events() {
    let s = Setup::new();
    s.connect(LONG);
    s.emit("a.one");
    s.emitter.flush().await;
    s.fake.state().relay_event_tokens.clear();
    s.emit("a.two");
    assert_eq!(s.emitter.flush().await.delivered, 1);
    assert_eq!(s.at_hub().len(), 2);
    assert_eq!(s.calls("events-auth"), 2);
    // Each post had its own token.
    let tokens: Vec<_> = s
        .hub_posts()
        .iter()
        .map(|r| r.header_value("Authorization").unwrap().to_string())
        .collect();
    assert_eq!(tokens.len(), 3);
    assert!(tokens[0] == tokens[1] && tokens[1] != tokens[2]);

    s.refuse("events", 401, "unauthenticated");
    s.refuse("events", 401, "unauthenticated");
    s.emit("a.three");
    assert_eq!(s.emitter.flush().await.delivered, 1);
    assert_eq!(kinds(&s.at_cloud()), ["example-app.a.three"]);
    assert_eq!(s.calls("events-auth"), 3);
}

#[tokio::test]
async fn a_busy_hub_keeps_its_events() {
    for call in ["grant", "events-auth", "events"] {
        let s = Setup::new();
        s.connect(LONG);
        s.fake.state().relay_refusals.push_back((
            call.into(),
            429,
            "rate_limited".into(),
            Some(90),
        ));
        s.emit("a.one");
        let report = s.emitter.flush().await;
        assert_eq!((report.delivered, report.failed), (0, 1), "{call}");
        assert_eq!(report.wait, Some(Duration::from_secs(90)), "{call}");
        assert_eq!(report.error.unwrap().code, "rate_limited");
        assert_eq!(s.emitter.pending(), 1);
        assert!(s.at_cloud().is_empty(), "{call}");
        // It is still the destination.
        assert_eq!(s.emitter.flush().await.delivered, 1);
        assert_eq!(s.at_hub().len(), 1, "{call}");
        assert!(s.at_cloud().is_empty(), "{call}");
    }
}

#[tokio::test]
async fn a_batch_with_another_products_event_is_refused_whole() {
    let s = Setup::new();
    s.connect(LONG);
    s.emit("a.one");
    let mut other = s.emitter.pending_events().remove(0);
    other.id = "01JBX6YQ3Z8N4E2R7T5W9K0M1P".into();
    other.source.product = "other-app".into();
    s.emitter.relay(other).unwrap();
    let report = s.emitter.flush().await;
    assert_eq!((report.refused, report.failed), (2, 1));
    let e = report.error.unwrap();
    assert_eq!((e.status, e.code.as_str()), (Some(403), "wrong_product"));
    assert!(s.at_hub().is_empty() && s.at_cloud().is_empty());
}

#[tokio::test]
async fn with_neither_events_wait_and_keep_their_ids() {
    let s = Setup::new();
    s.fake.state().relay_unreachable = true;
    let hub = s.hub(s.fake.hub_connector(), Duration::ZERO);
    s.emitter.connect_hub(None, hub, None);
    s.emit("a.one");
    let waiting = s.emitter.pending_events();
    let report = s.emitter.flush().await;
    assert_eq!((report.delivered, report.failed), (0, 1));
    assert!(report.wait.is_some() && report.error.unwrap().offline());
    assert_eq!(s.emitter.pending_events(), waiting);

    // The cloud is down too: the same events, still one queue.
    s.connect(Duration::ZERO);
    s.fake.state().event_refusals = [(503, String::new(), None)].into();
    s.emitter.flush().await;
    assert_eq!(s.emitter.pending_events(), waiting);

    s.fake.state().relay_unreachable = false;
    s.emitter.flush().await;
    let got = s.at_hub();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["id"], json!(waiting[0].id));
    assert_eq!(got[0]["seq"], json!(waiting[0].seq));
    assert!(s.at_cloud().is_empty());
}

/// The user's own endpoint and token: no hub is looked for and nothing
/// falls back.
#[tokio::test]
async fn an_endpoint_with_a_pasted_token_has_no_fallback() {
    let s = Setup::new();
    s.connect(LONG);
    s.emitter.configure(None, vec![cloud()]);
    s.fake.state().event_refusals = [(503, String::new(), None)].into();
    s.emit("a.one");
    let report = s.emitter.flush().await;
    assert_eq!((report.delivered, report.failed), (0, 1));
    assert_eq!(s.emitter.pending(), 1);
    assert_eq!(s.calls("grant"), 0);
    assert_eq!(s.emitter.flush().await.delivered, 1);
    assert_eq!((s.at_cloud().len(), s.at_hub().len()), (1, 0));
}

#[tokio::test]
async fn a_new_certificate_needs_a_new_connection_and_token() {
    let s = Setup::new();
    s.connect(LONG);
    s.emit("a.one");
    s.emitter.flush().await;
    let first = s.hub_posts().len();
    s.fake.state().relay_certificate = sha256(b"another certificate");
    s.emit("a.two");
    assert_eq!(s.emitter.flush().await.delivered, 1);
    assert_eq!(s.at_hub().len(), 2);
    assert_eq!((s.calls("grant"), s.calls("events-auth")), (2, 2));
    let asked = s.fake.requests_to("/relay/v1/events-auth").pop().unwrap();
    assert_eq!(form(&asked)["cert_sha256"], sha256(b"another certificate"));
    // The old token never went to the new certificate.
    let posts = s.hub_posts();
    assert_eq!(posts.len(), first + 1);
    assert_ne!(
        posts[first].header_value("Authorization"),
        posts[0].header_value("Authorization")
    );
}

#[tokio::test]
async fn a_large_batch_is_split_at_the_hubs_limit() {
    let s = Setup::new();
    s.connect(LONG);
    s.fake.state().event_batch_cap = 2;
    for _ in 0..5 {
        s.emit("a.one");
    }
    assert_eq!(s.emitter.flush().await.delivered, 5);
    assert_eq!((s.at_hub().len(), s.at_cloud().len()), (5, 0));
}

// ───────────────────────────── The grant ─────────────────────────────

/// The hub keeps one grant of an instance, so it allows the channel too when
/// the one before did.
#[tokio::test]
async fn one_grant_serves_the_channel_and_events() {
    let s = Setup::new();
    s.grants.put(s.client.relay_grant(HUB, 30 * DAY).unwrap());
    let channel_only = s.held();
    assert_eq!(channel_only.uses, RelayUses::Channel);
    assert!(!channel_only.body.contains("uses="));
    s.connect(LONG);
    s.emit("a.one");
    s.emitter.flush().await;
    let both = s.held();
    assert_eq!(both.uses, RelayUses::ChannelAndEvents);
    let handed = s.fake.requests_to("/relay/v1/grant").pop().unwrap();
    assert_eq!(form(&handed)["uses"], "channel,events");
    assert_eq!(s.at_hub().len(), 1);
    assert_eq!(
        s.fake.state().relay_joined.get(DEVICE),
        Some(&both.grant_id)
    );

    // Within seven days of its end it is renewed, for the same uses, while
    // the connection stays.
    let due = s
        .client
        .relay_grant_for(HUB, RelayUses::ChannelAndEvents, 6 * DAY)
        .unwrap();
    s.grants.put(due.clone());
    s.emit("a.two");
    s.emitter.flush().await;
    let renewed = s.held();
    assert_ne!(renewed.grant_id, due.grant_id);
    assert_eq!(renewed.uses, RelayUses::ChannelAndEvents);
    assert_eq!(s.at_hub().len(), 2);
    assert_eq!(s.calls("events-auth"), 2, "a new grant needs a new token");
}

#[tokio::test]
async fn a_grant_kept_before_uses_existed_allows_the_channel() {
    let s = Setup::new();
    let mut old = serde_json::to_value(s.client.relay_grant(HUB, DAY).unwrap()).unwrap();
    old.as_object_mut().unwrap().remove("uses");
    let old: RelayGrant = serde_json::from_value(old).unwrap();
    assert_eq!(old.uses, RelayUses::Channel);

    for (text, uses) in [
        ("channel", RelayUses::Channel),
        ("events", RelayUses::Events),
        ("channel,events", RelayUses::ChannelAndEvents),
    ] {
        assert_eq!(RelayUses::parse(text), Some(uses));
        assert_eq!(serde_json::to_value(uses).unwrap(), json!(text));
    }
    for bad in ["", "events,channel", "channel, events", "all"] {
        assert_eq!(RelayUses::parse(bad), None, "{bad}");
    }
}

// ───────────────────────────── The checks ─────────────────────────────

/// Every condition of the statement, one at a time.
#[test]
fn a_statement_is_taken_only_when_every_condition_holds() {
    let s = Setup::new();
    let grant = s
        .client
        .relay_grant_for(HUB, RelayUses::Events, 30 * DAY)
        .unwrap();
    let me = TestDevice::new(DEVICE).identity().unwrap();
    let signer = product_key();
    let key = signer.identity().unwrap().pubkey;
    let keys = [("example-key", key.as_str())];
    let t = now();
    let good = statement(&grant, t);
    let check = |token: &str| verify_relay_statement(&keys, token, PRODUCT, &me, &grant, t);

    let ok = check(&sealed(&signer, &good)).unwrap();
    assert_eq!(ok.relay_device_pubkey, hub_key().identity().unwrap().pubkey);
    // The edges that still count.
    for (field, value) in [("iat", t + 600), ("exp", t + 1)] {
        let mut p = good.clone();
        p[field] = json!(value);
        check(&sealed(&signer, &p)).unwrap();
    }

    for (field, value, why) in [
        ("v", json!(2), "not a relay statement"),
        ("typ", json!("instance_members"), "not a relay statement"),
        ("product", json!("other-app"), "another product or instance"),
        ("device_id", json!("rack-2"), "another product or instance"),
        (
            "device_pubkey",
            json!("AAAA"),
            "another product or instance",
        ),
        ("grant_id", json!("another-grant-1234"), "another grant"),
        ("relay_device_id", json!("hub-2"), "another relay"),
        ("iat", json!(t + 601), "from the future"),
        ("exp", json!(t), "expired"),
        ("kid", json!("unknown-key"), ""),
        ("relay_device_pubkey", Value::Null, "invalid payload"),
    ] {
        let mut p = good.clone();
        p[field] = value;
        let e = check(&sealed(&signer, &p)).expect_err(field);
        assert!(e.contains(why), "{field}: {e}");
    }
    // Another key, a changed payload, and no statement at all.
    assert!(check(&sealed(&TestDevice::new("someone"), &good)).is_err());
    let real = sealed(&signer, &good);
    let mut changed = good.clone();
    changed["exp"] = json!(t + 90 * DAY);
    let forged = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(changed.to_string()),
        real.split_once('.').unwrap().1
    );
    assert!(check(&forged).is_err());
    assert!(check("nothing").is_err());
}

fn statement(grant: &RelayGrant, t: i64) -> Value {
    json!({"v": 1, "typ": "relay_statement", "kid": "example-key",
        "grant_id": grant.grant_id, "product": PRODUCT, "device_id": DEVICE,
        "device_pubkey": TestDevice::new(DEVICE).identity().unwrap().pubkey,
        "relay_device_id": HUB,
        "relay_device_pubkey": hub_key().identity().unwrap().pubkey,
        "iat": t, "exp": t + 7 * DAY})
}

/// What a hub made by a test answers `events-auth` with.
struct Answer {
    statement: Value,
    signer: TestDevice,
    /// Signs the proof.
    hub: TestDevice,
    /// What the proof is signed over.
    nonce: String,
    grant_id: String,
    cert_sha256: String,
    expires_at: i64,
    token: String,
    /// Changes the answer after it was signed.
    after: fn(&mut Value),
}

impl Answer {
    fn body(&self) -> Value {
        let sig = self
            .hub
            .sign_message(
                &EventsProof {
                    product: PRODUCT,
                    device_id: DEVICE,
                    grant_id: &self.grant_id,
                    nonce: &self.nonce,
                    cert_sha256: &self.cert_sha256,
                    expires_at: self.expires_at,
                    token_sha256: &sha256(self.token.as_bytes()),
                }
                .message()
                .unwrap(),
            )
            .unwrap();
        let mut v = json!({"token": self.token, "expires_at": self.expires_at,
            "statement": sealed(&self.signer, &self.statement),
            "cert_sha256": self.cert_sha256, "sig": sig});
        (self.after)(&mut v);
        v
    }
}

/// The fake's hub, answering `events-auth` as `edit` has it.
struct Forging {
    inner: Arc<dyn HubConnector>,
    grants: Arc<MemoryGrants>,
    edit: fn(&mut Answer),
}

struct ForgingConnection {
    inner: Arc<dyn HubConnection>,
    grants: Arc<MemoryGrants>,
    edit: fn(&mut Answer),
}

impl HubConnector for Forging {
    fn open(&self) -> Result<Arc<dyn HubConnection>, Error> {
        Ok(Arc::new(ForgingConnection {
            inner: self.inner.open()?,
            grants: self.grants.clone(),
            edit: self.edit,
        }))
    }
}

impl HubConnection for ForgingConnection {
    fn certificate(&self) -> Option<String> {
        self.inner.certificate()
    }
}

impl Transport for ForgingConnection {
    fn send(&self, r: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, Error>> {
        Box::pin(async move {
            if r.url.ends_with("/v1/events") {
                return Ok(HttpResponse::json(
                    202,
                    &json!({"accepted": 1, "duplicates": 0, "rejected": 0}),
                ));
            }
            if !r.url.ends_with("/events-auth") {
                return self.inner.send(r).await;
            }
            let f = form(&r);
            let mut answer = Answer {
                statement: statement(&self.grants.get(HUB).unwrap(), now()),
                signer: product_key(),
                hub: hub_key(),
                nonce: f["nonce"].clone(),
                grant_id: f["grant_id"].clone(),
                cert_sha256: f["cert_sha256"].clone(),
                expires_at: now() + 3600,
                token: "secret-events-token".into(),
                after: |_| {},
            };
            (self.edit)(&mut answer);
            Ok(HttpResponse::json(200, &answer.body()))
        })
    }
}

/// Each check of the token, in the contract's order: a failure drops the
/// token, and the cloud has the events.
#[tokio::test]
async fn a_token_that_fails_any_check_is_dropped() {
    type Case = (&'static str, fn(&mut Answer), &'static str);
    let cases: [Case; 18] = [
        ("all good", |_| {}, ""),
        ("no key signed it", |a| a.signer = hub_key(), "verify"),
        (
            "unknown kid",
            |a| a.statement["kid"] = json!("other"),
            "verify",
        ),
        (
            "other version",
            |a| a.statement["v"] = json!(2),
            "not a relay statement",
        ),
        (
            "other type",
            |a| a.statement["typ"] = json!("x"),
            "not a relay statement",
        ),
        (
            "other product",
            |a| a.statement["product"] = json!("x"),
            "another product",
        ),
        (
            "other device",
            |a| a.statement["device_id"] = json!("x"),
            "another product",
        ),
        (
            "other device key",
            |a| a.statement["device_pubkey"] = json!("x"),
            "another product",
        ),
        (
            "other grant",
            |a| a.statement["grant_id"] = json!("x"),
            "another grant",
        ),
        (
            "other hub",
            |a| a.statement["relay_device_id"] = json!("x"),
            "another relay",
        ),
        (
            "too early",
            |a| a.statement["iat"] = json!(now() + 700),
            "from the future",
        ),
        (
            "too late",
            |a| a.statement["exp"] = json!(now() - 1),
            "expired",
        ),
        (
            "signed by another hub",
            |a| a.hub = TestDevice::new("hub-2"),
            "signed by the relay",
        ),
        (
            "an old answer",
            |a| a.nonce = "an-earlier-nonce-1".into(),
            "signed by the relay",
        ),
        (
            "for another grant",
            |a| a.grant_id = "another-grant-123".into(),
            "signed by the relay",
        ),
        (
            "another token",
            |a| a.after = |v| v["token"] = json!("x"),
            "signed by the relay",
        ),
        (
            "a longer life",
            |a| a.after = |v| v["expires_at"] = json!(now() + 9 * DAY),
            "signed by the relay",
        ),
        (
            "another certificate",
            |a| a.cert_sha256 = sha256(b"the hub's own"),
            "certificate",
        ),
    ];
    for (name, edit, why) in cases {
        let s = Setup::new();
        let forging = Arc::new(Forging {
            inner: s.fake.hub_connector(),
            grants: s.grants.clone(),
            edit,
        });
        s.emitter
            .connect_hub(None, s.hub(forging.clone(), LONG), Some(cloud()));
        s.emit("a.one");
        assert_eq!(s.emitter.flush().await.delivered, 1, "{name}");
        let good = why.is_empty();
        assert_eq!(s.at_cloud().len(), usize::from(!good), "{name}");

        // And why, with no cloud to go to.
        s.emitter.connect_hub(None, s.hub(forging, LONG), None);
        s.emit("a.two");
        let report = s.emitter.flush().await;
        assert_eq!(report.delivered, usize::from(good), "{name}");
        if let Some(e) = report.error {
            assert_eq!(e.code, "verify_failed", "{name}");
            if why != "verify" {
                assert!(e.message.contains(why), "{name}: {}", e.message);
            }
            assert!(!format!("{e:?}").contains("secret-events-token"));
        }
    }
}

/// The statement is checked first, then the hub's signature, then the
/// certificate.
#[tokio::test]
async fn the_checks_run_in_order() {
    type Case = (fn(&mut Answer), &'static str);
    let cases: [Case; 3] = [
        (
            |a| {
                a.statement["exp"] = json!(now() - 1);
                a.hub = TestDevice::new("hub-2");
                a.cert_sha256 = sha256(b"x");
            },
            "expired",
        ),
        (
            |a| {
                a.hub = TestDevice::new("hub-2");
                a.cert_sha256 = sha256(b"x");
            },
            "signed by the relay",
        ),
        (|a| a.cert_sha256 = sha256(b"x"), "certificate"),
    ];
    for (edit, why) in cases {
        let s = Setup::new();
        let forging = Arc::new(Forging {
            inner: s.fake.hub_connector(),
            grants: s.grants.clone(),
            edit,
        });
        s.emitter.connect_hub(None, s.hub(forging, LONG), None);
        s.emit("a.one");
        let e = s.emitter.flush().await.error.unwrap();
        assert!(e.message.contains(why), "{why}: {}", e.message);
    }
}

#[tokio::test]
async fn an_unreadable_answer_never_shows_the_token() {
    let cases: [fn(&mut Answer); 4] = [
        |a| a.after = |v| v["sig"] = Value::Null,
        |a| a.after = |v| v["expires_at"] = json!("secret-events-token"),
        |a| a.token = "secret-events-token\r\nX: y".into(),
        |a| a.token = String::new(),
    ];
    for edit in cases {
        let s = Setup::new();
        let forging = Arc::new(Forging {
            inner: s.fake.hub_connector(),
            grants: s.grants.clone(),
            edit,
        });
        s.emitter.connect_hub(None, s.hub(forging, LONG), None);
        s.emit("a.one");
        let e = s.emitter.flush().await.error.unwrap();
        assert_eq!(e.code, "bad_response");
        assert!(!format!("{e:?}").contains("secret-events-token"));
    }
    let t = meros_client::EventsToken {
        token: "secret-events-token".into(),
        expires_at: 1,
    };
    assert!(!format!("{t:?}").contains("secret"));
}

/// A hub that kept only the channel of a grant takes no events.
#[tokio::test]
async fn a_hub_that_accepts_only_the_channel_isnt_a_destination() {
    struct ChannelOnly(Arc<dyn HubConnector>);
    struct Connection(Arc<dyn HubConnection>);
    impl HubConnector for ChannelOnly {
        fn open(&self) -> Result<Arc<dyn HubConnection>, Error> {
            Ok(Arc::new(Connection(self.0.open()?)))
        }
    }
    impl HubConnection for Connection {
        fn certificate(&self) -> Option<String> {
            self.0.certificate()
        }
    }
    impl Transport for Connection {
        fn send(&self, r: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, Error>> {
            Box::pin(async move {
                let grant = r.url.ends_with("/grant");
                let mut a = self.0.send(r).await?;
                if grant {
                    let mut v = a.value();
                    v["uses"] = json!(["channel"]);
                    a = HttpResponse::json(200, &v);
                }
                Ok(a)
            })
        }
    }
    let s = Setup::new();
    let hub = s.hub(Arc::new(ChannelOnly(s.fake.hub_connector())), LONG);
    s.emitter.connect_hub(None, hub, Some(cloud()));
    s.emit("a.one");
    s.emitter.flush().await;
    assert_eq!((s.at_cloud().len(), s.calls("events-auth")), (1, 0));
    assert_eq!(s.calls("grant"), 1);
}

// ───────────────────────────── Real TLS ─────────────────────────────

/// A hub over real HTTPS with a self-signed certificate: the certificate is
/// the one the token is tied to, and a connection takes no other.
#[cfg(feature = "reqwest")]
#[tokio::test]
async fn a_real_connection_takes_only_the_first_certificate_it_sees() {
    use meros_client::hub::LanHubConnector;
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn certificate() -> (tokio_rustls::TlsAcceptor, String) {
        let cert = rcgen::generate_simple_self_signed(vec!["hub.local".into()]).unwrap();
        let der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let hash = sha256(&der);
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .unwrap();
        (tokio_rustls::TlsAcceptor::from(Arc::new(config)), hash)
    }

    let s = Setup::new();
    let (acceptor, hash) = certificate();
    s.fake.state().relay_certificate = hash.clone();
    let current = Arc::new(Mutex::new(acceptor));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (fake, serving) = (s.fake.clone(), current.clone());
    let server = tokio::spawn(async move {
        // One request per connection, passed on to the fake's hub.
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = serving.lock().unwrap().clone();
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                continue;
            };
            let mut raw = Vec::new();
            let (head, body) = loop {
                let mut buf = [0u8; 4096];
                let n = tls.read(&mut buf).await.unwrap_or(0);
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw).to_string();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if body.len() >= length {
                        break (head.to_string(), body.to_string());
                    }
                }
                assert!(n > 0, "the request ended early");
            };
            let path = head.split(' ').nth(1).unwrap();
            let mut r = HttpRequest::new("POST", format!("https://relay.fake.test:8443{path}"));
            for line in head.lines().skip(1) {
                let (k, v) = line.split_once(':').unwrap();
                r = r.header(k, v.trim());
            }
            r.body = body.into_bytes();
            let a = fake.send(r).await.unwrap();
            let head = format!(
                "HTTP/1.1 {} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                a.status,
                a.body.len()
            );
            let _ = tls.write_all(head.as_bytes()).await;
            let _ = tls.write_all(&a.body).await;
            let _ = tls.shutdown().await;
        }
    });

    let endpoint = RelayEndpoint {
        relay_device_id: HUB.into(),
        host: "127.0.0.1".into(),
        port,
        path: "/relay/v1".into(),
        key: String::new(),
    };
    // One connection by itself: it holds on to what it saw.
    let connection = LanHubConnector.open().unwrap();
    assert_eq!(connection.certificate(), None);
    let ask = || HttpRequest::new("POST", format!("{}/nothing", endpoint.base_url()));
    assert_eq!(connection.send(ask()).await.unwrap().status, 404);
    assert_eq!(connection.certificate(), Some(hash));

    let hub = LocalHub::new(
        s.client.clone(),
        HubOptions {
            finder: Arc::new(KnownRelay(Some(endpoint.clone()))),
            connector: Arc::new(LanHubConnector),
            grants: s.grants.clone(),
            retry_after: LONG,
        },
    );
    s.emitter.connect_hub(None, Arc::new(hub), Some(cloud()));
    s.emit("a.one");
    let report = s.emitter.flush().await;
    assert_eq!((report.delivered, s.at_hub().len()), (1, 1), "{report:?}");

    let (acceptor, new_hash) = certificate();
    *current.lock().unwrap() = acceptor;
    assert!(connection.send(ask()).await.unwrap_err().offline());

    // As behind a proxy that ends TLS: the hub's own certificate is another.
    s.emit("a.two");
    s.emitter.flush().await;
    assert_eq!((s.at_hub().len(), s.at_cloud().len()), (1, 1));

    // The hub's own new certificate is fine, with a new token.
    s.fake.state().relay_certificate = new_hash;
    let hub = LocalHub::new(
        s.client.clone(),
        HubOptions {
            finder: Arc::new(KnownRelay(Some(endpoint))),
            connector: Arc::new(LanHubConnector),
            grants: s.grants.clone(),
            retry_after: LONG,
        },
    );
    s.emitter.connect_hub(None, Arc::new(hub), Some(cloud()));
    s.emit("a.three");
    s.emitter.flush().await;
    assert_eq!((s.at_hub().len(), s.at_cloud().len()), (2, 1));
    server.abort();
}

/// A process that exits goes on from where it stood; a connector that can't
/// pin a certificate again starts afresh.
#[tokio::test]
async fn a_hub_goes_on_from_what_an_earlier_one_kept() {
    let s = Setup::new();
    let first = s.hub(s.fake.hub_connector(), LONG);
    s.emitter.connect_hub(None, first.clone(), None);
    s.emit("a.one");
    s.emitter.flush().await;
    let kept = first.state().await;
    assert_eq!(kept.relay_device_id(), Some(HUB));
    assert!(!format!("{kept:?}").contains("relay-events-"));

    let again = |connector: Arc<dyn HubConnector>| {
        let options = HubOptions {
            finder: s.fake.relay_finder(),
            connector,
            grants: s.grants.clone(),
            retry_after: LONG,
        };
        LocalHub::new(s.client.clone(), options).resume(kept.clone())
    };
    s.emitter
        .connect_hub(None, Arc::new(again(s.fake.hub_connector())), None);
    s.emit("a.two");
    assert_eq!(s.emitter.flush().await.delivered, 1);
    assert_eq!((s.calls("grant"), s.calls("events-auth")), (1, 1));

    let forgetful = again(Arc::new(Forging {
        inner: s.fake.hub_connector(),
        grants: s.grants.clone(),
        edit: |_| {},
    }));
    assert_eq!(forgetful.state().await.relay_device_id(), None);
}

/// Over real TLS, a reopened connection takes the kept certificate from its
/// first request on, and no other.
#[cfg(feature = "reqwest")]
#[tokio::test]
async fn a_reopened_connection_takes_only_the_kept_certificate() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let cert = rcgen::generate_simple_self_signed(vec!["hub.local".into()]).unwrap();
    let der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
    let key = rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    let hash = sha256(&der);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            if let Ok(mut tls) = acceptor.accept(tcp).await {
                let _ = tls.read(&mut [0u8; 4096]).await;
                let answer = b"HTTP/1.1 204 X\r\nConnection: close\r\n\r\n";
                let _ = tls.write_all(answer).await;
                let _ = tls.shutdown().await;
            }
        }
    });

    let lan = meros_client::hub::LanHubConnector;
    let kept = lan.reopen(&hash).unwrap();
    assert_eq!(kept.certificate(), Some(hash));
    let ask = || HttpRequest::new("GET", url.clone());
    assert_eq!(kept.send(ask()).await.unwrap().status, 204);
    let other = lan.reopen(&"ab".repeat(32)).unwrap();
    assert!(other.send(ask()).await.unwrap_err().offline());
    server.abort();
}
