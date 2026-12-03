//! The instance channel against the fake: discovery, the signed
//! channel-auth, the catch-up after every (re)connect, verified messages,
//! relay grants and their revocation, and the same over a real WebSocket.

mod common;

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use meros_client::channel::{ChannelOptions, ChannelUpdate, InstanceChannel, Via, WsConnector};
use meros_client::fake::{FakeMeros, channel_name, server_keys};
use meros_client::testing::TestDevice;
use meros_client::{ChannelMessage, DeviceSigner, InstanceClient, verify_message};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

const PRODUCT: &str = "example-app";
/// The relays' product, as the fake is told.
const RELAY_PRODUCT: &str = "relay-product";

fn keys() -> Vec<(String, String)> {
    server_keys()
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
}

/// An instance meros.co knows, owned by a team.
fn known(fake: &Arc<FakeMeros>, id: &str) -> Arc<TestDevice> {
    let device = Arc::new(TestDevice::new(id));
    let mut st = fake.state();
    st.devices
        .insert(id.into(), device.identity().unwrap().pubkey);
    st.team = Some("acct-team".into());
    drop(st);
    device
}

fn client(fake: &Arc<FakeMeros>, device: &Arc<TestDevice>) -> Arc<InstanceClient> {
    Arc::new(InstanceClient::new(
        ISSUER,
        PRODUCT,
        keys(),
        fake.clone(),
        device.clone(),
    ))
}

fn quick() -> ChannelOptions {
    ChannelOptions {
        min_retry: Duration::from_millis(50),
        max_retry: Duration::from_millis(200),
        unavailable_retry: Duration::from_millis(300),
        pong_timeout: Duration::from_secs(2),
        activity_timeout: None,
    }
}

async fn next(rx: &mut UnboundedReceiver<ChannelUpdate>) -> ChannelUpdate {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("an update in time")
        .expect("the channel still running")
}

/// Waits until the fake has the instance subscribed.
async fn subscribed(fake: &Arc<FakeMeros>, id: &str) {
    for _ in 0..250 {
        if fake.channel_subscribed(PRODUCT, id) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("never subscribed");
}

fn member(sub: &str, role: Option<&str>) -> Value {
    json!({"sub": sub, "name": sub, "email": format!("{sub}@example.com"), "team_role": "member", "role": role})
}

#[tokio::test]
async fn the_channel_catches_up_then_delivers_verified_messages() {
    let fake = FakeMeros::new();
    let device = known(&fake, "rack-1");
    let c = client(&fake, &device);

    // Discovery, as meros.co lists it.
    let info = c.discover_channel().await.unwrap().unwrap();
    assert!(
        info.url
            .starts_with("wss://ws.fake.meros.test/app/fake-key?protocol=7")
    );
    assert_eq!(
        info.auth_endpoint,
        format!("{ISSUER}/v1/instance/channel-auth")
    );
    assert_eq!(info.activity_timeout, 30);

    let (tx, mut rx) = unbounded_channel();
    let channel = InstanceChannel::new(c.clone(), fake.connector()).with_options(quick());
    let task = tokio::spawn(async move { channel.run(None, tx).await });

    match next(&mut rx).await {
        ChannelUpdate::Connected { channel, socket_id } => {
            assert_eq!(channel, channel_name(PRODUCT, "rack-1"));
            assert!(socket_id.contains('.'));
        }
        other => panic!("{other:?}"),
    }
    // channel-auth was the instance's own signed call.
    let sent = fake.requests_to("/v1/instance/channel-auth").pop().unwrap();
    let body = String::from_utf8(sent.body).unwrap();
    assert!(body.contains("product=example-app") && body.contains("socket_id="));
    assert!(sent.headers.iter().all(|(k, _)| k != "Authorization"));

    // The catch-up.
    let first = match next(&mut rx).await {
        ChannelUpdate::Members { answer, via } => {
            assert_eq!(via, Via::CatchUp);
            assert_eq!(
                answer.members.member("u1").unwrap().role.as_deref(),
                Some("admin")
            );
            answer
        }
        other => panic!("{other:?}"),
    };

    // A role change, pushed.
    fake.state()
        .instance_members
        .push(member("u2", Some("viewer")));
    assert!(fake.push_members(PRODUCT, "rack-1", "members.updated"));
    match next(&mut rx).await {
        ChannelUpdate::Members { answer, via } => {
            assert_eq!(via, Via::MembersUpdated);
            assert_ne!(answer.members.version, first.members.version);
            assert_eq!(
                answer.members.member("u2").unwrap().role.as_deref(),
                Some("viewer")
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(fake.push_members(PRODUCT, "rack-1", "statement.renewed"));
    assert!(matches!(
        next(&mut rx).await,
        ChannelUpdate::Members {
            via: Via::StatementRenewed,
            ..
        }
    ));

    // An unknown type is ignored, a message for another instance refused.
    assert!(fake.push_instance_message(PRODUCT, "rack-1", "alert", json!({"text": "hi"})));
    assert_eq!(
        next(&mut rx).await,
        ChannelUpdate::Ignored {
            kind: "alert".into()
        }
    );
    let other = known(&fake, "rack-2");
    fake.state()
        .channel_subscribed
        .insert(channel_name(PRODUCT, "rack-2"));
    assert!(fake.push_members(PRODUCT, "rack-2", "members.updated"));
    {
        // Moved onto rack-1's channel, as a relay forging a redirect would.
        let mut st = fake.state();
        let last = st.channel_outbox.last_mut().unwrap();
        last.0 = channel_name(PRODUCT, "rack-1");
    }
    match next(&mut rx).await {
        ChannelUpdate::Refused { reason } => assert!(reason.contains("another"), "{reason}"),
        u => panic!("{u:?}"),
    }
    drop(other);

    drop(rx);
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("stops once nobody listens")
        .unwrap();
}

#[tokio::test]
async fn a_dropped_connection_reconnects_and_catches_up_on_what_it_missed() {
    let fake = FakeMeros::new();
    let device = known(&fake, "rack-1");
    let (tx, mut rx) = unbounded_channel();
    let channel =
        InstanceChannel::new(client(&fake, &device), fake.connector()).with_options(quick());
    tokio::spawn(async move { channel.run(None, tx).await });
    assert!(matches!(
        next(&mut rx).await,
        ChannelUpdate::Connected { .. }
    ));
    let first = match next(&mut rx).await {
        ChannelUpdate::Members { answer, .. } => answer,
        u => panic!("{u:?}"),
    };

    // The socket drops; a change made while it's away isn't replayed.
    fake.drop_channel_sockets();
    fake.state()
        .instance_members
        .push(member("u3", Some("operator")));
    assert!(!fake.push_members(PRODUCT, "rack-1", "members.updated"));
    match next(&mut rx).await {
        ChannelUpdate::Disconnected { retry_in, .. } => {
            assert!(retry_in <= Duration::from_millis(50))
        }
        u => panic!("{u:?}"),
    }
    assert!(matches!(
        next(&mut rx).await,
        ChannelUpdate::Connected { .. }
    ));
    // The catch-up asks with the version it holds and gets the change.
    match next(&mut rx).await {
        ChannelUpdate::Members { answer, via } => {
            assert_eq!(via, Via::CatchUp);
            assert!(!answer.unchanged);
            assert_eq!(
                answer.members.member("u3").unwrap().role.as_deref(),
                Some("operator")
            );
        }
        u => panic!("{u:?}"),
    }
    let asked = fake.requests_to("/v1/instance/members").pop().unwrap();
    assert!(
        String::from_utf8(asked.body)
            .unwrap()
            .contains(&format!("version={}", first.members.version))
    );
}

#[tokio::test]
async fn without_a_configured_channel_it_waits_and_tries_again() {
    let fake = FakeMeros::new();
    fake.state().channel = false;
    let device = known(&fake, "rack-1");
    let c = client(&fake, &device);
    assert!(c.discover_channel().await.unwrap().is_none());
    let (tx, mut rx) = unbounded_channel();
    let channel = InstanceChannel::new(c, fake.connector()).with_options(quick());
    tokio::spawn(async move { channel.run(None, tx).await });
    match next(&mut rx).await {
        ChannelUpdate::Disconnected { error, retry_in } => {
            assert_eq!(error.code, "not_configured");
            assert_eq!(retry_in, Duration::from_millis(300));
        }
        u => panic!("{u:?}"),
    }
    fake.state().channel = true;
    assert!(matches!(
        next(&mut rx).await,
        ChannelUpdate::Connected { .. }
    ));
}

#[tokio::test]
async fn an_unknown_instance_is_refused_channel_auth() {
    let fake = FakeMeros::new();
    let device = Arc::new(TestDevice::new("stranger"));
    let c = client(&fake, &device);
    let info = c.discover_channel().await.unwrap().unwrap();
    let e = c.channel_auth(&info, "1.8").await.unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (Some(403), "unknown_device"));
}

#[test]
fn a_message_is_bound_to_its_product_and_instance() {
    use ed25519_dalek::Signer;
    let keys = keys();
    let table: Vec<(&str, &str)> = keys.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let sign = |payload: Value| {
        let bytes = serde_json::to_vec(&payload).unwrap();
        // The fake's Server key, as in fake.rs.
        let sig = ed25519_dalek::SigningKey::from_bytes(&[9; 32]).sign(&bytes);
        format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&bytes),
            URL_SAFE_NO_PAD.encode(sig.to_bytes())
        )
    };
    let base = json!({"v": 1, "typ": "instance_message", "kid": "fake-server-1", "id": "01X",
        "type": "members.updated", "product": PRODUCT, "device_id": "rack-1", "iat": 1, "body": {}});
    let m = verify_message(&table, &sign(base.clone()), PRODUCT, "rack-1").unwrap();
    assert_eq!((m.kind.as_str(), m.id.as_str()), ("members.updated", "01X"));
    assert!(verify_message(&table, &sign(base.clone()), PRODUCT, "rack-2").is_err());
    assert!(verify_message(&table, &sign(base.clone()), "other", "rack-1").is_err());
    let mut wrong = base.clone();
    wrong["typ"] = json!("instance_members");
    assert!(verify_message(&table, &sign(wrong), PRODUCT, "rack-1").is_err());
    let token = sign(base);
    let (p, _) = token.split_once('.').unwrap();
    let forged = format!("{p}.{}", URL_SAFE_NO_PAD.encode([0u8; 64]));
    assert!(verify_message(&table, &forged, PRODUCT, "rack-1").is_err());
}

/// `POST /v1/instance/relay-auth` as a relay sends it: signed with its own
/// key as its relay product, with the grants passed through unchanged.
fn relay_auth(relay: &TestDevice, grants: &[&str]) -> meros_client::HttpRequest {
    let id = relay.identity().unwrap();
    let ts = meros_client::http::unix_now().to_string();
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("product", RELAY_PRODUCT)
        .append_pair(
            "nonce",
            &format!("relay-nonce-{:016x}", rand::random::<u64>()),
        )
        .append_pair("socket_id", "12.34");
    for g in grants {
        form.append_pair("grants[]", g);
    }
    let body = form
        .append_pair("device_id", &id.id)
        .append_pair("device_pubkey", &id.pubkey)
        .append_pair("ts", &ts)
        .finish();
    let hash: String = Sha256::digest(body.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let sig = relay
        .sign_message(&format!(
            "POST|/v1/instance/relay-auth|{}|{ts}|{hash}",
            id.id
        ))
        .unwrap();
    let mut r = meros_client::HttpRequest::new("POST", format!("{ISSUER}/v1/instance/relay-auth"))
        .header("Content-Type", "application/x-www-form-urlencoded");
    r.body = format!("{body}&sig={sig}").into_bytes();
    r
}

#[tokio::test]
async fn a_relay_grant_lets_only_its_relay_join_until_revoked() {
    use meros_client::Transport;
    let fake = FakeMeros::new();
    let device = known(&fake, "rack-1");
    fake.state().relay_products.insert(RELAY_PRODUCT.into());
    let relay = TestDevice::new("relay-1");
    let stranger = TestDevice::new("relay-2");
    for r in [&relay, &stranger] {
        let key = r.identity().unwrap().pubkey;
        fake.state().devices.insert(r.identity().unwrap().id, key);
    }
    let c = client(&fake, &device);

    let grant = c.relay_grant("relay-1", 60 * 86_400).unwrap();
    // At most 30 days, renewed in the last seven.
    assert_eq!(grant.expires_at - grant.issued_at, 30 * 86_400);
    assert_eq!(grant.renew_at(), grant.expires_at - 7 * 86_400);
    assert!(!grant.due(grant.issued_at) && grant.due(grant.renew_at()));
    let fields: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(grant.body.rsplit_once("&sig=").unwrap().0.as_bytes())
            .into_owned()
            .collect();
    assert_eq!(fields["relay_device_id"], "relay-1");
    assert_eq!(fields["grant_id"], grant.grant_id);
    assert_eq!(fields["product"], PRODUCT);
    assert!(
        fake.requests_to("/v1/instance/relay-grant").is_empty(),
        "never sent"
    );

    // Its relay joins with it; another relay, or a tampered grant, can't.
    let a = fake
        .send(relay_auth(&relay, &[&grant.body]))
        .await
        .unwrap()
        .value();
    assert_eq!(a["grants"][0]["grant_id"], json!(grant.grant_id));
    assert_eq!(
        a["grants"][0]["channel"],
        json!(channel_name(PRODUCT, "rack-1"))
    );
    assert!(
        a["grants"][0]["auth"]
            .as_str()
            .unwrap()
            .starts_with("fake-key:")
    );
    let b = fake
        .send(relay_auth(&stranger, &[&grant.body]))
        .await
        .unwrap()
        .value();
    assert_eq!(b["grants"][0]["error"], "wrong_relay");
    let tampered = grant.body.replace("relay-1", "relay-2");
    let t = fake
        .send(relay_auth(&stranger, &[&tampered]))
        .await
        .unwrap()
        .value();
    assert_eq!(t["grants"][0]["error"], "bad_signature");

    // The instance revokes it: refused from then on, and the channel hears.
    fake.state()
        .channel_subscribed
        .insert(channel_name(PRODUCT, "rack-1"));
    c.revoke_relay_grant(&grant.grant_id).await.unwrap();
    let r = fake
        .send(relay_auth(&relay, &[&grant.body]))
        .await
        .unwrap()
        .value();
    assert_eq!(r["grants"][0]["error"], "grant_revoked");
    let (_, _, data) = fake.state().channel_outbox.pop().unwrap();
    let token = serde_json::from_str::<Value>(&data).unwrap()["message"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        c.accept_message(&token).unwrap(),
        ChannelMessage::RelayRevoked {
            grant_id: grant.grant_id.clone(),
            relay_device_id: Some("relay-1".into())
        }
    );
    // Another instance can't revoke it.
    let other = known(&fake, "rack-2");
    let e = client(&fake, &other)
        .revoke_relay_grant(&grant.grant_id)
        .await
        .unwrap_err();
    assert_eq!((e.status, e.code.as_str()), (Some(403), "invalid_request"));
}

/// The same run over a real WebSocket: a minimal Pusher server on loopback
/// that passes on what the fake sends the channel.
#[tokio::test]
async fn the_channel_works_over_a_real_websocket() {
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::tungstenite::Message;

    let fake = FakeMeros::new();
    let device = known(&fake, "rack-1");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    fake.state().channel_url = Some(format!(
        "ws://127.0.0.1:{port}/app/fake-key?protocol=7&client=meros-client&version=1"
    ));
    let server_fake = fake.clone();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let socket_id = "4242.17";
        ws.send(Message::text(
            json!({"event": "pusher:connection_established",
                   "data": json!({"socket_id": socket_id, "activity_timeout": 1}).to_string()})
            .to_string(),
        ))
        .await
        .unwrap();
        loop {
            tokio::select! {
                frame = ws.next() => {
                    let Some(Ok(Message::Text(t))) = frame else { return };
                    let v: Value = serde_json::from_str(&t).unwrap();
                    match v["event"].as_str().unwrap() {
                        "pusher:subscribe" => {
                            let channel = v["data"]["channel"].as_str().unwrap().to_string();
                            assert_eq!(
                                v["data"]["auth"].as_str().unwrap(),
                                meros_client::fake::channel_signature(socket_id, &channel)
                            );
                            server_fake.state().channel_subscribed.insert(channel.clone());
                            ws.send(Message::text(json!({"event": "pusher_internal:subscription_succeeded",
                                "channel": channel, "data": "{}"}).to_string())).await.unwrap();
                        }
                        "pusher:ping" => {
                            ws.send(Message::text(json!({"event": "pusher:pong", "data": "{}"}).to_string())).await.unwrap();
                        }
                        _ => {}
                    }
                }
                _ = tokio::time::sleep(Duration::from_millis(20)) => {
                    let out: Vec<_> = std::mem::take(&mut server_fake.state().channel_outbox);
                    for (c, event, data) in out {
                        ws.send(Message::text(json!({"event": event, "channel": c, "data": data}).to_string())).await.unwrap();
                    }
                }
            }
        }
    });

    let (tx, mut rx) = unbounded_channel();
    let channel = InstanceChannel::new(client(&fake, &device), Arc::new(WsConnector::new()))
        .with_options(quick());
    tokio::spawn(async move { channel.run(None, tx).await });
    assert!(matches!(
        next(&mut rx).await,
        ChannelUpdate::Connected { .. }
    ));
    assert!(matches!(
        next(&mut rx).await,
        ChannelUpdate::Members {
            via: Via::CatchUp,
            ..
        }
    ));
    subscribed(&fake, "rack-1").await;
    // Quiet for over the 1 s activity timeout: it pings and stays up.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    fake.state()
        .instance_members
        .push(member("u9", Some("viewer")));
    assert!(fake.push_members(PRODUCT, "rack-1", "members.updated"));
    match next(&mut rx).await {
        ChannelUpdate::Members { answer, via } => {
            assert_eq!(via, Via::MembersUpdated);
            assert!(answer.members.member("u9").is_some());
        }
        u => panic!("{u:?}"),
    }
}
