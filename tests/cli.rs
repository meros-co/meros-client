mod common;

use std::sync::Arc;

use common::*;
use meros_client::cli::{self, Outcome, exit};
use meros_client::fake::{
    ENTITLEMENT_KID, FakeMeros, PERSONAL, SERVER_KID, entitlement_keys, server_keys,
};
use meros_client::{BoxFuture, Error, HttpRequest, HttpResponse, Transport};
use serde_json::{Value, json};

/// A state directory and a fake service, called the way the binary calls.
struct Env {
    fake: Arc<FakeMeros>,
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Env {
        Env {
            fake: FakeMeros::new(),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn base(&self) -> Value {
        json!({
            "state_dir": self.dir.path().join("state").to_str().unwrap(),
            "issuer": ISSUER,
            "product": "example-app",
            "app_name": "Example",
            "app_version": "1.2.3",
            "client_id": "client-1",
            "scopes": ["openid", "offline_access", "licenses:activate"],
            "keys": {
                SERVER_KID: server_keys()[0].1,
                ENTITLEMENT_KID: entitlement_keys()[0].1,
            },
        })
    }

    async fn run(&self, command: &str, extra: Value) -> Outcome {
        let mut input = self.base();
        for (k, v) in extra.as_object().cloned().unwrap_or_default() {
            input[k] = v;
        }
        cli::run(command, input, self.fake.clone()).await
    }

    async fn ok(&self, command: &str, extra: Value) -> Value {
        let o = self.run(command, extra).await;
        assert_eq!(o.exit, exit::OK, "{command}: {}", o.output);
        assert_eq!(o.output["ok"], true);
        o.output
    }

    async fn refused(&self, command: &str, extra: Value) -> (i32, String) {
        let o = self.run(command, extra).await;
        assert_eq!(o.output["ok"], false, "{command}: {}", o.output);
        (
            o.exit,
            o.output["error"]["code"].as_str().unwrap().to_string(),
        )
    }

    /// Signs in through the device grant, approving on the fake.
    async fn sign_in(&self) {
        let start = self.ok("signin.start", json!({})).await;
        self.fake
            .approve_device(start["user_code"].as_str().unwrap());
        let done = self.ok("signin.poll", json!({})).await;
        assert_eq!(done["status"], "signed_in");
    }

    fn state_file(&self, name: &str) -> std::path::PathBuf {
        self.dir.path().join("state").join(name)
    }
}

#[tokio::test]
async fn the_device_key_is_made_once_kept_and_private() {
    let env = Env::new();
    let first = env.ok("device.identity", json!({})).await;
    let again = env.ok("device.identity", json!({})).await;
    assert_eq!(first["device_id"], again["device_id"]);
    assert_eq!(first["pubkey"], again["pubkey"]);
    assert_eq!(first["pubkey"].as_str().unwrap().len(), 43);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode =
            |p: std::path::PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(env.state_file("device.json")), 0o600);
        assert_eq!(mode(env.dir.path().join("state")), 0o700);
    }
}

#[tokio::test]
async fn a_server_key_activates_renews_reports_and_releases() {
    let env = Env::new();
    env.fake
        .state()
        .server_keys
        .insert("SRV-1".into(), PERSONAL.into());
    let me = env.ok("device.identity", json!({})).await;
    let a = env
        .ok(
            "server.activate",
            json!({"license_key": "SRV-1", "device_name": "Rack 2"}),
        )
        .await;
    assert_eq!(a["licence"]["licence"], "perpetual");
    assert_eq!(a["licence"]["device_id"], me["device_id"]);
    assert_eq!(a["licence"]["account_id"], PERSONAL);
    let activate = &env.fake.requests_to("/v1/device/activate")[0];
    assert_eq!(activate.json_body().unwrap()["device"]["name"], "Rack 2");

    let s = env
        .ok("server.status", json!({"build_date": "2027-01-01"}))
        .await;
    assert_eq!(
        (s["active"].clone(), s["covers_build"].clone()),
        (json!(true), json!(true))
    );
    let s = env
        .ok("server.status", json!({"build_date": "2099-01-01"}))
        .await;
    assert_eq!(s["covers_build"], false);

    let r = env
        .ok("server.renew", json!({"device_info": {"uptime": 5}}))
        .await;
    assert_eq!(r["result"], "renewed");
    assert_eq!(r["licence"]["product"], "example-app");

    // The statement verifies on its own too.
    let statement = std::fs::read_to_string(env.state_file("server.json")).unwrap();
    let statement: Value = serde_json::from_str(&statement).unwrap();
    let v = env
        .ok("server.verify", json!({"statement": statement["licence"]}))
        .await;
    assert_eq!(v["licence"]["device_id"], me["device_id"]);
    let tampered = statement["licence"].as_str().unwrap().replacen('e', "f", 1);
    assert_eq!(
        env.refused("server.verify", json!({"statement": tampered}))
            .await,
        (exit::LOCAL, "verify_failed".into())
    );

    env.ok("server.release", json!({})).await;
    assert_eq!(env.ok("server.status", json!({})).await["active"], false);
}

#[tokio::test]
async fn a_revoked_key_deactivates_at_renewal_and_a_suspended_one_keeps_running() {
    let env = Env::new();
    {
        let mut st = env.fake.state();
        st.server_keys.insert("SRV-1".into(), PERSONAL.into());
    }
    env.ok("server.activate", json!({"license_key": "SRV-1"}))
        .await;
    env.fake.state().suspended_keys.insert("SRV-1".into());
    let r = env.ok("server.renew", json!({})).await;
    assert_eq!(r["result"], "suspended");
    assert_eq!(r["error"]["code"], "license_key_disabled");
    assert_eq!(env.ok("server.status", json!({})).await["active"], true);

    env.fake.state().revoked_keys.insert("SRV-1".into());
    let r = env.ok("server.renew", json!({})).await;
    assert_eq!(r["result"], "revoked");
    assert_eq!(env.ok("server.status", json!({})).await["active"], false);
}

#[tokio::test]
async fn a_meros_login_through_the_device_grant_activates_and_keeps_its_session() {
    let env = Env::new();
    env.fake
        .state()
        .server_keys
        .insert("SRV-9".into(), PERSONAL.into());
    assert_eq!(
        env.refused("server.activate_login", json!({})).await,
        (exit::LOCAL, "no_sign_in".into())
    );

    let start = env.ok("signin.start", json!({})).await;
    assert_eq!(start["verification_uri"], format!("{ISSUER}/link"));
    assert_eq!(start["interval"], 5);
    let pending = env.ok("signin.poll", json!({})).await;
    assert_eq!(pending["status"], "pending");
    // Polling again at once is too soon: the interval goes up and is kept.
    let slower = env.ok("signin.poll", json!({})).await;
    assert_eq!(slower["interval"], 10);
    env.fake.state().clock += 10;
    env.fake
        .approve_device(start["user_code"].as_str().unwrap());
    let done = env.ok("signin.poll", json!({})).await;
    assert_eq!(done["status"], "signed_in");
    assert_eq!(done["user"]["id"], "u1");
    let status = env.ok("signin.status", json!({})).await;
    assert_eq!(status["signed_in"], true);

    let a = env.ok("server.activate_login", json!({})).await;
    assert_eq!(a["licence"]["license_id"], "lic-SRV-9");

    // Each call reuses the stored access token instead of rotating the
    // refresh token.
    let tokens = env.fake.requests_to("/oauth/token").len();
    let t1 = env.ok("signin.token", json!({})).await;
    let t2 = env.ok("signin.token", json!({})).await;
    assert_eq!(t1["access_token"], t2["access_token"]);
    assert_eq!(env.fake.requests_to("/oauth/token").len(), tokens);
    let t3 = env.ok("signin.token", json!({"force": true})).await;
    assert_ne!(t3["access_token"], t1["access_token"]);

    env.ok("signin.signout", json!({})).await;
    assert_eq!(env.ok("signin.status", json!({})).await["signed_in"], false);
}

#[tokio::test]
async fn a_declined_or_expired_sign_in_is_refused_and_forgotten() {
    let env = Env::new();
    let start = env.ok("signin.start", json!({})).await;
    env.fake.deny_device(start["user_code"].as_str().unwrap());
    assert_eq!(
        env.refused("signin.poll", json!({})).await,
        (exit::REFUSED, "access_denied".into())
    );
    assert_eq!(
        env.refused("signin.poll", json!({})).await,
        (exit::LOCAL, "no_sign_in".into())
    );
    env.ok("signin.start", json!({})).await;
    env.fake.state().clock += 600;
    assert_eq!(
        env.refused("signin.poll", json!({})).await,
        (exit::REFUSED, "expired_token".into())
    );
}

#[tokio::test]
async fn a_device_license_activates_renews_works_offline_and_releases() {
    let env = Env::new();
    {
        let mut st = env.fake.state();
        st.signed_tokens = true;
        st.license_keys.insert("KEY-1".into());
        st.features.insert("example-app.pro".into());
        // Tokens last 30 days from the fake's clock, and `license.status`
        // judges them by this machine's: keep the two together.
        st.clock = meros_client::http::unix_now();
    }
    assert_eq!(env.ok("license.status", json!({})).await["active"], false);
    let a = env
        .ok("license.activate", json!({"license_key": "KEY-1"}))
        .await;
    assert_eq!(a["entitlement"]["features"]["example-app.pro"], true);
    let s = env.ok("license.status", json!({})).await;
    assert_eq!(
        (s["active"].clone(), s["valid"].clone()),
        (json!(true), json!(true))
    );
    let r = env.ok("license.renew", json!({})).await;
    assert_eq!(r["renewed"], true);
    assert_ne!(r["token"], a["token"]);
    let url = env.ok("license.manage_url", json!({})).await;
    assert!(url["url"].as_str().unwrap().starts_with(ISSUER));
    env.ok("license.release", json!({})).await;
    assert_eq!(env.ok("license.status", json!({})).await["active"], false);

    // Offline: the blob goes to the service by other means, the token comes
    // back and is imported.
    let request = |blob: &Value| {
        base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            blob.as_str().unwrap(),
        )
        .unwrap()
    };
    // Never padded, whatever its length: three keys in a row give every one.
    let mut lengths = std::collections::BTreeSet::new();
    for key in ["KEY-1", "KEY-12", "KEY-123"] {
        let r = env
            .ok("license.offline_request", json!({"license_key": key}))
            .await;
        let body = request(&r["blob"]);
        lengths.insert(body.len() % 3);
        serde_json::from_slice::<Value>(&body).unwrap();
    }
    assert_eq!(lengths.len(), 3);
    let blob = env
        .ok("license.offline_request", json!({"license_key": "KEY-1"}))
        .await["blob"]
        .clone();
    let body = request(&blob);
    let r = env
        .fake
        .send(
            HttpRequest::new("POST", format!("{ISSUER}/v1/offline/activate"))
                .json(&serde_json::from_slice::<Value>(&body).unwrap()),
        )
        .await
        .unwrap();
    let token = r.value()["token"].as_str().unwrap().to_string();
    let imported = env
        .ok("license.offline_import", json!({"blob": token}))
        .await;
    assert_eq!(imported["token"], token);
    assert_eq!(env.ok("license.status", json!({})).await["active"], true);
    assert_eq!(
        env.refused("license.offline_import", json!({"blob": "junk"}))
            .await,
        (exit::LOCAL, "token_rejected".into())
    );
    // Without the product keys nothing can be stored.
    let no_keys = env
        .run(
            "license.activate",
            json!({"license_key": "KEY-1", "keys": null}),
        )
        .await;
    assert_eq!(no_keys.output["error"]["code"], "token_rejected");
    assert_eq!(no_keys.exit, exit::LOCAL);
}

#[tokio::test]
async fn a_signed_in_user_claims_adopts_and_lists_seats() {
    let env = Env::new();
    {
        let mut st = env.fake.state();
        st.signed_tokens = true;
        st.free_seats = 2;
    }
    env.sign_in().await;
    assert_eq!(
        env.ok("license.adopt", json!({})).await["result"],
        "not_licensed"
    );
    let c = env
        .ok("license.claim", json!({"device_name": "Desk"}))
        .await;
    assert_eq!(c["entitlement"]["account_id"], PERSONAL);
    let seats = env.ok("license.seats", json!({})).await;
    let seat = &seats["seats"][0];
    assert_eq!(seat["name"], "Desk");
    env.ok("license.release_seat", json!({"seat_id": seat["seat_id"]}))
        .await;
}

#[tokio::test]
async fn cloud_documents_profiles_files_and_entitlements() {
    let env = Env::new();
    env.fake.state().features.insert("example-app.sync".into());
    env.sign_in().await;
    let accounts = env.ok("cloud.accounts", json!({})).await;
    assert_eq!(accounts["accounts"][0]["id"], PERSONAL);
    let e = env.ok("cloud.entitlements", json!({})).await;
    assert_eq!(e["features"], json!(["example-app.sync"]));

    let doc = json!({"collection": "shows", "key": "main"});
    let put = |extra: Value| {
        let mut v = doc.clone();
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };
    let v1 = env
        .ok("cloud.docs.put", put(json!({"body": {"title": "One"}})))
        .await;
    assert_eq!(v1["version"], 1);
    let conflict = env
        .run(
            "cloud.docs.put",
            put(json!({"body": {"title": "Two"}, "base_version": 0})),
        )
        .await;
    assert_eq!(conflict.exit, exit::REFUSED);
    assert_eq!(conflict.output["error"]["code"], "version_conflict");
    assert_eq!(conflict.output["error"]["head_version"], 1);
    let got = env.ok("cloud.docs.get", doc.clone()).await;
    assert_eq!(got["body"]["title"], "One");
    let listed = env
        .ok("cloud.docs.list", json!({"collection": "shows"}))
        .await;
    assert_eq!(listed["docs"][0]["key"], "main");
    let versions = env.ok("cloud.docs.versions", doc.clone()).await;
    assert_eq!(versions["versions"][0]["version"], 1);
    env.ok("cloud.docs.delete", doc.clone()).await;

    env.ok(
        "cloud.profile.put",
        json!({"namespace": "example-app", "keys": {"theme": "dark"}}),
    )
    .await;
    let p = env
        .ok("cloud.profile.get", json!({"namespace": "example-app"}))
        .await;
    assert_eq!(p["keys"]["theme"], "dark");
    env.ok("cloud.profile.delete", json!({"namespace": "example-app"}))
        .await;

    let f = env
        .ok(
            "cloud.files.put",
            json!({"collection": "luts", "content_base64": "AQIDBA=="}),
        )
        .await;
    let sha = f["file"]["sha256"].clone();
    let listed = env
        .ok("cloud.files.list", json!({"collection": "luts"}))
        .await;
    assert_eq!(listed["files"][0]["sha256"], sha);
    let back = env
        .ok(
            "cloud.files.get",
            json!({"collection": "luts", "sha256": sha}),
        )
        .await;
    assert_eq!(back["content_base64"], "AQIDBA==");
    let out = env.dir.path().join("lut.bin");
    env.ok(
        "cloud.files.get",
        json!({"collection": "luts", "sha256": sha, "path": out.to_str().unwrap()}),
    )
    .await;
    assert_eq!(std::fs::read(&out).unwrap(), [1, 2, 3, 4]);
    env.ok(
        "cloud.files.delete",
        json!({"collection": "luts", "sha256": sha}),
    )
    .await;
}

#[tokio::test]
async fn support_tickets_as_the_device_or_the_signed_in_user() {
    let env = Env::new();
    {
        let mut st = env.fake.state();
        st.signed_tokens = true;
        st.license_keys.insert("KEY-1".into());
    }
    env.ok("license.activate", json!({"license_key": "KEY-1"}))
        .await;
    let t = env
        .ok(
            "support.create",
            json!({"subject": "Help", "message": "It broke."}),
        )
        .await;
    let id = t["ticket"]["id"].as_str().unwrap().to_string();
    assert_eq!(t["ticket"]["status"], "open");
    env.fake.support_replies(&id, "Try this.");
    let list = env.ok("support.list", json!({})).await;
    assert_eq!(list["tickets"][0]["status"], "pending");
    let thread = env.ok("support.thread", json!({"ticket_id": id})).await;
    assert_eq!(thread["messages"][1]["author"], "support");
    env.ok(
        "support.reply",
        json!({"ticket_id": id, "message": "Thanks."}),
    )
    .await;

    env.sign_in().await;
    let t = env
        .ok(
            "support.create",
            json!({"via": "account", "subject": "Account", "message": "Hello."}),
        )
        .await;
    assert_eq!(t["ticket"]["subject"], "Account");
    let list = env.ok("support.list", json!({"via": "account"})).await;
    assert_eq!(list["tickets"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn events_are_sent_and_what_isnt_delivered_waits_for_the_next_call() {
    let env = Env::new();
    env.sign_in().await;
    let sent = env
        .ok(
            "events.send",
            json!({"events": [{
                "type": "example-app.show.loaded",
                "severity": "notice",
                "subject": {"kind": "show", "id": "s1", "name": "Main"},
                "actor": {"kind": "user", "id": "u1"},
                "attrs": {"size": 3},
            }]}),
        )
        .await;
    assert_eq!(
        (sent["delivered"].clone(), sent["pending"].clone()),
        (json!(1), json!(0))
    );
    assert_eq!(
        env.fake.state().events[0]["type"],
        "example-app.show.loaded"
    );

    let queued = env
        .ok(
            "events.send",
            json!({"flush": false, "events": [{"type": "example-app.show.saved"}]}),
        )
        .await;
    assert_eq!(queued["pending"], 1);
    let flushed = env.ok("events.flush", json!({})).await;
    assert_eq!(
        (flushed["delivered"].clone(), flushed["pending"].clone()),
        (json!(1), json!(0))
    );
    let events = env.fake.state().events.clone();
    assert_eq!(events.len(), 2);
    assert_eq!(events[1]["seq"], 2);
    assert_eq!(
        events[0]["source"]["instance"],
        events[1]["source"]["instance"]
    );

    let bad = env
        .run("events.send", json!({"events": [{"severity": "info"}]}))
        .await;
    assert_eq!(bad.exit, exit::USAGE);
}

struct Offline;

impl Transport for Offline {
    fn send(&self, _request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, Error>> {
        Box::pin(async { Err(Error::new(None, "network", "No connection: test.")) })
    }
}

#[tokio::test]
async fn exit_codes_tell_usage_refusals_offline_and_local_state_apart() {
    let env = Env::new();
    let unknown = env.run("server.frobnicate", json!({})).await;
    assert_eq!(
        (unknown.exit, unknown.output["error"]["code"].clone()),
        (exit::USAGE, json!("unknown_command"))
    );
    let missing = env.run("server.activate", json!({})).await;
    assert_eq!(missing.exit, exit::USAGE);
    let no_state = cli::run("device.identity", json!({}), env.fake.clone()).await;
    assert_eq!(no_state.exit, exit::USAGE);
    let not_object = cli::run("device.identity", json!([1]), env.fake.clone()).await;
    assert_eq!(not_object.exit, exit::USAGE);
    assert_eq!(
        env.refused("server.activate", json!({"license_key": "NOPE"}))
            .await,
        (exit::REFUSED, "unknown_license_key".into())
    );
    let mut input = env.base();
    input["license_key"] = json!("SRV-1");
    let offline = cli::run("server.activate", input, Arc::new(Offline)).await;
    assert_eq!(
        (offline.exit, offline.output["error"]["code"].clone()),
        (exit::OFFLINE, json!("network"))
    );
    // A renewal that can't reach the service is not a failure: keep running.
    let mut input = env.base();
    input["license_key"] = json!("SRV-1");
    let kept = cli::run("server.renew", input, Arc::new(Offline)).await;
    assert_eq!(kept.exit, exit::OK);
    assert_eq!(kept.output["result"], "kept");
}

#[test]
fn the_binary_lists_commands_and_refuses_bad_input() {
    let bin = env!("CARGO_BIN_EXE_meros-client");
    let out = std::process::Command::new(bin)
        .arg("commands")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(exit::OK));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["commands"].as_array().unwrap().len(), cli::COMMANDS.len());

    let mut child = std::process::Command::new(bin)
        .arg("device.identity")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.take().unwrap().write_all(b"{not json").unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(exit::USAGE));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["error"]["code"], "bad_input");

    // A real call through the binary, against no service at all: the device
    // key needs no network.
    let dir = tempfile::tempdir().unwrap();
    let input = json!({"state_dir": dir.path().join("s").to_str().unwrap()});
    let path = dir.path().join("in.json");
    std::fs::write(&path, input.to_string()).unwrap();
    let out = std::process::Command::new(bin)
        .args(["device.identity", "--input", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(exit::OK));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], true);
    assert!(v["device_id"].as_str().unwrap().len() == 36);
}

#[tokio::test]
async fn status_only_reads_and_verifies_the_statement_every_time() {
    let env = Env::new();
    // Nothing there yet: inactive, and nothing created.
    assert_eq!(env.ok("server.status", json!({})).await["active"], false);
    assert!(!env.dir.path().join("state").exists());

    env.fake
        .state()
        .server_keys
        .insert("SRV-1".into(), PERSONAL.into());
    env.ok("server.activate", json!({"license_key": "SRV-1"}))
        .await;
    let files = |env: &Env| {
        let mut f: Vec<String> = std::fs::read_dir(env.dir.path().join("state"))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        f.sort();
        f
    };
    let before = files(&env);
    let s = env
        .ok("server.status", json!({"build_date": "2027-01-01"}))
        .await;
    assert_eq!(s["covers_build"], true);
    assert_eq!(files(&env), before);

    // A statement changed on disk after activation is not believed.
    let path = env.state_file("server.json");
    let mut stored: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let licence = stored["licence"].as_str().unwrap().to_string();
    let (payload, sig) = licence.split_once('.').unwrap();
    use base64::Engine;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut body: Value = serde_json::from_slice(&b64.decode(payload).unwrap()).unwrap();
    body["updates_until"] = json!("2099-12-31");
    stored["licence"] = json!(format!("{}.{sig}", b64.encode(body.to_string())));
    std::fs::write(&path, stored.to_string()).unwrap();
    let s = env
        .ok("server.status", json!({"build_date": "2050-01-01"}))
        .await;
    assert_eq!(s["active"], false);
    assert!(s.get("covers_build").is_none());
}

#[tokio::test]
async fn packs_verify_cache_by_etag_and_stand_offline() {
    let env = Env::new();
    env.fake
        .publish_pack("example-app", "regions", json!({"zones": [1, 2]}), false);
    // A public pack needs no sign-in.
    let p = env.ok("cloud.feed", json!({"pack": "regions"})).await;
    assert_eq!(
        (
            p["version"].clone(),
            p["payload"]["zones"].clone(),
            p["from_cache"].clone()
        ),
        (json!(1), json!([1, 2]), json!(false))
    );
    // The same version again is a 304, answered from the cache.
    let again = env.ok("cloud.feed", json!({"pack": "regions"})).await;
    assert_eq!(again["from_cache"], true);
    assert_eq!(
        env.fake.requests_to("/v1/feeds/example-app/regions")[1].header_value("If-None-Match"),
        Some("\"v1\"")
    );
    env.fake
        .publish_pack("example-app", "regions", json!({"zones": [3]}), false);
    let newer = env.ok("cloud.feed", json!({"pack": "regions"})).await;
    assert_eq!(
        (newer["version"].clone(), newer["from_cache"].clone()),
        (json!(2), json!(false))
    );
    let old = env
        .ok("cloud.feed", json!({"pack": "regions", "version": 1}))
        .await;
    assert_eq!(old["payload"]["zones"], json!([1, 2]));
    let versions = env
        .ok("cloud.feed_versions", json!({"pack": "regions"}))
        .await;
    assert_eq!(versions["versions"].as_array().unwrap().len(), 2);

    // Offline, the cached pack stands; it is still verified.
    let mut input = env.base();
    input["pack"] = json!("regions");
    let offline = cli::run("cloud.feed", input.clone(), Arc::new(Offline)).await;
    assert_eq!(offline.exit, exit::OK);
    assert_eq!(offline.output["from_cache"], true);
    assert_eq!(offline.output["version"], 2);
    input["keys"] = json!({ENTITLEMENT_KID: server_keys()[0].1});
    let wrong_key = cli::run("cloud.feed", input, Arc::new(Offline)).await;
    assert_eq!(wrong_key.exit, exit::LOCAL);
    assert_eq!(wrong_key.output["error"]["code"], "verify_failed");

    // An entitled pack needs a session and the entitlement.
    env.fake
        .publish_pack("example-app", "history", json!({"n": 1}), true);
    let (code, err) = env.refused("cloud.feed", json!({"pack": "history"})).await;
    assert_eq!((code, err.as_str()), (exit::REFUSED, "http_401"));
    env.sign_in().await;
    assert_eq!(
        env.refused("cloud.feed", json!({"pack": "history"})).await,
        (exit::REFUSED, "not_entitled".into())
    );
    env.fake
        .state()
        .features
        .insert("example-app.history".into());
    assert_eq!(
        env.ok("cloud.feed", json!({"pack": "history"})).await["payload"]["n"],
        1
    );
}

/// Answers every pack request with `instead`, genuinely signed.
struct Swapped {
    fake: Arc<FakeMeros>,
    instead: &'static str,
}

impl Transport for Swapped {
    fn send(&self, mut r: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, Error>> {
        r.url = r.url.replace("/feeds/example-app/regions", self.instead);
        self.fake.send(r)
    }
}

#[tokio::test]
async fn a_pack_signed_for_something_else_is_refused_and_not_cached() {
    let env = Env::new();
    env.fake
        .publish_pack("other-app", "regions", json!({"n": 1}), false);
    env.fake
        .publish_pack("example-app", "history", json!({"n": 2}), false);
    let mut input = env.base();
    input["pack"] = json!("regions");
    for instead in ["/feeds/other-app/regions", "/feeds/example-app/history"] {
        let swapped = Arc::new(Swapped {
            fake: env.fake.clone(),
            instead,
        });
        let out = cli::run("cloud.feed", input.clone(), swapped).await;
        assert_eq!(out.exit, exit::LOCAL, "{instead}");
        assert_eq!(out.output["error"]["code"], "verify_failed", "{instead}");
        assert_eq!(
            env.refused("cloud.feed", json!({"pack": "regions", "cache_only": true}))
                .await,
            (exit::LOCAL, "not_cached".into())
        );
    }
}

#[tokio::test]
async fn entitlements_fall_back_to_the_last_answer_offline() {
    let env = Env::new();
    env.fake.state().features.insert("example-app.sync".into());
    env.sign_in().await;
    let live = env.ok("cloud.entitlements", json!({})).await;
    assert_eq!(live["cached"], false);
    let offline = cli::run("cloud.entitlements", env.base(), Arc::new(Offline)).await;
    assert_eq!(offline.exit, exit::OK, "{}", offline.output);
    assert_eq!(offline.output["cached"], true);
    assert_eq!(offline.output["features"], json!(["example-app.sync"]));
    assert_eq!(offline.output["fetched_at"], live["fetched_at"]);
    // Signing out forgets it.
    env.ok("signin.signout", json!({})).await;
    env.sign_in().await;
    let gone = cli::run("cloud.entitlements", env.base(), Arc::new(Offline)).await;
    assert_eq!(gone.exit, exit::OFFLINE);
}

#[tokio::test]
async fn inventory_and_login_tokens_for_connected_services() {
    let env = Env::new();
    env.fake
        .state()
        .features
        .insert("example-app.inventory".into());
    env.sign_in().await;
    let put = env
        .ok(
            "cloud.inventory.put",
            json!({"devices": [{"id": "d1", "model": "X"}, {"id": "d2"}]}),
        )
        .await;
    assert_eq!(put["count"], 2);
    let got = env.ok("cloud.inventory.get", json!({})).await;
    assert_eq!(got["devices"][1]["id"], "d2");
    let bad = env
        .run(
            "cloud.inventory.put",
            json!({"devices": [{"model": "no id"}]}),
        )
        .await;
    assert_eq!(bad.output["error"]["code"], "invalid_inventory");

    let t = env
        .ok(
            "signin.login_token",
            json!({"audience": "service-a", "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}),
        )
        .await;
    assert_eq!(t["expires_in"], 120);
    assert!(t["login_token"].as_str().unwrap().starts_with("lt"));
    let mint = &env.fake.requests_to("/oauth/sso/ticket")[0];
    assert_eq!(mint.json_body().unwrap()["code_challenge_method"], "S256");
    assert_eq!(
        env.refused("signin.login_token", json!({"audience": "elsewhere"}))
            .await,
        (exit::REFUSED, "invalid_target".into())
    );
}

#[tokio::test]
async fn several_identities_each_keep_their_own_session() {
    let env = Env::new();
    // The console's own session, and an operator's under another client.
    env.sign_in().await;
    let op = json!({"session": "op-7", "client_id": "people-client", "scopes": ["openid", "profile", "email", "offline_access", "profiles:read", "profiles:write"]});
    let with = |extra: Value| {
        let mut v = op.clone();
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };
    let start = env.ok("signin.start", op.clone()).await;
    let poll = &env.fake.requests_to("/oauth/device/code")[1];
    let fields: std::collections::HashMap<_, _> = poll.form_fields().into_iter().collect();
    assert_eq!(fields["client_id"], "people-client");
    // A second pending grant can be cancelled on its own.
    env.ok("signin.start", json!({"session": "op-8"})).await;
    env.ok("signin.cancel", json!({"session": "op-8"})).await;
    assert_eq!(
        env.refused("signin.poll", json!({"session": "op-8"})).await,
        (exit::LOCAL, "no_sign_in".into())
    );

    env.fake
        .approve_device(start["user_code"].as_str().unwrap());
    let done = env.ok("signin.poll", op.clone()).await;
    assert_eq!(
        (done["user"]["id"].clone(), done["user"]["email"].clone()),
        (json!("u1"), json!("pat@example.com"))
    );
    assert_eq!(done["user"]["email_verified"], true);
    let list = env.ok("signin.list", json!({})).await;
    let handles: Vec<&str> = list["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["session"].as_str().unwrap())
        .collect();
    assert_eq!(handles, ["default", "op-7"]);

    // The profile is read and written as that identity.
    env.ok(
        "cloud.profile.put",
        with(json!({"namespace": "example-app", "keys": {"theme": "dark"}})),
    )
    .await;
    let p = env
        .ok(
            "cloud.profile.get",
            with(json!({"namespace": "example-app"})),
        )
        .await;
    assert_eq!(p["keys"]["theme"], "dark");
    // Refreshing as the operator uses the operator's client.
    env.ok("signin.token", with(json!({"force": true}))).await;
    let refresh = env.fake.requests_to("/oauth/token");
    let fields: std::collections::HashMap<_, _> =
        refresh.last().unwrap().form_fields().into_iter().collect();
    assert_eq!(fields["client_id"], "people-client");

    // Revoking one identity leaves the other, and revokes with its client.
    env.ok("signin.signout", op.clone()).await;
    let revoke = env.fake.requests_to("/oauth/revoke");
    let fields: std::collections::HashMap<_, _> =
        revoke.last().unwrap().form_fields().into_iter().collect();
    assert_eq!(fields["client_id"], "people-client");
    assert_eq!(env.ok("signin.status", op).await["signed_in"], false);
    assert_eq!(env.ok("signin.status", json!({})).await["signed_in"], true);
}

#[tokio::test]
async fn a_login_token_from_elsewhere_signs_in_and_replaces_a_previous_user() {
    let env = Env::new();
    env.sign_in().await; // the console, which mints
    let cu = json!({"session": "cloud-user", "client_id": "service-a-client"});
    let redeem = |begin: &Value, token: &Value| {
        let mut v = cu.clone();
        v["request_id"] = begin["request_id"].clone();
        v["login_token"] = token["login_token"].clone();
        v
    };
    let mint = |begin: &Value, nonce: &str| json!({"audience": "service-a", "code_challenge": begin["code_challenge"], "nonce": nonce});

    let begin = env.ok("signin.redeem.begin", cu.clone()).await;
    assert_eq!(begin["code_challenge_method"], "S256");
    let token = env
        .ok(
            "signin.login_token",
            mint(&begin, begin["nonce"].as_str().unwrap()),
        )
        .await;
    let done = env
        .ok("signin.redeem.complete", redeem(&begin, &token))
        .await;
    assert_eq!(
        (
            done["user"]["id"].clone(),
            done["replaced_previous"].clone()
        ),
        (json!("u1"), json!(false))
    );
    let grant = env.fake.requests_to("/oauth/token");
    let fields: std::collections::HashMap<_, _> =
        grant.last().unwrap().form_fields().into_iter().collect();
    assert_eq!(
        fields["grant_type"],
        "urn:meros:params:oauth:grant-type:sso-ticket"
    );
    assert!(fields["code_verifier"].len() >= 43);
    // A login token works once.
    assert_eq!(
        env.refused("signin.redeem.complete", redeem(&begin, &token))
            .await,
        (exit::LOCAL, "unknown_request".into())
    );
    // The refresh token rotates like any other session's.
    let mut force = cu.clone();
    force["force"] = json!(true);
    env.ok("signin.token", force).await;

    // A different user signing in here replaces the first, who is revoked.
    env.fake.state().sso_sub = "u2".into();
    let begin = env.ok("signin.redeem.begin", cu.clone()).await;
    let token = env
        .ok(
            "signin.login_token",
            mint(&begin, begin["nonce"].as_str().unwrap()),
        )
        .await;
    let revokes = env.fake.requests_to("/oauth/revoke").len();
    let done = env
        .ok("signin.redeem.complete", redeem(&begin, &token))
        .await;
    assert_eq!(
        (
            done["user"]["id"].clone(),
            done["replaced_previous"].clone()
        ),
        (json!("u2"), json!(true))
    );
    assert_eq!(env.fake.requests_to("/oauth/revoke").len(), revokes + 1);

    // An id_token for another sign-in (wrong nonce) is refused and revoked.
    let begin = env.ok("signin.redeem.begin", cu.clone()).await;
    let token = env
        .ok("signin.login_token", mint(&begin, "someone-elses-nonce"))
        .await;
    let revokes = env.fake.requests_to("/oauth/revoke").len();
    assert_eq!(
        env.refused("signin.redeem.complete", redeem(&begin, &token))
            .await,
        (exit::REFUSED, "invalid_response".into())
    );
    assert_eq!(env.fake.requests_to("/oauth/revoke").len(), revokes + 1);
    // The previous user stays signed in.
    let status = env.ok("signin.status", cu).await;
    assert_eq!(status["user"]["id"], "u2");
}

#[tokio::test]
async fn a_key_file_seals_every_secret_and_is_required_to_read_them() {
    let env = Env::new();
    let key_file = env.dir.path().join("secret.key");
    let sealed = json!({"key_file": key_file.to_str().unwrap()});
    let first = env.ok("device.identity", sealed.clone()).await;
    let start = env.ok("signin.start", sealed.clone()).await;
    env.fake
        .approve_device(start["user_code"].as_str().unwrap());
    env.ok("signin.poll", sealed.clone()).await;
    // Nothing secret is readable on disk.
    let device = std::fs::read_to_string(env.state_file("device.json")).unwrap();
    assert!(device.contains("\"sealed\"") && !device.contains("seed"));
    let session = std::fs::read_to_string(env.state_file("sessions/default.json")).unwrap();
    assert!(!session.contains("refresh_token") && session.contains("\"sealed\""));
    // With the key, everything works across calls.
    assert_eq!(
        env.ok("device.identity", sealed.clone()).await["device_id"],
        first["device_id"]
    );
    assert_eq!(
        env.ok("signin.status", sealed.clone()).await["signed_in"],
        true
    );
    // Without it the files are refused, never replaced.
    let (code, err) = env.refused("device.identity", json!({})).await;
    assert_eq!((code, err.as_str()), (exit::LOCAL, "state_error"));
    assert_eq!(
        env.ok("device.identity", sealed).await["device_id"],
        first["device_id"]
    );
    // A key kept inside the state directory protects nothing.
    let inside = env.state_file("key");
    let o = env
        .run(
            "device.identity",
            json!({"key_file": inside.to_str().unwrap()}),
        )
        .await;
    assert_eq!(o.exit, exit::USAGE);
}

#[tokio::test]
async fn read_only_commands_answer_before_the_key_file_exists() {
    let env = Env::new();
    let key_file = env.dir.path().join("secret.key");
    let sealed = json!({"key_file": key_file.to_str().unwrap()});
    assert_eq!(
        env.ok("signin.status", sealed.clone()).await["signed_in"],
        false
    );
    let list = env.ok("signin.list", sealed).await;
    assert_eq!(list["sessions"].as_array().map(Vec::len), Some(0));
    assert!(!key_file.exists());
}

#[tokio::test]
async fn entitlements_report_held_features_through_a_thirty_day_grace() {
    let env = Env::new();
    env.fake.state().features.insert("example-app.sync".into());
    env.sign_in().await;
    let day = 86_400;
    let at = |secs_ago: i64| {
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            - secs_ago;
        // RFC 3339 from unix seconds, UTC.
        let days = t.div_euclid(day);
        let (z, secs) = (days + 719_468, t.rem_euclid(day));
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        format!(
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
            secs / 3600,
            secs % 3600 / 60,
            secs % 60
        )
    };
    let e = env.ok("cloud.entitlements", json!({})).await;
    assert_eq!(e["held"], json!(["example-app.sync"]));
    assert_eq!(
        (e["in_grace"].clone(), e["lapsed"].clone()),
        (json!(false), json!(false))
    );
    assert_eq!(e["account_id"], PERSONAL);

    env.fake.state().entitlement_expires_at = Some(at(10 * day));
    let e = env.ok("cloud.entitlements", json!({})).await;
    assert_eq!(
        (e["in_grace"].clone(), e["held"].clone()),
        (json!(true), json!(["example-app.sync"]))
    );

    env.fake.state().entitlement_expires_at = Some(at(40 * day));
    let e = env.ok("cloud.entitlements", json!({})).await;
    assert_eq!(e["lapsed"], true);
    // Held is the honest answer; the features the service listed stay
    // visible beside it.
    assert_eq!(e["held"], json!([]));
    assert_eq!(e["features"], json!(["example-app.sync"]));
}

#[tokio::test]
async fn an_identical_copy_is_already_current_and_nothing_is_written() {
    let env = Env::new();
    env.sign_in().await;
    let doc = |body: Value, base: i64| json!({"collection": "shows", "key": "main", "body": body, "base_version": base});
    let first = env
        .ok("cloud.docs.put", doc(json!({"b": 1, "a": [2, 1]}), 0))
        .await;
    // The same content in another key order is the same document.
    let same = env
        .ok("cloud.docs.put", doc(json!({"a": [2, 1], "b": 1}), 0))
        .await;
    assert_eq!(
        (same["unchanged"].clone(), same["version"].clone()),
        (json!(true), json!(1))
    );
    assert_eq!(same["content_hash"], first["content_hash"]);
    let got = env
        .ok(
            "cloud.docs.get",
            json!({"collection": "shows", "key": "main"}),
        )
        .await;
    assert_eq!(got["content_hash"], first["content_hash"]);
    // Different content is a real conflict, with the head's hash to compare.
    let o = env
        .run("cloud.docs.put", doc(json!({"a": [1, 2], "b": 1}), 0))
        .await;
    assert_eq!(o.output["error"]["code"], "version_conflict");
    assert_eq!(o.output["error"]["head_version"], 1);
    assert_eq!(
        o.output["error"]["head_content_hash"],
        first["content_hash"]
    );
    assert_eq!(
        meros_client::content_hash(&json!({"b": 1, "a": [2, 1]})),
        first["content_hash"].as_str().unwrap()
    );
}

#[tokio::test]
async fn events_keep_to_the_envelope_size_limits() {
    let env = Env::new();
    env.sign_in().await;
    let attrs: serde_json::Map<String, Value> = (0..40)
        .map(|i| (format!("k{i:02}"), json!("x".repeat(1000))))
        .collect();
    env.ok(
        "events.send",
        json!({"events": [
            {"type": "example-app.big.attrs", "attrs": attrs},
            {"type": "example-app.too.big", "trace": "t".repeat(70 * 1024)},
        ]}),
    )
    .await;
    let events = env.fake.state().events.clone();
    let big = events
        .iter()
        .find(|e| e["type"] == "example-app.big.attrs")
        .unwrap();
    let kept = big["attrs"].as_object().unwrap();
    assert!(serde_json::to_vec(kept).unwrap().len() <= 16 * 1024);
    assert!(kept.contains_key("k00") && kept.len() < 40);
    // The oversized event was dropped, and the loss reported.
    assert!(!events.iter().any(|e| e["type"] == "example-app.too.big"));
    env.ok("events.flush", json!({})).await;
    let events = env.fake.state().events.clone();
    let lost = events
        .iter()
        .find(|e| e["type"] == "example-app.events.dropped")
        .unwrap();
    assert_eq!(lost["attrs"]["count"], 1);
}

#[tokio::test]
async fn nothing_reaches_a_service_without_an_issuer_given() {
    // There is no built-in host: without `issuer`, service commands refuse
    // before sending anything, so nothing can default to production.
    let env = Env::new();
    let mut input = env.base();
    input.as_object_mut().unwrap().remove("issuer");
    for command in [
        "signin.start",
        "server.activate",
        "cloud.feed",
        "events.flush",
    ] {
        let mut i = input.clone();
        i["license_key"] = json!("K");
        i["pack"] = json!("p");
        let o = cli::run(command, i, env.fake.clone()).await;
        assert_eq!(o.exit, exit::USAGE, "{command}: {}", o.output);
    }
    assert!(env.fake.state().requests.is_empty());
    for file in ["src/cli.rs", "src/bin/meros-client.rs"] {
        let text = std::fs::read_to_string(file).unwrap();
        assert!(!text.contains("meros.co"), "{file} names a Meros host");
    }
}

#[tokio::test]
async fn a_two_factor_step_up_signs_the_same_session_in_again() {
    let env = Env::new();
    env.sign_in().await;
    let first = env.ok("signin.token", json!({})).await;
    let mfa = json!({"acr_values": "urn:meros:acr:mfa"});
    let start = env.ok("signin.start", mfa.clone()).await;
    let request = &env.fake.requests_to("/oauth/device/code")[1];
    let fields: std::collections::HashMap<_, _> = request.form_fields().into_iter().collect();
    assert_eq!(fields["acr_values"], "urn:meros:acr:mfa");
    assert_eq!(
        env.fake
            .state()
            .device_sign_ins
            .values()
            .last()
            .map(|d| d.acr_values.clone()),
        Some(Some("urn:meros:acr:mfa".to_string()))
    );
    // Without acr_values nothing extra is sent.
    let plain = &env.fake.requests_to("/oauth/device/code")[0];
    assert!(!plain.form_fields().iter().any(|(k, _)| k == "acr_values"));

    env.fake
        .approve_device(start["user_code"].as_str().unwrap());
    let done = env.ok("signin.poll", json!({})).await;
    assert_eq!(
        (done["user"]["id"].clone(), done["acr_values"].clone()),
        (json!("u1"), json!("urn:meros:acr:mfa"))
    );
    // Same session, new tokens.
    let list = env.ok("signin.list", json!({})).await;
    assert_eq!(list["sessions"].as_array().unwrap().len(), 1);
    let after = env.ok("signin.token", json!({})).await;
    assert_ne!(after["access_token"], first["access_token"]);
}

#[tokio::test]
async fn clearing_events_drops_what_waits_without_sending_it() {
    let env = Env::new();
    env.sign_in().await;
    let queued = env
        .ok(
            "events.send",
            json!({"flush": false, "events": [{"type": "example-app.a.b"}, {"type": "example-app.c.d"}]}),
        )
        .await;
    assert_eq!(queued["pending"], 2);
    let cleared = env.ok("events.clear", json!({})).await;
    assert_eq!(cleared["cleared"], 2);
    let flushed = env.ok("events.flush", json!({})).await;
    assert_eq!(
        (flushed["delivered"].clone(), flushed["pending"].clone()),
        (json!(0), json!(0))
    );
    assert!(env.fake.state().events.is_empty());
    assert!(env.fake.requests_to("/v1/events").is_empty());
    // Clearing needs no service and nothing waiting.
    let mut input = env.base();
    input.as_object_mut().unwrap().remove("issuer");
    let o = cli::run("events.clear", input, env.fake.clone()).await;
    assert_eq!((o.exit, o.output["cleared"].clone()), (exit::OK, json!(0)));
}

#[tokio::test]
async fn a_cache_only_feed_read_never_touches_the_network() {
    let env = Env::new();
    let read = json!({"pack": "regions", "cache_only": true});
    // Nothing cached yet: exit 4, and no request was made.
    assert_eq!(
        env.refused("cloud.feed", read.clone()).await,
        (exit::LOCAL, "not_cached".into())
    );
    assert!(env.fake.state().requests.is_empty());
    env.fake
        .publish_pack("example-app", "regions", json!({"zones": [5]}), false);
    env.ok("cloud.feed", json!({"pack": "regions"})).await;
    let asked = env.fake.state().requests.len();
    // Offline transport and no issuer: the cache answers, verified.
    let mut input = env.base();
    input.as_object_mut().unwrap().remove("issuer");
    input["pack"] = json!("regions");
    input["cache_only"] = json!(true);
    let o = cli::run("cloud.feed", input.clone(), Arc::new(Offline)).await;
    assert_eq!(o.exit, exit::OK, "{}", o.output);
    assert_eq!(
        (
            o.output["payload"]["zones"].clone(),
            o.output["from_cache"].clone()
        ),
        (json!([5]), json!(true))
    );
    assert_eq!(env.fake.state().requests.len(), asked);
    input["keys"] = json!({ENTITLEMENT_KID: server_keys()[0].1});
    let o = cli::run("cloud.feed", input, Arc::new(Offline)).await;
    assert_eq!(o.output["error"]["code"], "verify_failed");
}

#[tokio::test]
async fn an_event_keeps_the_time_it_happened() {
    let env = Env::new();
    env.sign_in().await;
    env.ok(
        "events.send",
        json!({"events": [{"type": "example-app.mic.dropped", "occurred_at": "2026-10-30T19:42:07.125Z"}]}),
    )
    .await;
    assert_eq!(
        env.fake.state().events[0]["occurred_at"],
        "2026-10-30T19:42:07.125Z"
    );
    let bad = env
        .run(
            "events.send",
            json!({"events": [{"type": "example-app.x.y", "occurred_at": "yesterday"}]}),
        )
        .await;
    assert_eq!(bad.exit, exit::USAGE);
}

#[tokio::test]
async fn sign_out_says_whether_the_service_revoked_the_session() {
    let env = Env::new();
    env.sign_in().await;
    let out = env.ok("signin.signout", json!({})).await;
    assert_eq!(out["revoked"], true);
    // Offline the session is still forgotten, but not revoked.
    env.sign_in().await;
    let o = cli::run("signin.signout", env.base(), Arc::new(Offline)).await;
    assert_eq!(
        (o.exit, o.output["revoked"].clone()),
        (exit::OK, json!(false))
    );
    assert_eq!(env.ok("signin.status", json!({})).await["signed_in"], false);
    // Nothing to revoke.
    assert_eq!(env.ok("signin.signout", json!({})).await["revoked"], false);
}

#[tokio::test]
async fn a_document_conflict_says_when_the_other_copy_was_saved() {
    let env = Env::new();
    env.sign_in().await;
    let doc =
        |body: Value| json!({"collection": "shows", "key": "k", "body": body, "base_version": 0});
    env.ok("cloud.docs.put", doc(json!({"a": 1}))).await;
    let o = env.run("cloud.docs.put", doc(json!({"a": 2}))).await;
    assert_eq!(o.output["error"]["code"], "version_conflict");
    assert!(
        o.output["error"]["head_updated_at"]
            .as_str()
            .is_some_and(|t| t.starts_with("2026-"))
    );
}

#[tokio::test]
async fn relayed_events_go_on_unchanged_and_a_resend_is_a_duplicate() {
    let env = Env::new();
    env.sign_in().await;
    let envelope = json!({
        "envelope": 1,
        "id": "01JBX6YQ3Z8N4E2R7T5W9K0M1P",
        "occurred_at": "2026-10-30T20:01:02.003Z",
        "seq": 41,
        "source": {"product": "other-app", "version": "3.1.0", "instance": "abcd1234ef567890"},
        "type": "other-app.channel.muted",
        "severity": "notice",
        "attrs": {"channel": 7},
    });
    let sent = env
        .ok("events.relay", json!({"events": [envelope.clone()]}))
        .await;
    assert_eq!(sent["accepted"], 1);
    let got = env.fake.state().events[0].clone();
    assert_eq!(got, envelope);
    // The same event again: the collector already has it.
    let again = env
        .ok("events.relay", json!({"events": [envelope.clone()]}))
        .await;
    assert_eq!(
        (again["accepted"].clone(), again["duplicates"].clone()),
        (json!(0), json!(1))
    );
    // Undelivered relays wait in the outbox like any event, and clear.
    env.ok(
        "events.relay",
        json!({"flush": false, "events": [envelope]}),
    )
    .await;
    assert_eq!(env.ok("events.clear", json!({})).await["cleared"], 1);
    let bad = env
        .run("events.relay", json!({"events": [{"type": "x.y.z"}]}))
        .await;
    assert_eq!(bad.exit, exit::USAGE);
}

#[tokio::test]
async fn a_server_activation_files_support_tickets_as_the_device() {
    let env = Env::new();
    env.fake
        .state()
        .server_keys
        .insert("SRV-1".into(), PERSONAL.into());
    env.ok("server.activate", json!({"license_key": "SRV-1"}))
        .await;
    let t = env
        .ok(
            "support.create",
            json!({"subject": "Rack", "message": "Help."}),
        )
        .await;
    assert_eq!(t["ticket"]["status"], "open");
    // Device support goes to the product's device base.
    let create = env.fake.requests_to("/v1/support/tickets");
    assert!(
        create[0]
            .url
            .starts_with(&format!("{ISSUER}/app/example-app/"))
    );
}

#[test]
fn fake_mode_runs_the_real_binary_with_no_network() {
    let bin = env!("CARGO_BIN_EXE_meros-client");
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let call = |command: &str, extra: Value| -> (i32, Value) {
        let mut input = json!({
            "state_dir": state.to_str().unwrap(),
            "issuer": "fake:",
            "product": "my-product",
            "client_id": "client-1",
            "scopes": "openid offline_access",
        });
        for (k, v) in extra.as_object().unwrap() {
            input[k] = v.clone();
        }
        let path = dir.path().join("in.json");
        std::fs::write(&path, input.to_string()).unwrap();
        let out = std::process::Command::new(bin)
            .args([command, "--input", path.to_str().unwrap()])
            .output()
            .unwrap();
        (
            out.status.code().unwrap(),
            serde_json::from_slice(&out.stdout).unwrap(),
        )
    };
    let (_, keys) = call("fake.keys", json!({}));
    let all_keys: serde_json::Map<String, Value> = keys["server"]
        .as_object()
        .unwrap()
        .iter()
        .chain(keys["entitlement"].as_object().unwrap())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let keys = json!(all_keys);

    // Sign in, approving the code on the fake.
    let (code, start) = call("signin.start", json!({}));
    assert_eq!(code, exit::OK, "{start}");
    assert_eq!(start["verification_uri"], "https://fake.meros.test/link");
    call(
        "fake.approve_device",
        json!({"user_code": start["user_code"]}),
    );
    let (_, done) = call("signin.poll", json!({}));
    assert_eq!(done["status"], "signed_in");

    // Seed keys through the knobs, then license both ways.
    let (code, _) = call(
        "fake.set",
        json!({"patch": {"server_keys": {"SRV-1": "acct-personal"}, "license_keys": ["KEY-1"]}}),
    );
    assert_eq!(code, exit::OK);
    let (code, a) = call(
        "server.activate",
        json!({"license_key": "SRV-1", "keys": keys}),
    );
    assert_eq!(code, exit::OK, "{a}");
    assert_eq!(a["licence"]["product"], "my-product");
    let (code, l) = call(
        "license.activate",
        json!({"license_key": "KEY-1", "keys": keys}),
    );
    assert_eq!(code, exit::OK, "{l}");
    let (_, t) = call(
        "support.create",
        json!({"subject": "Hi", "message": "From the fake."}),
    );
    call(
        "fake.support_reply",
        json!({"ticket_id": t["ticket"]["id"], "message": "Hello."}),
    );
    let (_, list) = call("support.list", json!({}));
    assert_eq!(list["tickets"][0]["status"], "pending");

    // The fake's state is there to inspect between calls.
    let (_, st) = call("fake.state", json!({}));
    assert_eq!(st["state"]["tickets"].as_array().unwrap().len(), 1);
    let (code, bad) = call("fake.set", json!({"patch": {"no_such_knob": 1}}));
    assert_eq!(
        (code, bad["error"]["code"].clone()),
        (exit::USAGE, json!("bad_input"))
    );
    // Fake controls refuse a real issuer.
    let mut input = json!({"state_dir": state.to_str().unwrap(), "issuer": "https://example.test"});
    input["x"] = json!(1);
    let path = dir.path().join("real.json");
    std::fs::write(&path, input.to_string()).unwrap();
    let out = std::process::Command::new(bin)
        .args(["fake.state", "--input", path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(exit::USAGE));
}

// ── Sign in with Meros: browser and password ──

const SERVER_CALLBACK: &str = "https://rack.lan:8443/auth/meros/callback";

fn query_of(url: &str) -> std::collections::HashMap<String, String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .into_owned()
        .collect()
}

#[tokio::test]
async fn a_server_signs_people_in_through_the_browser_one_session_each() {
    let env = Env::new();
    let b = env
        .ok(
            "signin.browser.begin",
            json!({"redirect_uri": SERVER_CALLBACK}),
        )
        .await;
    // Pushed and signed with the instance's key.
    assert_eq!(env.fake.requests_to("/oauth/par").len(), 1);
    let url = b["authorize_url"].as_str().unwrap();
    assert!(url.contains("request_uri=") && !url.contains("code_challenge"));
    let callback = env.fake.approve(url);
    let done = env
        .ok("signin.browser.finish", json!({"callback_url": callback}))
        .await;
    assert_eq!(done["status"], "signed_in");
    assert_eq!(done["session"], "user-u1");
    assert_eq!(done["user"]["id"], "u1");
    assert_eq!(done["amr"], json!(["pwd"]));
    // The same person again lands in the same session; calls act as them
    // with `sub`.
    let b = env
        .ok(
            "signin.browser.begin",
            json!({"redirect_uri": SERVER_CALLBACK}),
        )
        .await;
    let callback = env.fake.approve(b["authorize_url"].as_str().unwrap());
    let q = query_of(&callback);
    let again = env
        .ok(
            "signin.browser.finish",
            json!({"code": q["code"], "state": q["state"], "iss": q["iss"]}),
        )
        .await;
    assert_eq!(again["session"], "user-u1");
    let list = env.ok("signin.list", json!({})).await;
    assert_eq!(list["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(
        env.ok("signin.status", json!({"sub": "u1"})).await["signed_in"],
        true
    );
    // Nothing is left waiting.
    let (code, err) = env
        .refused("signin.browser.finish", json!({"callback_url": callback}))
        .await;
    assert_eq!((code, err.as_str()), (exit::LOCAL, "unknown_request"));
}

#[tokio::test]
async fn the_instance_signs_in_as_the_server_client_for_activation() {
    let env = Env::new();
    env.fake
        .state()
        .server_keys
        .insert("SRV-1".into(), PERSONAL.into());
    let begin = json!({
        "client": "server",
        "server_client_id": "server-client",
        "redirect_uri": SERVER_CALLBACK,
    });
    let b = env.ok("signin.browser.begin", begin).await;
    let callback = env.fake.approve(b["authorize_url"].as_str().unwrap());
    let done = env
        .ok("signin.browser.finish", json!({"callback_url": callback}))
        .await;
    assert_eq!(done["session"], "server");
    let a = env
        .ok("server.activate_login", json!({"session": "server"}))
        .await;
    assert_eq!(a["licence"]["account_id"], PERSONAL);
    // The session refreshes as the server client.
    env.ok("signin.token", json!({"session": "server", "force": true}))
        .await;
    let refresh = env.fake.requests_to("/oauth/token").pop().unwrap();
    let f: std::collections::HashMap<String, String> = refresh.form_fields().into_iter().collect();
    assert_eq!(f["client_id"], "server-client");
    // The server client must be named.
    let (code, err) = env
        .refused(
            "signin.browser.begin",
            json!({"client": "server", "redirect_uri": SERVER_CALLBACK}),
        )
        .await;
    assert_eq!((code, err.as_str()), (exit::USAGE, "bad_input"));
}

#[tokio::test]
async fn a_redirect_must_be_https_or_loopback() {
    let env = Env::new();
    for bad in [
        "http://rack.lan/cb",
        "https://rack.lan/cb#x",
        "https://user@rack.lan/cb",
        "rack.lan/cb",
    ] {
        let (code, err) = env
            .refused("signin.browser.begin", json!({"redirect_uri": bad}))
            .await;
        assert_eq!((code, err.as_str()), (exit::USAGE, "bad_input"), "{bad}");
    }
    // A loopback redirect is a desktop app's: not pushed.
    let b = env
        .ok(
            "signin.browser.begin",
            json!({"redirect_uri": "http://127.0.0.1:51234/callback", "login_hint": "pat@example.com"}),
        )
        .await;
    assert!(env.fake.requests_to("/oauth/par").is_empty());
    let q = query_of(b["authorize_url"].as_str().unwrap());
    assert!(q.contains_key("code_challenge"));
    assert_eq!(q["login_hint"], "pat@example.com");
    // The service's refusal comes through.
    let (code, err) = env
        .refused(
            "signin.browser.begin",
            json!({"redirect_uri": "https://rack.example.com/cb"}),
        )
        .await;
    assert_eq!(
        (code, err.as_str()),
        (exit::REFUSED, "invalid_redirect_uri")
    );
}

#[tokio::test]
async fn loopback_waits_for_the_browser_and_finishes() {
    let env = Env::new();
    let browser = async {
        // The page to open, as the helper also writes it to stderr.
        let file = env.state_file("signin/loopback.json");
        let url = loop {
            if let Ok(text) = std::fs::read_to_string(&file)
                && let Ok(v) = serde_json::from_str::<Value>(&text)
            {
                break v["authorize_url"].as_str().unwrap().to_string();
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        };
        let callback = env.fake.approve(&url);
        let target = callback.trim_start_matches("http://");
        let (addr, path) = target.split_at(target.find('/').unwrap());
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut page = String::new();
        s.read_to_string(&mut page).await.unwrap();
        assert!(page.contains("close this window"));
    };
    let (done, ()) = tokio::join!(
        env.ok(
            "signin.browser.loopback",
            json!({"open": false, "timeout_s": 20})
        ),
        browser
    );
    assert_eq!(done["session"], "user-u1");
    assert!(!env.state_file("signin/loopback.json").exists());
    let (code, err) = env
        .refused(
            "signin.browser.loopback",
            json!({"open": false, "timeout_s": 1}),
        )
        .await;
    assert_eq!((code, err.as_str()), (exit::REFUSED, "timeout"));
}

#[tokio::test]
async fn a_console_signs_in_with_a_password_and_a_code() {
    let env = Env::new();
    {
        let mut st = env.fake.state();
        st.credentials = Some(("pat@example.com".into(), "correct horse".into()));
        st.totp = Some("123456".into());
    }
    let step = env
        .ok(
            "signin.password",
            json!({"email": "pat@example.com", "password": "correct horse", "session": "panel"}),
        )
        .await;
    assert_eq!(step["status"], "two_factor");
    let challenge = step["challenge"].clone();
    let (code, err) = env
        .refused(
            "signin.password.two_factor",
            json!({"challenge": challenge, "code": "000000"}),
        )
        .await;
    assert_eq!((code, err.as_str()), (exit::REFUSED, "bad_code"));
    let done = env
        .ok(
            "signin.password.two_factor",
            json!({"challenge": challenge, "code": "123456"}),
        )
        .await;
    assert_eq!(done["session"], "panel");
    assert_eq!(done["amr"], json!(["pwd", "otp", "mfa"]));
    // The password is kept nowhere.
    fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            if e.path().is_dir() {
                files(&e.path(), out);
            } else {
                out.push(e.path());
            }
        }
    }
    let mut all = Vec::new();
    files(&env.state_file(""), &mut all);
    for f in all {
        let text = String::from_utf8_lossy(&std::fs::read(&f).unwrap()).to_string();
        assert!(!text.contains("correct horse"), "{}", f.display());
    }
    let (code, err) = env
        .refused(
            "signin.password.two_factor",
            json!({"challenge": challenge, "code": "123456"}),
        )
        .await;
    assert_eq!((code, err.as_str()), (exit::LOCAL, "unknown_request"));
    let (code, err) = env
        .refused(
            "signin.password",
            json!({"email": "pat@example.com", "password": "nope"}),
        )
        .await;
    assert_eq!((code, err.as_str()), (exit::REFUSED, "bad_credentials"));
}

#[tokio::test]
async fn fake_mode_answers_the_sign_in_page_and_approves_loopback_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let base = json!({
        "state_dir": dir.path().join("state").to_str().unwrap(),
        "issuer": "fake:",
        "client_id": "client-1",
        "scopes": "openid offline_access",
    });
    let call = |command: &str, extra: Value| {
        let mut input = base.clone();
        for (k, v) in extra.as_object().unwrap() {
            input[k] = v.clone();
        }
        let command = command.to_string();
        async move { cli::run(&command, input, FakeMeros::new()).await }
    };
    let b = call(
        "signin.browser.begin",
        json!({"redirect_uri": SERVER_CALLBACK}),
    )
    .await;
    assert_eq!(b.exit, exit::OK, "{}", b.output);
    let page = call(
        "fake.authorize",
        json!({"authorize_url": b.output["authorize_url"]}),
    )
    .await;
    assert_eq!(page.exit, exit::OK, "{}", page.output);
    let done = call(
        "signin.browser.finish",
        json!({"callback_url": page.output["callback_url"]}),
    )
    .await;
    assert_eq!(done.output["session"], "user-u1", "{}", done.output);
    let lb = call("signin.browser.loopback", json!({"open": false})).await;
    assert_eq!(lb.output["status"], "signed_in", "{}", lb.output);
    let denied = call(
        "signin.browser.begin",
        json!({"redirect_uri": SERVER_CALLBACK}),
    )
    .await;
    let page = call(
        "fake.authorize",
        json!({"authorize_url": denied.output["authorize_url"], "deny": true}),
    )
    .await;
    let e = call(
        "signin.browser.finish",
        json!({"callback_url": page.output["callback_url"]}),
    )
    .await;
    assert_eq!(e.output["error"]["code"], "access_denied");
}

#[tokio::test]
async fn a_seatless_device_registers_as_the_server_and_unregisters_on_sign_out() {
    let env = Env::new();
    let (code, err) = env.refused("device.register", json!({})).await;
    assert_eq!((code, err.as_str()), (exit::LOCAL, "no_sign_in"));

    let server = json!({"client": "server", "server_client_id": "server-client"});
    let mut begin = server.clone();
    begin["redirect_uri"] = json!(SERVER_CALLBACK);
    let b = env.ok("signin.browser.begin", begin).await;
    let callback = env.fake.approve(b["authorize_url"].as_str().unwrap());
    env.ok("signin.browser.finish", json!({"callback_url": callback}))
        .await;

    let r = env
        .ok("device.register", json!({"device_name": "Booth"}))
        .await;
    let me = env.ok("device.identity", json!({})).await;
    assert_eq!(r["device_id"], me["device_id"]);
    assert_eq!(r["account_id"], PERSONAL);
    assert!(env.state_file("device-registration.json").exists());
    // Known now: a public host name may take the sign-in.
    env.ok(
        "signin.browser.begin",
        json!({"redirect_uri": "https://panel.example.com/cb"}),
    )
    .await;

    let out = env.ok("signin.signout", json!({"session": "server"})).await;
    assert_eq!(out["device_registration"]["unregistered"], true);
    assert!(env.fake.state().registered_devices.is_empty());
    assert!(!env.state_file("device-registration.json").exists());
    let (code, err) = env
        .refused(
            "signin.browser.begin",
            json!({"redirect_uri": "https://panel.example.com/cb"}),
        )
        .await;
    assert_eq!(
        (code, err.as_str()),
        (exit::REFUSED, "invalid_redirect_uri")
    );
}

#[tokio::test]
async fn device_unregister_removes_the_registration() {
    let env = Env::new();
    let b = env
        .ok(
            "signin.browser.begin",
            json!({"client": "server", "server_client_id": "server-client", "redirect_uri": SERVER_CALLBACK}),
        )
        .await;
    let callback = env.fake.approve(b["authorize_url"].as_str().unwrap());
    env.ok("signin.browser.finish", json!({"callback_url": callback}))
        .await;
    env.ok("device.register", json!({})).await;
    let out = env.ok("device.unregister", json!({})).await;
    assert_eq!(out["unregistered"], true);
    let out = env.ok("device.unregister", json!({})).await;
    assert_eq!(out["unregistered"], false);
    // A sign-out after that has nothing to unregister.
    let out = env.ok("signin.signout", json!({"session": "server"})).await;
    assert!(out.get("device_registration").is_none());
}

#[tokio::test]
async fn a_person_sign_in_never_lands_in_another_clients_session_for_the_same_user() {
    let env = Env::new();
    // The instance, signed in as u1 under its own client in session "instance".
    let b = env
        .ok(
            "signin.browser.begin",
            json!({"client": "server", "server_client_id": "server-client",
                   "session": "instance", "redirect_uri": SERVER_CALLBACK}),
        )
        .await;
    let callback = env.fake.approve(b["authorize_url"].as_str().unwrap());
    let done = env
        .ok("signin.browser.finish", json!({"callback_url": callback}))
        .await;
    assert_eq!(done["session"], "instance");
    let instance_file = std::fs::read_to_string(env.state_file("sessions/instance.json")).unwrap();

    // The same person signs in through the browser client, by_user.
    let b = env
        .ok(
            "signin.browser.begin",
            json!({"redirect_uri": SERVER_CALLBACK}),
        )
        .await;
    let callback = env.fake.approve(b["authorize_url"].as_str().unwrap());
    let person = env
        .ok("signin.browser.finish", json!({"callback_url": callback}))
        .await;
    assert_eq!(person["session"], "user-u1");
    assert_eq!(person["replaced_previous"], false);

    // The instance's session is untouched and still works as the server client.
    assert_eq!(
        std::fs::read_to_string(env.state_file("sessions/instance.json")).unwrap(),
        instance_file
    );
    env.ok(
        "signin.token",
        json!({"session": "instance", "force": true}),
    )
    .await;
    let refresh = env.fake.requests_to("/oauth/token").pop().unwrap();
    let f: std::collections::HashMap<String, String> = refresh.form_fields().into_iter().collect();
    assert_eq!(f["client_id"], "server-client");
    let list = env.ok("signin.list", json!({})).await;
    assert_eq!(list["sessions"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn a_by_user_name_taken_by_another_client_gets_its_own_session() {
    let env = Env::new();
    // Another client's session happens to be called user-u1.
    let b = env
        .ok(
            "signin.browser.begin",
            json!({"client": "server", "server_client_id": "server-client",
                   "session": "user-u1", "redirect_uri": SERVER_CALLBACK}),
        )
        .await;
    let callback = env.fake.approve(b["authorize_url"].as_str().unwrap());
    env.ok("signin.browser.finish", json!({"callback_url": callback}))
        .await;
    let b = env
        .ok(
            "signin.browser.begin",
            json!({"redirect_uri": SERVER_CALLBACK}),
        )
        .await;
    let callback = env.fake.approve(b["authorize_url"].as_str().unwrap());
    let person = env
        .ok("signin.browser.finish", json!({"callback_url": callback}))
        .await;
    let handle = person["session"].as_str().unwrap();
    assert!(
        handle.starts_with("user-u1-") && handle.len() > "user-u1-".len(),
        "{handle}"
    );
}

#[tokio::test]
async fn in_fake_mode_a_loopback_sign_in_leaves_the_instance_session_alone() {
    let dir = tempfile::tempdir().unwrap();
    let base = json!({
        "state_dir": dir.path().join("state").to_str().unwrap(),
        "issuer": "fake:",
        "client_id": "desktop-client",
        "server_client_id": "server-client",
        "scopes": "openid offline_access",
    });
    let call = |command: &str, extra: Value| {
        let mut input = base.clone();
        for (k, v) in extra.as_object().unwrap() {
            input[k] = v.clone();
        }
        let command = command.to_string();
        async move { cli::run(&command, input, FakeMeros::new()).await }
    };
    let b = call(
        "signin.browser.begin",
        json!({"client": "server", "session": "instance", "redirect_uri": SERVER_CALLBACK}),
    )
    .await;
    let page = call(
        "fake.authorize",
        json!({"authorize_url": b.output["authorize_url"]}),
    )
    .await;
    let done = call(
        "signin.browser.finish",
        json!({"callback_url": page.output["callback_url"]}),
    )
    .await;
    assert_eq!(done.output["session"], "instance", "{}", done.output);
    let instance = dir.path().join("state/sessions/instance.json");
    let before = std::fs::read_to_string(&instance).unwrap();

    let lb = call("signin.browser.loopback", json!({"open": false})).await;
    assert_eq!(lb.output["session"], "user-u1", "{}", lb.output);
    assert_eq!(lb.output["replaced_previous"], false);
    assert_eq!(std::fs::read_to_string(&instance).unwrap(), before);
    let again = call("signin.browser.loopback", json!({"open": false})).await;
    assert_eq!(again.output["session"], "user-u1");
    let status = call("signin.status", json!({"session": "instance"})).await;
    assert_eq!(status.output["signed_in"], true);
}

#[tokio::test]
async fn a_console_registers_from_the_session_it_signed_in_with() {
    let env = Env::new();
    env.fake.state().credentials = Some(("pat@example.com".into(), "correct horse".into()));
    let done = env
        .ok(
            "signin.password",
            json!({"email": "pat@example.com", "password": "correct horse",
                   "client_id": "console-client", "session": "console"}),
        )
        .await;
    assert_eq!(done["session"], "console");
    let r = env
        .ok("device.register", json!({"session": "console"}))
        .await;
    assert_eq!(r["account_id"], PERSONAL);
    // Its token, refreshed as its own client when needed.
    env.fake.state().expire_access_tokens();
    env.ok("signin.token", json!({"session": "console", "force": true}))
        .await;
    let refresh = env.fake.requests_to("/oauth/token").pop().unwrap();
    let f: std::collections::HashMap<String, String> = refresh.form_fields().into_iter().collect();
    assert_eq!(f["client_id"], "console-client");
    let out = env
        .ok("signin.signout", json!({"session": "console"}))
        .await;
    assert_eq!(out["device_registration"]["unregistered"], true);
}

#[test]
fn fake_mode_calls_at_once_keep_each_others_changes() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let input = |extra: Value| {
        let mut input = json!({
            "state_dir": state.to_str().unwrap(),
            "issuer": "fake:",
            "client_id": "client-1",
            "scopes": "openid offline_access",
        });
        for (k, v) in extra.as_object().unwrap() {
            input[k] = v.clone();
        }
        input
    };
    let call = |command: &str, extra: Value| -> Value {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(cli::run(command, input(extra), FakeMeros::new()))
            .output
    };
    call(
        "fake.set",
        json!({"patch": {"credentials": ["pat@example.com", "pw"], "totp": "123456"}}),
    );
    // Eight consoles start a two-factor sign-in at once, each in its own
    // session: every challenge must survive.
    let challenges: Vec<String> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|i| {
                s.spawn(move || {
                    let out = call(
                        "signin.password",
                        json!({"email": "pat@example.com", "password": "pw", "session": format!("c{i}")}),
                    );
                    out["challenge"].as_str().expect("a challenge").to_string()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let fake = call("fake.state", json!({}));
    assert_eq!(fake["state"]["challenges"].as_object().unwrap().len(), 8);
    for (i, c) in challenges.iter().enumerate() {
        let out = call(
            "signin.password.two_factor",
            json!({"challenge": c, "code": "123456", "session": format!("c{i}")}),
        );
        assert_eq!(out["status"], "signed_in", "{out}");
    }
}

#[tokio::test]
async fn a_failed_delivery_says_why() {
    let env = Env::new();
    // A collector that won't take unsigned events.
    let out = env
        .ok(
            "events.send",
            json!({"events": [{"type": "example-app.thing.happened"}],
                   "collectors": [{"url": ISSUER, "auth": "none"}]}),
        )
        .await;
    assert_eq!(
        (out["failed"].as_u64(), out["pending"].as_u64()),
        (Some(1), Some(1))
    );
    assert_eq!(out["delivery_error"]["code"], "invalid_token");
    assert_eq!(out["delivery_error"]["status"], 401);
}

/// The cloud and a collector on the local network with a token of its own;
/// `down` names the host that can't be reached.
struct TwoCollectors {
    cloud: Arc<FakeMeros>,
    down: std::sync::Mutex<Option<&'static str>>,
    /// Each event the local collector took, once.
    local: std::sync::Mutex<Vec<Value>>,
}

const LOCAL: &str = "http://127.0.0.1:9";
const LOCAL_TOKEN: &str = "local-collector-secret";

impl Transport for TwoCollectors {
    fn send(&self, r: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, Error>> {
        let down = *self.down.lock().unwrap();
        if down.is_some_and(|host| r.url.starts_with(host)) {
            return Box::pin(async { Err(Error::new(None, "network", "No connection: test.")) });
        }
        if !r.url.starts_with(LOCAL) {
            assert!(r.headers.iter().all(|(_, v)| !v.contains(LOCAL_TOKEN)));
            return self.cloud.send(r);
        }
        let bearer = format!("Bearer {LOCAL_TOKEN}");
        let known = r.headers.iter().any(|(_, v)| *v == bearer);
        let answer = if known {
            let events: Vec<Value> = serde_json::from_slice(&r.body).unwrap();
            let mut taken = self.local.lock().unwrap();
            let new: Vec<Value> = events
                .iter()
                .filter(|e| !taken.iter().any(|t| t["id"] == e["id"]))
                .cloned()
                .collect();
            let (accepted, duplicates) = (new.len(), events.len() - new.len());
            taken.extend(new);
            (
                202,
                json!({"accepted": accepted, "duplicates": duplicates, "rejected": 0}),
            )
        } else {
            // One that repeats what it was sent.
            let sent = r.headers.iter().map(|(_, v)| v.as_str());
            let sent = sent.collect::<Vec<_>>().join(" ");
            (
                401,
                json!({"error": "invalid_token", "message": format!("Unknown: {sent}")}),
            )
        };
        let (status, body) = answer;
        Box::pin(async move { Ok(HttpResponse::new(status, body.to_string())) })
    }
}

fn kinds(events: &[Value]) -> Vec<&str> {
    events.iter().map(|e| e["type"].as_str().unwrap()).collect()
}

#[tokio::test]
async fn a_collector_that_is_down_costs_the_other_nothing() {
    let env = Env::new();
    env.sign_in().await;
    let net = Arc::new(TwoCollectors {
        cloud: env.fake.clone(),
        down: Default::default(),
        local: Default::default(),
    });
    let send = async |kind: Option<&str>, token: &str| {
        let mut input = env.base();
        input["collectors"] = json!([
            {"url": ISSUER, "auth": "signin"},
            {"url": LOCAL, "auth": "token", "token": token},
        ]);
        let command = match kind {
            Some(kind) => {
                input["events"] = json!([{"type": kind}]);
                "events.send"
            }
            None => "events.flush",
        };
        let o = cli::run(command, input, net.clone()).await;
        assert_eq!(o.exit, exit::OK, "{}", o.output);
        assert!(!o.output.to_string().contains(token), "{}", o.output);
        o.output
    };
    let cloud = || env.fake.state().events.clone();
    let local = || net.local.lock().unwrap().clone();

    // Both up, each with its own token.
    let out = send(Some("example-app.both.up"), LOCAL_TOKEN).await;
    assert_eq!((&out["delivered"], &out["pending"]), (&json!(1), &json!(0)));

    // Either one down: the other has the event in the same call, and the
    // one that was down gets it, once, when it is back.
    for (host, kind) in [
        (ISSUER, "example-app.cloud.down"),
        (LOCAL, "example-app.local.down"),
    ] {
        *net.down.lock().unwrap() = Some(host);
        let out = send(Some(kind), LOCAL_TOKEN).await;
        assert_eq!((&out["failed"], &out["pending"]), (&json!(1), &json!(1)));
        assert_eq!(out["delivery_error"]["code"], "network");
        let (up, missed) = if host == ISSUER {
            (local(), cloud())
        } else {
            (cloud(), local())
        };
        assert!(kinds(&up).contains(&kind));
        assert!(!kinds(&missed).contains(&kind));
        *net.down.lock().unwrap() = None;
        let out = send(None, LOCAL_TOKEN).await;
        assert_eq!((&out["delivered"], &out["pending"]), (&json!(1), &json!(0)));
    }
    let all = [
        "example-app.both.up",
        "example-app.cloud.down",
        "example-app.local.down",
    ];
    assert_eq!(kinds(&cloud()), all);
    assert_eq!(kinds(&local()), all);

    // A token the collector refuses isn't repeated, and the event waits.
    let out = send(Some("example-app.token.wrong"), "a-wrong-secret").await;
    assert_eq!(out["delivery_error"]["code"], "invalid_token");
    assert_eq!(
        out["delivery_error"]["message"],
        "Unknown: application/json Bearer ***"
    );
    assert_eq!(out["pending"], 1);
    assert_eq!(kinds(&cloud()).len(), 4);

    // Neither token is anywhere in the state directory.
    let mut dirs = vec![env.dir.path().to_path_buf()];
    let mut files = 0;
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            files += 1;
            // A lock file held elsewhere can't be read on Windows.
            let text = std::fs::read(&path).unwrap_or_default();
            let text = String::from_utf8_lossy(&text);
            assert!(!text.contains(LOCAL_TOKEN), "{}", path.display());
            assert!(!text.contains("a-wrong-secret"), "{}", path.display());
        }
    }
    assert!(files > 2, "{files} files");
}

#[tokio::test]
async fn a_collector_token_must_be_given_and_isnt_repeated_when_it_cant_be_sent() {
    let env = Env::new();
    for token in [json!(null), json!(""), json!(7), json!("two\nlines")] {
        let input = json!({"events": [{"type": "example-app.a.b"}],
            "collectors": [{"url": LOCAL, "auth": "token", "token": token}]});
        let o = env.run("events.send", input).await;
        assert_eq!(o.exit, exit::USAGE, "{}", o.output);
        assert_eq!(o.output["error"]["code"], "bad_input");
        assert!(!o.output.to_string().contains("lines"), "{}", o.output);
    }
}

#[tokio::test]
async fn a_busy_collector_says_when_and_a_refusal_drops_the_batch() {
    let env = Env::new();
    env.sign_in().await;
    env.fake.state().event_refusals = [
        (429, "rate_limited".into(), Some(90)),
        (422, "invalid_body".into(), None),
    ]
    .into();
    let events = json!({"events": [{"type": "example-app.thing.happened"}]});
    let busy = env.ok("events.send", events).await;
    assert_eq!((&busy["pending"], &busy["refused"]), (&json!(1), &json!(0)));
    assert_eq!(busy["delivery_error"]["retry_after"], 90);

    // Refused for good: gone, and the next call reports the loss, though
    // it is another process.
    let refused = env.ok("events.flush", json!({})).await;
    assert_eq!(
        (&refused["refused"], &refused["pending"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(refused["delivery_error"]["code"], "invalid_body");
    assert!(refused["delivery_error"].get("retry_after").is_none());
    let next = env.ok("events.flush", json!({})).await;
    assert_eq!(
        (&next["delivered"], &next["pending"]),
        (&json!(1), &json!(0))
    );
    let arrived = env.fake.state().events.clone();
    assert_eq!(arrived[0]["type"], "example-app.events.dropped");
    assert_eq!(arrived[0]["attrs"]["count"], 1);
}

#[tokio::test]
async fn instance_members_are_kept_and_verified_offline() {
    let env = Env::new();
    env.fake
        .state()
        .server_keys
        .insert("SRV-1".into(), PERSONAL.into());
    let (code, err) = env.refused("instance.members.verify", json!({})).await;
    assert_eq!((code, err.as_str()), (exit::LOCAL, "not_activated"));
    env.ok("server.activate", json!({"license_key": "SRV-1"}))
        .await;
    let (code, err) = env.refused("instance.members.verify", json!({})).await;
    assert_eq!((code, err.as_str()), (exit::LOCAL, "not_cached"));

    env.fake.state().team = Some("acct-team".into());
    let m = env.ok("instance.members", json!({})).await;
    assert_eq!(
        (m["enabled"].clone(), m["cached"].clone()),
        (json!(true), json!(false))
    );
    assert_eq!(m["members"][0]["sub"], "u1");
    assert_eq!(m["members"][0]["role"], "admin");
    assert_eq!(
        (m["account_id"].clone(), m["account_name"].clone()),
        (json!("acct-team"), json!("Crew"))
    );
    assert_eq!(
        m["roles"][1],
        json!({"name": "operator", "label": "Operator"})
    );
    assert_eq!(
        (
            m["reason"].clone(),
            m["default_role"].clone(),
            m["admin_role"].clone()
        ),
        (json!(null), json!("operator"), json!("admin"))
    );
    assert_eq!(
        m["expires_at"].as_i64().unwrap() - m["issued_at"].as_i64().unwrap(),
        7 * 86_400
    );
    let again = env.ok("instance.members", json!({})).await;
    assert_eq!(again["unchanged"], true);

    // Offline: the last good statement, said to be cached.
    let mut input = env.base();
    input["product"] = json!("example-app");
    let offline = cli::run("instance.members", input, Arc::new(Offline)).await;
    assert_eq!(offline.exit, exit::OK, "{}", offline.output);
    assert_eq!(offline.output["cached"], true);
    assert_eq!(offline.output["version"], m["version"]);

    // Verify, read-only, the kept one or a given one.
    let v = env.ok("instance.members.verify", json!({})).await;
    assert_eq!(
        (v["expired"].clone(), v["members"][0]["sub"].clone()),
        (json!(false), json!("u1"))
    );
    let kept: Value =
        serde_json::from_str(&std::fs::read_to_string(env.state_file("members.json")).unwrap())
            .unwrap();
    let token = kept["statement"].as_str().unwrap();
    let (payload, sig) = token.split_once('.').unwrap();
    let tampered = format!("{}x.{sig}", &payload[..payload.len() - 1]);
    let (code, err) = env
        .refused("instance.members.verify", json!({"statement": tampered}))
        .await;
    assert_eq!((code, err.as_str()), (exit::LOCAL, "verify_failed"));
    let (code, err) = env.refused("instance.members", json!({"keys": {}})).await;
    assert_eq!((code, err.as_str()), (exit::USAGE, "bad_input"));
}

/// The instance channel through the helper, in fake mode: the stream runs
/// while other calls change the fake, as an app's separate calls would.
#[tokio::test]
async fn the_instance_channel_streams_members_changes_and_relay_grants() {
    let dir = tempfile::tempdir().unwrap();
    let base = json!({
        "state_dir": dir.path().join("state").to_str().unwrap(),
        "issuer": "fake:",
        "product": "example-app",
        "keys": {SERVER_KID: server_keys()[0].1},
    });
    let input = |extra: Value| {
        let mut input = base.clone();
        for (k, v) in extra.as_object().unwrap() {
            input[k] = v.clone();
        }
        input
    };
    let call = |command: &str, extra: Value| {
        let (command, input) = (command.to_string(), input(extra));
        async move {
            let o = cli::run(&command, input, FakeMeros::new()).await;
            assert_eq!(o.exit, exit::OK, "{command}: {}", o.output);
            o.output
        }
    };

    // A known instance of a team.
    let me = call("device.identity", json!({})).await;
    let id = me["device_id"].as_str().unwrap().to_string();
    call(
        "fake.set",
        json!({"patch": {"devices": {&id: me["pubkey"]}, "team": "acct-team"}}),
    )
    .await;
    let info = call("instance.channel_info", json!({})).await;
    assert_eq!(info["available"], true);
    assert!(
        info["channel"]["url"]
            .as_str()
            .unwrap()
            .contains("protocol=7")
    );

    // Relay grants: made once, kept until due, renewed on request.
    let g = call(
        "instance.relay.grant",
        json!({"relay_device_id": "relay-1"}),
    )
    .await;
    assert_eq!(g["made"], true);
    assert_eq!(
        g["expires_at"].as_i64().unwrap() - g["issued_at"].as_i64().unwrap(),
        30 * 86_400
    );
    assert!(
        g["grant"]
            .as_str()
            .unwrap()
            .contains("relay_device_id=relay-1")
    );
    let again = call(
        "instance.relay.grant",
        json!({"relay_device_id": "relay-1"}),
    )
    .await;
    assert_eq!(
        (again["made"].clone(), again["grant_id"].clone()),
        (json!(false), g["grant_id"].clone())
    );
    let renewed = call(
        "instance.relay.grant",
        json!({"relay_device_id": "relay-1", "renew": true}),
    )
    .await;
    assert_ne!(renewed["grant_id"], g["grant_id"]);
    let list = call("instance.relay.list", json!({})).await;
    assert_eq!(list["grants"].as_array().unwrap().len(), 1);

    // The stream, with the changes made while it runs.
    let lines = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let seen = |event: &str, via: Option<&str>| {
        lines
            .lock()
            .unwrap()
            .iter()
            .any(|l| l["event"] == event && via.is_none_or(|v| l["via"] == v))
    };
    let wait = |event: &'static str, via: Option<&'static str>| {
        let seen = &seen;
        async move {
            for _ in 0..300 {
                if seen(event, via) {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            panic!("no {event} {via:?}");
        }
    };
    let sink = lines.clone();
    let mut push = move |v: Value| sink.lock().unwrap().push(v);
    let stream = cli::run_stream(
        "instance.channel",
        input(json!({"duration": 4})),
        FakeMeros::new(),
        &mut push,
    );
    let drive = async {
        wait("members", Some("catch_up")).await;
        call(
            "fake.set",
            json!({"patch": {"instance_members": [
                {"sub": "u1", "name": "Pat", "email": "pat@example.com", "team_role": "owner", "role": "admin"},
                {"sub": "u2", "name": "Sam", "email": "sam@example.com", "team_role": "member", "role": "viewer"},
            ]}}),
        )
        .await;
        let sent = call("fake.members_updated", json!({"device_id": &id})).await;
        assert_eq!(sent["sent"], true);
        wait("members", Some("members.updated")).await;
        call(
            "fake.instance_message",
            json!({"device_id": &id, "type": "alert", "body": {}}),
        )
        .await;
        wait("ignored", None).await;
        let r = call(
            "instance.relay.revoke",
            json!({"relay_device_id": "relay-1"}),
        )
        .await;
        assert_eq!(r["grant_id"], renewed["grant_id"]);
        wait("relay.revoked", None).await;
        call("fake.channel_drop", json!({})).await;
        wait("disconnected", None).await;
    };
    let (outcome, ()) = tokio::join!(stream, drive);
    assert_eq!(outcome.exit, exit::OK, "{}", outcome.output);
    assert_eq!(outcome.output["event"], "stopped");
    let lines = lines.lock().unwrap().clone();
    let catch_ups = lines
        .iter()
        .filter(|l| l["event"] == "members" && l["via"] == "catch_up")
        .count();
    assert_eq!(catch_ups, 2, "{lines:#?}");
    let pushed = lines
        .iter()
        .find(|l| l["via"] == "members.updated")
        .unwrap();
    assert_eq!(pushed["members"][1]["sub"], "u2");
    assert_eq!(pushed["kept"], true);
    let revoked = lines
        .iter()
        .find(|l| l["event"] == "relay.revoked")
        .unwrap();
    // Never presented, so meros.co doesn't know its relay yet.
    assert_eq!(revoked["grant_id"], renewed["grant_id"]);
    assert_eq!(revoked["relay_device_id"], Value::Null);
    let down = lines.iter().find(|l| l["event"] == "disconnected").unwrap();
    assert!(down["retry_in"].as_f64().unwrap() <= 1.0);
    assert!(down["error"]["code"].is_string());

    // The newest statement is kept; the revoked grant is gone.
    let kept = call("instance.members.verify", json!({})).await;
    assert_eq!(kept["version"], pushed["version"]);
    let list = call("instance.relay.list", json!({})).await;
    assert!(list["grants"].as_array().unwrap().is_empty());

    // A message passed on by other means (a relay) is verified the same.
    let name = meros_client::fake::channel_name("example-app", &id);
    call(
        "fake.set",
        json!({"patch": {"channel_subscribed": [name], "channel_outbox": []}}),
    )
    .await;
    call(
        "fake.members_updated",
        json!({"device_id": &id, "type": "statement.renewed"}),
    )
    .await;
    let state = call("fake.state", json!({})).await;
    let data: Value =
        serde_json::from_str(state["state"]["channel_outbox"][0][2].as_str().unwrap()).unwrap();
    let token = data["message"].as_str().unwrap();
    let m = call("instance.message", json!({"message": token})).await;
    assert_eq!(
        (m["event"].clone(), m["via"].clone()),
        (json!("members"), json!("statement.renewed"))
    );
    let (p, _) = token.split_once('.').unwrap();
    let forged = cli::run(
        "instance.message",
        input(json!({"message": format!("{p}.{}", "A".repeat(86))})),
        FakeMeros::new(),
    )
    .await;
    assert_eq!(forged.exit, exit::LOCAL);
    assert_eq!(forged.output["error"]["code"], "verify_failed");

    call("fake.set", json!({"patch": {"channel": false}})).await;
    let off = call("instance.channel_info", json!({})).await;
    assert_eq!(off["available"], false);
}

/// The binary prints a stream's lines as they come, then its outcome.
#[test]
fn the_binary_streams_one_line_per_update() {
    use std::io::{BufRead, Write};
    let bin = env!("CARGO_BIN_EXE_meros-client");
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let run = |command: &str, input: Value| -> Value {
        let mut child = std::process::Command::new(bin)
            .arg(command)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let base =
        json!({"state_dir": state.to_str().unwrap(), "issuer": "fake:", "product": "example-app"});
    let me = run("device.identity", base.clone());
    let id = me["device_id"].as_str().unwrap().to_string();
    let mut set = base.clone();
    set["patch"] = json!({"devices": {&id: me["pubkey"]}, "team": "acct-team"});
    assert_eq!(run("fake.set", set)["ok"], true);

    let mut input = base.clone();
    input["keys"] = json!({SERVER_KID: server_keys()[0].1});
    input["duration"] = json!(3);
    let mut child = std::process::Command::new(bin)
        .arg("instance.channel")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let mut next = || -> Value { serde_json::from_str(&lines.next().unwrap().unwrap()).unwrap() };
    assert_eq!(next()["event"], "connected");
    assert_eq!(next()["via"], "catch_up");
    // Another process changes the members.
    let mut push = base.clone();
    push["device_id"] = json!(id);
    assert_eq!(run("fake.members_updated", push)["sent"], true);
    assert_eq!(next()["via"], "members.updated");
    let last = next();
    assert_eq!(
        (last["ok"].clone(), last["event"].clone()),
        (json!(true), json!("stopped"))
    );
    assert_eq!(child.wait().unwrap().code(), Some(exit::OK));
}

/// A relay's side: its own signed relay-auth, with an instance's grant
/// passed through unchanged and the issuer's answer returned as it is.
#[tokio::test]
async fn a_relay_joins_an_instance_channel_with_its_grant() {
    let env = Env::new();
    let relay_dir = env.dir.path().join("relay");
    let relay = json!({"state_dir": relay_dir.to_str().unwrap(), "product": "relay-product"});
    let info = env.ok("instance.channel_info", relay.clone()).await;
    assert!(
        info["channel"]["relay_auth_endpoint"]
            .as_str()
            .unwrap()
            .ends_with("/v1/instance/relay-auth")
    );

    // Both known to the issuer; the relay's product may relay.
    let me = env.ok("device.identity", json!({})).await;
    let them = env.ok("device.identity", relay.clone()).await;
    {
        let mut st = env.fake.state();
        for d in [&me, &them] {
            st.devices.insert(
                d["device_id"].as_str().unwrap().into(),
                d["pubkey"].as_str().unwrap().into(),
            );
        }
        st.team = Some("acct-team".into());
        st.relay_products.insert("relay-product".into());
    }
    let relay_id = them["device_id"].as_str().unwrap();
    let g = env
        .ok("instance.relay.grant", json!({"relay_device_id": relay_id}))
        .await;
    let other = env
        .ok(
            "instance.relay.grant",
            json!({"relay_device_id": "someone-else"}),
        )
        .await;

    let mut input = relay.clone();
    input["socket_id"] = json!("123.456");
    input["grants"] = json!([g["grant"], other["grant"]]);
    let a = env.ok("instance.relay_auth", input).await;
    let grants = a["grants"].as_array().unwrap();
    assert_eq!(grants.len(), 2);
    assert_eq!(grants[0]["grant_id"], g["grant_id"]);
    assert_eq!(grants[0]["device_id"], me["device_id"]);
    assert!(
        grants[0]["channel"]
            .as_str()
            .unwrap()
            .starts_with("private-instance.example-app.")
    );
    assert_eq!(grants[1]["error"], "wrong_relay");
    // Sent as grants[0], grants[1], signed with the relay's key.
    let sent = env
        .fake
        .requests_to("/v1/instance/relay-auth")
        .pop()
        .unwrap();
    let fields: Vec<(String, String)> = sent.form_fields();
    assert!(
        fields
            .iter()
            .any(|(k, v)| k == "grants[0]" && v == g["grant"].as_str().unwrap())
    );
    assert!(fields.iter().any(|(k, _)| k == "grants[1]"));
    assert!(
        fields
            .iter()
            .any(|(k, v)| k == "device_id" && v == relay_id)
    );

    // Not a relay product: the issuer's refusal, unchanged.
    let mut input = json!({"socket_id": "1.2", "grants": [g["grant"]]});
    let o = env.run("instance.relay_auth", input.take()).await;
    assert_eq!(o.exit, exit::REFUSED, "{}", o.output);
    assert_eq!(o.output["error"]["code"], "not_a_relay");
    let (code, err) = env
        .refused(
            "instance.relay_auth",
            json!({"socket_id": "1.2", "grants": []}),
        )
        .await;
    assert_eq!((code, err.as_str()), (exit::USAGE, "bad_input"));
}

/// The helper's stream through the venue's relay, in fake mode, and back to
/// direct when the relay is turned off; revoking through the relay when
/// meros.co can't be reached.
#[tokio::test]
async fn the_instance_channel_goes_through_the_relay_when_one_is_found() {
    let dir = tempfile::tempdir().unwrap();
    let base = json!({
        "state_dir": dir.path().join("state").to_str().unwrap(),
        "issuer": "fake:",
        "product": "example-app",
        "keys": {SERVER_KID: server_keys()[0].1},
    });
    let input = |extra: Value| {
        let mut input = base.clone();
        for (k, v) in extra.as_object().unwrap() {
            input[k] = v.clone();
        }
        input
    };
    let call = |command: &str, extra: Value| {
        let (command, input) = (command.to_string(), input(extra));
        async move {
            let o = cli::run(&command, input, FakeMeros::new()).await;
            assert_eq!(o.exit, exit::OK, "{command}: {}", o.output);
            o.output
        }
    };
    let me = call("device.identity", json!({})).await;
    let id = me["device_id"].as_str().unwrap().to_string();
    call(
        "fake.set",
        json!({"patch": {"devices": {&id: me["pubkey"]}, "team": "acct-team", "relay_advertised": "relay-1"}}),
    )
    .await;

    let lines = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let sink = lines.clone();
    let mut push = move |v: Value| sink.lock().unwrap().push(v);
    let stream = cli::run_stream(
        "instance.channel",
        input(json!({"duration": 3})),
        FakeMeros::new(),
        &mut push,
    );
    let drive = async {
        for _ in 0..300 {
            if lines.lock().unwrap().iter().any(|l| l["via"] == "catch_up") {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let sent = call("fake.members_updated", json!({"device_id": &id})).await;
        assert_eq!(sent["sent"], true);
        let s = call(
            "fake.relay_status",
            json!({"device_id": &id, "status": "disconnected"}),
        )
        .await;
        assert_eq!(s["sent"], true);
    };
    let (outcome, ()) = tokio::join!(stream, drive);
    assert_eq!(outcome.exit, exit::OK, "{}", outcome.output);
    let lines = lines.lock().unwrap().clone();
    let events: Vec<&str> = lines.iter().map(|l| l["event"].as_str().unwrap()).collect();
    assert_eq!(
        &events[..3],
        ["grant.made", "connected", "members"],
        "{lines:#?}"
    );
    assert_eq!(lines[0]["relay_device_id"], "relay-1");
    assert_eq!(lines[1]["relay"], "relay-1");
    assert!(
        lines[1]["channel"]
            .as_str()
            .unwrap()
            .starts_with("private-relay.example-app.")
    );
    assert!(lines.iter().any(|l| l["via"] == "members.updated"));
    assert!(
        lines
            .iter()
            .any(|l| l["event"] == "relay.status" && l["status"] == "disconnected")
    );
    // The grant the stream made is kept like any other.
    let list = call("instance.relay.list", json!({})).await;
    assert_eq!(list["grants"][0]["grant_id"], lines[0]["grant_id"]);

    // No way to meros.co: revoked through the relay.
    call("fake.set", json!({"patch": {"meros_unreachable": true}})).await;
    let r = call(
        "instance.relay.revoke",
        json!({"relay_device_id": "relay-1"}),
    )
    .await;
    assert_eq!(
        (r["via"].clone(), r["grant_id"].clone()),
        (json!("relay"), lines[0]["grant_id"].clone())
    );
    call("fake.set", json!({"patch": {"meros_unreachable": false}})).await;

    // `relay: "off"`: direct, the relay still advertised.
    let o = cli::run(
        "instance.channel",
        input(json!({"duration": 1, "relay": "off"})),
        FakeMeros::new(),
    )
    .await;
    assert_eq!(o.exit, exit::OK, "{}", o.output);
    let first = &o.output["events"][0];
    assert_eq!(
        (first["event"].clone(), first["relay"].clone()),
        (json!("connected"), Value::Null)
    );
}

/// A relay's side of taking events: no socket needed, and each grant's
/// entry comes back as the issuer gave it.
#[tokio::test]
async fn relay_auth_without_a_socket_returns_the_statement_for_events() {
    use meros_client::testing::TestDevice;
    use meros_client::{DeviceSigner, InstanceClient, RelayUses};
    let env = Env::new();
    let me = env.ok("device.identity", json!({})).await;
    let device = Arc::new(TestDevice::new("rack-1"));
    {
        let mut st = env.fake.state();
        st.devices.insert(
            me["device_id"].as_str().unwrap().into(),
            me["pubkey"].as_str().unwrap().into(),
        );
        st.devices
            .insert("rack-1".into(), device.identity().unwrap().pubkey);
        st.relay_products.insert("example-app".into());
    }
    let instance = InstanceClient::new(
        ISSUER,
        "other-app",
        Vec::new(),
        env.fake.clone(),
        device.clone(),
    );
    let relay = me["device_id"].as_str().unwrap();
    let grant = |uses| {
        instance
            .relay_grant_for(relay, uses, 30 * 86_400)
            .unwrap()
            .body
    };
    let all = [
        grant(RelayUses::Channel),
        grant(RelayUses::Events),
        grant(RelayUses::ChannelAndEvents),
    ];

    let a = env.ok("instance.relay_auth", json!({"grants": all})).await;
    let sent = env.fake.requests_to("/v1/instance/relay-auth");
    assert!(sent[0].form_fields().iter().all(|(k, _)| k != "socket_id"));
    let g = a["grants"].as_array().unwrap();
    assert_eq!(g[0]["error"], "socket_required");
    assert_eq!(g[1]["uses"], json!(["events"]));
    assert_eq!(g[2]["uses"], json!(["channel", "events"]));
    for e in &g[1..] {
        assert!(e["statement"].as_str().unwrap().contains('.'));
        assert!(e["statement_expires_at"].is_i64());
        assert!(e["channel"].is_null() && e["auth"].is_null());
    }

    // With a socket, the channel's authorization is there too.
    let a = env
        .ok(
            "instance.relay_auth",
            json!({"grants": all, "socket_id": "12.34"}),
        )
        .await;
    let g = a["grants"].as_array().unwrap();
    assert!(g[0]["auth"].is_string() && g[0]["statement"].is_null());
    assert!(g[1]["auth"].is_null() && g[1]["statement"].is_string());
    assert!(g[2]["auth"].is_string() && g[2]["statement"].is_string());

    // The issuer's refusals come back unchanged.
    for code in ["different_account", "not_configured", "unknown_device"] {
        env.fake.state().relay_auth_refusal = Some(code.into());
        let a = env
            .ok("instance.relay_auth", json!({"grants": [all[1]]}))
            .await;
        assert_eq!(a["grants"][0]["error"], code);
        assert!(a["grants"][0]["statement"].is_null());
    }
}

#[tokio::test]
async fn events_sign_builds_the_string_itself_and_refuses_a_separator() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let env = Env::new();
    let me = env.ok("device.identity", json!({})).await;
    let input = json!({"for_product": "other-app", "for_device_id": "rack-1",
        "grant_id": "g-1", "nonce": "n-1", "cert_sha256": "aa", "expires_at": 1_800_000_000,
        "token_sha256": "bb"});
    let sig = env.ok("instance.relay.events_sign", input.clone()).await["sig"]
        .as_str()
        .unwrap()
        .to_string();
    let key: [u8; 32] = URL_SAFE_NO_PAD
        .decode(me["pubkey"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    VerifyingKey::from_bytes(&key)
        .unwrap()
        .verify(
            b"meros-events-auth|1|other-app|rack-1|g-1|n-1|aa|1800000000|bb",
            &Signature::from_slice(&URL_SAFE_NO_PAD.decode(sig).unwrap()).unwrap(),
        )
        .unwrap();
    assert!(env.fake.state().requests.is_empty(), "nothing is sent");

    for field in [
        "for_product",
        "for_device_id",
        "grant_id",
        "nonce",
        "cert_sha256",
        "token_sha256",
    ] {
        let mut bad = input.clone();
        bad[field] = json!("a|b");
        assert_eq!(
            env.refused("instance.relay.events_sign", bad).await,
            (exit::USAGE, "bad_input".into()),
            "{field}"
        );
    }
    for field in ["for_product", "expires_at", "token_sha256"] {
        let mut bad = input.clone();
        bad[field] = Value::Null;
        assert_eq!(
            env.refused("instance.relay.events_sign", bad).await,
            (exit::USAGE, "bad_input".into()),
            "{field}"
        );
    }
}

#[tokio::test]
async fn relayed_events_name_the_account_only_to_a_signed_in_collector() {
    let env = Env::new();
    env.sign_in().await;
    let event = |id: &str| {
        json!([{"envelope": 1, "id": id, "occurred_at": "2026-10-30T20:01:02.003Z", "seq": 1,
            "source": {"product": "other-app", "version": "3.1.0", "instance": "abcd1234ef567890"},
            "type": "other-app.channel.muted", "severity": "notice"}])
    };
    let accounts = || -> Vec<Option<String>> {
        env.fake
            .requests_to("/v1/events")
            .iter()
            .map(|r| r.header_value("X-Meros-Account").map(str::to_string))
            .collect()
    };
    let collectors = json!([
        {"url": ISSUER, "auth": "signin"},
        {"url": "https://local.example.test", "auth": "none"},
    ]);
    env.fake.state().team = Some("acct-team".into());
    env.ok(
        "events.relay",
        json!({"events": event("01A"), "account_id": "acct-team", "collectors": collectors}),
    )
    .await;
    assert_eq!(accounts(), [Some("acct-team".into()), None]);
    assert_eq!(env.fake.state().events.len(), 1);

    // Without it, and for the app's own events, no account is named.
    env.ok("events.relay", json!({"events": event("01B")}))
        .await;
    env.ok(
        "events.send",
        json!({"events": [{"type": "example-app.a.b"}], "account_id": "acct-team"}),
    )
    .await;
    assert_eq!(accounts()[2..], [None, None]);

    // The account's refusals keep their codes, and nothing is stored.
    let stored = env.fake.state().events.len();
    for (refusal, account, code, status) in [
        (None, "acct-nobody", "unknown_account", 404),
        (Some("forbidden"), "acct-team", "forbidden", 403),
        (
            Some("account_inactive"),
            "acct-team",
            "account_inactive",
            403,
        ),
        (Some("unknown_account"), "acct-team", "unknown_account", 404),
    ] {
        env.fake.state().event_account_refusal = refusal.map(str::to_string);
        env.ok("events.clear", json!({})).await;
        let out = env
            .ok(
                "events.relay",
                json!({"events": event("01C"), "account_id": account}),
            )
            .await;
        assert_eq!((&out["failed"], &out["delivered"]), (&json!(1), &json!(0)));
        assert_eq!(out["delivery_error"]["code"], code);
        assert_eq!(out["delivery_error"]["status"], status);
    }
    assert_eq!(env.fake.state().events.len(), stored);

    assert_eq!(
        env.refused(
            "events.relay",
            json!({"events": event("01D"), "account_id": "a\r\nb"})
        )
        .await,
        (exit::USAGE, "bad_input".into())
    );
}

/// A fake service in a state directory with a local hub on the LAN, each call
/// a helper process of its own.
struct HubCalls {
    base: Value,
    dir: tempfile::TempDir,
}

impl HubCalls {
    async fn new() -> HubCalls {
        let dir = tempfile::tempdir().unwrap();
        let h = HubCalls {
            base: json!({
                "state_dir": dir.path().join("state").to_str().unwrap(),
                "issuer": "fake:",
                "product": "example-app",
                "client_id": "client-1",
                "scopes": ["openid", "offline_access"],
                "keys": {SERVER_KID: server_keys()[0].1},
            }),
            dir,
        };
        let me = h.ok("device.identity", json!({})).await;
        let id = me["device_id"].as_str().unwrap();
        h.set(json!({
            "devices": {id: me["pubkey"]},
            "relay_advertised": "relay-1",
            "relay_takes_events": true,
        }))
        .await;
        h
    }

    async fn run(&self, command: &str, extra: Value) -> Outcome {
        let mut input = self.base.clone();
        for (k, v) in extra.as_object().unwrap() {
            input[k] = v.clone();
        }
        cli::run(command, input, FakeMeros::new()).await
    }

    async fn ok(&self, command: &str, extra: Value) -> Value {
        let o = self.run(command, extra).await;
        assert_eq!(o.exit, exit::OK, "{command}: {}", o.output);
        o.output
    }

    async fn refused(&self, command: &str, extra: Value) {
        let o = self.run(command, extra).await;
        assert_eq!(o.exit, exit::USAGE, "{command}: {}", o.output);
    }

    async fn set(&self, patch: Value) {
        self.ok("fake.set", json!({"patch": patch})).await;
    }

    async fn sign_in(&self) {
        let start = self.ok("signin.start", json!({})).await;
        self.ok(
            "fake.approve_device",
            json!({"user_code": start["user_code"]}),
        )
        .await;
        self.ok("signin.poll", json!({})).await;
    }

    async fn send(&self, kind: &str) -> Value {
        let events = json!([{"type": format!("example-app.{kind}")}]);
        self.ok("events.send", json!({"events": events})).await
    }

    /// What arrived at the hub and at the cloud, as `type:seq`.
    async fn arrived(&self) -> (Vec<String>, Vec<String>) {
        let st = self.ok("fake.state", json!({})).await["state"].clone();
        let list = |k: &str| -> Vec<String> {
            let events = st[k].as_array().unwrap().iter();
            events
                .map(|e| format!("{}:{}", e["type"].as_str().unwrap(), e["seq"]))
                .collect()
        };
        (list("relay_ingested"), list("events"))
    }

    async fn tokens_given(&self) -> usize {
        let st = self.ok("fake.state", json!({})).await;
        let tokens = &st["state"]["relay_event_tokens"];
        tokens.as_object().unwrap().len()
    }

    fn file(&self) -> std::path::PathBuf {
        self.dir.path().join("state/events-hub.json")
    }

    fn kept(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.file()).unwrap()).unwrap()
    }

    fn keep(&self, v: &Value) {
        std::fs::write(self.file(), v.to_string()).unwrap();
    }
}

#[tokio::test]
async fn a_configured_hub_gets_the_events_with_one_token_across_calls() {
    let h = HubCalls::new().await;
    assert_eq!(h.ok("events.configure", json!({})).await["hub"], "off");
    h.ok("events.configure", json!({"hub": "auto"})).await;
    assert_eq!(h.ok("events.configure", json!({})).await["hub"], "auto");

    // Nobody is signed in: the hub needs no sign-in.
    let sent = h.send("a.one").await;
    assert_eq!(
        (&sent["delivered"], &sent["pending"]),
        (&json!(1), &json!(0))
    );
    assert_eq!(
        sent["hub"],
        json!({"relay_device_id": "relay-1", "away": null})
    );
    let token = h.kept()["kept"]["session"]["token"][1].clone();
    assert!(!sent.to_string().contains(token.as_str().unwrap()));
    h.send("a.two").await;
    let (hub, cloud) = h.arrived().await;
    assert_eq!(hub, ["example-app.a.one:1", "example-app.a.two:2"]);
    assert!(cloud.is_empty());
    assert_eq!(h.tokens_given().await, 1);
    assert_eq!(h.kept()["kept"]["session"]["token"][1], token);

    // An expired token is renewed on the certificate kept.
    let mut kept = h.kept();
    kept["kept"]["session"]["token"][2] = json!(1);
    h.keep(&kept);
    assert_eq!(h.send("a.three").await["delivered"], 1);
    assert_eq!(h.tokens_given().await, 2);
    let grants = h.ok("instance.relay.list", json!({})).await;
    assert_eq!(grants["grants"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn an_away_hub_is_left_alone_between_calls_and_then_tried_again() {
    let h = HubCalls::new().await;
    h.sign_in().await;
    h.ok("events.configure", json!({"hub": "auto"})).await;
    h.set(json!({"relay_unreachable": true})).await;
    let sent = h.send("a.one").await;
    assert_eq!(sent["delivered"], 1);
    assert_eq!(sent["hub"]["away"]["code"], "network");
    let until = sent["hub"]["away"]["until"].as_i64().unwrap();
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() as i64;
    assert!((now + 290..=now + 301).contains(&until), "{until} at {now}");

    // Back, but not tried before the five minutes are over.
    h.set(json!({"relay_unreachable": false})).await;
    let sent = h.send("a.two").await;
    let still = sent["hub"]["away"]["until"].as_i64().unwrap();
    assert!((until - 1..=until + 1).contains(&still), "{still}, {until}");
    let mut kept = h.kept();
    kept["kept"]["away"]["until"] = json!(now - 1);
    h.keep(&kept);
    let sent = h.send("a.three").await;
    assert_eq!(
        sent["hub"],
        json!({"relay_device_id": "relay-1", "away": null})
    );
    let (hub, cloud) = h.arrived().await;
    assert_eq!(hub, ["example-app.a.three:3"]);
    assert_eq!(cloud, ["example-app.a.one:1", "example-app.a.two:2"]);

    // Choosing again ends a wait at once, and off is no hub at all.
    h.set(json!({"relay_unreachable": true})).await;
    h.send("a.four").await;
    h.set(json!({"relay_unreachable": false})).await;
    h.ok("events.configure", json!({"hub": "auto"})).await;
    h.send("a.five").await;
    h.ok("events.configure", json!({"hub": "off"})).await;
    assert!(!h.file().exists());
    assert!(h.send("a.six").await.get("hub").is_none());
    let (hub, cloud) = h.arrived().await;
    assert_eq!(hub, ["example-app.a.three:3", "example-app.a.five:5"]);
    assert_eq!(cloud[2..], ["example-app.a.four:4", "example-app.a.six:6"]);
}

#[tokio::test]
async fn with_no_hub_and_no_cloud_events_wait_for_whichever_comes_first() {
    let h = HubCalls::new().await;
    h.ok("events.configure", json!({"hub": "auto"})).await;
    h.set(json!({"relay_unreachable": true})).await;
    let sent = h.send("a.one").await;
    assert_eq!(sent["pending"], 1);
    assert_eq!(sent["delivery_error"]["code"], "no_sign_in");
    let none = h.ok("events.flush", json!({"collectors": []})).await;
    assert_eq!(none["pending"], 1);
    assert_eq!(none["delivery_error"]["code"], "network");
    h.sign_in().await;
    assert_eq!(h.ok("events.flush", json!({})).await["delivered"], 1);
    assert_eq!(h.arrived().await.1, ["example-app.a.one:1"]);
}

/// The token goes only to the certificate it was given on, whichever process
/// sends it.
#[tokio::test]
async fn a_kept_token_never_goes_to_another_certificate() {
    let h = HubCalls::new().await;
    h.ok("events.configure", json!({"hub": "auto"})).await;
    h.send("a.one").await;
    let before = h.kept()["kept"]["session"].clone();
    h.set(json!({"relay_certificate": "ab".repeat(32)})).await;
    assert_eq!(h.send("a.two").await["delivered"], 1);
    let after = h.kept()["kept"]["session"].clone();
    assert_eq!(after["certificate"], "ab".repeat(32));
    assert_ne!(after["token"][1], before["token"][1]);
    assert_eq!(h.tokens_given().await, 2);
}

#[tokio::test]
async fn a_named_hub_isnt_searched_for_and_what_doesnt_fit_a_hub_is_refused() {
    let h = HubCalls::new().await;
    for bad in [
        json!("on"),
        json!({"host": "10.0.0.2"}),
        json!({"id": "relay-1", "host": "10.0.0.2", "port": 70000}),
    ] {
        h.refused("events.configure", json!({"hub": bad})).await;
    }
    h.refused("events.configure", json!({"hub": "auto", "keys": {}}))
        .await;
    assert!(!h.file().exists());

    // The hub named, not the one a search would find.
    for (id, takes) in [("relay-2", false), ("relay-1", true)] {
        h.ok(
            "events.configure",
            json!({"hub": {"id": id, "host": "relay.fake.test"}}),
        )
        .await;
        let sent = h.send("a.one").await;
        assert_eq!(sent["hub"]["away"].is_null(), takes, "{sent}");
    }
    assert_eq!(h.arrived().await.0.len(), 2);

    let own = json!([{"url": "https://events.example.test", "auth": "token", "token": "t"}]);
    h.refused("events.flush", json!({"collectors": own})).await;
    let two = json!([{"url": "https://a.test"}, {"url": "https://b.test"}]);
    h.refused("events.flush", json!({"collectors": two})).await;

    // Another product's events never go to the hub.
    let other = json!([{
        "envelope": 1, "id": "01JBX6YQ3Z8N4E2R7T5W9K0M1P", "occurred_at": "2026-10-30T19:42:07Z",
        "source": {"product": "other-app", "version": "1", "instance": "i1"},
        "type": "other-app.a.one", "severity": "info",
    }]);
    h.refused("events.relay", json!({"events": other})).await;
    h.ok("events.configure", json!({"hub": "off"})).await;
    h.sign_in().await;
    h.ok("events.relay", json!({"events": other, "flush": false}))
        .await;
    h.refused("events.configure", json!({"hub": "auto"})).await;
    assert_eq!(h.ok("events.clear", json!({})).await["cleared"], 1);
    h.ok("events.configure", json!({"hub": "auto"})).await;
}

/// A token for another product is a wrong setup: the batch is dropped, and
/// the helper says so on stderr.
#[tokio::test]
async fn a_token_for_another_product_is_said_aloud() {
    let h = HubCalls::new().await;
    h.ok("events.configure", json!({"hub": "auto"})).await;
    h.set(json!({"relay_refusals": [["events", 403, "wrong_product", null]]}))
        .await;
    let mut input = h.base.clone();
    input["events"] = json!([{"type": "example-app.a.one"}]);
    let path = h.dir.path().join("input.json");
    std::fs::write(&path, input.to_string()).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_meros-client"))
        .args(["events.send", "--input"])
        .arg(&path)
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["refused"], 1, "{v}");
    assert_eq!(v["delivery_error"]["code"], "wrong_product");
    let said = String::from_utf8(out.stderr).unwrap();
    assert!(said.contains("wrong_product") && said.contains("example-app"));
    assert!(!said.contains("relay-events-"), "{said}");
}
