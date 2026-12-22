//! What an account holds, online and off: the kept answer, its 30 days of
//! grace, and what is never answered from the cache.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use common::ISSUER;
use meros_client::{
    BoxFuture, ENTITLEMENT_GRACE_SECS, EntitlementAnswer, EntitlementCache, Error, HttpRequest,
    HttpResponse, MerosCloud, StaticToken, Transport,
};
use serde_json::{Value, json};

/// A service with one answer, which can go offline.
struct Service(Mutex<Option<(u16, Value)>>);

impl Transport for Service {
    fn send(&self, _r: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, Error>> {
        let answer = self.0.lock().unwrap().clone();
        Box::pin(async move {
            match answer {
                Some((status, body)) => Ok(HttpResponse::json(status, &body)),
                None => Err(Error::new(None, "network", "No connection: test.")),
            }
        })
    }
}

#[derive(Default)]
struct Kept(Mutex<HashMap<String, EntitlementAnswer>>);

impl EntitlementCache for Kept {
    fn read(&self, product: &str, account: Option<&str>) -> Option<EntitlementAnswer> {
        let kept = self.0.lock().unwrap();
        kept.get(&format!("{product}/{account:?}")).cloned()
    }
    fn write(
        &self,
        product: &str,
        account: Option<&str>,
        answer: &EntitlementAnswer,
    ) -> Result<(), Error> {
        let key = format!("{product}/{account:?}");
        self.0.lock().unwrap().insert(key, answer.clone());
        Ok(())
    }
}

/// 2026-10-17T12:00:00Z, when the test's entitlement expires.
const EXPIRES: i64 = 1_792_238_400;

fn answer() -> Value {
    json!({
        "product": "example-app", "account_id": "acct-1",
        "features": {"example-app.sync": true, "example-app.off": false, "tier": "pro"},
        "entitlements": [
            {"sku": "b", "expires_at": "2027-10-17T12:00:00Z"},
            {"sku": "a", "expires_at": "2026-10-17T12:00:00Z"},
            {"sku": "c", "expires_at": null},
        ],
    })
}

fn cloud(service: &Arc<Service>, kept: &Arc<Kept>, now: i64) -> MerosCloud {
    MerosCloud::new(ISSUER, service.clone(), Arc::new(StaticToken("at".into())))
        .with_entitlement_cache(kept.clone())
        .with_clock(move || now)
}

#[tokio::test]
async fn the_last_answer_stands_offline_through_its_grace() {
    let service = Arc::new(Service(Mutex::new(Some((200, answer())))));
    let kept = Arc::new(Kept::default());
    let live = cloud(&service, &kept, EXPIRES - 60)
        .held_entitlements("example-app", None)
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&live.answer).unwrap(),
        json!({
            "account_id": "acct-1", "features": ["example-app.sync"], "tier": "pro",
            "expires_at": "2026-10-17T12:00:00Z", "fetched_at": EXPIRES - 60,
        })
    );
    assert_eq!(
        (live.cached, live.in_grace, live.lapsed),
        (false, false, false)
    );

    *service.0.lock().unwrap() = None;
    for (now, in_grace, lapsed) in [
        (EXPIRES, false, false),
        (EXPIRES + 1, true, false),
        (EXPIRES + ENTITLEMENT_GRACE_SECS - 1, true, false),
        (EXPIRES + ENTITLEMENT_GRACE_SECS, false, true),
    ] {
        let h = cloud(&service, &kept, now)
            .held_entitlements("example-app", None)
            .await
            .unwrap();
        assert_eq!((h.cached, h.in_grace, h.lapsed), (true, in_grace, lapsed));
        assert_eq!(h.held().is_empty(), lapsed);
        assert_eq!(h.answer, live.answer);
    }
}

#[tokio::test]
async fn refusals_and_other_accounts_are_never_answered_from_the_cache() {
    let service = Arc::new(Service(Mutex::new(Some((200, answer())))));
    let kept = Arc::new(Kept::default());
    let c = cloud(&service, &kept, EXPIRES);
    c.held_entitlements("example-app", None).await.unwrap();

    *service.0.lock().unwrap() = Some((403, json!({"error": "forbidden", "message": "No."})));
    let e = c.held_entitlements("example-app", None).await.unwrap_err();
    assert_eq!(e.code, "forbidden");

    *service.0.lock().unwrap() = None;
    let e = c
        .held_entitlements("example-app", Some("acct-2"))
        .await
        .unwrap_err();
    assert!(e.offline());
    let e = c.held_entitlements("other-app", None).await.unwrap_err();
    assert!(e.offline());
}
