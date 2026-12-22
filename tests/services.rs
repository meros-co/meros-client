//! An app's services set up together, and the slot its bridge keeps them in.

use std::sync::{Arc, Mutex};

use meros_client::fake::FakeMeros;
use meros_client::testing::TestDevice;
use meros_client::{
    Hooks, LicenseDevice, MemoryTokenStore, MerosUser, ServiceConfig, ServiceSlot, Services,
    SignInClaim, StaticToken,
};
use serde_json::{Map, json};

fn config() -> ServiceConfig {
    ServiceConfig {
        license_base: "https://meros.test/app/example-app".into(),
        app_name: "Example".into(),
        app_version: "1.0.0".into(),
        issuer: "https://meros.test".into(),
        client_id: "client-1".into(),
        redirect_uri: "example-app://oauth/callback".into(),
        scopes: ["openid", "offline_access", "entitlements:read"]
            .map(String::from)
            .to_vec(),
    }
}

struct Phone {
    services: Services,
    device: Arc<TestDevice>,
}

fn phone(fake: &Arc<FakeMeros>, id: &str, name: &str) -> Phone {
    let mut device = TestDevice::new(id);
    device.name = Some(name.into());
    device.model = "SM-S926U".into();
    let device = Arc::new(device);
    let services = Services::new(
        config(),
        fake.clone(),
        device.clone(),
        Arc::new(MemoryTokenStore::default()),
        Hooks::default(),
    );
    Phone { services, device }
}

async fn sign_in(fake: &FakeMeros, p: &Phone) {
    let page = p.services.auth.begin_sign_in().await;
    let back = fake.approve(&page);
    assert!(p.services.auth.is_callback(&back));
    p.services.auth.complete_sign_in(&back).await.unwrap();
}

#[tokio::test]
async fn signing_in_claims_pro_and_lists_this_phone() {
    let fake = FakeMeros::new();
    fake.state().free_seats = 1;
    let p = phone(&fake, "d1", "Galaxy S24+");
    sign_in(&fake, &p).await;

    let before = p.services.entitlement_changes();
    p.services
        .license
        .claim_with_account(p.services.auth.as_ref(), None)
        .await
        .unwrap();
    assert!(p.device.token().is_some());
    assert!(p.services.entitlement_changes() > before);

    let seats = p
        .services
        .license
        .seats(p.services.auth.as_ref())
        .await
        .unwrap();
    let seat = seats.single();
    assert_eq!(
        (seat.device_id.as_str(), seat.name.as_str()),
        ("d1", "Galaxy S24+")
    );
    assert_eq!(seat.model, "SM-S926U");
}

#[tokio::test]
async fn signing_in_and_out_is_reported() {
    let fake = FakeMeros::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let services = Services::new(
        config(),
        fake.clone(),
        Arc::new(TestDevice::new("d1")),
        Arc::new(MemoryTokenStore::default()),
        Hooks {
            user_changed: Arc::new(move |u: Option<MerosUser>| {
                log.lock().unwrap().push(u.is_some())
            }),
            ..Hooks::default()
        },
    );
    let back = fake.approve(&services.auth.begin_sign_in().await);
    services.auth.complete_sign_in(&back).await.unwrap();
    services.auth.sign_out().await;
    assert_eq!(*seen.lock().unwrap(), [true, false]);
}

#[tokio::test]
async fn a_lost_phone_is_released_and_its_license_moves() {
    let fake = FakeMeros::new();
    fake.state().free_seats = 1;
    let lost = phone(&fake, "lost", "Old phone");
    sign_in(&fake, &lost).await;
    let auth = lost.services.auth.as_ref();
    lost.services
        .license
        .claim_with_account(auth, None)
        .await
        .unwrap();

    let next = phone(&fake, "new", "Galaxy S24+");
    sign_in(&fake, &next).await;
    let auth = next.services.auth.as_ref();
    let refused = next.services.license.claim_with_account(auth, None).await;
    assert!(refused.unwrap_err().no_seats());

    let seat = next
        .services
        .license
        .seats(auth)
        .await
        .unwrap()
        .single()
        .clone();
    assert!(seat.can_release);
    next.services
        .license
        .release_seat(auth, seat.seat_id)
        .await
        .unwrap();
    assert!(fake.state().released.contains("lost"));
    next.services
        .license
        .claim_with_account(auth, None)
        .await
        .unwrap();
    assert!(next.device.token().is_some());
}

#[tokio::test]
async fn signing_in_adopts_a_license_no_account_owns() {
    let fake = FakeMeros::new();
    {
        let mut st = fake.state();
        st.license_keys.insert("GUEST-1".into());
        st.unowned_keys.insert("GUEST-1".into());
    }
    let p = phone(&fake, "d1", "Galaxy S24+");
    p.services.license.activate("GUEST-1", None).await.unwrap();
    sign_in(&fake, &p).await;

    let auth = p.services.auth.as_ref();
    let adopted = p.services.license.adopt_after_sign_in(auth, None).await;
    assert_eq!(adopted.unwrap(), SignInClaim::Claimed);
    let seats = p.services.license.seats(auth).await.unwrap();
    assert_eq!(seats.single().device_id, "d1");
}

#[tokio::test]
async fn signing_in_without_a_license_claims_nothing() {
    let fake = FakeMeros::new();
    fake.state().free_seats = 1;
    let p = phone(&fake, "d1", "Galaxy S24+");
    sign_in(&fake, &p).await;
    let auth = p.services.auth.as_ref();
    let adopted = p.services.license.adopt_after_sign_in(auth, None).await;
    assert_eq!(adopted.unwrap(), SignInClaim::NotLicensed);
    assert!(fake.requests_to("/v1/account/claim").is_empty());
}

#[tokio::test]
async fn refusals_keep_their_codes() {
    let fake = FakeMeros::new();
    fake.state().free_seats = 1;
    let p = phone(&fake, "d1", "Galaxy S24+");
    sign_in(&fake, &p).await;
    for code in [
        "email_not_verified",
        "two_factor_required",
        "device_id_in_use",
    ] {
        fake.state().claim_refusal = Some((403, code.into()));
        let e = p
            .services
            .license
            .claim_with_account(p.services.auth.as_ref(), None)
            .await
            .unwrap_err();
        assert_eq!(e.code, code);
    }
    let stale = StaticToken("stale".into());
    let e = p.services.license.seats(&stale).await.unwrap_err();
    assert!(e.unauthenticated());
}

#[tokio::test]
async fn an_expired_sign_in_is_renewed_once() {
    let fake = FakeMeros::new();
    fake.state().free_seats = 1;
    let p = phone(&fake, "d1", "Galaxy S24+");
    sign_in(&fake, &p).await;
    fake.state().expire_access_tokens();
    p.services
        .license
        .claim_with_account(p.services.auth.as_ref(), None)
        .await
        .unwrap();
    fake.state().expire_access_tokens();
    assert_eq!(p.services.cloud.accounts().await.unwrap().len(), 1);
}

#[tokio::test]
async fn backups_conflict_with_the_current_head() {
    let fake = FakeMeros::new();
    fake.state()
        .features
        .insert("example-app.backup.history".into());
    let p = phone(&fake, "d1", "Galaxy S24+");
    sign_in(&fake, &p).await;
    let cloud = &p.services.cloud;
    let body = |n: i64| {
        let mut m = Map::new();
        m.insert("n".into(), json!(n));
        m
    };
    let v1 = cloud
        .put_doc("example-app", "backups", "main", body(1), None, None)
        .await
        .unwrap();
    cloud
        .put_doc("example-app", "backups", "main", body(2), Some(v1), None)
        .await
        .unwrap();
    let e = cloud
        .put_doc("example-app", "backups", "main", body(3), Some(v1), None)
        .await
        .unwrap_err();
    assert!(e.conflict());
    assert_eq!(e.head_version, Some(v1 + 1));
    let versions = cloud
        .doc_versions("example-app", "backups", "main", None)
        .await
        .unwrap();
    assert_eq!(versions.len(), 2);
}

#[tokio::test]
async fn support_needs_a_known_device_and_drops_a_foreign_license() {
    let fake = FakeMeros::new();
    fake.state().license_keys.insert("PRO-1".into());
    let p = phone(&fake, "d1", "Galaxy S24+");
    p.services.license.activate("PRO-1", None).await.unwrap();
    let t = p
        .services
        .support
        .create("Low reading", "10 dB low", Some("App: 1.0.0"))
        .await
        .unwrap();
    assert_eq!(p.services.support.list().await.unwrap()[0].id, t.id);

    // meros.co forgets the device: support's refusal drops the license.
    fake.state().devices.clear();
    let changes = p.services.entitlement_changes();
    let e = p.services.support.list().await.unwrap_err();
    assert_eq!(e.code, "unknown_device");
    assert!(p.device.token().is_none());
    assert!(p.services.entitlement_changes() > changes);
}

trait Single<T> {
    fn single(&self) -> &T;
}

impl<T> Single<T> for Vec<T> {
    fn single(&self) -> &T {
        assert_eq!(self.len(), 1);
        &self[0]
    }
}

#[tokio::test]
async fn activation_is_reported_after_the_change_it_made() {
    let fake = FakeMeros::new();
    fake.state().license_keys.insert("PRO-1".into());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (changed, activated) = (seen.clone(), seen.clone());
    let services = Services::new(
        config(),
        fake.clone(),
        Arc::new(TestDevice::new("d1")),
        Arc::new(MemoryTokenStore::default()),
        Hooks {
            entitlement_changed: Arc::new(move |n| {
                changed.lock().unwrap().push(format!("changed {n}"))
            }),
            activated: Arc::new(move || activated.lock().unwrap().push("activated".into())),
            ..Hooks::default()
        },
    );
    services.license.activate("PRO-1", None).await.unwrap();
    services.license.release().await.unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        ["changed 1", "activated", "changed 2"]
    );
}

fn install(slot: &ServiceSlot, fake: &Arc<FakeMeros>, device: &Arc<TestDevice>, base: &str) {
    slot.install(
        ServiceConfig {
            license_base: base.into(),
            ..config()
        },
        fake.clone(),
        device.clone(),
        Arc::new(MemoryTokenStore::default()),
        Hooks::default(),
    );
}

#[tokio::test]
async fn a_slot_works_before_anything_is_installed() {
    static SLOT: ServiceSlot = ServiceSlot::new();
    let device = TestDevice::new("d1");
    device.apply_token("held").unwrap();
    assert!(SLOT.get().is_none());
    assert!(!SLOT.renew(Map::new()).await);
    let mut told = 0;
    SLOT.drop_entitlement(&device, |n| told = n);
    assert!(device.token().is_none());
    assert_eq!((told, SLOT.entitlement_changes()), (1, 1));
}

#[tokio::test]
async fn a_second_install_replaces_the_first_and_keeps_counting() {
    let fake = FakeMeros::new();
    fake.state().license_keys.insert("PRO-1".into());
    let slot = ServiceSlot::new();
    let device = Arc::new(TestDevice::new("d1"));
    install(&slot, &fake, &device, "https://meros.test/app/example-app");
    let first = slot.get().unwrap();
    first.license.activate("PRO-1", None).await.unwrap();
    assert!(slot.renew(Map::new()).await);
    assert_eq!(slot.entitlement_changes(), 2);

    install(&slot, &fake, &device, "https://other.test/app/example-app");
    let second = slot.get().unwrap();
    assert!(!Arc::ptr_eq(&first, &second));
    assert_eq!(
        second.license.config.base_url,
        "https://other.test/app/example-app"
    );
    assert_eq!(slot.entitlement_changes(), 2);
    slot.drop_entitlement(device.as_ref(), |_| panic!("installed"));
    assert_eq!(slot.entitlement_changes(), 3);
    // What still runs on the first counts with the second.
    first.license.drop_entitlement();
    assert_eq!(slot.entitlement_changes(), 4);
}
