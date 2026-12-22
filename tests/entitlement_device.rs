//! [`EntitlementDevice`]: a meros-entitlement Store as the clients' device,
//! signing every kind of request itself.

mod common;

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use meros_client::fake::{ENTITLEMENT_KID, FakeMeros, entitlement_keys};
use meros_client::{
    DeviceSigner, EntitlementDevice, LicenseClient, LicenseConfig, LicenseDevice, MerosCloud,
    StaticToken,
};
use meros_entitlement::Store;
use serde_json::Value;

fn store(dir: &tempfile::TempDir) -> Arc<Store<Value>> {
    let keys = vec![(ENTITLEMENT_KID.to_string(), entitlement_keys()[0].1.clone())];
    let store = Store::with_keys(keys, || Value::Null);
    store.init(dir.path().to_str().unwrap());
    Arc::new(store)
}

#[test]
fn it_signs_messages_with_the_stores_key() {
    let dir = tempfile::tempdir().unwrap();
    let device = EntitlementDevice::shared(store(&dir), "Rig", None);
    let id = device.identity().unwrap();
    let sig = device.sign_message("POST|/oauth/par|a|b").unwrap();
    let key: [u8; 32] = URL_SAFE_NO_PAD
        .decode(id.pubkey)
        .unwrap()
        .try_into()
        .unwrap();
    let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(sig).unwrap()).unwrap();
    VerifyingKey::from_bytes(&key)
        .unwrap()
        .verify(b"POST|/oauth/par|a|b", &sig)
        .unwrap();
}

/// A license through a Store made at run time: activated, held, released.
#[tokio::test]
async fn a_run_time_store_activates_and_releases() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeMeros::new();
    {
        let mut st = fake.state();
        st.signed_tokens = true;
        st.license_keys.insert("KEY-1".into());
        st.clock = meros_client::http::unix_now();
    }
    let store = store(&dir);
    let device = Arc::new(EntitlementDevice::shared(store.clone(), "Rig", None));
    let client = LicenseClient::new(
        LicenseConfig {
            base_url: BASE.into(),
            app_name: "Example".into(),
            app_version: "1.0".into(),
        },
        fake.clone(),
        device.clone(),
    );
    client.activate("KEY-1", None).await.unwrap();
    assert!(device.has_entitlement());
    assert_eq!(
        store.current().unwrap().1.device_id,
        device.identity().unwrap().id
    );
    client.release().await.unwrap();
    assert!(!device.has_entitlement());
}

/// The forms signed over their body hash, which need `sign_message`: without
/// it the request is refused here, before anything is sent.
#[tokio::test]
async fn it_signs_the_registration_form() {
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeMeros::new();
    let device = EntitlementDevice::shared(store(&dir), "Rig", None);
    let cloud = MerosCloud::new(ISSUER, fake.clone(), Arc::new(StaticToken("at".into())));
    let _ = cloud
        .register_device("example-app", &device, Some("Rig 1"), None)
        .await;
    let sent = &fake.requests_to("/v1/device/register")[0];
    let fields = sent.form_fields();
    assert_eq!(fields.last().unwrap().0, "sig");
    assert!(
        fields
            .iter()
            .any(|(k, v)| k == "device_id" && *v == device.identity().unwrap().id)
    );
}
