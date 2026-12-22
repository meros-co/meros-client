//! The services an app runs on, set up once from one configuration: the
//! license, sign-in, cloud and support clients over one transport, one
//! device and one session, and [`ServiceSlot`], the place an app's bridge
//! keeps them.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, RwLock};

use serde_json::{Map, Value};

use crate::{
    AuthConfig, LicenseClient, LicenseConfig, LicenseDevice, MerosAuth, MerosCloud, MerosUser,
    SupportApi, TokenStore, Transport,
};

/// Where the services are and who is asking. The app supplies every host and
/// client id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceConfig {
    /// The product's device base, such as `https://<host>/app/<product>`.
    pub license_base: String,
    pub app_name: String,
    pub app_version: String,
    /// The origin of Sign in with Meros and Meros Cloud. An app with no
    /// sign-in leaves this and the fields below empty, and uses only
    /// `license` and `support`.
    pub issuer: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
}

/// What the services tell the app about, as it happens.
#[derive(Clone)]
pub struct Hooks {
    /// The device's entitlement changed (activated, claimed, renewed,
    /// released, dropped), and how many times it has by now.
    pub entitlement_changed: Arc<dyn Fn(u64) + Send + Sync>,
    /// The device is known to the service: register its push token now
    /// ([`LicenseClient::on_activated`]).
    pub activated: Arc<dyn Fn() + Send + Sync>,
    /// Signed in (the user) or out (None), including a session the issuer
    /// ended during a refresh.
    pub user_changed: Arc<dyn Fn(Option<MerosUser>) + Send + Sync>,
}

impl Default for Hooks {
    /// Hooks that do nothing.
    fn default() -> Hooks {
        Hooks {
            entitlement_changed: Arc::new(|_| {}),
            activated: Arc::new(|| {}),
            user_changed: Arc::new(|_| {}),
        }
    }
}

/// An app's clients. A support request the service refuses with
/// `unknown_device` drops the license, as the license requests do: it isn't
/// one the service knows.
pub struct Services {
    pub license: Arc<LicenseClient>,
    pub auth: Arc<MerosAuth>,
    pub cloud: MerosCloud,
    pub support: SupportApi,
    changes: Arc<AtomicU64>,
}

impl Services {
    pub fn new(
        config: ServiceConfig,
        transport: Arc<dyn Transport>,
        device: Arc<dyn LicenseDevice>,
        tokens: Arc<dyn TokenStore>,
        hooks: Hooks,
    ) -> Services {
        Services::counting(config, transport, device, tokens, hooks, Arc::default())
    }

    fn counting(
        config: ServiceConfig,
        transport: Arc<dyn Transport>,
        device: Arc<dyn LicenseDevice>,
        tokens: Arc<dyn TokenStore>,
        hooks: Hooks,
        changes: Arc<AtomicU64>,
    ) -> Services {
        let counter = changes.clone();
        let Hooks {
            entitlement_changed,
            activated,
            user_changed,
        } = hooks;
        let license = Arc::new(
            LicenseClient::new(
                LicenseConfig {
                    base_url: config.license_base.clone(),
                    app_name: config.app_name,
                    app_version: config.app_version.clone(),
                },
                transport.clone(),
                device.clone(),
            )
            .on_changed(move || entitlement_changed(count(&counter)))
            .on_activated(move || activated()),
        );
        let auth = Arc::new(
            MerosAuth::new(
                AuthConfig {
                    issuer: config.issuer.clone(),
                    client_id: config.client_id,
                    redirect_uri: config.redirect_uri,
                    scopes: config.scopes,
                },
                transport.clone(),
                tokens,
            )
            .on_user_changed(move |user| user_changed(user)),
        );
        let cloud = MerosCloud::new(config.issuer, transport.clone(), auth.clone());
        let held = license.clone();
        let support = SupportApi::new(config.license_base, config.app_version, transport, device)
            .on_device_rejected(move |code| {
                if code == "unknown_device" {
                    held.drop_entitlement();
                }
            });
        Services {
            license,
            auth,
            cloud,
            support,
            changes,
        }
    }

    /// How many times the device's entitlement has changed.
    pub fn entitlement_changes(&self) -> u64 {
        self.changes.load(Ordering::SeqCst)
    }
}

fn count(changes: &AtomicU64) -> u64 {
    changes.fetch_add(1, Ordering::SeqCst) + 1
}

/// The app's [`Services`], for a `static`. Until [`install`](Self::install)
/// there are none, and what must work without them (dropping the license, a
/// quiet renewal) still does. The change count goes on across installs, so a
/// listener never sees it repeat.
pub struct ServiceSlot {
    services: RwLock<Option<Arc<Services>>>,
    changes: LazyLock<Arc<AtomicU64>>,
}

impl Default for ServiceSlot {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceSlot {
    pub const fn new() -> ServiceSlot {
        ServiceSlot {
            services: RwLock::new(None),
            changes: LazyLock::new(Arc::default),
        }
    }

    /// Sets the services up. A second call replaces the first; requests
    /// already running finish on the services they started with.
    pub fn install(
        &self,
        config: ServiceConfig,
        transport: Arc<dyn Transport>,
        device: Arc<dyn LicenseDevice>,
        tokens: Arc<dyn TokenStore>,
        hooks: Hooks,
    ) -> Arc<Services> {
        let changes = LazyLock::force(&self.changes).clone();
        let services = Arc::new(Services::counting(
            config, transport, device, tokens, hooks, changes,
        ));
        *self.services.write().unwrap() = Some(services.clone());
        services
    }

    /// The services; None before [`install`](Self::install), for which the
    /// app has its own error.
    pub fn get(&self) -> Option<Arc<Services>> {
        self.services.read().unwrap().clone()
    }

    /// [`LicenseClient::renew`]; false when nothing is installed.
    pub async fn renew(&self, device_info: Map<String, Value>) -> bool {
        match self.get() {
            Some(s) => s.license.renew(device_info).await,
            None => false,
        }
    }

    /// Drops the stored entitlement and reports the change. With nothing
    /// installed, clears `device` and tells `changed` instead.
    pub fn drop_entitlement(&self, device: &dyn LicenseDevice, changed: impl FnOnce(u64)) {
        match self.get() {
            Some(s) => s.license.drop_entitlement(),
            None => {
                device.clear_token();
                changed(count(&self.changes));
            }
        }
    }

    /// How many times the device's entitlement has changed.
    pub fn entitlement_changes(&self) -> u64 {
        self.changes.load(Ordering::SeqCst)
    }
}
