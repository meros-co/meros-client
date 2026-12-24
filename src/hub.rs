//! Sending events to a local hub (feature `channel`): a server of the
//! user's own on the LAN that takes their products' events, found by
//! DNS-SD, with no token to paste.
//!
//! [`LocalHub`] is the [`EventHub`] an [`Emitter`](crate::Emitter) sends to
//! while there is one. The hub is a relay (see [`crate::channel`]) whose
//! record says it takes events. The instance hands it a
//! [`RelayGrant`] that allows events and asks it for a
//! token ([`InstanceClient::relay_events_token`]). The answer proves, with
//! the product's signing key, that the hub is in the instance's own account
//! and, with the hub's key, that the token was given on this very
//! connection. The hub's certificate may be self-signed, so nothing is
//! trusted because of TLS alone: the first certificate seen is the only one
//! the connection takes ([`HubConnector`]), and the token goes nowhere else.
//!
//! A hub that can't be found or reached, answers `5xx`, refuses the
//! instance, or doesn't pass the checks is away: events go to the cloud, and
//! the hub is looked for again after [`HubOptions::retry_after`]. One behind
//! a proxy that ends TLS never passes (`certificate_mismatch`); such a site
//! gives its products a token for an ordinary
//! [`Collector`](crate::Collector).

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::Error;
#[cfg(feature = "reqwest")]
use crate::channel;
use crate::channel::{GrantStore, RelayEndpoint, RelayFinder, usable_grant};
use crate::events::{Envelope, EventHub, HubAnswer};
use crate::http::{BoxFuture, HttpRequest, HttpResponse, Transport, unix_now};
use crate::instance::{EventsToken, InstanceClient, RelayGrant, RelayLink, RelayUses};
use crate::requests::with_bearer;

/// HTTPS to one hub. The first certificate it sees is the only one it takes
/// from then on: a request that would go to another fails as `network`.
pub trait HubConnection: Transport {
    /// Lowercase hex SHA-256 of that certificate (DER); None before the
    /// first request.
    fn certificate(&self) -> Option<String>;
}

/// Opens connections to hubs.
pub trait HubConnector: Send + Sync {
    /// A new connection, which has seen no certificate yet.
    fn open(&self) -> Result<Arc<dyn HubConnection>, Error>;

    /// A connection that takes only the certificate with this SHA-256, seen
    /// by an earlier process (see [`LocalHub::resume`]). The default can't,
    /// and the hub is looked for afresh.
    fn reopen(&self, _certificate: &str) -> Result<Arc<dyn HubConnection>, Error> {
        Err(Error::network("this connector keeps no certificate"))
    }
}

/// Real HTTPS, taking any certificate first and only that one afterwards.
/// It follows no redirect and uses no proxy: the token is for the hub.
#[cfg(feature = "reqwest")]
#[derive(Default)]
pub struct LanHubConnector;

#[cfg(feature = "reqwest")]
struct LanHubConnection {
    first: channel::FirstCertificate,
    transport: crate::ReqwestTransport,
}

#[cfg(feature = "reqwest")]
impl HubConnector for LanHubConnector {
    fn open(&self) -> Result<Arc<dyn HubConnection>, Error> {
        LanHubConnection::taking(channel::FirstCertificate::default())
    }

    fn reopen(&self, certificate: &str) -> Result<Arc<dyn HubConnection>, Error> {
        LanHubConnection::taking(Arc::new(certificate.to_string().into()))
    }
}

#[cfg(feature = "reqwest")]
impl LanHubConnection {
    fn taking(first: channel::FirstCertificate) -> Result<Arc<dyn HubConnection>, Error> {
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(channel::lan_tls(Some(first.clone()))?)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(Error::network)?;
        Ok(Arc::new(LanHubConnection {
            first,
            transport: crate::ReqwestTransport::with_client(client),
        }))
    }
}

#[cfg(feature = "reqwest")]
impl Transport for LanHubConnection {
    fn send(&self, request: HttpRequest) -> BoxFuture<'_, Result<HttpResponse, Error>> {
        self.transport.send(request)
    }
}

#[cfg(feature = "reqwest")]
impl HubConnection for LanHubConnection {
    fn certificate(&self) -> Option<String> {
        self.first.get().cloned()
    }
}

/// How the hub is found and reached.
pub struct HubOptions {
    /// Asked with [`RelayFinder::find_for_events`]; a
    /// [`KnownRelay`](crate::channel::KnownRelay) for a hub the user
    /// configured.
    pub finder: Arc<dyn RelayFinder>,
    pub connector: Arc<dyn HubConnector>,
    /// The same store the instance's channel uses, if it has one: a hub
    /// keeps one grant of an instance.
    pub grants: Arc<dyn GrantStore>,
    /// How long a hub that is away is left alone before looking again.
    pub retry_after: Duration,
}

impl HubOptions {
    /// DNS-SD discovery and HTTPS, looking again after five minutes.
    #[cfg(all(feature = "mdns", feature = "reqwest"))]
    pub fn lan(grants: Arc<dyn GrantStore>) -> HubOptions {
        HubOptions {
            finder: Arc::new(channel::MdnsRelayFinder::new()),
            connector: Arc::new(LanHubConnector),
            grants,
            retry_after: Duration::from_secs(300),
        }
    }
}

/// The local hub, for an [`Emitter`](crate::Emitter) (see
/// [`connect_hub`](crate::Emitter::connect_hub)).
pub struct LocalHub {
    client: Arc<InstanceClient>,
    options: HubOptions,
    state: tokio::sync::Mutex<State>,
}

#[derive(Default)]
struct State {
    session: Option<Session>,
    /// Away until then, and why.
    away: Option<(Instant, Error)>,
}

/// Where a [`LocalHub`] stands, for a process that exits to go on from next
/// time ([`LocalHub::state`], [`LocalHub::resume`]). It holds the hub's
/// token once there is one: keep it as privately as a session.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct HubState {
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<KeptSession>,
    #[serde(skip_serializing_if = "Option::is_none")]
    away: Option<KeptAway>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct KeptSession {
    endpoint: RelayEndpoint,
    certificate: String,
    accepted: Option<String>,
    /// For which grant, the token, and when it expires.
    token: Option<(String, String, i64)>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct KeptAway {
    /// Unix seconds.
    until: i64,
    status: Option<u16>,
    code: String,
    message: String,
}

impl HubState {
    /// The device id of the hub events go to, while there is one.
    pub fn relay_device_id(&self) -> Option<&str> {
        Some(self.session.as_ref()?.endpoint.relay_device_id.as_str())
    }

    /// Until when (unix seconds) the hub is left alone, and why.
    pub fn away(&self) -> Option<(i64, Error)> {
        let a = self.away.as_ref()?;
        Some((a.until, Error::new(a.status, &a.code, &a.message)))
    }
}

impl std::fmt::Debug for HubState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubState")
            .field("relay_device_id", &self.relay_device_id())
            .field("away", &self.away())
            .finish_non_exhaustive()
    }
}

/// A hub found, on one connection.
struct Session {
    endpoint: RelayEndpoint,
    connection: Arc<dyn HubConnection>,
    link: RelayLink,
    /// The grant the hub accepted on this connection.
    accepted: Option<String>,
    /// The token it gave, and for which grant.
    token: Option<(String, EventsToken)>,
}

impl LocalHub {
    /// `client` is the instance: its product, its device, and the product's
    /// signing keys the hub's statement is checked against.
    pub fn new(client: Arc<InstanceClient>, options: HubOptions) -> LocalHub {
        LocalHub {
            client,
            options,
            state: tokio::sync::Mutex::new(State::default()),
        }
    }

    /// Goes on from what [`state`](Self::state) gave an earlier process, set
    /// up the same way: the same hub, on a connection that takes only the
    /// certificate seen then, with the token given then; or, if it was away,
    /// the rest of the wait.
    pub fn resume(mut self, kept: HubState) -> LocalHub {
        let session = kept.session.and_then(|k| {
            let connection = self.options.connector.reopen(&k.certificate).ok()?;
            Some(Session {
                link: k.endpoint.link(connection.clone()),
                endpoint: k.endpoint,
                connection,
                accepted: k.accepted,
                token: k
                    .token
                    .map(|(grant, token, expires_at)| (grant, EventsToken { token, expires_at })),
            })
        });
        let away = kept.away.and_then(|a| {
            // Never longer than a new wait, should the clock have been set back.
            let left = Duration::from_secs(u64::try_from(a.until - unix_now()).ok()?);
            let until = Instant::now().checked_add(left.min(self.options.retry_after))?;
            Some((until, Error::new(a.status, a.code, a.message)))
        });
        *self.state.get_mut() = State { session, away };
        self
    }

    /// Where it stands, for [`resume`](Self::resume).
    pub async fn state(&self) -> HubState {
        let state = self.state.lock().await;
        HubState {
            session: state.session.as_ref().and_then(|s| {
                Some(KeptSession {
                    endpoint: s.endpoint.clone(),
                    certificate: s.connection.certificate()?,
                    accepted: s.accepted.clone(),
                    token: s
                        .token
                        .as_ref()
                        .map(|(grant, t)| (grant.clone(), t.token.clone(), t.expires_at)),
                })
            }),
            away: state.away.as_ref().and_then(|(until, e)| {
                let left = until.checked_duration_since(Instant::now())?;
                Some(KeptAway {
                    until: unix_now() + left.as_secs_f64().ceil() as i64,
                    status: e.status,
                    code: e.code.clone(),
                    message: e.message.clone(),
                })
            }),
        }
    }

    async fn open(&self) -> Result<Session, Error> {
        let endpoint = self.options.finder.find_for_events().await.ok_or_else(|| {
            Error::new(
                None,
                "hub_not_found",
                "No local hub that takes events was found.",
            )
        })?;
        let connection = self.options.connector.open()?;
        Ok(Session {
            link: endpoint.link(connection.clone()),
            endpoint,
            connection,
            accepted: None,
            token: None,
        })
    }

    async fn deliver(
        &self,
        session: &mut Option<Session>,
        batch: &[Envelope],
    ) -> Result<HttpResponse, Error> {
        if let Some(open) = session {
            match self.send(open, batch).await {
                // Gone, moved, or with another certificate: look for it
                // afresh once.
                Err(e) if e.offline() => *session = None,
                r => return r,
            }
        }
        let open = session.insert(self.open().await?);
        self.send(open, batch).await
    }

    /// The hub's answer to the batch: taken, or its own to act on. An error
    /// means the hub is away, or, as a `429`, busy.
    async fn send(&self, s: &mut Session, batch: &[Envelope]) -> Result<HttpResponse, Error> {
        let url = format!("{}/v1/events", s.endpoint.origin());
        let mut renewed = false;
        loop {
            let token = self.token(s).await?;
            let request = HttpRequest::new("POST", url.clone()).json(&batch);
            let r = s.connection.send(with_bearer(request, Some(token))).await?;
            match r.status {
                401 if !renewed => {
                    renewed = true;
                    s.token = None;
                }
                200..=299 | 400 | 402..=499 => return Ok(r),
                _ => return Err(Error::from_response(&r)),
            }
        }
    }

    /// The token held, or a new one, handing over the grant first when the
    /// hub doesn't have it. A grant refused as expired or revoked is made
    /// anew once, and one the hub no longer has is handed over again once.
    async fn token(&self, s: &mut Session) -> Result<String, Error> {
        let mut refused: Option<String> = None;
        let mut presented = false;
        loop {
            let (grant, _) = usable_grant(
                &self.client,
                self.options.grants.as_ref(),
                &s.endpoint.relay_device_id,
                RelayUses::Events,
                refused.as_deref(),
            )?;
            if let Some((for_grant, t)) = &s.token
                && *for_grant == grant.grant_id
                && unix_now() < t.expires_at
            {
                return Ok(t.token.clone());
            }
            s.token = None;
            match self.authorize(s, &grant, &mut presented).await {
                Ok(t) => {
                    let token = t.token.clone();
                    s.token = Some((grant.grant_id, t));
                    return Ok(token);
                }
                Err(e) => match e.code.as_str() {
                    "grant_expired" | "grant_revoked" if refused.is_none() => {
                        refused = Some(grant.grant_id);
                    }
                    "no_grant" | "events_not_granted" if !presented => s.accepted = None,
                    _ => return Err(e),
                },
            }
        }
    }

    async fn authorize(
        &self,
        s: &mut Session,
        grant: &RelayGrant,
        presented: &mut bool,
    ) -> Result<EventsToken, Error> {
        if s.accepted.as_deref() != Some(grant.grant_id.as_str()) {
            *presented = true;
            let accepted = self.client.present_grant(&s.link, grant).await?;
            if !accepted.uses.iter().any(|u| u == "events") {
                return Err(Error::new(
                    None,
                    "events_not_granted",
                    "The local hub doesn't take this product's events.",
                ));
            }
            s.accepted = Some(grant.grant_id.clone());
        }
        let certificate = s
            .connection
            .certificate()
            .ok_or_else(|| Error::network("the local hub showed no certificate"))?;
        self.client
            .relay_events_token(&s.link, grant, &certificate)
            .await
    }
}

impl EventHub for LocalHub {
    fn post<'a>(&'a self, batch: &'a [Envelope]) -> BoxFuture<'a, HubAnswer> {
        Box::pin(async move {
            let mut state = self.state.lock().await;
            if let Some((until, why)) = &state.away
                && Instant::now() < *until
            {
                return HubAnswer::Away(why.clone());
            }
            state.away = None;
            match self.deliver(&mut state.session, batch).await {
                Ok(r) => HubAnswer::Answered(r),
                Err(e) if e.status == Some(429) => HubAnswer::Busy(e),
                Err(e) => {
                    state.session = None;
                    state.away = Instant::now()
                        .checked_add(self.options.retry_after)
                        .map(|t| (t, e.clone()));
                    HubAnswer::Away(e)
                }
            }
        })
    }
}
