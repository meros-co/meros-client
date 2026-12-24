//! The instance channel (feature `channel`): meros.co pushes signed
//! messages to each known instance over a Pusher protocol 7 WebSocket, so a
//! role change reaches the instance at once instead of at its next sign-in.
//!
//! [`InstanceChannel::run`] keeps the instance on its channel: it finds the
//! socket in discovery (`meros_instance_channel`), connects, authorizes the
//! private channel with the instance's signed `channel-auth` call,
//! subscribes, and after every (re)connect catches up with the instance's
//! own `POST /v1/instance/members`, since messages sent while it was away
//! are not replayed. Every message is verified
//! ([`InstanceClient::accept_message`]) before it is reported; types this
//! client doesn't know are reported as ignored. It reconnects on its own,
//! backing off, until the receiver of its updates is dropped.
//!
//! With [`ChannelPath::Relay`] it goes through the venue's relay when one is
//! found on the LAN (DNS-SD `_meros-relay._tcp`, see [`RelayFinder`]): it
//! hands the relay its [`RelayGrant`], joins the relay's
//! own Pusher socket with the relay's `channel-auth`, and catches up through
//! the relay's `members`, which passes the signed call to meros.co
//! unchanged. The relay forwards meros.co's messages unchanged, and they are
//! verified exactly as direct ones, so a relay can pass messages on but
//! can't forge or redirect them; its own unsigned `relay.grant` event is
//! only a hint (catch up, renew the grant). When no relay is found, or it
//! refuses, the channel goes direct, and tries the relay again after
//! [`RelayOptions::retry_after`].
//!
//! The socket itself is behind [`Connector`]: [`WsConnector`] connects for
//! real, and the fake (feature `fake`) has its own in memory.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedSender;

use crate::Error;
use crate::http::{BoxFuture, Transport, unix_now};
use crate::instance::{
    ChannelMessage, InstanceClient, MembersAnswer, RELAY_GRANT_MAX_LIFETIME, RelayGrant, RelayLink,
    RelayUses,
};

/// One open WebSocket, text frames only.
pub trait Socket: Send {
    /// Sends one text frame.
    fn send(&mut self, text: String) -> BoxFuture<'_, Result<(), Error>>;

    /// The next text frame; None once the socket is closed.
    fn recv(&mut self) -> BoxFuture<'_, Result<Option<String>, Error>>;
}

/// Opens sockets.
pub trait Connector: Send + Sync {
    fn connect<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Box<dyn Socket>, Error>>;
}

/// How the instance reaches its channel.
#[derive(Clone, Default)]
#[non_exhaustive]
pub enum ChannelPath {
    /// Its own WebSocket to meros.co.
    #[default]
    Direct,
    /// Through the venue's relay when one is found and accepts the grant;
    /// direct otherwise.
    Relay(Arc<RelayOptions>),
}

impl std::fmt::Debug for ChannelPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChannelPath::Direct => f.write_str("Direct"),
            ChannelPath::Relay(_) => f.write_str("Relay"),
        }
    }
}

/// The DNS-SD service a relay advertises.
pub const RELAY_SERVICE: &str = "_meros-relay._tcp.local.";

/// A relay on the LAN, from its DNS-SD record.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RelayEndpoint {
    /// Its Meros device id (TXT `id`): the grant's `relay_device_id`.
    pub relay_device_id: String,
    /// An address it answered from: an IP address or a host name.
    pub host: String,
    pub port: u16,
    /// The base of its calls (TXT `path`), such as `/relay/v1`.
    pub path: String,
    /// The Pusher app key of its socket (TXT `key`); empty for a relay with
    /// no socket.
    pub key: String,
}

impl RelayEndpoint {
    /// From the record's address, port and TXT values; None unless it's
    /// version 1 with an `id` and a `key`.
    pub fn from_record(host: &str, port: u16, txt: &HashMap<String, String>) -> Option<Self> {
        Self::read(host, port, txt).filter(|ep| !ep.key.is_empty())
    }

    /// Like [`from_record`](Self::from_record), for one that takes events:
    /// `events` is `1`. Its `key` is empty when it has no socket.
    pub fn from_events_record(
        host: &str,
        port: u16,
        txt: &HashMap<String, String>,
    ) -> Option<Self> {
        let takes = txt.get("events").is_some_and(|v| v.trim() == "1");
        Self::read(host, port, txt).filter(|_| takes)
    }

    fn read(host: &str, port: u16, txt: &HashMap<String, String>) -> Option<Self> {
        let get = |k: &str| {
            txt.get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        if get("v").as_deref() != Some("1") || host.is_empty() || port == 0 {
            return None;
        }
        let path = get("path").unwrap_or_else(|| "/relay/v1".into());
        if !path.starts_with('/') {
            return None;
        }
        Some(RelayEndpoint {
            relay_device_id: get("id")?,
            host: host.to_string(),
            port,
            path: path.trim_end_matches('/').to_string(),
            key: get("key").unwrap_or_default(),
        })
    }

    fn authority(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// `https://{host}:{port}`.
    pub fn origin(&self) -> String {
        format!("https://{}", self.authority())
    }

    /// `https://{host}:{port}{path}`, the base of its calls.
    pub fn base_url(&self) -> String {
        format!("{}{}", self.origin(), self.path)
    }

    /// Its Pusher protocol 7 socket.
    pub fn socket_url(&self) -> String {
        format!(
            "wss://{}/app/{}?protocol=7&client=meros-client&version=1",
            self.authority(),
            self.key
        )
    }

    /// Its calls, through `transport`.
    pub fn link(&self, transport: Arc<dyn Transport>) -> RelayLink {
        RelayLink {
            base_url: self.base_url(),
            transport,
        }
    }
}

/// Finds the venue's relay.
pub trait RelayFinder: Send + Sync {
    /// A relay advertising itself now, if any.
    fn find(&self) -> BoxFuture<'_, Option<RelayEndpoint>>;

    /// A relay that takes events, with or without a socket. None unless the
    /// finder looks for them.
    fn find_for_events(&self) -> BoxFuture<'_, Option<RelayEndpoint>> {
        Box::pin(async { None })
    }
}

/// A relay the app already knows (or none): no search. It is taken to take
/// events; without a key, it has no socket.
pub struct KnownRelay(pub Option<RelayEndpoint>);

impl RelayFinder for KnownRelay {
    fn find(&self) -> BoxFuture<'_, Option<RelayEndpoint>> {
        let r = self.0.clone().filter(|ep| !ep.key.is_empty());
        Box::pin(async move { r })
    }

    fn find_for_events(&self) -> BoxFuture<'_, Option<RelayEndpoint>> {
        let r = self.0.clone();
        Box::pin(async move { r })
    }
}

/// Where the instance keeps its relay grants, one per relay, across runs.
pub trait GrantStore: Send + Sync {
    /// The grant held for the relay with this device id.
    fn get(&self, relay_device_id: &str) -> Option<RelayGrant>;
    /// Keeps a grant, replacing the one for the same relay.
    fn put(&self, grant: RelayGrant);
    /// Drops a grant (revoked).
    fn remove(&self, grant_id: &str);
}

/// Grants kept in memory only.
#[derive(Default)]
pub struct MemoryGrants(Mutex<Vec<RelayGrant>>);

impl GrantStore for MemoryGrants {
    fn get(&self, relay_device_id: &str) -> Option<RelayGrant> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .find(|g| g.relay_device_id == relay_device_id)
            .cloned()
    }

    fn put(&self, grant: RelayGrant) {
        let mut all = self.0.lock().unwrap();
        all.retain(|g| g.relay_device_id != grant.relay_device_id);
        all.push(grant);
    }

    fn remove(&self, grant_id: &str) {
        self.0.lock().unwrap().retain(|g| g.grant_id != grant_id);
    }
}

/// The grant kept for a relay, or a new one (true), kept in its place, when
/// there is none, it is due, it doesn't allow `uses`, or it is the one just
/// `refused`. A relay keeps one grant of an instance, so the new one also
/// allows what the old one did.
pub(crate) fn usable_grant(
    client: &InstanceClient,
    grants: &dyn GrantStore,
    relay_device_id: &str,
    uses: RelayUses,
    refused: Option<&str>,
) -> Result<(RelayGrant, bool), Error> {
    let held = grants.get(relay_device_id);
    let uses = match held {
        Some(g)
            if g.uses.covers(uses)
                && !g.due(unix_now())
                && refused != Some(g.grant_id.as_str()) =>
        {
            return Ok((g, false));
        }
        Some(g) => g.uses.with(uses),
        None => uses,
    };
    let g = client.relay_grant_for(relay_device_id, uses, RELAY_GRANT_MAX_LIFETIME)?;
    grants.put(g.clone());
    Ok((g, true))
}

/// How the channel finds and reaches the venue's relay.
pub struct RelayOptions {
    pub finder: Arc<dyn RelayFinder>,
    /// The relay's calls. Its certificate may be self-signed (see
    /// [`lan_transport`]).
    pub transport: Arc<dyn Transport>,
    /// The relay's socket ([`WsConnector::lan`]).
    pub connector: Arc<dyn Connector>,
    pub grants: Arc<dyn GrantStore>,
    /// After the relay fails or refuses, how long to stay direct before
    /// looking for it again.
    pub retry_after: Duration,
}

impl RelayOptions {
    /// DNS-SD discovery, and the relay reached over HTTPS and WSS without
    /// checking its certificate.
    #[cfg(all(feature = "mdns", feature = "reqwest"))]
    pub fn lan(grants: Arc<dyn GrantStore>) -> RelayOptions {
        RelayOptions {
            finder: Arc::new(MdnsRelayFinder::new()),
            transport: lan_transport(),
            connector: Arc::new(WsConnector::lan()),
            grants,
            retry_after: Duration::from_secs(300),
        }
    }
}

/// Where a members statement came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Via {
    /// The instance's own `POST /v1/instance/members` after (re)connecting.
    CatchUp,
    /// A `members.updated` message.
    MembersUpdated,
    /// A `statement.renewed` message.
    StatementRenewed,
}

impl Via {
    pub fn as_str(&self) -> &'static str {
        match self {
            Via::CatchUp => "catch_up",
            Via::MembersUpdated => "members.updated",
            Via::StatementRenewed => "statement.renewed",
        }
    }
}

/// What the channel reports.
#[derive(Debug, Clone, PartialEq)]
pub enum ChannelUpdate {
    /// Subscribed to the instance's channel on this socket: directly, or
    /// through the relay with this device id.
    Connected {
        socket_id: String,
        channel: String,
        relay: Option<String>,
    },
    /// A verified members statement, newer than any reported before.
    Members {
        answer: Box<MembersAnswer>,
        via: Via,
    },
    /// A relay grant was revoked.
    RelayRevoked {
        grant_id: String,
        relay_device_id: Option<String>,
    },
    /// The relay's own, unsigned word on the grant: `joined`,
    /// `grant_expired`, `grant_revoked` or `disconnected` (it lost meros.co
    /// and rejoins by itself). Acted on already: a catch-up after `joined`,
    /// a new grant after the other two.
    RelayStatus { grant_id: String, status: String },
    /// A grant was made for a relay (and kept in the [`GrantStore`]).
    GrantMade { grant: Box<RelayGrant> },
    /// A verified message of a type this client doesn't know.
    Ignored { kind: String },
    /// A message that didn't verify, dropped.
    Refused { reason: String },
    /// The connection ended or couldn't be made; the next try is in
    /// `retry_in`. `not_configured` means meros.co has no channel yet. A
    /// relay that failed or refused is followed at once by the direct path.
    Disconnected { error: Error, retry_in: Duration },
}

/// Timings, which tests shorten.
#[derive(Debug, Clone)]
pub struct ChannelOptions {
    /// The first retry's delay, doubled after each failure.
    pub min_retry: Duration,
    /// The longest delay between retries.
    pub max_retry: Duration,
    /// The delay while meros.co has no channel configured, or refuses the
    /// connection for good (Pusher errors 4000 to 4099).
    pub unavailable_retry: Duration,
    /// How long to wait for a `pusher:pong`, or for the socket's first
    /// messages.
    pub pong_timeout: Duration,
    /// Overrides discovery's `activity_timeout`.
    pub activity_timeout: Option<Duration>,
}

impl Default for ChannelOptions {
    fn default() -> Self {
        ChannelOptions {
            min_retry: Duration::from_secs(1),
            max_retry: Duration::from_secs(60),
            unavailable_retry: Duration::from_secs(300),
            pong_timeout: Duration::from_secs(30),
            activity_timeout: None,
        }
    }
}

/// Keeps an instance on its channel.
pub struct InstanceChannel {
    client: Arc<InstanceClient>,
    connector: Arc<dyn Connector>,
    path: ChannelPath,
    options: ChannelOptions,
}

/// Why a connection ended, and how soon to try again.
enum Retry {
    /// After the backoff.
    Backoff,
    /// At once (Pusher errors 4200 to 4299).
    Now,
    /// After [`ChannelOptions::unavailable_retry`].
    Later,
    /// The relay failed or refused: direct, at once.
    Fallback,
}

/// The way one connection goes.
enum Plan<'a> {
    Direct,
    Relay(&'a RelayOptions, RelayEndpoint),
}

/// The relay's side of a session: its calls and the grant it holds.
struct RelaySide<'a> {
    options: &'a RelayOptions,
    endpoint: RelayEndpoint,
    link: RelayLink,
}

impl InstanceChannel {
    pub fn new(client: Arc<InstanceClient>, connector: Arc<dyn Connector>) -> Self {
        InstanceChannel {
            client,
            connector,
            path: ChannelPath::Direct,
            options: ChannelOptions::default(),
        }
    }

    pub fn with_options(mut self, options: ChannelOptions) -> Self {
        self.options = options;
        self
    }

    pub fn with_path(mut self, path: ChannelPath) -> Self {
        self.path = path;
        self
    }

    /// Runs until `updates`' receiver is dropped. `version` is the last
    /// members version the instance holds, for the first catch-up.
    pub async fn run(&self, version: Option<String>, updates: UnboundedSender<ChannelUpdate>) {
        let mut latest = Latest {
            version,
            iat: i64::MIN,
        };
        let mut delay = self.options.min_retry;
        let mut relay_held_until: Option<Instant> = None;
        loop {
            if updates.is_closed() {
                return;
            }
            let plan = match &self.path {
                ChannelPath::Direct => Plan::Direct,
                ChannelPath::Relay(_) if relay_held_until.is_some_and(|t| Instant::now() < t) => {
                    Plan::Direct
                }
                ChannelPath::Relay(o) => match o.finder.find().await {
                    Some(ep) => Plan::Relay(o, ep),
                    None => Plan::Direct,
                },
            };
            let started = Instant::now();
            let mut subscribed = false;
            let ended = self
                .session(plan, &mut latest, &updates, &mut subscribed)
                .await;
            let (error, retry) = match ended {
                Ok(()) | Err(Ended::Stopped) => return,
                Err(Ended::Error(e, r)) => (e, r),
            };
            // A connection that held for a while starts the backoff over.
            if subscribed && started.elapsed() >= self.options.max_retry {
                delay = self.options.min_retry;
            }
            let retry_in = match retry {
                Retry::Now => Duration::ZERO,
                Retry::Later => self.options.unavailable_retry,
                Retry::Fallback => {
                    if let ChannelPath::Relay(o) = &self.path {
                        relay_held_until = Some(Instant::now() + o.retry_after);
                    }
                    Duration::ZERO
                }
                Retry::Backoff => {
                    let d = jitter(delay);
                    delay = (delay * 2).min(self.options.max_retry);
                    d
                }
            };
            if updates
                .send(ChannelUpdate::Disconnected { error, retry_in })
                .is_err()
            {
                return;
            }
            // Sleep in short steps so a dropped receiver stops it promptly.
            let until = Instant::now() + retry_in;
            while Instant::now() < until {
                if updates.is_closed() {
                    return;
                }
                let left = until.saturating_duration_since(Instant::now());
                tokio::time::sleep(left.min(Duration::from_millis(250))).await;
            }
        }
    }

    /// A grant for the relay that it accepts: the kept one, or a new one
    /// when there is none, it's due, or the relay says it expired or was
    /// revoked.
    async fn grant_relay(
        &self,
        relay: &RelaySide<'_>,
        updates: &UnboundedSender<ChannelUpdate>,
        fresh: bool,
    ) -> Result<RelayGrant, Ended> {
        let refused = |e: Error| Ended::Error(e, Retry::Fallback);
        let id = &relay.endpoint.relay_device_id;
        let grants = relay.options.grants.as_ref();
        let mut bad = if fresh {
            grants.get(id).map(|g| g.grant_id)
        } else {
            None
        };
        for _ in 0..2 {
            let (g, made) =
                usable_grant(&self.client, grants, id, RelayUses::Channel, bad.as_deref())
                    .map_err(refused)?;
            if made {
                report(
                    updates,
                    ChannelUpdate::GrantMade {
                        grant: Box::new(g.clone()),
                    },
                )?;
            }
            match self.client.present_grant(&relay.link, &g).await {
                Ok(_) => return Ok(g),
                Err(e) if e.code == "grant_expired" || e.code == "grant_revoked" => {
                    bad = Some(g.grant_id);
                }
                Err(e) => return Err(refused(e)),
            }
        }
        if let Some(id) = bad {
            grants.remove(&id);
        }
        Err(refused(Error::new(
            None,
            "grant_refused",
            "The relay refused a new grant too.",
        )))
    }

    /// One connection, until it fails.
    async fn session(
        &self,
        plan: Plan<'_>,
        latest: &mut Latest,
        updates: &UnboundedSender<ChannelUpdate>,
        subscribed: &mut bool,
    ) -> Result<(), Ended> {
        // Where to connect, and the relay's side when going through it.
        let (url, connector, default_activity, relay, info) = match plan {
            Plan::Direct => {
                let info = match self.client.discover_channel().await {
                    Ok(Some(info)) => info,
                    Ok(None) => {
                        return Err(Ended::Error(
                            Error::new(
                                None,
                                "not_configured",
                                "meros.co has no instance channel configured.",
                            ),
                            Retry::Later,
                        ));
                    }
                    Err(e) => return Err(Ended::backoff(e)),
                };
                (
                    info.url.clone(),
                    self.connector.clone(),
                    info.activity_timeout,
                    None,
                    Some(info),
                )
            }
            Plan::Relay(options, endpoint) => {
                let link = endpoint.link(options.transport.clone());
                let side = RelaySide {
                    options,
                    endpoint,
                    link,
                };
                self.grant_relay(&side, updates, false).await?;
                (
                    side.endpoint.socket_url(),
                    options.connector.clone(),
                    30,
                    Some(side),
                    None,
                )
            }
        };
        // Before the subscription, a relay's failure sends the instance
        // direct.
        let via_relay = relay.is_some();
        let early = move |e: Error| {
            if via_relay {
                Ended::Error(e, Retry::Fallback)
            } else {
                Ended::backoff(e)
            }
        };
        let mut socket = connector.connect(&url).await.map_err(early)?;
        let wait = self.options.pong_timeout;

        // pusher:connection_established
        let (socket_id, server_timeout) = loop {
            let msg = recv_within(socket.as_mut(), wait)
                .await
                .map_err(|e| e.or_fallback(via_relay))?;
            match msg.event.as_str() {
                "pusher:connection_established" => {
                    let data = msg.data();
                    let id = data["socket_id"].as_str().unwrap_or_default().to_string();
                    if id.is_empty() {
                        return Err(early(protocol("no socket_id")));
                    }
                    break (id, data["activity_timeout"].as_u64());
                }
                "pusher:error" => return Err(pusher_error(&msg.data()).or_fallback(via_relay)),
                _ => continue,
            }
        };
        let activity = self.options.activity_timeout.unwrap_or_else(|| {
            Duration::from_secs(
                server_timeout
                    .unwrap_or(default_activity)
                    .min(default_activity)
                    .max(1),
            )
        });

        // Authorize and subscribe.
        let auth = match (&relay, &info) {
            (Some(r), _) => self
                .client
                .relay_channel_auth(&r.link, &socket_id)
                .await
                .map_err(early)?,
            (None, Some(info)) => match self.client.channel_auth(info, &socket_id).await {
                Ok(a) => a,
                Err(e) if e.code == "channel_unavailable" || e.code == "not_configured" => {
                    return Err(Ended::Error(e, Retry::Later));
                }
                Err(e) => return Err(Ended::backoff(e)),
            },
            (None, None) => unreachable!("a direct plan has its discovery"),
        };
        send(
            socket.as_mut(),
            json!({"event": "pusher:subscribe", "data": {"channel": auth.channel, "auth": auth.auth}}),
        )
        .await?;
        loop {
            let msg = recv_within(socket.as_mut(), wait)
                .await
                .map_err(|e| e.or_fallback(via_relay))?;
            match msg.event.as_str() {
                "pusher_internal:subscription_succeeded" if msg.channel == auth.channel => break,
                "pusher:subscription_error" => {
                    return Err(early(Error::new(
                        None,
                        "subscription_refused",
                        format!("The channel refused the subscription: {}", msg.data()),
                    )));
                }
                "pusher:error" => return Err(pusher_error(&msg.data()).or_fallback(via_relay)),
                "pusher:ping" => {
                    send(socket.as_mut(), json!({"event": "pusher:pong", "data": {}})).await?
                }
                _ => continue,
            }
        }
        *subscribed = true;
        report(
            updates,
            ChannelUpdate::Connected {
                socket_id: socket_id.clone(),
                channel: auth.channel.clone(),
                relay: relay.as_ref().map(|r| r.endpoint.relay_device_id.clone()),
            },
        )?;

        // Catch up on anything sent while away.
        self.catch_up(relay.as_ref(), latest, updates).await?;

        // Messages, pinging when it goes quiet.
        let mut last = Instant::now();
        let mut ping_sent: Option<Instant> = None;
        loop {
            if updates.is_closed() {
                return Err(Ended::Stopped);
            }
            let step = Duration::from_millis(250);
            let frame = match tokio::time::timeout(step, socket.recv()).await {
                Err(_) => {
                    if let Some(at) = ping_sent {
                        if at.elapsed() >= wait {
                            return Err(Ended::backoff(Error::network("no pong from the channel")));
                        }
                    } else if last.elapsed() >= activity {
                        send(socket.as_mut(), json!({"event": "pusher:ping", "data": {}})).await?;
                        ping_sent = Some(Instant::now());
                    }
                    continue;
                }
                Ok(Err(e)) => return Err(Ended::backoff(e)),
                Ok(Ok(None)) => return Err(Ended::backoff(Error::network("the channel closed"))),
                Ok(Ok(Some(text))) => text,
            };
            last = Instant::now();
            ping_sent = None;
            let Some(msg) = Frame::parse(&frame) else {
                continue;
            };
            match msg.event.as_str() {
                "pusher:ping" => {
                    send(socket.as_mut(), json!({"event": "pusher:pong", "data": {}})).await?
                }
                "pusher:error" => return Err(pusher_error(&msg.data())),
                e if e.starts_with("pusher:") || e.starts_with("pusher_internal:") => {}
                _ if msg.channel != auth.channel => {}
                // The relay's own word, unsigned: a hint, never membership.
                "relay.grant" if relay.is_some() => {
                    let Some(r) = relay.as_ref() else { continue };
                    let data = msg.data();
                    let status = data["status"].as_str().unwrap_or_default().to_string();
                    report(
                        updates,
                        ChannelUpdate::RelayStatus {
                            grant_id: data["grant_id"].as_str().unwrap_or_default().to_string(),
                            status: status.clone(),
                        },
                    )?;
                    match status.as_str() {
                        "joined" => self.catch_up(Some(r), latest, updates).await?,
                        "grant_expired" | "grant_revoked" => {
                            // A refusal of the new grant sends the instance
                            // direct.
                            self.grant_relay(r, updates, true).await?;
                        }
                        _ => {}
                    }
                }
                _ => {
                    let data = msg.data();
                    let Some(token) = data["message"].as_str() else {
                        report(
                            updates,
                            ChannelUpdate::Refused {
                                reason: format!("{}: no message", msg.event),
                            },
                        )?;
                        continue;
                    };
                    match self.client.accept_message(token) {
                        Ok(ChannelMessage::MembersUpdated(a)) => {
                            latest.report(updates, a, Via::MembersUpdated)?
                        }
                        Ok(ChannelMessage::StatementRenewed(a)) => {
                            latest.report(updates, a, Via::StatementRenewed)?
                        }
                        Ok(ChannelMessage::RelayRevoked {
                            grant_id,
                            relay_device_id,
                        }) => {
                            if let ChannelPath::Relay(o) = &self.path {
                                o.grants.remove(&grant_id);
                            }
                            let ours = relay.as_ref().is_some_and(|r| {
                                relay_device_id.as_deref()
                                    == Some(r.endpoint.relay_device_id.as_str())
                            });
                            report(
                                updates,
                                ChannelUpdate::RelayRevoked {
                                    grant_id,
                                    relay_device_id,
                                },
                            )?;
                            // The relay leaves the channel: go direct.
                            if ours {
                                return Err(Ended::Error(
                                    Error::new(
                                        None,
                                        "grant_revoked",
                                        "The relay grant was revoked.",
                                    ),
                                    Retry::Fallback,
                                ));
                            }
                        }
                        Ok(ChannelMessage::Other(m)) => {
                            report(updates, ChannelUpdate::Ignored { kind: m.kind })?
                        }
                        Err(e) => report(updates, ChannelUpdate::Refused { reason: e.message })?,
                    }
                }
            }
        }
    }

    /// The members catch-up: direct, or through the relay.
    async fn catch_up(
        &self,
        relay: Option<&RelaySide<'_>>,
        latest: &mut Latest,
        updates: &UnboundedSender<ChannelUpdate>,
    ) -> Result<(), Ended> {
        let answer = match relay {
            None => self.client.members(latest.version.as_deref()).await,
            Some(r) => {
                self.client
                    .members_through(&r.link, latest.version.as_deref())
                    .await
            }
        };
        match answer {
            Ok(a) => latest.report(updates, a, Via::CatchUp),
            // A relay that can't pass the catch-up on sends the instance
            // direct.
            Err(e) if relay.is_some() => Err(Ended::Error(e, Retry::Fallback)),
            Err(e) => Err(Ended::backoff(e)),
        }
    }
}

/// The newest statement reported: an older one (a catch-up answered before
/// a push it raced) isn't reported again.
struct Latest {
    version: Option<String>,
    iat: i64,
}

impl Latest {
    fn report(
        &mut self,
        updates: &UnboundedSender<ChannelUpdate>,
        answer: MembersAnswer,
        via: Via,
    ) -> Result<(), Ended> {
        if answer.members.iat < self.iat {
            return Ok(());
        }
        self.iat = answer.members.iat;
        self.version = Some(answer.members.version.clone());
        report(
            updates,
            ChannelUpdate::Members {
                answer: Box::new(answer),
                via,
            },
        )
    }
}

enum Ended {
    Stopped,
    Error(Error, Retry),
}

impl Ended {
    fn backoff(e: Error) -> Ended {
        Ended::Error(e, Retry::Backoff)
    }

    /// On the relay's socket, before the subscription: go direct instead.
    fn or_fallback(self, relay: bool) -> Ended {
        match self {
            Ended::Error(e, _) if relay => Ended::Error(e, Retry::Fallback),
            other => other,
        }
    }
}

fn report(updates: &UnboundedSender<ChannelUpdate>, u: ChannelUpdate) -> Result<(), Ended> {
    updates.send(u).map_err(|_| Ended::Stopped)
}

/// A Pusher frame.
struct Frame {
    event: String,
    channel: String,
    data: Value,
}

impl Frame {
    fn parse(text: &str) -> Option<Frame> {
        let v: Value = serde_json::from_str(text).ok()?;
        Some(Frame {
            event: v["event"].as_str()?.to_string(),
            channel: v["channel"].as_str().unwrap_or_default().to_string(),
            data: v.get("data").cloned().unwrap_or(Value::Null),
        })
    }

    /// `data`, which Pusher sends as a JSON string.
    fn data(&self) -> Value {
        match &self.data {
            Value::String(s) => serde_json::from_str(s).unwrap_or(Value::Null),
            other => other.clone(),
        }
    }
}

async fn send(socket: &mut dyn Socket, v: Value) -> Result<(), Ended> {
    socket.send(v.to_string()).await.map_err(Ended::backoff)
}

async fn recv_within(socket: &mut dyn Socket, wait: Duration) -> Result<Frame, Ended> {
    let until = Instant::now() + wait;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        let frame = match tokio::time::timeout(left, socket.recv()).await {
            Err(_) => return Err(Ended::backoff(Error::network("the channel didn't answer"))),
            Ok(Err(e)) => return Err(Ended::backoff(e)),
            Ok(Ok(None)) => return Err(Ended::backoff(Error::network("the channel closed"))),
            Ok(Ok(Some(text))) => text,
        };
        if let Some(f) = Frame::parse(&frame) {
            return Ok(f);
        }
    }
}

fn protocol(why: &str) -> Error {
    Error::new(None, "channel_protocol", format!("The channel: {why}."))
}

/// `pusher:error`: 4000–4099 don't retry soon, 4100–4199 back off,
/// 4200–4299 reconnect at once.
fn pusher_error(data: &Value) -> Ended {
    let code = data["code"].as_i64().unwrap_or(0);
    let e = Error::new(
        None,
        "channel_error",
        format!(
            "The channel: {} ({code}).",
            data["message"].as_str().unwrap_or("error")
        ),
    );
    match code {
        4000..=4099 => Ended::Error(e, Retry::Later),
        4200..=4299 => Ended::Error(e, Retry::Now),
        _ => Ended::Error(e, Retry::Backoff),
    }
}

/// Between half and all of `d`, so instances don't reconnect in step.
fn jitter(d: Duration) -> Duration {
    use rand::Rng;
    d.mul_f64(rand::rng().random_range(0.5..=1.0))
}

// ───────────────────────────── The WebSocket ─────────────────────────────

/// Real WebSockets (`ws://` and `wss://`), TLS with rustls and the webpki
/// roots, or ([`lan`](Self::lan)) without checking the certificate.
#[derive(Default)]
pub struct WsConnector {
    any_certificate: bool,
}

impl WsConnector {
    pub fn new() -> WsConnector {
        WsConnector::default()
    }

    /// For a relay on the LAN, whose certificate may be self-signed: any
    /// certificate is taken (the handshake's signature is still checked).
    /// What comes over it is trusted only because it is signed.
    pub fn lan() -> WsConnector {
        WsConnector {
            any_certificate: true,
        }
    }
}

/// The relay's HTTPS calls, without checking its certificate (see
/// [`WsConnector::lan`]).
#[cfg(feature = "reqwest")]
pub fn lan_transport() -> Arc<dyn Transport> {
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(15))
        .build()
        .unwrap_or_default();
    Arc::new(crate::ReqwestTransport::with_client(client))
}

/// The first certificate a connection saw: lowercase hex SHA-256 of its DER.
pub(crate) type FirstCertificate = Arc<std::sync::OnceLock<String>>;

/// TLS that takes any certificate, or, with `first`, any one at first and
/// only that one afterwards.
pub(crate) fn lan_tls(first: Option<FirstCertificate>) -> Result<rustls::ClientConfig, Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(tls_builder(&provider)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate { provider, first }))
        .with_no_client_auth())
}

fn tls_builder(
    provider: &Arc<rustls::crypto::CryptoProvider>,
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, Error> {
    rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::network(format!("TLS: {e}")))
}

/// Takes any certificate (only the first, when it is remembered), still
/// checking the handshake's signatures.
#[derive(Debug)]
struct AnyCertificate {
    provider: Arc<rustls::crypto::CryptoProvider>,
    first: Option<FirstCertificate>,
}

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if let Some(first) = &self.first {
            let seen = crate::cloud::file_hash(end_entity);
            if *first.get_or_init(|| seen.clone()) != seen {
                return Err(rustls::Error::General("the certificate changed".into()));
            }
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct WsSocket(Ws);

impl Connector for WsConnector {
    fn connect<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Box<dyn Socket>, Error>> {
        Box::pin(async move {
            let tls = if self.any_certificate {
                lan_tls(None)?
            } else {
                let builder = tls_builder(&Arc::new(rustls::crypto::ring::default_provider()))?;
                let mut roots = rustls::RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                builder.with_root_certificates(roots).with_no_client_auth()
            };
            let (ws, _) = tokio_tungstenite::connect_async_tls_with_config(
                url,
                None,
                false,
                Some(tokio_tungstenite::Connector::Rustls(Arc::new(tls))),
            )
            .await
            .map_err(|e| Error::network(format!("The channel's WebSocket: {e}")))?;
            Ok(Box::new(WsSocket(ws)) as Box<dyn Socket>)
        })
    }
}

impl Socket for WsSocket {
    fn send(&mut self, text: String) -> BoxFuture<'_, Result<(), Error>> {
        Box::pin(async move {
            use futures_util::SinkExt;
            self.0
                .send(tokio_tungstenite::tungstenite::Message::text(text))
                .await
                .map_err(|e| Error::network(format!("The channel's WebSocket: {e}")))
        })
    }

    fn recv(&mut self) -> BoxFuture<'_, Result<Option<String>, Error>> {
        Box::pin(async move {
            use futures_util::StreamExt;
            use tokio_tungstenite::tungstenite::Message;
            loop {
                match self.0.next().await {
                    None | Some(Ok(Message::Close(_))) => return Ok(None),
                    Some(Ok(Message::Text(t))) => return Ok(Some(t.to_string())),
                    Some(Ok(_)) => continue,
                    Some(Err(e)) => {
                        return Err(Error::network(format!("The channel's WebSocket: {e}")));
                    }
                }
            }
        })
    }
}

// ───────────────────────────── Finding the relay ─────────────────────────────

/// Finds the relay by DNS-SD (`_meros-relay._tcp`), waiting up to `timeout`
/// for one to answer (feature `mdns`). With `relay_device_id`, only that
/// relay. Prefers an IPv4 address.
#[cfg(feature = "mdns")]
pub struct MdnsRelayFinder {
    pub timeout: Duration,
    pub relay_device_id: Option<String>,
}

#[cfg(feature = "mdns")]
impl MdnsRelayFinder {
    pub fn new() -> MdnsRelayFinder {
        MdnsRelayFinder {
            timeout: Duration::from_secs(3),
            relay_device_id: None,
        }
    }
}

#[cfg(feature = "mdns")]
impl Default for MdnsRelayFinder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "mdns")]
impl RelayFinder for MdnsRelayFinder {
    fn find(&self) -> BoxFuture<'_, Option<RelayEndpoint>> {
        self.browse(RelayEndpoint::from_record)
    }

    fn find_for_events(&self) -> BoxFuture<'_, Option<RelayEndpoint>> {
        self.browse(RelayEndpoint::from_events_record)
    }
}

/// Reads a record: its address, port and TXT values.
#[cfg(feature = "mdns")]
type ReadRecord = fn(&str, u16, &HashMap<String, String>) -> Option<RelayEndpoint>;

#[cfg(feature = "mdns")]
impl MdnsRelayFinder {
    /// The first relay whose record `read` takes.
    fn browse(&self, read: ReadRecord) -> BoxFuture<'_, Option<RelayEndpoint>> {
        Box::pin(async move {
            use mdns_sd::{ServiceDaemon, ServiceEvent};
            let daemon = ServiceDaemon::new().ok()?;
            let Ok(events) = daemon.browse(RELAY_SERVICE) else {
                let _ = daemon.shutdown();
                return None;
            };
            let deadline = tokio::time::Instant::now() + self.timeout;
            let found = loop {
                match tokio::time::timeout_at(deadline, events.recv_async()).await {
                    Ok(Ok(ServiceEvent::ServiceResolved(s))) => {
                        let mut ips: Vec<std::net::IpAddr> =
                            s.addresses.iter().map(|a| a.to_ip_addr()).collect();
                        ips.sort_by_key(|ip| !ip.is_ipv4());
                        let Some(ip) = ips.into_iter().find(|ip| match ip {
                            std::net::IpAddr::V4(_) => true,
                            // A link-local IPv6 address needs its zone.
                            std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
                        }) else {
                            continue;
                        };
                        let txt = s.txt_properties.clone().into_property_map_str();
                        let Some(ep) = read(&ip.to_string(), s.port, &txt) else {
                            continue;
                        };
                        if self
                            .relay_device_id
                            .as_ref()
                            .is_none_or(|id| *id == ep.relay_device_id)
                        {
                            break Some(ep);
                        }
                    }
                    Ok(Ok(_)) => continue,
                    _ => break None,
                }
            };
            let _ = daemon.shutdown();
            found
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relay_record_needs_version_1_an_id_and_a_key() {
        let txt = |pairs: &[(&str, &str)]| -> HashMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let ep = RelayEndpoint::from_record(
            "192.168.1.20",
            8443,
            &txt(&[
                ("v", "1"),
                ("id", "r-1"),
                ("path", "/relay/v1/"),
                ("key", "k"),
            ]),
        )
        .unwrap();
        assert_eq!(ep.base_url(), "https://192.168.1.20:8443/relay/v1");
        assert_eq!(
            ep.socket_url(),
            "wss://192.168.1.20:8443/app/k?protocol=7&client=meros-client&version=1"
        );
        let v6 = RelayEndpoint::from_record(
            "fd00::5",
            443,
            &txt(&[("v", "1"), ("id", "r"), ("key", "k")]),
        )
        .unwrap();
        assert_eq!(v6.base_url(), "https://[fd00::5]:443/relay/v1");
        for bad in [
            txt(&[("v", "2"), ("id", "r"), ("key", "k")]),
            txt(&[("v", "1"), ("key", "k")]),
            txt(&[("v", "1"), ("id", "r")]),
            txt(&[("v", "1"), ("id", "r"), ("key", "k"), ("path", "relay")]),
        ] {
            assert!(
                RelayEndpoint::from_record("10.0.0.1", 443, &bad).is_none(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn an_events_record_needs_events_1_and_no_key() {
        let read = |pairs: &[(&str, &str)]| {
            let txt = pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            RelayEndpoint::from_events_record("10.0.0.1", 8443, &txt)
        };
        let ep = read(&[
            ("v", "1"),
            ("id", "r"),
            ("path", "/relay/v1"),
            ("events", "1"),
        ])
        .unwrap();
        assert_eq!(ep.origin(), "https://10.0.0.1:8443");
        assert_eq!(ep.key, "");
        assert!(
            read(&[("v", "1"), ("id", "r"), ("events", "1"), ("key", "k")])
                .is_some_and(|ep| ep.key == "k")
        );
        for bad in [
            &[("v", "1"), ("id", "r"), ("key", "k")][..],
            &[("v", "1"), ("id", "r"), ("events", "0")],
            &[("v", "2"), ("id", "r"), ("events", "1")],
            &[("v", "1"), ("events", "1")],
        ] {
            assert!(read(bad).is_none(), "{bad:?}");
        }
    }
}
