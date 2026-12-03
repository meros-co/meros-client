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
//! This is the direct path. An instance can instead hand its venue's relay
//! a [`RelayGrant`](crate::RelayGrant) and receive the same
//! messages through it; the relay's side of the LAN isn't defined yet, so
//! [`ChannelPath`] has only [`ChannelPath::Direct`] for now. Whatever the
//! path, a message is checked by [`InstanceClient::accept_message`], so a
//! relay can pass messages on but can't forge or redirect them.
//!
//! The socket itself is behind [`Connector`]: [`WsConnector`] connects for
//! real, and the fake (feature `fake`) has its own in memory.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedSender;

use crate::Error;
use crate::http::BoxFuture;
use crate::instance::{ChannelMessage, InstanceClient, MembersAnswer};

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
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum ChannelPath {
    /// Its own WebSocket to meros.co.
    #[default]
    Direct,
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
    /// Subscribed to the instance's channel on this socket.
    Connected { socket_id: String, channel: String },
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
    /// A verified message of a type this client doesn't know.
    Ignored { kind: String },
    /// A message that didn't verify, dropped.
    Refused { reason: String },
    /// The connection ended or couldn't be made; the next try is in
    /// `retry_in`. `not_configured` means meros.co has no channel yet.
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
        loop {
            if updates.is_closed() {
                return;
            }
            let started = Instant::now();
            let mut subscribed = false;
            let ended = match self.path {
                ChannelPath::Direct => self.direct(&mut latest, &updates, &mut subscribed).await,
            };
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

    /// One direct connection, until it fails.
    async fn direct(
        &self,
        latest: &mut Latest,
        updates: &UnboundedSender<ChannelUpdate>,
        subscribed: &mut bool,
    ) -> Result<(), Ended> {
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
        let mut socket = self
            .connector
            .connect(&info.url)
            .await
            .map_err(Ended::backoff)?;
        let wait = self.options.pong_timeout;

        // pusher:connection_established
        let (socket_id, server_timeout) = loop {
            let msg = recv_within(socket.as_mut(), wait).await?;
            match msg.event.as_str() {
                "pusher:connection_established" => {
                    let data = msg.data();
                    let id = data["socket_id"].as_str().unwrap_or_default().to_string();
                    if id.is_empty() {
                        return Err(Ended::backoff(protocol("no socket_id")));
                    }
                    break (id, data["activity_timeout"].as_u64());
                }
                "pusher:error" => return Err(pusher_error(&msg.data())),
                _ => continue,
            }
        };
        let activity = self.options.activity_timeout.unwrap_or_else(|| {
            Duration::from_secs(
                server_timeout
                    .unwrap_or(info.activity_timeout)
                    .min(info.activity_timeout)
                    .max(1),
            )
        });

        // Authorize and subscribe.
        let auth = match self.client.channel_auth(&info, &socket_id).await {
            Ok(a) => a,
            Err(e) if e.code == "channel_unavailable" || e.code == "not_configured" => {
                return Err(Ended::Error(e, Retry::Later));
            }
            Err(e) => return Err(Ended::backoff(e)),
        };
        send(
            socket.as_mut(),
            json!({"event": "pusher:subscribe", "data": {"channel": auth.channel, "auth": auth.auth}}),
        )
        .await?;
        loop {
            let msg = recv_within(socket.as_mut(), wait).await?;
            match msg.event.as_str() {
                "pusher_internal:subscription_succeeded" if msg.channel == auth.channel => break,
                "pusher:subscription_error" => {
                    return Err(Ended::backoff(Error::new(
                        None,
                        "subscription_refused",
                        format!("The channel refused the subscription: {}", msg.data()),
                    )));
                }
                "pusher:error" => return Err(pusher_error(&msg.data())),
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
            },
        )?;

        // Catch up on anything sent while away.
        match self.client.members(latest.version.as_deref()).await {
            Ok(answer) => latest.report(updates, answer, Via::CatchUp)?,
            Err(e) => return Err(Ended::backoff(e)),
        }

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
                        }) => report(
                            updates,
                            ChannelUpdate::RelayRevoked {
                                grant_id,
                                relay_device_id,
                            },
                        )?,
                        Ok(ChannelMessage::Other(m)) => {
                            report(updates, ChannelUpdate::Ignored { kind: m.kind })?
                        }
                        Err(e) => report(updates, ChannelUpdate::Refused { reason: e.message })?,
                    }
                }
            }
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
/// roots.
#[derive(Default)]
pub struct WsConnector;

impl WsConnector {
    pub fn new() -> WsConnector {
        WsConnector
    }
}

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct WsSocket(Ws);

impl Connector for WsConnector {
    fn connect<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Box<dyn Socket>, Error>> {
        Box::pin(async move {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::network(format!("TLS: {e}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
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
