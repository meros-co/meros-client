//! Clients for the Meros services, in Rust, for every Meros app whatever its
//! language: desktop apps use them directly, and Flutter apps reach them
//! from their Rust core through flutter_rust_bridge.
//!
//! - [`LicenseClient`]: the device license API (activate, renew, release,
//!   sign-in claim with TOTP, claim and seats with the app's sign-in, App
//!   Store redeem, manage and browser-claim links, offline activation) and
//!   [`LicenseLink`] deep links.
//! - [`MerosAuth`]: Sign in with Meros (authorization code with PKCE S256,
//!   rotating refresh tokens in the app's [`TokenStore`]), with a
//!   [`loopback`] redirect for desktop and the device authorization grant
//!   (RFC 8628) for devices with no browser.
//! - [`MerosCloud`]: profiles, versioned documents, files, accounts,
//!   entitlements, inventory and login tokens; [`MerosFeeds`] and
//!   [`verify_pack_for`] for signed data packs.
//! - [`InstanceClient`]: cloud-managed users, as the instance: its members
//!   and roles, relay grants, and verified messages from its channel;
//!   [`channel::InstanceChannel`] (feature `channel`) keeps it on the
//!   channel.
//! - [`SupportApi`], [`SupportInbox`] and [`ReplyTracker`]: support tickets
//!   and push-token registration.
//! - [`Services`]: the license, sign-in, cloud and support clients of an
//!   app, set up together, and [`ServiceSlot`], where its bridge keeps them.
//! - [`Emitter`]: the Meros Event Envelope v1, logged locally and delivered
//!   in batches, to collectors or, with [`hub::LocalHub`] (feature
//!   `channel`), to a local hub while there is one and else the cloud.
//! - [`fake::FakeMeros`] (feature `fake`): the services in memory, for app
//!   tests with no network.
//! - [`cli`] (feature `cli`): the `meros-client` command-line helper, every
//!   client above as JSON in and JSON out, for apps not written in Rust.
//!
//! Nothing here names a host: the app passes its issuer, base URLs and
//! client id (see [`Environment`]). Every request goes through a
//! [`Transport`]; errors carry the server's code unchanged in
//! [`Error::code`].

pub mod auth;
pub mod cloud;
pub mod device;
pub mod environment;
pub mod error;
pub mod events;
pub mod http;
pub mod instance;
pub mod license;
mod requests;
pub mod server;
pub mod services;
mod signed;
pub mod support;

#[cfg(feature = "loopback")]
pub mod loopback;

#[cfg(feature = "channel")]
pub mod channel;

#[cfg(feature = "channel")]
pub mod hub;

#[cfg(feature = "cli")]
pub mod cli;

#[cfg(feature = "fake")]
pub mod fake;

pub use auth::{
    AccessTokenSource, AuthConfig, BrowserSignIn, BrowserSignInOptions, DeviceSignIn, Discovery,
    LoginTokenRequest, MemoryTokenStore, MerosAuth, MerosUser, NewSession, PasswordStep, Pkce,
    SignedIn, StaticToken, TokenStore, TwoFactorChallenge,
};
pub use cloud::{
    DeviceRegistration, ENTITLEMENT_GRACE_SECS, EntitlementAnswer, EntitlementCache, FeedResponse,
    HeldEntitlements, MerosAccount, MerosCloud, MerosDoc, MerosDocInfo, MerosDocVersion,
    MerosFeeds, MerosFile, MerosPack, MerosProfile, canonical_json, content_hash, file_hash,
    verify_pack, verify_pack_for,
};
#[cfg(feature = "entitlement")]
pub use device::EntitlementDevice;
#[cfg(any(test, feature = "fake"))]
pub use device::testing;
pub use device::{DeviceIdentity, DeviceSigner, LicenseDevice};
pub use environment::Environment;
pub use error::{ConflictHead, Error};
pub use events::{
    Actor, Collector, Emitter, EmitterConfig, Envelope, Event, EventHub, FlushReport, HubAnswer,
    Severity, Source, Subject,
};
#[cfg(feature = "reqwest")]
pub use http::ReqwestTransport;
pub use http::{BoxFuture, HttpRequest, HttpResponse, Transport};
pub use instance::{
    ChannelAuth, ChannelInfo, ChannelMessage, EventsProof, EventsToken, InstanceClient,
    InstanceMessage, Member, MemberRole, MembersAnswer, MembersStatement, RelayGrant,
    RelayStatement, RelayUses, verify_members, verify_message, verify_relay_statement,
};
pub use license::{
    AuthResult, LicenseClient, LicenseConfig, LicenseLink, LicenseSeat, SignInClaim,
};
pub use requests::RetryRule;
pub use server::{
    ServerConfig, ServerDevice, ServerLicence, ServerLicenseClient, ServerRenewal, verify_licence,
};
pub use services::{Hooks, ServiceConfig, ServiceSlot, Services};
pub use support::{
    AccountSupportApi, MemoryTicketSeenStore, ReplyTracker, SupportApi, SupportInbox,
    SupportMessage, SupportThread, SupportTicket, TicketSeenStore, TicketStatus,
    support_ticket_id_from_uri,
};
