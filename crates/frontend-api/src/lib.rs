//! Versioned frontend API schema for ProtonWire (PRD 7.16, NFR-40).
//!
//! This crate is the single source of truth for every type that crosses the
//! daemon ↔ client Unix-socket boundary. All three first-party clients
//! (CLI, TUI, GUI) and the shared client SDK consume these types; the daemon
//! produces them. JSON Schemas are generated from these types by
//! `cargo xtask schema-gen` and committed under `schemas/frontend/`.
//!
//! Wire compatibility rules:
//!
//! * Every message carries the protocol version during the hello handshake.
//! * Additive changes (new enum variants, new optional fields) bump the minor
//!   protocol version; incompatible changes require a new major version and a
//!   parallel server implementation during migration.
//! * Events carry a monotonic sequence number; a client that observes a gap
//!   must perform a full-state resynchronization via [`Request::GetState`].

pub mod event;
pub mod proto;
pub mod schema;
pub mod state;

pub use event::{
    CatalogRefreshResult, EVENT_SEQ_RESYNC_NOW, Event, EventEnvelope, NoticeLevel,
    RESYNC_MARKER_INTRODUCED_IN, event_reaches, forwarded_port_events_reach, resync_marker_reaches,
};
pub use proto::{
    AccountStatus, ClientInfo, ClientMessage, ClientSurface, ConfirmationRequirement,
    ConnectModifiers, ConnectTarget, CredentialSourceStatus, CredentialStartupRead,
    Fido2ChallengeParams, GroupAvailability, GroupDetails, GroupProvenance, GroupSummary,
    GroupsCatalog, HardFiltersReport, HelloAck, HelloError, LoginBlockedReason, LoginOutcome,
    NatMode, PROTOCOL_VERSION, PersistenceHealth, PhysicalCountrySource, PhysicalCountryValue,
    Request, RequestResult, ResolvedSelector, Response, RpcError, RpcErrorCode,
    SERVERS_LIST_CHUNK_BYTES, SecretParam, SelectedServer, SelectionCatalogProvenance,
    SelectionFeature, SelectionModifiers, SelectionProtocol, SelectionResult, ServerMessage,
    ServersRefreshOutcome, ServersRefreshReport, SessionStatus, SpecialClass, StageReport,
    WeightedBreakdownWire, WinnerSignals, WritableStoreStatus,
};
pub use state::{
    AgentFeatures, AgentJail, AgentJailReason, AgentWaitState, DaemonState, FeatureSetting,
    FeaturesState, ForwardedPortPhase, ForwardedPortState, NetshieldLevel, NetworkIntegration,
    VpnState,
};
