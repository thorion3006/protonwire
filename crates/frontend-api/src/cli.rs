//! CLI automation contract documents (PRD FR-127O, FR-127P).
//!
//! The `veilport` CLI prints these types for `--output json|yaml`, and
//! `cargo xtask schema-gen` publishes their JSON Schemas under
//! `schemas/cli/v1/` from the same Rust types ([`root_schemas`]). They are
//! output documents only: nothing here crosses the daemon socket, so a
//! change here never touches the IPC protocol version. A change to a
//! published document follows the frontend schema versioning rules:
//! additive optional fields stay in `v1`, anything that breaks an existing
//! reader needs a new directory.
//!
//! Documents the CLI prints that already exist as wire types are reused as
//! they are: [`AccountStatus`], [`SelectionResult`], [`GroupsCatalog`],
//! [`GroupDetails`] and [`ServersRefreshReport`].
//!
//! `veilport status --watch` prints a stream of [`StatusWatchItem`]s, one
//! per NDJSON line or `---`-separated YAML document (FR-127R).

use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};

use crate::{
    AccountStatus, AgentWaitState, CatalogRevision, ConnectionInfo, CountryNode, DaemonState,
    Event, FeaturesState, ForwardedPortState, GroupDetails, GroupsCatalog, KillSwitchState,
    NetworkIntegration, RpcErrorCode, SelectedServer, SelectionResult, ServerFilter,
    ServersRefreshReport, VpnState,
};

/// The global `--output` format (FR-127O).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum OutputFormat {
    /// Human text, coloured only on a TTY.
    #[default]
    Text,
    /// One JSON document (pretty-printed), or NDJSON for streams.
    Json,
    /// One YAML document, or a `---`-separated stream.
    Yaml,
}

/// `veilport status` (FR-118, FR-127O), and the `status` of each
/// `status --watch` snapshot.
///
/// Optional sections are absent, never `null`, when the daemon does not
/// report them (no connection, or a caller who is not the connection
/// owner).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct StatusDocument {
    /// The VPN state.
    pub state: VpnState,
    /// The network integration mode.
    pub network_integration: NetworkIntegration,
    /// The daemon build version.
    pub daemon_version: String,
    /// The IPC protocol version the daemon speaks.
    pub protocol_version: u32,
    /// UID of the connection owner, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_owner_uid: Option<u32>,
    /// Requested, applied and refused connection features.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub features: Option<FeaturesState>,
    /// The forwarded-port lease.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwarded_port: Option<ForwardedPortState>,
    /// Why the server is holding the connection (FR-7M).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_wait: Option<AgentWaitState>,
    /// The connection card (FR-127M): server, location, protocol and
    /// port, addresses, connected time and traffic. The daemon shows it
    /// only to the connection owner and root, so it is absent for
    /// everyone else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<ConnectionInfo>,
    /// The host's kill-switch mode and whether a switch is installed now.
    /// A host fact every caller sees.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_switch: Option<KillSwitchState>,
}

impl From<&DaemonState> for StatusDocument {
    fn from(state: &DaemonState) -> Self {
        Self {
            state: state.vpn_state,
            network_integration: state.network_integration,
            daemon_version: state.daemon_version.clone(),
            protocol_version: state.protocol_version,
            active_owner_uid: state.active_owner_uid,
            features: state.features.clone(),
            forwarded_port: state.forwarded_port.clone(),
            agent_wait: state.agent_wait.clone(),
            connection: state.connection.as_deref().cloned(),
            kill_switch: state.kill_switch,
        }
    }
}

/// `veilport servers` in list mode (FR-127RA): the filtered catalog as a
/// country → city → server tree, with the server core would pick as
/// fastest under the same filters, or why it picks none.
///
/// Locked servers stay listed with their lock. An empty listing is not an
/// error.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ServerListingDocument {
    /// The filters the daemon applied, as requested.
    pub filter: ServerFilter,
    /// The cached catalog revision the listing comes from; absent when
    /// nothing is cached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<CatalogRevision>,
    /// Whether the account's plan was known when the locks were marked.
    /// `false` means no server carries a lock because the plan is
    /// unknown, not because every server is usable.
    pub entitlement_known: bool,
    /// How many servers the listing has.
    pub total: u64,
    /// The server core would pick as fastest under the same filters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fastest: Option<SelectedServer>,
    /// Why core picks no fastest server: the error `servers --fastest`
    /// and `select fastest` would fail with, as an error-document body
    /// (its `exit` is the code those commands would exit with; the
    /// listing itself still exits 0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fastest_refusal: Option<CliErrorBody>,
    /// The countries, by code.
    pub countries: Vec<CountryNode>,
}

/// `veilport servers --fastest` (FR-127RA): the single server core would
/// pick as fastest under the filters, without connecting. It is the same
/// pick `veilport select fastest` makes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ServerPickDocument {
    /// The pick.
    pub server: SelectedServer,
    /// The filters the daemon applied, as requested.
    pub filter: ServerFilter,
    /// The cached catalog revision the pick comes from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<CatalogRevision>,
    /// Whether the account's plan was known when the pick was made.
    pub entitlement_known: bool,
}

/// One item of the `veilport status --watch` stream (FR-127R): one NDJSON
/// line with `--output json`, one `---`-separated document with
/// `--output yaml`.
///
/// The stream opens with a `snapshot` (the full status document) once the
/// daemon answers, then carries every daemon `event` in order, each
/// state-changing event followed by a fresh `snapshot`. When the link to
/// the daemon drops, an `unlinked` item says when the next attempt is;
/// when it comes back, a `linked` item and a snapshot marked `resync`
/// follow. Nothing is invented between items: each one reports something
/// the daemon said or a link change the client saw.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum StatusWatchItem {
    /// The link to the daemon is up again after an `unlinked` item.
    Linked {
        /// The link generation: 1 for the first link, one more for each
        /// relink. Event sequence numbers restart when the daemon
        /// restarts, so they compare only within one link.
        link: u32,
        /// The daemon's version from the handshake.
        daemon_version: String,
    },
    /// The daemon's full status.
    Snapshot {
        /// The link generation (see `linked`).
        link: u32,
        /// Why the status was read.
        cause: WatchCause,
        /// Whether this status replaces events the stream did not carry:
        /// a gap in the daemon's event sequence, or the time the link
        /// was down.
        resync: bool,
        /// Which events were missed, when `resync` is true.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gap: Option<WatchGap>,
        /// The newest event sequence number this status reflects, when
        /// the daemon reports it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seq: Option<u64>,
        /// The status document, as `veilport status` prints it (boxed: it
        /// is much larger than the other items).
        status: Box<StatusDocument>,
    },
    /// One daemon event, in sequence order.
    Event {
        /// The link generation (see `linked`).
        link: u32,
        /// The event's sequence number on this link.
        seq: u64,
        /// The event.
        event: Event,
    },
    /// The link to the daemon is down or could not be made; the client
    /// tries again after `retry_in_ms`.
    Unlinked {
        /// The link generation that went down (0 when no link was made
        /// yet).
        link: u32,
        /// What went wrong.
        reason: String,
        /// Milliseconds until the next attempt.
        retry_in_ms: u64,
    },
}

/// Why a `status --watch` snapshot was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum WatchCause {
    /// The first status after a link.
    Initial,
    /// An event changed the daemon's state.
    AfterEvent,
    /// A periodic refresh.
    Refresh,
    /// Events were missed on a live link; this status replaces them.
    Resynchronized,
}

/// The events a resynchronized `status --watch` snapshot replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WatchGap {
    /// The newest event sequence number the stream reflected before the
    /// gap (on the previous link, after a relink); absent when none was
    /// known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_seq: Option<u64>,
    /// The event sequence number the stream resumes at; absent when the
    /// daemon does not report one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed_at_seq: Option<u64>,
}

/// `veilport daemon status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DaemonStatusDocument {
    /// The daemon build version.
    pub daemon_version: String,
    /// The IPC protocol version the daemon speaks.
    pub protocol_version: u32,
    /// The VPN state.
    pub state: VpnState,
}

impl From<&DaemonState> for DaemonStatusDocument {
    fn from(state: &DaemonState) -> Self {
        Self {
            daemon_version: state.daemon_version.clone(),
            protocol_version: state.protocol_version,
            state: state.vpn_state,
        }
    }
}

/// `veilport login` after a session was established.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LoginDocument {
    /// The signed-in account's user id.
    pub user_id: String,
}

/// `veilport port show` and each `port watch` item: the lease, or
/// `{"port": null}` when port forwarding is not active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum ForwardedPortDocument {
    /// The current lease.
    Lease(ForwardedPortState),
    /// No lease.
    Absent {
        /// Always `null`.
        port: (),
    },
}

impl From<Option<&ForwardedPortState>> for ForwardedPortDocument {
    fn from(lease: Option<&ForwardedPortState>) -> Self {
        match lease {
            Some(lease) => Self::Lease(lease.clone()),
            None => Self::Absent { port: () },
        }
    }
}

/// The stable error code of a CLI error document (FR-127P). The strings
/// are SCREAMING_SNAKE_CASE, as in PRD §12.3, and never change meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CliErrorCode {
    /// See [`RpcErrorCode::NotImplemented`].
    NotImplemented,
    /// See [`RpcErrorCode::InvalidParams`].
    InvalidParams,
    /// See [`RpcErrorCode::UnsupportedProtocol`].
    UnsupportedProtocol,
    /// See [`RpcErrorCode::PermissionDenied`].
    PermissionDenied,
    /// See [`RpcErrorCode::NotAuthenticated`].
    NotAuthenticated,
    /// See [`RpcErrorCode::EntitlementMissing`].
    EntitlementMissing,
    /// See [`RpcErrorCode::NoEligibleServer`].
    NoEligibleServer,
    /// See [`RpcErrorCode::NetworkUnavailable`].
    NetworkUnavailable,
    /// See [`RpcErrorCode::TunnelFailed`].
    TunnelFailed,
    /// See [`RpcErrorCode::KillSwitchFailed`].
    KillSwitchFailed,
    /// See [`RpcErrorCode::DnsConfigFailed`].
    DnsConfigFailed,
    /// See [`RpcErrorCode::FirewallFailed`].
    FirewallFailed,
    /// See [`RpcErrorCode::SplitTunnelFailed`].
    SplitTunnelFailed,
    /// See [`RpcErrorCode::PortForwardingFailed`].
    PortForwardingFailed,
    /// See [`RpcErrorCode::DaemonBusy`].
    DaemonBusy,
    /// See [`RpcErrorCode::ConfigInvalid`].
    ConfigInvalid,
    /// See [`RpcErrorCode::CredentialBackendUnavailable`].
    CredentialBackendUnavailable,
    /// See [`RpcErrorCode::SecureCoreUnavailable`].
    SecureCoreUnavailable,
    /// See [`RpcErrorCode::ProtocolUnavailable`].
    ProtocolUnavailable,
    /// See [`RpcErrorCode::UpstreamCapabilityBlocked`].
    UpstreamCapabilityBlocked,
    /// See [`RpcErrorCode::UnsupportedChallenge`].
    UnsupportedChallenge,
    /// See [`RpcErrorCode::ConfirmationRequired`].
    ConfirmationRequired,
    /// See [`RpcErrorCode::RateLimited`].
    RateLimited,
    /// See [`RpcErrorCode::CredentialPersistenceUnhealthy`].
    CredentialPersistenceUnhealthy,
    /// See [`RpcErrorCode::Internal`].
    Internal,
    /// CLI only: the daemon socket could not be reached (exit 13).
    DaemonUnavailable,
    /// CLI only: the command line did not parse (exit 2).
    Usage,
    /// CLI only: the command needed input or a confirmation, but prompting
    /// was not allowed (`--no-input`, or stdin is not a TTY) (exit 2).
    InputRequired,
}

impl From<RpcErrorCode> for CliErrorCode {
    fn from(code: RpcErrorCode) -> Self {
        use RpcErrorCode as R;
        match code {
            R::NotImplemented => Self::NotImplemented,
            R::InvalidParams => Self::InvalidParams,
            R::UnsupportedProtocol => Self::UnsupportedProtocol,
            R::PermissionDenied => Self::PermissionDenied,
            R::NotAuthenticated => Self::NotAuthenticated,
            R::EntitlementMissing => Self::EntitlementMissing,
            R::NoEligibleServer => Self::NoEligibleServer,
            R::NetworkUnavailable => Self::NetworkUnavailable,
            R::TunnelFailed => Self::TunnelFailed,
            R::KillSwitchFailed => Self::KillSwitchFailed,
            R::DnsConfigFailed => Self::DnsConfigFailed,
            R::FirewallFailed => Self::FirewallFailed,
            R::SplitTunnelFailed => Self::SplitTunnelFailed,
            R::PortForwardingFailed => Self::PortForwardingFailed,
            R::DaemonBusy => Self::DaemonBusy,
            R::ConfigInvalid => Self::ConfigInvalid,
            R::CredentialBackendUnavailable => Self::CredentialBackendUnavailable,
            R::SecureCoreUnavailable => Self::SecureCoreUnavailable,
            R::ProtocolUnavailable => Self::ProtocolUnavailable,
            R::UpstreamCapabilityBlocked => Self::UpstreamCapabilityBlocked,
            R::UnsupportedChallenge => Self::UnsupportedChallenge,
            R::ConfirmationRequired => Self::ConfirmationRequired,
            R::RateLimited => Self::RateLimited,
            R::CredentialPersistenceUnhealthy => Self::CredentialPersistenceUnhealthy,
            R::Internal => Self::Internal,
        }
    }
}

impl CliErrorCode {
    /// The stable string form, as serialized.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotImplemented => "NOT_IMPLEMENTED",
            Self::InvalidParams => "INVALID_PARAMS",
            Self::UnsupportedProtocol => "UNSUPPORTED_PROTOCOL",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::NotAuthenticated => "NOT_AUTHENTICATED",
            Self::EntitlementMissing => "ENTITLEMENT_MISSING",
            Self::NoEligibleServer => "NO_ELIGIBLE_SERVER",
            Self::NetworkUnavailable => "NETWORK_UNAVAILABLE",
            Self::TunnelFailed => "TUNNEL_FAILED",
            Self::KillSwitchFailed => "KILL_SWITCH_FAILED",
            Self::DnsConfigFailed => "DNS_CONFIG_FAILED",
            Self::FirewallFailed => "FIREWALL_FAILED",
            Self::SplitTunnelFailed => "SPLIT_TUNNEL_FAILED",
            Self::PortForwardingFailed => "PORT_FORWARDING_FAILED",
            Self::DaemonBusy => "DAEMON_BUSY",
            Self::ConfigInvalid => "CONFIG_INVALID",
            Self::CredentialBackendUnavailable => "CREDENTIAL_BACKEND_UNAVAILABLE",
            Self::SecureCoreUnavailable => "SECURE_CORE_UNAVAILABLE",
            Self::ProtocolUnavailable => "PROTOCOL_UNAVAILABLE",
            Self::UpstreamCapabilityBlocked => "UPSTREAM_CAPABILITY_BLOCKED",
            Self::UnsupportedChallenge => "UNSUPPORTED_CHALLENGE",
            Self::ConfirmationRequired => "CONFIRMATION_REQUIRED",
            Self::RateLimited => "RATE_LIMITED",
            Self::CredentialPersistenceUnhealthy => "CREDENTIAL_PERSISTENCE_UNHEALTHY",
            Self::Internal => "INTERNAL",
            Self::DaemonUnavailable => "DAEMON_UNAVAILABLE",
            Self::Usage => "USAGE",
            Self::InputRequired => "INPUT_REQUIRED",
        }
    }
}

impl std::fmt::Display for CliErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The error document the CLI writes to stderr with `--output json|yaml`
/// (FR-127P, PRD §12.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CliErrorDocument {
    /// The error.
    pub error: CliErrorBody,
}

/// The body of a [`CliErrorDocument`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CliErrorBody {
    /// The stable error code.
    pub code: CliErrorCode,
    /// The process exit code (PRD §9.8); always equal to the real exit
    /// status of the process that wrote the document.
    pub exit: u8,
    /// Human-readable text, already redacted.
    pub message: String,
    /// Typed, redacted context (PRD §12.3 shows it for
    /// `NO_ELIGIBLE_SERVER`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// Named CLI document schemas emitted by the generator into
/// `schemas/cli/v1/`, in stable order.
pub fn root_schemas() -> Vec<(&'static str, schemars::Schema)> {
    vec![
        ("status", schema_for!(StatusDocument)),
        ("account", schema_for!(AccountStatus)),
        ("selection", schema_for!(SelectionResult)),
        ("groups-catalog", schema_for!(GroupsCatalog)),
        ("group-details", schema_for!(GroupDetails)),
        ("server-listing", schema_for!(ServerListingDocument)),
        ("server-pick", schema_for!(ServerPickDocument)),
        ("servers-refresh-report", schema_for!(ServersRefreshReport)),
        ("forwarded-port", schema_for!(ForwardedPortDocument)),
        ("daemon-status", schema_for!(DaemonStatusDocument)),
        ("login", schema_for!(LoginDocument)),
        ("error", schema_for!(CliErrorDocument)),
        ("status-watch", schema_for!(StatusWatchItem)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ForwardedPortPhase, PROTOCOL_VERSION};

    const ALL_RPC_CODES: [RpcErrorCode; 25] = [
        RpcErrorCode::NotImplemented,
        RpcErrorCode::InvalidParams,
        RpcErrorCode::UnsupportedProtocol,
        RpcErrorCode::PermissionDenied,
        RpcErrorCode::NotAuthenticated,
        RpcErrorCode::EntitlementMissing,
        RpcErrorCode::NoEligibleServer,
        RpcErrorCode::NetworkUnavailable,
        RpcErrorCode::TunnelFailed,
        RpcErrorCode::KillSwitchFailed,
        RpcErrorCode::DnsConfigFailed,
        RpcErrorCode::FirewallFailed,
        RpcErrorCode::SplitTunnelFailed,
        RpcErrorCode::PortForwardingFailed,
        RpcErrorCode::DaemonBusy,
        RpcErrorCode::ConfigInvalid,
        RpcErrorCode::CredentialBackendUnavailable,
        RpcErrorCode::SecureCoreUnavailable,
        RpcErrorCode::ProtocolUnavailable,
        RpcErrorCode::UpstreamCapabilityBlocked,
        RpcErrorCode::UnsupportedChallenge,
        RpcErrorCode::ConfirmationRequired,
        RpcErrorCode::RateLimited,
        RpcErrorCode::CredentialPersistenceUnhealthy,
        RpcErrorCode::Internal,
    ];

    #[test]
    fn every_root_schema_generates() {
        let schemas = root_schemas();
        assert_eq!(schemas.len(), 13);
        let mut names: Vec<&str> = schemas.iter().map(|(name, _)| *name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 13, "schema names must be unique");
        for name in ["server-listing", "server-pick", "status-watch"] {
            assert!(names.contains(&name), "{name} is published");
        }
        assert!(
            !names.contains(&"servers"),
            "the slice-5 summary document is replaced by server-listing"
        );
        for (name, schema) in schemas {
            assert!(
                serde_json::to_value(&schema).is_ok(),
                "schema {name} failed to serialize"
            );
        }
    }

    /// Each CLI code is the SCREAMING form of the RPC code's kebab name, so
    /// a script can match either spelling without a lookup table.
    #[test]
    fn cli_codes_are_the_screaming_form_of_the_rpc_codes() {
        for rpc in ALL_RPC_CODES {
            let kebab = serde_json::to_value(rpc).unwrap();
            let expected = kebab.as_str().unwrap().replace('-', "_").to_uppercase();
            let cli = CliErrorCode::from(rpc);
            assert_eq!(cli.as_str(), expected, "{rpc:?}");
            assert_eq!(serde_json::to_value(cli).unwrap(), expected, "{rpc:?}");
        }
        for (code, text) in [
            (CliErrorCode::DaemonUnavailable, "DAEMON_UNAVAILABLE"),
            (CliErrorCode::Usage, "USAGE"),
            (CliErrorCode::InputRequired, "INPUT_REQUIRED"),
        ] {
            assert_eq!(serde_json::to_value(code).unwrap(), text);
            assert_eq!(code.to_string(), text);
        }
    }

    fn state() -> DaemonState {
        DaemonState {
            protocol_version: PROTOCOL_VERSION,
            daemon_version: "0.1.0".into(),
            vpn_state: VpnState::Connected,
            network_integration: NetworkIntegration::NetworkManager,
            active_owner_uid: Some(1000),
            latest_event_seq: Some(9),
            features: None,
            forwarded_port: Some(ForwardedPortState {
                phase: ForwardedPortPhase::Active,
                port: Some(41234),
                renew_at_unix: Some(30),
                expires_at_unix: Some(60),
                failures: 0,
            }),
            agent_wait: Some(AgentWaitState::SoftJailed),
            connection: None,
            kill_switch: None,
        }
    }

    /// The status document keeps the shape of the hand-built document the
    /// CLI printed before it was typed: the daemon state minus the
    /// internal `latest_event_seq`, with `vpn_state` named `state`.
    #[test]
    fn the_status_document_keeps_the_existing_shape() {
        let state = state();
        let document = serde_json::to_value(StatusDocument::from(&state)).unwrap();
        let expected = serde_json::json!({
            "state": "connected",
            "network_integration": "network-manager",
            "daemon_version": "0.1.0",
            "protocol_version": PROTOCOL_VERSION,
            "active_owner_uid": 1000,
            "forwarded_port": {"phase": "active", "port": 41234, "renew_at_unix": 30,
                               "expires_at_unix": 60, "failures": 0},
            "agent_wait": {"kind": "soft-jailed"},
        });
        assert_eq!(document, expected);
        assert_eq!(
            state.network_integration.as_str(),
            document["network_integration"]
        );
    }

    fn card() -> ConnectionInfo {
        ConnectionInfo {
            server: crate::ConnectedServer {
                id: "srv-42".into(),
                name: "UK#42".into(),
                entry_country: "CH".into(),
                exit_country: "GB".into(),
                city: Some("London".into()),
                tier: 2,
            },
            entry_ip: Some("185.0.0.1".into()),
            exit_ips: vec!["185.0.0.2".into()],
            protocol: Some(crate::SelectionProtocol::WireguardUdp),
            port: Some(51820),
            started_unix: 1_000,
            connected_since_unix: Some(1_005),
            stats: Some(crate::TrafficStats {
                rx_bytes: 2048,
                tx_bytes: 1024,
                last_handshake_age_secs: 3,
                rtt_ms: 20,
                loss_ratio: Some(0.0),
            }),
        }
    }

    /// Slice 5b: the card and the kill switch are additive keys; every
    /// key the slice-5 document had keeps its name and value.
    #[test]
    fn the_status_document_carries_the_card_and_kill_switch() {
        let mut state = state();
        state.connection = Some(Box::new(card()));
        state.kill_switch = Some(KillSwitchState {
            mode: crate::KillSwitchMode::Permanent,
            engaged: true,
        });
        let document = serde_json::to_value(StatusDocument::from(&state)).unwrap();
        assert_eq!(document["connection"]["server"]["name"], "UK#42");
        assert_eq!(document["connection"]["protocol"], "wireguard-udp");
        assert_eq!(document["connection"]["stats"]["rx_bytes"], 2048);
        assert_eq!(
            document["kill_switch"],
            serde_json::json!({"mode": "permanent", "engaged": true})
        );
        let without = serde_json::to_value(StatusDocument::from(&self::state())).unwrap();
        let mut stripped = document.as_object().unwrap().clone();
        stripped.remove("connection");
        stripped.remove("kill_switch");
        assert_eq!(serde_json::Value::Object(stripped), without);
        let back: StatusDocument = serde_json::from_value(document).unwrap();
        assert_eq!(back, StatusDocument::from(&state));
    }

    #[test]
    fn the_listing_document_carries_a_refusal_body() {
        let document = ServerListingDocument {
            filter: ServerFilter {
                country: Some("GB".into()),
                ..ServerFilter::default()
            },
            revision: Some(CatalogRevision {
                etag: Some("\"e\"".into()),
                fetched_unix: 1_000,
            }),
            entitlement_known: true,
            total: 0,
            fastest: None,
            fastest_refusal: Some(CliErrorBody {
                code: CliErrorCode::NoEligibleServer,
                exit: 5,
                message: "no server".into(),
                details: None,
            }),
            countries: Vec::new(),
        };
        let value = serde_json::to_value(&document).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "filter": {"country": "GB"},
                "revision": {"etag": "\"e\"", "fetched_unix": 1000},
                "entitlement_known": true,
                "total": 0,
                "fastest_refusal": {"code": "NO_ELIGIBLE_SERVER", "exit": 5, "message": "no server"},
                "countries": [],
            })
        );
        let back: ServerListingDocument = serde_json::from_value(value).unwrap();
        assert_eq!(back, document);
    }

    /// Each watch item is tagged by `kind`, and optional keys are absent,
    /// never `null`.
    #[test]
    fn watch_items_serialize_tagged_by_kind() {
        let linked = StatusWatchItem::Linked {
            link: 2,
            daemon_version: "0.1.0".into(),
        };
        assert_eq!(
            serde_json::to_value(&linked).unwrap(),
            serde_json::json!({"kind": "linked", "link": 2, "daemon_version": "0.1.0"})
        );
        let snapshot = StatusWatchItem::Snapshot {
            link: 1,
            cause: WatchCause::Resynchronized,
            resync: true,
            gap: Some(WatchGap {
                last_seen_seq: Some(17),
                resumed_at_seq: Some(23),
            }),
            seq: Some(23),
            status: Box::new(StatusDocument::from(&state())),
        };
        let value = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(value["kind"], "snapshot");
        assert_eq!(value["cause"], "resynchronized");
        assert_eq!(value["resync"], true);
        assert_eq!(
            value["gap"],
            serde_json::json!({"last_seen_seq": 17, "resumed_at_seq": 23})
        );
        assert_eq!(value["status"]["state"], "connected");
        let plain = StatusWatchItem::Snapshot {
            link: 1,
            cause: WatchCause::AfterEvent,
            resync: false,
            gap: None,
            seq: None,
            status: Box::new(StatusDocument::from(&state())),
        };
        let value = serde_json::to_value(&plain).unwrap();
        assert_eq!(value["cause"], "after-event");
        assert!(value.get("gap").is_none() && value.get("seq").is_none());
        let event = StatusWatchItem::Event {
            link: 1,
            seq: 18,
            event: Event::StateChanged {
                from: VpnState::Connecting,
                to: VpnState::Connected,
            },
        };
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            serde_json::json!({"kind": "event", "link": 1, "seq": 18,
                "event": {"kind": "state-changed", "from": "connecting", "to": "connected"}})
        );
        let unlinked = StatusWatchItem::Unlinked {
            link: 1,
            reason: "eof".into(),
            retry_in_ms: 250,
        };
        let value = serde_json::to_value(&unlinked).unwrap();
        assert_eq!(
            value,
            serde_json::json!({"kind": "unlinked", "link": 1, "reason": "eof", "retry_in_ms": 250})
        );
        let back: StatusWatchItem = serde_json::from_value(value).unwrap();
        assert!(matches!(back, StatusWatchItem::Unlinked { link: 1, .. }));
    }

    #[test]
    fn the_absent_port_document_is_a_null_port() {
        let absent = ForwardedPortDocument::from(None);
        assert_eq!(
            serde_json::to_value(&absent).unwrap(),
            serde_json::json!({"port": null})
        );
        let back: ForwardedPortDocument =
            serde_json::from_value(serde_json::json!({"port": null})).unwrap();
        assert_eq!(back, absent);
        let lease = state().forwarded_port.unwrap();
        let present = ForwardedPortDocument::from(Some(&lease));
        assert_eq!(
            serde_json::to_value(&present).unwrap(),
            serde_json::to_value(&lease).unwrap()
        );
    }

    #[test]
    fn the_error_document_omits_absent_details() {
        let document = CliErrorDocument {
            error: CliErrorBody {
                code: CliErrorCode::DaemonUnavailable,
                exit: 13,
                message: "daemon unavailable".into(),
                details: None,
            },
        };
        assert_eq!(
            serde_json::to_value(&document).unwrap(),
            serde_json::json!({"error": {"code": "DAEMON_UNAVAILABLE", "exit": 13,
                                         "message": "daemon unavailable"}})
        );
    }
}
