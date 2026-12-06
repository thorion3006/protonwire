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

use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};

use crate::{
    AccountStatus, AgentWaitState, DaemonState, FeaturesState, ForwardedPortState, GroupDetails,
    GroupsCatalog, NetworkIntegration, RpcErrorCode, SelectionResult, ServersRefreshReport,
    VpnState,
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

/// `veilport status` (FR-118, FR-127O).
///
/// Optional sections are absent, never `null`, when the daemon does not
/// report them (no connection, or a caller who is not the connection
/// owner).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
        }
    }
}

/// `veilport servers`: a summary of the cached catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ServersDocument {
    /// Logical servers in the cached catalog (0 when nothing is cached).
    pub logical_servers: usize,
    /// The cached revision's `ETag`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// When the cached revision was fetched (Unix seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fetched_unix: Option<u64>,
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
        ("servers", schema_for!(ServersDocument)),
        ("servers-refresh-report", schema_for!(ServersRefreshReport)),
        ("forwarded-port", schema_for!(ForwardedPortDocument)),
        ("daemon-status", schema_for!(DaemonStatusDocument)),
        ("login", schema_for!(LoginDocument)),
        ("error", schema_for!(CliErrorDocument)),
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
        assert_eq!(schemas.len(), 11);
        let mut names: Vec<&str> = schemas.iter().map(|(name, _)| *name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), 11, "schema names must be unique");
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
