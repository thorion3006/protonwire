//! Daemon state view models consumed by all clients.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// High-level VPN state machine states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum VpnState {
    /// No tunnel exists.
    Disconnected,
    /// A connection attempt is in progress.
    Connecting,
    /// A tunnel is up.
    Connected,
    /// A teardown is in progress.
    Disconnecting,
}

impl std::fmt::Display for VpnState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            VpnState::Disconnected => "disconnected",
            VpnState::Connecting => "connecting",
            VpnState::Connected => "connected",
            VpnState::Disconnecting => "disconnecting",
        })
    }
}

/// Host network integration mode (PRD 6.6). ProtonWire always owns the tunnel
/// and privacy policy; the mode only controls uplink observation and DNS
/// cooperation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkIntegration {
    /// Pick NetworkManager or systemd-networkd when either owns the default
    /// uplink, otherwise native.
    Auto,
    /// Observe netlink directly.
    Native,
    /// Cooperate with NetworkManager.
    NetworkManager,
    /// Cooperate with systemd-networkd.
    Networkd,
}

impl NetworkIntegration {
    /// String form used in the `status` JSON document.
    pub fn as_str(self) -> &'static str {
        match self {
            NetworkIntegration::Auto => "auto",
            NetworkIntegration::Native => "native",
            NetworkIntegration::NetworkManager => "network-manager",
            NetworkIntegration::Networkd => "networkd",
        }
    }
}

/// Full daemon state snapshot — the authoritative view clients resynchronize
/// against (PRD FR-127D). Connection details (server, tunnel statistics,
/// requested-vs-applied features) join this struct in Milestone 4+ as
/// additive-optional fields, which are wire-compatible WITHOUT a protocol
/// version bump (old and new documents round-trip — see
/// `snapshot_sequence_is_optional_on_the_wire` for the same rule on
/// `latest_event_seq`). A version bump is reserved for representation
/// changes that break older readers: renaming or repurposing fields,
/// changing a field's type or semantics, or making a previously-optional
/// field mandatory.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DaemonState {
    /// Protocol version the daemon speaks.
    pub protocol_version: u32,
    /// Daemon build version.
    pub daemon_version: String,
    /// Current VPN state.
    pub vpn_state: VpnState,
    /// Configured network integration mode (the configured value in Milestone
    /// 1; the resolved adapter once Milestone 5 lands).
    pub network_integration: NetworkIntegration,
    /// UID of the user who owns the active or most recent connection attempt,
    /// if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_owner_uid: Option<u32>,
    /// Sequence number of the newest event already reflected in this
    /// snapshot. Daemons that predate the field omit it; clients treat
    /// `None` as "sequence unknown" and fall back to their gap event.
    ///
    /// The resynchronization race this closes (Codex PR review round 2,
    /// finding 1): `GetState` is a separate request, so events can be
    /// published while it is in flight and the snapshot can reflect
    /// sequences newer than the gap event that triggered the resync.
    /// Pairing the snapshot with its own sequence lets the SDK advance
    /// its cursor coherently instead of replaying older buffered events
    /// after the newer snapshot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_event_seq: Option<u64>,
    /// The LocalAgent feature negotiation snapshot (T-39): requested
    /// vs applied vs refused. Present only while a connection exists
    /// — absent on the wire otherwise (the same additive-optional
    /// rule as `latest_event_seq` above: old and new documents
    /// round-trip without a protocol version bump).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub features: Option<FeaturesState>,
    /// The forwarded-port lease (FR-92/FR-94A). Present only while the
    /// active connection runs port forwarding, and only to the
    /// connection owner and root — absent otherwise (the same
    /// additive-optional rule as `features`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forwarded_port: Option<ForwardedPortState>,
    /// Why the LocalAgent session is holding the connection (FR-7M:
    /// jail states — a low plan, a disabled user, a pending invoice, a
    /// session over limit, VPN 2FA…). Present only while the server
    /// reports one, and only to the connection owner and root — it is
    /// a fact about their account (the same additive-optional rule).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_wait: Option<AgentWaitState>,
}

/// Why the LocalAgent session is waiting (FR-7M).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum AgentWaitState {
    /// Soft-jailed: features are restricted until the cause resolves.
    SoftJailed,
    /// Hard-jailed: one entry per reason the server gave.
    HardJailed {
        /// The server's jail entries.
        jails: Vec<AgentJail>,
    },
}

/// One hard-jail entry the server reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AgentJail {
    /// The jail category.
    pub reason: AgentJailReason,
    /// The server's numeric code.
    pub code: u64,
    /// The server's message: an untrusted display string, bounded and
    /// stripped of control characters by the daemon.
    pub message: String,
}

/// The jail category (FR-7M).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum AgentJailReason {
    /// Bad user behavior.
    BadUserBehavior,
    /// The user is disabled.
    DisabledUser,
    /// The plan tier is too low.
    LowPlan,
    /// VPN 2FA is required.
    Need2fa,
    /// An invoice is pending.
    PendingInvoice,
    /// Too many simultaneous sessions.
    SessionOverLimit,
    /// The server waits for a client-challenge reply.
    WaitingClientChallengeReply,
    /// An internal server-side jail.
    Internal,
    /// Any other jail reason.
    Other,
}

/// The wire name (kebab-case, as serialized) for the human views.
impl std::fmt::Display for AgentJailReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::BadUserBehavior => "bad-user-behavior",
            Self::DisabledUser => "disabled-user",
            Self::LowPlan => "low-plan",
            Self::Need2fa => "need2fa",
            Self::PendingInvoice => "pending-invoice",
            Self::SessionOverLimit => "session-over-limit",
            Self::WaitingClientChallengeReply => "waiting-client-challenge-reply",
            Self::Internal => "internal",
            Self::Other => "other",
        })
    }
}

/// The lease phase of a forwarded port (FR-92).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ForwardedPortPhase {
    /// No port yet: the mapping request is in flight or backing off.
    Requesting,
    /// A port is forwarded and its lease is current.
    Active,
    /// A port is forwarded but renewals are failing; it is lost at
    /// `expires_at_unix` unless a renewal succeeds.
    Expiring,
}

/// The forwarded-port lease as status shows it (FR-92).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ForwardedPortState {
    /// The lease phase.
    pub phase: ForwardedPortPhase,
    /// The forwarded external port (UDP and TCP); absent while
    /// requesting.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// When the next renewal is due (Unix seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renew_at_unix: Option<u64>,
    /// When the gateway drops the mapping unless renewed (Unix seconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<u64>,
    /// Consecutive failures: requests while requesting, renewals while
    /// expiring; 0 while active.
    pub failures: u32,
}

/// A NetShield filtering level (the wire mirror of the engine's
/// enum, in the config section's vocabulary).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum NetshieldLevel {
    /// No filtering.
    Off,
    /// Malware only.
    Malware,
    /// Ads, trackers, malware.
    AdsTrackersMalware,
    /// Adult content plus ads, trackers, malware.
    AdultAdsTrackersMalware,
}

impl std::fmt::Display for NetshieldLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Off => "off",
            Self::Malware => "malware",
            Self::AdsTrackersMalware => "ads-trackers-malware",
            Self::AdultAdsTrackersMalware => "adult-ads-trackers-malware",
        })
    }
}

/// One refusable LocalAgent feature setting's identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FeatureSetting {
    /// NetShield level.
    Netshield,
    /// VPN Accelerator (split TCP).
    SplitTcp,
    /// Moderate NAT.
    RandomNat,
    /// NAT-PMP port forwarding.
    PortForwarding,
    /// Safe mode (soft jail).
    SafeMode,
    /// Censorship circumvention routing.
    CircumventionRouting,
    /// Secure-Core bounce.
    Bouncing,
}

impl std::fmt::Display for FeatureSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Netshield => "netshield",
            Self::SplitTcp => "split-tcp",
            Self::RandomNat => "random-nat",
            Self::PortForwarding => "port-forwarding",
            Self::SafeMode => "safe-mode",
            Self::CircumventionRouting => "circumvention-routing",
            Self::Bouncing => "bouncing",
        })
    }
}

/// The LocalAgent feature request/applied set (the wire mirror of
/// the engine's agent settings for status rendering). `None` fields
/// are "no preference" — never reported as active (T-20's rule).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AgentFeatures {
    /// The NetShield level.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub netshield_level: Option<NetshieldLevel>,
    /// VPN Accelerator (split TCP).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub split_tcp: Option<bool>,
    /// Moderate NAT.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub random_nat: Option<bool>,
    /// NAT-PMP port forwarding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_forwarding: Option<bool>,
    /// Safe mode (soft jail).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub soft_jail: Option<bool>,
    /// Censorship circumvention routing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub circumvention_routing: Option<bool>,
}

/// T-39's status block: the requested set, what the server APPLIED
/// (`None` = unconfirmed — the negotiation is still running or the
/// connection left the confirmed state), and the settings the server
/// explicitly REFUSED. Refusals and the applied set are
/// complementary answers to the current request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FeaturesState {
    /// What the daemon requests: the connect-time set, or the latest
    /// mid-session change (`UpdateFeatures`).
    pub requested: AgentFeatures,
    /// What the server applied, once confirmed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied: Option<AgentFeatures>,
    /// The settings the server explicitly refused. Omitted from the wire
    /// when empty, so a missing key deserializes as "nothing refused".
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<FeatureSetting>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::PROTOCOL_VERSION;

    #[test]
    fn state_serializes_prd_shapes() {
        let state = DaemonState {
            forwarded_port: None,
            agent_wait: None,
            protocol_version: PROTOCOL_VERSION,
            daemon_version: "0.1.0".into(),
            vpn_state: VpnState::Disconnected,
            network_integration: NetworkIntegration::Auto,
            active_owner_uid: None,
            latest_event_seq: None,
            features: None,
        };
        let json = serde_json::to_value(&state).unwrap();
        assert_eq!(json["vpn_state"], "disconnected");
        assert_eq!(json["network_integration"], "auto");
        assert!(json.get("active_owner_uid").is_none());
        assert!(json.get("latest_event_seq").is_none());
        assert!(json.get("features").is_none());
    }

    /// Codex PR review round 2, finding 1: the field is additive-optional —
    /// a document from a daemon that never stamps it (or an older daemon)
    /// still deserializes, with the sequence reported as unknown.
    #[test]
    fn snapshot_sequence_is_optional_on_the_wire() {
        let stamped = serde_json::json!({
            "protocol_version": 1,
            "daemon_version": "0.1.0",
            "vpn_state": "disconnected",
            "network_integration": "auto",
            "latest_event_seq": 7,
        });
        let state: DaemonState = serde_json::from_value(stamped).unwrap();
        assert_eq!(state.latest_event_seq, Some(7));

        let legacy = serde_json::json!({
            "protocol_version": 1,
            "daemon_version": "0.1.0",
            "vpn_state": "disconnected",
            "network_integration": "auto",
        });
        let state: DaemonState = serde_json::from_value(legacy).unwrap();
        assert_eq!(state.latest_event_seq, None);
    }

    /// PR #34 review: `refused` is omitted from the wire when empty, so the
    /// daemon's own GetState document (no refusals) must deserialize back —
    /// a missing `refused` key means "nothing refused", not a parse error.
    #[test]
    fn jail_reasons_display_as_their_wire_names() {
        use AgentJailReason::*;
        for reason in [
            BadUserBehavior,
            DisabledUser,
            LowPlan,
            Need2fa,
            PendingInvoice,
            SessionOverLimit,
            WaitingClientChallengeReply,
            Internal,
            Other,
        ] {
            assert_eq!(
                serde_json::to_value(reason).unwrap(),
                reason.to_string(),
                "{reason:?}"
            );
        }
    }

    #[test]
    fn features_state_round_trips_with_no_refusals() {
        let state = DaemonState {
            protocol_version: PROTOCOL_VERSION,
            daemon_version: "0.1.0".into(),
            vpn_state: VpnState::Disconnected,
            network_integration: NetworkIntegration::Auto,
            active_owner_uid: None,
            latest_event_seq: None,
            forwarded_port: None,
            agent_wait: None,
            features: Some(FeaturesState {
                requested: AgentFeatures::default(),
                applied: None,
                refused: Vec::new(),
            }),
        };
        let json = serde_json::to_value(&state).unwrap();
        assert!(json["features"].get("refused").is_none());
        let back: DaemonState = serde_json::from_value(json).unwrap();
        assert_eq!(back.features, state.features);
    }
}
