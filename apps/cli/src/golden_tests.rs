//! Golden tests for the CLI documents (PRD FR-127O, FR-127P): each
//! representative document is rendered in text, json and yaml and compared
//! with `apps/cli/tests/golden/<case>.{txt,json,yaml}`, and every json and
//! yaml rendering is validated against its published schema in
//! `schemas/cli/v1/`.
//!
//! The renderers are exercised directly because a frontend may not link the
//! IPC test server (dependency rule T-23). Regenerate the goldens with
//! `VEILPORT_UPDATE_GOLDEN=1 cargo test -p veilport-cli golden`.

use std::io::{self, Write};
use std::path::{Path, PathBuf};

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use serde::Serialize;
use veilport_client::ClientError;
use veilport_client::bridge::{SnapshotCause, Update};
use veilport_frontend_api::cli::{
    CliErrorCode, DaemonStatusDocument, ForwardedPortDocument, OutputFormat, ServerPickDocument,
    StatusDocument,
};
use veilport_frontend_api::{
    AccountStatus, AgentFeatures, AgentJail, AgentJailReason, AgentWaitState, CatalogRevision,
    ConnectedServer, ConnectionInfo, CredentialSourceStatus, CredentialStartupRead, DaemonState,
    Event, EventEnvelope, FeatureSetting, FeaturesState, ForwardedPortPhase, ForwardedPortState,
    GroupAvailability, GroupDetails, GroupProvenance, GroupSummary, GroupsCatalog,
    HardFiltersReport, KillSwitchMode, KillSwitchState, NetshieldLevel, NetworkIntegration,
    NoticeLevel, PersistenceHealth, PhysicalCountrySource, PhysicalCountryValue, ResolvedSelector,
    RpcError, RpcErrorCode, SelectedServer, SelectionCatalogProvenance, SelectionFeature,
    SelectionProtocol, SelectionResult, ServerCatalog, ServerEntry, ServerFeatureFlags,
    ServerFilter, ServerLock, ServerStatus, ServersRefreshOutcome, ServersRefreshReport,
    SessionStatus, StageReport, TrafficStats, VpnState, WinnerSignals, WritableStoreStatus,
};

use crate::commands::{
    render_account_text, render_daemon_status_text, render_group_details_text,
    render_group_list_text, render_selection_text,
};
use crate::output::{self, CliError};
use crate::port::render_port_text;
use crate::servers::{
    listing_document, render_listing_text, render_pick_text, render_refresh_report_text,
};
use crate::status::render_status_text;
use crate::style::TermStyle;
use crate::watch::{NoProbe, fake::FakeSource, render_watch_line, run_watch};

/// The clock of every golden: 2026-12-06 10:40 UTC.
const NOW: u64 = 1_796_553_600;

const UPDATE_ENV: &str = "VEILPORT_UPDATE_GOLDEN";

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn schema_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/cli/v1")
}

/// Validates `instance` against `schemas/cli/v1/<schema>.schema.json`.
fn validate(schema: &str, instance: &serde_json::Value) {
    if let Err(error) = check_schema(schema, instance) {
        panic!("document does not match {schema}: {error}\n{instance:#}");
    }
}

/// The validation outcome of `instance` against a published CLI schema.
fn check_schema(schema: &str, instance: &serde_json::Value) -> Result<(), String> {
    let path = schema_dir().join(format!("{schema}.schema.json"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}; run `cargo xtask schema-gen`", path.display()));
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    let url = format!("file:///veilport/schemas/cli/v1/{schema}.schema.json");
    let mut schemas = boon::Schemas::new();
    let mut compiler = boon::Compiler::new();
    compiler.add_resource(&url, value).unwrap();
    let index = compiler
        .compile(&url, &mut schemas)
        .unwrap_or_else(|e| panic!("{schema} does not compile: {e}"));
    schemas
        .validate(instance, index)
        .map_err(|error| error.to_string())
}

/// The validator rejects documents that break the contract, so a passing
/// golden means something.
#[test]
fn the_schemas_reject_wrong_documents() {
    let bad_code = serde_json::json!({"error": {"code": "NOPE", "exit": 1, "message": "m"}});
    assert!(check_schema("error", &bad_code).is_err());
    let missing_exit = serde_json::json!({"error": {"code": "USAGE", "message": "m"}});
    assert!(check_schema("error", &missing_exit).is_err());
    let ok = serde_json::json!({"error": {"code": "USAGE", "exit": 2, "message": "m"}});
    assert!(check_schema("error", &ok).is_ok());
    let bad_state = serde_json::json!({"state": "flying", "network_integration": "auto",
        "daemon_version": "0.1.0", "protocol_version": 7});
    assert!(check_schema("status", &bad_state).is_err());
    assert!(check_schema("forwarded-port", &serde_json::json!({"port": 5})).is_err());
}

/// Compares `actual` with the golden file, or rewrites it in update mode.
fn compare(file: &str, actual: &str) {
    let path = golden_dir().join(file);
    if std::env::var_os(UPDATE_ENV).is_some() {
        std::fs::create_dir_all(golden_dir()).unwrap();
        std::fs::write(&path, actual).unwrap();
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}; regenerate with {UPDATE_ENV}=1", path.display()));
    assert_eq!(
        actual, expected,
        "{file} differs from its golden; regenerate with {UPDATE_ENV}=1 if intended"
    );
}

fn render(
    format: OutputFormat,
    write: impl FnOnce(OutputFormat, &mut dyn Write) -> io::Result<()>,
) -> String {
    let mut out = Vec::new();
    write(format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

/// One golden case: text, json and yaml, with schema validation of both
/// machine forms and a check that they carry the same document.
fn case(name: &str, schema: &str, write: impl Fn(OutputFormat, &mut dyn Write) -> io::Result<()>) {
    let text = render(OutputFormat::Text, &write);
    let json = render(OutputFormat::Json, &write);
    let yaml = render(OutputFormat::Yaml, &write);
    assert!(!text.contains('\x1b'), "{name}: no colour in golden text");
    let from_json: serde_json::Value = serde_json::from_str(&json).unwrap();
    let from_yaml: serde_json::Value = serde_norway::from_str(&yaml).unwrap();
    assert_eq!(from_json, from_yaml, "{name}: json and yaml must agree");
    validate(schema, &from_json);
    validate(schema, &from_yaml);
    compare(&format!("{name}.txt"), &text);
    compare(&format!("{name}.json"), &json);
    compare(&format!("{name}.yaml"), &yaml);
}

/// A document case through [`output::emit`].
fn document_case<T: Serialize>(
    name: &str,
    schema: &str,
    document: &T,
    text: impl Fn(&mut dyn Write, &T) -> io::Result<()>,
) {
    case(name, schema, |format, out| {
        output::emit(format, out, document, &text)
    });
}

/// An error case through [`output::report_error`]; the text golden is the
/// stderr line.
fn error_case(name: &str, error: &CliError) {
    case(name, "error", |format, out| {
        output::report_error(format, TermStyle::plain(), error, out)
    });
    let document = serde_json::to_value(error.document()).unwrap();
    assert_eq!(document["error"]["exit"], error.exit_code());
}

fn state(vpn_state: VpnState) -> DaemonState {
    DaemonState {
        protocol_version: 7,
        daemon_version: "0.1.0".into(),
        vpn_state,
        network_integration: NetworkIntegration::Auto,
        active_owner_uid: None,
        latest_event_seq: Some(4),
        features: None,
        forwarded_port: None,
        agent_wait: None,
        connection: None,
        kill_switch: None,
    }
}

fn lease() -> ForwardedPortState {
    ForwardedPortState {
        phase: ForwardedPortPhase::Active,
        port: Some(41234),
        renew_at_unix: Some(1_030),
        expires_at_unix: Some(1_060),
        failures: 0,
    }
}

fn group_summary(id: &str, origin: &str, available: bool) -> GroupSummary {
    GroupSummary {
        id: id.into(),
        label: format!("Label for {id}"),
        origin: origin.into(),
        definition_source: "veilport".into(),
        entitlement: "plan-dependent".into(),
        ranking_policy: "proton-score".into(),
        allowed_ranking_overrides: vec!["latency".into()],
        availability: GroupAvailability {
            available,
            reason: (!available).then(|| "no-eligible-server".into()),
        },
    }
}

fn status_case(name: &str, state: &DaemonState) {
    document_case(name, "status", &StatusDocument::from(state), |w, d| {
        render_status_text(w, d, TermStyle::plain(), NOW)
    });
}

#[test]
fn golden_status_disconnected() {
    status_case("status-disconnected", &state(VpnState::Disconnected));
}

/// A Secure Core connection card: route, protocol and port, addresses,
/// connected time, traffic, and the engaged kill switch.
fn card() -> ConnectionInfo {
    ConnectionInfo {
        server: ConnectedServer {
            id: "srv-sc-1".into(),
            name: "CH-UK#1".into(),
            entry_country: "CH".into(),
            exit_country: "GB".into(),
            city: Some("London".into()),
            tier: 2,
        },
        entry_ip: Some("185.159.157.10".into()),
        exit_ips: vec!["185.159.157.20".into(), "185.159.157.21".into()],
        protocol: Some(SelectionProtocol::WireguardUdp),
        port: Some(51820),
        started_unix: NOW - 3_800,
        connected_since_unix: Some(NOW - 3_723),
        stats: Some(TrafficStats {
            rx_bytes: 1_258_291,
            tx_bytes: 348_160,
            last_handshake_age_secs: 12,
            rtt_ms: 31,
            loss_ratio: Some(0.0),
        }),
    }
}

#[test]
fn golden_status_connected_card() {
    let mut state = state(VpnState::Connected);
    state.active_owner_uid = Some(1000);
    state.connection = Some(Box::new(card()));
    state.kill_switch = Some(KillSwitchState {
        mode: KillSwitchMode::On,
        engaged: true,
    });
    status_case("status-connected-card", &state);
}

/// A card while connecting: no clock and no traffic yet.
#[test]
fn golden_status_connecting() {
    let mut state = state(VpnState::Connecting);
    state.active_owner_uid = Some(1000);
    let mut card = card();
    card.server.entry_country = "GB".into();
    card.server.name = "UK#42".into();
    card.entry_ip = None;
    card.exit_ips = Vec::new();
    card.protocol = Some(SelectionProtocol::Stealth);
    card.port = None;
    card.connected_since_unix = None;
    card.stats = None;
    state.connection = Some(Box::new(card));
    state.kill_switch = Some(KillSwitchState {
        mode: KillSwitchMode::Permanent,
        engaged: true,
    });
    status_case("status-connecting", &state);
}

/// Another user's view: the daemon drops the card; the host's kill
/// switch stays.
#[test]
fn golden_status_non_owner() {
    let mut state = state(VpnState::Connected);
    state.kill_switch = Some(KillSwitchState {
        mode: KillSwitchMode::On,
        engaged: true,
    });
    status_case("status-non-owner", &state);
}

#[test]
fn golden_status_connected() {
    let mut state = state(VpnState::Connected);
    state.active_owner_uid = Some(1000);
    state.features = Some(FeaturesState {
        requested: AgentFeatures {
            netshield_level: Some(NetshieldLevel::AdsTrackersMalware),
            split_tcp: Some(true),
            port_forwarding: Some(true),
            ..Default::default()
        },
        applied: Some(AgentFeatures {
            netshield_level: Some(NetshieldLevel::AdsTrackersMalware),
            split_tcp: Some(true),
            ..Default::default()
        }),
        refused: vec![FeatureSetting::PortForwarding],
    });
    state.forwarded_port = Some(lease());
    state.agent_wait = Some(AgentWaitState::HardJailed {
        jails: vec![AgentJail {
            reason: AgentJailReason::PendingInvoice,
            code: 86_150,
            message: "An invoice is pending".into(),
        }],
    });
    status_case("status-connected", &state);
}

#[test]
fn the_status_text_colours_the_state_only_when_asked() {
    let document = StatusDocument::from(&state(VpnState::Connected));
    let mut plain = Vec::new();
    render_status_text(&mut plain, &document, TermStyle::plain(), NOW).unwrap();
    let mut coloured = Vec::new();
    let ansi16 = TermStyle::with_depth(veilport_design_tokens::ColorDepth::Ansi16);
    render_status_text(&mut coloured, &document, ansi16, NOW).unwrap();
    let coloured = String::from_utf8(coloured).unwrap();
    assert!(!String::from_utf8(plain).unwrap().contains('\x1b'));
    assert!(coloured.contains("\x1b[32mProtected\x1b[0m"), "{coloured}");
}

#[test]
fn golden_selection() {
    document_case(
        "selection",
        "selection",
        &selection_result(),
        render_selection_text,
    );
}

fn selection_result() -> SelectionResult {
    SelectionResult {
        catalog: SelectionCatalogProvenance {
            server_catalog_etag: Some("\"etag-1\"".into()),
            server_catalog_fetched_unix: Some(1_000),
            group_catalog_revision: Some("reg-1".into()),
        },
        group: Some(GroupProvenance {
            group_id: "proton:fastest-country".into(),
            origin: "proton".into(),
            policy_provenance: "proton-default".into(),
        }),
        selector: ResolvedSelector {
            target: "country".into(),
            detail: Some("GB".into()),
            policy: "official".into(),
        },
        hard_filters: HardFiltersReport {
            considered: 20,
            survivors: 6,
            stages: vec![
                StageReport {
                    stage: "missing_feature".into(),
                    eliminated: 12,
                },
                StageReport {
                    stage: "offline".into(),
                    eliminated: 2,
                },
            ],
        },
        physical_country: Some(PhysicalCountryValue {
            country: "DE".into(),
            source: PhysicalCountrySource::ExplicitRequest,
        }),
        winner: SelectedServer {
            id: "srv-42".into(),
            name: "UK#42".into(),
            entry_country: "GB".into(),
            exit_country: "GB".into(),
            city: Some("London".into()),
            tier: 2,
            signals: WinnerSignals {
                provenance: "proton-score".into(),
                proton_score: Some(1.25),
                load: Some(37),
                latency_ms: None,
                weighted: None,
            },
        },
        requested_features: vec!["p2p".into()],
        feature_difference: Vec::new(),
    }
}

/// Review finding: the group and selection renderers wrote daemon strings
/// raw. Every one goes through `clean` now: no escape, no extra line.
#[test]
fn group_and_selection_text_strip_daemon_controls() {
    const HOSTILE: &str = "x\x1b]0;pwned\x07\x1b[2J\nSelected: fake\u{202e}";
    let mut selection = selection_result();
    selection.physical_country.as_mut().unwrap().country = HOSTILE.into();
    let group = selection.group.as_mut().unwrap();
    group.group_id = HOSTILE.into();
    group.origin = HOSTILE.into();
    group.policy_provenance = HOSTILE.into();
    selection.selector.policy = HOSTILE.into();
    selection.winner.signals.provenance = HOSTILE.into();
    selection.hard_filters.stages[0].stage = HOSTILE.into();
    selection.requested_features = vec![HOSTILE.into()];
    selection.feature_difference = vec![HOSTILE.into()];
    let mut summary = group_summary("proton:x", "proton", true);
    summary.id = HOSTILE.into();
    summary.label = HOSTILE.into();
    summary.origin = HOSTILE.into();
    summary.definition_source = HOSTILE.into();
    summary.ranking_policy = HOSTILE.into();
    summary.allowed_ranking_overrides = vec![HOSTILE.into()];
    let details = GroupDetails {
        summary: summary.clone(),
        immutable: true,
        connection_type: None,
        target: HOSTILE.into(),
        target_detail: Some(HOSTILE.into()),
        protocol_override: Some(HOSTILE.into()),
        connection_overrides: vec![[HOSTILE.into(), HOSTILE.into()]],
        selection_authority: None,
        sources: vec![HOSTILE.into()],
    };
    let catalog = GroupsCatalog {
        catalog_revision: HOSTILE.into(),
        taxonomy_revision: HOSTILE.into(),
        groups: vec![summary],
    };
    let mut rendered = Vec::new();
    let mut out = Vec::new();
    render_selection_text(&mut out, &selection).unwrap();
    rendered.push((String::from_utf8(out).unwrap(), 8));
    let mut out = Vec::new();
    render_group_details_text(&mut out, &details).unwrap();
    rendered.push((String::from_utf8(out).unwrap(), 9));
    let mut out = Vec::new();
    render_group_list_text(&mut out, &catalog, &catalog, None).unwrap();
    rendered.push((String::from_utf8(out).unwrap(), 2));
    for (text, lines) in rendered {
        assert!(
            !text.contains(['\x1b', '\x07', '\u{202e}']),
            "no daemon control reaches the terminal: {text:?}"
        );
        assert_eq!(text.lines().count(), lines, "{text}");
        assert!(text.contains("x]0;pwned[2J Selected: fake"), "{text}");
    }
}

#[test]
fn golden_group_list() {
    let catalog = GroupsCatalog {
        catalog_revision: "reg-1".into(),
        taxonomy_revision: "tax-1".into(),
        groups: vec![
            group_summary("proton:fastest-country", "proton", true),
            group_summary("veilport:fastest-europe", "veilport", false),
        ],
    };
    document_case("group-list", "groups-catalog", &catalog, |w, d| {
        render_group_list_text(w, &catalog, d, None)
    });
}

#[test]
fn golden_group_show() {
    let details = GroupDetails {
        summary: group_summary("proton:anti-censorship", "proton", true),
        immutable: true,
        connection_type: Some("standard".into()),
        target: "fastest".into(),
        target_detail: None,
        protocol_override: Some("stealth".into()),
        connection_overrides: vec![["netshield".into(), "off".into()]],
        selection_authority: None,
        sources: vec!["proton-vpn-docs".into()],
    };
    document_case(
        "group-show",
        "group-details",
        &details,
        render_group_details_text,
    );
}

#[test]
fn golden_account() {
    let account = AccountStatus {
        login_status: SessionStatus::LoggedIn,
        credential_source: CredentialSourceStatus::Systemd {
            directory: "/run/credentials/veilport.service".into(),
            startup_read: CredentialStartupRead::Read { schema_version: 1 },
        },
        writable_store: WritableStoreStatus {
            declared: "auto".into(),
            priority: vec!["secret-service".into(), "encrypted-file".into()],
        },
        persistence_health: Some(PersistenceHealth::Healthy),
        reauthentication_required: false,
    };
    document_case("account", "account", &account, render_account_text);
}

fn row(name: &str, entry: &str, exit: &str, city: Option<&str>, load: Option<u8>) -> ServerEntry {
    ServerEntry {
        id: format!("id-{name}"),
        name: name.into(),
        entry_country: entry.into(),
        exit_country: exit.into(),
        city: city.map(str::to_owned),
        state: None,
        load,
        tier: 2,
        features: ServerFeatureFlags::default(),
        status: ServerStatus::Online,
        locked: None,
    }
}

fn selected(name: &str, entry: &str, latency_ms: Option<u64>) -> SelectedServer {
    SelectedServer {
        id: format!("id-{name}"),
        name: name.into(),
        entry_country: entry.into(),
        exit_country: "GB".into(),
        city: Some("London".into()),
        tier: 2,
        signals: WinnerSignals {
            provenance: "catalog-only".into(),
            proton_score: Some(1.23),
            load: Some(12),
            latency_ms,
            weighted: None,
        },
    }
}

fn revision() -> Option<CatalogRevision> {
    Some(CatalogRevision {
        etag: Some("\"etag-1\"".into()),
        fetched_unix: NOW,
    })
}

/// A listing with every kind of row: badges, a Secure Core route, a
/// server in maintenance, a server with no city, locks of both kinds and
/// a country where every server is locked.
fn mixed_rows() -> Vec<ServerEntry> {
    let mut fast = row("UK#42", "GB", "GB", Some("London"), Some(12));
    fast.features = ServerFeatureFlags {
        p2p: true,
        streaming: true,
        ipv6: true,
        ..ServerFeatureFlags::default()
    };
    let mut secure_core = row("CH-UK#1", "CH", "GB", Some("London"), Some(30));
    secure_core.features.secure_core = true;
    secure_core.locked = Some(ServerLock::PlanFeature);
    let mut maintenance = row("UK#43", "GB", "GB", Some("London"), None);
    maintenance.status = ServerStatus::Maintenance;
    let mut no_city = row("UK#50", "GB", "GB", None, Some(20));
    no_city.tier = 3;
    no_city.locked = Some(ServerLock::AccountTier);
    let mut swiss = row("CH#1", "CH", "CH", Some("Zurich"), Some(8));
    swiss.features.tor = true;
    swiss.locked = Some(ServerLock::AccountTier);
    vec![fast, secure_core, maintenance, no_city, swiss]
}

fn listing_case(name: &str, filter: ServerFilter, catalog: ServerCatalog) {
    let document = listing_document(filter, catalog);
    document_case(name, "server-listing", &document, |w, d| {
        render_listing_text(w, d, TermStyle::plain())
    });
}

#[test]
fn golden_server_listing() {
    let catalog = ServerCatalog::from_rows(
        revision(),
        true,
        Some(selected("UK#42", "GB", None)),
        mixed_rows(),
    );
    let filter = ServerFilter {
        include_offline: true,
        ..ServerFilter::default()
    };
    listing_case("server-listing", filter, catalog);
}

/// Rows with a refused pick: the refusal is reported, exit 0 (list mode).
/// The only row is listed because of `--include-offline` and is in
/// maintenance, so selection eliminates it as offline: the fixture's rows
/// and its refusal agree.
#[test]
fn golden_server_listing_refused() {
    let mut maintenance = row("UK#43", "GB", "GB", Some("London"), Some(70));
    maintenance.status = ServerStatus::Maintenance;
    let mut catalog = ServerCatalog::from_rows(revision(), true, None, vec![maintenance]);
    let mut refusal = RpcError::new(
        RpcErrorCode::NoEligibleServer,
        "No server satisfied all requested constraints.",
    );
    refusal.details = Some(serde_json::json!({"eliminated": {"offline": 1}}));
    catalog.fastest_refusal = Some(refusal);
    let filter = ServerFilter {
        country: Some("GB".into()),
        include_offline: true,
        ..ServerFilter::default()
    };
    listing_case("server-listing-refused", filter, catalog);
}

#[test]
fn golden_server_listing_empty() {
    let mut catalog = ServerCatalog::from_rows(revision(), true, None, Vec::new());
    catalog.fastest_refusal = Some(RpcError::new(
        RpcErrorCode::NoEligibleServer,
        "No server satisfied all requested constraints.",
    ));
    let filter = ServerFilter {
        country: Some("IS".into()),
        city: Some("Reykjavik".into()),
        max_load: Some(10),
        ..ServerFilter::default()
    };
    listing_case("server-listing-empty", filter, catalog);
}

/// No entitlement snapshot: no locks are marked, and the header says so.
#[test]
fn golden_server_listing_unknown_plan() {
    let catalog = ServerCatalog::from_rows(
        Some(CatalogRevision {
            etag: None,
            fetched_unix: NOW,
        }),
        false,
        Some(selected("UK#42", "GB", None)),
        vec![
            row("UK#42", "GB", "GB", Some("London"), Some(12)),
            row("UK#44", "GB", "GB", Some("Manchester"), Some(40)),
        ],
    );
    listing_case(
        "server-listing-unknown-plan",
        ServerFilter::default(),
        catalog,
    );
}

#[test]
fn golden_server_pick() {
    let document = ServerPickDocument {
        server: selected("CH-UK#1", "CH", Some(42)),
        filter: ServerFilter {
            country: Some("GB".into()),
            features: vec![SelectionFeature::SecureCore],
            ..ServerFilter::default()
        },
        revision: revision(),
        entitlement_known: true,
    };
    document_case("server-pick", "server-pick", &document, |w, d| {
        render_pick_text(w, d, TermStyle::plain())
    });
}

/// The `status --watch` script of the stream golden: the first link,
/// an event and its snapshot, a gap on the live link, a drop, the relink
/// to a restarted daemon (seq from 1 again) and its resync.
fn watch_script() -> Vec<Update> {
    let snapshot = |vpn_state, seq, card: bool, cause| {
        let mut state = state(vpn_state);
        state.latest_event_seq = seq;
        state.active_owner_uid = Some(1000);
        if card {
            state.connection = Some(Box::new(card_for_watch()));
        }
        state.kill_switch = Some(KillSwitchState {
            mode: KillSwitchMode::On,
            engaged: vpn_state != VpnState::Disconnected,
        });
        Update::Snapshot {
            state: Box::new(state),
            cause,
        }
    };
    vec![
        Update::Linked {
            daemon_version: "0.1.0".into(),
        },
        snapshot(VpnState::Connecting, Some(16), true, SnapshotCause::Initial),
        Update::Event(EventEnvelope {
            seq: 17,
            event: Event::StateChanged {
                from: VpnState::Connecting,
                to: VpnState::Connected,
            },
        }),
        snapshot(
            VpnState::Connected,
            Some(17),
            true,
            SnapshotCause::AfterEvent,
        ),
        Update::Event(EventEnvelope {
            seq: 18,
            event: Event::Notice {
                level: NoticeLevel::Warning,
                message: "the server is under heavy load".into(),
            },
        }),
        snapshot(
            VpnState::Connected,
            Some(23),
            true,
            SnapshotCause::Resynchronized { resumed_at_seq: 23 },
        ),
        Update::Unlinked {
            reason: "connection to daemon failed: connection reset by peer".into(),
            retry_in: Duration::from_millis(250),
        },
        Update::Unlinked {
            reason: "daemon unavailable at /run/veilport/veilport.sock: connection refused".into(),
            retry_in: Duration::from_millis(500),
        },
        Update::Linked {
            daemon_version: "0.1.1".into(),
        },
        snapshot(
            VpnState::Disconnected,
            Some(1),
            false,
            SnapshotCause::Initial,
        ),
    ]
}

fn card_for_watch() -> ConnectionInfo {
    let mut card = card();
    card.server.name = "UK#42".into();
    card.server.entry_country = "GB".into();
    card
}

/// The stream golden: the real loop over a scripted source, in text,
/// NDJSON and `---`-separated YAML. Every NDJSON line and every YAML
/// document is validated against `status-watch`, and they agree item by
/// item.
#[test]
fn golden_status_watch_stream() {
    let run = |format| {
        let stop = Arc::new(AtomicBool::new(false));
        let mut source = FakeSource::new(watch_script(), Some(Arc::clone(&stop)));
        let mut out = Vec::new();
        run_watch(
            &mut source,
            &mut NoProbe,
            &stop,
            None,
            format,
            TermStyle::plain(),
            &mut out,
            &mut Vec::new(),
        )
        .unwrap();
        String::from_utf8(out).unwrap()
    };
    let text = run(OutputFormat::Text);
    let json = run(OutputFormat::Json);
    let yaml = run(OutputFormat::Yaml);
    assert!(!text.contains('\x1b'));
    let lines: Vec<serde_json::Value> = json
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let documents: Vec<serde_json::Value> = yaml
        .split("---\n")
        .filter(|doc| !doc.is_empty())
        .map(|doc| serde_norway::from_str(doc).unwrap())
        .collect();
    assert_eq!(lines.len(), 9, "{json}");
    assert_eq!(lines, documents, "json and yaml must agree");
    assert_eq!(text.lines().count(), lines.len());
    for item in &lines {
        validate("status-watch", item);
    }
    compare("status-watch.txt", &text);
    compare("status-watch.ndjson", &json);
    compare("status-watch.yaml", &yaml);
}

/// Every text line renders on its own, whatever the item.
#[test]
fn every_watch_item_renders_one_line() {
    let stop = Arc::new(AtomicBool::new(false));
    let mut source = FakeSource::new(watch_script(), Some(Arc::clone(&stop)));
    let mut out = Vec::new();
    run_watch(
        &mut source,
        &mut NoProbe,
        &stop,
        None,
        OutputFormat::Json,
        TermStyle::plain(),
        &mut out,
        &mut Vec::new(),
    )
    .unwrap();
    for line in String::from_utf8(out).unwrap().lines() {
        let item = serde_json::from_str(line).unwrap();
        let mut rendered = Vec::new();
        render_watch_line(&mut rendered, &item, TermStyle::plain()).unwrap();
        assert_eq!(String::from_utf8(rendered).unwrap().lines().count(), 1);
    }
}

/// A control character in a server name survives json and yaml only
/// escaped: no raw ESC byte reaches stdout in a machine format.
#[test]
fn machine_formats_escape_control_characters() {
    let mut hostile = row("UK#1\x1b[2J", "GB", "GB", Some("Lon\x1bdon"), Some(5));
    hostile.locked = Some(ServerLock::PlanFeature);
    let document = listing_document(
        ServerFilter::default(),
        ServerCatalog::from_rows(revision(), true, None, vec![hostile]),
    );
    for format in [OutputFormat::Json, OutputFormat::Yaml] {
        let mut out = Vec::new();
        output::emit(format, &mut out, &document, |_, _| Ok(())).unwrap();
        assert!(!out.contains(&0x1b), "{format:?}");
        let back: serde_json::Value = match format {
            OutputFormat::Json => serde_json::from_slice(&out).unwrap(),
            _ => serde_norway::from_slice(&out).unwrap(),
        };
        assert_eq!(
            back["countries"][0]["cities"][0]["servers"][0]["name"], "UK#1\x1b[2J",
            "{format:?}: the data is kept as sent"
        );
    }
}

#[test]
fn golden_servers_refresh_report() {
    let changed = ServersRefreshReport {
        outcome: ServersRefreshOutcome::Changed {
            etag: Some("\"etag-2\"".into()),
        },
        coalesced: false,
        next_eligible_unix: 4_600,
        suppression_until_unix: None,
    };
    document_case(
        "servers-refresh-changed",
        "servers-refresh-report",
        &changed,
        render_refresh_report_text,
    );
    let limited = ServersRefreshReport {
        outcome: ServersRefreshOutcome::RateLimited {
            retry_after_seconds: Some(120),
        },
        coalesced: true,
        next_eligible_unix: 4_600,
        suppression_until_unix: Some(1_120),
    };
    document_case(
        "servers-refresh-rate-limited",
        "servers-refresh-report",
        &limited,
        render_refresh_report_text,
    );
}

#[test]
fn golden_port() {
    let lease = lease();
    document_case(
        "port-lease",
        "forwarded-port",
        &ForwardedPortDocument::from(Some(&lease)),
        |w, d| render_port_text(w, d, 1_000),
    );
    document_case(
        "port-absent",
        "forwarded-port",
        &ForwardedPortDocument::from(None),
        |w, d| render_port_text(w, d, 1_000),
    );
}

#[test]
fn golden_daemon_status() {
    let document = DaemonStatusDocument::from(&state(VpnState::Connecting));
    document_case(
        "daemon-status",
        "daemon-status",
        &document,
        render_daemon_status_text,
    );
}

/// PRD §12.3: the `NO_ELIGIBLE_SERVER` error document, exit 5.
#[test]
fn golden_error_no_eligible_server() {
    let mut rpc = RpcError::new(
        RpcErrorCode::NoEligibleServer,
        "No server satisfied all requested constraints.",
    );
    rpc.details = Some(serde_json::json!({
        "constraints": {
            "country": "GB",
            "required_features": ["p2p", "port-forwarding"],
            "excluded_countries": ["NL", "CH"],
        },
        "eliminated": {"missing_feature": 12, "excluded_country": 4, "offline": 2},
    }));
    let error = CliError::from(ClientError::Rpc(rpc));
    assert_eq!(error.error_code(), CliErrorCode::NoEligibleServer);
    assert_eq!(error.exit_code(), 5);
    error_case("error-no-eligible-server", &error);
}

/// The real connect error for a missing socket, so the golden fixes the
/// runtime message (no repeated "daemon unavailable" prefix).
#[test]
fn golden_error_daemon_unavailable() {
    let socket = Path::new("/nonexistent/veilport-golden.sock");
    let Err(client_error) = crate::connect(Some(socket)) else {
        panic!("a missing socket never connects");
    };
    assert!(
        matches!(client_error, ClientError::DaemonUnavailable(_)),
        "{client_error}"
    );
    let error = CliError::from(client_error);
    assert_eq!(error.exit_code(), 13);
    assert_eq!(
        error.message(),
        "daemon unavailable at /nonexistent/veilport-golden.sock: \
         No such file or directory (os error 2)"
    );
    error_case("error-daemon-unavailable", &error);
}

/// Every golden file belongs to a case; a stale one fails here.
#[test]
fn no_orphan_golden_files() {
    let known = [
        "status-disconnected",
        "status-connected",
        "status-connected-card",
        "status-connecting",
        "status-non-owner",
        "status-watch",
        "selection",
        "group-list",
        "group-show",
        "account",
        "server-listing",
        "server-listing-refused",
        "server-listing-empty",
        "server-listing-unknown-plan",
        "server-pick",
        "servers-refresh-changed",
        "servers-refresh-rate-limited",
        "port-lease",
        "port-absent",
        "daemon-status",
        "error-no-eligible-server",
        "error-daemon-unavailable",
    ];
    let Ok(entries) = std::fs::read_dir(golden_dir()) else {
        assert!(
            std::env::var_os(UPDATE_ENV).is_some(),
            "the golden directory is missing"
        );
        return;
    };
    for entry in entries {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        let stem = name
            .rsplit_once('.')
            .map_or(name.as_str(), |(stem, _)| stem);
        assert!(known.contains(&stem), "orphan golden file {name}");
    }
}
