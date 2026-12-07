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

use serde::Serialize;
use veilport_client::ClientError;
use veilport_frontend_api::cli::{
    CliErrorCode, DaemonStatusDocument, ForwardedPortDocument, OutputFormat, ServersDocument,
    StatusDocument,
};
use veilport_frontend_api::{
    AccountStatus, AgentFeatures, AgentJail, AgentJailReason, AgentWaitState,
    CredentialSourceStatus, CredentialStartupRead, DaemonState, FeatureSetting, FeaturesState,
    ForwardedPortPhase, ForwardedPortState, GroupAvailability, GroupDetails, GroupProvenance,
    GroupSummary, GroupsCatalog, HardFiltersReport, NetshieldLevel, NetworkIntegration,
    PersistenceHealth, PhysicalCountrySource, PhysicalCountryValue, ResolvedSelector, RpcError,
    RpcErrorCode, SelectedServer, SelectionCatalogProvenance, SelectionResult,
    ServersRefreshOutcome, ServersRefreshReport, SessionStatus, StageReport, VpnState,
    WinnerSignals, WritableStoreStatus,
};

use crate::commands::{
    render_account_text, render_daemon_status_text, render_group_details_text,
    render_group_list_text, render_refresh_report_text, render_selection_text, render_servers_text,
    render_status_text,
};
use crate::output::{self, CliError};
use crate::port::render_port_text;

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
        output::report_error(format, false, error, out)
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

#[test]
fn golden_status_disconnected() {
    let document = StatusDocument::from(&state(VpnState::Disconnected));
    document_case("status-disconnected", "status", &document, |w, d| {
        render_status_text(w, d, false)
    });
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
    let document = StatusDocument::from(&state);
    document_case("status-connected", "status", &document, |w, d| {
        render_status_text(w, d, false)
    });
}

#[test]
fn the_status_text_colours_the_state_only_when_asked() {
    let document = StatusDocument::from(&state(VpnState::Connected));
    let mut plain = Vec::new();
    render_status_text(&mut plain, &document, false).unwrap();
    let mut coloured = Vec::new();
    render_status_text(&mut coloured, &document, true).unwrap();
    let coloured = String::from_utf8(coloured).unwrap();
    assert!(!String::from_utf8(plain).unwrap().contains('\x1b'));
    assert!(coloured.contains("\x1b[32mconnected\x1b[0m"), "{coloured}");
}

#[test]
fn golden_selection() {
    let result = SelectionResult {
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
    };
    document_case("selection", "selection", &result, render_selection_text);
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

#[test]
fn golden_servers() {
    let document = ServersDocument {
        logical_servers: 3,
        etag: Some("\"etag-1\"".into()),
        fetched_unix: Some(1_000),
    };
    document_case("servers", "servers", &document, render_servers_text);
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
        "selection",
        "group-list",
        "group-show",
        "account",
        "servers",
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
