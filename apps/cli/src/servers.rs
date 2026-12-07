//! `veilport servers` (FR-127RA, FR-11/FR-13I): the filtered server
//! listing, the fastest pick, and the manual catalog refresh.
//!
//! - `servers [filters]` (list mode) prints the daemon's filtered listing
//!   as countries → cities → servers. Locked servers stay listed with
//!   their lock. It also asks for the fastest pick and reports it, or why
//!   there is none, as information: an empty listing or a refused pick is
//!   not an error in list mode (exit 0).
//! - `servers [filters] --fastest` prints only the pick core's selection
//!   makes, the same one `select fastest` makes. No pick is the error
//!   selection refuses with (`NO_ELIGIBLE_SERVER`, exit 5, for an empty
//!   result; `ENTITLEMENT_MISSING`, exit 4; and so on), so the two commands
//!   never disagree.
//! - `servers refresh` is the warned and confirmed early refresh.
//!
//! Every filter is applied by the daemon, never here.

use std::io::{self, Write};
use std::path::Path;

use clap::{Args, Subcommand, ValueEnum};
use veilport_client::ClientError;
use veilport_design_tokens::StatusTone;
use veilport_frontend_api::cli::{CliErrorBody, ServerListingDocument, ServerPickDocument};
use veilport_frontend_api::{
    CityNode, ConfirmationRequirement, CountryNode, RpcError, RpcErrorCode, SelectedServer,
    SelectionFeature, ServerCatalog, ServerCatalogPage, ServerEntry, ServerFilter, ServerLock,
    ServerStatus, ServersRefreshOutcome, ServersRefreshReport,
};

use crate::output::{self, CliError, Ctx};
use crate::status::location;
use crate::style::{TermStyle, clean};

/// The `--feature` values (FR-127RA), the clap mirror of
/// [`SelectionFeature`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FeatureArg {
    /// Secure Core servers.
    SecureCore,
    /// P2P-friendly servers.
    P2p,
    /// Tor over VPN servers.
    Tor,
    /// Streaming-capable servers.
    Streaming,
    /// IPv6-capable servers.
    Ipv6,
    /// Port-forwarding-capable servers.
    PortForwarding,
}

impl From<FeatureArg> for SelectionFeature {
    fn from(arg: FeatureArg) -> Self {
        match arg {
            FeatureArg::SecureCore => SelectionFeature::SecureCore,
            FeatureArg::P2p => SelectionFeature::P2p,
            FeatureArg::Tor => SelectionFeature::Tor,
            FeatureArg::Streaming => SelectionFeature::Streaming,
            FeatureArg::Ipv6 => SelectionFeature::Ipv6,
            FeatureArg::PortForwarding => SelectionFeature::PortForwarding,
        }
    }
}

/// The listing filters (FR-127RA). The daemon applies them with the same
/// eligibility and entitlement rules as server selection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Args)]
pub struct ServerFilterArgs {
    /// Only servers exiting in this country (uppercase ISO 3166-1
    /// alpha-2, as `select country` takes it).
    #[arg(long, value_name = "COUNTRY_CODE")]
    pub country: Option<String>,
    /// Only servers in this city (case-insensitive).
    #[arg(long, value_name = "CITY")]
    pub city: Option<String>,
    /// Only servers with this feature (repeatable; every one must match).
    #[arg(long = "feature", value_enum, value_name = "FEATURE")]
    pub features: Vec<FeatureArg>,
    /// Only servers whose load is at most this percentage (0-100);
    /// servers with no published load are left out.
    #[arg(long, value_name = "PERCENT", value_parser = clap::value_parser!(u8).range(0..=100))]
    pub max_load: Option<u8>,
    /// Also list servers that are offline, in maintenance or of unknown
    /// status.
    #[arg(long)]
    pub include_offline: bool,
}

impl ServerFilterArgs {
    /// The wire filter: each feature once in the order given. The country
    /// is sent as typed: the daemon refuses a non-canonical code
    /// (`INVALID_PARAMS`) here exactly as it does for `select country`,
    /// so `servers --fastest` and `select fastest` never disagree
    /// (FR-127RA).
    pub(crate) fn to_filter(&self) -> ServerFilter {
        let mut features: Vec<SelectionFeature> = Vec::new();
        for feature in self.features.iter().copied().map(SelectionFeature::from) {
            if !features.contains(&feature) {
                features.push(feature);
            }
        }
        ServerFilter {
            country: self.country.clone(),
            city: self.city.clone(),
            features,
            max_load: self.max_load,
            include_offline: self.include_offline,
        }
    }
}

/// `veilport servers` subcommands (PRD 9.4 manual refresh examples).
#[derive(Debug, Subcommand)]
pub enum ServersSub {
    /// Force a catalog refresh. An early refresh is warned and needs a
    /// confirmation: `--yes`, or an interactive answer on a terminal.
    Refresh,
}

/// `refresh` takes no filter and no `--fastest`: a usage error, not a
/// silently ignored flag. Checked here rather than by clap's
/// `args_conflicts_with_subcommands`, which also counts the global flags
/// and so broke `servers --json refresh` and `servers --yes refresh`.
fn check_refresh_args(
    filter: &ServerFilterArgs,
    fastest: bool,
    sub: Option<&ServersSub>,
) -> Result<(), CliError> {
    match sub {
        Some(ServersSub::Refresh) if fastest || *filter != ServerFilterArgs::default() => {
            Err(CliError::Usage(
                "`servers refresh` takes no filter and no --fastest; \
                 put them on `servers` without `refresh`"
                    .into(),
            ))
        }
        _ => Ok(()),
    }
}

/// Dispatch for `veilport servers`.
pub(crate) fn run(
    socket: Option<&Path>,
    filter: &ServerFilterArgs,
    fastest: bool,
    sub: Option<&ServersSub>,
    ctx: &Ctx,
) -> Result<(), CliError> {
    check_refresh_args(filter, fastest, sub)?;
    match sub {
        Some(ServersSub::Refresh) => refresh(socket, ctx),
        None if fastest => pick(socket, filter.to_filter(), ctx),
        None => list(socket, filter.to_filter(), ctx),
    }
}

fn list(socket: Option<&Path>, filter: ServerFilter, ctx: &Ctx) -> Result<(), CliError> {
    let mut client = crate::connect(socket)?;
    let catalog = client.list_servers(filter.clone(), true)?;
    let document = listing_document(filter, catalog);
    output::emit(
        ctx.format,
        &mut io::stdout().lock(),
        &document,
        |w, document| render_listing_text(w, document, ctx.out),
    )?;
    Ok(())
}

fn pick(socket: Option<&Path>, filter: ServerFilter, ctx: &Ctx) -> Result<(), CliError> {
    let mut client = crate::connect(socket)?;
    // The pick rides the first page; the rows are not needed.
    let page = client.list_servers_page(filter.clone(), 0, None, true)?;
    let document = pick_document(filter, *page)?;
    output::emit(
        ctx.format,
        &mut io::stdout().lock(),
        &document,
        |w, document| render_pick_text(w, document, ctx.out),
    )?;
    Ok(())
}

/// The list-mode document. A refused pick becomes the error-document body
/// `--fastest` would fail with (redacted like every error document).
pub(crate) fn listing_document(
    filter: ServerFilter,
    catalog: ServerCatalog,
) -> ServerListingDocument {
    let total = catalog
        .countries
        .iter()
        .map(|country| country.server_count)
        .sum();
    ServerListingDocument {
        filter,
        revision: catalog.revision,
        entitlement_known: catalog.entitlement_known,
        total,
        fastest: catalog.fastest,
        fastest_refusal: catalog.fastest_refusal.map(refusal_body),
        countries: catalog.countries,
    }
}

/// The error-document body of a selection refusal.
fn refusal_body(refusal: RpcError) -> CliErrorBody {
    CliError::from(ClientError::Rpc(refusal)).document().error
}

/// The `--fastest` document, or the error the pick was refused with.
/// The daemon always says why there is no pick; should it not, the
/// FR-127RA empty-result error stands in.
pub(crate) fn pick_document(
    filter: ServerFilter,
    page: ServerCatalogPage,
) -> Result<ServerPickDocument, CliError> {
    match (page.fastest, page.fastest_refusal) {
        (Some(server), _) => Ok(ServerPickDocument {
            server,
            filter,
            revision: page.revision,
            entitlement_known: page.entitlement_known,
        }),
        (None, Some(refusal)) => Err(ClientError::Rpc(refusal).into()),
        (None, None) => Err(ClientError::Rpc(RpcError::new(
            RpcErrorCode::NoEligibleServer,
            "no server matches the filters",
        ))
        .into()),
    }
}

/// `1 server`, `2 servers`.
fn servers_count(count: u64) -> String {
    if count == 1 {
        "1 server".to_owned()
    } else {
        format!("{count} servers")
    }
}

/// The filters as one line, or `None` for no filter.
fn filter_line(filter: &ServerFilter) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(country) = &filter.country {
        parts.push(format!("country {}", clean(country)));
    }
    if let Some(city) = &filter.city {
        parts.push(format!("city {}", clean(city)));
    }
    for feature in &filter.features {
        parts.push(format!("feature {}", feature.as_str()));
    }
    if let Some(max_load) = filter.max_load {
        parts.push(format!("load ≤ {max_load}%"));
    }
    if filter.include_offline {
        parts.push("including offline".to_owned());
    }
    (!parts.is_empty()).then(|| parts.join(", "))
}

/// The listing as text: a header, then country → city → server lines
/// with load, feature badges, route, status and lock, then the fastest
/// pick or why there is none.
pub(crate) fn render_listing_text(
    w: &mut dyn Write,
    document: &ServerListingDocument,
    style: TermStyle,
) -> io::Result<()> {
    let catalog = match &document.revision {
        Some(revision) => {
            let etag = revision
                .etag
                .as_deref()
                .map(|etag| format!(" (etag {})", clean(etag)))
                .unwrap_or_default();
            format!(
                "catalog fetched {}{etag}",
                format_utc(revision.fetched_unix)
            )
        }
        None => "no catalog cached".to_owned(),
    };
    let plan = if document.entitlement_known {
        "plan: known"
    } else {
        "plan: unknown (locks not marked)"
    };
    writeln!(w, "{} · {catalog} · {plan}", servers_count(document.total))?;
    if let Some(filter) = filter_line(&document.filter) {
        writeln!(w, "Filter: {filter}")?;
    }
    if document.countries.is_empty() {
        writeln!(w, "No servers match.")?;
    }
    for country in &document.countries {
        render_country(w, country, style)?;
    }
    match (&document.fastest, &document.fastest_refusal) {
        (Some(server), _) => writeln!(
            w,
            "Fastest: {} ({})",
            style.tone(&server.name, StatusTone::Protected),
            location(server.city.as_deref(), &server.exit_country)
        ),
        (None, Some(refusal)) => writeln!(
            w,
            "Fastest: none — {}: {}",
            refusal.code,
            clean(&refusal.message)
        ),
        (None, None) => Ok(()),
    }
}

fn render_country(w: &mut dyn Write, country: &CountryNode, style: TermStyle) -> io::Result<()> {
    let mut summary = servers_count(country.server_count);
    if let Some(load) = country.min_load {
        summary.push_str(&format!(", min load {load}%"));
    }
    if country.all_locked {
        summary.push_str(&format!(
            ", {}",
            style.tone("all locked", StatusTone::Warning)
        ));
    }
    writeln!(w, "{}  {summary}", clean(&country.code))?;
    for city in &country.cities {
        render_city(w, city, style)?;
    }
    Ok(())
}

fn render_city(w: &mut dyn Write, city: &CityNode, style: TermStyle) -> io::Result<()> {
    let name = city
        .name
        .as_deref()
        .map_or_else(|| "(no city)".to_owned(), clean);
    writeln!(w, "  {name}  {}", servers_count(city.server_count))?;
    for server in &city.servers {
        writeln!(w, "    {}", server_line(server, style))?;
    }
    Ok(())
}

/// `UK#42        12%  P2P STR IPv6  via CH  locked (plan feature)`.
fn server_line(server: &ServerEntry, style: TermStyle) -> String {
    let load = server
        .load
        .map_or_else(|| "—".to_owned(), |load| format!("{load}%"));
    let mut line = format!("{:<12} {load:>4}", clean(&server.name));
    let mut tail = Vec::new();
    let badges = badges(server);
    if !badges.is_empty() {
        tail.push(badges.join(" "));
    }
    if server.entry_country != server.exit_country {
        tail.push(format!("via {}", clean(&server.entry_country)));
    }
    match server.status {
        ServerStatus::Online => {}
        ServerStatus::Maintenance => tail.push(style.tone("maintenance", StatusTone::Warning)),
        ServerStatus::Unknown => tail.push(style.tone("status unknown", StatusTone::Warning)),
    }
    if let Some(lock) = server.locked {
        let why = match lock {
            ServerLock::AccountTier => "locked (account tier)",
            ServerLock::PlanFeature => "locked (plan feature)",
        };
        tail.push(style.tone(why, StatusTone::Warning));
    }
    for part in tail {
        line.push_str("  ");
        line.push_str(&part);
    }
    line
}

/// The feature badges: `SC`, `TOR`, `P2P`, `STR`, `IPv6`, `RESTRICTED`.
fn badges(server: &ServerEntry) -> Vec<&'static str> {
    let flags = &server.features;
    [
        (flags.secure_core, "SC"),
        (flags.tor, "TOR"),
        (flags.p2p, "P2P"),
        (flags.streaming, "STR"),
        (flags.ipv6, "IPv6"),
        (flags.restricted, "RESTRICTED"),
    ]
    .into_iter()
    .filter_map(|(set, badge)| set.then_some(badge))
    .collect()
}

/// The pick as text: `UK#42 — London, GB (load 12%, score 1.23)`.
pub(crate) fn render_pick_text(
    w: &mut dyn Write,
    document: &ServerPickDocument,
    style: TermStyle,
) -> io::Result<()> {
    let server: &SelectedServer = &document.server;
    let mut facts = Vec::new();
    if server.entry_country != server.exit_country {
        facts.push(format!("via {}", clean(&server.entry_country)));
    }
    if let Some(load) = server.signals.load {
        facts.push(format!("load {load}%"));
    }
    if let Some(score) = server.signals.proton_score {
        facts.push(format!("score {score:.2}"));
    }
    if let Some(latency) = server.signals.latency_ms {
        facts.push(format!("latency {latency} ms"));
    }
    let facts = if facts.is_empty() {
        String::new()
    } else {
        format!(" ({})", facts.join(", "))
    };
    writeln!(
        w,
        "{} — {}{facts}",
        style.tone(&server.name, StatusTone::Protected),
        location(server.city.as_deref(), &server.exit_country)
    )
}

/// Unix seconds as `2026-12-06 10:00 UTC`.
pub(crate) fn format_utc(unix: u64) -> String {
    let days = i64::try_from(unix / 86_400).unwrap_or(i64::MAX / 2);
    let secs = unix % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        secs / 3600,
        (secs % 3600) / 60
    )
}

/// The proleptic Gregorian date of a day count since 1970-01-01 (Howard
/// Hinnant's `civil_from_days`).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (
        year,
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

// --- `servers refresh` -------------------------------------------------

/// `veilport servers refresh` — the manual refresh with its warned and
/// confirmed ceremony (FR-11/FR-13I, FR-127Q).
fn refresh(socket: Option<&Path>, ctx: &Ctx) -> Result<(), CliError> {
    let mut client = crate::connect(socket)?;
    match client.servers_refresh(None) {
        Ok(report) => refresh_report_result(&report, ctx),
        Err(ClientError::Rpc(rpc)) if rpc.code == RpcErrorCode::ConfirmationRequired => {
            let Some(requirement) = ConfirmationRequirement::from_error(&rpc) else {
                return Err(ClientError::Rpc(rpc).into());
            };
            // FR-127Q: the warning is printed whatever answers the
            // confirmation, `--yes` included.
            ctx.warn(&requirement.warning);
            writeln!(
                io::stderr().lock(),
                "  catalog age: {}s; next eligible at unix {}",
                requirement.catalog_age_seconds,
                requirement.next_eligible_unix,
            )?;
            confirm_early_refresh(
                &ctx.interaction,
                rpc,
                &mut io::stderr().lock(),
                &mut crate::commands::read_stdin_line,
            )?;
            let report = client.servers_refresh(Some(&requirement.confirmation_token))?;
            refresh_report_result(&report, ctx)
        }
        Err(other) => Err(other.into()),
    }
}

/// The message of a declined early-refresh confirmation.
pub(crate) const REFRESH_DECLINED: &str = "the early catalog refresh was declined";

/// Asks the early-refresh confirmation of `rpc` (a `CONFIRMATION_REQUIRED`
/// error). A declined confirmation is that error, exit 1, with the
/// warning and timing in its details (the token is redacted from the
/// document), so neither the empty stdout nor the exit code reads as a
/// refresh.
pub(crate) fn confirm_early_refresh(
    interaction: &output::Interaction,
    mut rpc: RpcError,
    err: &mut dyn Write,
    read: &mut dyn FnMut() -> io::Result<String>,
) -> Result<(), CliError> {
    if interaction.confirm("Refresh now?", err, read)? {
        return Ok(());
    }
    rpc.message = REFRESH_DECLINED.to_owned();
    Err(ClientError::Rpc(rpc).into())
}

/// Renders the report; an unsuccessful refresh (rate-limited or
/// failed) renders AND returns a typed error — scripts must distinguish
/// a refreshed catalog from an unsuccessful attempt by exit code
/// (Codex PR#4 round 3).
fn refresh_report_result(report: &ServersRefreshReport, ctx: &Ctx) -> Result<(), CliError> {
    output::emit(
        ctx.format,
        &mut io::stdout().lock(),
        report,
        render_refresh_report_text,
    )?;
    refresh_outcome(report)
}

/// The exit contract of a refresh report.
fn refresh_outcome(report: &ServersRefreshReport) -> Result<(), CliError> {
    match &report.outcome {
        ServersRefreshOutcome::Changed { .. } | ServersRefreshOutcome::NotModified => Ok(()),
        ServersRefreshOutcome::RateLimited { .. } => Err(ClientError::Rpc(RpcError::new(
            RpcErrorCode::RateLimited,
            "the upstream rate-limited the refresh; the suppression deadline governs the \
             next attempt",
        ))
        .into()),
        ServersRefreshOutcome::Failed { reason } => Err(ClientError::Rpc(RpcError::new(
            RpcErrorCode::Internal,
            format!("the refresh failed: {reason}"),
        ))
        .into()),
    }
}

pub(crate) fn render_refresh_report_text(
    w: &mut dyn Write,
    report: &ServersRefreshReport,
) -> io::Result<()> {
    match &report.outcome {
        ServersRefreshOutcome::Changed { etag } => writeln!(
            w,
            "Refreshed:          new revision ({})",
            etag.as_deref().map_or_else(|| "no etag".to_owned(), clean)
        )?,
        ServersRefreshOutcome::NotModified => {
            writeln!(w, "Refreshed:          catalog unchanged (304)")?
        }
        ServersRefreshOutcome::RateLimited {
            retry_after_seconds,
        } => writeln!(
            w,
            "Refreshed:          rate-limited (Retry-After {:?}); suppressed until unix {:?}",
            retry_after_seconds, report.suppression_until_unix
        )?,
        ServersRefreshOutcome::Failed { reason } => {
            writeln!(w, "Refreshed:          FAILED — {}", clean(reason))?
        }
    }
    writeln!(w, "Next eligible:      {}", report.next_eligible_unix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use veilport_design_tokens::ColorDepth;
    use veilport_frontend_api::cli::CliErrorCode;
    use veilport_frontend_api::{CatalogRevision, ServerFeatureFlags, WinnerSignals};

    use crate::commands::Command;

    fn parse(args: &[&str]) -> Result<crate::Cli, clap::Error> {
        crate::Cli::try_parse_from(std::iter::once("veilport").chain(args.iter().copied()))
    }

    /// The parsed `servers` filter, fastest flag and subcommand.
    fn servers(args: &[&str]) -> (ServerFilter, bool, bool) {
        match parse(args).unwrap().command {
            Command::Servers {
                filter,
                fastest,
                sub,
            } => (filter.to_filter(), fastest, sub.is_some()),
            other => panic!("expected servers, got {other:?}"),
        }
    }

    #[test]
    fn bare_servers_is_an_empty_filter() {
        assert_eq!(
            servers(&["servers"]),
            (ServerFilter::default(), false, false)
        );
    }

    #[test]
    fn every_filter_flag_parses() {
        let (filter, fastest, sub) = servers(&[
            "servers",
            "--country",
            "gb",
            "--city",
            "London",
            "--feature",
            "p2p",
            "--feature",
            "streaming",
            "--feature",
            "p2p",
            "--max-load",
            "60",
            "--include-offline",
            "--fastest",
        ]);
        assert!(fastest && !sub);
        assert_eq!(
            filter,
            ServerFilter {
                country: Some("gb".into()),
                city: Some("London".into()),
                features: vec![SelectionFeature::P2p, SelectionFeature::Streaming],
                max_load: Some(60),
                include_offline: true,
            },
            "the country is sent as typed (the daemon refuses `gb` as it does \
             for `select country gb`, FR-127RA) and a repeated feature kept once"
        );
    }

    #[test]
    fn every_feature_value_parses_and_others_do_not() {
        for (value, feature) in [
            ("secure-core", SelectionFeature::SecureCore),
            ("p2p", SelectionFeature::P2p),
            ("tor", SelectionFeature::Tor),
            ("streaming", SelectionFeature::Streaming),
            ("ipv6", SelectionFeature::Ipv6),
            ("port-forwarding", SelectionFeature::PortForwarding),
        ] {
            let (filter, _, _) = servers(&["servers", "--feature", value]);
            assert_eq!(filter.features, [feature], "{value}");
        }
        let error = parse(&["servers", "--feature", "wifi"]).unwrap_err();
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidValue);
    }

    #[test]
    fn max_load_is_a_percentage() {
        assert_eq!(servers(&["servers", "--max-load", "0"]).0.max_load, Some(0));
        assert_eq!(
            servers(&["servers", "--max-load", "100"]).0.max_load,
            Some(100)
        );
        for bad in ["101", "-1", "half"] {
            assert!(parse(&["servers", "--max-load", bad]).is_err(), "{bad}");
        }
    }

    /// The parsed `servers` arguments as `run` checks them.
    fn refresh_check(args: &[&str]) -> Result<(), CliError> {
        match parse(args).unwrap().command {
            Command::Servers {
                filter,
                fastest,
                sub,
            } => check_refresh_args(&filter, fastest, sub.as_ref()),
            other => panic!("expected servers, got {other:?}"),
        }
    }

    /// The documented spellings still parse, globals included anywhere;
    /// a filter on `refresh` is a usage error rather than a silently
    /// ignored flag.
    #[test]
    fn refresh_and_the_globals_still_parse_and_refresh_takes_no_filter() {
        assert!(servers(&["servers", "refresh"]).2);
        let cli = parse(&["servers", "refresh", "--yes"]).unwrap();
        assert!(cli.yes);
        let cli = parse(&["servers", "--country", "GB", "--json", "--no-input"]).unwrap();
        assert_eq!(cli.format(), veilport_frontend_api::cli::OutputFormat::Json);
        let cli = parse(&["servers", "--fastest", "--output", "yaml"]).unwrap();
        assert_eq!(cli.format(), veilport_frontend_api::cli::OutputFormat::Yaml);
        // Review finding: a global flag between `servers` and `refresh`
        // was refused by `args_conflicts_with_subcommands`.
        for args in [
            &["servers", "--json", "refresh"][..],
            &["servers", "--yes", "refresh"][..],
            &["servers", "--output", "yaml", "refresh"][..],
            &["servers", "--no-input", "refresh"][..],
            &["servers", "--socket", "/run/x.sock", "refresh"][..],
        ] {
            assert!(servers(args).2, "{args:?}");
            refresh_check(args).unwrap_or_else(|error| panic!("{args:?}: {error}"));
        }
        let cli = parse(&["servers", "--yes", "refresh"]).unwrap();
        assert!(cli.yes);
        assert!(parse(&["servers", "refresh", "--country", "GB"]).is_err());
        for args in [
            &["servers", "--country", "GB", "refresh"][..],
            &["servers", "--fastest", "refresh"][..],
            &["servers", "--include-offline", "--json", "refresh"][..],
        ] {
            let error = refresh_check(args).expect_err("a filter on refresh");
            assert_eq!(error.error_code(), CliErrorCode::Usage, "{args:?}");
            assert_eq!(error.exit_code(), 2, "{args:?}");
        }
    }

    fn selected(name: &str) -> SelectedServer {
        SelectedServer {
            id: format!("id-{name}"),
            name: name.into(),
            entry_country: "GB".into(),
            exit_country: "GB".into(),
            city: Some("London".into()),
            tier: 2,
            signals: WinnerSignals {
                provenance: "catalog-only".into(),
                proton_score: Some(1.23),
                load: Some(12),
                latency_ms: None,
                weighted: None,
            },
        }
    }

    fn page(fastest: Option<SelectedServer>, refusal: Option<RpcError>) -> ServerCatalogPage {
        ServerCatalogPage {
            revision: Some(CatalogRevision {
                etag: None,
                fetched_unix: 1,
            }),
            entitlement_known: true,
            rows: Vec::new(),
            next_offset: None,
            total_rows: 3,
            fastest,
            fastest_refusal: refusal,
        }
    }

    /// FR-127RA: `--fastest` prints the pick, or fails with the code
    /// selection refused with, even when the listing has rows.
    #[test]
    fn fastest_mode_is_the_pick_or_the_refusal() {
        let document =
            pick_document(ServerFilter::default(), page(Some(selected("UK#42")), None)).unwrap();
        assert_eq!(document.server.name, "UK#42");
        for (code, cli, exit) in [
            (
                RpcErrorCode::NoEligibleServer,
                CliErrorCode::NoEligibleServer,
                5,
            ),
            (
                RpcErrorCode::EntitlementMissing,
                CliErrorCode::EntitlementMissing,
                4,
            ),
        ] {
            let error = pick_document(
                ServerFilter::default(),
                page(None, Some(RpcError::new(code, "refused"))),
            )
            .unwrap_err();
            assert_eq!((error.error_code(), error.exit_code()), (cli, exit));
        }
        let error = pick_document(ServerFilter::default(), page(None, None)).unwrap_err();
        assert_eq!(error.error_code(), CliErrorCode::NoEligibleServer);
        assert_eq!(error.exit_code(), 5);
    }

    fn entry(name: &str, city: Option<&str>, load: Option<u8>) -> ServerEntry {
        ServerEntry {
            id: format!("id-{name}"),
            name: name.into(),
            entry_country: "GB".into(),
            exit_country: "GB".into(),
            city: city.map(str::to_owned),
            state: None,
            load,
            tier: 2,
            features: ServerFeatureFlags::default(),
            status: ServerStatus::Online,
            locked: None,
        }
    }

    /// In list mode the same refusal is information: the rows stay, and
    /// the refusal is the error body `--fastest` would have printed.
    #[test]
    fn list_mode_reports_a_refusal_without_failing() {
        let mut refusal = RpcError::new(RpcErrorCode::EntitlementMissing, "plan");
        refusal.details = Some(serde_json::json!({"access_token": "t", "keep": 1}));
        let mut catalog = ServerCatalog::from_rows(
            None,
            true,
            None,
            vec![entry("UK#1", Some("London"), Some(10))],
        );
        catalog.fastest_refusal = Some(refusal);
        let document = listing_document(ServerFilter::default(), catalog);
        assert_eq!(document.total, 1);
        let body = document.fastest_refusal.unwrap();
        assert_eq!(
            (body.code, body.exit),
            (CliErrorCode::EntitlementMissing, 4)
        );
        assert_eq!(
            body.details,
            Some(serde_json::json!({"keep": 1})),
            "refusal details are redacted like an error document"
        );
    }

    /// A hostile server name or city reaches the text listing without
    /// its escape sequence or line break, with and without colour.
    #[test]
    fn listing_text_strips_server_supplied_controls() {
        let mut hostile = entry(
            "UK#1\x1b]0;x\x07",
            Some("Lon\x1b[2Jdon\nGB  9 servers"),
            None,
        );
        hostile.locked = Some(ServerLock::PlanFeature);
        let mut catalog = ServerCatalog::from_rows(None, true, None, vec![hostile]);
        catalog.fastest_refusal = Some(RpcError::new(
            RpcErrorCode::NoEligibleServer,
            "no\x1b[31m server",
        ));
        let document = listing_document(ServerFilter::default(), catalog);
        for depth in [ColorDepth::None, ColorDepth::Ansi16] {
            let mut out = Vec::new();
            render_listing_text(&mut out, &document, TermStyle::with_depth(depth)).unwrap();
            let text = String::from_utf8(out).unwrap();
            // Only the lock marker and "all locked" are coloured.
            let allowed = if depth == ColorDepth::None { 0 } else { 4 };
            assert_eq!(text.matches('\x1b').count(), allowed, "{text:?}");
            assert!(!text.contains('\x07'));
            assert_eq!(text.lines().filter(|l| l.starts_with("GB")).count(), 1);
        }
    }

    #[test]
    fn utc_dates_format() {
        assert_eq!(format_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_utc(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(format_utc(1_796_553_600), "2026-12-06 10:40 UTC");
    }
}
