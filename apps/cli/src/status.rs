//! `veilport status` (FR-118, FR-127O): the state word, the connection
//! card and the daemon facts.
//!
//! The text view leads with the state word of the shared vocabulary
//! (FR-127L), then the connection card (FR-127M) when the daemon shows it
//! to the caller, then the kill switch, the raw VPN state and the rest.
//! Every server- or daemon-supplied string is cleaned of control
//! characters first. `status --watch` lives in [`crate::watch`].

use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use veilport_design_tokens::StatusTone;
use veilport_frontend_api::cli::StatusDocument;
use veilport_frontend_api::{
    AgentFeatures, AgentWaitState, ConnectedServer, ConnectionInfo, KillSwitchMode,
    KillSwitchState, SelectionProtocol, VpnState,
};

use crate::output::{self, CliError, Ctx};
use crate::style::{TermStyle, clean};

/// The state word of the shared vocabulary (FR-127L).
///
/// "No internet" is part of that vocabulary, but no daemon fact signals
/// it yet (`agent_wait` is an account hold, not lost connectivity), so the
/// CLI never shows it rather than guess.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProtectionWord {
    /// A tunnel is up.
    Protected,
    /// A connection attempt is in progress.
    Connecting,
    /// No tunnel, or one being torn down: protection is no longer
    /// promised, and the next action is Connect.
    Unprotected,
}

impl ProtectionWord {
    /// The word for a VPN state.
    pub(crate) fn of(state: VpnState) -> Self {
        match state {
            VpnState::Connected => Self::Protected,
            VpnState::Connecting => Self::Connecting,
            VpnState::Disconnected | VpnState::Disconnecting => Self::Unprotected,
        }
    }

    /// The word as printed.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Protected => "Protected",
            Self::Connecting => "Connecting",
            Self::Unprotected => "Unprotected",
        }
    }

    /// The word's status colour.
    pub(crate) fn tone(self) -> StatusTone {
        match self {
            Self::Protected => StatusTone::Protected,
            Self::Connecting => StatusTone::Connecting,
            Self::Unprotected => StatusTone::Unprotected,
        }
    }

    /// The word, coloured for `style`.
    pub(crate) fn painted(self, style: TermStyle) -> String {
        style.tone(self.as_str(), self.tone())
    }
}

/// `veilport status` (one-shot).
pub(crate) fn run(socket: Option<&Path>, ctx: &Ctx) -> Result<(), CliError> {
    let mut client = crate::connect(socket)?;
    let state = client.state()?;
    let document = StatusDocument::from(&state);
    let now = now_unix();
    output::emit(
        ctx.format,
        &mut io::stdout().lock(),
        &document,
        |w, document| render_status_text(w, document, ctx.out, now),
    )?;
    // SEC-13 (the sec gate's P3): every surface that shows the port warns
    // of the inbound exposure on stderr, in every format (FR-127Q).
    crate::port::warn_exposure(
        &mut io::stderr().lock(),
        document
            .forwarded_port
            .as_ref()
            .and_then(|lease| lease.port),
    )?;
    Ok(())
}

/// The current time in Unix seconds.
pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The text view of a status document at `now` (Unix seconds).
pub(crate) fn render_status_text(
    w: &mut dyn Write,
    document: &StatusDocument,
    style: TermStyle,
    now: u64,
) -> io::Result<()> {
    writeln!(w, "{}", ProtectionWord::of(document.state).painted(style))?;
    if let Some(card) = &document.connection {
        render_card(w, card, document.state, now)?;
    }
    if let Some(kill_switch) = &document.kill_switch {
        writeln!(w, "Kill switch:          {}", kill_switch_text(kill_switch))?;
    }
    writeln!(w, "State:                {}", document.state)?;
    writeln!(
        w,
        "Network integration:  {}",
        document.network_integration.as_str()
    )?;
    if let Some(owner) = document.active_owner_uid {
        writeln!(w, "Connection owner UID: {owner}")?;
    }
    match &document.agent_wait {
        Some(AgentWaitState::SoftJailed) => {
            writeln!(w, "Account hold:         soft jail (features restricted)")?;
        }
        Some(AgentWaitState::HardJailed { jails }) => {
            for jail in jails {
                writeln!(
                    w,
                    "Account hold:         {} (code {}): {}",
                    jail.reason,
                    jail.code,
                    clean(&jail.message)
                )?;
            }
        }
        None => {}
    }
    if let Some(features) = &document.features {
        writeln!(
            w,
            "Features (requested): {}",
            features_summary(&features.requested)
        )?;
        match &features.applied {
            Some(applied) => {
                writeln!(w, "Features (applied):   {}", features_summary(applied))?;
            }
            None => writeln!(w, "Features (applied):   negotiating…")?,
        }
        if !features.refused.is_empty() {
            let refused: Vec<String> = features
                .refused
                .iter()
                .map(std::string::ToString::to_string)
                .collect();
            writeln!(w, "Features (refused):   {}", refused.join(", "))?;
        }
    }
    if let Some(lease) = &document.forwarded_port {
        match lease.port {
            Some(port) => writeln!(w, "Forwarded port:       {port}")?,
            None => writeln!(w, "Forwarded port:       requesting…")?,
        }
    }
    writeln!(
        w,
        "Daemon:               {} (protocol {})",
        clean(&document.daemon_version),
        document.protocol_version
    )
}

/// The connection card's lines; a field the daemon leaves out is left out.
fn render_card(
    w: &mut dyn Write,
    card: &ConnectionInfo,
    state: VpnState,
    now: u64,
) -> io::Result<()> {
    writeln!(w, "Server:               {}", server_line(&card.server))?;
    if card.server.entry_country != card.server.exit_country {
        writeln!(
            w,
            "Route:                via {} (Secure Core)",
            clean(&card.server.entry_country)
        )?;
    }
    let protocol = card.protocol.map(protocol_name);
    match (protocol, card.port) {
        (Some(protocol), Some(port)) => {
            writeln!(w, "Protocol:             {protocol}, port {port}")?
        }
        (Some(protocol), None) => writeln!(w, "Protocol:             {protocol}")?,
        (None, Some(port)) => writeln!(w, "Protocol:             port {port}")?,
        (None, None) => {}
    }
    if let Some(entry) = &card.entry_ip {
        writeln!(w, "Entry IP:             {}", clean(entry))?;
    }
    if !card.exit_ips.is_empty() {
        let exits: Vec<String> = card.exit_ips.iter().map(|ip| clean(ip)).collect();
        writeln!(w, "Exit IP:              {}", exits.join(", "))?;
    }
    match card.connected_since_unix {
        Some(since) => writeln!(
            w,
            "Connected for:        {}",
            format_duration(now.saturating_sub(since))
        )?,
        None if state == VpnState::Connecting => writeln!(w, "Connected for:        connecting…")?,
        None => {}
    }
    if let Some(stats) = &card.stats {
        writeln!(
            w,
            "Traffic:              rx {}, tx {}",
            format_bytes(stats.rx_bytes),
            format_bytes(stats.tx_bytes)
        )?;
    }
    Ok(())
}

/// `UK#42 — London, GB`.
fn server_line(server: &ConnectedServer) -> String {
    format!(
        "{} — {}",
        clean(&server.name),
        location(server.city.as_deref(), &server.exit_country)
    )
}

/// `London, GB`, or `GB` without a city; cleaned.
pub(crate) fn location(city: Option<&str>, country: &str) -> String {
    match city {
        Some(city) => format!("{}, {}", clean(city), clean(country)),
        None => clean(country),
    }
}

/// `on (engaged)`, `permanent (not engaged)`, `off`.
pub(crate) fn kill_switch_text(kill_switch: &KillSwitchState) -> String {
    match (kill_switch.mode, kill_switch.engaged) {
        (mode, true) => format!("{mode} (engaged)"),
        (KillSwitchMode::Off, false) => "off".to_owned(),
        (mode, false) => format!("{mode} (not engaged)"),
    }
}

/// The transport's PRD 9.4 name.
pub(crate) fn protocol_name(protocol: SelectionProtocol) -> &'static str {
    match protocol {
        SelectionProtocol::WireguardUdp => "wireguard-udp",
        SelectionProtocol::WireguardTcp => "wireguard-tcp",
        SelectionProtocol::Stealth => "stealth",
    }
}

/// Bytes in base-1024 units with one decimal: `512 B`, `1.2 MiB`.
pub(crate) fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    // Display only: the f64 rounding of a byte count is invisible at one
    // decimal.
    #[allow(clippy::cast_precision_loss)]
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

/// A duration as `1h 02m 03s`, `4m 05s` or `7s`.
pub(crate) fn format_duration(secs: u64) -> String {
    let (hours, minutes, seconds) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if hours > 0 {
        format!("{hours}h {minutes:02}m {seconds:02}s")
    } else if minutes > 0 {
        format!("{minutes}m {seconds:02}s")
    } else {
        format!("{seconds}s")
    }
}

/// One line summarizing a feature set for the human status view:
/// only the REQUESTED (Some) knobs appear — `None` is "no
/// preference" and never reports as active (T-20's rule).
fn features_summary(features: &AgentFeatures) -> String {
    let mut parts = Vec::new();
    if let Some(level) = features.netshield_level {
        parts.push(format!("netshield={level}"));
    }
    if let Some(split_tcp) = features.split_tcp {
        parts.push(format!("accelerator={split_tcp}"));
    }
    if let Some(random_nat) = features.random_nat {
        parts.push(format!("moderate-nat={random_nat}"));
    }
    if let Some(port_forwarding) = features.port_forwarding {
        parts.push(format!("port-forwarding={port_forwarding}"));
    }
    if let Some(soft_jail) = features.soft_jail {
        parts.push(format!("safe-mode={soft_jail}"));
    }
    if let Some(circumvention) = features.circumvention_routing {
        parts.push(format!("circumvention={circumvention}"));
    }
    if parts.is_empty() {
        "no preferences".to_owned()
    } else {
        parts.join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use veilport_design_tokens::ColorDepth;
    use veilport_frontend_api::{DaemonState, NetworkIntegration};

    fn state(vpn_state: VpnState) -> DaemonState {
        DaemonState {
            protocol_version: 1,
            daemon_version: "0.1.0".into(),
            vpn_state,
            network_integration: NetworkIntegration::Auto,
            active_owner_uid: None,
            latest_event_seq: None,
            features: None,
            forwarded_port: None,
            agent_wait: None,
            connection: None,
            kill_switch: None,
        }
    }

    fn text(document: &StatusDocument, style: TermStyle) -> String {
        let mut out = Vec::new();
        render_status_text(&mut out, document, style, 10_000).unwrap();
        String::from_utf8(out).unwrap()
    }

    /// FR-127L: the word leads, for every VPN state; disconnecting is
    /// already Unprotected (the next action is Connect), and "No
    /// internet" is never invented.
    #[test]
    fn the_state_word_leads_and_maps_every_vpn_state() {
        for (vpn_state, word) in [
            (VpnState::Connected, "Protected"),
            (VpnState::Connecting, "Connecting"),
            (VpnState::Disconnected, "Unprotected"),
            (VpnState::Disconnecting, "Unprotected"),
        ] {
            let out = text(&StatusDocument::from(&state(vpn_state)), TermStyle::plain());
            assert_eq!(out.lines().next(), Some(word), "{vpn_state:?}");
            assert!(
                out.contains(&format!("State:                {vpn_state}")),
                "the raw state stays: {out}"
            );
            assert!(!out.contains("No internet"));
        }
    }

    #[test]
    fn the_word_is_coloured_only_with_colour() {
        let document = StatusDocument::from(&state(VpnState::Connected));
        assert!(!text(&document, TermStyle::plain()).contains('\x1b'));
        let coloured = text(&document, TermStyle::with_depth(ColorDepth::Ansi16));
        assert!(
            coloured.starts_with("\x1b[32mProtected\x1b[0m\n"),
            "{coloured:?}"
        );
    }

    /// A hostile server name, city or address cannot reach the terminal
    /// as an escape sequence or a second line, coloured or not.
    #[test]
    fn card_strings_are_cleaned() {
        let mut state = state(VpnState::Connected);
        state.connection = Some(Box::new(ConnectionInfo {
            server: ConnectedServer {
                id: "x".into(),
                name: "UK#1\x1b]0;pwned\x07".into(),
                entry_country: "GB".into(),
                exit_country: "GB".into(),
                city: Some("Lon\x1b[2Jdon\nState: spoofed".into()),
                tier: 0,
            },
            entry_ip: Some("1.2.3.4\x1b[31m".into()),
            exit_ips: Vec::new(),
            protocol: None,
            port: None,
            started_unix: 0,
            connected_since_unix: None,
            stats: None,
        }));
        for style in [
            TermStyle::plain(),
            TermStyle::with_depth(ColorDepth::Ansi16),
        ] {
            let out = text(&StatusDocument::from(&state), style);
            let body: String = out.lines().skip(1).collect::<Vec<_>>().join("\n");
            assert!(!body.contains('\x1b'), "{body:?}");
            assert!(!body.contains('\x07'));
            assert_eq!(
                out.lines().filter(|l| l.starts_with("State:")).count(),
                1,
                "{out}"
            );
        }
    }

    #[test]
    fn bytes_and_durations_format() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(348_160), "340.0 KiB");
        assert_eq!(format_bytes(1_258_291), "1.2 MiB");
        assert_eq!(format_bytes(5 * 1024 * 1024 * 1024), "5.0 GiB");
        assert_eq!(format_bytes(u64::MAX), "16777216.0 TiB");
        assert_eq!(format_duration(0), "0s");
        assert_eq!(format_duration(245), "4m 05s");
        assert_eq!(format_duration(3723), "1h 02m 03s");
        assert_eq!(format_duration(90_000), "25h 00m 00s");
    }

    #[test]
    fn the_kill_switch_reads_mode_and_engagement() {
        let ks = |mode, engaged| kill_switch_text(&KillSwitchState { mode, engaged });
        assert_eq!(ks(KillSwitchMode::On, true), "on (engaged)");
        assert_eq!(
            ks(KillSwitchMode::Permanent, false),
            "permanent (not engaged)"
        );
        assert_eq!(ks(KillSwitchMode::Off, false), "off");
        assert_eq!(ks(KillSwitchMode::Off, true), "off (engaged)");
    }
}
