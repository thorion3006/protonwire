//! `veilport port` (FR-92/93): the forwarded port of the caller's
//! connection.
//!
//! `port show` prints the current lease (exit 0) or refuses with the
//! PRD 9.8 port-forwarding code (exit 12) when no port is assigned;
//! `port watch` prints the current port, then one item per CHANGE
//! until interrupted or `--timeout` elapses (NDJSON with `--output json`,
//! `---`-separated documents with `--output yaml`). The daemon's FR-93
//! event is a bare signal (`available` only — the port never broadcasts
//! to every session), so each change is read back through `GetState`,
//! which the daemon redacts to the connection owner and root.
//!
//! SEC-13: a forwarded port accepts unsolicited inbound connections
//! from the internet; every report of an assigned port carries that
//! warning on stderr, in every `--output` format (stdout stays the
//! scriptable document).

use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use veilport_client::{ClientError, ClientEvent, VeilportClient};
use veilport_frontend_api::cli::{ForwardedPortDocument, OutputFormat};
use veilport_frontend_api::{
    DaemonState, Event, ForwardedPortPhase, ForwardedPortState, RpcError, RpcErrorCode,
};

use crate::output::{self, CliError, Ctx};

/// The request timeout restored before each `GetState` (the IPC
/// default): a watch's per-event wait must never shorten a request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The longest single event wait (an unbounded watch re-polls).
const EVENT_POLL: Duration = Duration::from_secs(30);

/// The SHORTEST event wait (the 3b gates' P3): the SDK's gap/overflow
/// resync issues a `GetState` under the same timeout inside
/// `next_event` — a near-zero wait would time that request out and
/// poison the session. A bounded watch may overrun `--timeout` by at
/// most this much.
const MIN_EVENT_WAIT: Duration = Duration::from_secs(1);

pub(crate) const SEC13_WARNING: &str = "warning: a forwarded port accepts inbound connections from the \
                             internet to this machine — expose only services you intend to";

/// Writes the SEC-13 exposure warning to `err` when a port is assigned.
/// It is a required warning (FR-127Q), so it is written in every
/// `--output` format: stderr is not the machine channel.
pub(crate) fn warn_exposure(err: &mut dyn Write, port: Option<u16>) -> io::Result<()> {
    if port.is_some() {
        writeln!(err, "{SEC13_WARNING}")?;
    }
    Ok(())
}

/// `port show`.
pub(crate) fn show(socket: Option<&Path>, ctx: &Ctx) -> Result<(), CliError> {
    let mut client = crate::connect(socket)?;
    let state = client.state()?;
    let lease = state.forwarded_port.as_ref();
    let now = now_unix();
    output::emit(
        ctx.format,
        &mut io::stdout().lock(),
        &ForwardedPortDocument::from(lease),
        |w, document| render_port_text(w, document, now),
    )?;
    match lease.and_then(|lease| lease.port) {
        Some(port) => {
            warn_exposure(&mut io::stderr().lock(), Some(port))?;
            Ok(())
        }
        None => Err(no_port(lease).into()),
    }
}

/// `port watch`.
pub(crate) fn watch(
    socket: Option<&Path>,
    timeout_secs: Option<u64>,
    ctx: &Ctx,
) -> Result<(), CliError> {
    let deadline = timeout_secs.map(|secs| Instant::now() + Duration::from_secs(secs));
    let mut client = crate::connect(socket)?;
    let state = client.state()?;
    let mut reporter = Reporter::new(ctx.format);
    reporter.report(
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
        state.forwarded_port.as_ref(),
    )?;
    let mut covered = state.latest_event_seq;
    loop {
        let wait = match deadline {
            Some(deadline) => match deadline.checked_duration_since(Instant::now()) {
                Some(left) if !left.is_zero() => left.clamp(MIN_EVENT_WAIT, EVENT_POLL),
                _ => return Ok(()),
            },
            None => EVENT_POLL,
        };
        client.set_request_timeout(wait);
        let event = client.next_event();
        client.set_request_timeout(REQUEST_TIMEOUT);
        let refreshed = match event {
            Ok(ClientEvent::Event(envelope)) => {
                // The snapshot already covers what it stamped.
                if covered.is_some_and(|seq| envelope.seq <= seq)
                    || !matches!(envelope.event, Event::ForwardedPortChanged { .. })
                {
                    continue;
                }
                refresh(&mut client)?
            }
            Ok(ClientEvent::Resynchronized { state, .. }) => state,
            Err(ClientError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut => {
                continue;
            }
            // A failure landing after the deadline (a resync racing the
            // end of a bounded watch) is the watch ending, not an error.
            Err(_) if deadline.is_some_and(|deadline| Instant::now() >= deadline) => {
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };
        covered = refreshed.latest_event_seq;
        reporter.report(
            &mut io::stdout().lock(),
            &mut io::stderr().lock(),
            refreshed.forwarded_port.as_ref(),
        )?;
    }
}

fn refresh(client: &mut VeilportClient) -> Result<DaemonState, ClientError> {
    client.state()
}

/// Prints one item per port CHANGE (phase/renewal churn is not a
/// change a watcher acts on).
struct Reporter {
    format: OutputFormat,
    last: Option<Option<u16>>,
}

impl Reporter {
    fn new(format: OutputFormat) -> Self {
        Self { format, last: None }
    }

    /// Emits a changed port on `out` and, when one is assigned, the
    /// SEC-13 warning on `err`.
    fn report(
        &mut self,
        out: &mut dyn Write,
        err: &mut dyn Write,
        lease: Option<&ForwardedPortState>,
    ) -> io::Result<()> {
        let port = lease.and_then(|lease| lease.port);
        if self.last == Some(port) {
            return Ok(());
        }
        self.last = Some(port);
        let now = now_unix();
        output::emit_stream_item(
            self.format,
            out,
            &ForwardedPortDocument::from(lease),
            |w, document| render_port_text(w, document, now),
        )?;
        warn_exposure(err, port)
    }
}

/// The exit-12 refusal when no port is assigned.
fn no_port(lease: Option<&ForwardedPortState>) -> ClientError {
    let message = match lease {
        None => "port forwarding is not active on this connection (enable \
                 `features.port_forwarding` on a paid plan and connect, or you are not \
                 the connection owner)"
            .to_string(),
        Some(lease) => format!(
            "no port is assigned yet ({}, {} failed attempt(s))",
            phase_name(lease.phase),
            lease.failures
        ),
    };
    ClientError::Rpc(RpcError::new(RpcErrorCode::PortForwardingFailed, message))
}

fn phase_name(phase: ForwardedPortPhase) -> &'static str {
    match phase {
        ForwardedPortPhase::Requesting => "requesting",
        ForwardedPortPhase::Active => "active",
        ForwardedPortPhase::Expiring => "expiring",
    }
}

/// The text rendering of a port document at `now` (Unix seconds).
pub(crate) fn render_port_text(
    w: &mut dyn Write,
    document: &ForwardedPortDocument,
    now: u64,
) -> io::Result<()> {
    let lease = match document {
        ForwardedPortDocument::Lease(lease) => Some(lease),
        ForwardedPortDocument::Absent { .. } => None,
    };
    writeln!(w, "{}", lease_human(lease, now))
}

/// One human line.
fn lease_human(lease: Option<&ForwardedPortState>, now: u64) -> String {
    match lease {
        None => "Forwarded port: none".into(),
        Some(ForwardedPortState {
            port: Some(port),
            phase,
            expires_at_unix,
            ..
        }) => {
            let expiry = expires_at_unix
                .map(|at| format!(", expires in {}s", at.saturating_sub(now)))
                .unwrap_or_default();
            format!(
                "Forwarded port: {port} (UDP+TCP, {}{expiry})",
                phase_name(*phase)
            )
        }
        Some(lease) => format!(
            "Forwarded port: none ({}, {} failed attempt(s))",
            phase_name(lease.phase),
            lease.failures
        ),
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease(phase: ForwardedPortPhase, port: Option<u16>, failures: u32) -> ForwardedPortState {
        ForwardedPortState {
            phase,
            port,
            renew_at_unix: port.map(|_| 1_030),
            expires_at_unix: port.map(|_| 1_060),
            failures,
        }
    }

    #[test]
    fn the_human_line_names_the_port_phase_and_expiry() {
        let active = lease(ForwardedPortPhase::Active, Some(41234), 0);
        assert_eq!(
            lease_human(Some(&active), 1_000),
            "Forwarded port: 41234 (UDP+TCP, active, expires in 60s)"
        );
        let requesting = lease(ForwardedPortPhase::Requesting, None, 2);
        assert_eq!(
            lease_human(Some(&requesting), 1_000),
            "Forwarded port: none (requesting, 2 failed attempt(s))"
        );
        assert_eq!(lease_human(None, 1_000), "Forwarded port: none");
    }

    #[test]
    fn the_json_document_is_the_lease_or_a_null_port() {
        let active = lease(ForwardedPortPhase::Expiring, Some(41234), 1);
        let document = serde_json::to_value(ForwardedPortDocument::from(Some(&active))).unwrap();
        assert_eq!(document["port"], 41234);
        assert_eq!(document["phase"], "expiring");
        assert_eq!(document["expires_at_unix"], 1_060);
        let none = serde_json::to_value(ForwardedPortDocument::from(None)).unwrap();
        assert_eq!(none, serde_json::json!({ "port": null }));
    }

    /// PRD 9.8: no assigned port is exit 12, whatever the reason.
    #[test]
    fn no_port_is_the_port_forwarding_exit_code() {
        for lease in [None, Some(lease(ForwardedPortPhase::Requesting, None, 3))] {
            let error = no_port(lease.as_ref());
            assert_eq!(error.exit_code(), 12, "{error}");
        }
    }

    /// The watcher prints CHANGES only: renewal churn is silent.
    #[test]
    fn the_reporter_dedupes_by_port() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut reporter = Reporter::new(OutputFormat::Json);
        assert_eq!(reporter.last, None);
        reporter.report(&mut out, &mut err, None).unwrap();
        assert_eq!(reporter.last, Some(None));
        let active = lease(ForwardedPortPhase::Active, Some(41234), 0);
        reporter.report(&mut out, &mut err, Some(&active)).unwrap();
        assert_eq!(reporter.last, Some(Some(41234)));
        let renewed = lease(ForwardedPortPhase::Expiring, Some(41234), 1);
        reporter.report(&mut out, &mut err, Some(&renewed)).unwrap();
        assert_eq!(reporter.last, Some(Some(41234)));
        assert_eq!(
            String::from_utf8(out).unwrap().lines().count(),
            2,
            "one NDJSON line per change"
        );
    }

    /// SEC-13 is a required warning: an assigned port warns on stderr in
    /// every format, and stdout stays the pure document.
    #[test]
    fn an_assigned_port_warns_on_stderr_in_every_format() {
        let active = lease(ForwardedPortPhase::Active, Some(41234), 0);
        for format in [OutputFormat::Text, OutputFormat::Json, OutputFormat::Yaml] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut reporter = Reporter::new(format);
            reporter.report(&mut out, &mut err, None).unwrap();
            assert!(err.is_empty(), "{format:?}: no port, no warning");
            reporter.report(&mut out, &mut err, Some(&active)).unwrap();
            let err = String::from_utf8(err).unwrap();
            assert_eq!(err, format!("{SEC13_WARNING}\n"), "{format:?}");
            let out = String::from_utf8(out).unwrap();
            assert!(
                !out.contains("warning"),
                "{format:?}: stdout stays the document"
            );
        }
    }

    #[test]
    fn the_exposure_warning_needs_an_assigned_port() {
        let mut err = Vec::new();
        warn_exposure(&mut err, None).unwrap();
        assert!(err.is_empty());
        warn_exposure(&mut err, Some(1)).unwrap();
        assert_eq!(
            String::from_utf8(err).unwrap(),
            format!("{SEC13_WARNING}\n")
        );
    }
}
