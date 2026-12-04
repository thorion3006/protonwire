//! `protonwire port` (M6 slice 3b, FR-92/93): the forwarded port of the
//! caller's connection.
//!
//! `port show` prints the current lease (exit 0) or refuses with the
//! PRD 9.8 port-forwarding code (exit 12) when no port is assigned;
//! `port watch` prints the current port, then one line per CHANGE
//! until interrupted or `--timeout` elapses. The daemon's FR-93 event
//! is a bare signal (`available` only — the port never broadcasts to
//! every session), so each change is read back through `GetState`,
//! which the daemon redacts to the connection owner and root.
//!
//! SEC-13: a forwarded port accepts unsolicited inbound connections
//! from the internet; every human-mode report carries that warning on
//! stderr (stdout stays the scriptable value).

use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use protonwire_client::{ClientError, ClientEvent, ProtonwireClient};
use protonwire_frontend_api::{
    DaemonState, Event, ForwardedPortPhase, ForwardedPortState, RpcError, RpcErrorCode,
};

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

/// `port show`.
pub(crate) fn show(socket: Option<&Path>, json: bool) -> Result<(), ClientError> {
    let mut client = crate::connect(socket)?;
    let state = client.state()?;
    let lease = state.forwarded_port.as_ref();
    if json {
        println!("{}", lease_json(lease));
    } else {
        println!("{}", lease_human(lease, now_unix()));
    }
    match lease.and_then(|lease| lease.port) {
        Some(_) => {
            if !json {
                eprintln!("{SEC13_WARNING}");
            }
            Ok(())
        }
        None => Err(no_port(lease)),
    }
}

/// `port watch`.
pub(crate) fn watch(
    socket: Option<&Path>,
    timeout_secs: Option<u64>,
    json: bool,
) -> Result<(), ClientError> {
    let deadline = timeout_secs.map(|secs| Instant::now() + Duration::from_secs(secs));
    let mut client = crate::connect(socket)?;
    let state = client.state()?;
    let mut reporter = Reporter::new(json);
    reporter.report(state.forwarded_port.as_ref());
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
            Err(error) => return Err(error),
        };
        covered = refreshed.latest_event_seq;
        reporter.report(refreshed.forwarded_port.as_ref());
    }
}

fn refresh(client: &mut ProtonwireClient) -> Result<DaemonState, ClientError> {
    client.state()
}

/// Prints one line per port CHANGE (phase/renewal churn is not a
/// change a watcher acts on).
struct Reporter {
    json: bool,
    last: Option<Option<u16>>,
}

impl Reporter {
    fn new(json: bool) -> Self {
        Self { json, last: None }
    }

    fn report(&mut self, lease: Option<&ForwardedPortState>) {
        let port = lease.and_then(|lease| lease.port);
        if self.last == Some(port) {
            return;
        }
        self.last = Some(port);
        if self.json {
            println!("{}", lease_json(lease));
        } else {
            println!("{}", lease_human(lease, now_unix()));
            if port.is_some() {
                eprintln!("{SEC13_WARNING}");
            }
        }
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

/// The scriptable document: the lease verbatim, or `{"port": null}`.
fn lease_json(lease: Option<&ForwardedPortState>) -> String {
    match lease {
        Some(lease) => serde_json::to_string(lease).expect("lease serializes"),
        None => serde_json::json!({ "port": null }).to_string(),
    }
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
        let document: serde_json::Value = serde_json::from_str(&lease_json(Some(&active))).unwrap();
        assert_eq!(document["port"], 41234);
        assert_eq!(document["phase"], "expiring");
        assert_eq!(document["expires_at_unix"], 1_060);
        let none: serde_json::Value = serde_json::from_str(&lease_json(None)).unwrap();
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
        let mut reporter = Reporter::new(true);
        assert_eq!(reporter.last, None);
        reporter.report(None);
        assert_eq!(reporter.last, Some(None));
        let active = lease(ForwardedPortPhase::Active, Some(41234), 0);
        reporter.report(Some(&active));
        assert_eq!(reporter.last, Some(Some(41234)));
        let renewed = lease(ForwardedPortPhase::Expiring, Some(41234), 1);
        reporter.report(Some(&renewed));
        assert_eq!(reporter.last, Some(Some(41234)));
    }
}
