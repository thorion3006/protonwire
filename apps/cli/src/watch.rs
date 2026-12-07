//! `veilport status --watch` (FR-127R): the daemon's status and events as
//! a stream, over the SDK's event bridge (`veilport_client::bridge`).
//!
//! Each [`Update`] the bridge sends becomes at most one
//! [`StatusWatchItem`]: an NDJSON line with `--output json`, a
//! `---`-separated document with `--output yaml`, a human line in text
//! mode. Every item is flushed as it is written. The stream opens with the
//! full status; a gap in the daemon's events, or a relink after the link
//! dropped, gives a snapshot marked `resync` with the `gap` it covers.
//! Nothing is invented between updates: there are no periodic snapshots,
//! so traffic counters move only when an event brings a fresh status.
//!
//! The stream ends with exit 0 on SIGINT or SIGTERM, when stdout is
//! closed (EPIPE on a write, or a reader found gone while the link is
//! quiet), or when `--timeout` passes: it is unbounded by design, so
//! being stopped is its normal end, and an exit other than 0 would owe an
//! error document (FR-127P). A missing daemon is checked once up front
//! and is the usual `DAEMON_UNAVAILABLE` (exit 13); after that the bridge
//! relinks on its own and the stream reports it. If the bridge thread
//! itself stops, the watch fails with `INTERNAL` (exit 1).
//!
//! The loop reads from an [`UpdateSource`] so it is tested over a fake
//! source: a frontend may not link the IPC test server (T-23), and the
//! bridge itself is covered by the SDK's tests.

use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsFd, BorrowedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use veilport_client::ClientError;
use veilport_client::bridge::{self, BridgeConfig, SnapshotCause, Update};
use veilport_frontend_api::cli::{
    OutputFormat, StatusDocument, StatusWatchItem, WatchCause, WatchGap,
};
use veilport_frontend_api::{
    CatalogRefreshResult, ClientSurface, Event, NoticeLevel, RpcError, RpcErrorCode,
};

use crate::output::{self, CliError, Ctx};
use crate::status::{ProtectionWord, location};
use crate::style::{TermStyle, clean};

/// How long one wait for an update lasts before the loop checks the stop
/// flag and the deadline again.
const SLICE: Duration = Duration::from_millis(250);

/// What one wait for an update gave.
#[derive(Debug)]
pub(crate) enum Next {
    /// An update.
    Update(Update),
    /// Nothing arrived in time.
    Idle,
    /// The source has stopped and will send nothing more.
    Closed,
}

/// Where the loop reads updates from: the bridge, or a fake in tests.
pub(crate) trait UpdateSource {
    /// Waits up to `wait` for the next update.
    fn next(&mut self, wait: Duration) -> Next;
}

/// The bridge's receiver as an [`UpdateSource`].
struct BridgeSource(bridge::Updates);

impl UpdateSource for BridgeSource {
    fn next(&mut self, wait: Duration) -> Next {
        use std::sync::mpsc::RecvTimeoutError;
        match self.0.recv_timeout(wait) {
            Ok(update) => Next::Update(update),
            Err(RecvTimeoutError::Timeout) => Next::Idle,
            Err(RecvTimeoutError::Disconnected) => Next::Closed,
        }
    }
}

/// Whether stdout's reader has gone, asked while the link is quiet: a
/// closed pipe is otherwise noticed only by the next write, which a quiet
/// daemon may not cause for hours (`status --watch -o json | head -n1`).
pub(crate) trait ReaderProbe {
    /// True once nothing can read what the watch writes.
    fn reader_gone(&mut self) -> bool;
}

/// A probe that never reports the reader gone.
#[cfg(test)]
pub(crate) struct NoProbe;

#[cfg(test)]
impl ReaderProbe for NoProbe {
    fn reader_gone(&mut self) -> bool {
        false
    }
}

/// Polls a file descriptor for no events: Linux still reports `POLLERR`
/// on the write end of a pipe whose reader closed, and `POLLHUP` on a
/// hung-up terminal or a socket whose peer closed. A regular file or a
/// live terminal reports neither.
pub(crate) struct FdProbe<'fd>(pub(crate) BorrowedFd<'fd>);

impl ReaderProbe for FdProbe<'_> {
    fn reader_gone(&mut self) -> bool {
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        let mut fds = [PollFd::new(self.0, PollFlags::empty())];
        match poll(&mut fds, PollTimeout::ZERO) {
            Ok(ready) if ready > 0 => fds[0].revents().is_some_and(|revents| {
                revents.intersects(PollFlags::POLLERR | PollFlags::POLLHUP | PollFlags::POLLNVAL)
            }),
            _ => false,
        }
    }
}

/// The message of the error [`GuardedWriter`] returns when a stop ends a
/// write that could not proceed.
const STOPPED_WHILE_WRITING: &str = "the watch was stopped while writing";

/// The message of the error [`GuardedWriter`] returns when `--timeout`
/// passes while a write could not proceed.
const DEADLINE_WHILE_WRITING: &str = "the watch timeout passed while writing";

/// The most one `write(2)` hands the kernel once the descriptor polls
/// writable. A pipe that polls writable has at least a page (4 KiB) free
/// and a terminal is far below its buffer size, so a write this small
/// returns without blocking, and the stop flag and the deadline are seen
/// again before the next one.
const WRITE_CHUNK: usize = 512;

/// The stream's writer: it never sits in a write that can block for long.
///
/// A reader that keeps stdout open but stops reading (a stopped `less`,
/// a stalled consumer) fills the pipe, and a plain write then blocks
/// until it drains, past SIGINT, SIGTERM and `--timeout`. This writer
/// first waits for the descriptor to poll writable, in slices of at most
/// [`SLICE`], checking the stop flag and the deadline between slices,
/// then writes at most [`WRITE_CHUNK`] bytes. A stop or a passed deadline
/// fails the write with [`STOPPED_WHILE_WRITING`] or
/// [`DEADLINE_WHILE_WRITING`]; an `EINTR` is retried after the same
/// checks. A reader that closed shows as `POLLERR`, so the write that
/// follows fails with `EPIPE` as before. The fd stays in blocking mode:
/// `O_NONBLOCK` would change the open file description stdout shares
/// with the parent shell.
pub(crate) struct GuardedWriter<'a> {
    file: File,
    stop: &'a AtomicBool,
    deadline: Option<Instant>,
}

impl<'a> GuardedWriter<'a> {
    pub(crate) fn new(file: File, stop: &'a AtomicBool, deadline: Option<Instant>) -> Self {
        Self {
            file,
            stop,
            deadline,
        }
    }

    /// Fails once a stop is requested or the deadline has passed.
    fn check(&self) -> io::Result<()> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(io::Error::other(STOPPED_WHILE_WRITING));
        }
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(io::Error::other(DEADLINE_WHILE_WRITING));
        }
        Ok(())
    }

    /// Waits until the descriptor polls writable (or reports an error or
    /// hang-up, which the write that follows surfaces).
    fn wait_writable(&self) -> io::Result<()> {
        use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
        let slice = PollTimeout::try_from(SLICE).unwrap_or(PollTimeout::MAX);
        loop {
            self.check()?;
            let mut fds = [PollFd::new(self.file.as_fd(), PollFlags::POLLOUT)];
            match poll(&mut fds, slice) {
                Ok(0) | Err(nix::errno::Errno::EINTR) => {}
                Ok(_) => return Ok(()),
                Err(errno) => return Err(io::Error::from(errno)),
            }
        }
    }
}

impl Write for GuardedWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            self.wait_writable()?;
            let chunk = &buf[..buf.len().min(WRITE_CHUNK)];
            match self.file.write(chunk) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                other => return other,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Why a watch ended without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WatchEnd {
    /// SIGINT or SIGTERM.
    Stopped,
    /// stdout was closed (EPIPE, or found gone while the link was quiet).
    ReaderGone,
    /// `--timeout` passed.
    Deadline,
}

/// Set by the SIGINT/SIGTERM handler; polled by the loop.
static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

/// The signal landing pad. ASYNC-SIGNAL-SAFETY: the whole body is one
/// store to a static atomic (no locks, no allocation, no I/O); the loop
/// notices it within one [`SLICE`] and ends on the main thread, after the
/// item it is writing is complete and flushed.
extern "C" fn record_stop(_signal: nix::libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Relaxed);
}

/// Installs the flag handler for SIGINT and SIGTERM. Only `status
/// --watch` installs it; every other command keeps the default signal
/// behaviour.
///
/// The workspace denies `unsafe_code`; this is the CLI's one audited
/// unsafe block, the same pattern as the TUI's: it is sound because the
/// installed handler only writes a static atomic (see [`record_stop`]).
/// No `SA_RESTART`: the loop must see the flag, and its waits (including
/// [`GuardedWriter`]'s poll for a writable stdout) are bounded by
/// [`SLICE`] either way. `SA_RESETHAND`: the first
/// signal asks for the clean stop, and a second one of the same kind has
/// its default effect again, so a repeated Ctrl-C still ends a watch that
/// cannot stop by itself.
#[allow(unsafe_code)]
fn install_stop_handler() -> nix::Result<()> {
    use nix::sys::signal::{SaFlags, SigAction, SigHandler, SigSet, Signal, sigaction};
    let action = SigAction::new(
        SigHandler::Handler(record_stop),
        SaFlags::SA_RESETHAND,
        SigSet::empty(),
    );
    unsafe {
        sigaction(Signal::SIGINT, &action)?;
        sigaction(Signal::SIGTERM, &action)?;
    }
    Ok(())
}

fn internal(message: impl Into<String>) -> CliError {
    ClientError::Rpc(RpcError::new(RpcErrorCode::Internal, message)).into()
}

/// `veilport status --watch [--timeout SECS]`.
pub(crate) fn run(socket: Option<&Path>, timeout: Option<u64>, ctx: &Ctx) -> Result<(), CliError> {
    let deadline = deadline_after(Instant::now(), timeout);
    // Preflight: a missing daemon is DAEMON_UNAVAILABLE now, not an
    // endless stream of `unlinked` items. It also announces a deprecated
    // socket spelling once.
    drop(crate::connect(socket)?);
    install_stop_handler()
        .map_err(|error| internal(format!("cannot install the signal handlers: {error}")))?;
    let resolved = veilport_client::resolve_socket_from_env(socket);
    let config = BridgeConfig::new(
        resolved.path,
        ClientSurface::Cli,
        veilport_client::security_checks_from_env(),
    );
    // Items go to a duplicate of fd 1 through the GuardedWriter, so no
    // write blocks past a stop or the deadline (std's stdout buffer would
    // write blocking); the BufWriter keeps an item in few writes, and
    // every item is flushed.
    let stdout = io::stdout();
    let raw = stdout
        .as_fd()
        .try_clone_to_owned()
        .map(File::from)
        .map_err(|error| internal(format!("cannot open stdout for the stream: {error}")))?;
    let mut out = io::BufWriter::new(GuardedWriter::new(raw, &STOP_REQUESTED, deadline));
    let mut probe = FdProbe(stdout.as_fd());
    let (updates, handle) = bridge::watch(config);
    let mut source = BridgeSource(updates);
    let outcome = run_watch(
        &mut source,
        &mut probe,
        &STOP_REQUESTED,
        deadline,
        ctx.format,
        ctx.out,
        &mut out,
        &mut io::stderr(),
    );
    // A stop inside a blocked write can leave part of an item buffered:
    // drop it instead of blocking again on the way out.
    drop(out.into_parts());
    handle.shutdown();
    outcome.map(|_| ())
}

/// The deadline `secs` after `now`. A timeout too large to represent is
/// no deadline (it would outlast the process anyway), never a panic.
fn deadline_after(now: Instant, secs: Option<u64>) -> Option<Instant> {
    secs.and_then(|secs| now.checked_add(Duration::from_secs(secs)))
}

/// The watch loop: reads updates until a stop, a closed reader, the
/// deadline, or a closed source, writing one flushed item per update that
/// has one, and the SEC-13 warning on `err` whenever a newly assigned
/// port shows. While the link is quiet it asks `probe` whether stdout's
/// reader is still there.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_watch(
    source: &mut dyn UpdateSource,
    probe: &mut dyn ReaderProbe,
    stop: &AtomicBool,
    deadline: Option<Instant>,
    format: OutputFormat,
    style: TermStyle,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<WatchEnd, CliError> {
    let mut tracker = Tracker::default();
    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(WatchEnd::Stopped);
        }
        let wait = match deadline {
            Some(deadline) => match deadline.checked_duration_since(Instant::now()) {
                Some(left) if !left.is_zero() => left.min(SLICE),
                _ => return Ok(WatchEnd::Deadline),
            },
            None => SLICE,
        };
        let update = match source.next(wait) {
            Next::Update(update) => update,
            Next::Idle if probe.reader_gone() => return Ok(WatchEnd::ReaderGone),
            Next::Idle => continue,
            Next::Closed => return Err(internal("the event bridge stopped unexpectedly")),
        };
        let (item, port) = tracker.observe(update);
        if let Some(item) = item {
            let written = output::emit_stream_item(format, out, &item, |w, item| {
                render_watch_line(w, item, style)
            });
            match written {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                    return Ok(WatchEnd::ReaderGone);
                }
                // A stop or the deadline ended a write that could not
                // proceed (GuardedWriter).
                Err(_) if stop.load(Ordering::Relaxed) => return Ok(WatchEnd::Stopped),
                Err(_) if deadline.is_some_and(|deadline| Instant::now() >= deadline) => {
                    return Ok(WatchEnd::Deadline);
                }
                Err(error) => return Err(CliError::Output(error)),
            }
        }
        if port.is_some() {
            // SEC-13: a required warning, in every format. stderr going
            // away is not a reason to stop the stream on stdout.
            let _ = crate::port::warn_exposure(err, port);
        }
    }
}

/// What the stream knows across updates.
#[derive(Debug, Default)]
struct Tracker {
    /// The link generation: 0 before the first link.
    link: u32,
    /// The newest event sequence the stream reflects on this link.
    seen: Option<u64>,
    /// The same on the previous link, for the relink gap.
    seen_before_relink: Option<u64>,
    /// Whether an `unlinked` item went out since the last link.
    unlinked: bool,
    /// The assigned port the SEC-13 warning was last written for.
    warned_port: Option<u16>,
}

impl Tracker {
    /// The item for one update, and a port to warn about.
    fn observe(&mut self, update: Update) -> (Option<StatusWatchItem>, Option<u16>) {
        match update {
            Update::Linked { daemon_version } => {
                self.link += 1;
                // A link that dropped before its first snapshot saw
                // nothing: the last good link's seq stays the one the
                // next relink gap names.
                if let Some(seen) = self.seen.take() {
                    self.seen_before_relink = Some(seen);
                }
                // The first link is announced by its snapshot, so the
                // stream opens with the full status (FR-127R); a link
                // after an `unlinked` item is announced.
                let item = std::mem::take(&mut self.unlinked).then_some(StatusWatchItem::Linked {
                    link: self.link,
                    daemon_version,
                });
                (item, None)
            }
            Update::Snapshot { state, cause } => {
                let seq = state.latest_event_seq;
                let (cause, gap) = match cause {
                    SnapshotCause::Initial if self.link > 1 => (
                        WatchCause::Initial,
                        Some(WatchGap {
                            last_seen_seq: self.seen_before_relink,
                            resumed_at_seq: seq,
                        }),
                    ),
                    SnapshotCause::Initial => (WatchCause::Initial, None),
                    SnapshotCause::Resynchronized { resumed_at_seq } => (
                        WatchCause::Resynchronized,
                        Some(WatchGap {
                            last_seen_seq: self.seen,
                            resumed_at_seq: Some(resumed_at_seq),
                        }),
                    ),
                    SnapshotCause::AfterEvent => (WatchCause::AfterEvent, None),
                    SnapshotCause::Refresh => (WatchCause::Refresh, None),
                };
                let covered = match cause {
                    WatchCause::Resynchronized => gap.and_then(|gap| gap.resumed_at_seq),
                    _ => seq,
                };
                self.seen = self.seen.max(covered);
                let status = Box::new(StatusDocument::from(&*state));
                let port = status.forwarded_port.as_ref().and_then(|lease| lease.port);
                let warn = (port.is_some() && port != self.warned_port)
                    .then_some(port)
                    .flatten();
                self.warned_port = port;
                let item = StatusWatchItem::Snapshot {
                    link: self.link,
                    cause,
                    resync: gap.is_some(),
                    gap,
                    seq,
                    status,
                };
                (Some(item), warn)
            }
            Update::Event(envelope) => {
                self.seen = Some(envelope.seq);
                let item = StatusWatchItem::Event {
                    link: self.link,
                    seq: envelope.seq,
                    event: envelope.event,
                };
                (Some(item), None)
            }
            Update::Unlinked { reason, retry_in } => {
                self.unlinked = true;
                let item = StatusWatchItem::Unlinked {
                    link: self.link,
                    reason,
                    retry_in_ms: u64::try_from(retry_in.as_millis()).unwrap_or(u64::MAX),
                };
                (Some(item), None)
            }
        }
    }
}

/// One human line per stream item.
pub(crate) fn render_watch_line(
    w: &mut dyn Write,
    item: &StatusWatchItem,
    style: TermStyle,
) -> io::Result<()> {
    match item {
        StatusWatchItem::Linked {
            link,
            daemon_version,
        } => writeln!(
            w,
            "linked to daemon {} (link {link})",
            clean(daemon_version)
        ),
        StatusWatchItem::Snapshot {
            cause,
            resync,
            gap,
            seq,
            status,
            ..
        } => {
            let word = ProtectionWord::of(status.state).painted(style);
            let server = status
                .connection
                .as_ref()
                .map(|card| {
                    format!(
                        " — {}, {}",
                        clean(&card.server.name),
                        location(card.server.city.as_deref(), &card.server.exit_country)
                    )
                })
                .unwrap_or_default();
            let why = match (cause, resync, gap) {
                (WatchCause::Initial, true, Some(gap)) => {
                    format!("relinked; {}", gap_text(gap))
                }
                (WatchCause::Resynchronized, _, Some(gap)) => {
                    format!("resynchronized; {}", gap_text(gap))
                }
                (WatchCause::Resynchronized, _, None) => "resynchronized".to_owned(),
                (WatchCause::Initial, _, _) => "initial".to_owned(),
                (WatchCause::AfterEvent, _, _) => match seq {
                    Some(seq) => format!("after event #{seq}"),
                    None => "after an event".to_owned(),
                },
                (WatchCause::Refresh, _, _) => "refresh".to_owned(),
            };
            writeln!(w, "{word}{server} ({why})")
        }
        StatusWatchItem::Event { seq, event, .. } => {
            writeln!(w, "event #{seq} {}", event_text(event))
        }
        StatusWatchItem::Unlinked {
            reason,
            retry_in_ms,
            ..
        } => writeln!(
            w,
            "link down: {}; retrying in {}",
            clean(reason),
            retry_text(*retry_in_ms)
        ),
    }
}

/// `events after #17 missed, resumed at #23`.
fn gap_text(gap: &WatchGap) -> String {
    let missed = match gap.last_seen_seq {
        Some(seq) => format!("events after #{seq} missed"),
        None => "events missed".to_owned(),
    };
    match gap.resumed_at_seq {
        Some(seq) => format!("{missed}, resumed at #{seq}"),
        None => missed,
    }
}

fn level_text(level: NoticeLevel) -> &'static str {
    match level {
        NoticeLevel::Info => "info",
        NoticeLevel::Warning => "warning",
        NoticeLevel::Error => "error",
    }
}

/// An event as `kind: detail`.
fn event_text(event: &Event) -> String {
    match event {
        Event::StateChanged { from, to } => format!("state-changed: {from} → {to}"),
        Event::Notice { level, message } => {
            format!("notice ({}): {}", level_text(*level), clean(message))
        }
        Event::CatalogRefreshed { result } => match result {
            CatalogRefreshResult::Changed => "catalog-refreshed: changed".to_owned(),
            CatalogRefreshResult::NotModified => "catalog-refreshed: not modified".to_owned(),
            CatalogRefreshResult::Failed { code } => format!(
                "catalog-refreshed: failed ({})",
                veilport_frontend_api::cli::CliErrorCode::from(*code)
            ),
        },
        Event::AccountChanged => "account-changed".to_owned(),
        Event::SchedulerNotice { level, message } => format!(
            "scheduler-notice ({}): {}",
            level_text(*level),
            clean(message)
        ),
        Event::ForwardedPortChanged { available } => format!(
            "forwarded-port-changed: {}",
            if *available {
                "available"
            } else {
                "unavailable"
            }
        ),
    }
}

/// `250 ms`, `2s`, `1.5s`.
fn retry_text(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms} ms")
    } else if ms.is_multiple_of(1000) {
        format!("{}s", ms / 1000)
    } else {
        format!("{}.{}s", ms / 1000, (ms % 1000) / 100)
    }
}

/// A scripted [`UpdateSource`] for tests: it hands out its updates in
/// order, then reports `Closed`, or raises a stop flag and goes idle.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Arc;

    pub(crate) struct FakeSource {
        pub updates: VecDeque<Next>,
        /// Raised once the script is exhausted; `None` reports `Closed`.
        pub stop_when_done: Option<Arc<AtomicBool>>,
    }

    impl FakeSource {
        pub(crate) fn new(updates: Vec<Update>, stop_when_done: Option<Arc<AtomicBool>>) -> Self {
            Self {
                updates: updates.into_iter().map(Next::Update).collect(),
                stop_when_done,
            }
        }
    }

    impl UpdateSource for FakeSource {
        fn next(&mut self, _wait: Duration) -> Next {
            match self.updates.pop_front() {
                Some(next) => next,
                None => match &self.stop_when_done {
                    Some(stop) => {
                        stop.store(true, Ordering::Relaxed);
                        Next::Idle
                    }
                    None => Next::Closed,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeSource;
    use super::*;
    use std::sync::Arc;
    use veilport_frontend_api::cli::CliErrorCode;
    use veilport_frontend_api::{
        DaemonState, EventEnvelope, ForwardedPortPhase, ForwardedPortState, NetworkIntegration,
        VpnState,
    };

    fn state(vpn_state: VpnState, seq: Option<u64>) -> Box<DaemonState> {
        Box::new(DaemonState {
            protocol_version: 1,
            daemon_version: "0.1.0".into(),
            vpn_state,
            network_integration: NetworkIntegration::Auto,
            active_owner_uid: None,
            latest_event_seq: seq,
            features: None,
            forwarded_port: None,
            agent_wait: None,
            connection: None,
            kill_switch: None,
        })
    }

    fn snapshot(vpn_state: VpnState, seq: Option<u64>, cause: SnapshotCause) -> Update {
        Update::Snapshot {
            state: state(vpn_state, seq),
            cause,
        }
    }

    fn event(seq: u64, event: Event) -> Update {
        Update::Event(EventEnvelope { seq, event })
    }

    fn linked() -> Update {
        Update::Linked {
            daemon_version: "0.1.0".into(),
        }
    }

    fn unlinked(ms: u64) -> Update {
        Update::Unlinked {
            reason: "connection reset".into(),
            retry_in: Duration::from_millis(ms),
        }
    }

    /// A run over a script that ends with a stop; the json items.
    fn run_json(updates: Vec<Update>) -> (Vec<serde_json::Value>, String, WatchEnd) {
        let stop = Arc::new(AtomicBool::new(false));
        let mut source = FakeSource::new(updates, Some(Arc::clone(&stop)));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let end = run_watch(
            &mut source,
            &mut NoProbe,
            &stop,
            None,
            OutputFormat::Json,
            TermStyle::plain(),
            &mut out,
            &mut err,
        )
        .unwrap();
        let items = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        (items, String::from_utf8(err).unwrap(), end)
    }

    fn kinds(items: &[serde_json::Value]) -> Vec<&str> {
        items.iter().map(|i| i["kind"].as_str().unwrap()).collect()
    }

    /// The order is the bridge's, the first link is announced by its
    /// snapshot, and an after-event snapshot is not a resync.
    #[test]
    fn items_keep_the_bridge_order() {
        let (items, _, end) = run_json(vec![
            linked(),
            snapshot(VpnState::Disconnected, Some(4), SnapshotCause::Initial),
            event(
                5,
                Event::StateChanged {
                    from: VpnState::Disconnected,
                    to: VpnState::Connecting,
                },
            ),
            snapshot(VpnState::Connecting, Some(5), SnapshotCause::AfterEvent),
            event(
                6,
                Event::Notice {
                    level: NoticeLevel::Info,
                    message: "hello".into(),
                },
            ),
        ]);
        assert_eq!(end, WatchEnd::Stopped);
        assert_eq!(kinds(&items), ["snapshot", "event", "snapshot", "event"]);
        assert_eq!(items[0]["cause"], "initial");
        assert_eq!(items[0]["resync"], false);
        assert_eq!(items[0]["link"], 1);
        assert_eq!(items[0]["seq"], 4);
        assert_eq!(items[1]["seq"], 5);
        assert_eq!(items[2]["cause"], "after-event");
        assert_eq!(items[2]["resync"], false);
        assert!(items[2].get("gap").is_none());
        assert_eq!(items[2]["status"]["state"], "connecting");
    }

    /// A gap on a live link: the resynchronized snapshot names the last
    /// event seen and where the stream resumed.
    #[test]
    fn a_resynchronized_snapshot_marks_the_gap() {
        let (items, _, _) = run_json(vec![
            linked(),
            snapshot(VpnState::Connected, Some(10), SnapshotCause::Initial),
            event(11, Event::AccountChanged),
            snapshot(
                VpnState::Connected,
                Some(23),
                SnapshotCause::Resynchronized { resumed_at_seq: 23 },
            ),
            event(24, Event::AccountChanged),
        ]);
        let resync = &items[2];
        assert_eq!(resync["cause"], "resynchronized");
        assert_eq!(resync["resync"], true);
        assert_eq!(
            resync["gap"],
            serde_json::json!({"last_seen_seq": 11, "resumed_at_seq": 23})
        );
        assert_eq!(items[3]["seq"], 24);
    }

    /// A drop and relink: `unlinked` with the retry, `linked` with the next
    /// generation, and a snapshot marked resync with the previous link's
    /// last seq (the daemon may have restarted its numbering).
    #[test]
    fn a_relink_is_announced_and_resynchronized() {
        let (items, _, _) = run_json(vec![
            linked(),
            snapshot(VpnState::Connected, Some(7), SnapshotCause::Initial),
            event(8, Event::AccountChanged),
            unlinked(2000),
            unlinked(4000),
            linked(),
            snapshot(VpnState::Connected, Some(1), SnapshotCause::Initial),
            event(2, Event::AccountChanged),
        ]);
        assert_eq!(
            kinds(&items),
            [
                "snapshot", "event", "unlinked", "unlinked", "linked", "snapshot", "event"
            ]
        );
        assert_eq!(items[2]["link"], 1);
        assert_eq!(items[2]["retry_in_ms"], 2000);
        assert_eq!(items[3]["retry_in_ms"], 4000);
        assert_eq!(items[4]["link"], 2);
        let relinked = &items[5];
        assert_eq!(relinked["link"], 2);
        assert_eq!(relinked["cause"], "initial");
        assert_eq!(relinked["resync"], true);
        assert_eq!(
            relinked["gap"],
            serde_json::json!({"last_seen_seq": 8, "resumed_at_seq": 1})
        );
        assert_eq!(items[6]["link"], 2);
    }

    /// A daemon missing at the first attempt: `unlinked` at link 0, then
    /// `linked` (link 1) and an ordinary initial snapshot (nothing was
    /// seen, so nothing was missed).
    #[test]
    fn a_late_first_link_is_announced_without_a_gap() {
        let (items, _, _) = run_json(vec![
            unlinked(250),
            linked(),
            snapshot(VpnState::Disconnected, None, SnapshotCause::Initial),
        ]);
        assert_eq!(kinds(&items), ["unlinked", "linked", "snapshot"]);
        assert_eq!(items[0]["link"], 0);
        assert_eq!(items[1]["link"], 1);
        assert_eq!(items[2]["resync"], false);
    }

    /// A writer that counts flushes and can fail with EPIPE.
    struct Pipe {
        written: Vec<u8>,
        flushes: usize,
        broken_after: Option<usize>,
    }

    impl Write for Pipe {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.broken_after.is_some_and(|n| self.flushes >= n) {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.flushes += 1;
            Ok(())
        }
    }

    fn script() -> Vec<Update> {
        vec![
            linked(),
            snapshot(VpnState::Disconnected, Some(1), SnapshotCause::Initial),
            event(2, Event::AccountChanged),
            event(3, Event::AccountChanged),
            event(4, Event::AccountChanged),
        ]
    }

    #[test]
    fn every_item_is_flushed_in_every_format() {
        for format in [OutputFormat::Text, OutputFormat::Json, OutputFormat::Yaml] {
            let stop = Arc::new(AtomicBool::new(false));
            let mut source = FakeSource::new(script(), Some(Arc::clone(&stop)));
            let mut pipe = Pipe {
                written: Vec::new(),
                flushes: 0,
                broken_after: None,
            };
            run_watch(
                &mut source,
                &mut NoProbe,
                &stop,
                None,
                format,
                TermStyle::plain(),
                &mut pipe,
                &mut Vec::new(),
            )
            .unwrap();
            assert_eq!(pipe.flushes, 4, "{format:?}: one flush per item");
        }
    }

    /// A closed stdout ends the stream quietly with exit 0.
    #[test]
    fn a_closed_reader_ends_the_watch_quietly() {
        let stop = AtomicBool::new(false);
        let mut source = FakeSource::new(script(), None);
        let mut pipe = Pipe {
            written: Vec::new(),
            flushes: 0,
            broken_after: Some(2),
        };
        let mut err = Vec::new();
        let end = run_watch(
            &mut source,
            &mut NoProbe,
            &stop,
            None,
            OutputFormat::Json,
            TermStyle::plain(),
            &mut pipe,
            &mut err,
        )
        .unwrap();
        assert_eq!(end, WatchEnd::ReaderGone);
        assert_eq!(String::from_utf8(pipe.written).unwrap().lines().count(), 2);
        assert!(err.is_empty(), "nothing on stderr");
        assert_eq!(
            source.updates.len(),
            1,
            "the loop stopped at the failed item"
        );
    }

    /// A stop requested while an item is being produced ends the stream
    /// after that item, never inside it.
    #[test]
    fn a_stop_ends_after_the_current_item() {
        let stop = AtomicBool::new(false);
        let mut source = FakeSource::new(script(), None);
        struct StopOnSecond<'a> {
            out: Vec<u8>,
            flushes: usize,
            stop: &'a AtomicBool,
        }
        impl Write for StopOnSecond<'_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.out.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                self.flushes += 1;
                if self.flushes == 2 {
                    self.stop.store(true, Ordering::Relaxed);
                }
                Ok(())
            }
        }
        let mut out = StopOnSecond {
            out: Vec::new(),
            flushes: 0,
            stop: &stop,
        };
        let end = run_watch(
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
        assert_eq!(end, WatchEnd::Stopped);
        let text = String::from_utf8(out.out).unwrap();
        assert_eq!(text.lines().count(), 2, "{text}");
        for line in text.lines() {
            serde_json::from_str::<serde_json::Value>(line).expect("whole items only");
        }
    }

    #[test]
    fn the_deadline_ends_the_watch() {
        struct Quiet;
        impl UpdateSource for Quiet {
            fn next(&mut self, wait: Duration) -> Next {
                std::thread::sleep(wait.min(Duration::from_millis(5)));
                Next::Idle
            }
        }
        let end = run_watch(
            &mut Quiet,
            &mut NoProbe,
            &AtomicBool::new(false),
            Some(Instant::now() + Duration::from_millis(30)),
            OutputFormat::Json,
            TermStyle::plain(),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(end, WatchEnd::Deadline);
        let end = run_watch(
            &mut Quiet,
            &mut NoProbe,
            &AtomicBool::new(false),
            Some(Instant::now()),
            OutputFormat::Json,
            TermStyle::plain(),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(end, WatchEnd::Deadline);
    }

    /// The bridge thread going away is a failure, not a quiet end.
    #[test]
    fn a_closed_source_is_internal() {
        let mut source = FakeSource::new(Vec::new(), None);
        let error = run_watch(
            &mut source,
            &mut NoProbe,
            &AtomicBool::new(false),
            None,
            OutputFormat::Json,
            TermStyle::plain(),
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(error.error_code(), CliErrorCode::Internal);
        assert_eq!(error.exit_code(), 1);
    }

    fn with_port(vpn_state: VpnState, port: Option<u16>) -> Update {
        let mut state = state(vpn_state, None);
        state.forwarded_port = port.map(|port| ForwardedPortState {
            phase: ForwardedPortPhase::Active,
            port: Some(port),
            renew_at_unix: None,
            expires_at_unix: None,
            failures: 0,
        });
        Update::Snapshot {
            state,
            cause: SnapshotCause::AfterEvent,
        }
    }

    /// SEC-13: one warning per newly assigned port, in every format; a
    /// port lost and assigned again warns again.
    #[test]
    fn a_newly_assigned_port_warns_once_in_every_format() {
        for format in [OutputFormat::Text, OutputFormat::Json, OutputFormat::Yaml] {
            let stop = Arc::new(AtomicBool::new(false));
            let mut source = FakeSource::new(
                vec![
                    with_port(VpnState::Connected, None),
                    with_port(VpnState::Connected, Some(41234)),
                    with_port(VpnState::Connected, Some(41234)),
                    with_port(VpnState::Connected, Some(50000)),
                    with_port(VpnState::Connected, None),
                    with_port(VpnState::Connected, Some(50000)),
                ],
                Some(Arc::clone(&stop)),
            );
            let (mut out, mut err) = (Vec::new(), Vec::new());
            run_watch(
                &mut source,
                &mut NoProbe,
                &stop,
                None,
                format,
                TermStyle::plain(),
                &mut out,
                &mut err,
            )
            .unwrap();
            let err = String::from_utf8(err).unwrap();
            assert_eq!(
                err.matches(crate::port::SEC13_WARNING).count(),
                3,
                "{format:?}: {err}"
            );
            assert!(!String::from_utf8(out).unwrap().contains("warning:"));
        }
    }

    /// Daemon text in a text-mode line cannot carry an escape or a line
    /// break.
    #[test]
    fn text_lines_strip_daemon_controls() {
        let stop = Arc::new(AtomicBool::new(false));
        let mut source = FakeSource::new(
            vec![
                linked(),
                snapshot(VpnState::Connected, Some(1), SnapshotCause::Initial),
                event(
                    2,
                    Event::Notice {
                        level: NoticeLevel::Warning,
                        message: "a\x1b[2Jb\nevent #3 fake".into(),
                    },
                ),
                Update::Unlinked {
                    reason: "eof\x1b]0;t\x07\nlinked".into(),
                    retry_in: Duration::from_millis(1500),
                },
            ],
            Some(Arc::clone(&stop)),
        );
        let mut out = Vec::new();
        run_watch(
            &mut source,
            &mut NoProbe,
            &stop,
            None,
            OutputFormat::Text,
            TermStyle::plain(),
            &mut out,
            &mut Vec::new(),
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains('\x1b') && !text.contains('\x07'), "{text:?}");
        assert_eq!(text.lines().count(), 3, "{text}");
        assert!(text.contains("retrying in 1.5s"), "{text}");
    }

    /// Review finding: a relink that drops before its first snapshot must
    /// not lose the last good link's seq from the next relink gap.
    #[test]
    fn a_failed_relink_keeps_the_last_seen_seq() {
        let (items, _, _) = run_json(vec![
            linked(),
            snapshot(VpnState::Connected, Some(23), SnapshotCause::Initial),
            unlinked(250),
            linked(),
            unlinked(500),
            linked(),
            snapshot(VpnState::Connected, Some(1), SnapshotCause::Initial),
        ]);
        assert_eq!(
            kinds(&items),
            [
                "snapshot", "unlinked", "linked", "unlinked", "linked", "snapshot"
            ]
        );
        let relinked = &items[5];
        assert_eq!(relinked["link"], 3);
        assert_eq!(
            relinked["gap"],
            serde_json::json!({"last_seen_seq": 23, "resumed_at_seq": 1})
        );
    }

    /// Review finding: `--timeout u64::MAX` overflowed `Instant + secs`
    /// and panicked; an unrepresentable deadline is no deadline.
    #[test]
    fn an_unrepresentable_timeout_is_no_deadline() {
        let now = Instant::now();
        assert_eq!(deadline_after(now, None), None);
        assert_eq!(deadline_after(now, Some(u64::MAX)), None);
        assert_eq!(
            deadline_after(now, Some(5)),
            Some(now + Duration::from_secs(5))
        );
    }

    /// A probe that reports the reader gone after a number of asks.
    struct GoneAfter(usize);

    impl ReaderProbe for GoneAfter {
        fn reader_gone(&mut self) -> bool {
            self.0 = self.0.saturating_sub(1);
            self.0 == 0
        }
    }

    /// Review finding: a reader that goes away while the link is quiet
    /// ends the watch (exit 0) without waiting for a write to fail.
    #[test]
    fn a_reader_gone_while_quiet_ends_the_watch() {
        let mut source = FakeSource::new(
            vec![
                linked(),
                snapshot(VpnState::Connected, Some(1), SnapshotCause::Initial),
            ],
            None,
        );
        for _ in 0..3 {
            source.updates.push_back(Next::Idle);
        }
        let mut out = Vec::new();
        let end = run_watch(
            &mut source,
            &mut GoneAfter(2),
            &AtomicBool::new(false),
            None,
            OutputFormat::Json,
            TermStyle::plain(),
            &mut out,
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(end, WatchEnd::ReaderGone);
        assert_eq!(String::from_utf8(out).unwrap().lines().count(), 1);
        assert_eq!(source.updates.len(), 1, "asked only while idle");
    }

    /// The real probe on a real pipe: open while the read end is, gone
    /// once it is closed; a regular file never reads as gone.
    #[test]
    fn the_fd_probe_sees_a_closed_pipe() {
        let (read, write) = nix::unistd::pipe().unwrap();
        assert!(!FdProbe(write.as_fd()).reader_gone());
        drop(read);
        assert!(FdProbe(write.as_fd()).reader_gone());
        let file = a_regular_file();
        assert!(!FdProbe(file.as_fd()).reader_gone());
    }

    fn a_regular_file() -> File {
        let path = std::env::temp_dir().join(format!("veilport-probe-{}", std::process::id()));
        let file = File::create(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        file
    }

    /// A pipe whose reader stays open but never reads, filled to the
    /// brim: the next write to `write` would block. The read end is
    /// returned so the caller keeps it open.
    fn a_full_pipe() -> (std::os::fd::OwnedFd, File) {
        let (read, write) = nix::unistd::pipe().unwrap();
        let write = File::from(write);
        let stop = AtomicBool::new(false);
        let filler = Some(Instant::now() + Duration::from_millis(200));
        let mut guarded = GuardedWriter::new(write.try_clone().unwrap(), &stop, filler);
        let error = guarded
            .write_all(&vec![b'x'; 4 << 20])
            .expect_err("a 4 MiB write cannot fit an unread pipe");
        assert_eq!(error.to_string(), DEADLINE_WHILE_WRITING);
        (read, write)
    }

    fn watch_into(
        file: File,
        stop: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<WatchEnd, CliError> {
        let mut out = io::BufWriter::new(GuardedWriter::new(file, stop, deadline));
        let mut source = FakeSource::new(script(), None);
        let end = run_watch(
            &mut source,
            &mut NoProbe,
            stop,
            deadline,
            OutputFormat::Json,
            TermStyle::plain(),
            &mut out,
            &mut Vec::new(),
        );
        drop(out.into_parts());
        end
    }

    /// Codex review (PR #57): `--timeout` ends a watch whose reader keeps
    /// stdout open but stops reading. The write waits for a writable
    /// pipe in bounded slices instead of blocking until it drains.
    #[test]
    fn the_deadline_ends_a_watch_stuck_on_a_full_pipe() {
        let (_read, write) = a_full_pipe();
        let stop = AtomicBool::new(false);
        let started = Instant::now();
        let end = watch_into(write, &stop, Some(started + Duration::from_millis(300))).unwrap();
        assert_eq!(end, WatchEnd::Deadline);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "ended near the deadline"
        );
    }

    /// Review finding: SIGINT/SIGTERM while stdout is full ends the watch
    /// as stopped (exit 0) instead of blocking until the reader drains.
    #[test]
    fn a_stop_ends_a_watch_stuck_on_a_full_pipe() {
        let (_read, write) = a_full_pipe();
        let stop = Arc::new(AtomicBool::new(false));
        let signal = {
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                stop.store(true, Ordering::Relaxed);
            })
        };
        let started = Instant::now();
        let end = watch_into(write, &stop, None).unwrap();
        signal.join().unwrap();
        assert_eq!(end, WatchEnd::Stopped);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "ended soon after the stop"
        );
    }

    /// A pipe that is being read takes the whole item, in chunks, and a
    /// reader that closed is still `EPIPE` (the watch's ReaderGone).
    #[test]
    fn the_guarded_writer_writes_in_chunks_and_reports_a_closed_reader() {
        let (read, write) = nix::unistd::pipe().unwrap();
        let stop = AtomicBool::new(false);
        let mut guarded = GuardedWriter::new(File::from(write), &stop, None);
        let item = vec![b'y'; WRITE_CHUNK * 3 + 7];
        guarded.write_all(&item).unwrap();
        let mut got = vec![0u8; item.len()];
        io::Read::read_exact(&mut File::from(read), &mut got).unwrap();
        assert_eq!(got, item);
        let error = guarded.write_all(b"after").expect_err("the reader is gone");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn retry_and_gap_texts() {
        assert_eq!(retry_text(250), "250 ms");
        assert_eq!(retry_text(2000), "2s");
        assert_eq!(retry_text(1500), "1.5s");
        assert_eq!(
            gap_text(&WatchGap {
                last_seen_seq: None,
                resumed_at_seq: Some(3)
            }),
            "events missed, resumed at #3"
        );
        assert_eq!(
            gap_text(&WatchGap {
                last_seen_seq: Some(2),
                resumed_at_seq: None
            }),
            "events after #2 missed"
        );
    }
}
