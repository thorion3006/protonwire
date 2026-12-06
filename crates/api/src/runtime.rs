//! The Muon engine runtime (M2 S4): the tokio-backed operating system,
//! executor, and synchronous bridge the adapter drives Muon's async
//! hyper transport through.
//!
//! Muon's client is async over injectable `muon::rt` traits (spike memo
//! "Adapter-facing facts"): the pinned crate ships no runtime. This
//! module is the production runtime half of the two-layer seam decision
//! (spike memo Q3): the ProtonWire traits stay synchronous (the daemon's
//! trust boundary, M1 posture — no async runtime inside the IPC
//! threads), and every adapter call crosses [`EngineBridge`] onto a
//! dedicated engine runtime owned by the adapter, so tokio enters this
//! process exactly once, inside this component, isolated from the IPC
//! threads by the method boundary (the M1 security posture: "ProTUN/
//! Muon will bring tokio into the daemon in M2/M4, isolated from the
//! IPC threads by channels").
//!
//! The socket, dialer, resolver, and spawner are tokio-backed exactly as
//! Muon's own examples integrate the crate; the futures-IO/tokio-IO
//! boundary is bridged by hand below (safe `ReadBuf` plumbing — the
//! lockfile has no `async-compat`, and adopting it would be a new
//! package for two dozen lines).
//!
//! Dependency note (stdlib-first policy): `tokio`, `rand_chacha`, and
//! `getrandom` are declared here directly for M2 exactly as the spike
//! record anticipated ("tokio and reqwest appear transitively; they are
//! declared centrally when M2+ code calls them directly"); every one is
//! already a lockfile package via the pinned engines, so no new package
//! enters the resolution.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Context;
use std::task::Poll;
use std::time::{Duration, Instant};

/// Bridges the synchronous trust boundary onto the engine runtime: runs
/// `future` to completion, blocking the caller.
///
/// The adapter's trait methods are synchronous; every Muon call they
/// make crosses this seam. Injected at construction (the repo's
/// seam-injection idiom) so tests drive a dedicated runtime and the
/// daemon can share its own; the production implementation is
/// [`TokioBridge`].
pub trait EngineBridge: Send + Sync + 'static {
    /// Blocks on `future` until it yields `T`.
    fn block_on<T: Send + 'static>(&self, future: Pin<Box<dyn Future<Output = T> + Send>>) -> T;
}

/// The production bridge: a dedicated multi-thread tokio runtime owned
/// by the adapter. Workers drive the reactor (IO and timers) while the
/// calling IPC thread blocks in [`EngineBridge::block_on`], so blocking
/// never happens on a runtime worker and the daemon's synchronous
/// surface stays synchronous.
#[derive(Debug)]
pub struct TokioBridge {
    runtime: tokio::runtime::Runtime,
}

impl TokioBridge {
    /// Creates the dedicated engine runtime (two workers by default:
    /// enough to drive IO while a request future is polled).
    ///
    /// Deliberately a MULTI-thread runtime: blocking a current-thread
    /// runtime from a foreign (IPC) thread deadlocks Muon's connector —
    /// the kernel-level connect completes but the connect future never
    /// wakes (reproduced with transport tracing by the S6 wire seam).
    /// Workers must be free to drive the reactor while the caller
    /// blocks.
    ///
    /// # Errors
    /// Propagates the tokio runtime-build failure (thread/resource
    /// exhaustion).
    pub fn dedicated() -> std::io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        Ok(Self { runtime })
    }

    /// The runtime handle (spawn onto the engine runtime from async
    /// contexts).
    #[must_use]
    pub fn handle(&self) -> &tokio::runtime::Handle {
        self.runtime.handle()
    }
}

impl EngineBridge for TokioBridge {
    fn block_on<T: Send + 'static>(&self, future: Pin<Box<dyn Future<Output = T> + Send>>) -> T {
        self.runtime.handle().block_on(future)
    }
}

// ---------------------------------------------------------------------------
// futures-IO over a tokio TCP stream
// ---------------------------------------------------------------------------

/// A tokio `TcpStream` as muon's `Socket` (futures `AsyncRead`/
/// `AsyncWrite`). `poll_write`/`poll_flush`/`poll_close` have identical
/// shapes in both traits; `poll_read` is bridged through tokio's
/// `ReadBuf` — entirely safe plumbing, no uninitialized reads escape.
#[derive(Debug)]
pub struct TokioIo(pub tokio::net::TcpStream);

impl muon::rt::AsyncRead for TokioIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        let mut read_buf = tokio::io::ReadBuf::new(buf);
        match <tokio::net::TcpStream as tokio::io::AsyncRead>::poll_read(
            Pin::new(&mut self.get_mut().0),
            cx,
            &mut read_buf,
        ) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl muon::rt::AsyncWrite for TokioIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        <tokio::net::TcpStream as tokio::io::AsyncWrite>::poll_write(
            Pin::new(&mut self.get_mut().0),
            cx,
            buf,
        )
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        <tokio::net::TcpStream as tokio::io::AsyncWrite>::poll_flush(
            Pin::new(&mut self.get_mut().0),
            cx,
        )
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        <tokio::net::TcpStream as tokio::io::AsyncWrite>::poll_shutdown(
            Pin::new(&mut self.get_mut().0),
            cx,
        )
    }
}

// ---------------------------------------------------------------------------
// Time, dialer, resolver, executor, OS, PRNG
// ---------------------------------------------------------------------------

/// Tokio-backed time: real sleeps (`tokio::time`), real monotonic
/// instants (`std::time::Instant`), real wall clock.
///
/// The `Monotonic` marker below is the one scoped `unsafe` exception in
/// this crate's production code (mirroring the test-local exception the
/// S6 wire seam already disclosed): muon 2.6.2's public surface cannot
/// construct a `TimeCapabilities` without the empty marker assertion
/// (`InstantFactory: Monotonic`), every Proton downstream integrator
/// writes this exact impl (pvpnclient `muon.rs:52`, muon's own test
/// util, proton-vpn-rcrl, proton-vpn-local-agent), and the marker is
/// vacuously sound here: the only clock behind it is
/// `std::time::Instant`, which is monotonic by construction and is not
/// a realtime source. No memory unsafety is reachable through an empty
/// marker trait; the assertion it demands is a true statement about
/// `std`.
#[derive(Debug, Clone)]
pub struct TokioTime {
    at_start: Instant,
}

impl Default for TokioTime {
    fn default() -> Self {
        Self {
            at_start: Instant::now(),
        }
    }
}

impl muon::rt::Sleep for TokioTime {
    type Sleep<'a>
        = Pin<Box<dyn Future<Output = ()> + Send + Sync + 'a>>
    where
        Self: 'a;

    fn sleep(&self, duration: core::time::Duration) -> Self::Sleep<'static> {
        Box::pin(tokio::time::sleep(duration))
    }
}

impl muon::rt::InstantFactory for TokioTime {
    type Instant = muon::rt::MuonInstant;

    fn now(&self) -> Self::Instant {
        muon::rt::MuonInstant::from_duration(Instant::now() - self.at_start)
    }
}

// SAFETY: see the struct documentation — the clock source is
// std::time::Instant, monotonic by construction, never a realtime clock.
#[allow(unsafe_code)]
unsafe impl muon::rt::Monotonic for TokioTime {}

impl muon::rt::SystemTimeFactory for TokioTime {
    type SystemTime = muon::rt::MuonSystemTime;

    fn now(&self) -> Self::SystemTime {
        use muon::rt::SinceUnixEpoch as _;
        // Pre-epoch clock (dead RTC, rust Low S4 round): zero (the
        // Unix epoch) rather than panicking inside the transport —
        // expiry arithmetic degrades, the daemon does not take a
        // panic path over a wrong wall clock.
        muon::rt::MuonSystemTime::since_unix_epoch(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default(),
        )
    }
}

// ---------------------------------------------------------------------------
// The bypass route for the daemon's own API traffic
// ---------------------------------------------------------------------------

/// The daemon's bypass mark for the API transport's sockets (`0`: no
/// mark — tests, tools, and a daemon whose net context has not started).
///
/// While a connection is up the full-tunnel rule sends every unmarked
/// socket into the TUN. The daemon's own API traffic (the account
/// session's fork for the engine, catalog and entitlement reads) must
/// work even when the tunnel does not — connecting, or the LocalAgent
/// session dead — so the dialer marks each socket with the same
/// collision-checked mark ProTUN's outer sockets carry: the policy rule
/// one above the tunnel band (`route_drift::BYPASS_RULE_PRIORITY`)
/// looks marked packets up in the main table, and the kill switch's
/// `meta mark` permit lets them out.
///
/// A shared cell, not a value: the API adapter is built by the session
/// engine and the mark is allocated by the net context, in either
/// order; the dialer reads it at each connect. Clones share the cell.
#[derive(Debug, Clone, Default)]
pub struct BypassMark(Arc<AtomicU32>);

impl BypassMark {
    /// An unset cell (sockets stay unmarked until [`BypassMark::set`]).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the mark every later connect applies (`0` clears it).
    pub fn set(&self, mark: u32) {
        self.0.store(mark, Ordering::SeqCst);
    }

    /// The mark the next connect applies (`0`: none).
    #[must_use]
    pub fn get(&self) -> u32 {
        self.0.load(Ordering::SeqCst)
    }
}

/// Opens a TCP socket for `addr`, marks it with `mark` (when nonzero)
/// BEFORE `connect(2)` — the SYN already carries the mark — and
/// connects. A mark the kernel refuses fails the connect: an unmarked
/// socket would silently take the tunnel's route instead.
///
/// # Errors
/// Socket creation, `SO_MARK` (EPERM without `CAP_NET_ADMIN`), or the
/// connect itself.
pub async fn connect_marked(addr: SocketAddr, mark: u32) -> std::io::Result<tokio::net::TcpStream> {
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    if mark != 0 {
        nix::sys::socket::setsockopt(&socket, nix::sys::socket::sockopt::Mark, &mark)
            .map_err(std::io::Error::from)?;
    }
    socket.connect(addr).await
}

/// The tokio TCP dialer: every socket carries the [`BypassMark`] when
/// one is set.
#[derive(Debug, Clone, Default)]
pub struct TokioDialer {
    bypass: BypassMark,
}

impl TokioDialer {
    /// A dialer marking its sockets from `bypass`.
    #[must_use]
    pub fn new(bypass: BypassMark) -> Self {
        Self { bypass }
    }
}

impl muon::rt::TcpConnect for TokioDialer {
    type Err = std::io::Error;
    type Socket = TokioIo;

    async fn tcp_connect(&self, addr: SocketAddr) -> std::io::Result<Self::Socket> {
        Ok(TokioIo(connect_marked(addr, self.bypass.get()).await?))
    }
}

/// How long a live lookup may run before the resolver answers from its
/// last known addresses — under Muon's own 3 s DNS budget, so the
/// fallback still lands inside it.
pub const LIVE_LOOKUP_BUDGET: Duration = Duration::from_secs(2);

/// The system resolver (getaddrinfo, on the runtime's blocking pool)
/// with a LAST-KNOWN-GOOD fallback.
///
/// While a connection is up the host resolves through the tunnel
/// (Proton's `10.2.0.1`, or custom servers routed through the VPN): a
/// marked socket can leave through the bypass, a lookup cannot, so a
/// dead tunnel would fail every API call at DNS. Each successful lookup
/// is remembered per host; one that fails, comes back empty, or
/// outlives [`LIVE_LOOKUP_BUDGET`] is answered from that host's last
/// known addresses (the live error when there are none). No query is
/// ever sent around the tunnel — no DNS leak (FR-49B).
///
/// With a file ([`TokioResolver::persisted`]) the answers outlive the
/// process: a daemon restarted while the tunnel is dead still reaches
/// the API. The file holds host names and addresses only — nothing
/// secret.
#[derive(Debug, Clone, Default)]
pub struct TokioResolver {
    last_known: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
    file: Option<Arc<PathBuf>>,
}

impl TokioResolver {
    /// A resolver remembering its answers in `path`, starting from what
    /// the file already holds. A missing or unreadable file starts
    /// empty (the file is a cache: losing it costs one live lookup).
    #[must_use]
    pub fn persisted(path: PathBuf) -> Self {
        let last_known = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|error| {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "the last known API addresses do not parse; starting empty"
                );
                HashMap::new()
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(error) => {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "the last known API addresses are unreadable; starting empty"
                );
                HashMap::new()
            }
        };
        Self {
            last_known: Arc::new(Mutex::new(last_known)),
            file: Some(Arc::new(path)),
        }
    }

    /// Resolves `host` through `lookup` (the live resolver), falling
    /// back to the last known addresses — the seam the tests drive.
    async fn resolve_with<F, Fut>(
        &self,
        host: &str,
        budget: Duration,
        lookup: F,
    ) -> std::io::Result<Vec<IpAddr>>
    where
        F: FnOnce(String) -> Fut,
        Fut: Future<Output = std::io::Result<Vec<IpAddr>>>,
    {
        let live = tokio::time::timeout(budget, lookup(host.to_owned()))
            .await
            .unwrap_or_else(|_| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "the live lookup outlived its budget",
                ))
            });
        let mut last_known = self.last_known.lock().expect("resolver cache lock");
        match live {
            Ok(addrs) if !addrs.is_empty() => {
                let changed = last_known.get(host) != Some(&addrs);
                last_known.insert(host.to_owned(), addrs.clone());
                if changed {
                    // Written under the lock: saves never interleave.
                    self.save(&last_known);
                }
                Ok(addrs)
            }
            outcome => match last_known.get(host) {
                Some(addrs) => {
                    tracing::info!(
                        host,
                        "the live lookup failed; using the host's last known addresses"
                    );
                    Ok(addrs.clone())
                }
                None => outcome,
            },
        }
    }

    /// Replaces the file atomically (a sibling temporary, then
    /// `rename(2)`), owner-only. A failed save costs only persistence.
    fn save(&self, last_known: &HashMap<String, Vec<IpAddr>>) {
        let Some(path) = self.file.as_deref() else {
            return;
        };
        if let Err(error) = write_atomically(path, last_known) {
            tracing::warn!(
                path = %path.display(),
                %error,
                "could not save the last known API addresses"
            );
        }
    }
}

fn write_atomically(path: &Path, last_known: &HashMap<String, Vec<IpAddr>>) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let bytes = serde_json::to_vec(last_known).map_err(std::io::Error::other)?;
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    std::fs::rename(&temporary, path)
}

/// The live lookup: getaddrinfo on the blocking pool.
async fn system_lookup(host: String) -> std::io::Result<Vec<IpAddr>> {
    let host = format!("{host}:0");
    tokio::task::spawn_blocking(move || {
        use std::net::ToSocketAddrs as _;
        host.to_socket_addrs()
            .map(|addrs| addrs.map(|addr| addr.ip()).collect())
    })
    .await
    .map_err(std::io::Error::other)?
}

impl muon::rt::Resolve for TokioResolver {
    type Err = std::io::Error;

    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, Self::Err> {
        self.resolve_with(host, LIVE_LOOKUP_BUDGET, system_lookup)
            .await
    }
}

/// The tokio-backed operating system Muon's hyper builder requires.
/// `Default` dials unmarked; the daemon builds it with
/// [`TokioOs::with_bypass`].
#[derive(Debug, Clone, Default)]
pub struct TokioOs {
    time: TokioTime,
    dialer: TokioDialer,
    resolver: TokioResolver,
}

impl TokioOs {
    /// An operating system whose dialer marks every socket from
    /// `bypass` (see [`BypassMark`]).
    #[must_use]
    pub fn with_bypass(bypass: BypassMark) -> Self {
        Self {
            dialer: TokioDialer::new(bypass),
            ..Self::default()
        }
    }

    /// This operating system resolving through `resolver` (the daemon's
    /// is [`TokioResolver::persisted`]).
    #[must_use]
    pub fn with_resolver(self, resolver: TokioResolver) -> Self {
        Self { resolver, ..self }
    }
}

impl muon::rt::OperatingSystem for TokioOs {
    type Time = TokioTime;
    type TcpConnector = TokioDialer;
    type Resolver = TokioResolver;

    fn get_time_capabilities(&self) -> &Self::Time {
        &self.time
    }

    fn get_tcp_connector(&self) -> &Self::TcpConnector {
        &self.dialer
    }

    fn get_resolver(&self) -> &Self::Resolver {
        &self.resolver
    }
}

/// Spawns Muon's background tasks onto the engine runtime.
#[derive(Debug, Clone)]
pub struct TokioSpawner;

impl muon::rt::Spawn for TokioSpawner {
    fn spawn_obj(
        &self,
        future: muon::rt::FutureObj<'static, ()>,
    ) -> Result<(), muon::rt::SpawnError> {
        tokio::spawn(future);
        Ok(())
    }
}

/// The transport PRNG seed source: the OS CSPRNG (`getrandom` — already
/// a lockfile transitive and the plan's chosen promotion for M2 RNG
/// needs), seeding muon 3's rand (the proton-os-interface re-export of
/// rand 0.10's core traits — 0.3.10 on the current protun v4.0.1
/// train, first adopted at 0.3.5 in the v3 train's adapter
/// migration; the old rand_chacha 0.3's ChaCha20Rng implements the
/// pre-0.10 traits and does not satisfy muon 3's CryptoRng bound).
///
/// # Errors
/// Propagates the OS entropy failure.
pub fn os_prng() -> std::io::Result<rand::rngs::StdRng> {
    use muon::rand::SeedableRng;
    let mut seed = <rand::rngs::StdRng as SeedableRng>::Seed::default();
    getrandom::fill(&mut seed)?;
    Ok(rand::rngs::StdRng::from_seed(seed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("test runtime")
    }

    const BUDGET: Duration = Duration::from_millis(50);

    fn addr(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
    }

    #[test]
    fn the_bypass_mark_is_one_shared_cell() {
        let cell = BypassMark::new();
        let dialer = TokioDialer::new(cell.clone());
        assert_eq!(dialer.bypass.get(), 0, "unset: sockets stay unmarked");
        cell.set(0x0012_3456);
        assert_eq!(
            dialer.bypass.get(),
            0x0012_3456,
            "a mark set after the dialer was built still reaches it"
        );
        assert_eq!(TokioOs::default().dialer.bypass.get(), 0);
        assert_eq!(TokioOs::with_bypass(cell).dialer.bypass.get(), 0x0012_3456);
    }

    #[test]
    fn a_failed_lookup_answers_from_the_last_known_addresses() {
        let resolver = TokioResolver::default();
        runtime().block_on(async {
            let live = resolver
                .resolve_with("vpn-api.example", BUDGET, |_| async { Ok(vec![addr(1)]) })
                .await
                .expect("the live lookup answers");
            assert_eq!(live, vec![addr(1)]);
            let fallback = resolver
                .resolve_with("vpn-api.example", BUDGET, |_| async {
                    Err(std::io::Error::other(
                        "the tunnel's resolver is unreachable",
                    ))
                })
                .await
                .expect("the last known addresses answer");
            assert_eq!(fallback, vec![addr(1)]);
        });
    }

    #[test]
    fn a_slow_or_empty_lookup_answers_from_the_last_known_addresses() {
        let resolver = TokioResolver::default();
        runtime().block_on(async {
            resolver
                .resolve_with("vpn-api.example", BUDGET, |_| async { Ok(vec![addr(1)]) })
                .await
                .expect("seeded");
            let slow = resolver
                .resolve_with("vpn-api.example", BUDGET, |_| std::future::pending())
                .await
                .expect("a lookup past its budget falls back");
            assert_eq!(slow, vec![addr(1)]);
            let empty = resolver
                .resolve_with("vpn-api.example", BUDGET, |_| async { Ok(Vec::new()) })
                .await
                .expect("an empty answer falls back");
            assert_eq!(empty, vec![addr(1)]);
        });
    }

    #[test]
    fn a_fresh_answer_replaces_the_last_known_one() {
        let resolver = TokioResolver::default();
        runtime().block_on(async {
            for last in [1, 2] {
                resolver
                    .resolve_with("vpn-api.example", BUDGET, move |_| async move {
                        Ok(vec![addr(last)])
                    })
                    .await
                    .expect("live");
            }
            let fallback = resolver
                .resolve_with("vpn-api.example", BUDGET, |_| async {
                    Err(std::io::Error::other("down"))
                })
                .await
                .expect("fallback");
            assert_eq!(fallback, vec![addr(2)], "the newest answer is remembered");
        });
    }

    #[test]
    fn without_a_last_known_answer_the_live_error_stands() {
        let resolver = TokioResolver::default();
        runtime().block_on(async {
            resolver
                .resolve_with("other.example", BUDGET, |_| async { Ok(vec![addr(9)]) })
                .await
                .expect("another host's answer");
            let error = resolver
                .resolve_with("vpn-api.example", BUDGET, |_| async {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "nxdomain",
                    ))
                })
                .await
                .expect_err("no fallback for a host never resolved");
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
            let timeout = resolver
                .resolve_with("vpn-api.example", BUDGET, |_| std::future::pending())
                .await
                .expect_err("a timeout with no fallback is an error");
            assert_eq!(timeout.kind(), std::io::ErrorKind::TimedOut);
        });
    }

    /// A private scratch directory (no tempfile dev-dependency).
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "protonwire-api-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    /// The restart case: a resolver over the same file answers from what
    /// the previous process learned, even when its first live lookup fails.
    #[test]
    fn the_last_known_addresses_outlive_the_process() {
        let dir = scratch("persist");
        let path = dir.join("api-addresses.json");
        runtime().block_on(async {
            TokioResolver::persisted(path.clone())
                .resolve_with("vpn-api.example", BUDGET, |_| async {
                    Ok(vec![addr(1), addr(2)])
                })
                .await
                .expect("live");
        });
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path)
                .expect("saved")
                .permissions()
                .mode()
                & 0o777,
            0o600,
            "owner-only"
        );
        let restarted = TokioResolver::persisted(path.clone());
        let answer = runtime().block_on(async {
            restarted
                .resolve_with("vpn-api.example", BUDGET, |_| std::future::pending())
                .await
                .expect("the previous process's answer")
        });
        assert_eq!(answer, vec![addr(1), addr(2)]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A damaged or missing file is only a cold cache: the resolver
    /// starts empty and the live lookup decides.
    #[test]
    fn a_damaged_or_missing_file_starts_empty() {
        let dir = scratch("damaged");
        let damaged = dir.join("damaged.json");
        std::fs::write(&damaged, b"{not json").expect("seed");
        for path in [damaged, dir.join("missing.json")] {
            let resolver = TokioResolver::persisted(path);
            let error = runtime().block_on(async {
                resolver
                    .resolve_with("vpn-api.example", BUDGET, |_| async {
                        Err(std::io::Error::new(
                            std::io::ErrorKind::NotFound,
                            "nxdomain",
                        ))
                    })
                    .await
                    .expect_err("nothing remembered")
            });
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An unchanged answer does not rewrite the file.
    #[test]
    fn an_unchanged_answer_is_not_rewritten() {
        let dir = scratch("unchanged");
        let path = dir.join("api-addresses.json");
        let resolver = TokioResolver::persisted(path.clone());
        runtime().block_on(async {
            resolver
                .resolve_with("vpn-api.example", BUDGET, |_| async { Ok(vec![addr(1)]) })
                .await
                .expect("live");
        });
        std::fs::remove_file(&path).expect("saved once");
        runtime().block_on(async {
            resolver
                .resolve_with("vpn-api.example", BUDGET, |_| async { Ok(vec![addr(1)]) })
                .await
                .expect("live");
        });
        assert!(!path.exists(), "the same answer is not saved again");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Mark 0 dials exactly as before: no `SO_MARK` call, no privilege.
    #[test]
    fn an_unset_mark_dials_unmarked() {
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("listener");
            let stream = connect_marked(listener.local_addr().expect("addr"), 0)
                .await
                .expect("an unmarked connect needs no privilege");
            let mark = nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::Mark)
                .expect("read the mark back");
            assert_eq!(mark, 0);
        });
    }

    /// A set mark is on the socket before it connects — or, without
    /// `CAP_NET_ADMIN`, the connect fails rather than dialing unmarked
    /// (an unmarked socket would take the tunnel's route).
    #[test]
    fn a_set_mark_is_applied_or_the_connect_fails() {
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("listener");
            match connect_marked(listener.local_addr().expect("addr"), 0x0012_3456).await {
                Ok(stream) => {
                    let mark =
                        nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::Mark)
                            .expect("read the mark back");
                    assert_eq!(mark, 0x0012_3456);
                }
                Err(error) => assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::PermissionDenied,
                    "only a missing privilege may refuse the mark: {error}"
                ),
            }
        });
    }
}
