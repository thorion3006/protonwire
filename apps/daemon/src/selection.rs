//! The U6 selection engine (M3 PR-4): the daemon-side composition
//! every `select` request runs through (FR-23T end to end).
//!
//! What this module composes, in order:
//!
//! 1. **The cached catalog, strictly loaded** (S6/FR-23R): the S7
//!    scheduler is the only writer; selection READS the cache through
//!    the same strict walk and never fetches. No cached catalog is a
//!    typed refusal telling the caller to refresh — never a fabricated
//!    empty selection.
//! 2. **FR-23Q's physical-country sources**: explicit request →
//!    explicit config (`connection_groups.physical_country`) → the
//!    cached Muon user location (READ from the S10 cache; this module
//!    never performs a location fetch). A cache that fails its strict
//!    load is treated as ABSENT — for a country-excluding group that
//!    means the `physical-country-required` refusal, which is the
//!    fail-closed outcome (never a guess); the failure is warned.
//! 3. **The S8 entitlement + PF capability composition**
//!    (FR-23H/FR-87): the entitlement adapter arrives through a
//!    provider cell (the login family's idiom — the session lane
//!    installs it). An empty cell leaves the entitlement seam
//!    uncomposed, and a port-forwarding constraint then refuses with
//!    the core's typed composition error. Under an installed adapter
//!    the entitlement fact derives from the plan tier (paid ⇒
//!    entitled; the wire model carries no PF allowance field, so the
//!    composition rides the same recorded paid-plan classification the
//!    p2p/secure-core/tor allowances use), and the per-server
//!    CAPABILITY source is the catalog's P2P feature bit (M6 3b:
//!    Proton serves NAT-PMP on its P2P servers), so a PF request
//!    under entitlement keeps only P2P candidates and an unsatisfiable
//!    one refuses with the structured FR-22 report. The SAME snapshot's
//!    recorded allowances (p2p/secure-core/tor = `Some(plan is
//!    paid)`) gate the REQUEST: a request naming a capability the
//!    plan lacks — by target, `--require`/`--prefer`, or an EXACT
//!    server name classified from the catalog — refuses typed before
//!    the core runs (the fourth member of the request-gate family:
//!    gateway, paid-location, PF; the tier stage stays the candidate
//!    filter). The same composition is GENERATION-bound to its
//!    adapter (round 10): a replaced account's in-flight fetch or
//!    cached snapshot never serves the new one, and an
//!    authoritative-unusable response (NoAccess/Waitlisted, absent
//!    MaxTier) withdraws the cache while a transport failure keeps
//!    the last-known-good.
//! 4. **The bounded on-demand prober** (U5's executor seam): for a
//!    latency-dependent ranking the engine derives the shortlist from
//!    the hard-filtered candidates in official order (Proton score,
//!    load, id — allowed signals only), plans one bounded run, and
//!    RESERVES every planned probe under the state lock BEFORE
//!    executing it (advancing `last_attempt_ms` — the hammering
//!    guard's contract, and the atomicity that keeps concurrent
//!    rounds from double-probing an endpoint); the write-back after
//!    the round records only observations. The whole round runs under
//!    a total wall-clock deadline (`round_deadline_ms`) beneath the
//!    10 s IPC request deadline. ICMP is honored as a config VALUE but
//!    its raw-socket executor is deliberately not wired: CAP_NET_RAW
//!    is never assumed, so the icmp arm observes nothing and a latency
//!    ranking over it fails closed (the typed data refusal), never a
//!    fabricated RTT.
//! 5. **The pure core** ([`veilport_core::selection::select`] over
//!    the registry-resolved or direct request): the daemon maps the
//!    wire request onto the core vocabulary, supplies OS entropy for
//!    the random policy — PAID plans only (FR-23G: non-paid or
//!    uncomposed random is BACKEND-authorized and refuses typed
//!    until the session lane's backend path lands) — and maps every
//!    typed refusal onto the RPC taxonomy — the FR-22 elimination
//!    report rides `details` on the no-eligible-server family so
//!    clients can render which constraint eliminated what.
//!
//! The FR-23E composition boundary: selection composes ONLY
//! selection-plane modifiers. The connection-plane family (`--netshield`,
//! `--nat`, `--lan-access`, the tunnel's protocol resolution, the
//! port-forwarding REQUEST) is the M4 tunnel's, and the
//! requested-versus-applied difference for it lands on the connection
//! transition — never from this query.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::net::TcpStream;
use std::ops::Deref;
use std::path::Path;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::RwLock;

use std::time::Duration;
use std::time::Instant;

use veilport_api::entitlements::EntitlementsApi;

use veilport_api::entitlements::EntitlementsError;
use veilport_api::entitlements::PlanTier;
use veilport_api::entitlements::VpnAccess;
use veilport_api::entitlements::VpnEntitlements;
use veilport_core::groups::GroupTarget;
use veilport_core::groups::PhysicalCountrySources;
use veilport_core::groups::PolicyProvenance;
use veilport_core::groups::resolve_group;
use veilport_core::probe::EndpointState;
use veilport_core::probe::ProbeBudget;
use veilport_core::probe::ProbeDecision;
use veilport_core::probe::ProbeExecutor;
use veilport_core::probe::plan_run;
use veilport_core::probe::run_planned;
use veilport_core::selection::Constraints;
use veilport_core::selection::FeatureConstraint;
use veilport_core::selection::ProtocolConstraint;
use veilport_core::selection::RankingPolicy;
use veilport_core::selection::SelectionContext;
use veilport_core::selection::SelectionError;
use veilport_core::selection::SelectionRequest;
use veilport_core::selection::Target;
use veilport_core::selection::WeightedSignals;
use veilport_frontend_api::ConnectTarget;
use veilport_frontend_api::GroupAvailability;
use veilport_frontend_api::GroupDetails;
use veilport_frontend_api::GroupProvenance;
use veilport_frontend_api::GroupSummary;
use veilport_frontend_api::GroupsCatalog;
use veilport_frontend_api::HardFiltersReport;
use veilport_frontend_api::PhysicalCountrySource;
use veilport_frontend_api::PhysicalCountryValue;
use veilport_frontend_api::ResolvedSelector;
use veilport_frontend_api::RpcError;
use veilport_frontend_api::RpcErrorCode;
use veilport_frontend_api::SelectedServer;
use veilport_frontend_api::SelectionCatalogProvenance;
use veilport_frontend_api::SelectionFeature;
use veilport_frontend_api::SelectionModifiers;
use veilport_frontend_api::SelectionProtocol;
use veilport_frontend_api::SelectionResult;
use veilport_frontend_api::SpecialClass;
use veilport_frontend_api::StageReport;
use veilport_frontend_api::WeightedBreakdownWire;
use veilport_frontend_api::WinnerSignals;
use veilport_protocol::params::TunnelParams;
use veilport_store::catalog::CachedCatalog;
use veilport_store::catalog::CatalogCache;
use veilport_store::catalog::CatalogCacheError;
use veilport_store::catalog::CatalogDocument;
use veilport_store::config::ProbeTransport;
use veilport_store::config::SystemConfig;
use veilport_store::location::CachedLocation;
use veilport_store::location::LocationCache;
use veilport_store::location::LocationCacheError;

/// The entitlement-adapter provider cell (the login family's twin of
/// `services::CatalogService`): the session lane INSTALLS the live
/// `&dyn EntitlementsApi` once the engine wiring lands. An empty cell
/// leaves the PF entitlement seam uncomposed — the pure core's typed
/// refusal, never a guessed entitlement.
///
/// The fetch is SINGLE-FLIGHT (Codex PR#9 round 4, P1): at most one
/// detached worker exists at a time — concurrent callers share that
/// worker's result channel, so repeated or concurrent requests cannot
/// accumulate unbounded threads and upstream calls.
#[derive(Default)]
pub struct EntitlementProvider {
    inner: RwLock<Option<Arc<dyn EntitlementsApi>>>,
    /// Serializes adapter REPLACEMENT against the composition path's
    /// check-then-write pairs (Codex PR#9 round 11, P1): install()
    /// holds it across the WHOLE transition (adapter + generation +
    /// slot + cache — previously the adapter published before the
    /// generation bumped, a window where a request saw the new
    /// session under the old generation and consumed a completed
    /// old-account slot through the post-wait check); the
    /// composition's post-wait re-check + snapshot write hold it too
    /// (a replacement landing between the check and the write could
    /// repopulate the just-cleared cache with the old account's
    /// result). A replacement either lands entirely BEFORE the check
    /// (the stamp mismatches — the outcome refuses fail-closed) or
    /// entirely AFTER (the write belongs to the session that was
    /// current when the check passed).
    ///
    /// Lock discipline (the gate review's correction): there is NO
    /// global order over inner/in_flight/cached — the invariant is
    /// that install()'s guards over them are STATEMENT-scoped (never
    /// nested inside one another, always inside `transition`), while
    /// `single_flight_slot` nests in_flight → inner WITHOUT holding
    /// `transition` (its torn reads are safe: a worker spawned under
    /// an older stamp refuses at the post-wait re-check). Future code
    /// must not nest inner → in_flight while holding `transition`
    /// (it would cycle with the slot path).
    transition: Mutex<()>,
    /// The adapter GENERATION (Codex PR#9 round 10, P1): bumped on
    /// every install — a slot stamped with an older generation
    /// belongs to a PREVIOUS account and never serves a joiner under
    /// the current one (the cross-account leak: the old account's
    /// MaxTier/IsBusiness selecting paid-tier or gateways for the
    /// new one).
    generation: std::sync::atomic::AtomicU64,
    /// The in-flight fetch's broadcast slot (the single-flight seam):
    /// ONE worker, EVERY waiter observes the SAME outcome (Codex
    /// PR#9 round 5, P1 — mpsc is single-consumer; the first waiter
    /// consumed the only result and the rest read Disconnected).
    in_flight: Mutex<Option<EntitlementFetchSlot>>,
    /// The last successfully composed snapshot and when it landed (the
    /// network-free listing's tier source — never initiating traffic;
    /// the S2 reuse window's age).
    cached: Mutex<Option<(VpnEntitlements, Instant)>>,
    /// When the last upstream fetch STARTED (M6 S2, the fetch floor):
    /// at most one fetch per [`ENTITLEMENT_MIN_REFRESH`] whatever the
    /// request pattern — the sequential-fetch rate-abuse item. Reset by
    /// every adapter transition (a new account fetches at once).
    last_attempt: Mutex<Option<Instant>>,
    /// A forward offset on the monotonic clock the reuse window and
    /// the floor read (always zero outside the interval tests).
    skew: Mutex<Duration>,
}

/// The entitlement freshness window and fetch floor (M6 session lane
/// S2, closing the sequential-fetch rate-abuse item): a snapshot younger
/// than this serves every request without an upstream read, and no
/// upstream read starts within this long of the previous one. The probe
/// table's 60 s hammering guard is the in-repo precedent.
pub const ENTITLEMENT_MIN_REFRESH: Duration = Duration::from_secs(60);

/// The single-flight slot: the worker stores the result ONCE; every
/// waiter takes a clone of the SAME outcome (broadcast semantics over
/// a Mutex+Condvar pair). The error arm carries the structured
/// RpcError (Clone) so variants survive the broadcast. The generation
/// stamp binds the slot to the adapter it fetches FOR (round 10).
type EntitlementFetchSlot = Arc<EntitlementFetchShared>;

/// What [`EntitlementProvider::single_flight_slot`] hands a request: a
/// fetch to wait on, or a snapshot that landed while it queued.
enum SlotOrSnapshot {
    Slot(EntitlementFetchSlot),
    Snapshot(VpnEntitlements),
}

struct EntitlementFetchShared {
    /// The adapter generation this slot's worker fetches under.
    generation: u64,
    result: Mutex<Option<Result<VpnEntitlements, RpcError>>>,
    done: std::sync::Condvar,
}

impl EntitlementProvider {
    /// Installs (or replaces) the entitlements adapter. REPLACEMENT
    /// invalidates everything the previous account composed (round
    /// 10, P1): the in-flight slot is dropped (a joiner under the
    /// new account would otherwise consume the old account's
    /// entitlements — the parked-slot leak), and the cached snapshot
    /// is dropped with it (the listing must not keep reporting the
    /// old account's paid availability). The generation bump is the
    /// load-bearing part: any slot still parked under an older stamp
    /// is orphaned even if a racing install interleaves. The WHOLE
    /// transition is ONE serialized step (round 11, P1 — under the
    /// transition lock; see the `transition` field's discipline
    /// note): no observer can see the new
    /// adapter under the old generation, or the old generation under
    /// the new adapter, mid-swap.
    pub fn install(&self, api: Arc<dyn EntitlementsApi>) {
        self.transition_to(Some(api));
    }

    /// Clears the adapter (M6 S2: logout): the same serialized
    /// transition as [`Self::install`] — the generation bump orphans
    /// any in-flight worker, so no outcome fetched for the logged-out
    /// account can serve or repopulate anything afterwards.
    pub fn clear(&self) {
        self.transition_to(None);
    }

    fn transition_to(&self, api: Option<Arc<dyn EntitlementsApi>>) {
        let _guard = self.transition.lock().expect("entitlement transition lock");
        *self.inner.write().expect("entitlement provider lock") = api;
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.in_flight.lock().expect("in-flight slot lock") = None;
        *self.cached.lock().expect("entitlement cache lock") = None;
        *self.last_attempt.lock().expect("fetch floor lock") = None;
    }

    /// Advances the provider clock (tests: the reuse window and the
    /// floor).
    #[cfg(test)]
    pub(crate) fn advance_clock(&self, by: Duration) {
        *self.skew.lock().expect("clock skew lock") += by;
    }

    fn now(&self) -> Instant {
        Instant::now() + *self.skew.lock().expect("clock skew lock")
    }

    /// The current adapter, if the session lane has installed one.
    pub fn current(&self) -> Option<Arc<dyn EntitlementsApi>> {
        self.inner
            .read()
            .expect("entitlement provider lock")
            .clone()
    }

    /// SINGLE-FLIGHT bounded fetch (Codex PR#9 rounds 4+5, P1): the
    /// first caller spawns ONE detached worker and parks the BROADCAST
    /// slot; concurrent callers take a clone of that slot and every
    /// waiter observes the SAME outcome — the worker stores the
    /// result once and signals the condvar; each waiter clones it.
    /// At most one worker (and one upstream fetch) exists per instant.
    ///
    /// A cached snapshot the request may reuse (see
    /// [`SelectionEngine::entitlement_composition`]'s gating) is
    /// rechecked HERE, under the transition lock, before the floor
    /// (PR #43 review, P2): a concurrent selection that missed the
    /// cache before a sibling's fetch published its snapshot reuses
    /// that snapshot instead of refusing RateLimited. The composition
    /// publishes the snapshot and clears the completed slot under the
    /// same lock, so this check sees one or the other, never neither.
    fn single_flight_slot(&self, gated: bool) -> Result<SlotOrSnapshot, RpcError> {
        // The generation, the adapter, and the slot are captured
        // under the TRANSITION lock (round 18, P2 — completing the
        // r10/r11 discipline): pre-fix the generation load preceded
        // any lock shared with install(), so an install completing
        // in between spawned a worker holding an OLD stamp over the
        // NEW adapter — the post-wait re-check refused its outcome
        // fail-closed, but the stale-stamped slot then made the NEXT
        // request spawn a second worker on the same adapter,
        // defeating the one-worker bound. Lock order transition →
        // in_flight, the same order install() takes — no cycle.
        let _transition = self.transition.lock().expect("entitlement transition lock");
        let current_generation = self.current_generation();
        if let Some((snapshot, age)) = self.cached_with_age()
            && (!gated || age < ENTITLEMENT_MIN_REFRESH)
        {
            return Ok(SlotOrSnapshot::Snapshot(snapshot));
        }
        let mut slot = self.in_flight.lock().expect("in-flight slot lock");
        // A slot stamped for a PREVIOUS adapter generation never
        // serves this account (round 10, P1) — fall through and
        // replace it with a fresh worker under the current stamp.
        if let Some(existing) = slot.as_ref()
            && existing.generation == current_generation
        {
            return Ok(SlotOrSnapshot::Slot(Arc::clone(existing)));
        }
        let Some(adapter) = self.current() else {
            return Err(RpcError::new(
                RpcErrorCode::Internal,
                "single-flight slot requested with no adapter installed",
            ));
        };
        // THE FETCH FLOOR (M6 S2): a NEW upstream read never starts
        // within ENTITLEMENT_MIN_REFRESH of the previous one — joining
        // an in-flight worker (above) is always allowed. Statement-
        // scoped lock under `transition` (the field discipline note).
        let now = self.now();
        {
            let mut last = self.last_attempt.lock().expect("fetch floor lock");
            if let Some(started) = *last {
                let since = now.saturating_duration_since(started);
                if since < ENTITLEMENT_MIN_REFRESH {
                    let wait = ENTITLEMENT_MIN_REFRESH - since;
                    return Err(RpcError::new(
                        RpcErrorCode::RateLimited,
                        format!(
                            "the account entitlements were read {} s ago and the read did not \
                             leave a usable snapshot; the next read is allowed in {} s",
                            since.as_secs(),
                            wait.as_secs().max(1)
                        ),
                    ));
                }
            }
            *last = Some(now);
        }
        let shared: EntitlementFetchSlot = Arc::new(EntitlementFetchShared {
            generation: current_generation,
            result: Mutex::new(None),
            done: std::sync::Condvar::new(),
        });
        let worker_shared = Arc::clone(&shared);
        std::thread::spawn(move || {
            // The structured error mapping happens ONCE in the worker
            // (Codex PR#9 round 6, P2): RpcError is Clone, so every
            // waiter receives the VARIANT-preserving outcome — Transport
            // → NetworkUnavailable, Api/Malformed → Internal — never the
            // everything-is-a-network-outage flattening the String arm
            // caused.
            let outcome = adapter.fetch().map_err(|error| match error {
                EntitlementsError::Transport(detail) => RpcError::new(
                    RpcErrorCode::NetworkUnavailable,
                    format!("entitlements read failed: {detail}"),
                ),
                other => RpcError::new(
                    RpcErrorCode::Internal,
                    format!("entitlements read failed: {other}"),
                ),
            });
            let mut result = worker_shared.result.lock().expect("fetch result lock");
            *result = Some(outcome);
            worker_shared.done.notify_all();
        });
        *slot = Some(Arc::clone(&shared));
        Ok(SlotOrSnapshot::Slot(shared))
    }

    /// Waits on the broadcast slot for the outcome, budget-bounded:
    /// `Ok(Some(outcome))` when the worker finished inside the
    /// budget (the SAME clone for every waiter — broadcast);
    /// `Ok(None)` on the budget timeout (the worker may still land
    /// for the next waiter).
    fn wait_for_outcome(
        &self,
        slot: &EntitlementFetchSlot,
        budget: Duration,
    ) -> Option<Result<VpnEntitlements, RpcError>> {
        let guard = slot.result.lock().expect("fetch result lock");
        if guard.is_some() {
            return guard.deref().clone();
        }
        let (result, _timeout) = slot
            .done
            .wait_timeout_while(guard, budget, |r| r.is_none())
            .expect("fetch condvar");
        result.deref().clone()
    }

    /// Clears the single-flight slot when no waiter still holds it is
    /// determinable cheaply — the next request starts a fresh worker
    /// once the slot is cleared by the LAST waiter to observe the
    /// outcome (the caller clears after consuming; a racing earlier
    /// timeout leaves the slot for the landed result to be observed).
    fn clear_single_flight(&self, consumed: &EntitlementFetchSlot) {
        // Clear ONLY the slot whose outcome this waiter consumed
        // (Codex PR#9 round 6, P1): an unconditional take() let an old
        // waiter remove a NEW slot another request had installed after
        // the first clear — a third worker could then spawn while the
        // second still fetched, defeating the one-worker bound.
        let mut slot = self.in_flight.lock().expect("in-flight slot lock");
        if let Some(current) = slot.as_ref()
            && Arc::ptr_eq(current, consumed)
        {
            *slot = None;
        }
    }

    /// The last successfully composed snapshot (the network-free
    /// surfaces' tier source — Codex PR#9 round 4, P2). None until
    /// the first successful composition.
    fn cached_snapshot(&self) -> Option<VpnEntitlements> {
        self.cached_with_age().map(|(snapshot, _)| snapshot)
    }

    /// The cached snapshot with its age on the provider clock (M6 S2:
    /// the reuse window). None when nothing is cached.
    fn cached_with_age(&self) -> Option<(VpnEntitlements, Duration)> {
        let now = self.now();
        self.cached
            .lock()
            .expect("entitlement cache lock")
            .as_ref()
            .map(|(snapshot, stored)| (snapshot.clone(), now.saturating_duration_since(*stored)))
    }

    /// The CURRENT adapter generation (the post-wait re-check's
    /// source, round 10's gate review): a waiter that joined a
    /// parked slot compares its stamp against this AFTER the wait —
    /// a worker landing under an older stamp belongs to a replaced
    /// account session and never writes (or withdraws) the cache,
    /// never serves as the composition.
    fn current_generation(&self) -> u64 {
        self.generation.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Stores a successfully composed snapshot for the network-free
    /// surfaces.
    fn store_snapshot(&self, snapshot: VpnEntitlements) {
        *self.cached.lock().expect("entitlement cache lock") = Some((snapshot, self.now()));
    }

    /// Drops the cached snapshot (Codex PR#9 round 10, P2): an
    /// authoritative-but-unusable response (NoAccess/Waitlisted, or
    /// an absent MaxTier) withdraws whatever the last good
    /// composition recorded — the network-free listing resets to the
    /// honest unknown, never a paid availability the account no
    /// longer has. A TRANSPORT failure does NOT call this: it says
    /// nothing about the account, and the last-known-good snapshot
    /// keeps serving the listing.
    fn invalidate_cached_snapshot(&self) {
        *self.cached.lock().expect("entitlement cache lock") = None;
    }
}

/// The in-memory probe table (U5's state): one [`EndpointState`] per
/// logical id, keyed by the LOGICAL id (the same key the latency table
/// and the shortlist use — the executor resolves the id to a network
/// endpoint fresh from the loaded catalog each run, so no stale
/// address mapping is ever cached or logged). The table is BOUND to
/// the catalog revision it observed under (round 12, P2): a changed
/// revision clears the state — logical ids can survive a refresh
/// while their endpoints change, and an RTT against the old address
/// must never rank the new catalog. The revision key and the states
/// share ONE lock: the reconcile, the plan+reserve pair, and the
/// write-back's revision re-validation all serialize — a round
/// straddling a refresh can neither rank under nor write back into a
/// revision its observations never belonged to (the gate review's
/// write-back race). When the catalog carries no etag, the fetched
/// timestamp is the revision key (etag-less refreshes still clear —
/// the gate review's None fallback).
///
/// In-memory by design for M3: the reuse windows are seconds-to-minutes
/// and a restart re-probes under the same global bounds — persistence
/// would outlive the addresses' meaning for no selection value.
#[derive(Default)]
struct ProbeTable {
    inner: Mutex<ProbeTableInner>,
    /// The ACTIVE revision watermark (round 18, P2; MONOTONIC round
    /// 19, P2): the revision key of the catalog observed by the
    /// LATEST-Sequenced READ — not the latest arrival. On a
    /// same-second etag TIE the table defers to the ACTIVE key: it
    /// replaces a tied table, while any other tied key concedes.
    /// A note from an EARLIER read (an old-catalog round that paused
    /// and resumed after a newer read) is rejected — arrival order
    /// would let it steal authority and replace the newer table.
    active: Mutex<Option<(u64, (String, u64))>>,
}

impl ProbeTable {
    /// Records the observed revision under its catalog-read sequence
    /// — rejected when an earlier-sequence note already lost to a
    /// later one (monotonic).
    fn note_active(&self, seq: u64, key: (String, u64)) {
        let mut active = self.active.lock().expect("active revision lock");
        if active.as_ref().is_none_or(|(seen, _)| seq >= *seen) {
            *active = Some((seq, key));
        }
    }

    /// The LATEST-READ revision key, if any.
    fn active_key(&self) -> Option<(String, u64)> {
        self.active
            .lock()
            .expect("active revision lock")
            .as_ref()
            .map(|(_, key)| key.clone())
    }
}

#[derive(Default)]
struct ProbeTableInner {
    /// The revision key the observations were recorded under
    /// ([`probe_revision_key`]).
    revision: Option<(String, u64)>,
    /// The catalog FETCHED TIMESTAMP the table was stamped under —
    /// the ordering signal (round 15, P1): a round holding an older
    /// catalog is stale and never wipes, re-stamps, or writes into a
    /// newer table.
    fetched_unix: u64,
    state: BTreeMap<String, EndpointState>,
}

/// The revision key for a loaded catalog: the etag when the server
/// sent one (a same-etag refetch is the same body — observations
/// stay valid), else the fetched timestamp (etag-less refreshes
/// still change the key).
fn probe_revision_key(etag: Option<&str>, fetched_unix: u64) -> (String, u64) {
    match etag {
        Some(etag) => (etag.to_owned(), 0),
        None => (String::new(), fetched_unix),
    }
}

/// The daemon's start instant — the probe clock's epoch (round 14,
/// P2).
static DAEMON_STARTED_AT: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);

/// The production probe clock: MONOTONIC uptime milliseconds since
/// daemon start — never the wall clock (round 14, P2: a backward
/// wall-clock correction made every probe-table entry future-dated —
/// saturating age 0, stale RTTs treated fresh and failed probes
/// rate-limited until wall time caught up; the uptime clock cannot
/// move backward, so future-dated entries cannot exist). The
/// wall-clock epoch remains the CACHED documents' domain (fetched
/// stamps, deadlines — S7's guarded scheduler), never this
/// in-memory state.
fn uptime_now_ms() -> u64 {
    DAEMON_STARTED_AT.elapsed().as_millis() as u64
}

/// The production TCP connect: the unprivileged latency measurement
/// (connect RTT). A failure — timeout, refused, unreachable — is `None`
/// (the absence of an observation, never an offline verdict).
fn tcp_connect(addr: SocketAddr, timeout: Duration) -> Option<Duration> {
    let start = Instant::now();
    TcpStream::connect_timeout(&addr, timeout)
        .ok()
        .map(|_| start.elapsed())
}

/// One cached-catalog read: the revision's `ETag`, its fetch time, and
/// the parsed document (shared per revision).
type CatalogRead = (Option<String>, u64, Arc<CatalogDocument>);

/// The selection engine: everything a `select` request composes, over
/// the daemon's own services. Constructed strictly at startup beside
/// the scheduler; every request path through it is read-only against
/// the daemon's persisted state (the probe table's mutex is the only
/// mutation, and it is bounded by the U5 planner).
pub struct SelectionEngine {
    config: Arc<SystemConfig>,
    /// The S8 entitlement adapter cell (PF composition).
    entitlement: EntitlementProvider,
    /// The bounded on-demand prober's state.
    probes: ProbeTable,
    /// The catalog-read sequence (round 19, P2): a monotonic counter
    /// stamped per resolve() attempt (before the load — round 20: a
    /// request refused before probing still consumes a slot; gaps
    /// never invert order, and stamping only after a successful load
    /// would reopen exactly the mid-read pause window) — the probe
    /// table's active-revision watermark keys on READ order, not
    /// arrival order (a paused old-catalog round must not steal
    /// authority).
    catalog_read_seq: std::sync::atomic::AtomicU64,
    /// The clock the planner and the write-back share — MONOTONIC
    /// uptime milliseconds in production ([`uptime_now_ms`], round
    /// 14), injectable so the rate-limit windows are testable.
    now_ms: Box<dyn Fn() -> u64 + Send + Sync>,
    /// The transport seam — the TCP connect above in production,
    /// injected in tests (the never-answers / always-answers arms).
    connect: Box<dyn Fn(SocketAddr, Duration) -> Option<Duration> + Send + Sync>,
    /// The strict catalog read (the F1 chown-seam precedent: the
    /// PRODUCTION closure runs the fs_trust walk, which only a root
    /// daemon's root-owned tree can pass; tests inject the planted
    /// document past the walk — the walk itself is pinned by the store
    /// suite and the S9 startup tests, the COMPOSITION is what these
    /// walls pin).
    catalog_read:
        Box<dyn Fn() -> Result<Option<Arc<CachedCatalog>>, CatalogCacheError> + Send + Sync>,
    /// The parsed document of the last cache revision read (keyed by
    /// that revision's shared `Arc`): selections parse the 13+ MB body
    /// once per revision, not once per request.
    parsed: Mutex<Option<(Arc<CachedCatalog>, Arc<CatalogDocument>)>>,
    /// The strict location read (same seam shape, same rationale).
    location_read:
        Box<dyn Fn() -> Result<Option<CachedLocation>, LocationCacheError> + Send + Sync>,
}

impl SelectionEngine {
    /// The production engine over the daemon's cache location and
    /// trust root.
    /// `catalog_memo` is the strict-load memo shared with the daemon's
    /// other cache readers, so one revision is loaded once.
    pub fn new(
        config: Arc<SystemConfig>,
        cache_dir: &Path,
        trust_root: &Path,
        catalog_memo: Arc<crate::services::CatalogMemo>,
    ) -> Self {
        let cache_file = cache_dir.join("servers.json");
        let location_file = cache_dir.join("location.json");
        let trust_root = trust_root.to_path_buf();
        let catalog_trust_root = trust_root.clone();
        Self {
            config,
            entitlement: EntitlementProvider::default(),
            probes: ProbeTable::default(),
            catalog_read_seq: std::sync::atomic::AtomicU64::new(0),
            now_ms: Box::new(uptime_now_ms),
            connect: Box::new(tcp_connect),
            catalog_read: Box::new(move || {
                CatalogCache::new(&cache_file)
                    .load_strict_memoized(&catalog_trust_root, &catalog_memo)
            }),
            parsed: Mutex::default(),
            location_read: Box::new(move || {
                LocationCache::new(&location_file).load_strict(&trust_root)
            }),
        }
    }

    /// The entitlement adapter cell (the session lane's install seam).
    pub fn entitlement(&self) -> &EntitlementProvider {
        &self.entitlement
    }

    /// The probe table's current state — the test surface for the
    /// write-back contract (production callers never read it whole).
    #[cfg(test)]
    fn probe_state(&self) -> BTreeMap<String, EndpointState> {
        self.probes
            .inner
            .lock()
            .expect("probe table lock")
            .state
            .clone()
    }

    /// The table's stamped revision key — the test surface for the
    /// watermark/adoption contracts (which revision owns the table).
    #[cfg(test)]
    fn probe_revision(&self) -> Option<(String, u64)> {
        self.probes
            .inner
            .lock()
            .expect("probe table lock")
            .revision
            .clone()
    }

    /// The strict catalog read every selection runs against (FR-23R:
    /// a read of the daemon's cache, never a fetch). `Ok(None)` is
    /// the legitimate nothing-cached-yet state.
    ///
    /// The parsed document is kept per revision: a repeat read of the
    /// same cache revision (the same shared `Arc` from the memoized
    /// strict load) reuses it instead of re-parsing 13+ MB.
    fn cached_catalog(&self) -> Result<Option<CatalogRead>, RpcError> {
        match (self.catalog_read)() {
            Ok(Some(cached)) => {
                let mut parsed = self.parsed.lock().expect("parsed catalog lock");
                if let Some((revision, document)) = parsed.as_ref()
                    && Arc::ptr_eq(revision, &cached)
                {
                    return Ok(Some((
                        cached.etag.clone(),
                        cached.fetched_unix,
                        Arc::clone(document),
                    )));
                }
                let document =
                    CatalogDocument::from_bytes(cached.body.as_bytes()).map_err(|error| {
                        RpcError::new(
                            RpcErrorCode::Internal,
                            format!(
                                "the cached catalog body no longer parses against the live \
                                 model: {error}"
                            ),
                        )
                    })?;
                let document = Arc::new(document);
                *parsed = Some((Arc::clone(&cached), Arc::clone(&document)));
                Ok(Some((cached.etag.clone(), cached.fetched_unix, document)))
            }
            Ok(None) => Ok(None),
            Err(error) => Err(RpcError::new(
                RpcErrorCode::ConfigInvalid,
                format!("cached catalog failed the strict load: {error}"),
            )),
        }
    }

    /// The configured `balanced` weights (P2-2's composition: the user
    /// config is what a v1 balanced policy runs under — catalog-declared
    /// and request-explicit weights do not exist yet; the precedence is
    /// recorded on the core's `to_selection_policy`). The config schema
    /// has no `history` field, so that term composes as FR-16's
    /// documented 0.00 default.
    fn balanced_weights(&self) -> WeightedSignals {
        let weights = &self.config.server_selection.balanced_weights;
        WeightedSignals {
            load: weights.load,
            latency: weights.latency,
            stability: weights.stability,
            feature_match: weights.feature_match,
            history: 0.0,
        }
    }

    /// The probe budget from the config's latency-probe policy. The
    /// per-endpoint rate interval (the hammering guard) has no config
    /// knob: 60s is the U5 contract's floor, and a config value below
    /// it would re-arm exactly the hammering FR-19B forbids.
    fn probe_budget(&self) -> ProbeBudget {
        let probe = &self.config.server_selection.latency_probe;
        ProbeBudget {
            max_probes_per_run: probe.max_candidates as usize,
            min_probe_interval: Duration::from_secs(60),
            min_reuse_age: Duration::from_secs(u64::from(probe.result_min_age_minutes) * 60),
        }
    }

    /// Reads the cached Muon location's country (FR-23Q's third
    /// source). A strict-load failure is treated as ABSENT with a
    /// warning: for a country-excluding group the downstream refusal
    /// (`physical-country-required`) is the fail-closed outcome — the
    /// alternative (failing every select over an unrelated cache)
    /// would couple the two documents' availability for no security
    /// gain, since absence already refuses the country-dependent path.
    fn cached_location_country(&self) -> Option<String> {
        match (self.location_read)() {
            Ok(Some(location)) => Some(location.country),
            Ok(None) => None,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "user-location cache failed its strict load; treating it as absent \
                     (country-dependent groups refuse physical-country-required)"
                );
                None
            }
        }
    }

    /// Composes FR-23Q's sources and reports which one won. The
    /// cached arm consumes the REQUEST-SCOPED read (round 12, P2):
    /// the caller read the location cache once and carries the
    /// value, so the filtering and the reported provenance cannot
    /// diverge on a mid-request refresh. Parameter order mirrors
    /// [`PhysicalCountrySources`] (the gate review's readability
    /// note).
    fn physical_country_over(
        explicit_request: Option<&str>,
        config: Option<&str>,
        cached_location: Option<&str>,
    ) -> Option<PhysicalCountryValue> {
        if let Some(country) = explicit_request {
            return Some(PhysicalCountryValue {
                country: country.to_owned(),
                source: PhysicalCountrySource::ExplicitRequest,
            });
        }
        if let Some(country) = config {
            return Some(PhysicalCountryValue {
                country: country.to_owned(),
                source: PhysicalCountrySource::Config,
            });
        }
        cached_location.map(|country| PhysicalCountryValue {
            country: country.to_owned(),
            source: PhysicalCountrySource::CachedLocation,
        })
    }

    /// Composes the S8 entitlement snapshot once per request
    /// (FR-23H/87 for the PF fact, FR-23P's account-entitlement stage
    /// for the tier). `Ok(None)` = the cell is empty (no adapter
    /// installed — the session lane's M4 wiring): every seam the
    /// snapshot feeds then composes as uncomposed (the PF constraint
    /// refuses typed; the tier stage eliminates nothing). The wait
    /// clamps to `request_deadline`'s REMAINDER (round 7): the
    /// configured budget only tightens it, never extends the wait
    /// past the deadline `resolve()` arms.
    ///
    /// GATING (M6 S2 — the sequential-fetch budget): a snapshot
    /// younger than [`ENTITLEMENT_MIN_REFRESH`] serves every request;
    /// an UNGATED request (see [`entitlement_gated`]) reuses any
    /// cached snapshot; only a gated request with a stale (or no)
    /// snapshot reads upstream, and the provider's fetch floor
    /// refuses a new read inside the interval (RateLimited).
    fn entitlement_composition(
        &self,
        request_deadline: Instant,
        gated: bool,
    ) -> Result<Option<VpnEntitlements>, RpcError> {
        if self.entitlement.current().is_none() {
            // No adapter installed = the login-free surface: no
            // session exists, no account, no tier — None is the
            // documented semantics (queryable without guessing).
            return Ok(None);
        }
        if let Some((snapshot, age)) = self.entitlement.cached_with_age()
            && (!gated || age < ENTITLEMENT_MIN_REFRESH)
        {
            return Ok(Some(snapshot));
        }
        // SINGLE-FLIGHT (Codex PR#9 round 4, P1): concurrent callers
        // share one worker's channel — no thread-per-request
        // accumulation. RPC-DEADLINE-BOUNDED (round 3, P1): a budget
        // miss is FAIL-CLOSED. An unusable snapshot (round 4, P1:
        // NoAccess/Waitlisted, or an absent MaxTier) is likewise a
        // typed refusal — never a tier-less selection.
        let configured = std::time::Duration::from_millis(
            self.config.server_selection.entitlement_fetch_budget_ms,
        );
        // DEADLINE CLAMP (Codex PR#9 round 7, P2): validation permits
        // a 9.5 s budget while `resolve()` arms ONE 9 s request
        // deadline spanning this composition and the probe round —
        // min() keeps whichever bound EXPIRES FIRST, so a slow fetch
        // gives up at the deadline's remainder (fail-closed), never
        // overruns it toward the IPC client's 10 s timeout.
        let budget = configured.min(request_deadline.saturating_duration_since(Instant::now()));
        let slot = match self.entitlement.single_flight_slot(gated)? {
            SlotOrSnapshot::Snapshot(snapshot) => return Ok(Some(snapshot)),
            SlotOrSnapshot::Slot(slot) => slot,
        };
        let outcome = self.entitlement.wait_for_outcome(&slot, budget);
        // A budget-timeout waiter leaves the slot (the landed result
        // serves the next waiter — broadcast); a landed outcome clears
        // it below, AFTER the snapshot is published.
        let Some(result) = outcome else {
            tracing::warn!(
                budget_ms = budget.as_millis() as u64,
                "entitlement composition exceeded its deadline-clamped wait; refusing \
                 (fail-closed: an installed adapter's tier must never be guessed)"
            );
            return Err(RpcError::new(
                RpcErrorCode::EntitlementMissing,
                format!(
                    "the entitlement read exceeded its {} ms wait (deadline-clamped) — the \
                     account tier cannot be composed safely; retry shortly",
                    budget.as_millis()
                ),
            ));
        };
        // The POST-WAIT generation re-check (round 10's gate review,
        // P1): a waiter that joined a PARKED slot may observe its
        // worker land after the session lane replaced the adapter —
        // this outcome belongs to the PREVIOUS account. It must
        // neither serve as the new account's composition nor write
        // (or withdraw) its cache; the request refuses fail-closed
        // and the retry composes under the current session. The
        // check AND the snapshot writes below hold the TRANSITION
        // lock (round 11, P1 — install() swaps under the same lock):
        // a replacement racing this pair either lands entirely
        // BEFORE the check (the stamp mismatches — refuse) or
        // entirely AFTER the write (the write belongs to the session
        // that was current when the check passed); the old result
        // can never repopulate the newly cleared cache.
        let _transition = self
            .entitlement
            .transition
            .lock()
            .expect("entitlement transition lock");
        let composed = self.publish_outcome(&slot, result);
        // The slot clears only once the outcome is PUBLISHED, still
        // under the transition lock (PR #43 review, P2): a concurrent
        // request entering single_flight_slot sees either the
        // completed slot (and joins its landed result) or the stored
        // snapshot — never the gap between them, where the floor
        // refused RateLimited. Only THIS slot clears (a racing
        // waiter's clear + a new install must survive).
        self.entitlement.clear_single_flight(&slot);
        composed
    }

    /// Checks a landed outcome against the current adapter generation
    /// and publishes (or withdraws) the cached snapshot. The caller
    /// holds the transition lock.
    fn publish_outcome(
        &self,
        slot: &EntitlementFetchSlot,
        result: Result<VpnEntitlements, RpcError>,
    ) -> Result<Option<VpnEntitlements>, RpcError> {
        if slot.generation != self.entitlement.current_generation() {
            return Err(RpcError::new(
                RpcErrorCode::EntitlementMissing,
                "the entitlement snapshot belongs to a replaced account session — retry \
                 the selection under the current one",
            ));
        }
        match result {
            Ok(entitlements) => {
                if entitlements.vpn_access != VpnAccess::Active {
                    // An AUTHORITATIVE no-access answer withdraws the
                    // cached snapshot (round 10, P2): the network-free
                    // listing must never keep reporting paid
                    // availability the newest authority just refused.
                    self.entitlement.invalidate_cached_snapshot();
                    return Err(RpcError::new(
                        RpcErrorCode::EntitlementMissing,
                        format!(
                            "the account's VPN access is {:?} — no server may be selected",
                            entitlements.vpn_access
                        ),
                    ));
                }
                if entitlements.max_tier.is_none() {
                    // Same invalidation: an unusable snapshot is not a
                    // reason to keep serving the previous one.
                    self.entitlement.invalidate_cached_snapshot();
                    return Err(RpcError::new(
                        RpcErrorCode::EntitlementMissing,
                        "the entitlement snapshot carries no MaxTier — the account tier \
                         cannot be composed safely; retry after the next refresh",
                    ));
                }
                self.entitlement.store_snapshot(entitlements.clone());
                Ok(Some(entitlements))
            }
            // The worker pre-mapped the variant (Transport →
            // NetworkUnavailable; Api/Malformed → Internal); the
            // clone preserves it. A transport failure says nothing
            // ABOUT the account — the last-known-good cached snapshot
            // keeps serving the network-free listing (round 10's
            // distinction: authoritative-unusable invalidates,
            // transport-unknown does not).
            Err(rpc) => Err(rpc),
        }
    }

    /// The account-entitlement tier over the S8 wire `MaxTier` (0
    /// free / 1 basic / 2 plus / 3 PM), saturated into the catalog's
    /// `i8` tier domain — the core's account-entitlement stage
    /// eliminates every candidate above it (FR-23P). An absent
    /// `MaxTier` is not a tier (the S8 tri-state rule): `None`.
    fn account_tier(
        entitlements: Option<&veilport_api::entitlements::VpnEntitlements>,
    ) -> Option<i8> {
        entitlements
            .and_then(|snapshot| snapshot.max_tier)
            .map(|tier| tier.min(i64::from(i8::MAX)) as i8)
    }

    /// The plan-feature capability a request names but the plan
    /// lacks (Codex PR#9 round 8, P1): the recorded allowances
    /// (`FeatureAllowances`: p2p/secure-core/tor = `Some(plan is
    /// paid)` — the parity vocabulary `servers.p2p|tor|secure-core:
    /// entitlement: paid`) gate the REQUEST the way the gateway
    /// business gate and the paid-location gate gate theirs — the
    /// per-server tier stage stays the CANDIDATE filter (the
    /// entitlements model's recorded boundary); this is the
    /// request-level refusal FR-23S's "precise entitlement error"
    /// names. `None` (no snapshot) refuses fail-closed — the family
    /// semantics (gateway, regional, PF). BOTH arms name the
    /// capability (the PF precedent: an optional request still
    /// weights ranking toward it). EXACT-SERVER names classify from
    /// the catalog (round 9, P1 — the r5 gateway-parity lesson
    /// generalized): naming a p2p/tor/secure-core logical exactly is
    /// that capability's selection; no spelling bypasses the gate.
    /// Returns the capability token and its allowance; `None` =
    /// every named capability is allowed.
    fn unmet_capability(
        entitlements: Option<&VpnEntitlements>,
        request: &SelectionRequest,
        catalog: &CatalogDocument,
    ) -> Option<(&'static str, Option<bool>)> {
        let allowances = entitlements.map(|snapshot| &snapshot.features);
        let constraints = &request.constraints;
        // The exact-name classification: the named logical's own
        // gated bits — Secure Core by the core's own fleet
        // vocabulary (the routed shape OR the bit), p2p/tor by the
        // bits — folded across EVERY same-named logical (the store
        // parses no name-uniqueness constraint and the core's exact
        // arm matches all of them; first-match classification would
        // let a later duplicate carry the gate past a free account —
        // the gate-review hardening, fail-closed like the r5
        // gateway gate's `.any()`). An unknown name classifies
        // nothing — the core's exact-Server arm refuses it typed.
        // Group requests never carry an exact target, so the
        // availability twin's classification arm is unreachable.
        let (exact_secure_core, exact_p2p, exact_tor) = match &request.target {
            Target::Server(name) => {
                let mut classified = (false, false, false);
                for logical in catalog
                    .logical_servers
                    .iter()
                    .filter(|logical| logical.name == *name)
                {
                    classified.0 |=
                        logical.is_secure_core_route() || logical.features.secure_core();
                    classified.1 |= logical.features.p2p();
                    classified.2 |= logical.features.tor();
                }
                classified
            }
            _ => (false, false, false),
        };
        // "BOTH arms name the capability" (the PF precedent), spelled
        // once (the refactor close pass): required OR optional.
        let names = |feature: FeatureConstraint| {
            constraints.required_features.contains(&feature)
                || constraints.optional_features.contains(&feature)
        };
        [
            (
                matches!(request.target, Target::SecureCore { .. })
                    || names(FeatureConstraint::SecureCore)
                    || exact_secure_core,
                "secure-core",
                allowances.and_then(|features| features.secure_core),
            ),
            (
                names(FeatureConstraint::P2p) || exact_p2p,
                "p2p",
                allowances.and_then(|features| features.p2p),
            ),
            (
                names(FeatureConstraint::Tor) || exact_tor,
                "tor",
                allowances.and_then(|features| features.tor),
            ),
        ]
        .into_iter()
        .find_map(|(named, capability, allowance)| {
            (named && allowance != Some(true)).then_some((capability, allowance))
        })
    }

    /// FR-23G's shared predicate (round 9 + the refactor close
    /// pass): random selection under a non-paid (or uncomposed) plan
    /// is BACKEND-authorized. resolve() refuses it locally and the
    /// availability twin reports the same — ONE spelling so the gate
    /// and its twin cannot drift (the round-6 agreement invariant).
    fn random_requires_backend_authority(
        request: &SelectionRequest,
        entitlements: Option<&VpnEntitlements>,
    ) -> bool {
        request.policy == RankingPolicy::Random
            && entitlements.and_then(|snapshot| snapshot.plan_tier) != Some(PlanTier::Paid)
    }

    /// The configured Secure Core exclusions (round 15, P1): the
    /// operator's excluded entry/exit jurisdictions union (deduped)
    /// into every resolved ROUTED request. Shared by resolve() and
    /// the availability twin — one spelling so the listing can never
    /// report available a route the resolver excludes (the round-6
    /// agreement invariant, the gate review's catch).
    fn union_configured_secure_core_exclusions(
        request: &mut SelectionRequest,
        config: &SystemConfig,
    ) {
        if !matches!(request.target, Target::SecureCore { .. }) {
            return;
        }
        let secure_core = &config.server_selection.secure_core;
        for (configured, sink) in [
            (
                &secure_core.excluded_entry_countries,
                &mut request.constraints.excluded_entry_countries,
            ),
            (
                &secure_core.excluded_exit_countries,
                &mut request.constraints.excluded_exit_countries,
            ),
        ] {
            for country in configured {
                if !sink.contains(country) {
                    sink.push(country.clone());
                }
            }
        }
    }

    /// The PF entitlement fact off the same snapshot: the wire model
    /// carries no PF allowance field, so the composition rides the
    /// recorded paid-plan classification (the same rule the
    /// p2p/secure-core/tor allowances derive from — the S8 module
    /// docs). With the capability set empty today, this fact only
    /// differentiates the refusal's code, never a pass.
    fn pf_entitlement(
        entitlements: Option<&veilport_api::entitlements::VpnEntitlements>,
    ) -> Option<bool> {
        entitlements.map(|snapshot| snapshot.plan_tier == Some(PlanTier::Paid))
    }

    /// M6 slice 2: the port-forwarding entitlement for the connect
    /// path's feature validation (FR-7 / T-18) — the tri-state the
    /// validator needs, never a guess. Composes the account snapshot
    /// through the SAME single-flight, deadline-clamped composition
    /// the selection gates use: `Known(paid)` when the snapshot
    /// answered; `Unknown` when no adapter is installed (the
    /// login-free surface proves nothing); a composition FAILURE
    /// propagates typed (EntitlementMissing / NetworkUnavailable /
    /// Internal — the selection gates' vocabulary). Only called when
    /// port forwarding is effectively on, so the default connect path
    /// never waits on an entitlement read.
    pub fn port_forwarding_entitlement(
        &self,
    ) -> Result<crate::features::PortForwardingEntitlement, RpcError> {
        let budget = std::time::Duration::from_millis(
            self.config.server_selection.entitlement_fetch_budget_ms,
        );
        let snapshot = self.entitlement_composition(Instant::now() + budget, true)?;
        Ok(match Self::pf_entitlement(snapshot.as_ref()) {
            Some(paid) => crate::features::PortForwardingEntitlement::Known(paid),
            None => crate::features::PortForwardingEntitlement::Unknown,
        })
    }

    /// The per-server PF capability composition (FR-87, M6 3b): Proton
    /// grants NAT-PMP port forwarding on its P2P servers — the catalog's
    /// P2P feature bit is the capability source. Derived from the SAME
    /// catalog revision the selection runs against (never cached apart
    /// from it), so a server that loses P2P loses PF in the same refresh.
    fn port_forwarding_capable(catalog: &CatalogDocument) -> BTreeSet<String> {
        catalog
            .logical_servers
            .iter()
            .filter(|server| server.features.p2p())
            .map(|server| server.id.clone())
            .collect()
    }

    /// OS entropy for the random policy (the pure core fabricates no
    /// randomness; the daemon supplies it — m2-plan decision 3).
    fn os_entropy() -> Result<u64, RpcError> {
        let mut bytes = [0u8; 8];
        // The scheduler's posture: getrandom cannot fail on supported
        // platforms; a failure means a broken CSPRNG and the random
        // policy refuses rather than drawing pseudo-randomness.
        // (`fill` is 0.2's renamed `getrandom` — the workspace
        // pin unified this crate off its stray 0.2 copy.)
        getrandom::fill(&mut bytes).map_err(|_| {
            RpcError::new(
                RpcErrorCode::Internal,
                "the OS CSPRNG refused the random policy's entropy draw",
            )
        })?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Runs one bounded probe round over `shortlist` (logical ids in
    /// priority order) and returns the merged observation table.
    ///
    /// The RESERVATION protocol (the Codex PR-9 P1): the plan AND the
    /// attempt-clock advance for every endpoint the plan will probe
    /// happen under ONE lock hold, BEFORE execution — a concurrent
    /// round's plan then sees those endpoints rate-limited, so no
    /// endpoint is probed twice inside the per-endpoint interval and
    /// the global per-run bound holds across sessions. (Pre-fix the
    /// table was cloned and unlocked before planning, with the clock
    /// advancing only at the write-back — exactly the window two
    /// concurrent rounds both slipped through.)
    ///
    /// The write-back after the round records ONLY observations (and
    /// their answer times); the attempt clock already moved at the
    /// reservation, which is also what an unanswered probed endpoint
    /// keeps — the hammering guard's contract.
    ///
    /// The WHOLE round is bounded by the configured total deadline
    /// (the Codex PR-9 arithmetic: a serial worst case of
    /// 20 × 750 ms ≈ 15 s must never answer `--by latency` with the
    /// 10 s RPC transport timeout): probing stops at the deadline, the
    /// answered prefix survives, and the unprobed fall to the FR-18
    /// shortlist boundary.
    fn probe_round(
        &self,
        catalog: &CatalogDocument,
        catalog_etag: Option<&str>,
        catalog_fetched_unix: u64,
        catalog_seq: u64,
        shortlist: Vec<String>,
        request_deadline: Instant,
    ) -> BTreeMap<String, Duration> {
        let probe_config = &self.config.server_selection.latency_probe;
        if !probe_config.enabled || shortlist.is_empty() {
            return BTreeMap::new();
        }
        // The REVISION reconcile, INSIDE the planning lock, ORDERED
        // (round 12 + round 15's gate round, P1): observations are
        // keyed by logical id, but a catalog refresh can keep the id
        // while changing the endpoint — an RTT measured against the
        // OLD address must never rank the NEW catalog (the table's
        // own contract: nothing outlives the addresses' meaning). The
        // revision key is the etag when the server sent one, else the
        // fetched timestamp; the table records the FETCHED TIMESTAMP
        // it was stamped under, and a round holding an OLDER catalog
        // is STALE — it plans over an EMPTY view (no cross-revision
        // reuse), reserves nothing, and its write-back is skipped
        // entirely (pre-fix a late stale round WIPED the newer
        // table's observations and could strand reservations its
        // rejected write-back never released). The reconcile, the
        // plan, and the reservation are ONE lock section — no refresh
        // can interleave between them.
        let revision_key = probe_revision_key(catalog_etag, catalog_fetched_unix);
        // The round deadline clamps to the REQUEST deadline's remainder
        // (Codex PR#9 round 3, P1): 6 s of entitlement composition plus
        // an unclamped 8 s round would exceed the 10 s IPC bar; the
        // round gets whatever the single request deadline leaves.
        let configured =
            Instant::now() + Duration::from_millis(u64::from(probe_config.round_deadline_ms));
        let round_deadline = configured.min(request_deadline);
        let now = (self.now_ms)();
        let budget = self.probe_budget();

        // The ACTIVE-revision watermark is recorded BEFORE planning
        // (round 18, P2), MONOTONICALLY under the round's
        // catalog-read SEQUENCE (round 19, P2): this round's catalog
        // is current only if no later read has superseded it.
        self.probes.note_active(catalog_seq, revision_key.clone());

        // Plan + reserve atomically, reconciled under the same lock.
        // `state` is the same locked-now snapshot the plan ran over
        // (its observations feed `run_planned`'s rate-limited
        // passthrough; the reservation only advances attempt clocks,
        // which that path never reads).
        let (state, decisions, stale_round) = {
            let mut inner = self.probes.inner.lock().expect("probe table lock");
            // STALE when the table was stamped under a strictly NEWER
            // fetched stamp, OR when the stamps TIE under a different
            // revision key that is NOT the active watermark (round 18:
            // on a tie the ACTIVE revision — the current cache —
            // REPLACES the table; only a non-active tied key (an
            // older in-flight round) concedes: it plans fresh but
            // never wipes, reserves, or writes).
            let tie_and_not_active = inner.fetched_unix == catalog_fetched_unix
                && inner
                    .revision
                    .as_ref()
                    .is_some_and(|key| key != &revision_key)
                && !self
                    .probes
                    .active_key()
                    .is_some_and(|key| key == revision_key);
            let stale = inner.fetched_unix > catalog_fetched_unix || tie_and_not_active;
            if stale {
                // Plan over an EMPTY VIEW and PROBE (the request still
                // measures its own catalog — the gate review's P1:
                // empty decisions probed nothing and refused), but
                // never clear, re-stamp, reserve into, or write back
                // into the other revision's table.
                let decisions = plan_run(&shortlist, &BTreeMap::new(), &budget, now);
                (BTreeMap::new(), decisions, true)
            } else {
                if inner.revision.as_ref() != Some(&revision_key) {
                    inner.revision = Some(revision_key.clone());
                    inner.fetched_unix = catalog_fetched_unix;
                    inner.state.clear();
                }
                let state = inner.state.clone();
                let decisions = plan_run(&shortlist, &state, &budget, now);
                for endpoint in &shortlist {
                    if decisions.get(endpoint) == Some(&ProbeDecision::Probe) {
                        inner
                            .state
                            .entry(endpoint.clone())
                            .or_default()
                            .last_attempt_ms = now;
                    }
                }
                (state, decisions, false)
            }
        };

        // Resolve the endpoints fresh from the loaded catalog (never a
        // cached id→address mapping, never logged — the PR-3 review's
        // sec track item).
        let timeout = Duration::from_millis(u64::from(probe_config.timeout_ms));
        let endpoints: BTreeMap<String, SocketAddr> = shortlist
            .iter()
            .filter_map(|id| Some((id.clone(), probe_endpoint(catalog, id)?)))
            .collect();
        let connect = &self.connect;
        let transport = probe_config.transport;
        let executor = TransportExecutor {
            transport,
            timeout,
            endpoints,
            connect,
            round_deadline,
        };
        let run = run_planned(
            &shortlist,
            &decisions,
            &state,
            &executor,
            probe_config.parallelism as usize,
        );
        let observed = run.observations;

        // The write-back: observations only, plus the reservation
        // RELEASE for planned-but-never-attempted endpoints (Codex
        // PR#9, P2: a deadline cut before an endpoint's turn must not
        // rate-limit it for the 60 s interval — the untouched endpoint
        // returns to probeable immediately; an attempted one keeps its
        // reservation, the hammering guard's contract). The
        // REVISION RE-VALIDATION (round 12's gate review): if a
        // concurrent round already reconciled the table to a NEWER
        // revision, this round's table writes are dropped — never
        // written across revisions. THIS request still consumes its
        // own merged observations below: they were measured against
        // the catalog it loaded, a coherent view for its own ranking.
        // (Round 14's gate review, mechanism note: an ENDPOINT-
        // UNRESOLVABLE planned id — e.g. a UDP-only physical under
        // the TCP connector — counts as attempted here (run_planned
        // records the attempt before the executor's None) and KEEPS
        // its reservation: inert for 60 s — the id has no endpoint to
        // hammer — and the budget cannot be starved because the
        // probe cap equals the shortlist cap.)
        let answered_at = (self.now_ms)();
        let attempted: std::collections::BTreeSet<&str> =
            run.attempted.iter().map(String::as_str).collect();
        let mut inner = self.probes.inner.lock().expect("probe table lock");
        if !stale_round && inner.revision.as_ref() == Some(&revision_key) {
            for endpoint in &shortlist {
                if decisions.get(endpoint) != Some(&ProbeDecision::Probe) {
                    continue;
                }
                if !attempted.contains(endpoint.as_str()) {
                    // Never attempted: release the reservation — restore
                    // the prior clock (0 when the reservation created the
                    // entry; the pre-round value otherwise — the snapshot
                    // in `state` holds it).
                    match state.get(endpoint) {
                        Some(prior) => {
                            if let Some(entry) = inner.state.get_mut(endpoint) {
                                entry.last_attempt_ms = prior.last_attempt_ms;
                            }
                        }
                        None => {
                            inner.state.remove(endpoint);
                        }
                    }
                    continue;
                }
                if let Some(observation) = observed.get(endpoint) {
                    let entry = inner.state.entry(endpoint.clone()).or_default();
                    entry.observation = Some(*observation);
                    entry.observed_at_ms = answered_at;
                }
            }
        }
        // The latency table the ranking consumes: the run's merged
        // observations (reused priors plus fresh answers) keyed by
        // logical id, RTT-only.
        observed
            .into_iter()
            .map(|(id, observation)| (id, observation.rtt))
            .collect()
    }

    /// Derives the probe shortlist: the hard-filtered candidates in
    /// official order (Proton score ascending, load, id — allowed
    /// signals only, FR-19), capped at the config's candidate count.
    /// The FILTER stages are policy-independent, so this runs over the
    /// resolved request before any ranking.
    fn probe_shortlist(
        &self,
        catalog: &CatalogDocument,
        request: &SelectionRequest,
        context: &SelectionContext,
    ) -> Vec<String> {
        let filtered = veilport_core::selection::filter_candidates(
            catalog,
            &SelectionRequest {
                policy: RankingPolicy::Official,
                ..request.clone()
            },
            context,
        );
        let Ok((survivors, _)) = filtered else {
            return Vec::new();
        };
        let cap = self.config.server_selection.latency_probe.max_candidates as usize;
        let mut ordered: Vec<&veilport_store::catalog::LogicalServer> = survivors;
        ordered.sort_by(|a, b| {
            a.score
                .unwrap_or(f32::MAX)
                .total_cmp(&b.score.unwrap_or(f32::MAX))
                .then_with(|| a.load.unwrap_or(i8::MAX).cmp(&b.load.unwrap_or(i8::MAX)))
                .then_with(|| a.id.cmp(&b.id))
        });
        ordered
            .into_iter()
            .take(cap)
            .map(|s| s.id.clone())
            .collect()
    }

    /// The single request deadline spanning the entitlement
    /// composition and the probe round (Codex PR#9 round 3, P1): the
    /// IPC client's default request timeout is 10 s
    /// (`ipc::client::DEFAULT_REQUEST_TIMEOUT`); this leaves 1 s of
    /// headroom for the selection itself and the reply write.
    fn request_deadline_ms(&self) -> u64 {
        9_000
    }

    /// Resolves a selection request end to end (the `Select` handler's
    /// body). Read-only against daemon state except the bounded probe
    /// round a latency-dependent ranking triggers.
    pub fn resolve(
        &self,
        target: &ConnectTarget,
        modifiers: &SelectionModifiers,
    ) -> Result<Box<SelectionResult>, RpcError> {
        // A RANDOM target IS its own ranking (round 17, P1): a `--by`
        // override is meaningless AND dangerous — it converted the
        // policy before the target mapped to Fastest, so the FR-23G
        // backend-authority gate (keyed on the RESOLVED policy)
        // skipped and a free account got a locally-selected "random"
        // winner. Refused for every plan.
        if matches!(target, ConnectTarget::Random) && modifiers.by.is_some() {
            return Err(RpcError::new(
                RpcErrorCode::InvalidParams,
                "`--by` does not apply to the random target — random IS the ranking (a free \
                 plan's random selection is backend-authorized, FR-23G)",
            ));
        }
        // Boundary country validation (round 13's tracked item,
        // landed round 17, P2): every country-ish input the wire
        // carries validates BEFORE any entitlement gate — a malformed
        // request reads InvalidParams (exit 2) for EVERY plan
        // (pre-fix the r16 location gate shadowed the core's
        // validation for free accounts: exit 4). The core's own
        // grammar, one vocabulary; the core re-validates the composed
        // target as defense-in-depth.
        let boundary_country = |field: &str, code: &str| -> Result<(), RpcError> {
            if veilport_core::selection::validate_country(code).is_err() {
                return Err(RpcError::new(
                    RpcErrorCode::InvalidParams,
                    format!(
                        "{field} `{code}` is not a canonical uppercase ISO 3166-1 alpha-2 \
                         code — non-canonical input refuses typed, never approximated"
                    ),
                ));
            }
            Ok(())
        };
        if let ConnectTarget::Country { country } = target {
            boundary_country("target country", country)?;
        }
        if let ConnectTarget::SecureCore {
            entry_country,
            exit_country,
        } = target
        {
            if let Some(entry) = entry_country.as_deref() {
                boundary_country("target entry country", entry)?;
            }
            if let Some(exit) = exit_country.as_deref() {
                boundary_country("target exit country", exit)?;
            }
            // The FR-23F cross-field rule at the boundary (round 20,
            // P2 — r17's tracked pair): a route's entry and exit
            // countries always DIFFER (the hop-through that defines
            // Secure Core). Pre-fix this contradiction read
            // EntitlementMissing for free accounts (the capability
            // gate first) and InvalidParams only for paid —
            // plan-dependent semantics for one malformed request.
            if let (Some(entry), Some(exit)) = (entry_country.as_deref(), exit_country.as_deref())
                && entry == exit
            {
                return Err(RpcError::new(
                    RpcErrorCode::InvalidParams,
                    format!(
                        "a Secure Core route's entry and exit countries must differ — \
                         `{entry}→{exit}` is not a route (FR-23F)"
                    ),
                ));
            }
        }
        for (field, code) in modifiers
            .excluded_countries
            .iter()
            .map(|code| ("--exclude-country", code.as_str()))
            .chain(
                modifiers
                    .excluded_entry_countries
                    .iter()
                    .map(|code| ("--exclude-entry-country", code.as_str())),
            )
            .chain(
                modifiers
                    .excluded_exit_countries
                    .iter()
                    .map(|code| ("--exclude-exit-country", code.as_str())),
            )
        {
            boundary_country(field, code)?;
        }
        // The explicit physical country validates AT THE BOUNDARY
        // (round 13, P2): the wire contract is uppercase ISO 3166-1
        // alpha-2, non-canonical input refuses typed — a target that
        // never consumes the constraint must not smuggle the value
        // into provenance unvalidated (`select fastest
        // --physical-country gb` used to succeed and report `gb`).
        // The core's own grammar, one vocabulary.
        if let Some(country) = modifiers.physical_country.as_deref() {
            boundary_country("physical-country", country)?;
        }
        // ONE request deadline spans the entitlement composition AND
        // the probe round (Codex PR#9 round 3, P1): independent serial
        // budgets (6 s + 8 s defaults) exceeded the 10 s IPC request
        // timeout. The probe round clamps its own configured deadline
        // to whatever this deadline leaves.
        let request_deadline = Instant::now() + Duration::from_millis(self.request_deadline_ms());
        // The catalog-read SEQUENCE (round 19, P2; stamped BEFORE the
        // load, round 20, P2): the monotonic ordering for the probe
        // table's active-revision watermark — read order, not arrival
        // order. Stamped BEFORE the load so a request paused mid-read
        // can never sequence AFTER a read that started later (round
        // 19 stamped after the load returned, leaving exactly that
        // window for a stale key to take the larger sequence).
        let catalog_seq = self
            .catalog_read_seq
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        let Some((etag, fetched_unix, catalog)) = self.cached_catalog()? else {
            return Err(RpcError::new(
                RpcErrorCode::NoEligibleServer,
                "no server catalog is cached yet — run `veilport servers refresh` first \
                 (selection reads the cache; it never fetches)",
            ));
        };

        let (required_features, optional_features) =
            wire_features(&modifiers.required_features, &modifiers.optional_features);
        let required_protocol = wire_protocol(modifiers.required_protocol);

        // The S8 entitlement snapshot, composed ONCE: the PF fact
        // (None = uncomposed — the core refuses) and the
        // account-entitlement tier (None = the stage eliminates
        // nothing; FR-23P's own stage ahead of online state). The
        // wait clamps to this request deadline's remainder (round 7)
        // — the configured budget only tightens it.
        let entitlements =
            self.entitlement_composition(request_deadline, entitlement_gated(target, modifiers))?;
        let pf_entitled = Self::pf_entitlement(entitlements.as_ref());
        let account_tier = Self::account_tier(entitlements.as_ref());
        // The GATEWAY authorization (Codex PR#9 rounds 4+5, P1): a
        // gateway target requires the business/organization
        // entitlement — AND an exact SERVER target that names a
        // gateway LOGICAL requires it identically (the round-4 gate
        // matched only the Gateway wire variant, so `select server
        // <gateway-logical>` bypassed it; the core's exact-Server arm
        // has no fleet-type restriction). None (login-free) and
        // Some(false) both refuse; only an affirmative proceeds.
        let is_business = entitlements
            .as_ref()
            .and_then(|snapshot| snapshot.is_business)
            .unwrap_or(false);
        let target_names_gateway = match target {
            ConnectTarget::Gateway { .. } => true,
            ConnectTarget::Server { server } => catalog
                .logical_servers
                .iter()
                .any(|logical| logical.name == *server && logical.is_gateway()),
            _ => false,
        };
        if target_names_gateway && !is_business {
            return Err(RpcError::new(
                RpcErrorCode::EntitlementMissing,
                "gateway targets require a Proton Business (organization) entitlement — \
                 this account is not entitled to dedicated servers",
            ));
        }
        // (The PF-requested fact the error mapper needs is derived
        // from the RESOLVED request's constraints inside it — group
        // merges are unions, so the resolved set is the authority.)

        // The location cache is read ONCE per request (round 12,
        // P2): the group arm FILTERS with this value and the FR-23T
        // provenance block REPORTS it — a mid-request refresh can no
        // longer decouple the two (pre-fix a refresh between the
        // reads excluded one country while claiming another).
        let cached_location = self.cached_location_country();

        // The group arm resolves through the registry (FR-23P's
        // override discipline, FR-23Q's sources, P2-2's weights); the
        // direct arm maps the grammar onto the core vocabulary.
        let (mut request, group) = match target {
            ConnectTarget::Group { group_id } => {
                let sources = PhysicalCountrySources {
                    explicit_request: modifiers.physical_country.as_deref(),
                    config: self.config.connection_groups.physical_country.as_deref(),
                    cached_location: cached_location.as_deref(),
                };
                // The configured REGIONAL default ranking (round 15,
                // P2): with no explicit `--by`, a regional group
                // (PaidLocationSelection) ranks under the operator's
                // configured default — a `latency` default actually
                // probes. Only the regional groups: a Proton-origin
                // group refuses overrides, and its declared policy
                // stands. ProtonScore (the default value) IS the
                // catalog default — pass None.
                let configured_regional_default = {
                    let ranking = self.config.connection_groups.regional_default_ranking;
                    (ranking != veilport_store::config::RegionalRanking::ProtonScore
                        && veilport_core::groups::group(group_id).is_some_and(|entry| {
                            entry.entitlement
                                == veilport_core::groups::GroupEntitlement::PaidLocationSelection
                        }))
                    .then(|| ranking.as_str().to_owned())
                };
                let ranking_override = modifiers.by.clone().or(configured_regional_default);
                let resolved = resolve_group(
                    group_id,
                    ranking_override.as_deref(),
                    &sources,
                    &self.balanced_weights(),
                )
                .map_err(group_error_to_rpc)?;
                // The PAID-LOCATION gate (Codex PR#9 round 5, P1): the
                // registry classifies every veilport:fastest-*
                // regional group as PaidLocationSelection — choosing a
                // location IS the paid capability, so a non-paid plan
                // refuses outright rather than relying on the per-server
                // tier filter (a region containing a tier-0 server
                // would otherwise select under a free account).
                if resolved.group.entitlement
                    == veilport_core::groups::GroupEntitlement::PaidLocationSelection
                    && entitlements
                        .as_ref()
                        .and_then(|snapshot| snapshot.plan_tier)
                        != Some(PlanTier::Paid)
                {
                    return Err(RpcError::new(
                        RpcErrorCode::EntitlementMissing,
                        "regional location selection requires a paid plan — this account's \
                         plan does not include choosing a location",
                    ));
                }
                let provenance = GroupProvenance {
                    group_id: group_id.clone(),
                    origin: resolved.group.origin.as_str().to_owned(),
                    policy_provenance: match resolved.policy_provenance {
                        PolicyProvenance::CatalogDefault => "catalog-default",
                        PolicyProvenance::DeclaredOverride => "declared-override",
                    }
                    .to_owned(),
                };
                let request = merge_group_modifiers(
                    group_id,
                    resolved.request,
                    modifiers,
                    required_features,
                    optional_features,
                    required_protocol,
                )?;
                (request, Some(provenance))
            }
            direct => (
                direct_request(
                    direct,
                    modifiers,
                    required_features,
                    optional_features,
                    required_protocol,
                    &self.balanced_weights(),
                )?,
                None,
            ),
        };

        // The configured SECURE CORE exclusions (round 15, P1): the
        // operator's excluded entry/exit jurisdictions union into
        // EVERY routed Secure Core request — direct and group-resolved
        // (max-security) — before filtering. Pre-fix the config was
        // composed by nothing and `select secure-core` returned routes
        // through configured-excluded countries.
        Self::union_configured_secure_core_exclusions(&mut request, &self.config);

        // The plan-feature capability gate (Codex PR#9 round 8, P1):
        // the fourth member of the request-gate family (the gateway
        // business gate, the paid-location gate, the PF composition) —
        // a request naming p2p/tor/secure-core under a plan without
        // the capability refuses typed BEFORE the core runs (the tier
        // stage stays the candidate filter; the pre-fix gap handed a

        // The plan-feature capability gate (Codex PR#9 round 8, P1):
        // the fourth member of the request-gate family (the gateway
        // business gate, the paid-location gate, the PF composition) —
        // a request naming p2p/tor/secure-core under a plan without
        // the capability refuses typed BEFORE the core runs (the tier
        // stage stays the candidate filter; the pre-fix gap handed a
        // free account a tier-0 P2P selection). Round 9: exact-SERVER
        // names classify from the catalog — no spelling bypasses.
        if let Some((capability, _)) =
            Self::unmet_capability(entitlements.as_ref(), &request, &catalog)
        {
            return Err(RpcError::new(
                RpcErrorCode::EntitlementMissing,
                format!(
                    "{capability} selection requires a paid plan — this account's plan does \
                     not include the {capability} capability"
                ),
            ));
        }

        // FR-23G's backend authority (Codex PR#9 round 9, P1): random
        // selection under a non-paid (or uncomposed) plan is
        // BACKEND-authorized — "For a free plan, Veilport must
        // request... backend-authorized random server changes" — the
        // registry's `proton-backend-when-required` annotation the
        // core's resolver test hands to this boundary. The backend
        // path lands with the session lane; until then local random
        // NEVER simulates it (fail-closed). Paid plans keep local
        // random — the authority binds when-required.
        if Self::random_requires_backend_authority(&request, entitlements.as_ref()) {
            return Err(RpcError::new(
                RpcErrorCode::NotImplemented,
                "random selection for a non-paid plan is backend-authorized (FR-23G — the \
                 registry's proton-backend-when-required authority); the backend \
                 change-server path lands with the session lane — local random serves \
                 paid plans",
            ));
        }

        // The paid-location gate's DIRECT arms (Codex PR#9 round 16,
        // P1): FR-23G permits a free plan only the fastest eligible
        // connection and backend-authorized random changes — naming a
        // location (country, state/region, city, or an exact server)
        // is the paid capability HOWEVER it is addressed. The r5 gate
        // covers the regional groups; these arms bypassed it, letting
        // a free account `select country GB` over tier-0 members —
        // locally simulated paid location selection. AFTER the
        // capability gate (an exact server naming a gated feature
        // keeps its more precise capability refusal); fail-closed
        // uncomposed (the family semantics); the per-server tier
        // stage stays the candidate filter for paid plans.
        let names_location = matches!(
            target,
            ConnectTarget::Country { .. }
                | ConnectTarget::State { .. }
                | ConnectTarget::City { .. }
                | ConnectTarget::Server { .. }
        );
        if names_location
            && entitlements
                .as_ref()
                .and_then(|snapshot| snapshot.plan_tier)
                != Some(PlanTier::Paid)
        {
            return Err(RpcError::new(
                RpcErrorCode::EntitlementMissing,
                "location selection requires a paid plan — a free plan selects the fastest \
                 eligible server and backend-authorized random changes only (FR-23G)",
            ));
        }

        // FR-23T's "when relevant": the physical country reports when
        // the group's semantics used it, or when the caller named it
        // explicitly (a named value is provenance the caller asked to
        // see even where no stage consumes it). The cached arm reads
        // the REQUEST-SCOPED value (round 12, P2) — the reported
        // country is the country that filtered.
        let used_physical_country = request.constraints.exclude_physical_country;
        let physical_country = if used_physical_country || modifiers.physical_country.is_some() {
            Self::physical_country_over(
                modifiers.physical_country.as_deref(),
                self.config.connection_groups.physical_country.as_deref(),
                cached_location.as_deref(),
            )
        } else {
            None
        };

        let mut context = SelectionContext {
            account_tier,
            port_forwarding_entitled: pf_entitled,
            port_forwarding_capable: pf_entitled.map(|_| Self::port_forwarding_capable(&catalog)),
            ..SelectionContext::default()
        };

        // A latency-dependent ranking probes first (FR-18): the
        // shortlist is hard-filter + official order, the run is bounded
        // by the U5 planner, and the merged table (reused priors plus
        // fresh answers) is what the ranking consumes.
        let latency_weighted = match &request.policy {
            RankingPolicy::Latency => true,
            RankingPolicy::Balanced { weights } => weights.latency > 0.0,
            _ => false,
        };
        if latency_weighted {
            let shortlist = self.probe_shortlist(&catalog, &request, &context);
            context.latency = self.probe_round(
                &catalog,
                etag.as_deref(),
                fetched_unix,
                catalog_seq,
                shortlist,
                request_deadline,
            );
        }

        // The random policy draws on OS entropy.
        if matches!(request.policy, RankingPolicy::Random) {
            context.random_entropy = Some(Self::os_entropy()?);
        }

        let outcome = veilport_core::selection::select(&catalog, &request, &context)
            .map_err(|error| selection_error_to_rpc_explained(error, &request))?;
        let winner = outcome
            .ranked
            .first()
            .ok_or_else(|| RpcError::new(RpcErrorCode::Internal, "selection returned no winner"))?;

        let selector = match &group {
            Some(provenance) => ResolvedSelector {
                target: "group".into(),
                detail: Some(provenance.group_id.clone()),
                policy: policy_token(&request.policy),
            },
            None => direct_selector(target, &request.policy),
        };

        let signals = &winner.signals;
        let provenance = if signals.weighted.is_some() {
            "weighted-breakdown"
        } else if signals.latency.is_some() {
            "probe-observed"
        } else {
            "catalog-only"
        };
        // FR-23T provenance derives from the RESOLVED request (round
        // 11, P2): the special targets inject their constraint and
        // groups merge theirs into the request the hard filters
        // actually enforced — the raw modifier arrays under-report
        // (`select p2p` used to answer `[]`). Order-preserving
        // DEDUPE: a modifier naming the target's injected constraint
        // (`select p2p --require p2p`) must not render twice (the
        // gate-review P2).
        let mut requested_features = Vec::new();
        for feature in request
            .constraints
            .required_features
            .iter()
            .chain(request.constraints.optional_features.iter())
        {
            let token = feature_token(*feature);
            if !requested_features.iter().any(|seen: &String| seen == token) {
                requested_features.push(token.to_owned());
            }
        }

        Ok(Box::new(SelectionResult {
            catalog: SelectionCatalogProvenance {
                server_catalog_etag: etag,
                server_catalog_fetched_unix: Some(fetched_unix),
                group_catalog_revision: group
                    .as_ref()
                    .map(|_| veilport_core::groups::catalog_revision().to_owned()),
            },
            group,
            selector,
            hard_filters: HardFiltersReport {
                considered: outcome.report.considered(),
                survivors: outcome.report.survivors(),
                stages: stage_reports(&outcome.report),
            },
            physical_country,
            winner: SelectedServer {
                id: winner.server.id.clone(),
                name: winner.server.name.clone(),
                entry_country: winner.server.entry_country.clone(),
                exit_country: winner.server.exit_country.clone(),
                city: winner.server.city.clone(),
                tier: winner.server.tier,
                signals: WinnerSignals {
                    provenance: provenance.to_owned(),
                    proton_score: signals.proton_score,
                    load: signals.load,
                    latency_ms: signals.latency.map(|latency| latency.as_millis() as u64),
                    weighted: signals.weighted.map(|breakdown| WeightedBreakdownWire {
                        load_term: breakdown.load_term,
                        latency_term: breakdown.latency_term,
                        stability_term: breakdown.stability_term,
                        feature_match_term: breakdown.feature_match_term,
                        history_term: breakdown.history_term,
                        total: breakdown.total,
                    }),
                },
            },
            requested_features,
            // FR-23T's difference (Codex PR#9 round 8, P2):
            // requested-but-not-applied. Required features are
            // satisfy-or-refuse (their difference is empty by
            // construction); the OPTIONAL arm is prefer-not-require —
            // the ranking may legitimately prefer a server lacking
            // one, and the difference REPORTS it through the core's
            // one evaluation vocabulary, never a hard-coded empty
            // claiming every request was satisfied. The
            // connection-plane family stays M4's (FR-23E's boundary).
            feature_difference: modifiers
                .optional_features
                .iter()
                .filter(|feature| {
                    !veilport_core::selection::feature_holds(
                        winner.server,
                        wire_feature(**feature),
                        &context,
                    )
                })
                .map(|feature| feature.as_str().to_owned())
                .collect(),
        }))
    }

    /// The built-in group catalog with FR-23S availability (the
    /// `GroupsList` body). Served from core's registry — no network
    /// beyond the entitlement snapshot (FR-23R), no hard-coded lists
    /// (FR-23I). NETWORK-FREE (Codex PR#9 round 4, P2): the built-in
    /// listing reads only local state (the registry + the cached
    /// catalog) — the entitlement tier comes from the CACHED snapshot
    /// when one exists and is unknown otherwise (the listing reports
    /// the honest unknown rather than initiating API traffic or
    /// blocking on a slow entitlement service).
    /// M6 1b: the connect composition's catalog half — the selection
    /// winner's ONLINE physicals as [`TunnelParams`]. The physical's
    /// DOMAIN rides as `server_name` (T-38: the local agent's TLS
    /// verification name — dropping it fails closed on DNS-SAN-only
    /// certificates); per-protocol endpoints come from
    /// `EntryPerProtocol` (a missing/empty Ports list defaults to the
    /// WireGuard port 51820), a legacy `EntryIP` maps to a UDP-only
    /// endpoint on the same port. Physicals without an X25519 key are
    /// skipped (not WireGuard-capable). Keyless params: LocalAgent
    /// production holds the client key in the encrypted cache
    /// (FR-32A), the engine's own key policy decides.
    pub fn tunnel_params(&self, winner_id: &str) -> Result<TunnelParams, RpcError> {
        let Some((_, _, catalog)) = self.cached_catalog()? else {
            return Err(RpcError::new(
                RpcErrorCode::NoEligibleServer,
                "no server catalog is cached yet — run `veilport servers refresh` first \
                 (selection reads the cache; it never fetches)",
            ));
        };
        let logical = catalog
            .logical_servers
            .iter()
            .find(|server| server.id == winner_id)
            .ok_or_else(|| {
                RpcError::new(
                    RpcErrorCode::NoEligibleServer,
                    format!(
                        "the selected server {winner_id} is not in the cached catalog \
                         (it changed under us — re-select)"
                    ),
                )
            })?;
        const WG_DEFAULT_PORT: u16 = 51820;
        let endpoint = |entry: &veilport_store::catalog::ProtocolEndpoint| -> Option<
            veilport_protocol::params::TransportEndpoint,
        > {
            let entry_ip = entry.ipv4.parse().ok()?;
            let mut ports = entry.ports.clone().unwrap_or_default();
            if ports.is_empty() {
                ports.push(WG_DEFAULT_PORT);
            }
            Some(veilport_protocol::params::TransportEndpoint { entry_ip, ports })
        };
        let mut peers = Vec::new();
        for (index, physical) in logical.servers.iter().filter(|p| p.is_online()).enumerate() {
            let Some(public_key_base64) = physical.x25519_public_key.clone() else {
                continue; // not WireGuard-capable
            };
            let (udp, tcp, tls) = match &physical.entry_per_protocol {
                Some(per_protocol) => (
                    per_protocol.wireguard_udp.as_ref().and_then(endpoint),
                    per_protocol.wireguard_tcp.as_ref().and_then(endpoint),
                    per_protocol.wireguard_tls.as_ref().and_then(endpoint),
                ),
                None => {
                    let udp = physical.entry_ip.as_ref().and_then(|ip| {
                        let entry_ip = ip.parse().ok()?;
                        Some(veilport_protocol::params::TransportEndpoint {
                            entry_ip,
                            ports: vec![WG_DEFAULT_PORT],
                        })
                    });
                    (udp, None, None)
                }
            };
            if udp.is_none() && tcp.is_none() && tls.is_none() {
                continue; // serves no WireGuard transport
            }
            peers.push(veilport_protocol::params::PeerParams {
                id: format!(
                    "{}/{}",
                    logical.id,
                    physical.id.as_deref().unwrap_or(index.to_string().as_str())
                ),
                public_key_base64,
                udp,
                tcp,
                tls,
                priority: index as i32,
                exit_label: Some(logical.name.clone()),
                server_name: (!physical.domain.is_empty()).then(|| physical.domain.clone()),
            });
        }
        if peers.is_empty() {
            return Err(RpcError::new(
                RpcErrorCode::NoEligibleServer,
                format!(
                    "the selected server {} has no online WireGuard-capable physical",
                    logical.id
                ),
            ));
        }
        Ok(TunnelParams {
            peers,
            protocol: veilport_protocol::Protocol::WireGuardUdp,
            network_available: true,
            client_private_key: None, // FR-32A: the encrypted cache holds it
            sni_strategy: Default::default(),
        })
    }

    pub fn groups_catalog(&self) -> Result<GroupsCatalog, RpcError> {
        let cached = self.cached_catalog()?;
        let weights = self.balanced_weights();
        // ONE entitlement snapshot for the whole response (round 18,
        // P2): every row's tier and allowance facts derive from the
        // same clone — a replacement or invalidation mid-listing can
        // no longer mix the old account's tier with the new account's
        // plan capabilities.
        let snapshot = self.entitlement.cached_snapshot();
        let groups = veilport_core::groups::all_groups()
            .iter()
            .map(|entry| {
                let availability = self.group_availability(
                    cached.as_ref().map(|(_, _, document)| document.as_ref()),
                    entry,
                    &weights,
                    snapshot.as_ref(),
                );
                group_summary(entry, availability)
            })
            .collect();
        Ok(GroupsCatalog {
            catalog_revision: veilport_core::groups::catalog_revision().to_owned(),
            taxonomy_revision: veilport_core::groups::taxonomy_revision().to_owned(),
            groups,
        })
    }

    /// One page of the typed server listing (redesign slice 4, NFR-40,
    /// FR-127RA): the cached catalog filtered, marked and sorted by the
    /// daemon, cut on a serialized-size budget
    /// ([`veilport_frontend_api::SERVER_PAGE_BYTES`]) so a page always
    /// fits one IPC frame.
    ///
    /// - The parsed catalog is the per-revision memo every selection
    ///   uses, so a page costs a filter and sort, not a reparse.
    /// - ONE entitlement snapshot marks the whole page (the
    ///   `groups_catalog` rule): no snapshot means nothing is marked
    ///   and `entitlement_known` is false, never a guessed plan.
    /// - A later page names the revision the first one reported; a
    ///   different cached revision refuses typed so the reader starts
    ///   again instead of stitching two catalogs together.
    /// - `fastest` (first page only) runs [`Self::resolve`], the same
    ///   selection `Select` and `connect fastest` run, so the listing's
    ///   pick and `select` never disagree (FR-127RA). The pick is
    ///   best-effort: its refusal (`NoEligibleServer`, no catalog, a
    ///   missing entitlement, ...) rides in `fastest_refusal` beside the
    ///   rows instead of failing the page.
    /// - Gateway (dedicated-server) logicals are not listed: they are
    ///   addressed by `connect gateway`, not by location.
    pub fn catalog_page(
        &self,
        filter: &veilport_frontend_api::ServerFilter,
        offset: u64,
        revision: Option<&veilport_frontend_api::CatalogRevision>,
        fastest: bool,
    ) -> Result<Box<veilport_frontend_api::ServerCatalogPage>, RpcError> {
        use veilport_frontend_api::{CatalogRevision, ServerCatalogPage, catalog::row_order};
        if let Some(country) = filter.country.as_deref()
            && veilport_core::selection::validate_country(country).is_err()
        {
            return Err(RpcError::new(
                RpcErrorCode::InvalidParams,
                format!(
                    "country `{country}` is not a canonical uppercase ISO 3166-1 alpha-2 code — \
                     non-canonical input refuses typed, never approximated"
                ),
            ));
        }
        let revision_changed = veilport_frontend_api::catalog_revision_changed;
        let snapshot = self.entitlement.cached_snapshot();
        let Some((etag, fetched_unix, document)) = self.cached_catalog()? else {
            if offset > 0 || revision.is_some() {
                return Err(revision_changed());
            }
            // No catalog: the pick refuses exactly as `select` does
            // without one, so "no catalog yet" is told apart from
            // "nothing to pick".
            let fastest_refusal = if fastest {
                self.fastest_under(filter, None).err()
            } else {
                None
            };
            return Ok(Box::new(ServerCatalogPage {
                revision: None,
                entitlement_known: snapshot.is_some(),
                rows: Vec::new(),
                next_offset: None,
                total_rows: 0,
                fastest: None,
                fastest_refusal,
            }));
        };
        let current = CatalogRevision { etag, fetched_unix };
        if revision.is_some_and(|expected| *expected != current) {
            return Err(revision_changed());
        }
        let pf_capable = Self::port_forwarding_capable(&document);
        let mut rows: Vec<veilport_frontend_api::ServerEntry> = document
            .logical_servers
            .iter()
            .filter(|logical| {
                !logical.is_gateway() && listing_matches(filter, logical, &pf_capable)
            })
            .map(|logical| server_entry(logical, snapshot.as_ref()))
            .collect();
        rows.sort_by(row_order);
        let total = rows.len();
        let start = usize::try_from(offset)
            .ok()
            .filter(|start| *start <= total)
            .ok_or_else(|| {
                RpcError::new(
                    RpcErrorCode::InvalidParams,
                    format!("server listing offset {offset} is past the listing's {total} rows"),
                )
            })?;
        // The byte budget: at least one row per page (a single row is
        // a few hundred bytes), then rows while the serialized total
        // stays inside the budget.
        let mut end = start;
        let mut used = 0usize;
        while end < total {
            let size = serde_json::to_vec(&rows[end]).map_or(usize::MAX, |bytes| bytes.len());
            if end > start && used.saturating_add(size) > veilport_frontend_api::SERVER_PAGE_BYTES {
                break;
            }
            used = used.saturating_add(size);
            end += 1;
        }
        // Best-effort: a refused pick never costs the rows (a free plan
        // browsing a paid-only country still sees them, locked).
        let (fastest, fastest_refusal) = if fastest && start == 0 {
            match self.fastest_under(filter, Some(&document)) {
                Ok(pick) => (Some(pick), None),
                Err(refusal) => (None, Some(refusal)),
            }
        } else {
            (None, None)
        };
        let page_rows = rows.drain(start..end).collect();
        Ok(Box::new(ServerCatalogPage {
            revision: Some(current),
            entitlement_known: snapshot.is_some(),
            rows: page_rows,
            next_offset: (end < total).then_some(end as u64),
            total_rows: total as u64,
            fastest,
            fastest_refusal,
        }))
    }

    /// FR-127RA's `--fastest`: the server [`Self::resolve`] picks under
    /// the listing's filters.
    /// - A Secure Core filter selects from the Secure Core fleet (the
    ///   routed target, exit pinned to the country filter): the
    ///   location targets rank the Standard fleet only.
    /// - Otherwise the target is the city when one is given (other
    ///   countries with a same-named city excluded), else the country,
    ///   else fastest.
    /// - The features are required and the load cap rides along.
    /// - The pick must be one of the listing's own rows: a winner the
    ///   listing would not show (a city filter the target cannot
    ///   express, for instance) refuses `NoEligibleServer` instead of
    ///   recommending a server outside the results.
    fn fastest_under(
        &self,
        filter: &veilport_frontend_api::ServerFilter,
        document: Option<&CatalogDocument>,
    ) -> Result<SelectedServer, RpcError> {
        let mut modifiers = SelectionModifiers {
            required_features: filter.features.clone(),
            max_load: filter.max_load,
            ..SelectionModifiers::default()
        };
        let secure_core = filter.features.contains(&SelectionFeature::SecureCore);
        let target = match (filter.country.as_deref(), filter.city.as_deref()) {
            (country, _) if secure_core => ConnectTarget::SecureCore {
                entry_country: None,
                exit_country: country.map(str::to_owned),
            },
            (country, Some(city)) => {
                if let Some(country) = country
                    && let Some(document) = document
                {
                    modifiers.excluded_countries = document
                        .logical_servers
                        .iter()
                        .filter(|logical| {
                            city_matches(logical.city.as_deref(), city)
                                && logical.exit_country != country
                                && veilport_core::selection::validate_country(&logical.exit_country)
                                    .is_ok()
                        })
                        .map(|logical| logical.exit_country.clone())
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                }
                ConnectTarget::City {
                    city: city.to_owned(),
                }
            }
            (Some(country), None) => ConnectTarget::Country {
                country: country.to_owned(),
            },
            (None, None) => ConnectTarget::Fastest,
        };
        let winner = self.resolve(&target, &modifiers)?.winner.clone();
        if let Some(document) = document {
            let pf_capable = Self::port_forwarding_capable(document);
            let listed = document.logical_servers.iter().any(|logical| {
                logical.id == winner.id
                    && !logical.is_gateway()
                    && listing_matches(filter, logical, &pf_capable)
            });
            if !listed {
                return Err(RpcError::new(
                    RpcErrorCode::NoEligibleServer,
                    format!(
                        "the fastest pick `{}` is not among the listed servers, so no \
                         fastest server is offered for these filters",
                        winner.name
                    ),
                ));
            }
        }
        Ok(winner)
    }

    /// One group's FR-23S availability: resolve + hard-filter over the
    /// cached catalog (no ranking — availability is not an ordering
    /// question, so the official missing-score refusal cannot pollute
    /// it). The account-entitlement tier composes like every select
    /// (FR-23P): a paid-location group under a free account reports
    /// the precise `account-tier` reason, never a false "available".
    /// The CALLER's snapshot is the sole entitlement source (round
    /// 18, P2 — one clone per response, never a mid-listing reread).
    fn group_availability(
        &self,
        catalog: Option<&CatalogDocument>,
        entry: &veilport_core::groups::GroupEntry,
        weights: &WeightedSignals,
        entitlements: Option<&VpnEntitlements>,
    ) -> GroupAvailability {
        let Some(catalog) = catalog else {
            return GroupAvailability {
                available: false,
                reason: Some("no-catalog".into()),
            };
        };
        // The GROUP-LEVEL entitlement gate (Codex PR#9 round 6, P2):
        // a PaidLocationSelection group is unavailable to non-paid
        // plans regardless of member tiers — resolve() refuses the
        // same request, and availability must agree with it (the
        // tier-0-in-region shape read available under a cached free
        // snapshot even though selecting it refuses). The caller's
        // snapshot is the network-free source; None (no snapshot)
        // leaves the tier unknown — the paid-location answer is then
        // unknown-unavailable, never a false available.
        if entry.entitlement == veilport_core::groups::GroupEntitlement::PaidLocationSelection {
            let paid = entitlements.map(|snapshot| snapshot.plan_tier == Some(PlanTier::Paid));
            match paid {
                Some(true) => {}
                Some(false) => {
                    return GroupAvailability {
                        available: false,
                        reason: Some("entitlement".into()),
                    };
                }
                None => {
                    return GroupAvailability {
                        available: false,
                        reason: Some("entitlement-composition-missing".into()),
                    };
                }
            }
        }
        let account_tier = Self::account_tier(entitlements);
        let cached_country = self.cached_location_country();
        let sources = PhysicalCountrySources {
            explicit_request: None,
            config: self.config.connection_groups.physical_country.as_deref(),
            cached_location: cached_country.as_deref(),
        };
        // No v1 group carries a PF constraint; the composition stays
        // uncomposed so a future PF-requiring group reports the
        // missing-composition reason rather than passing.
        let context = SelectionContext {
            account_tier,
            ..SelectionContext::default()
        };
        match resolve_group(entry.id, None, &sources, weights) {
            Ok(mut resolved) => {
                // The configured SC-exclusion twin (round 15's gate
                // review): the listing evaluates the SAME unioned
                // request resolve() filters — never available while
                // connecting refuses.
                Self::union_configured_secure_core_exclusions(&mut resolved.request, &self.config);
                // The capability gate's availability twin (Codex
                // PR#9 round 8): a group whose resolved request names
                // a plan-gated capability (the secure-core group's
                // routed target; any p2p/tor constraint a group
                // merges) reports the SAME entitlement reasons
                // resolve() refuses with — availability agrees with
                // the gate (the round-6 invariant), read from the
                // CALLER's snapshot (the listing's network-free
                // contract — round 18, P2: ONE clone per response,
                // never a mid-listing reread). The same snapshot
                // feeds both twins: a concurrent invalidation between
                // two reads could make them disagree.
                if let Some((_, allowance)) =
                    Self::unmet_capability(entitlements, &resolved.request, catalog)
                {
                    return unavailable(if allowance.is_some() {
                        "entitlement"
                    } else {
                        "entitlement-composition-missing"
                    });
                }
                // FR-23G's authority twin (round 9): random selection
                // under a non-paid plan is backend-authorized —
                // resolve() refuses it locally, and availability
                // reports the same from the caller's snapshot (never
                // a false available while connecting refuses).
                if Self::random_requires_backend_authority(&resolved.request, entitlements) {
                    return unavailable("backend-selection-required");
                }
                match veilport_core::selection::filter_candidates(
                    catalog,
                    &resolved.request,
                    &context,
                ) {
                    Ok((survivors, _)) if !survivors.is_empty() => GroupAvailability {
                        available: true,
                        reason: None,
                    },
                    Ok((_, report)) => {
                        // FR-23S's "precise entitlement" reason, keyed on
                        // the LAST eliminating stage (round 20, P2): the
                        // stage that emptied what survived everything
                        // else names the availability answer. Tier: the
                        // account-tier stage (upgrade advice — pre-fix an
                        // ANY-tier test blamed tier even when the
                        // surviving tier-0 rows died at protocol, where
                        // upgrading would not help). Protocol (round 19):
                        // no SELECTABLE member under the current plan
                        // speaks the protocol (the gate review's
                        // plan-relative reading — tier-killed members
                        // never reached the stage).
                        let last_eliminating = report
                            .stages()
                            .iter()
                            .rev()
                            .find(|(_, count)| *count > 0)
                            .map(|(stage, _)| *stage);
                        if last_eliminating
                            == Some(veilport_core::selection::FilterStage::AccountTier)
                        {
                            unavailable("account-tier")
                        } else if last_eliminating
                            == Some(veilport_core::selection::FilterStage::ProtocolCompatibility)
                        {
                            unavailable("protocol-unavailable")
                        } else {
                            unavailable("no-eligible-server")
                        }
                    }
                    Err(SelectionError::PhysicalCountryRequired) => {
                        unavailable("physical-country-required")
                    }
                    Err(SelectionError::RequiresEntitlementComposition) => {
                        unavailable("entitlement-composition-missing")
                    }
                    Err(_) => unavailable("no-eligible-server"),
                }
            }
            // Registry-internal resolution failures (none constructible
            // from the frozen catalog with a None override) stay in the
            // no-eligible-server family.
            Err(_) => unavailable("no-eligible-server"),
        }
    }

    /// One group's full definition (the `GroupShow` body); the typed
    /// unknown-group refusal rides InvalidParams.
    pub fn group_details(&self, id: &str) -> Result<Box<GroupDetails>, RpcError> {
        let Some(entry) = veilport_core::groups::group(id) else {
            return Err(RpcError::new(
                RpcErrorCode::InvalidParams,
                format!("unknown group `{id}`: not part of the canonical catalog"),
            ));
        };
        let weights = self.balanced_weights();
        // One snapshot for the whole evaluation (round 18, P2).
        let snapshot = self.entitlement.cached_snapshot();
        let availability = self.group_availability(
            self.cached_catalog()?
                .as_ref()
                .map(|(_, _, document)| document.as_ref()),
            entry,
            &weights,
            snapshot.as_ref(),
        );
        let (target, target_detail) = group_target_render(&entry.target);
        Ok(Box::new(GroupDetails {
            summary: group_summary(entry, availability),
            immutable: entry.immutable,
            connection_type: entry.connection_type.map(|kind| kind.as_str().to_owned()),
            target,
            target_detail,
            protocol_override: entry.protocol_override.map(protocol_token),
            connection_overrides: entry
                .connection_overrides
                .iter()
                .map(|(key, value)| [(*key).to_owned(), (*value).to_owned()])
                .collect(),
            selection_authority: entry
                .selection_authority
                .map(|authority| (*authority).to_owned()),
            sources: entry
                .sources
                .iter()
                .map(|source| (*source).to_owned())
                .collect(),
        }))
    }
}

/// The unavailable arm's constructor (keeps the match above flat).
/// A logical server's availability for the listing: online needs the
/// catalog's online status AND an online physical (the core's online
/// stages); a reported-offline logical or one whose physicals are all
/// down is maintenance; no status is unknown (never online, FR-13B).
fn server_status(
    logical: &veilport_store::catalog::LogicalServer,
) -> veilport_frontend_api::ServerStatus {
    use veilport_frontend_api::ServerStatus;
    match logical.is_online() {
        None => ServerStatus::Unknown,
        Some(false) => ServerStatus::Maintenance,
        Some(true) if logical.servers.iter().any(|physical| physical.is_online()) => {
            ServerStatus::Online
        }
        Some(true) => ServerStatus::Maintenance,
    }
}

/// The city comparison the listing shares with selection's city
/// target: ASCII case-insensitive, so the rows and the fastest pick
/// agree on what a city filter means.
fn city_matches(logical_city: Option<&str>, wanted: &str) -> bool {
    logical_city.is_some_and(|city| city.eq_ignore_ascii_case(wanted))
}

/// Whether a logical server passes the listing's filters. Feature
/// tokens evaluate like selection's required-features stage: the
/// catalog bits, Secure Core by the routed shape or the bit, and port
/// forwarding by the per-server capability set.
fn listing_matches(
    filter: &veilport_frontend_api::ServerFilter,
    logical: &veilport_store::catalog::LogicalServer,
    pf_capable: &BTreeSet<String>,
) -> bool {
    if !filter.include_offline
        && server_status(logical) != veilport_frontend_api::ServerStatus::Online
    {
        return false;
    }
    if filter
        .country
        .as_deref()
        .is_some_and(|country| logical.exit_country != country)
    {
        return false;
    }
    if filter
        .city
        .as_deref()
        .is_some_and(|city| !city_matches(logical.city.as_deref(), city))
    {
        return false;
    }
    if let Some(max) = filter.max_load {
        let within = logical
            .load
            .and_then(|load| u8::try_from(load).ok())
            .is_some_and(|load| load <= max);
        if !within {
            return false;
        }
    }
    filter.features.iter().all(|feature| match feature {
        SelectionFeature::SecureCore => {
            logical.is_secure_core_route() || logical.features.secure_core()
        }
        SelectionFeature::P2p => logical.features.p2p(),
        SelectionFeature::Tor => logical.features.tor(),
        SelectionFeature::Streaming => logical.features.streaming(),
        SelectionFeature::Ipv6 => logical.features.ipv6(),
        SelectionFeature::PortForwarding => pf_capable.contains(&logical.id),
    })
}

/// One listing row, marked against the caller's ONE entitlement
/// snapshot: a tier above the account's is `account-tier`; a
/// plan-gated capability (Secure Core, P2P, Tor) the plan does not
/// include is `plan-feature` (the same allowances the selection gate
/// reads). No snapshot marks nothing.
fn server_entry(
    logical: &veilport_store::catalog::LogicalServer,
    entitlements: Option<&VpnEntitlements>,
) -> veilport_frontend_api::ServerEntry {
    use veilport_frontend_api::{ServerFeatureFlags, ServerLock};
    let secure_core = logical.is_secure_core_route() || logical.features.secure_core();
    let locked = entitlements.and_then(|snapshot| {
        let tier = SelectionEngine::account_tier(Some(snapshot));
        if tier.is_some_and(|tier| logical.tier > tier) {
            return Some(ServerLock::AccountTier);
        }
        let allowances = &snapshot.features;
        let gated = (secure_core && allowances.secure_core != Some(true))
            || (logical.features.p2p() && allowances.p2p != Some(true))
            || (logical.features.tor() && allowances.tor != Some(true));
        gated.then_some(ServerLock::PlanFeature)
    });
    veilport_frontend_api::ServerEntry {
        id: logical.id.clone(),
        name: logical.name.clone(),
        entry_country: logical.entry_country.clone(),
        exit_country: logical.exit_country.clone(),
        city: logical.city.clone(),
        state: logical.state.clone(),
        load: logical.load.and_then(|load| u8::try_from(load).ok()),
        tier: logical.tier,
        features: ServerFeatureFlags {
            secure_core,
            tor: logical.features.tor(),
            p2p: logical.features.p2p(),
            streaming: logical.features.streaming(),
            ipv6: logical.features.ipv6(),
            restricted: logical.features.restricted(),
        },
        status: server_status(logical),
        locked,
    }
}

fn unavailable(reason: &str) -> GroupAvailability {
    GroupAvailability {
        available: false,
        reason: Some(reason.to_owned()),
    }
}

/// One registry entry's [`GroupSummary`] projection — the one mapping
/// the `GroupsList` row and the `GroupShow` summary share, so a
/// registry field lands in exactly one place (the FilterStage::STAGES
/// precedent).
fn group_summary(
    entry: &veilport_core::groups::GroupEntry,
    availability: GroupAvailability,
) -> GroupSummary {
    GroupSummary {
        id: entry.id.to_owned(),
        label: entry.label.to_owned(),
        origin: entry.origin.as_str().to_owned(),
        definition_source: entry.definition_source.as_str().to_owned(),
        entitlement: entry.entitlement.as_str().to_owned(),
        ranking_policy: entry.ranking_policy.as_str().to_owned(),
        allowed_ranking_overrides: entry
            .allowed_ranking_overrides
            .iter()
            .map(|policy| policy.as_str().to_owned())
            .collect(),
        availability,
    }
}

/// The transport executor (FR-19B): TCP connect-timing under the
/// default `tcp-udp` transport. The `icmp` opt-in is a config VALUE
/// this build honors fail-closed: the raw-socket executor is not wired
/// (CAP_NET_RAW is never assumed), so every probe observes nothing and
/// the latency ranking refuses on its data requirement — never a
/// fabricated RTT.
///
/// The executor also carries the round's TOTAL deadline (the Codex
/// PR-9 bound): each probe's timeout SHRINKS to the remaining budget
/// (a single in-flight connect cannot overrun the round), and the
/// `cancelled` seam `run_planned` polls between endpoints stops the
/// run at the deadline — the answered prefix survives, the unprobed
/// fall to the FR-18 shortlist boundary.
struct TransportExecutor<'a> {
    transport: ProbeTransport,
    timeout: Duration,
    endpoints: BTreeMap<String, SocketAddr>,
    connect: &'a (dyn Fn(SocketAddr, Duration) -> Option<Duration> + Sync),
    /// When the whole round expires.
    round_deadline: Instant,
}

impl ProbeExecutor for TransportExecutor<'_> {
    fn probe(&self, endpoint: &str) -> Option<Duration> {
        match self.transport {
            ProbeTransport::TcpUdp => {
                // No logging here: the id→address mapping is never
                // written to the log (the PR-3 review's sec item).
                let addr = self.endpoints.get(endpoint)?;
                let remaining = self
                    .round_deadline
                    .saturating_duration_since(Instant::now());
                let timeout = self.timeout.min(remaining);
                (self.connect)(*addr, timeout)
            }
            ProbeTransport::Icmp => None,
        }
    }

    fn cancelled(&self) -> bool {
        Instant::now() >= self.round_deadline
    }
}

/// Resolves a logical id to the probe endpoint (an online physical's
/// per-protocol IPv4 + port). Only TCP-COMPATIBLE mappings resolve
/// (TCP, then TLS) — the connector is a TCP handshake
/// (`TcpStream::connect_timeout`), and a UDP mapping's port cannot
/// complete one on a real network (round 11 made TCP-first; round
/// 14, P1 dropped the UDP last resort entirely: a guaranteed-fail
/// handshake only burned the round's timeout budget — a UDP-only
/// physical is honestly UNRESOLVED, the no-observation path). The
/// legacy `EntryIP` shape falls back to port 443 (TCP-compatible).
/// Unresolvable ids return `None` — absent data, never a guess.
fn probe_endpoint(catalog: &CatalogDocument, logical_id: &str) -> Option<SocketAddr> {
    let server = catalog
        .logical_servers
        .iter()
        .find(|server| server.id == logical_id)?;
    for physical in server.servers.iter().filter(|p| p.is_online()) {
        if let Some(map) = physical.entry_per_protocol.as_ref() {
            for endpoint in [map.wireguard_tcp.as_ref(), map.wireguard_tls.as_ref()]
                .into_iter()
                .flatten()
            {
                // A port-less endpoint map is skipped, not fatal: the
                // next protocol's map may carry one.
                if let Some(port) = endpoint.ports.as_ref().and_then(|ports| ports.first()) {
                    return format!("{}:{}", endpoint.ipv4, port).parse().ok();
                }
            }
        }
        if let Some(ip) = physical.entry_ip.as_deref() {
            return format!("{ip}:443").parse().ok();
        }
    }
    None
}

/// Maps the wire feature vocabulary onto the core's.
/// Whether a selection request is ENTITLEMENT-GATED (M6 S2): its
/// answer can turn on a paid capability the cached snapshot may no
/// longer reflect, so a stale snapshot is refreshed (inside the
/// fetch floor). Ungated = a generic target (fastest, random,
/// country, state, city) carrying no paid-feature constraint — any
/// cached snapshot answers it, so the default connect path never
/// adds an upstream read once the first snapshot exists. Named
/// servers, special classes, gateways, Secure Core, groups and
/// profiles are gated (conservative: the tier decides them).
fn entitlement_gated(target: &ConnectTarget, modifiers: &SelectionModifiers) -> bool {
    let generic = matches!(
        target,
        ConnectTarget::Fastest
            | ConnectTarget::Random
            | ConnectTarget::Country { .. }
            | ConnectTarget::State { .. }
            | ConnectTarget::City { .. }
    );
    let paid_feature = modifiers
        .required_features
        .iter()
        .chain(modifiers.optional_features.iter())
        .any(|feature| !matches!(feature, SelectionFeature::Ipv6));
    !generic || paid_feature
}

fn wire_features(
    required: &[SelectionFeature],
    optional: &[SelectionFeature],
) -> (Vec<FeatureConstraint>, Vec<FeatureConstraint>) {
    (
        required.iter().copied().map(wire_feature).collect(),
        optional.iter().copied().map(wire_feature).collect(),
    )
}

/// Maps ONE wire feature token onto the core's vocabulary (the
/// slice-level [`wire_features`] and the FR-23T difference report
/// share this — one mapping, never a second table).
fn wire_feature(feature: SelectionFeature) -> FeatureConstraint {
    match feature {
        SelectionFeature::P2p => FeatureConstraint::P2p,
        SelectionFeature::Tor => FeatureConstraint::Tor,
        SelectionFeature::SecureCore => FeatureConstraint::SecureCore,
        SelectionFeature::Streaming => FeatureConstraint::Streaming,
        SelectionFeature::Ipv6 => FeatureConstraint::Ipv6,
        SelectionFeature::PortForwarding => FeatureConstraint::PortForwarding,
    }
}

/// The inverse map (the FR-23T requested-features provenance over
/// the RESOLVED request's constraints — same tokens `as_str` emits,
/// one table each way).
fn feature_token(feature: FeatureConstraint) -> &'static str {
    match feature {
        FeatureConstraint::P2p => "p2p",
        FeatureConstraint::Tor => "tor",
        FeatureConstraint::SecureCore => "secure-core",
        FeatureConstraint::Streaming => "streaming",
        FeatureConstraint::Ipv6 => "ipv6",
        FeatureConstraint::PortForwarding => "port-forwarding",
    }
}

/// Maps the wire protocol vocabulary onto the core's.
fn wire_protocol(protocol: Option<SelectionProtocol>) -> Option<ProtocolConstraint> {
    protocol.map(|protocol| match protocol {
        SelectionProtocol::WireguardUdp => ProtocolConstraint::WireguardUdp,
        SelectionProtocol::WireguardTcp => ProtocolConstraint::WireguardTcp,
        SelectionProtocol::Stealth => ProtocolConstraint::Stealth,
    })
}

fn protocol_token(protocol: ProtocolConstraint) -> String {
    match protocol {
        ProtocolConstraint::WireguardUdp => "wireguard-udp",
        ProtocolConstraint::WireguardTcp => "wireguard-tcp",
        ProtocolConstraint::Stealth => "stealth",
    }
    .to_owned()
}

/// Merges the §9.3 selection-plane modifiers into a group-resolved
/// request (FR-23P's user-controlled stages, the Codex PR-9 P1:
/// pre-fix the group arm used `resolved.request` unchanged — every
/// parsed modifier was silently dropped while the result echoed it).
///
/// Precedence, per FR-23P's stage discipline:
///
/// - **Exclusions** (country/state/city/server): UNION — the group's
///   own lists and the user's both eliminate (either refusing is a
///   silent downgrade of an explicit user constraint).
/// - **Required/optional features**: UNION — the group's constraints
///   and the user's must all hold.
/// - **Protocol**: the group's declared override is its official
///   semantics (T-33's `RankingOverrideForbidden` precedent —
///   request-time overrides may not change them); a user protocol
///   that CONFLICTS with a declared override is a typed refusal
///   naming both — never a silent drop of either side. With no
///   declared override, the user's protocol applies.
///
/// The physical-country and ranking modifiers do not pass through
/// here: `--physical-country` composes through FR-23Q's sources and
/// `--by` through the registry's override discipline inside
/// [`resolve_group`] — both BEFORE this merge.
fn merge_group_modifiers(
    group_id: &str,
    request: SelectionRequest,
    modifiers: &SelectionModifiers,
    required_features: Vec<FeatureConstraint>,
    optional_features: Vec<FeatureConstraint>,
    required_protocol: Option<ProtocolConstraint>,
) -> Result<SelectionRequest, RpcError> {
    // The protocol precedence first: a conflicting pair refuses typed
    // before anything is merged (the refusal describes the conflict,
    // not a half-merged request).
    if let (Some(declared), Some(requested)) =
        (request.constraints.required_protocol, required_protocol)
        && declared != requested
    {
        return Err(RpcError::new(
            RpcErrorCode::InvalidParams,
            format!(
                "group `{group_id}` declares the `{}` protocol override but the request requires \
                 `{}` — a group's declared protocol is its official semantics (FR-23P); pass the \
                 matching protocol or select the target directly",
                protocol_token(declared),
                protocol_token(requested)
            ),
        ));
    }
    let mut request = request;
    request
        .constraints
        .excluded_countries
        .extend(modifiers.excluded_countries.iter().cloned());
    request
        .constraints
        .excluded_states
        .extend(modifiers.excluded_states.iter().cloned());
    request
        .constraints
        .excluded_cities
        .extend(modifiers.excluded_cities.iter().cloned());
    request
        .constraints
        .excluded_servers
        .extend(modifiers.excluded_servers.iter().cloned());
    // The per-request Secure Core exclusions (round 16, P2): unioned
    // onto the group's request — FR-23F refuses them typed if the
    // group's target is not routed Secure Core.
    request
        .constraints
        .excluded_entry_countries
        .extend(modifiers.excluded_entry_countries.iter().cloned());
    request
        .constraints
        .excluded_exit_countries
        .extend(modifiers.excluded_exit_countries.iter().cloned());
    request
        .constraints
        .required_features
        .extend(required_features);
    request
        .constraints
        .optional_features
        .extend(optional_features);
    // Union for protocol: the declared override (when one exists) kept,
    // the user's applied otherwise — the conflict arm above already
    // refused every disagreeing pair.
    if request.constraints.required_protocol.is_none() {
        request.constraints.required_protocol = required_protocol;
    }
    // FR-127RA: the caller's load cap rides the group's request too.
    request.constraints.max_load = modifiers.max_load;
    Ok(request)
}

/// The direct-target arm: the PRD 9.2 grammar mapped onto the core
/// vocabulary. `--by` parses through the core's mode vocabulary (the
/// forbidden throughput signals reject typed there); a balanced policy
/// runs under the composed weights (P2-2).
fn direct_request(
    target: &ConnectTarget,
    modifiers: &SelectionModifiers,
    required_features: Vec<FeatureConstraint>,
    optional_features: Vec<FeatureConstraint>,
    required_protocol: Option<ProtocolConstraint>,
    balanced_weights: &WeightedSignals,
) -> Result<SelectionRequest, RpcError> {
    let policy = match (target, modifiers.by.as_deref()) {
        (_, Some(mode)) => RankingPolicy::parse(mode).map_err(selection_error_to_rpc)?,
        (ConnectTarget::Random, None) => RankingPolicy::Random,
        _ => RankingPolicy::Official,
    };
    let policy = match policy {
        RankingPolicy::Balanced { .. } => RankingPolicy::Balanced {
            weights: *balanced_weights,
        },
        other => other,
    };
    let (core_target, extra_required) = match target {
        ConnectTarget::Fastest | ConnectTarget::Random => (Target::Fastest, Vec::new()),
        ConnectTarget::Country { country } => (Target::Country(country.clone()), Vec::new()),
        ConnectTarget::State { state_or_region } => {
            (Target::State(state_or_region.clone()), Vec::new())
        }
        ConnectTarget::City { city } => (Target::City(city.clone()), Vec::new()),
        ConnectTarget::Server { server } => (Target::Server(server.clone()), Vec::new()),
        ConnectTarget::Gateway { gateway } => (Target::Gateway(gateway.clone()), Vec::new()),
        ConnectTarget::Special { class } => (
            Target::Fastest,
            vec![match class {
                SpecialClass::P2p => FeatureConstraint::P2p,
                SpecialClass::Tor => FeatureConstraint::Tor,
            }],
        ),
        ConnectTarget::SecureCore {
            entry_country,
            exit_country,
        } => (
            Target::SecureCore {
                entry_country: entry_country.clone(),
                exit_country: exit_country.clone(),
            },
            Vec::new(),
        ),
        ConnectTarget::Group { .. } => {
            unreachable!("the group arm resolves through the registry before this mapping")
        }
        ConnectTarget::Profile { profile } => {
            return Err(RpcError::new(
                RpcErrorCode::NotImplemented,
                format!(
                    "profile targets land in milestone 6 (profile `{profile}` cannot be \
                     resolved by the selection surface)"
                ),
            ));
        }
    };
    let mut required_features = required_features;
    required_features.extend(extra_required);
    Ok(SelectionRequest {
        target: core_target,
        policy,
        constraints: Constraints {
            excluded_countries: modifiers.excluded_countries.clone(),
            excluded_states: modifiers.excluded_states.clone(),
            excluded_cities: modifiers.excluded_cities.clone(),
            excluded_servers: modifiers.excluded_servers.clone(),
            // The per-request Secure Core exclusions (round 16, P2 —
            // FR-23C over the wire): the core's own FR-23F rule
            // refuses them typed under any non-Secure-Core target.
            excluded_entry_countries: modifiers.excluded_entry_countries.clone(),
            excluded_exit_countries: modifiers.excluded_exit_countries.clone(),
            required_features,
            optional_features,
            required_protocol,
            max_load: modifiers.max_load,
            ..Constraints::default()
        },
    })
}

/// The direct-target selector rendering (the group arm renders its
/// own).
fn direct_selector(target: &ConnectTarget, policy: &RankingPolicy) -> ResolvedSelector {
    let (token, detail) = match target {
        ConnectTarget::Fastest => ("fastest", None),
        ConnectTarget::Random => ("random", None),
        ConnectTarget::Country { country } => ("country", Some(country.clone())),
        ConnectTarget::State { state_or_region } => ("state", Some(state_or_region.clone())),
        ConnectTarget::City { city } => ("city", Some(city.clone())),
        ConnectTarget::Server { server } => ("server", Some(server.clone())),
        ConnectTarget::Gateway { gateway } => ("gateway", Some(gateway.clone())),
        ConnectTarget::Special { class } => (
            match class {
                SpecialClass::P2p => "p2p",
                SpecialClass::Tor => "tor",
            },
            None,
        ),
        ConnectTarget::SecureCore {
            entry_country,
            exit_country,
        } => (
            "secure-core",
            Some(match (entry_country, exit_country) {
                (Some(entry), Some(exit)) => format!("{entry}->{exit}"),
                (Some(entry), None) => format!("{entry}->fastest"),
                (None, Some(exit)) => format!("fastest->{exit}"),
                (None, None) => "fastest->fastest".to_owned(),
            }),
        ),
        ConnectTarget::Group { group_id } => ("group", Some(group_id.clone())),
        ConnectTarget::Profile { profile } => ("profile", Some(profile.clone())),
    };
    ResolvedSelector {
        target: token.to_owned(),
        detail,
        policy: policy_token(policy),
    }
}

/// The policy token for the selector rendering.
fn policy_token(policy: &RankingPolicy) -> String {
    match policy {
        RankingPolicy::Official => "official",
        RankingPolicy::Balanced { .. } => "balanced",
        RankingPolicy::LowestLoad => "load",
        RankingPolicy::Latency => "latency",
        RankingPolicy::Random => "random",
    }
    .to_owned()
}

/// The group target's rendering for `group show`.
fn group_target_render(target: &GroupTarget) -> (String, Option<String>) {
    match target {
        GroupTarget::Fastest {
            exclude_physical_country,
        } => (
            "fastest".to_owned(),
            exclude_physical_country.then(|| "excluding-physical-country".to_owned()),
        ),
        GroupTarget::FastestInCountry { country } => {
            ("fastest-in-country".to_owned(), Some((*country).to_owned()))
        }
        GroupTarget::FastestInRegion { region } => {
            ("fastest-in-region".to_owned(), Some((*region).to_owned()))
        }
        GroupTarget::Random => ("random".to_owned(), None),
        GroupTarget::SecureCore {
            entry_country,
            exit_country,
        } => (
            "secure-core".to_owned(),
            Some(format!("{entry_country}->{exit_country}")),
        ),
    }
}

/// Maps a group-resolution refusal onto the RPC taxonomy.
fn group_error_to_rpc(error: veilport_core::groups::GroupError) -> RpcError {
    RpcError::new(RpcErrorCode::InvalidParams, error.to_string())
}

/// The FR-22 report's nonzero stages in evaluation order — the ONE
/// projection behind both wire forms (the result's typed
/// [`HardFiltersReport`] and the refusal `details` payload below), so
/// the two can never disagree about which stages carry what.
fn stage_reports(report: &veilport_core::selection::EliminationReport) -> Vec<StageReport> {
    report
        .stages()
        .iter()
        .filter(|(_, eliminated)| *eliminated > 0)
        .map(|(stage, eliminated)| StageReport {
            stage: stage.to_string(),
            eliminated: *eliminated,
        })
        .collect()
}

/// The FR-22 elimination report as `details` JSON (the structured
/// no-eligible-server payload).
fn report_details(
    report: &veilport_core::selection::EliminationReport,
) -> Option<serde_json::Value> {
    Some(serde_json::json!({
        "considered": report.considered(),
        "survivors": report.survivors(),
        "stages": stage_reports(report),
    }))
}

/// Maps the pure core's typed refusals onto the RPC taxonomy (PRD
/// 9.8).
fn selection_error_to_rpc(error: SelectionError) -> RpcError {
    match error {
        SelectionError::ConstraintsNotSatisfied { report } => RpcError {
            code: RpcErrorCode::NoEligibleServer,
            message: format!("no eligible server: {report}"),
            details: report_details(&report),
        },
        SelectionError::ExactServerUnavailable { name, stage } => RpcError {
            code: RpcErrorCode::NoEligibleServer,
            message: format!(
                "exact server `{name}` is not selectable ({stage}): exact requests never fall \
                 back to another server"
            ),
            details: Some(serde_json::json!({
                "stage": stage.to_string(),
                "server": name,
            })),
        },
        SelectionError::OfficialScoreUnavailable { .. }
        | SelectionError::LatencyDataUnavailable { .. } => {
            RpcError::new(RpcErrorCode::NoEligibleServer, error.to_string())
        }
        SelectionError::PhysicalCountryRequired => {
            RpcError::new(RpcErrorCode::InvalidParams, error.to_string())
        }
        SelectionError::RequiresEntitlementComposition => RpcError {
            code: RpcErrorCode::EntitlementMissing,
            message: format!(
                "{}: the entitlement adapter is not installed (the session lane wires it); \
                 the seam refuses typed rather than guessing",
                error
            ),
            details: None,
        },
        SelectionError::RandomEntropyRequired => RpcError::new(
            RpcErrorCode::Internal,
            "the daemon failed to supply the random policy's entropy",
        ),
        SelectionError::UnsupportedRankingSignal { .. }
        | SelectionError::InvalidRankingMode(_)
        | SelectionError::InvalidWeights(_)
        | SelectionError::InvalidCountry(_)
        | SelectionError::StandardFleetFeatureContradiction
        | SelectionError::SecureCoreEntryEqualsExit { .. }
        | SelectionError::SecureCoreOnlyConstraints => {
            RpcError::new(RpcErrorCode::InvalidParams, error.to_string())
        }
    }
}

/// [`selection_error_to_rpc`] with the request's context attached:
/// the dedicated `SecureCoreUnavailable` code for an unsatisfiable
/// routed Secure Core request (round 13, P2 — the taxonomy defines
/// it, exit 17; the generic NoEligibleServer/exit 5 hid it), and the
/// PF capability explanation (PF means a P2P server) when the
/// request carried the port-forwarding constraint (the bare FR-22
/// report says "required-features" without saying WHY nothing
/// passed). Both derive from the RESOLVED request — the authority
/// the gates and the provenance already read. The FR-22 report rides
/// `details` in every arm.
fn selection_error_to_rpc_explained(error: SelectionError, request: &SelectionRequest) -> RpcError {
    let pf_requested = request
        .constraints
        .required_features
        .contains(&FeatureConstraint::PortForwarding)
        || request
            .constraints
            .optional_features
            .contains(&FeatureConstraint::PortForwarding);
    if let SelectionError::ConstraintsNotSatisfied { ref report } = error {
        // The dedicated PROTOCOL refusal (round 19, P2): when the
        // LAST eliminating stage is the protocol stage, protocol is
        // what emptied the pool that survived everything else — the
        // failure is a protocol incompatibility, exit 18, never the
        // generic NoEligibleServer (exit 5). The FR-22 report still
        // rides details; a protocol-eliminated SC request reads this
        // too (the eliminating stage names the more precise reason).
        if report
            .stages()
            .iter()
            .rev()
            .find(|(_, eliminated)| *eliminated > 0)
            .is_some_and(|(stage, _)| {
                *stage == veilport_core::selection::FilterStage::ProtocolCompatibility
            })
        {
            return RpcError {
                code: RpcErrorCode::ProtocolUnavailable,
                message: format!("no eligible server speaks the required protocol: {report}"),
                details: report_details(report),
            };
        }
        if matches!(request.target, Target::SecureCore { .. }) {
            let mut message = format!("no Secure Core route satisfies the request: {report}");
            if pf_requested {
                message.push_str(
                    "; the port-forwarding constraint eliminated every candidate — \
                     port forwarding is offered only on P2P servers (FR-87)",
                );
            }
            return RpcError {
                code: RpcErrorCode::SecureCoreUnavailable,
                message,
                details: report_details(report),
            };
        }
        if pf_requested {
            let mut enriched = RpcError::new(
                RpcErrorCode::NoEligibleServer,
                format!(
                    "no eligible server: {report}; the port-forwarding constraint \
                     applies — port forwarding is offered only on P2P servers \
                     (FR-87), so the target must include one that satisfies \
                     the rest of the request"
                ),
            );
            enriched.details = report_details(report);
            return enriched;
        }
    }
    selection_error_to_rpc(error)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use veilport_frontend_api::SelectionFeature;
    use veilport_frontend_api::SelectionProtocol;

    /// A synthetic catalog body: 6 logicals over 5 countries — GB pair
    /// (scores invert loads), CH, a Secure Core CH→SE route, a P2P GB
    /// server, and JP (Asia) for the regional groups. Every physical
    /// is online with WireGuard-UDP and TCP-probeable WireGuard-TCP
    /// endpoints on TEST-NET-1 (never routable — the injected connect
    /// seam decides answers, never the network; NO TLS endpoint —
    /// the stealth tests' absence contract).
    fn catalog_body() -> String {
        // A test fixture row (one logical per call; the arity is the row).
        #[allow(clippy::too_many_arguments)]
        fn logical(
            id: &str,
            name: &str,
            entry: &str,
            exit: &str,
            tier: i8,
            features: u64,
            load: i8,
            score: f32,
        ) -> serde_json::Value {
            serde_json::json!({
                "ID": id, "Name": name, "City": "City", "State": null,
                "EntryCountry": entry, "ExitCountry": exit, "Domain": null,
                "Tier": tier, "Features": features, "Status": 1,
                "Load": load, "Score": score, "HostCountry": null,
                "GatewayName": null, "Translations": null,
                "Servers": [{
                    "ID": format!("{id}-p0"), "EntryIP": null, "ExitIP": null,
                    "Domain": "phys.example", "Status": 1, "Label": "",
                    "X25519PublicKey": null, "Signature": null, "Generation": null,
                    "ServicesDownReason": null,
                    "EntryPerProtocol": {
                        "WireGuardUDP": { "IPv4": "192.0.2.10", "Ports": [51820] },
                        "WireGuardTCP": { "IPv4": "192.0.2.10", "Ports": [443] },
                        "WireGuardTLS": null,
                        "OpenVPNUDP": null, "OpenVPNTCP": null
                    }
                }]
            })
        }
        serde_json::json!({
            "Code": 1000, "Error": "", "StatusID": "test-status",
            "LogicalServers": [
                logical("id-GB#1", "GB#1", "GB", "GB", 0, 0, 20, 1.05),
                logical("id-GB#2", "GB#2", "GB", "GB", 0, 0, 80, 2.00),
                logical("id-CH#10", "CH#10", "CH", "CH", 2, 0, 42, 1.40),
                logical("id-CH-SE#1", "CH-SE#1", "CH", "SE", 2, 1, 30, 1.10),
                logical("id-GB-P2P", "GB-P2P", "GB", "GB", 0, 4, 10, 1.20),
                logical("id-JP#1", "JP#1", "JP", "JP", 2, 0, 50, 1.50),
            ]
        })
        .to_string()
    }

    /// The engine under test: the planted catalog served past the
    /// fs_trust walk (the F1 chown-seam precedent — the walk itself is
    /// root-gated by design and pinned by the store/S9 suites; these
    /// walls pin COMPOSITION), an injectable clock, and an injectable
    /// connect seam.
    fn engine_over(
        config: SystemConfig,
        now_ms: u64,
        connect: impl Fn(SocketAddr, Duration) -> Option<Duration> + Send + Sync + 'static,
    ) -> SelectionEngine {
        let mut engine = SelectionEngine::new(
            Arc::new(config),
            Path::new("/hermetic-unused"),
            Path::new("/hermetic-unused"),
            Arc::default(),
        );
        engine.now_ms = Box::new(move || now_ms);
        engine.connect = Box::new(connect);
        engine.catalog_read = Box::new(|| {
            Ok(Some(Arc::new(CachedCatalog {
                schema_version: 1,
                etag: Some("\"test-rev-1\"".to_owned()),
                fetched_unix: 1_771_000_000,
                body: catalog_body(),
            })))
        });
        engine.location_read = Box::new(|| Ok(None));
        engine
    }

    /// As [`engine_over`], with a location cache answering `country`.
    fn engine_with_location(config: SystemConfig, country: &'static str) -> SelectionEngine {
        let mut engine = engine_over(config, 1_000_000, never_answers);
        engine.location_read = Box::new(move || {
            Ok(Some(CachedLocation {
                schema_version: 1,
                fetched_unix: 1_771_000_000,
                ip: String::new(),
                country: country.to_owned(),
                isp: String::new(),
                latitude: None,
                longitude: None,
            }))
        });
        engine
    }

    /// An engine with NO cached catalog (the nothing-yet state).
    fn engine_without_catalog() -> SelectionEngine {
        let mut engine = engine_over(SystemConfig::default(), 1_000_000, never_answers);
        engine.catalog_read = Box::new(|| Ok(None));
        engine
    }

    /// M6 1b: the winner→physicals→TunnelParams join. One online
    /// keyed physical (whose Ports list is null — the WG default
    /// port applies), one OFFLINE, one KEYLESS: exactly the first
    /// becomes a peer, its Domain riding as server_name (T-38), the
    /// params keyless (FR-32A — the cache holds the client key).
    #[test]
    fn m6_tunnel_params_joins_the_winners_online_keyed_physicals() {
        // A RAW literal (a json! nesting this deep hits the macro
        // recursion limit): one online keyed physical (Ports null —
        // the WG default applies), one offline, one keyless.
        let body = r#"{"Code":1000,"Error":"","StatusID":"t","LogicalServers":[{"ID":"id-CH#10","Name":"CH#10","City":null,"State":null,"EntryCountry":"CH","ExitCountry":"CH","Domain":null,"Tier":2,"Features":0,"Status":1,"Load":10,"Score":1.0,"HostCountry":null,"GatewayName":null,"Translations":null,"Servers":[{"ID":"p-online","EntryIP":null,"ExitIP":null,"Domain":"ch-10.protonvpn.net","Status":1,"Label":"","X25519PublicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","Signature":null,"Generation":null,"ServicesDownReason":null,"EntryPerProtocol":{"WireGuardUDP":{"IPv4":"192.0.2.10","Ports":null},"WireGuardTCP":{"IPv4":"192.0.2.10","Ports":[443]},"WireGuardTLS":null,"OpenVPNUDP":null,"OpenVPNTCP":null}},{"ID":"p-offline","EntryIP":null,"ExitIP":null,"Domain":"off.protonvpn.net","Status":0,"Label":"","X25519PublicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","Signature":null,"Generation":null,"ServicesDownReason":null,"EntryPerProtocol":null},{"ID":"p-keyless","EntryIP":"198.51.100.7","ExitIP":null,"Domain":"keyless.protonvpn.net","Status":1,"Label":"","X25519PublicKey":null,"Signature":null,"Generation":null,"ServicesDownReason":null,"EntryPerProtocol":null}]}]}"#.to_string();
        let mut engine = engine_over(SystemConfig::default(), 1_000_000, never_answers);
        engine.catalog_read = Box::new(move || {
            Ok(Some(Arc::new(CachedCatalog {
                schema_version: 1,
                etag: Some("\"t\"".to_owned()),
                fetched_unix: 1_771_000_000,
                body: body.clone(),
            })))
        });

        let params = engine.tunnel_params("id-CH#10").expect("the join");
        assert_eq!(params.peers.len(), 1, "offline and keyless physicals skip");
        let peer = &params.peers[0];
        assert_eq!(peer.id, "id-CH#10/p-online");
        assert_eq!(
            peer.server_name.as_deref(),
            Some("ch-10.protonvpn.net"),
            "T-38: the Domain rides as the agent's TLS name"
        );
        assert_eq!(
            peer.udp.as_ref().expect("udp").ports,
            vec![51820],
            "a null Ports list defaults to the WireGuard port"
        );
        assert_eq!(peer.tcp.as_ref().expect("tcp").ports, vec![443]);
        assert!(peer.tls.is_none());
        assert_eq!(peer.exit_label.as_deref(), Some("CH#10"));
        assert!(
            params.client_private_key.is_none(),
            "FR-32A: production LocalAgent is keyless"
        );
        assert!(matches!(
            params.protocol,
            veilport_protocol::Protocol::WireGuardUdp
        ));

        // The refusals: no catalog, and a winner the cache no longer
        // knows (it changed under us).
        let error = engine_without_catalog()
            .tunnel_params("id-CH#10")
            .unwrap_err();
        assert!(error.message.contains("no server catalog is cached"));
        let error = engine.tunnel_params("id-MISSING").unwrap_err();
        assert!(error.message.contains("changed under us"));

        // A logical whose ONLY physical is offline-and-keyless refuses
        // typed (no WireGuard-capable candidate at all).
        let bare = r#"{"Code":1000,"Error":"","StatusID":"t","LogicalServers":[{"ID":"id-X#1","Name":"X#1","City":null,"State":null,"EntryCountry":"X","ExitCountry":"X","Domain":null,"Tier":0,"Features":0,"Status":1,"Load":1,"Score":1.0,"HostCountry":null,"GatewayName":null,"Translations":null,"Servers":[{"ID":"p","EntryIP":null,"ExitIP":null,"Domain":"x.example","Status":1,"Label":"","X25519PublicKey":null,"Signature":null,"Generation":null,"ServicesDownReason":null,"EntryPerProtocol":null}]}]}"#.to_string();
        let mut engine = engine_over(SystemConfig::default(), 1_000_000, never_answers);
        engine.catalog_read = Box::new(move || {
            Ok(Some(Arc::new(CachedCatalog {
                schema_version: 1,
                etag: Some("\"t\"".to_owned()),
                fetched_unix: 1_771_000_000,
                body: bare.clone(),
            })))
        });
        let error = engine.tunnel_params("id-X#1").unwrap_err();
        assert!(
            error
                .message
                .contains("no online WireGuard-capable physical")
        );
    }

    fn default_engine() -> SelectionEngine {
        engine_over(SystemConfig::default(), 1_000_000, never_answers)
    }

    fn never_answers(_addr: SocketAddr, _timeout: Duration) -> Option<Duration> {
        None
    }

    fn modifiers() -> SelectionModifiers {
        SelectionModifiers::default()
    }

    fn country(code: &str) -> ConnectTarget {
        ConnectTarget::Country {
            country: code.to_owned(),
        }
    }

    fn server(name: &str) -> ConnectTarget {
        ConnectTarget::Server {
            server: name.to_owned(),
        }
    }

    /// One group's FR-23S availability from a listing (the refactor
    /// close pass: the find-chain repeated across the availability
    /// tests).
    fn availability_of(listing: &GroupsCatalog, id: &str) -> GroupAvailability {
        listing
            .groups
            .iter()
            .find(|group| group.id == id)
            .unwrap_or_else(|| panic!("group `{id}` is listed"))
            .availability
            .clone()
    }

    /// The happy path: a direct official select over the planted
    /// catalog answers with the FULL FR-23T field set — the revisions,
    /// the resolved selector, the FR-22 report, and the winning server
    /// with its catalog-only signals.
    #[test]
    fn direct_official_select_carries_the_fr23t_field_set() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(&country("GB"), &modifiers())
            .expect("the planted catalog selects");
        assert_eq!(
            result.catalog.server_catalog_etag.as_deref(),
            Some("\"test-rev-1\"")
        );
        assert_eq!(
            result.catalog.server_catalog_fetched_unix,
            Some(1_771_000_000)
        );
        assert!(result.catalog.group_catalog_revision.is_none());
        assert!(result.group.is_none());
        assert_eq!(result.selector.target, "country");
        assert_eq!(result.selector.detail.as_deref(), Some("GB"));
        assert_eq!(result.selector.policy, "official");
        assert_eq!(result.winner.name, "GB#1", "official = score ascending");
        assert_eq!(result.winner.signals.provenance, "catalog-only");
        assert_eq!(result.winner.signals.proton_score, Some(1.05));
        assert_eq!(result.hard_filters.considered, 6);
        assert_eq!(
            result.hard_filters.survivors, 3,
            "GB#1, GB#2, and the P2P GB server"
        );
        // The non-GB logicals: the SC route charges to server-type
        // (first eliminating stage), the other two to geography.
        assert!(
            result
                .hard_filters
                .stages
                .iter()
                .any(|stage| stage.stage == "target-geography" && stage.eliminated == 2)
        );
        assert!(
            result
                .hard_filters
                .stages
                .iter()
                .any(|stage| stage.stage == "server-type" && stage.eliminated == 1)
        );
        assert!(result.physical_country.is_none());
        assert!(result.feature_difference.is_empty());
    }

    /// No cached catalog: the typed refusal telling the caller to
    /// refresh — selection never fabricates an empty catalog (FR-23R).
    #[test]
    fn select_without_a_cached_catalog_refuses_typed() {
        let engine = engine_without_catalog();
        let error = engine
            .resolve(&country("GB"), &modifiers())
            .expect_err("nothing is cached");
        assert_eq!(error.code, RpcErrorCode::NoEligibleServer);
        assert!(
            error.message.contains("no server catalog is cached"),
            "guidance to refresh: {error}"
        );
    }

    /// FR-23H at the daemon: a PF request with NO entitlement adapter
    /// installed (the session lane's cell is empty) is the typed
    /// missing-composition refusal — never a pass, never a guess.
    /// (A FASTEST target: the round-16 location gate would otherwise
    /// refuse a direct location target first.)
    #[test]
    fn pf_request_refuses_the_missing_composition_without_an_adapter() {
        let engine = default_engine();
        let error = engine
            .resolve(
                &ConnectTarget::Fastest,
                &SelectionModifiers {
                    required_features: vec![SelectionFeature::PortForwarding],
                    ..modifiers()
                },
            )
            .expect_err("the uncomposed seam must refuse");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(
            error.message.contains("port-forwarding"),
            "the refusal names the constraint: {error}"
        );
        assert!(
            error.message.contains("capability"),
            "the refusal names BOTH uncomposed seams: {error}"
        );
    }

    /// FR-87 at the daemon (M6 3b): under an INSTALLED paid entitlement,
    /// the P2P-derived capability set keeps ONLY the P2P server — the
    /// required-features stage eliminates the two non-P2P GB servers.
    #[test]
    fn pf_request_under_a_paid_entitlement_selects_the_p2p_server() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(
                &country("GB"),
                &SelectionModifiers {
                    required_features: vec![SelectionFeature::PortForwarding],
                    ..modifiers()
                },
            )
            .expect("the P2P server is port-forwarding capable");
        assert_eq!(result.winner.name, "GB-P2P");
        assert!(
            result
                .hard_filters
                .stages
                .iter()
                .any(|stage| stage.stage == "required-features" && stage.eliminated == 2),
            "the two non-P2P GB servers fail the PF stage: {:?}",
            result.hard_filters.stages
        );
    }

    /// FR-87's refusal: a target with no P2P server eliminates every
    /// candidate at the PF stage — the refusal explains that port
    /// forwarding needs a P2P server, and the FR-22 report rides
    /// `details`.
    #[test]
    fn pf_request_without_a_p2p_server_explains_the_capability() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let error = engine
            .resolve(
                &country("CH"),
                &SelectionModifiers {
                    required_features: vec![SelectionFeature::PortForwarding],
                    ..modifiers()
                },
            )
            .expect_err("no CH server is P2P");
        assert_eq!(error.code, RpcErrorCode::NoEligibleServer);
        assert!(
            error.message.contains("port-forwarding") && error.message.contains("P2P"),
            "the capability explanation: {error}"
        );
        let details = error.details.expect("the FR-22 report rides details");
        assert!(
            details["stages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|stage| stage["stage"] == "required-features" && stage["eliminated"] != 0),
            "the PF stage is named: {details}"
        );
    }

    /// An installed FREE entitlement refuses at the feature stage with
    /// the entitlement-first explanation (the capability question is
    /// never reached for an unentitled account). (A FASTEST target:
    /// the round-16 location gate would otherwise refuse a direct
    /// location target first.)
    #[test]
    fn pf_request_under_a_free_entitlement_refuses_on_entitlement() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = engine
            .resolve(
                &ConnectTarget::Fastest,
                &SelectionModifiers {
                    required_features: vec![SelectionFeature::PortForwarding],
                    ..modifiers()
                },
            )
            .expect_err("an unentitled account must refuse");
        assert_eq!(error.code, RpcErrorCode::NoEligibleServer);
        let details = error.details.expect("the report rides details");
        assert!(
            details["stages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|stage| stage["stage"] == "required-features")
        );
    }

    /// Codex PR#9 round 7 (P2, the deadline clamp): the entitlement
    /// wait shares resolve()'s ONE request deadline — the CONFIGURED
    /// budget (6 s default; validation permits 9.5 s) only TIGHTENS
    /// the wait, never extends it past the deadline's remainder. A
    /// never-landing adapter under a nearly-spent deadline refuses at
    /// the remainder (fail-closed), not at the full budget — pre-fix
    /// the 6 s wait overran the 9 s deadline toward the IPC client's
    /// 10 s timeout before selection or reply work began.
    #[test]
    fn entitlement_wait_clamps_to_the_shared_request_deadline() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(NeverLandingEntitlements));
        let deadline = Instant::now() + Duration::from_millis(250);
        let start = Instant::now();
        let error = engine
            .entitlement_composition(deadline, true)
            .expect_err("the deadline's remainder bounds the wait");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(2_000),
            "the wait clamps to the deadline's ~250 ms remainder (measured {elapsed:?}; the \
             pre-fix wait blocked the full configured 6 s budget, past the 9 s deadline)"
        );
    }

    /// The clamp never LOOSENS the wait (the other min() arm): when
    /// the deadline leaves ample room, the CONFIGURED budget still
    /// bounds it — here the 250 ms validation floor under a 60 s
    /// deadline, so the refusal arrives only after the budget spent.
    #[test]
    fn entitlement_wait_keeps_the_configured_budget_when_the_deadline_is_far() {
        let mut config = SystemConfig::default();
        config.server_selection.entitlement_fetch_budget_ms = 250;
        let engine = engine_over(config, 1_000_000, never_answers);
        engine
            .entitlement()
            .install(Arc::new(NeverLandingEntitlements));
        let deadline = Instant::now() + Duration::from_secs(60);
        let start = Instant::now();
        let error = engine
            .entitlement_composition(deadline, true)
            .expect_err("the configured budget still bounds the wait");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(240),
            "the full configured 250 ms budget elapsed before the refusal (measured \
             {elapsed:?})"
        );
        // The upper bound pins the min()'s OTHER arm: a mutant that
        // DROPS the configured budget (deadline replaces it) would
        // park this waiter the full 60 s deadline.
        assert!(
            elapsed < Duration::from_millis(2_000),
            "the configured budget (not the far deadline) bounds the wait (measured \
             {elapsed:?})"
        );
    }

    /// Codex PR#9 round 8 (P1, the capability gate): a FREE account's
    /// plan does not include the p2p/tor/secure-core capabilities
    /// (`FeatureAllowances`: `Some(plan is paid)`; the parity
    /// vocabulary `servers.p2p|tor|secure-core: entitlement: paid`) —
    /// a request NAMING one refuses typed (FR-23S's precise
    /// entitlement error), the same family shape as the gateway
    /// business gate and the paid-location gate. Pre-fix the tier
    /// stage was the only gate, so the fixture's tier-0 GB-P2P handed
    /// a free account a successful P2P selection.
    #[test]
    fn free_account_cannot_select_the_p2p_special_class() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = engine
            .resolve(
                &ConnectTarget::Special {
                    class: SpecialClass::P2p,
                },
                &modifiers(),
            )
            .expect_err("the free plan does not include the p2p capability");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(
            error.message.contains("p2p capability"),
            "the refusal names the capability: {error}"
        );
    }

    /// M6 slice 2: the connect path's PF entitlement (FR-7) is the
    /// tri-state the feature validator needs — composed, or honestly
    /// unknown, never guessed. No adapter installed → `Unknown`; a
    /// paid snapshot → `Known(true)`; a free one → `Known(false)`; an
    /// UNUSABLE snapshot (no VPN access) propagates the composition's
    /// typed refusal instead of answering at all.
    #[test]
    fn port_forwarding_entitlement_is_composed_or_unknown_never_guessed() {
        use crate::features::PortForwardingEntitlement;

        let engine = default_engine();
        assert_eq!(
            engine.port_forwarding_entitlement().unwrap(),
            PortForwardingEntitlement::Unknown,
            "no adapter installed proves nothing"
        );

        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        assert_eq!(
            engine.port_forwarding_entitlement().unwrap(),
            PortForwardingEntitlement::Known(true)
        );

        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        assert_eq!(
            engine.port_forwarding_entitlement().unwrap(),
            PortForwardingEntitlement::Known(false)
        );

        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::no_access()));
        let error = engine
            .port_forwarding_entitlement()
            .expect_err("an unusable snapshot never answers");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
    }

    /// The `--require` arm of the same gate.
    #[test]
    fn free_account_cannot_require_tor() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = engine
            .resolve(
                &ConnectTarget::Fastest,
                &SelectionModifiers {
                    required_features: vec![SelectionFeature::Tor],
                    ..modifiers()
                },
            )
            .expect_err("requiring tor is naming the capability");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(error.message.contains("tor capability"), "{error}");
    }

    /// The `--prefer` arm (BOTH arms gate — the PF precedent: an
    /// optional request still weights ranking toward the capability,
    /// and the winner can carry it).
    #[test]
    fn free_account_cannot_prefer_p2p() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = engine
            .resolve(
                &ConnectTarget::Fastest,
                &SelectionModifiers {
                    optional_features: vec![SelectionFeature::P2p],
                    ..modifiers()
                },
            )
            .expect_err("preferring p2p is naming the capability");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
    }

    /// The routed Secure Core target names the secure-core capability.
    /// Pre-fix a free account reached the TIER stage's
    /// no-eligible-server refusal — the wrong error family for a plan
    /// gate (FR-23S: the precise entitlement error).
    #[test]
    fn free_account_cannot_select_secure_core_routing() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = engine
            .resolve(
                &ConnectTarget::SecureCore {
                    entry_country: None,
                    exit_country: None,
                },
                &modifiers(),
            )
            .expect_err("secure-core routing is a paid capability");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(
            error.message.contains("secure-core capability") && error.message.contains("paid plan"),
            "the refusal names the capability and the plan: {error}"
        );
    }

    /// PAID keeps every special selection (the non-regression arm of
    /// the gate).
    #[test]
    fn paid_account_keeps_special_selections() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let p2p = engine
            .resolve(
                &ConnectTarget::Special {
                    class: SpecialClass::P2p,
                },
                &modifiers(),
            )
            .expect("the paid plan includes p2p");
        assert_eq!(p2p.winner.name, "GB-P2P");
        let secure_core = engine
            .resolve(
                &ConnectTarget::SecureCore {
                    entry_country: None,
                    exit_country: None,
                },
                &modifiers(),
            )
            .expect("the paid plan includes secure-core routing");
        assert_eq!(secure_core.winner.name, "CH-SE#1");
    }

    /// The family semantics (gateway, regional, PF): no composed
    /// snapshot → fail-closed — the fourth member of the gate family
    /// refuses uncomposed capability requests too. Pre-fix the
    /// login-free p2p special selected GB-P2P.
    #[test]
    fn specials_without_a_composed_snapshot_refuse_fail_closed() {
        let engine = default_engine();
        let error = engine
            .resolve(
                &ConnectTarget::Special {
                    class: SpecialClass::P2p,
                },
                &modifiers(),
            )
            .expect_err("an uncomposed snapshot cannot prove the capability");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
    }

    /// Availability AGREES with the capability gate (the round-6
    /// invariant: never visible-available while connecting refuses):
    /// the secure-core group reads the entitlement reasons under a
    /// missing and a free cached snapshot, and available under a paid
    /// one.
    #[test]
    fn special_group_availability_agrees_with_the_capability_gate() {
        // No snapshot: unknown entitlement, fail-closed.
        let engine = default_engine();
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:max-security",
        );
        assert!(!availability.available);
        assert_eq!(
            availability.reason.as_deref(),
            Some("entitlement-composition-missing")
        );

        // A FREE cached snapshot (one resolve primes the cache — the
        // round-6 pattern): the precise entitlement reason.
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let _ = engine.resolve(&country("CH"), &modifiers());
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:max-security",
        );
        assert!(!availability.available);
        assert_eq!(
            availability.reason.as_deref(),
            Some("entitlement"),
            "free plans read the entitlement reason, never a false available"
        );

        // A PAID cached snapshot: available.
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        engine
            .resolve(&country("GB"), &modifiers())
            .expect("the paid resolve primes the cache");
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:max-security",
        );
        assert!(availability.available);
    }

    /// Codex PR#9 round 8 (P2, the difference): optional features
    /// never eliminate (they feed the feature-match term), so the
    /// winner may legitimately lack one — FR-23T's
    /// `feature_difference` must REPORT it, never a hard-coded empty
    /// vector claiming every request was satisfied.
    #[test]
    fn optional_features_absent_from_the_winner_report_their_difference() {
        // Streaming carries no plan allowance (not in the gate's
        // vocabulary) — a login-free selection succeeds and the
        // winner lacks the bit: the difference says so.
        let engine = default_engine();
        let result = engine
            .resolve(
                &ConnectTarget::Fastest,
                &SelectionModifiers {
                    optional_features: vec![SelectionFeature::Streaming],
                    ..modifiers()
                },
            )
            .expect("optional features never eliminate");
        assert_eq!(result.winner.name, "GB#1", "official order");
        assert_eq!(
            result.feature_difference,
            vec!["streaming".to_owned()],
            "the requested-but-absent optional feature is reported"
        );

        // The p2p arm under a PAID plan (the gate passes): the
        // official-order winner GB#1 lacks the p2p bit GB-P2P carries.
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(
                &ConnectTarget::Fastest,
                &SelectionModifiers {
                    optional_features: vec![SelectionFeature::P2p],
                    ..modifiers()
                },
            )
            .expect("the paid plan may prefer p2p");
        assert_eq!(result.winner.name, "GB#1");
        assert_eq!(
            result.feature_difference,
            vec!["p2p".to_owned()],
            "preferred-but-absent is provenance, not silence"
        );
    }

    /// Codex PR#9 round 9 (P1, exact-name parity): the r5 gateway
    /// lesson generalized — an exact name must not bypass the
    /// capability gate `select p2p` enforces; the named logical's
    /// gated bits classify from the catalog. Pre-fix
    /// `select server GB-P2P` selected under a FREE account (the
    /// tier-0 logical carries no constraint for `unmet_capability`
    /// to see).
    #[test]
    fn free_account_cannot_name_a_p2p_logical_exactly() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = engine
            .resolve(&server("GB-P2P"), &modifiers())
            .expect_err("naming the p2p logical exactly is still a p2p selection");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(
            error.message.contains("p2p capability"),
            "the refusal names the classified capability: {error}"
        );

        // The secure-core logical by name: the gate precedes the core
        // (pre-fix this read the tier stage's no-eligible-server —
        // the wrong error family for a plan gate).
        let error = engine
            .resolve(&server("CH-SE#1"), &modifiers())
            .expect_err("naming the secure-core logical exactly is a secure-core selection");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(error.message.contains("secure-core capability"), "{error}");

        // PAID keeps the exact names (the non-regression arm).
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(&server("GB-P2P"), &modifiers())
            .expect("the paid plan includes p2p");
        assert_eq!(result.winner.name, "GB-P2P");
    }

    /// The classification hardening (round 9's gate review): the
    /// store parses no name-uniqueness constraint and the core's
    /// exact arm matches EVERY same-named logical, so classification
    /// must fold across all of them (first-match would let a later
    /// duplicate carry the p2p bit past a free account) — and Secure
    /// Core classifies by the core's own fleet vocabulary (the
    /// routed shape OR the bit: a tier-0 bit-less CH→SE logical IS
    /// a Secure Core server). Pre-hardening both named shapes
    /// SELECTED under a free account.
    #[test]
    fn exact_name_classification_folds_duplicates_and_route_shapes() {
        let logical = |id: &str, name: &str, entry: &str, exit: &str, features: u64| {
            serde_json::json!({
                "ID": id, "Name": name, "City": "City", "State": null,
                "EntryCountry": entry, "ExitCountry": exit, "Domain": null,
                "Tier": 0, "Features": features, "Status": 1,
                "Load": 10, "Score": 1.0, "HostCountry": null,
                "GatewayName": null, "Translations": null,
                "Servers": [{
                    "ID": format!("{id}-p0"), "EntryIP": null, "ExitIP": null,
                    "Domain": "phys.example", "Status": 1, "Label": "",
                    "X25519PublicKey": null, "Signature": null, "Generation": null,
                    "ServicesDownReason": null,
                    "EntryPerProtocol": {
                        "WireGuardUDP": { "IPv4": "192.0.2.10", "Ports": [51820] },
                        "WireGuardTCP": { "IPv4": "192.0.2.10", "Ports": [443] },
                        "WireGuardTLS": null,
                        "OpenVPNUDP": null, "OpenVPNTCP": null
                    }
                }]
            })
        };
        let body = serde_json::json!({
            "Code": 1000, "Error": "", "StatusID": "test-status",
            "LogicalServers": [
                // A duplicate name whose SECOND entry carries the p2p
                // bit (both tier 0 — first-match classification passes
                // a free account).
                logical("dup-a", "DUP#1", "GB", "GB", 0),
                logical("dup-b", "DUP#1", "GB", "GB", 4),
                // A tier-0 bit-less ROUTED logical: Secure Core by
                // shape.
                logical("route-a", "CH-XX#1", "CH", "SE", 0),
            ]
        })
        .to_string();
        let mut engine = default_engine();
        engine.catalog_read = Box::new(move || {
            Ok(Some(Arc::new(CachedCatalog {
                schema_version: 1,
                etag: Some("\"test-rev-1\"".to_owned()),
                fetched_unix: 1_771_000_000,
                body: body.clone(),
            })))
        });
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));

        let error = engine
            .resolve(&server("DUP#1"), &modifiers())
            .expect_err("the duplicate's second entry carries the p2p bit");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(
            error.message.contains("p2p capability"),
            "the fold classified the duplicate: {error}"
        );

        let error = engine
            .resolve(&server("CH-XX#1"), &modifiers())
            .expect_err("the routed shape is Secure Core, bit or no bit");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(
            error.message.contains("secure-core capability"),
            "the fleet vocabulary classified the route: {error}"
        );
    }

    /// Codex PR#9 round 9 (P1, FR-23G): random selection for a
    /// non-paid plan is BACKEND-authorized — "For a free plan,
    /// Veilport must request... backend-authorized random server
    /// changes" — the registry's `proton-backend-when-required`
    /// authority the core's resolver test explicitly hands to the
    /// daemon boundary. The backend path lands with the session
    /// lane; local random NEVER simulates it (fail-closed until
    /// then). Paid plans keep local random ("when-required").
    #[test]
    fn free_plan_random_is_backend_authorized_not_local() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = engine
            .resolve(&ConnectTarget::Random, &modifiers())
            .expect_err("free-plan random is backend-authorized");
        assert_eq!(error.code, RpcErrorCode::NotImplemented);
        assert!(
            error.message.contains("backend"),
            "the refusal names the authority: {error}"
        );

        // The random-country GROUP (the registry entry carrying the
        // authority annotation).
        let error = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "proton:random-country".into(),
                },
                &modifiers(),
            )
            .expect_err("the group's authority annotation is honored");
        assert_eq!(error.code, RpcErrorCode::NotImplemented);
    }

    /// The family semantics: an uncomposed snapshot cannot prove the
    /// paid plan local random is entitled to — fail-closed.
    #[test]
    fn random_without_a_composed_snapshot_refuses_fail_closed() {
        let engine = default_engine();
        let error = engine
            .resolve(&ConnectTarget::Random, &modifiers())
            .expect_err("unknown plan -> the backend authority question is unanswered");
        assert_eq!(error.code, RpcErrorCode::NotImplemented);
    }

    /// PAID keeps local random (the "when-required" arm: the
    /// authority binds when the plan requires it, not always).
    #[test]
    fn paid_plan_keeps_local_random() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(&ConnectTarget::Random, &modifiers())
            .expect("paid plans select randomly locally");
        assert_eq!(result.selector.policy, "random");

        let result = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "proton:random-country".into(),
                },
                &modifiers(),
            )
            .expect("the group serves the paid plan locally");
        assert_eq!(result.selector.policy, "random");
    }

    /// Availability agrees with the FR-23G authority (the round-6
    /// invariant): the random group reads backend-selection-required
    /// under a missing and a free cached snapshot, available under a
    /// paid one.
    #[test]
    fn random_group_availability_agrees_with_the_backend_authority() {
        // No snapshot: unknown plan, fail-closed.
        let engine = default_engine();
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:random-country",
        );
        assert!(!availability.available);
        assert_eq!(
            availability.reason.as_deref(),
            Some("backend-selection-required")
        );

        // A FREE cached snapshot (one resolve primes the cache).
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let _ = engine.resolve(&country("CH"), &modifiers());
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:random-country",
        );
        assert!(!availability.available);
        assert_eq!(
            availability.reason.as_deref(),
            Some("backend-selection-required"),
            "free plans read the backend authority, never a false available"
        );

        // A PAID cached snapshot: locally selectable.
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        engine
            .resolve(&country("GB"), &modifiers())
            .expect("the paid resolve primes the cache");
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:random-country",
        );
        assert!(availability.available);
    }

    /// Codex PR#9 round 10 (P1, adapter replacement): replacing the
    /// provider must invalidate everything the PREVIOUS account
    /// composed — a stale in-flight slot would hand the new account's
    /// selections the old account's MaxTier/IsBusiness (the
    /// cross-account leak: paid-tier or gateway selection under the
    /// wrong account), and a stale cached snapshot would keep serving
    /// the listing the old account's paid availability. Account A
    /// never lands (its slot parks after a deadline-timeout); the
    /// session lane swaps to account B — B's selection must compose
    /// through a FRESH worker, never join A's slot. Pre-fix B's
    /// resolve joined the parked slot and refused (A never lands).
    #[test]
    fn replacing_the_adapter_never_serves_the_previous_account() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(NeverLandingEntitlements));
        let _ = engine
            .entitlement_composition(Instant::now() + Duration::from_millis(100), true)
            .expect_err("account A never lands — the deadline refuses");

        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(&ConnectTarget::Fastest, &modifiers())
            .expect("the new account's composition is its own — no stale join");
        assert_eq!(result.winner.name, "GB#1");

        // The replacement also drops the CACHED snapshot: on a fresh
        // engine, prime account A's paid cache, swap to account B —
        // with no B composition yet, the listing must read the honest
        // unknown, never A's paid availability (pre-fix max-security
        // read available from A's primed cache).
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        engine
            .resolve(&country("GB"), &modifiers())
            .expect("primes account A's cache");
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:max-security",
        );
        assert!(
            !availability.available
                && availability.reason.as_deref() == Some("entitlement-composition-missing"),
            "the cache reset to the honest unknown: {availability:?}"
        );
    }

    /// Codex PR#9 round 10 (P2, the authoritative invalidation): a
    /// successfully fetched but UNUSABLE snapshot (NoAccess /
    /// Waitlisted, or an absent MaxTier) must invalidate the cached
    /// one — the network-free listing never reports paid availability
    /// the latest authoritative response just withdrew. Pre-fix the
    /// old paid snapshot survived and max-security stayed available.
    #[test]
    fn unusable_snapshots_invalidate_the_cached_one() {
        // Prime a PAID cache.
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        engine
            .resolve(&country("GB"), &modifiers())
            .expect("primes the paid cache");

        // The authoritative answer turns NoAccess.
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::no_access()));
        let error = engine
            .resolve(&country("GB"), &modifiers())
            .expect_err("no VPN access refuses");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(
            error.message.contains("VPN access"),
            "names the access state: {error}"
        );
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:max-security",
        );
        assert_eq!(
            availability.reason.as_deref(),
            Some("entitlement-composition-missing"),
            "the withdrawn availability is not served from cache: {availability:?}"
        );

        // Same for an absent MaxTier (the S8 tri-state: no tier is
        // not a tier — and not a reason to keep the old one).
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::no_max_tier()));
        let error = engine
            .resolve(&country("GB"), &modifiers())
            .expect_err("no MaxTier refuses");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(
            error.message.contains("MaxTier"),
            "names the missing tier: {error}"
        );
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:max-security",
        );
        assert_eq!(
            availability.reason.as_deref(),
            Some("entitlement-composition-missing"),
            "still invalidated: {availability:?}"
        );
    }

    /// The gate review's P1 on round 10 (the post-wait re-check): a
    /// waiter that joined a PARKED slot may observe its worker land
    /// AFTER the session lane replaced the adapter — the landed
    /// outcome belongs to the PREVIOUS account and must neither
    /// serve as the new account's composition nor write (or
    /// withdraw) its cache. Account A lands late (500 ms); the swap
    /// happens mid-wait; the selection refuses and the cache stays
    /// empty. Pre-fix the resolve returned A's paid selection and
    /// parked A's snapshot in B's cache.
    #[test]
    fn a_late_landing_from_a_replaced_account_never_writes_back() {
        let engine = std::sync::Arc::new(default_engine());
        engine
            .entitlement()
            .install(Arc::new(DelayedEntitlements::paid(500)));
        let handle = {
            let engine = std::sync::Arc::clone(&engine);
            std::thread::spawn(move || engine.resolve(&ConnectTarget::Fastest, &modifiers()))
        };
        std::thread::sleep(Duration::from_millis(150));
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));

        let outcome = handle.join().expect("the resolver thread");
        let error = outcome.expect_err("the landed outcome belongs to the replaced account");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(
            error.message.contains("replaced"),
            "names the session boundary: {error}"
        );
        // And the cache: A's snapshot never parked.
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:max-security",
        );
        assert_eq!(
            availability.reason.as_deref(),
            Some("entitlement-composition-missing"),
            "the late landing never wrote the new account's cache: {availability:?}"
        );
    }

    /// The round-10 DISTINCTION pin: a TRANSPORT failure says nothing
    /// about the account — the last-known-good snapshot keeps serving
    /// the network-free listing (a mutant invalidating on every error
    /// must not survive). Within one session: the first fetch primes
    /// the cache, the second fails transport.
    #[test]
    fn a_transport_failure_keeps_the_last_known_good_cache() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(TransportFailingAfterFirstFetch {
                served: std::sync::atomic::AtomicBool::new(false),
            }));
        engine
            .resolve(&country("GB"), &modifiers())
            .expect("the first fetch primes the paid cache");
        // Past the reuse window a GATED read (the PF path) refetches.
        engine.entitlement().advance_clock(ENTITLEMENT_MIN_REFRESH);
        let error = engine
            .port_forwarding_entitlement()
            .expect_err("the transport failure refuses the composition");
        assert_eq!(error.code, RpcErrorCode::NetworkUnavailable);
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:max-security",
        );
        assert!(
            availability.available,
            "the last-known-good snapshot serves the listing: {availability:?}"
        );
    }

    /// An adapter that counts its upstream reads (M6 S2: the gating and
    /// floor pins assert on the fetch count, never on timing).
    struct CountingEntitlements {
        inner: Arc<dyn EntitlementsApi>,
        fetches: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl EntitlementsApi for CountingEntitlements {
        fn fetch(
            &self,
        ) -> Result<
            veilport_api::entitlements::VpnEntitlements,
            veilport_api::entitlements::EntitlementsError,
        > {
            self.fetches
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.fetch()
        }
    }

    fn counting(
        engine: &SelectionEngine,
        inner: impl EntitlementsApi + 'static,
    ) -> Arc<std::sync::atomic::AtomicUsize> {
        let fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        engine.entitlement().install(Arc::new(CountingEntitlements {
            inner: Arc::new(inner),
            fetches: Arc::clone(&fetches),
        }));
        fetches
    }

    fn fetched(counter: &std::sync::atomic::AtomicUsize) -> usize {
        counter.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn with_feature(feature: SelectionFeature) -> SelectionModifiers {
        SelectionModifiers {
            required_features: vec![feature],
            ..modifiers()
        }
    }

    /// Selection parses a cache revision once: the same shared revision
    /// serves the same parsed document; a new revision is parsed anew.
    #[test]
    fn a_cache_revision_is_parsed_once_across_selections() {
        let revision = |etag: &str| {
            Arc::new(CachedCatalog {
                schema_version: 1,
                etag: Some(etag.to_owned()),
                fetched_unix: 1_771_000_000,
                body: catalog_body(),
            })
        };
        let current = Arc::new(Mutex::new(revision("\"rev-1\"")));
        let mut engine = default_engine();
        let source = Arc::clone(&current);
        engine.catalog_read = Box::new(move || Ok(Some(Arc::clone(&source.lock().unwrap()))));
        let (_, _, first) = engine.cached_catalog().unwrap().unwrap();
        let (_, _, again) = engine.cached_catalog().unwrap().unwrap();
        assert!(Arc::ptr_eq(&first, &again), "one parse per revision");
        engine
            .resolve(&ConnectTarget::Fastest, &modifiers())
            .expect("selection runs on the memoized document");
        *current.lock().unwrap() = revision("\"rev-2\"");
        let (etag, _, second) = engine.cached_catalog().unwrap().unwrap();
        assert_eq!(etag.as_deref(), Some("\"rev-2\""));
        assert!(
            !Arc::ptr_eq(&first, &second),
            "a new revision is parsed anew"
        );
    }

    /// M6 S2 gating matrix: once a snapshot exists, an UNGATED request
    /// (generic target, no paid feature) never reads upstream again —
    /// however stale the snapshot. Only gated requests refresh.
    #[test]
    fn ungated_requests_reuse_any_cached_snapshot() {
        let engine = default_engine();
        let fetches = counting(&engine, FakeEntitlements::paid());
        engine
            .resolve(&country("GB"), &modifiers())
            .expect("the first request composes");
        assert_eq!(fetched(&fetches), 1);
        engine
            .entitlement()
            .advance_clock(ENTITLEMENT_MIN_REFRESH * 10);
        for target in [ConnectTarget::Fastest, ConnectTarget::Random, country("GB")] {
            let _ = engine.resolve(&target, &with_feature(SelectionFeature::Ipv6));
            let _ = engine.resolve(&target, &modifiers());
        }
        assert_eq!(fetched(&fetches), 1, "no ungated request read upstream");
    }

    /// Gated requests inside the window reuse the snapshot; past it,
    /// each gated shape refreshes (one read per window).
    #[test]
    fn gated_requests_refresh_a_stale_snapshot_once_per_window() {
        let engine = default_engine();
        let fetches = counting(&engine, FakeEntitlements::paid());
        engine
            .resolve(&country("GB"), &modifiers())
            .expect("the first request composes");
        let gated: Vec<(ConnectTarget, SelectionModifiers)> = vec![
            (country("GB"), with_feature(SelectionFeature::P2p)),
            (country("GB"), with_feature(SelectionFeature::Tor)),
            (country("GB"), with_feature(SelectionFeature::SecureCore)),
            (country("GB"), with_feature(SelectionFeature::Streaming)),
            (
                country("GB"),
                with_feature(SelectionFeature::PortForwarding),
            ),
            (
                ConnectTarget::Server {
                    server: "GB#1".to_owned(),
                },
                modifiers(),
            ),
            (
                ConnectTarget::Special {
                    class: SpecialClass::P2p,
                },
                modifiers(),
            ),
        ];
        for (target, request) in &gated {
            let _ = engine.resolve(target, request);
        }
        assert_eq!(
            fetched(&fetches),
            1,
            "a fresh snapshot serves gated requests"
        );
        for (round, (target, request)) in gated.iter().enumerate() {
            engine
                .entitlement()
                .advance_clock(ENTITLEMENT_MIN_REFRESH + Duration::from_secs(1));
            let _ = engine.resolve(target, request);
            assert_eq!(
                fetched(&fetches),
                round + 2,
                "{target:?} refreshed the stale snapshot"
            );
        }
        engine
            .entitlement()
            .advance_clock(ENTITLEMENT_MIN_REFRESH + Duration::from_secs(1));
        engine
            .port_forwarding_entitlement()
            .expect("the PF path composes");
        assert_eq!(fetched(&fetches), gated.len() + 2, "the PF path is gated");
    }

    /// The fetch floor: a read that left no usable snapshot cannot be
    /// retried upstream inside the interval — the request refuses
    /// RateLimited without touching the adapter; past the interval the
    /// next read goes out.
    #[test]
    fn the_fetch_floor_refuses_a_second_read_inside_the_interval() {
        let engine = default_engine();
        let fetches = counting(
            &engine,
            TransportFailingAfterFirstFetch {
                served: std::sync::atomic::AtomicBool::new(true),
            },
        );
        let error = engine
            .port_forwarding_entitlement()
            .expect_err("the transport failure refuses");
        assert_eq!(error.code, RpcErrorCode::NetworkUnavailable);
        for _ in 0..5 {
            let error = engine
                .resolve(&country("GB"), &modifiers())
                .expect_err("the floor refuses the retry");
            assert_eq!(error.code, RpcErrorCode::RateLimited, "{error}");
        }
        assert_eq!(fetched(&fetches), 1, "the floor held every retry");
        engine.entitlement().advance_clock(ENTITLEMENT_MIN_REFRESH);
        let _ = engine.resolve(&country("GB"), &modifiers());
        assert_eq!(fetched(&fetches), 2, "the interval elapsed — one new read");
    }

    /// PR #43 review (P2): a gated request that missed the cache while
    /// a sibling's fetch was landing reaches the slot step after the
    /// snapshot is published and the slot cleared — it reuses the
    /// snapshot instead of refusing RateLimited, and reads nothing.
    #[test]
    fn a_request_queued_behind_a_landed_fetch_reuses_its_snapshot() {
        let engine = default_engine();
        let fetches = counting(&engine, FakeEntitlements::paid());
        engine
            .resolve(&country("GB"), &with_feature(SelectionFeature::P2p))
            .expect("the first request composes");
        // The sibling's state at the slot step: the cache check it ran
        // earlier missed, the fetch since published and cleared.
        match engine
            .entitlement()
            .single_flight_slot(true)
            .expect("a published snapshot is never rate limited")
        {
            SlotOrSnapshot::Snapshot(snapshot) => assert!(snapshot.max_tier.is_some()),
            SlotOrSnapshot::Slot(_) => panic!("a fresh snapshot must not start a fetch"),
        }
        assert_eq!(fetched(&fetches), 1);
    }

    /// An adapter transition (login of another account) resets the
    /// floor and the cache: the new account reads at once and never
    /// sees the previous account's snapshot. clear() (logout) returns
    /// the composition to the login-free None without a read.
    #[test]
    fn transitions_reset_the_floor_and_clear_returns_to_login_free() {
        let engine = default_engine();
        let first = counting(&engine, FakeEntitlements::paid());
        engine
            .resolve(&country("GB"), &modifiers())
            .expect("composes");
        let second = counting(&engine, FakeEntitlements::free());
        let _ = engine.resolve(&country("GB"), &modifiers());
        assert_eq!((fetched(&first), fetched(&second)), (1, 1));
        engine.entitlement().clear();
        assert!(engine.entitlement().current().is_none());
        let deadline = Instant::now() + Duration::from_millis(100);
        assert_eq!(
            engine
                .entitlement_composition(deadline, true)
                .expect("login-free"),
            None
        );
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:max-security",
        );
        assert_eq!(
            availability.reason.as_deref(),
            Some("entitlement-composition-missing"),
            "logout dropped the cached snapshot: {availability:?}"
        );
    }

    /// Codex PR#9 round 11 (P1, the compatible transport): the TCP
    /// connector probed the WIREGUARD-UDP mapping's endpoint first —
    /// a UDP port cannot complete a TCP handshake on a real network,
    /// so explicit latency selections refused for nearly every
    /// candidate (the injected seams decided answers, masking the
    /// mismatch). The endpoint resolution prefers a TCP-COMPATIBLE
    /// mapping (TCP, then TLS) for the TCP connector — round 14
    /// dropped the UDP last resort entirely (a guaranteed-fail
    /// handshake only burned probe budget). Pre-fix the recorded
    /// address carried the UDP mapping's port.
    #[test]
    fn the_tcp_probe_prefers_a_tcp_compatible_endpoint() {
        // Two logicals: one exposing UDP+TCP (TCP must win over UDP),
        // one exposing only TLS+UDP (TLS must win over UDP — pins the
        // full preference order, not just TCP-first).
        let logical =
            |id: &str, name: &str, udp_port: u16, tcp_port: Option<u16>, tls_port: Option<u16>| {
                let tcp = tcp_port
                    .map(|port| serde_json::json!({ "IPv4": "192.0.2.10", "Ports": [port] }))
                    .unwrap_or(serde_json::json!(null));
                let tls = tls_port
                    .map(|port| serde_json::json!({ "IPv4": "192.0.2.10", "Ports": [port] }))
                    .unwrap_or(serde_json::json!(null));
                serde_json::json!({
                    "ID": id, "Name": name, "City": "City", "State": null,
                    "EntryCountry": "GB", "ExitCountry": "GB", "Domain": null,
                    "Tier": 0, "Features": 0, "Status": 1,
                    "Load": 10, "Score": 1.0, "HostCountry": null,
                    "GatewayName": null, "Translations": null,
                    "Servers": [{
                        "ID": format!("{id}-p0"), "EntryIP": null, "ExitIP": null,
                        "Domain": "phys.example", "Status": 1, "Label": "",
                        "X25519PublicKey": null, "Signature": null, "Generation": null,
                        "ServicesDownReason": null,
                        "EntryPerProtocol": {
                            "WireGuardUDP": { "IPv4": "192.0.2.10", "Ports": [udp_port] },
                            "WireGuardTCP": tcp,
                            "WireGuardTLS": tls, "OpenVPNUDP": null, "OpenVPNTCP": null
                        }
                    }]
                })
            };
        let body = serde_json::json!({
            "Code": 1000, "Error": "", "StatusID": "t",
            "LogicalServers": [
                logical("id-GB#1", "GB#1", 51820, Some(443), None),
                logical("id-GB#2", "GB#2", 51900, None, Some(8443)),
            ]
        })
        .to_string();
        let seen: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
        let recorder = {
            let seen = std::sync::Arc::clone(&seen);
            move |addr: SocketAddr, _timeout: Duration| -> Option<Duration> {
                seen.lock().expect("seen lock").push(addr.port());
                Some(Duration::from_millis(5))
            }
        };
        let mut engine = engine_over(SystemConfig::default(), 1_000_000, recorder);
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        engine.catalog_read = Box::new(move || {
            Ok(Some(Arc::new(CachedCatalog {
                schema_version: 1,
                etag: Some("\"test-rev-1\"".to_owned()),
                fetched_unix: 1_771_000_000,
                body: body.clone(),
            })))
        });
        let result = engine
            .resolve(
                &ConnectTarget::Fastest,
                &SelectionModifiers {
                    by: Some("latency".into()),
                    ..modifiers()
                },
            )
            .expect("the latency selection probes");
        assert_eq!(result.winner.name, "GB#1");
        let seen = seen.lock().expect("seen lock");
        assert!(
            seen.iter().all(|port| *port == 443 || *port == 8443),
            "only TCP-compatible mapping ports are probed (observed {seen:?})"
        );
        assert!(
            seen.contains(&8443),
            "the TLS-only logical probed its TLS mapping, not its UDP one (observed {seen:?})"
        );
    }

    /// Codex PR#9 round 11 (P1, atomic replacement): install()
    /// published the new adapter BEFORE bumping the generation, and
    /// the post-wait check-to-write pair could race a replacement
    /// landing between them — windows in which the OLD account's
    /// outcome could serve or repopulate under the NEW session.
    /// Replacement is now ONE serialized transition (the transition
    /// lock): install holds it across the whole swap; the
    /// composition's re-check + snapshot write hold it too. Stress
    /// pin: swaps racing landing workers — the cache never ends
    /// holding the replaced account's snapshot. (The windows are
    /// nanosecond interleavings — the red was analytic, per the bot's
    /// construction; the pin guards the discipline.)
    #[test]
    fn replacement_is_atomic_with_the_generation_transition() {
        for _ in 0..50 {
            let engine = std::sync::Arc::new(default_engine());
            engine
                .entitlement()
                .install(Arc::new(DelayedEntitlements::paid(20)));
            let handle = {
                let engine = std::sync::Arc::clone(&engine);
                std::thread::spawn(move || engine.resolve(&ConnectTarget::Fastest, &modifiers()))
            };
            std::thread::sleep(Duration::from_millis(5));
            engine
                .entitlement()
                .install(Arc::new(FakeEntitlements::free()));
            let _ = handle.join().expect("the resolver thread");
            assert_ne!(
                engine
                    .entitlement()
                    .cached_snapshot()
                    .and_then(|snapshot| snapshot.plan_tier),
                Some(PlanTier::Paid),
                "the replaced account's snapshot never survives the swap"
            );
        }
    }

    /// Codex PR#9 round 11 (P2, target-implied provenance): `select
    /// p2p` injects the P2p constraint into the resolved request,
    /// but `requested_features` was built from the RAW modifier
    /// arrays — reporting `[]` for a dedicated special target whose
    /// hard filter applied p2p. FR-23T provenance now derives from
    /// the RESOLVED request (target-implied and group-merged
    /// constraints included).
    #[test]
    fn requested_features_reports_target_implied_constraints() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let p2p = engine
            .resolve(
                &ConnectTarget::Special {
                    class: SpecialClass::P2p,
                },
                &modifiers(),
            )
            .expect("the paid plan selects p2p");
        assert_eq!(
            p2p.requested_features,
            vec!["p2p".to_owned()],
            "the special target's injected constraint is provenance"
        );

        // Group-merged constraints report the same way: the regional
        // group under a paid plan with --require p2p.
        let result = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "veilport:fastest-europe".into(),
                },
                &SelectionModifiers {
                    required_features: vec![SelectionFeature::P2p],
                    ..modifiers()
                },
            )
            .expect("the paid plan selects the region");
        assert_eq!(result.requested_features, vec!["p2p".to_owned()]);

        // A modifier naming the target's injected constraint renders
        // ONCE (the gate-review P2: pre-dedupe this answered
        // ["p2p","p2p"]).
        let result = engine
            .resolve(
                &ConnectTarget::Special {
                    class: SpecialClass::P2p,
                },
                &SelectionModifiers {
                    required_features: vec![SelectionFeature::P2p],
                    ..modifiers()
                },
            )
            .expect("the explicit require matches the injected constraint");
        assert_eq!(result.requested_features, vec!["p2p".to_owned()]);
    }

    /// The inverse map parity pin (the gate review's P3, landed): the
    /// feature_token table can drift from SelectionFeature::as_str
    /// silently — one loop over all six variants closes the class.
    #[test]
    fn feature_token_mirrors_the_wire_vocabulary() {
        for feature in [
            SelectionFeature::P2p,
            SelectionFeature::Tor,
            SelectionFeature::SecureCore,
            SelectionFeature::Streaming,
            SelectionFeature::Ipv6,
            SelectionFeature::PortForwarding,
        ] {
            assert_eq!(feature_token(wire_feature(feature)), feature.as_str());
        }
    }

    /// Codex PR#9 round 12 (P2, one location read): the group arm
    /// read the cached location for FILTERING and the provenance
    /// block re-read it — a refresh between the two reads filtered
    /// with the OLD country while the result REPORTED the new one
    /// (`fastest-excluding-my-country` excluding GB, selecting CH,
    /// then claiming DE was the physical country). The country (and
    /// its source) is read ONCE and carried through selection; the
    /// reported value is the value that filtered.
    #[test]
    fn the_filtering_physical_country_is_the_reported_one() {
        let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut engine = engine_over(SystemConfig::default(), 1_000_000, never_answers);
        engine.location_read = {
            let reads = std::sync::Arc::clone(&reads);
            Box::new(move || {
                let read = reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(Some(CachedLocation {
                    schema_version: 1,
                    fetched_unix: 1_771_000_000,
                    ip: String::new(),
                    country: if read == 0 { "GB" } else { "DE" }.to_owned(),
                    isp: String::new(),
                    latitude: None,
                    longitude: None,
                }))
            })
        };
        let result = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "proton:fastest-excluding-my-country".into(),
                },
                &modifiers(),
            )
            .expect("the excluding group selects");
        assert_ne!(result.winner.exit_country, "GB", "GB was excluded");
        let provenance = result
            .physical_country
            .expect("the exclusion used the physical country");
        assert_eq!(
            provenance.country, "GB",
            "the REPORTED country is the one that FILTERED (a mid-request refresh \
             to DE must not rewrite provenance)"
        );
        assert_eq!(
            provenance.source,
            PhysicalCountrySource::CachedLocation,
            "the source carries too"
        );
        assert!(
            reads.load(std::sync::atomic::Ordering::SeqCst) == 1,
            "the location cache is read ONCE per request (observed {})",
            reads.load(std::sync::atomic::Ordering::SeqCst)
        );
    }

    /// Codex PR#9 round 12 (P2, revision-bound observations): the
    /// probe table is keyed by logical id, but a catalog refresh can
    /// keep the id while changing the endpoint — an RTT measured
    /// against the OLD address must never rank the NEW catalog (the
    /// table's own contract: nothing outlives the addresses'
    /// meaning). A changed etag clears the table; the next
    /// latency selection probes fresh instead of reusing the prior
    /// revision's observations.
    #[test]
    fn a_catalog_revision_change_reprobes_the_observations() {
        let etag: Arc<Mutex<String>> = Arc::new(Mutex::new("\"rev-a\"".to_owned()));
        let fetched_unix = Arc::new(Mutex::new(1_771_000_000u64));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let answers = {
            let calls = std::sync::Arc::clone(&calls);
            move |_addr: SocketAddr, _timeout: Duration| -> Option<Duration> {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some(Duration::from_millis(5))
            }
        };
        let mut engine = engine_over(SystemConfig::default(), 1_000_000, answers);
        {
            let etag = std::sync::Arc::clone(&etag);
            let fetched_unix = std::sync::Arc::clone(&fetched_unix);
            let body = catalog_body();
            engine.catalog_read = Box::new(move || {
                let etag = etag.lock().expect("etag holder").clone();
                let fetched = *fetched_unix.lock().expect("fetched holder");
                Ok(Some(Arc::new(CachedCatalog {
                    schema_version: 1,
                    etag: (!etag.is_empty()).then_some(etag),
                    fetched_unix: fetched,
                    body: body.clone(),
                })))
            });
        }
        let by_latency = SelectionModifiers {
            by: Some("latency".into()),
            ..modifiers()
        };
        engine
            .resolve(&ConnectTarget::Fastest, &by_latency)
            .expect("the first revision probes and selects");
        let after_first = calls.load(std::sync::atomic::Ordering::SeqCst);
        assert!(after_first > 0, "the first round probed");

        // The catalog refreshes: same ids, new revision.
        *etag.lock().expect("etag holder") = "\"rev-b\"".to_owned();
        engine
            .resolve(&ConnectTarget::Fastest, &by_latency)
            .expect("the second revision selects");
        assert!(
            calls.load(std::sync::atomic::Ordering::SeqCst) > after_first,
            "the new revision probes fresh (pre-fix the reuse window served the \
             old endpoints' observations)"
        );

        // The etag-None fallback (the gate review's arm): a server
        // omitting the etag still refreshes — the fetched timestamp
        // is the revision key.
        *etag.lock().expect("etag holder") = String::new();
        *fetched_unix.lock().expect("fetched holder") = 1_771_000_100;
        let before_third = calls.load(std::sync::atomic::Ordering::SeqCst);
        engine
            .resolve(&ConnectTarget::Fastest, &by_latency)
            .expect("the etag-less third revision selects");
        assert!(
            calls.load(std::sync::atomic::Ordering::SeqCst) > before_third,
            "an etag-less refresh still probes fresh (the fetched timestamp is \
             the revision key)"
        );
    }

    /// Codex PR#9 round 13 (P2, the modifier's own validation): the
    /// wire contract on `--physical-country` is "uppercase ISO
    /// 3166-1 alpha-2 — non-canonical input refuses typed, never
    /// approximated" — but a target that does not CONSUME the
    /// constraint (e.g. `fastest`) never routed the value into the
    /// core's validation, so `select fastest --physical-country gb`
    /// SUCCEEDED and copied the lowercase value into provenance.
    /// The modifier validates at the boundary now, regardless of
    /// the target (the core's own grammar, one vocabulary).
    #[test]
    fn a_non_canonical_explicit_physical_country_refuses_typed() {
        let engine = default_engine();
        let error = engine
            .resolve(
                &ConnectTarget::Fastest,
                &SelectionModifiers {
                    physical_country: Some("gb".into()),
                    ..modifiers()
                },
            )
            .expect_err("non-canonical input refuses typed, never approximated");
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
        assert!(
            error.message.contains("gb"),
            "the refusal names the input: {error}"
        );

        // The canonical form still selects and reports provenance.
        let result = engine
            .resolve(
                &ConnectTarget::Fastest,
                &SelectionModifiers {
                    physical_country: Some("GB".into()),
                    ..modifiers()
                },
            )
            .expect("canonical input selects");
        assert_eq!(
            result
                .physical_country
                .as_ref()
                .expect("explicit values report")
                .country,
            "GB"
        );
    }

    /// Codex PR#9 round 13 (P2, the dedicated refusal): the wire
    /// taxonomy defines `SecureCoreUnavailable` ("No Secure Core
    /// route satisfies the request", exit 17) — unreachable, because
    /// the daemon mapped every empty candidate set to the generic
    /// `NoEligibleServer` (exit 5). A paid Secure Core request no
    /// route satisfies now returns the dedicated code, the FR-22
    /// report still riding `details`.
    #[test]
    fn an_unsatisfiable_secure_core_route_returns_the_dedicated_code() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        // The fixture's only routed Secure Core entry is CH→SE; JP→GB
        // has no candidate.
        let error = engine
            .resolve(
                &ConnectTarget::SecureCore {
                    entry_country: Some("JP".into()),
                    exit_country: Some("GB".into()),
                },
                &modifiers(),
            )
            .expect_err("no JP→GB route exists in the fixture");
        assert_eq!(
            error.code,
            RpcErrorCode::SecureCoreUnavailable,
            "the dedicated code (pre-fix the generic NoEligibleServer): {error}"
        );
        assert!(
            error.details.is_some(),
            "the FR-22 report still rides details"
        );
    }

    /// The gate review's pin for round 13's combined arm: a PF
    /// request under a routed Secure Core target that no route
    /// satisfies — the dedicated code STILL carries the M6
    /// empty-capability sentence (the explanation belongs to the
    /// requester whatever the target).
    #[test]
    fn an_unsatisfiable_secure_core_route_with_pf_keeps_the_explanation() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let error = engine
            .resolve(
                &ConnectTarget::SecureCore {
                    entry_country: Some("JP".into()),
                    exit_country: Some("GB".into()),
                },
                &SelectionModifiers {
                    required_features: vec![SelectionFeature::PortForwarding],
                    ..modifiers()
                },
            )
            .expect_err("no JP→GB route exists in the fixture");
        assert_eq!(error.code, RpcErrorCode::SecureCoreUnavailable);
        assert!(
            error.message.contains("port-forwarding"),
            "the M6 explanation rides under the dedicated code: {error}"
        );
        assert!(error.details.is_some(), "the FR-22 report still rides");
    }

    /// Codex PR#9 round 14 (P1, no incompatible transports): the
    /// round-11 reorder kept the UDP mapping as a LAST-RESORT
    /// endpoint — but the connector is TCP-only, so a UDP-only
    /// physical's probe was a GUARANTEED-fail handshake burning the
    /// round's timeout budget (the store's committed fixture has
    /// exactly such physicals). A UDP-only candidate now resolves NO
    /// endpoint — absent data, the honest no-observation — never an
    /// incompatible attempt. Pre-fix the seam answered the UDP
    /// endpoint and the selection succeeded on a probe that cannot
    /// happen on a real network.
    #[test]
    fn a_udp_only_physical_is_never_tcp_probed() {
        let body = serde_json::json!({
            "Code": 1000, "Error": "", "StatusID": "t",
            "LogicalServers": [{
                "ID": "id-GB#1", "Name": "GB#1", "City": "City", "State": null,
                "EntryCountry": "GB", "ExitCountry": "GB", "Domain": null,
                "Tier": 0, "Features": 0, "Status": 1,
                "Load": 10, "Score": 1.0, "HostCountry": null,
                "GatewayName": null, "Translations": null,
                "Servers": [{
                    "ID": "id-GB#1-p0", "EntryIP": null, "ExitIP": null,
                    "Domain": "phys.example", "Status": 1, "Label": "",
                    "X25519PublicKey": null, "Signature": null, "Generation": null,
                    "ServicesDownReason": null,
                    "EntryPerProtocol": {
                        "WireGuardUDP": { "IPv4": "192.0.2.10", "Ports": [51820] },
                        "WireGuardTCP": null, "WireGuardTLS": null,
                        "OpenVPNUDP": null, "OpenVPNTCP": null
                    }
                }]
            }]
        })
        .to_string();
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let answers = {
            let calls = std::sync::Arc::clone(&calls);
            move |_addr: SocketAddr, _timeout: Duration| -> Option<Duration> {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some(Duration::from_millis(5))
            }
        };
        let mut engine = engine_over(SystemConfig::default(), 1_000_000, answers);
        engine.catalog_read = Box::new(move || {
            Ok(Some(Arc::new(CachedCatalog {
                schema_version: 1,
                etag: Some("\"test-rev-1\"".to_owned()),
                fetched_unix: 1_771_000_000,
                body: body.clone(),
            })))
        });
        let error = engine
            .resolve(
                &ConnectTarget::Fastest,
                &SelectionModifiers {
                    by: Some("latency".into()),
                    ..modifiers()
                },
            )
            .expect_err("no TCP-compatible endpoint exists — the latency data refuses");
        assert_eq!(error.code, RpcErrorCode::NoEligibleServer);
        assert!(
            error.message.contains("latency"),
            "the refusal names the data requirement: {error}"
        );
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "no incompatible connect is ever attempted"
        );
    }

    /// Codex PR#9 round 14 (P2, the monotonic probe clock): the probe
    /// table's ages ran on WALL time — a backward clock correction
    /// made every entry future-dated (saturating age 0: stale RTTs
    /// fresh forever, failed probes rate-limited until wall time
    /// caught up). The probe clock is now the daemon-UPTIME
    /// monotonic clock (never moves backward). This pins the
    /// contract: the default `now_ms` reads uptime-relative
    /// milliseconds, not the epoch — pre-fix it read the wall clock
    /// (~1.7e12).
    #[test]
    fn the_probe_clock_is_monotonic_uptime_not_wall_time() {
        let engine = SelectionEngine::new(
            Arc::new(SystemConfig::default()),
            Path::new("/hermetic-unused"),
            Path::new("/hermetic-unused"),
            Arc::default(),
        );
        let first = (engine.now_ms)();
        std::thread::sleep(Duration::from_millis(5));
        let second = (engine.now_ms)();
        assert!(
            second >= first,
            "the monotonic clock never moves backward ({first} -> {second})"
        );
        assert!(
            second < 24 * 60 * 60 * 1000,
            "uptime-relative, not epoch wall time (read {second})"
        );
    }

    /// The gate review's companion pins for round 14: (a) the mixed
    /// catalog — a UDP-only logical does not poison a round that also
    /// carries a TCP-probeable one (the resolvable member serves, and
    /// no incompatible connect is attempted); (b) the legacy
    /// `EntryIP` fallback — a UDP-only map with a legacy entry IP
    /// resolves to :443 (the TCP-compatible fallback arm, otherwise
    /// uncovered: every other fixture sets EntryIP null).
    #[test]
    fn mixed_and_legacy_catalogs_probe_only_compatible_endpoints() {
        let logical = |id: &str, name: &str, entry_ip: Option<&str>, with_tcp: bool| {
            let tcp = with_tcp.then(|| serde_json::json!({ "IPv4": "192.0.2.11", "Ports": [443] }));
            serde_json::json!({
                "ID": id, "Name": name, "City": "City", "State": null,
                "EntryCountry": "GB", "ExitCountry": "GB", "Domain": null,
                "Tier": 0, "Features": 0, "Status": 1,
                "Load": 10, "Score": 1.0, "HostCountry": null,
                "GatewayName": null, "Translations": null,
                "Servers": [{
                    "ID": format!("{id}-p0"), "EntryIP": entry_ip, "ExitIP": null,
                    "Domain": "phys.example", "Status": 1, "Label": "",
                    "X25519PublicKey": null, "Signature": null, "Generation": null,
                    "ServicesDownReason": null,
                    "EntryPerProtocol": {
                        "WireGuardUDP": { "IPv4": "192.0.2.10", "Ports": [51820] },
                        "WireGuardTCP": tcp, "WireGuardTLS": null,
                        "OpenVPNUDP": null, "OpenVPNTCP": null
                    }
                }]
            })
        };
        let body = serde_json::json!({
            "Code": 1000, "Error": "", "StatusID": "t",
            "LogicalServers": [
                // UDP-only, no legacy IP: unresolvable.
                logical("id-GB#9", "GB#9", None, false),
                // UDP-only WITH the legacy EntryIP: resolves :443.
                logical("id-GB#8", "GB#8", Some("192.0.2.99"), false),
                // TCP-capable: resolves its TCP map.
                logical("id-GB#7", "GB#7", None, true),
            ]
        })
        .to_string();
        let seen: Arc<Mutex<Vec<u16>>> = Arc::new(Mutex::new(Vec::new()));
        let recorder = {
            let seen = std::sync::Arc::clone(&seen);
            move |addr: SocketAddr, _timeout: Duration| -> Option<Duration> {
                seen.lock().expect("seen lock").push(addr.port());
                Some(Duration::from_millis(5))
            }
        };
        let mut engine = engine_over(SystemConfig::default(), 1_000_000, recorder);
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        engine.catalog_read = Box::new(move || {
            Ok(Some(Arc::new(CachedCatalog {
                schema_version: 1,
                etag: Some("\"test-rev-1\"".to_owned()),
                fetched_unix: 1_771_000_000,
                body: body.clone(),
            })))
        });
        let result = engine
            .resolve(
                &ConnectTarget::Country {
                    country: "GB".into(),
                },
                &SelectionModifiers {
                    by: Some("latency".into()),
                    ..modifiers()
                },
            )
            .expect("the TCP-probeable and legacy members serve the round");
        let seen = seen.lock().expect("seen lock");
        assert!(
            seen.iter().all(|port| *port == 443),
            "only compatible endpoints probed (observed {seen:?})"
        );
        assert!(
            result.winner.name != "GB#9",
            "the unresolvable member never wins a latency ranking: {:?}",
            result.winner.name
        );
    }

    /// Codex PR#9 round 15 (P1, configured SC exclusions): the
    /// operator's secure-core excluded entry/exit countries were
    /// never composed into a routed Secure Core request —
    /// `select secure-core` happily returned a route through a
    /// configured-excluded jurisdiction. The exclusions union into
    /// EVERY resolved Secure Core request (direct and group-resolved)
    /// before filtering.
    #[test]
    fn configured_secure_core_exclusions_apply_to_routed_requests() {
        let mut config = SystemConfig::default();
        config.server_selection.secure_core.excluded_entry_countries = vec!["CH".into()];
        let engine = engine_over(config, 1_000_000, never_answers);
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        // The fixture's only Secure Core route enters at CH.
        let error = engine
            .resolve(
                &ConnectTarget::SecureCore {
                    entry_country: None,
                    exit_country: None,
                },
                &modifiers(),
            )
            .expect_err("the only entry country is configured-excluded");
        assert_eq!(
            error.code,
            RpcErrorCode::SecureCoreUnavailable,
            "the exclusion empties the routed set: {error}"
        );

        // The exit side and the group path (max-security resolves the
        // routed target — the union applies there too): exclude SE
        // instead, request the group, same refusal.
        let mut config = SystemConfig::default();
        config.server_selection.secure_core.excluded_exit_countries = vec!["SE".into()];
        let engine = engine_over(config, 1_000_000, never_answers);
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let error = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "proton:max-security".into(),
                },
                &modifiers(),
            )
            .expect_err("the group's only route exits at SE");
        assert_eq!(error.code, RpcErrorCode::SecureCoreUnavailable);

        // The control: the default config still selects CH-SE#1.
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(
                &ConnectTarget::SecureCore {
                    entry_country: None,
                    exit_country: None,
                },
                &modifiers(),
            )
            .expect("no exclusions configured — the route serves");
        assert_eq!(result.winner.name, "CH-SE#1");

        // The availability twin (the gate review's catch — the r6
        // agreement invariant): the listing reports the group
        // unavailable under the same exclusion resolve refuses by.
        let mut config = SystemConfig::default();
        config.server_selection.secure_core.excluded_entry_countries = vec!["CH".into()];
        let engine = engine_over(config, 1_000_000, never_answers);
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        engine
            .resolve(&country("GB"), &modifiers())
            .expect("primes the paid cache");
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:max-security",
        );
        assert!(
            !availability.available,
            "never available while connecting refuses: {availability:?}"
        );
    }

    /// Codex PR#9 round 15 (P2, the regional default ranking): a
    /// configured `connection_groups.regional_default_ranking` had no
    /// effect — the resolver saw only the request's `--by`, so the
    /// regional groups stayed on the catalog Proton-score policy and
    /// latency defaults never probed. The configured default now
    /// applies when the request supplies no explicit override — and
    /// ONLY to the regional groups (a Proton-origin group would
    /// refuse the override; it keeps its declared policy).
    #[test]
    fn the_configured_regional_default_ranking_applies_without_an_explicit_by() {
        let mut config = SystemConfig::default();
        config.connection_groups.regional_default_ranking =
            veilport_store::config::RegionalRanking::Balanced;
        // Balanced with no latency term (the never-answers seam would
        // refuse a latency-weighted ranking — the weight composition
        // itself is pinned elsewhere).
        config.server_selection.balanced_weights.latency = 0.0;
        let engine = engine_over(config, 1_000_000, never_answers);
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "veilport:fastest-europe".into(),
                },
                &modifiers(),
            )
            .expect("the regional group serves the paid account");
        assert_eq!(
            result.selector.policy, "balanced",
            "the configured default replaces the catalog default (pre-fix proton-score)"
        );

        // An explicit --by wins over the configured default (`load` is
        // among the declared regional overrides and needs no probing).
        let result = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "veilport:fastest-europe".into(),
                },
                &SelectionModifiers {
                    by: Some("load".into()),
                    ..modifiers()
                },
            )
            .expect("the explicit override serves");
        assert_eq!(result.selector.policy, "load");

        // A NON-regional group never sees the configured default
        // (proton:fastest-country forbids overrides — its declared
        // policy stands).
        let result = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "proton:fastest-country".into(),
                },
                &modifiers(),
            )
            .expect("the official group serves");
        assert_eq!(
            result.selector.policy, "official",
            "the regional default never leaks into other groups (the catalog default's \
             official-policy token)"
        );
    }

    /// Codex PR#9 round 15 (P1, the stale round): a round holding an
    /// OLD catalog that reaches probe_round AFTER a newer round
    /// reconciled the table used to WIPE the newer observations (the
    /// reconcile cleared on any mismatch, with no ordering) and
    /// could strand reservations its rejected write-back never
    /// released. The reconcile now runs INSIDE the planning lock and
    /// is ORDERED by the fetched timestamp: a stale round plans over
    /// an EMPTY view, reserves nothing, and writes nothing — the
    /// newer table survives untouched.
    #[test]
    fn a_stale_round_never_wipes_or_pollutes_the_newer_table() {
        let revision: Arc<Mutex<(String, u64)>> =
            Arc::new(Mutex::new(("\"rev-a\"".to_owned(), 1_771_000_000u64)));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let answers = {
            let calls = std::sync::Arc::clone(&calls);
            move |_addr: SocketAddr, _timeout: Duration| -> Option<Duration> {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some(Duration::from_millis(5))
            }
        };
        // A parks INSIDE its catalog read (400 ms) — no adapter games:
        // the r10 generation semantics would refuse an account whose
        // adapter was replaced mid-request, which is a different
        // scenario. The FIRST reader CAPTURES the holder value BEFORE
        // parking (read-then-park — the gate review caught the first
        // draft's park-then-read reading the swapped value, making the
        // pin vacuous); later readers see the holder's current value.
        let first_reader_parked = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut bare_engine = engine_over(SystemConfig::default(), 1_000_000, answers);
        {
            let revision = std::sync::Arc::clone(&revision);
            let parked = std::sync::Arc::clone(&first_reader_parked);
            let body = catalog_body();
            bare_engine.catalog_read = Box::new(move || {
                let (etag, fetched) = revision.lock().expect("revision holder").clone();
                if !parked.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(400));
                }
                Ok(Some(Arc::new(CachedCatalog {
                    schema_version: 1,
                    etag: Some(etag),
                    fetched_unix: fetched,
                    body: body.clone(),
                })))
            });
        }
        let engine = std::sync::Arc::new(bare_engine);
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let by_latency = SelectionModifiers {
            by: Some("latency".into()),
            ..modifiers()
        };
        // A reads rev-a and parks in the catalog read.
        let stale = {
            let engine = std::sync::Arc::clone(&engine);
            let by_latency = by_latency.clone();
            std::thread::spawn(move || engine.resolve(&ConnectTarget::Fastest, &by_latency))
        };
        std::thread::sleep(Duration::from_millis(60));
        // The catalog refreshes to rev-b (a NEWER fetched timestamp);
        // B resolves fully under it.
        *revision.lock().expect("revision holder") = ("\"rev-b\"".to_owned(), 1_771_000_100);
        let fresh = {
            let engine = std::sync::Arc::clone(&engine);
            let by_latency = by_latency.clone();
            std::thread::spawn(move || engine.resolve(&ConnectTarget::Fastest, &by_latency))
        };
        fresh
            .join()
            .expect("the fresh thread")
            .expect("the fresh round probes under rev-b");
        let fresh_state = engine.probe_state();
        assert!(
            !fresh_state.is_empty(),
            "the fresh round recorded observations"
        );
        let calls_after_fresh = calls.load(std::sync::atomic::Ordering::SeqCst);

        // A's catalog read lands (~400 ms) holding rev-a; its
        // probe_round runs — STALE by the fetched timestamp. The
        // newer table must survive intact.
        let stale_outcome = stale.join().expect("the stale thread");
        let after = engine.probe_state();
        assert!(
            stale_outcome.is_ok(),
            "the stale round still PROBES its own catalog and consumes its own \
             observations (the gate review's P1 — empty decisions refused): {:?}",
            stale_outcome.err()
        );
        assert!(
            calls.load(std::sync::atomic::Ordering::SeqCst) > calls_after_fresh,
            "the stale round actually probed (the gate review's vacuous-pin catch: \
             pre-fix its decisions were empty)"
        );
        let fingerprint = |state: &BTreeMap<String, EndpointState>| {
            state
                .iter()
                .map(|(id, entry)| {
                    (
                        id.clone(),
                        entry.observation.map(|observation| observation.rtt),
                        entry.observed_at_ms,
                        entry.last_attempt_ms,
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            fingerprint(&after),
            fingerprint(&fresh_state),
            "the stale round neither wiped nor polluted the newer table"
        );
    }

    /// The drift guard for round 15's taxonomy validation: the store
    /// accepts exactly `un-m49-six-continent-view` (store cannot
    /// depend on core, so the id lives there as a recorded constant)
    /// — this pin, where BOTH sides are visible, fails the day the
    /// compiled registry moves to a new taxonomy and forces the
    /// store rule to move with it.
    #[test]
    fn the_compiled_registry_matches_the_validated_taxonomy_id() {
        assert!(
            veilport_core::groups::taxonomy_revision().starts_with("un-m49-six-continent-view@"),
            "the registry's taxonomy identity must carry the id the store validates: {}",
            veilport_core::groups::taxonomy_revision()
        );
    }

    /// Codex PR#9 round 16 (P1, the direct location arms): FR-23G
    /// permits a free plan ONLY the fastest eligible connection and
    /// backend-authorized random changes — naming a location
    /// (country/state/city/exact server) is the paid capability,
    /// however it is addressed. The r5 gate covered the regional
    /// groups; these direct arms bypassed it, so a free user could
    /// `select country GB` (tier-0 members) — locally simulated paid
    /// location selection. The gate refuses unless the plan is
    /// composed-PAID (fail-closed uncomposed — the family semantics).
    #[test]
    fn free_accounts_cannot_name_direct_locations() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = engine
            .resolve(&country("GB"), &modifiers())
            .expect_err("choosing a country is the paid capability");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(
            error.message.contains("location"),
            "the refusal names the capability: {error}"
        );

        // The exact-server arm (a tier-0 logical — the bot's own
        // shape).
        let error = engine
            .resolve(&server("GB#1"), &modifiers())
            .expect_err("naming a server is naming a location");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);

        // Uncomposed: fail-closed (the family semantics).
        let engine = default_engine();
        let error = engine
            .resolve(&country("GB"), &modifiers())
            .expect_err("an uncomposed snapshot cannot prove the paid plan");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);

        // PAID keeps every direct arm (the control).
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(&country("GB"), &modifiers())
            .expect("the paid plan chooses locations");
        assert_eq!(result.winner.name, "GB#1");

        // FASTEST stays THE free surface (FR-23G's own allowance).
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let result = engine
            .resolve(&ConnectTarget::Fastest, &modifiers())
            .expect("fastest is the free plan's own mode");
        assert_eq!(result.winner.name, "GB#1");
    }

    /// Codex PR#9 round 16 (P2, the SC exclusion wire fields): FR-23C
    /// requires per-request entry/exit exclusions, but
    /// SelectionModifiers carried none — only administrator-wide
    /// config could constrain a single selection. The fields exist on
    /// the wire now and compose into the core constraints (a non-SC
    /// target carrying them refuses typed, FR-23F's own rule).
    #[test]
    fn per_request_secure_core_exclusions_ride_the_wire() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        // Exclude the fixture's only entry — the routed request
        // refuses with the dedicated code.
        let error = engine
            .resolve(
                &ConnectTarget::SecureCore {
                    entry_country: None,
                    exit_country: None,
                },
                &SelectionModifiers {
                    excluded_entry_countries: vec!["CH".into()],
                    ..modifiers()
                },
            )
            .expect_err("the only entry country is excluded by the REQUEST");
        assert_eq!(error.code, RpcErrorCode::SecureCoreUnavailable);

        // A non-SC target carrying them refuses typed (FR-23F).
        let error = engine
            .resolve(
                &ConnectTarget::Fastest,
                &SelectionModifiers {
                    excluded_entry_countries: vec!["CH".into()],
                    ..modifiers()
                },
            )
            .expect_err("entry exclusions are Secure Core's alone (FR-23F)");
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
    }

    /// Codex PR#9 round 16 (P2, probe parallelism): the configured
    /// `latency_probe.parallelism` (default 4) was declared and
    /// validated but never read — the run executed serially, so with
    /// the default 20 candidates x 750 ms timeouts against an 8 s
    /// round deadline only the first ~10 could ever be attempted.
    /// The pin: with parallelism 2 and four probeable endpoints, the
    /// executor observes CONCURRENT probes (high-water >= 2 —
    /// pre-fix the serial run's high-water is 1).
    #[test]
    fn probes_run_at_the_configured_parallelism() {
        let in_flight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let high_water = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seam = {
            let in_flight = std::sync::Arc::clone(&in_flight);
            let high_water = std::sync::Arc::clone(&high_water);
            move |_addr: SocketAddr, _timeout: Duration| -> Option<Duration> {
                let now = in_flight.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                high_water.fetch_max(now, std::sync::atomic::Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(30));
                in_flight.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                Some(Duration::from_millis(5))
            }
        };
        let mut config = SystemConfig::default();
        config.server_selection.latency_probe.parallelism = 2;
        config.server_selection.latency_probe.max_candidates = 8;
        let engine = engine_over(config, 1_000_000, seam);
        let result = engine
            .resolve(
                &ConnectTarget::Fastest,
                &SelectionModifiers {
                    by: Some("latency".into()),
                    ..modifiers()
                },
            )
            .expect("the parallel round selects");
        assert_eq!(result.winner.signals.provenance, "probe-observed");
        assert!(
            high_water.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "probes ran concurrently (high-water 1 = the serial pre-fix)"
        );
    }

    /// Codex PR#9 round 17 (P1, the random override): a RANDOM target
    /// IS its own ranking — `select random --by official` used to
    /// convert the policy to Official before the target mapped to
    /// Fastest, so the FR-23G backend-authority gate (keyed on the
    /// RESOLVED policy) skipped, and a free account got a
    /// locally-selected "random" winner. The override refuses typed
    /// now, for every plan.
    #[test]
    fn a_random_target_rejects_ranking_overrides() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = engine
            .resolve(
                &ConnectTarget::Random,
                &SelectionModifiers {
                    by: Some("official".into()),
                    ..modifiers()
                },
            )
            .expect_err("--by cannot convert the random target (pre-fix: a local winner)");
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
        assert!(
            error.message.contains("random"),
            "the refusal names the target's own semantics: {error}"
        );

        // The same refusal under a PAID plan — the constraint is not
        // plan-dependent.
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let error = engine
            .resolve(
                &ConnectTarget::Random,
                &SelectionModifiers {
                    by: Some("load".into()),
                    ..modifiers()
                },
            )
            .expect_err("paid plans cannot override random either");
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
    }

    /// Codex PR#9 round 17 (P2, boundary precedence): a non-canonical
    /// target country read differently by plan — the r16 location
    /// gate shadowed the validation for free accounts
    /// (EntitlementMissing/exit 4) while paid accounts reached the
    /// core's InvalidParams/exit 2. Every country-ish wire input
    /// validates at the boundary now, BEFORE any entitlement gate
    /// (round 13's tracked item, landed).
    #[test]
    fn country_inputs_validate_before_entitlement_gates() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = engine
            .resolve(&country("gb"), &modifiers())
            .expect_err("malformed input is InvalidParams for EVERY plan");
        assert_eq!(
            error.code,
            RpcErrorCode::InvalidParams,
            "pre-fix the location gate shadowed the validation (exit 4): {error}"
        );

        // The Secure Core entry arm...
        let error = engine
            .resolve(
                &ConnectTarget::SecureCore {
                    entry_country: Some("ch".into()),
                    exit_country: None,
                },
                &modifiers(),
            )
            .expect_err("the entry country validates at the boundary");
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
        // ...and the EXIT arm (the gate review's unpinned-arm catch).
        let error = engine
            .resolve(
                &ConnectTarget::SecureCore {
                    entry_country: None,
                    exit_country: Some("se".into()),
                },
                &modifiers(),
            )
            .expect_err("the exit country validates at the boundary");
        assert_eq!(error.code, RpcErrorCode::InvalidParams);

        // The exclusion lists — under a target where a gate WOULD
        // fire first for this free plan (the gate review's
        // order-vacuity catch: under Fastest no gate intervenes, so
        // the core's own validation already refused; under a direct
        // country target the r16 location gate used to).
        let error = engine
            .resolve(
                &country("GB"),
                &SelectionModifiers {
                    excluded_countries: vec!["gb".into()],
                    ..modifiers()
                },
            )
            .expect_err("the exclusion list validates before the location gate");
        assert_eq!(
            error.code,
            RpcErrorCode::InvalidParams,
            "pre-fix this arm read EntitlementMissing (the location gate): {error}"
        );

        // The Secure Core exclusion lists (round 16's wire fields —
        // also unpinned).
        let error = engine
            .resolve(
                &ConnectTarget::SecureCore {
                    entry_country: None,
                    exit_country: None,
                },
                &SelectionModifiers {
                    excluded_entry_countries: vec!["ch".into()],
                    ..modifiers()
                },
            )
            .expect_err("the entry-exclusion list validates at the boundary");
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
        let error = engine
            .resolve(
                &ConnectTarget::SecureCore {
                    entry_country: None,
                    exit_country: None,
                },
                &SelectionModifiers {
                    excluded_exit_countries: vec!["se".into()],
                    ..modifiers()
                },
            )
            .expect_err("the exit-exclusion list validates at the boundary");
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
    }

    /// Codex PR#9 round 18 (P2, the tie watermark): a same-second
    /// etag change made the FIRST stamper permanent — if the newer
    /// ACTIVE revision lost the tie race, every request under it
    /// planned empty, probed, and never wrote: no reuse, no
    /// rate-limit, forever. The table now defers to the ACTIVE
    /// revision (the latest observed): it REPLACES a tied table;
    /// only non-active tied keys (older in-flight rounds) concede.
    #[test]
    fn a_tied_active_revision_adopts_the_table() {
        let revision: Arc<Mutex<(String, u64)>> =
            Arc::new(Mutex::new(("\"tie-a\"".to_owned(), 1_771_000_000u64)));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let answers = {
            let calls = std::sync::Arc::clone(&calls);
            move |_addr: SocketAddr, _timeout: Duration| -> Option<Duration> {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Some(Duration::from_millis(5))
            }
        };
        let mut engine = engine_over(SystemConfig::default(), 1_000_000, answers);
        {
            let revision = std::sync::Arc::clone(&revision);
            let body = catalog_body();
            engine.catalog_read = Box::new(move || {
                let (etag, fetched) = revision.lock().expect("revision holder").clone();
                Ok(Some(Arc::new(CachedCatalog {
                    schema_version: 1,
                    etag: Some(etag),
                    fetched_unix: fetched,
                    body: body.clone(),
                })))
            });
        }
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let by_latency = SelectionModifiers {
            by: Some("latency".into()),
            ..modifiers()
        };
        // Stamp the table under tie-a.
        engine
            .resolve(&ConnectTarget::Fastest, &by_latency)
            .expect("the first revision probes");
        let after_first = calls.load(std::sync::atomic::Ordering::SeqCst);
        assert!(after_first > 0);

        // The SAME-SECOND refresh: a different etag, an identical
        // fetched stamp. The new revision is now the ACTIVE one.
        *revision.lock().expect("revision holder") = ("\"tie-b\"".to_owned(), 1_771_000_000);
        engine
            .resolve(&ConnectTarget::Fastest, &by_latency)
            .expect("the tied ACTIVE revision adopts the table");
        let after_second = calls.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            after_second > after_first,
            "the adoption probes fresh (pre-fix the tie made it stale forever)"
        );
        assert!(
            !engine.probe_state().is_empty(),
            "the ACTIVE revision's observations are WRITTEN (pre-fix: never)"
        );

        // And the third request under the same revision REUSES them.
        engine
            .resolve(&ConnectTarget::Fastest, &by_latency)
            .expect("the adopted table serves reuse");
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            after_second,
            "no third probe — the adopted observations are reused inside the window"
        );
        assert_eq!(
            engine.probe_revision(),
            Some(("\"tie-b\"".to_owned(), 0)),
            "the table carries the ADOPTED revision's key"
        );
    }

    /// Codex PR#9 round 19 (P2, the dedicated protocol code): the
    /// taxonomy defines `ProtocolUnavailable` (exit 18) for exactly
    /// this case, but a protocol-eliminated selection mapped to the
    /// generic NoEligibleServer (exit 5) — clients could not
    /// distinguish a protocol incompatibility from exhausted
    /// constraints. The first eliminating stage decides: protocol
    /// -> ProtocolUnavailable; the FR-22 report still rides details.
    #[test]
    fn a_protocol_eliminated_selection_returns_the_dedicated_code() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        // The fixture's physicals carry no TLS endpoint: a Stealth
        // requirement eliminates every candidate at the protocol
        // stage.
        let error = engine
            .resolve(
                &country("GB"),
                &SelectionModifiers {
                    required_protocol: Some(SelectionProtocol::Stealth),
                    ..modifiers()
                },
            )
            .expect_err("no GB physical speaks Stealth in the fixture");
        assert_eq!(
            error.code,
            RpcErrorCode::ProtocolUnavailable,
            "pre-fix the generic NoEligibleServer: {error}"
        );
        assert!(
            error.details.is_some(),
            "the FR-22 report still rides details"
        );
    }

    /// Codex PR#9 round 20 (P2, the last-stage tier rule): the
    /// account-tier availability reason fired on ANY tier elimination
    /// — a free snapshot over a pool where the paid rows die at tier
    /// AND the surviving tier-0 rows die at protocol read
    /// `account-tier` (upgrade advice!) though upgrading would not
    /// make the survivors compatible. The tier reason now requires
    /// tier to be the LAST eliminating stage, the protocol rule's
    /// own discipline.
    #[test]
    fn account_tier_reason_requires_the_last_eliminating_stage() {
        // Location CH: anti-censorship excludes CH physicals, so the
        // tier-0 GB rows survive to the protocol stage (no TLS in
        // the fixture) while the paid rows die at tier/server-type.
        let engine = engine_with_location(SystemConfig::default(), "CH");
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        engine
            .resolve(&country("GB"), &modifiers())
            .expect_err("free + direct location refuses — but primes the cache");
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:anti-censorship",
        );
        assert!(!availability.available);
        assert_eq!(
            availability.reason.as_deref(),
            Some("protocol-unavailable"),
            "the last eliminating stage is protocol — upgrading would not help the \
             surviving tier-0 rows (pre-fix: account-tier): {:?}",
            availability
        );
    }

    /// Codex PR#9 round 20 (P2, the FR-23F boundary item — r17's
    /// tracked pair): `secure-core CH→CH` read EntitlementMissing for
    /// free accounts (the capability gate first) but InvalidParams
    /// for paid (the core's equality check) — plan-dependent
    /// semantics for one malformed request. The cross-field check is
    /// at the boundary now, with the other validations.
    #[test]
    fn equal_secure_core_sides_refuse_before_entitlement_gates() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = engine
            .resolve(
                &ConnectTarget::SecureCore {
                    entry_country: Some("CH".into()),
                    exit_country: Some("CH".into()),
                },
                &modifiers(),
            )
            .expect_err("a route through itself is malformed for EVERY plan");
        assert_eq!(
            error.code,
            RpcErrorCode::InvalidParams,
            "pre-fix the capability gate shadowed it (exit 4): {error}"
        );
        assert!(
            error.message.contains("differ"),
            "names FR-23F's hop-through rule: {error}"
        );
    }

    /// Codex PR#9 round 19 (P2, the availability twin): a group whose
    /// declared protocol no eligible server speaks read the generic
    /// no-eligible-server — the listing could not present the precise
    /// protocol reason. The protocol stage gets the account-tier
    /// treatment: `protocol-unavailable`.
    #[test]
    fn group_availability_names_the_protocol_reason() {
        // anti-censorship declares the Stealth override AND the
        // physical-country exclusion — a cached location satisfies
        // the latter so the protocol stage is what empties the pool
        // (the fixture's physicals carry no TLS endpoint).
        let engine = engine_with_location(SystemConfig::default(), "GB");
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        engine
            .resolve(&country("GB"), &modifiers())
            .expect("primes the paid cache");
        let availability = availability_of(
            &engine.groups_catalog().expect("the registry serves"),
            "proton:anti-censorship",
        );
        assert!(
            !availability.available,
            "no member speaks the declared protocol"
        );
        assert_eq!(
            availability.reason.as_deref(),
            Some("protocol-unavailable"),
            "pre-fix the generic no-eligible-server: {:?}",
            availability
        );
    }

    /// Codex PR#9 round 19 (P2, the watermark staleness): note_active
    /// bound authority to REQUEST ARRIVAL — an old-catalog round that
    /// paused after its read could overwrite the watermark AFTER a
    /// newer same-second round adopted the table, then REPLACE the
    /// newer table under its stolen authority. The watermark is
    /// MONOTONIC now: bound to the catalog-read SEQUENCE, a note from
    /// an earlier read is rejected. (The end-to-end interleaving is
    /// unconstructible — both pause seams have their own guards, the
    /// r10 generation semantics and the catalog park ordering — so
    /// the contract pins at the table unit; the resolve-level tests
    /// stay green under it.)
    #[test]
    fn a_late_note_cannot_steal_the_watermark() {
        let table = ProbeTable::default();
        // Read seq 1 observes key A; read seq 5 observes key B (a
        // same-second refresh — the fetched stamps tie).
        table.note_active(1, ("key-a".to_owned(), 100));
        table.note_active(5, ("key-b".to_owned(), 100));
        // Read seq 2 — PAUSED after seq 5's read — arrives LAST with
        // the OLD key: rejected (monotonic), pre-fix it overwrote.
        table.note_active(2, ("key-a".to_owned(), 100));
        assert_eq!(
            table.active_key(),
            Some(("key-b".to_owned(), 100)),
            "the watermark belongs to the LATEST READ, not the latest arrival"
        );
    }

    /// Codex PR-9 (P1, the entitlement tier): a FREE account's
    /// selection must never return a PAID-tier server. Pre-fix the
    /// context carried only the PF boolean — the full cached catalog
    /// reached `select()` unfiltered, so `country CH` (whose only
    /// member, CH#10, is tier 2) happily returned the paid server.
    /// The S8 `MaxTier` now composes onto the core's
    /// account-entitlement stage (FR-23P's own stage, ahead of online
    /// state) and the refusal's FR-22 report names it.
    ///
    /// ROUND 16, P1 rewrite: `country CH` under a free plan now
    /// refuses EARLIER — the direct-location gate (FR-23G: naming a
    /// location is the paid capability) fires before the core's tier
    /// stage. The account-tier ELIMINATION semantics live on in the
    /// fastest-country group arm of
    /// `free_account_ranks_only_free_tier_members` (a group target is
    /// not a named location); this test pins the gate.
    #[test]
    fn free_account_selection_eliminates_paid_tier_servers() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = engine
            .resolve(&country("CH"), &modifiers())
            .expect_err("a free account cannot name a location (FR-23G)");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(
            error.message.contains("location"),
            "the round-16 gate names the capability: {error}"
        );
    }

    /// The same composition over a mixed field — now BOTH arms of the
    /// round-5 paid-location gate: a FREE account's fastest-europe
    /// REFUSES (choosing a location IS the paid capability); a PAID
    /// account's winner is a free-tier member with the FR-22 report
    /// accounting the other members to the account-tier stage.
    #[test]
    fn free_account_ranks_only_free_tier_members() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let error = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "veilport:fastest-europe".into(),
                },
                &modifiers(),
            )
            .expect_err("a free account may not choose a location (the regional gate)");
        assert_eq!(error.code, RpcErrorCode::EntitlementMissing);
        assert!(
            error.message.contains("paid plan"),
            "the refusal names the capability: {error}"
        );

        // The tier-ranking half rides a NON-regional group (the
        // registry classifies fastest-country PlanDependent, not
        // PaidLocationSelection) so the free fixture still reaches
        // the account-tier stage.
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let result = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "proton:fastest-country".into(),
                },
                &modifiers(),
            )
            .expect("the non-regional group serves the free account");
        assert_eq!(result.winner.name, "GB#1", "official order over tier 0");
        assert_eq!(result.winner.tier, 0);
        assert!(
            result
                .hard_filters
                .stages
                .iter()
                .any(|stage| stage.stage == "account-tier" && stage.eliminated == 3),
            "every tier-2 logical is accounted to the entitlement tier (the stage precedes \
             geography): {:?}",
            result.hard_filters.stages
        );
    }

    /// A PAID account (MaxTier 3) keeps the full field — the stage is
    /// the account's, not a global paywall.
    #[test]
    fn paid_account_selection_includes_paid_tier_servers() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(&country("CH"), &modifiers())
            .expect("MaxTier 3 covers the tier-2 server");
        assert_eq!(result.winner.name, "CH#10");
        assert_eq!(result.winner.tier, 2);
    }

    /// FR-23S at the tier seam: a paid-location group (asia's only
    /// fixture member is tier 2) reports UNAVAILABLE under a free
    /// account with the precise entitlement reason — pre-fix the
    /// availability path ignored entitlements entirely and asia read
    /// available. Free-member groups (europe) stay available. The
    /// NETWORK-FREE listing (round 4, P2) uses the CACHED snapshot:
    /// the test primes it with one resolve first (which composes and
    /// stores), then the listing reads it without traffic.
    #[test]
    fn free_account_reports_paid_location_groups_unavailable() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        // Prime the cached snapshot (one network composition — the
        // resolve that a logged-in session would have performed).
        drop(engine.resolve(&country("CH"), &modifiers()));
        let catalog = engine.groups_catalog().expect("the registry serves");
        let asia = catalog
            .groups
            .iter()
            .find(|group| group.id == "veilport:fastest-asia")
            .unwrap();
        assert!(!asia.availability.available);
        assert_eq!(
            asia.availability.reason.as_deref(),
            Some("entitlement"),
            "the precise FR-23S entitlement reason"
        );
        let europe = catalog
            .groups
            .iter()
            .find(|group| group.id == "veilport:fastest-europe")
            .unwrap();
        assert!(
            !europe.availability.available,
            "Europe is likewise a paid-location group — unavailable to the free account"
        );
        assert_eq!(europe.availability.reason.as_deref(), Some("entitlement"));

        // The paid account keeps asia available.
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        // Prime the network-free cache (the listing reads the CACHED
        // snapshot — round 4's contract).
        drop(engine.resolve(&country("CH"), &modifiers()));
        let catalog = engine.groups_catalog().expect("the registry serves");
        let asia = catalog
            .groups
            .iter()
            .find(|group| group.id == "veilport:fastest-asia")
            .unwrap();
        assert!(asia.availability.available);
    }

    /// `group show` rides the same availability seam: the paid-location
    /// group's summary carries the account-tier reason under a free
    /// account.
    #[test]
    fn free_account_group_show_carries_the_tier_reason() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        // Prime the cached snapshot (the network-free listing's source).
        drop(engine.resolve(&country("CH"), &modifiers()));
        let details = engine
            .group_details("veilport:fastest-asia")
            .expect("the group stays visible (FR-23S)");
        assert!(!details.summary.availability.available);
        assert_eq!(
            details.summary.availability.reason.as_deref(),
            Some("entitlement")
        );
    }

    /// FR-23Q end to end: the country-excluding group refuses without
    /// a source, composes the config source, and the explicit request
    /// outranks it — with the winning source visible in the result.
    #[test]
    fn physical_country_sources_compose_fr23q() {
        // No source anywhere: the typed refusal (never a connect
        // without the exclusion).
        let engine = default_engine();
        let error = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "proton:fastest-excluding-my-country".into(),
                },
                &modifiers(),
            )
            .expect_err("no source must refuse");
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
        assert!(
            error.message.contains("physical-country-required"),
            "the FR-23Q token: {error}"
        );

        // The config source: the group selects, excluding GB.
        let mut config = SystemConfig::default();
        config.connection_groups.physical_country = Some("GB".into());
        let engine = engine_over(config, 1_000_000, never_answers);
        let result = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "proton:fastest-excluding-my-country".into(),
                },
                &modifiers(),
            )
            .expect("the config source composes");
        assert_ne!(
            result.winner.exit_country, "GB",
            "the physical country is excluded"
        );
        assert_eq!(
            result.physical_country.as_ref().map(|pc| pc.source),
            Some(PhysicalCountrySource::Config)
        );
        assert_eq!(
            result
                .physical_country
                .as_ref()
                .map(|pc| pc.country.as_str()),
            Some("GB")
        );
        assert!(result.catalog.group_catalog_revision.is_some());
        assert!(result.group.is_some());

        // The explicit request outranks the config (FR-23Q's order).
        let mut config = SystemConfig::default();
        config.connection_groups.physical_country = Some("CH".into());
        let engine = engine_over(config, 1_000_000, never_answers);
        let result = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "proton:fastest-excluding-my-country".into(),
                },
                &SelectionModifiers {
                    physical_country: Some("GB".into()),
                    ..modifiers()
                },
            )
            .expect("the explicit source wins");
        assert_eq!(
            result.physical_country.as_ref().map(|pc| pc.source),
            Some(PhysicalCountrySource::ExplicitRequest)
        );
        assert_ne!(result.winner.exit_country, "GB");

        // The third source: with no explicit and no config value, the
        // CACHED Muon location serves (read-only — this request never
        // fetches, FR-23R) and reports its provenance.
        let engine = engine_with_location(SystemConfig::default(), "GB");
        let result = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "proton:fastest-excluding-my-country".into(),
                },
                &modifiers(),
            )
            .expect("the cached location composes");
        assert_eq!(
            result.physical_country.as_ref().map(|pc| pc.source),
            Some(PhysicalCountrySource::CachedLocation)
        );
        assert_ne!(result.winner.exit_country, "GB");
    }

    /// Codex PR-9 (P1, the group arm ~551): the parsed selection
    /// modifiers must MERGE into the group-resolved request — pre-fix
    /// `resolved.request` was used unchanged and `--exclude-country`
    /// was silently dropped (the result even echoed it). The
    /// discriminating shape on this fixture excludes GB (the
    /// pre-fix winner); CH never wins pre-fix, so the literal
    /// `--exclude-country CH` shape is covered by the same union.
    #[test]
    fn group_selection_honors_excluded_country_modifiers() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "veilport:fastest-europe".into(),
                },
                &SelectionModifiers {
                    excluded_countries: vec!["GB".into()],
                    ..modifiers()
                },
            )
            .expect("the exclusion constrains the group");
        assert_ne!(
            result.winner.exit_country, "GB",
            "the user exclusion eliminates every GB member"
        );
        assert_eq!(result.winner.exit_country, "CH");
    }

    /// The same merge for the `--require` family: a required feature
    /// constrains a group selection exactly as it constrains a direct
    /// one (pre-fix the modifier was dropped and GB#1 won).
    #[test]
    fn group_selection_honors_required_feature_modifiers() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "veilport:fastest-europe".into(),
                },
                &SelectionModifiers {
                    required_features: vec![SelectionFeature::P2p],
                    ..modifiers()
                },
            )
            .expect("the feature constrains the group");
        assert_eq!(
            result.winner.name, "GB-P2P",
            "the only p2p-bit member of the fixture's Europe"
        );
        assert_eq!(result.requested_features, vec!["p2p".to_owned()]);
    }

    /// The protocol precedence (FR-23P): a group's DECLARED protocol
    /// override is its official semantics — a conflicting user
    /// protocol refuses typed naming both, never a silent drop of
    /// either side (pre-fix the user's value was ignored and the
    /// selection proceeded under the group's stealth).
    #[test]
    fn group_protocol_modifier_conflicts_with_a_declared_override() {
        let engine = default_engine();
        let error = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "proton:anti-censorship".into(),
                },
                &SelectionModifiers {
                    physical_country: Some("GB".into()),
                    required_protocol: Some(SelectionProtocol::WireguardUdp),
                    ..modifiers()
                },
            )
            .expect_err("a conflicting protocol must refuse");
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
        assert!(
            error.message.contains("stealth"),
            "the declared override is named: {error}"
        );
        assert!(
            error.message.contains("wireguard-udp"),
            "the requested protocol is named: {error}"
        );

        // The agreeing arm: a user protocol matching the declared
        // override is NOT a conflict — the request proceeds under the
        // group's stealth. The fixture's physicals expose no TLS
        // endpoint, so "proceeds" is observable as the protocol-COMPATIBILITY
        // elimination (the merged constraint evaluating against the
        // catalog), never a merge refusal.
        let agreed = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "proton:anti-censorship".into(),
                },
                &SelectionModifiers {
                    physical_country: Some("GB".into()),
                    required_protocol: Some(SelectionProtocol::Stealth),
                    ..modifiers()
                },
            )
            .expect_err("the fixture exposes no TLS endpoint");
        assert_eq!(
            agreed.code,
            RpcErrorCode::ProtocolUnavailable,
            "round 19: the dedicated protocol code, pre-fix the generic"
        );
        let details = agreed.details.expect("FR-22 rides details");
        assert!(
            details["stages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|stage| stage["stage"] == "protocol-compatibility"),
            "the agreeing pair reaches the protocol stage, not a refusal: {details}"
        );
    }

    /// With no declared override, the user's protocol applies to the
    /// group selection (pre-fix it was dropped and the fixture's
    /// GB#1 — a server with no TLS endpoint — won under a stealth
    /// request).
    #[test]
    fn group_selection_honors_the_protocol_modifier_without_an_override() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let error = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "veilport:fastest-europe".into(),
                },
                &SelectionModifiers {
                    required_protocol: Some(SelectionProtocol::Stealth),
                    ..modifiers()
                },
            )
            .expect_err("the fixture exposes no TLS endpoint");
        assert_eq!(
            error.code,
            RpcErrorCode::ProtocolUnavailable,
            "round 19: the dedicated protocol code, pre-fix the generic"
        );
        let details = error.details.expect("FR-22 rides details");
        assert!(
            details["stages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|stage| stage["stage"] == "protocol-compatibility"),
            "the eliminating stage is the protocol stage: {details}"
        );
    }

    /// The registry discipline end to end (T-33): a proton:* group
    /// refuses a ranking override; a regional group honors its
    /// declared override with DeclaredOverride provenance.
    #[test]
    fn group_selection_rides_the_registry_discipline() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let error = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "proton:fastest-country".into(),
                },
                &SelectionModifiers {
                    by: Some("load".into()),
                    ..modifiers()
                },
            )
            .expect_err("official groups refuse overrides");
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
        assert!(
            error.message.contains("FR-23P"),
            "the discipline's rule: {error}"
        );

        let result = engine
            .resolve(
                &ConnectTarget::Group {
                    group_id: "veilport:fastest-asia".into(),
                },
                &SelectionModifiers {
                    by: Some("load".into()),
                    ..modifiers()
                },
            )
            .expect("the declared override applies");
        assert_eq!(
            result.group.as_ref().unwrap().policy_provenance,
            "declared-override"
        );
        assert_eq!(result.selector.policy, "load");
        assert_eq!(result.winner.exit_country, "JP", "Asia's only member");
    }

    /// The forbidden throughput signal refuses typed at THIS input
    /// schema too (T-1's every-input-schema clause, the daemon arm).
    #[test]
    fn speed_ranking_refuses_typed_at_the_daemon() {
        let engine = default_engine();
        for mode in ["speed", "estimated-throughput"] {
            let error = engine
                .resolve(
                    &country("GB"),
                    &SelectionModifiers {
                        by: Some(mode.into()),
                        ..modifiers()
                    },
                )
                .expect_err("forbidden signals refuse");
            assert_eq!(error.code, RpcErrorCode::InvalidParams);
            assert!(
                error.message.contains("FR-19"),
                "`{mode}` cites the rule: {error}"
            );
        }
    }

    /// The exact-target no-fallback and the FR-22 report on the wire:
    /// an unsatisfiable request's refusal carries the structured
    /// elimination report in `details`.
    #[test]
    fn unsatisfiable_requests_carry_the_structured_report() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let error = engine
            .resolve(
                &country("GB"),
                &SelectionModifiers {
                    excluded_countries: vec!["GB".into()],
                    ..modifiers()
                },
            )
            .expect_err("the exclusion removes both GB servers");
        assert_eq!(error.code, RpcErrorCode::NoEligibleServer);
        let details = error.details.expect("FR-22 rides details");
        assert_eq!(details["considered"], 6);
        let excluded = details["stages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|stage| stage["stage"] == "excluded-country")
            .expect("the eliminating stage is named");
        assert_eq!(
            excluded["eliminated"], 3,
            "every GB logical (both standards and the P2P server)"
        );
    }

    /// The WRITE-BACK CONTRACT (the PR-3 review's track item): a
    /// latency-ranked select probes the shortlist, and UNANSWERED
    /// attempts still advance `last_attempt_ms` — the hammering guard
    /// then skips re-probing inside the rate window.
    #[test]
    fn latency_probes_write_back_last_attempt_even_when_unanswered() {
        let engine = engine_over(SystemConfig::default(), 1_000_000, never_answers);
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));

        // The first latency select: nothing answers, so the ranking
        // refuses on its data requirement (never fabricated).
        let error = engine
            .resolve(
                &country("GB"),
                &SelectionModifiers {
                    by: Some("latency".into()),
                    ..modifiers()
                },
            )
            .expect_err("no observations exist");
        assert_eq!(error.code, RpcErrorCode::NoEligibleServer);
        assert!(
            error.message.contains("latency data unavailable"),
            "{error}"
        );

        // THE contract: both probed endpoints carry the attempt clock
        // (unanswered ≠ unattempted), and no observation was invented.
        let state = engine.probe_state();
        assert_eq!(
            state
                .get("id-GB#1")
                .map(|endpoint| endpoint.last_attempt_ms),
            Some(1_000_000),
            "the unanswered GB#1 attempt must advance the clock"
        );
        assert_eq!(
            state
                .get("id-GB#2")
                .map(|endpoint| endpoint.last_attempt_ms),
            Some(1_000_000),
            "the unanswered GB#2 attempt must advance the clock"
        );
        assert!(
            state
                .values()
                .all(|endpoint| endpoint.observation.is_none()),
            "no observation was fabricated for an unanswered probe"
        );

        // The guard engages: inside the 60s window the planner refuses
        // another attempt for these endpoints.
        let decisions = plan_run(
            &["id-GB#1".to_owned(), "id-GB#2".to_owned()],
            &state,
            &engine.probe_budget(),
            1_000_000 + 10_000,
        );
        assert_eq!(decisions["id-GB#1"], ProbeDecision::RateLimited);
        assert_eq!(decisions["id-GB#2"], ProbeDecision::RateLimited);
    }

    /// Codex PR-9 (P1, the daemon's probe round): serial probing under
    /// the defaults (20 candidates × 750 ms) runs ≈15 s against the
    /// 10 s IPC request deadline — `--by latency` then answered with
    /// the TRANSPORT timeout instead of a selection. The round now
    /// carries a TOTAL wall-clock deadline
    /// (`latency_probe.round_deadline_ms`, default 8 s): probing stops
    /// when it passes, the answered prefix survives, and the unprobed
    /// fall to the FR-18 boundary — here the honest data-unavailable
    /// refusal, returned WITHIN the deadline, never the RPC timeout.
    #[test]
    fn the_probe_round_finishes_within_its_deadline_not_the_rpc_timeout() {
        fn stalls(_addr: SocketAddr, timeout: Duration) -> Option<Duration> {
            // The worst case the deadline must bound: every connect
            // runs out its full timeout unanswered.
            std::thread::sleep(timeout);
            None
        }
        // Five survivors under `fastest` (the SC route is server-type
        // eliminated), each stalling 400 ms: the pre-fix serial round
        // spends 5 × 400 = 2 s; the deadline is 500 ms (the production
        // arithmetic is 20 × 750 = 15 s vs the 10 s RPC deadline —
        // same shape, smaller numbers).
        let mut config = SystemConfig::default();
        config.server_selection.latency_probe.timeout_ms = 400;
        config.server_selection.latency_probe.round_deadline_ms = 500;
        let engine = engine_over(config, 1_000_000, stalls as fn(_, _) -> _);

        let start = Instant::now();
        let error = engine
            .resolve(
                &ConnectTarget::Fastest,
                &SelectionModifiers {
                    by: Some("latency".into()),
                    ..modifiers()
                },
            )
            .expect_err("nothing answers inside the deadline");
        let elapsed = start.elapsed();
        assert_eq!(error.code, RpcErrorCode::NoEligibleServer);
        assert!(
            error.message.contains("latency data unavailable"),
            "the honest data refusal, never a fabricated ordering: {error}"
        );
        assert!(
            elapsed < Duration::from_millis(1200),
            "the round returns within its deadline (measured {elapsed:?}; the pre-fix serial \
             round spent the full shortlist serially)"
        );
    }

    /// Codex PR-9 (P1, the probe round ~410): the table was cloned and
    /// the lock released BEFORE planning/execution, with the attempt
    /// clock advancing only at the write-back — two concurrent rounds
    /// could both see the same endpoints eligible and DOUBLE-proBE
    /// them, bypassing the per-endpoint interval and the global bound.
    /// The reservation protocol plans AND advances `last_attempt_ms`
    /// under one lock hold, before execution; the write-back then
    /// records only observations. Asserted via the connect seam's call
    /// count: exactly one probe per endpoint across both rounds.
    #[test]
    fn concurrent_rounds_never_double_probe_the_same_endpoint() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let parked_once = Arc::new(AtomicBool::new(false));
        // Forces the pre-fix interleaving deterministically: the FIRST
        // connect call parks until a second thread reaches the seam —
        // proof that thread planned probes over the pre-reservation
        // state — or 300 ms (the green case: the second round plans
        // nothing and never reaches the seam).
        let engine = {
            let calls = calls.clone();
            let parked_once = parked_once.clone();
            engine_over(
                SystemConfig::default(),
                1_000_000,
                move |_addr, _timeout| {
                    let mine = calls.fetch_add(1, Ordering::SeqCst);
                    if !parked_once.swap(true, Ordering::SeqCst) {
                        let deadline = Instant::now() + Duration::from_millis(300);
                        while calls.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                    let _ = mine;
                    Some(Duration::from_millis(25))
                },
            )
        };

        // The round-16 location gate: a direct country target needs a
        // composed paid plan.
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));

        // `country GB` shortlists exactly the three GB logicals.
        let target = country("GB");
        let mods = SelectionModifiers {
            by: Some("latency".into()),
            ..modifiers()
        };
        std::thread::scope(|scope| {
            scope.spawn(|| engine.resolve(&target, &mods));
            scope.spawn(|| engine.resolve(&target, &mods));
        });

        assert_eq!(
            calls.load(Ordering::SeqCst),
            3,
            "each of the three GB endpoints is probed exactly ONCE across both concurrent \
             rounds — the reservation holds the per-endpoint interval and the global bound \
             across sessions (pre-fix: 6, both rounds probing the full shortlist)"
        );
        // And the probe table shows it: every GB endpoint carries the
        // reserved attempt clock.
        let state = engine.probe_state();
        for endpoint in ["id-GB#1", "id-GB#2", "id-GB-P2P"] {
            assert_eq!(
                state.get(endpoint).map(|entry| entry.last_attempt_ms),
                Some(1_000_000),
                "`{endpoint}` carries the reserved attempt clock"
            );
        }
    }

    /// The verdict round's GAP-2: the daemon's `max_candidates` cap
    /// bounds the shortlist BEFORE the executor resolves addresses —
    /// what the planner's own per-run cap cannot bound (address
    /// resolution is O(catalog) per id). A fixture exceeding the cap
    /// must probe at most `max_candidates` endpoints, never every
    /// survivor. Mutation: delete the `.take(cap)` and this fails.
    #[test]
    fn the_latency_shortlist_is_capped_at_max_candidates() {
        fn answers(_addr: SocketAddr, _timeout: Duration) -> Option<Duration> {
            Some(Duration::from_millis(25))
        }
        // All six logicals survive a bare regional target (every
        // country is a member of some region only under regional
        // groups; a `fastest` target matches all six).
        let mut config = SystemConfig::default();
        config.server_selection.latency_probe.max_candidates = 3;
        let engine = engine_over(config, 1_000_000, answers as fn(_, _) -> _);

        let result = engine
            .resolve(
                &ConnectTarget::Fastest,
                &SelectionModifiers {
                    by: Some("latency".into()),
                    ..modifiers()
                },
            )
            .expect("the probed shortlist serves the ranking");
        // The unprobed survivors eliminated at the FR-18 shortlist
        // boundary (no-latency-observation) — the CONTRACT here is the
        // probe-state population: at most `max_candidates` (3)
        // endpoints carry an attempt clock, never all six survivors.
        assert_eq!(result.hard_filters.survivors, 3);
        let attempted = engine
            .probe_state()
            .values()
            .filter(|endpoint| endpoint.last_attempt_ms > 0)
            .count();
        assert_eq!(
            attempted, 3,
            "the shortlist cap bounds the probed population, not the survivor count"
        );
    }

    /// The answered arm: fresh observations serve the ranking, ride
    /// the winner's signals as `probe-observed`, and are REUSED
    /// without re-probing inside the reuse window.
    #[test]
    fn answered_probes_rank_and_are_reused_inside_the_window() {
        fn answers(_addr: SocketAddr, _timeout: Duration) -> Option<Duration> {
            Some(Duration::from_millis(25))
        }
        let engine = engine_over(SystemConfig::default(), 1_000_000, answers as fn(_, _) -> _);
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(
                &country("GB"),
                &SelectionModifiers {
                    by: Some("latency".into()),
                    ..modifiers()
                },
            )
            .expect("the answered probes rank");
        assert_eq!(result.winner.signals.provenance, "probe-observed");
        assert_eq!(result.winner.signals.latency_ms, Some(25));
        assert_eq!(
            result.hard_filters.survivors, 3,
            "every GB candidate was probed and ranked"
        );

        // The reuse window: at +10s the planner REUSES, never re-probes.
        let state = engine.probe_state();
        assert!(
            state
                .values()
                .all(|endpoint| endpoint.observation.is_some())
        );
        let decisions = plan_run(
            &["id-GB#1".to_owned(), "id-GB#2".to_owned()],
            &state,
            &engine.probe_budget(),
            1_000_000 + 10_000,
        );
        assert!(matches!(decisions["id-GB#1"], ProbeDecision::Reuse(_)));
    }

    /// ICMP fail-closed (FR-19B): the opted-in transport observes
    /// nothing (the raw-socket executor is deliberately unwired;
    /// CAP_NET_RAW is never assumed), so the latency ranking refuses
    /// on its data requirement — never a fabricated RTT.
    #[test]
    fn icmp_transport_fails_closed() {
        fn answers(_addr: SocketAddr, _timeout: Duration) -> Option<Duration> {
            panic!("the icmp arm must never reach the TCP connect seam")
        }
        let mut config = SystemConfig::default();
        config.server_selection.latency_probe.transport = ProbeTransport::Icmp;
        let engine = engine_over(config, 1_000_000, answers as fn(_, _) -> _);
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let error = engine
            .resolve(
                &country("GB"),
                &SelectionModifiers {
                    by: Some("latency".into()),
                    ..modifiers()
                },
            )
            .expect_err("the icmp arm observes nothing");
        assert_eq!(error.code, RpcErrorCode::NoEligibleServer);
        assert!(
            error.message.contains("latency data unavailable"),
            "{error}"
        );
    }

    /// The registry-served catalog (FR-23I/U/S): the full 14 groups,
    /// the revision stamps, and per-group availability — the
    /// country-excluding group reports physical-country-required, the
    /// regional groups are available (or no-eligible-server where the
    /// fixture has no members), and nothing here performs a network
    /// request.
    #[test]
    fn groups_catalog_serves_the_registry_with_availability() {
        let engine = default_engine();
        let catalog = engine.groups_catalog().expect("the registry serves");
        assert_eq!(catalog.groups.len(), 14, "the canonical registry");
        assert!(!catalog.catalog_revision.is_empty());
        assert!(!catalog.taxonomy_revision.is_empty());

        let excluding = catalog
            .groups
            .iter()
            .find(|group| group.id == "proton:fastest-excluding-my-country")
            .unwrap();
        assert!(!excluding.availability.available);
        assert_eq!(
            excluding.availability.reason.as_deref(),
            Some("physical-country-required")
        );

        let asia = catalog
            .groups
            .iter()
            .find(|group| group.id == "veilport:fastest-asia")
            .unwrap();
        // The regional group is GROUP-LEVEL entitlement-gated (round 6):
        // no cached snapshot on this engine → composition-missing, never
        // a false available — even though the fixture's JP#1 is a
        // tier-0 member.
        assert!(
            !asia.availability.available,
            "the regional group is entitlement-gated (no snapshot composed on this engine)"
        );
        assert_eq!(
            asia.availability.reason.as_deref(),
            Some("entitlement-composition-missing")
        );

        // GB/CH/SE are European, but Europe is a PaidLocationSelection
        // regional group under the round-6 gate: with no snapshot
        // composed on this engine it reports composition-missing (never
        // a false available); South America has no member at all.
        let europe = catalog
            .groups
            .iter()
            .find(|group| group.id == "veilport:fastest-europe")
            .unwrap();
        assert!(!europe.availability.available);
        assert_eq!(
            europe.availability.reason.as_deref(),
            Some("entitlement-composition-missing")
        );
        let south_america = catalog
            .groups
            .iter()
            .find(|group| group.id == "veilport:fastest-south-america")
            .unwrap();
        assert!(!south_america.availability.available);
        assert_eq!(
            south_america.availability.reason.as_deref(),
            Some("entitlement-composition-missing"),
            "the regional gate precedes the member check (no snapshot on this engine)"
        );
    }

    /// `group show`: the full definition for a known id; the typed
    /// refusal for an unknown one.
    #[test]
    fn group_show_serves_definitions_and_refuses_unknown_ids() {
        let engine = default_engine();
        let details = engine
            .group_details("proton:max-security")
            .expect("the routed group details");
        assert_eq!(details.summary.id, "proton:max-security");
        assert_eq!(details.target, "secure-core");
        assert_eq!(details.target_detail.as_deref(), Some("fastest->fastest"));
        assert!(details.immutable);
        assert!(!details.sources.is_empty());

        let error = engine
            .group_details("proton:nonexistent")
            .expect_err("unknown ids refuse");
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
        assert!(error.message.contains("unknown group"));
    }

    /// The group-catalog availability names no-catalog when nothing is
    /// cached (FR-23S: the group stays VISIBLE with its reason).
    #[test]
    fn groups_without_a_catalog_report_no_catalog() {
        let engine = engine_without_catalog();
        let catalog = engine.groups_catalog().expect("the registry still serves");
        assert_eq!(catalog.groups.len(), 14, "FR-23S: visibility survives");
        assert!(
            catalog
                .groups
                .iter()
                .all(|group| !group.availability.available)
        );
        assert!(
            catalog
                .groups
                .iter()
                .all(|group| group.availability.reason.as_deref() == Some("no-catalog"))
        );
    }

    /// The balanced composition (P2-2) through the daemon: the
    /// config's weights reach the ranking (a load-only weight set
    /// picks the lowest-load GB server, inverting the score order).
    #[test]
    fn balanced_composes_the_configured_weights() {
        let mut config = SystemConfig::default();
        config.server_selection.balanced_weights.load = 1.0;
        config.server_selection.balanced_weights.latency = 0.0;
        config.server_selection.balanced_weights.stability = 0.0;
        config.server_selection.balanced_weights.feature_match = 0.0;
        let engine = engine_over(config, 1_000_000, never_answers);
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(
                &country("GB"),
                &SelectionModifiers {
                    by: Some("balanced".into()),
                    ..modifiers()
                },
            )
            .expect("the config weights rank");
        assert_eq!(
            result.winner.name, "GB-P2P",
            "load 10 beats 20 and 80 under a load-only weight set"
        );
        let weighted = result
            .winner
            .signals
            .weighted
            .expect("balanced carries the breakdown");
        assert_eq!(result.winner.signals.provenance, "weighted-breakdown");
        assert!(weighted.load_term > 0.0);
        assert_eq!(
            weighted.latency_term, 0.0,
            "the config zeroed the latency weight"
        );
    }

    /// The random policy draws on OS entropy through the daemon
    /// (RandomEntropyRequired is unreachable here) and the special
    /// classes map onto the feature constraints (p2p selects the P2P
    /// server). Both arms under a PAID plan: the round-8 capability
    /// gate and round-9's FR-23G backend authority make both
    /// entitlement-carried (free/login-free random is
    /// backend-authorized, not local).
    #[test]
    fn paid_plans_draw_os_entropy_and_specials_map_to_features() {
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let result = engine
            .resolve(&ConnectTarget::Random, &modifiers())
            .expect("paid local random draws entropy");
        assert_eq!(result.selector.policy, "random");
        assert!(result.winner.signals.proton_score.is_some());

        let p2p = engine
            .resolve(
                &ConnectTarget::Special {
                    class: SpecialClass::P2p,
                },
                &modifiers(),
            )
            .expect("the p2p class selects under a paid plan");
        assert_eq!(p2p.winner.name, "GB-P2P", "the feature bit filtered");
        assert_eq!(p2p.selector.target, "p2p");
    }

    /// An adapter whose fetch LANDS LATE (a paid snapshot after the
    /// delay): the post-wait re-check race — the session lane swaps
    /// the adapter while a waiter is parked on this worker's slot.
    struct DelayedEntitlements {
        delay_ms: u64,
        body: &'static str,
    }

    impl DelayedEntitlements {
        fn paid(delay_ms: u64) -> Self {
            Self {
                delay_ms,
                body: FakeEntitlements::paid().body,
            }
        }
    }

    impl EntitlementsApi for DelayedEntitlements {
        fn fetch(
            &self,
        ) -> Result<
            veilport_api::entitlements::VpnEntitlements,
            veilport_api::entitlements::EntitlementsError,
        > {
            std::thread::sleep(Duration::from_millis(self.delay_ms));
            veilport_api::entitlements::VpnEntitlements::from_wire_bytes(self.body.as_bytes())
        }
    }

    /// Succeeds ONCE, then fails at the TRANSPORT layer — the
    /// round-10 distinction pin: within one session, a
    /// transport-unknown outcome never invalidates the cached
    /// snapshot (a REPLACEMENT install always clears it — different
    /// seam, pinned by the replacement tests).
    struct TransportFailingAfterFirstFetch {
        served: std::sync::atomic::AtomicBool,
    }

    impl EntitlementsApi for TransportFailingAfterFirstFetch {
        fn fetch(
            &self,
        ) -> Result<
            veilport_api::entitlements::VpnEntitlements,
            veilport_api::entitlements::EntitlementsError,
        > {
            if self.served.swap(true, std::sync::atomic::Ordering::SeqCst) {
                Err(veilport_api::entitlements::EntitlementsError::Transport(
                    "synthetic transport outage".to_owned(),
                ))
            } else {
                veilport_api::entitlements::VpnEntitlements::from_wire_bytes(
                    FakeEntitlements::paid().body.as_bytes(),
                )
            }
        }
    }

    /// An adapter whose fetch NEVER lands (the worker parks in a
    /// loop): isolates the WAITER-side timing from the worker side —
    /// the deadline-clamp tests measure when the waiter gives up,
    /// never when an answer arrives.
    struct NeverLandingEntitlements;

    impl EntitlementsApi for NeverLandingEntitlements {
        fn fetch(
            &self,
        ) -> Result<
            veilport_api::entitlements::VpnEntitlements,
            veilport_api::entitlements::EntitlementsError,
        > {
            loop {
                std::thread::park();
            }
        }
    }

    /// A scripted entitlements adapter over the recorded contract's
    /// shape (paid: MaxTier 3; free: MaxTier 0). Crate-visible so the
    /// handler's feature-composition tests install the same fixture.
    pub(crate) struct FakeEntitlements {
        body: &'static str,
    }

    impl FakeEntitlements {
        pub(crate) fn paid() -> Self {
            Self {
                body: r#"{
                    "Code": 1000, "Error": null, "Details": null,
                    "Subscribed": 1, "Services": 4, "Delinquent": 0, "Credit": 0,
                    "HasPaymentMethod": 1,
                    "VPN": {
                        "Status": 1, "ExpirationTime": 1820000000,
                        "PlanName": "visionary2028", "PlanTitle": "Visionary",
                        "MaxTier": 3, "MaxConnect": 10, "Name": "synthetic",
                        "GroupID": null, "IsBusiness": false,
                        "NetShield": { "Malware": true, "AdsAndTrackers": true, "AdultContent": false }
                    }
                }"#,
            }
        }

        pub(crate) fn free() -> Self {
            Self {
                body: r#"{
                    "Code": 1000, "Error": null, "Details": null,
                    "Subscribed": 0, "Services": 1, "Delinquent": 0, "Credit": 0,
                    "HasPaymentMethod": 0,
                    "VPN": {
                        "Status": 1, "ExpirationTime": 1820000000,
                        "PlanName": "free", "PlanTitle": "Proton Free",
                        "MaxTier": 0, "MaxConnect": 1, "Name": "synthetic",
                        "GroupID": null, "IsBusiness": false, "NetShield": null
                    }
                }"#,
            }
        }

        /// An authoritative NO-ACCESS answer (wire `Status: 0`) that
        /// still carries a tier — the round-10 invalidation shape.
        pub(crate) fn no_access() -> Self {
            Self {
                body: r#"{
                    "Code": 1000, "Error": null, "Details": null,
                    "Subscribed": 0, "Services": 1, "Delinquent": 0, "Credit": 0,
                    "HasPaymentMethod": 0,
                    "VPN": {
                        "Status": 0, "ExpirationTime": 1820000000,
                        "PlanName": "free", "PlanTitle": "Proton Free",
                        "MaxTier": 3, "MaxConnect": 1, "Name": "synthetic",
                        "GroupID": null, "IsBusiness": false, "NetShield": null
                    }
                }"#,
            }
        }

        /// An ACTIVE answer with NO MaxTier (the S8 tri-state arm) —
        /// the round-10 invalidation's second shape.
        fn no_max_tier() -> Self {
            Self {
                body: r#"{
                    "Code": 1000, "Error": null, "Details": null,
                    "Subscribed": 0, "Services": 1, "Delinquent": 0, "Credit": 0,
                    "HasPaymentMethod": 0,
                    "VPN": {
                        "Status": 1, "ExpirationTime": 1820000000,
                        "PlanName": "free", "PlanTitle": "Proton Free",
                        "MaxTier": null, "MaxConnect": 1, "Name": "synthetic",
                        "GroupID": null, "IsBusiness": false, "NetShield": null
                    }
                }"#,
            }
        }
    }

    impl EntitlementsApi for FakeEntitlements {
        fn fetch(
            &self,
        ) -> Result<
            veilport_api::entitlements::VpnEntitlements,
            veilport_api::entitlements::EntitlementsError,
        > {
            veilport_api::entitlements::VpnEntitlements::from_wire_bytes(self.body.as_bytes())
        }
    }

    // ------------------------------------------------------------------
    // Redesign slice 4: the typed server listing (`ListServers`).
    // ------------------------------------------------------------------

    fn listing(
        engine: &SelectionEngine,
        filter: veilport_frontend_api::ServerFilter,
    ) -> veilport_frontend_api::ServerCatalogPage {
        *engine
            .catalog_page(&filter, 0, None, false)
            .expect("the listing serves")
    }

    fn names(page: &veilport_frontend_api::ServerCatalogPage) -> Vec<&str> {
        page.rows.iter().map(|row| row.name.as_str()).collect()
    }

    /// Every non-gateway logical, in the listing order (exit country,
    /// city, load, name), unmarked while no entitlement snapshot is
    /// cached.
    #[test]
    fn the_listing_sorts_and_leaves_rows_unmarked_without_a_snapshot() {
        let engine = default_engine();
        let page = listing(&engine, veilport_frontend_api::ServerFilter::default());
        assert_eq!(
            names(&page),
            ["CH#10", "GB-P2P", "GB#1", "GB#2", "JP#1", "CH-SE#1"]
        );
        assert_eq!(page.total_rows, 6);
        assert_eq!(page.next_offset, None);
        assert!(page.fastest.is_none());
        assert!(!page.entitlement_known);
        assert!(page.rows.iter().all(|row| row.locked.is_none()));
        let revision = page.revision.expect("a cached catalog has a revision");
        assert_eq!(revision.etag.as_deref(), Some("\"test-rev-1\""));
        assert_eq!(revision.fetched_unix, 1_771_000_000);
        let secure_core = page.rows.last().unwrap();
        assert!(secure_core.features.secure_core);
        assert_eq!(secure_core.entry_country, "CH");
        assert_eq!(secure_core.exit_country, "SE");
        assert_eq!(page.rows[0].load, Some(42));
    }

    /// The filters: country, city, features and the load cap.
    #[test]
    fn the_listing_filters_by_country_city_feature_and_load() {
        use veilport_frontend_api::ServerFilter;
        let engine = default_engine();
        let gb = listing(
            &engine,
            ServerFilter {
                country: Some("GB".into()),
                ..ServerFilter::default()
            },
        );
        assert_eq!(names(&gb), ["GB-P2P", "GB#1", "GB#2"]);
        let loaded = listing(
            &engine,
            ServerFilter {
                max_load: Some(25),
                ..ServerFilter::default()
            },
        );
        assert_eq!(names(&loaded), ["GB-P2P", "GB#1"]);
        let p2p = listing(
            &engine,
            ServerFilter {
                features: vec![SelectionFeature::P2p],
                ..ServerFilter::default()
            },
        );
        assert_eq!(names(&p2p), ["GB-P2P"]);
        let secure_core = listing(
            &engine,
            ServerFilter {
                features: vec![SelectionFeature::SecureCore],
                ..ServerFilter::default()
            },
        );
        assert_eq!(names(&secure_core), ["CH-SE#1"]);
        let nowhere = listing(
            &engine,
            ServerFilter {
                city: Some("Atlantis".into()),
                ..ServerFilter::default()
            },
        );
        assert!(nowhere.rows.is_empty());
        assert_eq!(nowhere.total_rows, 0);
    }

    /// A non-canonical country refuses typed, never approximated; an
    /// offset past the listing refuses too.
    #[test]
    fn the_listing_refuses_bad_countries_and_offsets() {
        use veilport_frontend_api::ServerFilter;
        let engine = default_engine();
        let error = engine
            .catalog_page(
                &ServerFilter {
                    country: Some("gb".into()),
                    ..ServerFilter::default()
                },
                0,
                None,
                false,
            )
            .unwrap_err();
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
        let error = engine
            .catalog_page(&ServerFilter::default(), 7, None, false)
            .unwrap_err();
        assert_eq!(error.code, RpcErrorCode::InvalidParams);
        // The exact end is an empty last page, not an error.
        let page = engine
            .catalog_page(&ServerFilter::default(), 6, None, false)
            .unwrap();
        assert!(page.rows.is_empty());
        assert_eq!(page.next_offset, None);
    }

    /// A later page naming a revision the cache no longer holds refuses
    /// with `catalog-revision-changed`; the matching one serves. With
    /// no cached catalog, a first page is empty and a later one
    /// refuses the same way.
    #[test]
    fn a_changed_revision_refuses_a_later_page() {
        use veilport_frontend_api::{CatalogRevision, ServerFilter};
        let engine = default_engine();
        let first = listing(&engine, ServerFilter::default());
        let revision = first.revision.clone().unwrap();
        engine
            .catalog_page(&ServerFilter::default(), 2, Some(&revision), false)
            .expect("the same revision serves");
        let stale = CatalogRevision {
            etag: Some("\"test-rev-0\"".into()),
            fetched_unix: revision.fetched_unix,
        };
        let error = engine
            .catalog_page(&ServerFilter::default(), 2, Some(&stale), false)
            .unwrap_err();
        assert!(veilport_frontend_api::is_catalog_revision_changed(&error));

        let empty = engine_without_catalog();
        let page = empty
            .catalog_page(&ServerFilter::default(), 0, None, true)
            .expect("no catalog is an empty listing");
        assert!(page.revision.is_none());
        assert!(page.rows.is_empty());
        assert!(page.fastest.is_none());
        // The pick refuses as `select` does with no catalog, so "no
        // catalog yet" is not mistaken for "nothing to pick".
        let select = empty
            .resolve(&ConnectTarget::Fastest, &modifiers())
            .unwrap_err();
        assert_eq!(
            page.fastest_refusal.as_ref().map(|refusal| refusal.code),
            Some(select.code)
        );
        let plain = empty
            .catalog_page(&ServerFilter::default(), 0, None, false)
            .unwrap();
        assert_eq!(plain.fastest_refusal, None, "no pick asked, no refusal");
        let error = empty
            .catalog_page(&ServerFilter::default(), 0, Some(&revision), false)
            .unwrap_err();
        assert!(veilport_frontend_api::is_catalog_revision_changed(&error));
    }

    /// A listing larger than one page's byte budget pages: every page
    /// fits the budget, the offsets chain, and the pages reassemble to
    /// the whole listing in order.
    #[test]
    fn a_large_listing_pages_inside_the_byte_budget() {
        use veilport_frontend_api::{SERVER_PAGE_BYTES, ServerFilter};
        let mut body: serde_json::Value = serde_json::from_str(&catalog_body()).unwrap();
        let template = body["LogicalServers"][1].clone();
        let logicals: Vec<serde_json::Value> = (0..3000)
            .map(|index| {
                let mut logical = template.clone();
                logical["ID"] = serde_json::json!(format!("id-GB#{index}"));
                logical["Name"] = serde_json::json!(format!("GB#{index:04}"));
                logical
            })
            .collect();
        body["LogicalServers"] = serde_json::Value::Array(logicals);
        let body = body.to_string();
        let mut engine = default_engine();
        engine.catalog_read = Box::new(move || {
            Ok(Some(Arc::new(CachedCatalog {
                schema_version: 1,
                etag: Some("\"big\"".to_owned()),
                fetched_unix: 1,
                body: body.clone(),
            })))
        });
        let mut offset = 0;
        let mut revision = None;
        let mut seen = Vec::new();
        let mut pages = 0;
        loop {
            let page = engine
                .catalog_page(&ServerFilter::default(), offset, revision.as_ref(), false)
                .expect("a page");
            assert_eq!(page.total_rows, 3000);
            let bytes = serde_json::to_vec(&page.rows).unwrap().len();
            assert!(bytes <= SERVER_PAGE_BYTES + page.rows.len() + 2, "{bytes}");
            seen.extend(page.rows.iter().map(|row| row.name.clone()));
            revision = page.revision.clone();
            pages += 1;
            match page.next_offset {
                Some(next) => offset = next,
                None => break,
            }
        }
        assert!(pages > 1, "3000 rows do not fit one page");
        let expected: Vec<String> = (0..3000).map(|index| format!("GB#{index:04}")).collect();
        assert_eq!(seen, expected);
    }

    /// `fastest` is the server `resolve` picks for the same filters
    /// (FR-127RA: the listing and `select` never disagree), and only
    /// the first page carries it.
    #[test]
    fn the_listing_fastest_is_the_select_winner() {
        use veilport_frontend_api::ServerFilter;
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let filter = ServerFilter {
            country: Some("GB".into()),
            ..ServerFilter::default()
        };
        let page = engine.catalog_page(&filter, 0, None, true).unwrap();
        let selected = engine.resolve(&country("GB"), &modifiers()).unwrap();
        assert_eq!(page.fastest.as_ref(), Some(&selected.winner));
        let later = engine.catalog_page(&filter, 1, None, true).unwrap();
        assert!(later.fastest.is_none());

        let capped = ServerFilter {
            country: Some("GB".into()),
            max_load: Some(15),
            ..ServerFilter::default()
        };
        let page = engine.catalog_page(&capped, 0, None, true).unwrap();
        assert_eq!(
            page.fastest.as_ref().map(|s| s.name.as_str()),
            Some("GB-P2P")
        );
    }

    /// A free plan's snapshot marks paid-tier rows `account-tier` and
    /// plan-gated capabilities `plan-feature`; a paid plan marks
    /// nothing.
    #[test]
    fn the_listing_marks_rows_against_the_cached_snapshot() {
        use veilport_frontend_api::{ServerFilter, ServerLock};
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let _ = engine.resolve(&ConnectTarget::Fastest, &modifiers());
        let page = listing(&engine, ServerFilter::default());
        assert!(page.entitlement_known, "the resolve composed a snapshot");
        let lock = |name: &str| {
            page.rows
                .iter()
                .find(|row| row.name == name)
                .unwrap()
                .locked
        };
        assert_eq!(lock("CH#10"), Some(ServerLock::AccountTier));
        assert_eq!(lock("JP#1"), Some(ServerLock::AccountTier));
        assert_eq!(lock("GB#1"), None);
        assert_eq!(lock("GB-P2P"), Some(ServerLock::PlanFeature));

        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let _ = engine.resolve(&ConnectTarget::Fastest, &modifiers());
        let page = listing(&engine, ServerFilter::default());
        assert!(page.entitlement_known);
        assert!(page.rows.iter().all(|row| row.locked.is_none()));
    }

    /// A refused pick never costs the rows: a free plan browsing a
    /// paid-only country gets the rows, marked `account-tier`, with
    /// the typed refusal `select` gives beside them.
    #[test]
    fn a_refused_fastest_pick_still_serves_the_rows() {
        use veilport_frontend_api::{ServerFilter, ServerLock};
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::free()));
        let select = engine
            .resolve(&country("JP"), &modifiers())
            .expect_err("a free plan cannot pick a paid-only country");
        let filter = ServerFilter {
            country: Some("JP".into()),
            ..ServerFilter::default()
        };
        let page = engine
            .catalog_page(&filter, 0, None, true)
            .expect("the rows are served");
        assert_eq!(names(&page), ["JP#1"]);
        assert_eq!(page.rows[0].locked, Some(ServerLock::AccountTier));
        assert!(page.fastest.is_none());
        assert_eq!(
            page.fastest_refusal.as_ref().map(|refusal| refusal.code),
            Some(select.code)
        );
    }

    /// A Secure Core filter picks from the Secure Core fleet (the
    /// location targets rank only the Standard fleet), and the pick is
    /// the routed `select` winner.
    #[test]
    fn a_secure_core_filter_picks_from_the_secure_core_fleet() {
        use veilport_frontend_api::ServerFilter;
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let filter = ServerFilter {
            features: vec![SelectionFeature::SecureCore],
            ..ServerFilter::default()
        };
        let page = engine.catalog_page(&filter, 0, None, true).unwrap();
        assert_eq!(names(&page), ["CH-SE#1"]);
        assert_eq!(page.fastest_refusal, None);
        assert_eq!(
            page.fastest.as_ref().map(|pick| pick.name.as_str()),
            Some("CH-SE#1")
        );
    }

    /// The listing matches a city as the city target does (ASCII case
    /// folded), and a pick the listing would not show refuses instead
    /// of naming a server outside the results.
    #[test]
    fn the_fastest_pick_stays_inside_the_listed_rows() {
        use veilport_frontend_api::ServerFilter;
        let engine = default_engine();
        engine
            .entitlement()
            .install(Arc::new(FakeEntitlements::paid()));
        let folded = ServerFilter {
            country: Some("GB".into()),
            city: Some("city".into()),
            ..ServerFilter::default()
        };
        let page = engine.catalog_page(&folded, 0, None, true).unwrap();
        assert_eq!(names(&page), ["GB-P2P", "GB#1", "GB#2"]);
        let pick = page.fastest.as_ref().expect("a GB server is picked");
        assert!(names(&page).contains(&pick.name.as_str()));

        // The routed Secure Core target cannot express a city: its
        // winner is not a listed row, so no pick is offered.
        let unexpressible = ServerFilter {
            city: Some("Atlantis".into()),
            features: vec![SelectionFeature::SecureCore],
            ..ServerFilter::default()
        };
        let page = engine.catalog_page(&unexpressible, 0, None, true).unwrap();
        assert!(page.rows.is_empty());
        assert!(page.fastest.is_none());
        assert_eq!(
            page.fastest_refusal.as_ref().map(|refusal| refusal.code),
            Some(RpcErrorCode::NoEligibleServer)
        );
    }
}
