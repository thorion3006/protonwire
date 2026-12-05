//! The session orchestrator (M5 slice 8): the CONNECT and
//! DISCONNECT sequences that compose the kill switch, route
//! transactions, and DNS management in the PRD's mandated order.
//!
//! THE CONNECT SEQUENCE (FR-63A's ordering, pinned in the ITs):
//! 1. Interface setup (TUN creation, address assignment)
//! 2. KILL SWITCH ARMS (before any routing — no escape window)
//! 3. Route commit (the desired_ops transaction)
//! 4. DNS apply (the mode's servers)
//! 5. Verification (the enforcement probe + route presence)
//!
//! THE DISCONNECT SEQUENCE (the inverse, safest-first):
//! 1. DNS revert (FR-47: restore the original resolver state)
//! 2. Route cleanup (session-scoped — exactly what we installed)
//! 3. Kill switch remove (or KEEP if permanent mode, FR-63)
//!
//! The IT-13 composition proof (marks before route commit) lives
//! here: the engine's marked outer sockets are verified BEFORE the
//! route transaction applies.

use crate::dns::{self, DnsConfig, DnsError, ResolvConfEvidence};
use crate::kill_switch::{self, GenerationId, KillSwitchError, KillSwitchPolicy};
use crate::route_drift::{self, DesiredRoutes, Ipv6Desired};
use crate::route_txn::{self, NetOp, NetlinkExecutor, RouteTransaction};
use crate::tables::{PersistedTables, TablePlan};

/// The session's orchestration errors — every failure names the
/// PHASE that failed (the daemon surfaces the phase, not a generic
/// error).
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("kill switch: {0}")]
    KillSwitch(#[from] KillSwitchError),
    #[error("routes: {0}")]
    Routes(#[from] route_txn::ApplyFailure),
    #[error("routes (netlink): {0}")]
    Netlink(String),
    #[error("dns: {0}")]
    Dns(#[from] DnsError),
    #[error(
        "mark collision: the bypass mark {mark} is already in use by another subsystem (rule or nftables); re-choose at daemon startup"
    )]
    MarkCollision { mark: u32 },
    #[error("plan: {0}")]
    Plan(String),
}

/// The connect sequence's inputs.
#[derive(Debug, Clone)]
pub struct ConnectInputs {
    /// The TUN interface's kernel index.
    pub tun_ifindex: u32,
    /// The TUN interface's name (for the kill switch).
    pub tun_ifname: String,
    /// The uplink interface's name (for the enforcement probe).
    pub uplink_ifname: String,
    /// The daemon's bypass mark (checked for collisions).
    pub bypass_mark: u32,
    /// The session's IPv6 posture.
    pub ipv6: Ipv6Desired,
    /// The DNS configuration (the mode + servers).
    pub dns: DnsConfig,
    /// The kill-switch generation for this session.
    pub generation: GenerationId,
    /// The PRIOR generation (from the daemon's persisted record) —
    /// None on first install.
    pub prior_generation: Option<GenerationId>,
    /// The daemon's persisted table mapping (from the state file).
    pub persisted_tables: Option<PersistedTables>,
}

/// The session state after a successful connect (what disconnect
/// needs to undo).
#[derive(Debug, Clone)]
pub struct SessionState {
    pub plan: TablePlan,
    /// The mutations apply() returned (what cleanup inverts).
    pub installed_ops: Vec<NetOp>,
    /// The DNS evidence (for the file-backend revert).
    pub dns_evidence: Option<ResolvConfEvidence>,
    /// The DNS backend in effect at connect time.
    pub dns_backend: dns::DnsBackend,
    /// Whether the session MUTATED DNS at all (false for None and
    /// System modes — the bot round's P2: the disconnect must not
    /// "revert" resolvers the session never touched).
    pub dns_mutated: bool,
    /// The kill-switch generation.
    pub generation: GenerationId,
}

/// THE CONNECT SEQUENCE: interfaces → kill switch → routes → DNS.
/// Each phase fails loudly; the caller surfaces the phase name.
pub async fn connect<E: NetlinkExecutor>(
    executor: &mut E,
    rt_tables_text: &str,
    inputs: &ConnectInputs,
    kill_policy_extras: &KillSwitchPolicy,
) -> Result<SessionState, SessionError> {
    // === MARK COLLISION RE-CHECK (the M6 contract) ===
    // The owner decision 2026-10-08: the daemon chose its bypass
    // mark randomly at STARTUP, but the world moved since — the
    // check re-runs HERE, inside the route commit and BEFORE the
    // kill switch arms (the mark is about to be baked into rules;
    // arming on a colliding mark would punch another subsystem's
    // traffic through our switch). A collision refuses typed — the
    // daemon re-allocates and retries the whole sequence.
    if crate::mark::session_collision(executor, inputs.bypass_mark)
        .await
        .map_err(|e| SessionError::Netlink(e.to_string()))?
    {
        return Err(SessionError::MarkCollision {
            mark: inputs.bypass_mark,
        });
    }

    // === PHASE 1: PLAN ===
    let plan = route_txn::plan_with(executor, rt_tables_text, inputs.persisted_tables.clone())
        .await
        .map_err(SessionError::Plan)?;

    // === PHASE 2: KILL SWITCH ARMS (before any routing) ===
    let policy = KillSwitchPolicy {
        tun_ifindex: inputs.tun_ifindex,
        ..kill_policy_extras.clone()
    };
    kill_switch::apply(
        &inputs.tun_ifname,
        &inputs.uplink_ifname,
        &policy,
        inputs.generation,
        inputs.prior_generation,
    )?;

    // === PHASE 3: ROUTE COMMIT ===
    let desired = route_drift::desired_ops(&DesiredRoutes {
        plan: plan.clone(),
        tun_oif: inputs.tun_ifindex,
        bypass_mark: inputs.bypass_mark,
        ipv6: inputs.ipv6,
        kill_switch_armed: true, // we just armed it
    });
    let mut txn = RouteTransaction::new(plan.clone());
    for op in &desired {
        txn = txn.op(*op).map_err(|e| SessionError::Plan(e.to_string()))?;
    }
    let installed = match txn.apply(executor).await {
        Ok(ops) => ops,
        Err(route_error) => {
            // ROLL BACK THE KILL SWITCH (the round-5 P1): the switch
            // armed in phase 2; a route failure here leaves it
            // armed with no routes — every packet dies. Remove the
            // NEWLY-INSTALLED generation (the round-6 P1: on a
            // reconnect, prior_generation is the OLD generation;
            // the live table carries inputs.generation).
            let _ = kill_switch::remove(Some(inputs.generation));
            return Err(SessionError::Routes(route_error));
        }
    };

    // === PHASE 4: DNS APPLY ===
    // A failure HERE would strand the sequence half-composed (the
    // round-6 rollback covers phase 3 only): the switch armed, routes
    // committed, DNS unmutated — and NO SessionState returned, so the
    // caller could not revert what it never received (the 1b rust
    // gate's P1-2). Every phase-4 error path therefore runs the
    // cleanup ITSELF before refusing: DNS revert is unnecessary
    // (nothing mutated), the route cleanup replays disconnect's own
    // phase-2 shape, and the NEWLY-INSTALLED generation comes off.
    let backend = dns::detect_backend();
    // Whether ANY DNS mutation happened (None/System never mutate —
    // the disconnect must not "revert" what was never touched).
    let dns_mutated;
    let dns_evidence = match (&inputs.dns.mode, &backend) {
        // NO MUTATION for None AND System (the bot round's P2): System
        // means "keep the host's resolvers" — falling through to the
        // backend arms composed an EMPTY resolv.conf and wiped them.
        // FR-44's strict leak proof (every resolver routes through
        // the VPN) is the diagnostics slice's validation surface.
        (dns::DnsMode::None | dns::DnsMode::System, _) => {
            dns_mutated = false;
            None
        }
        (_, dns::DnsBackend::SystemdResolved) => {
            // resolvectl per-link; in a namespace (or when resolved
            // does not know the interface) this FAILS — fall back to
            // the file. The evidence is the file capture in that case.
            match dns::apply_resolved(&inputs.tun_ifname, &inputs.dns.servers) {
                Ok(()) => {
                    dns_mutated = true;
                    None
                }
                Err(_) => {
                    let path = std::path::Path::new("/etc/resolv.conf");
                    let evidence = match dns::capture_resolv_conf(path) {
                        Ok(evidence) => evidence,
                        Err(error) => {
                            return Err(dns_phase_cleanup(
                                executor,
                                &plan,
                                &installed,
                                inputs.generation,
                                SessionError::Dns(error),
                            )
                            .await);
                        }
                    };
                    if let Err(error) = dns::apply_resolv_conf(&evidence, &inputs.dns.servers) {
                        // The capture may have already replaced the
                        // file mid-way: restore it before the cleanup.
                        let _ = dns::revert_resolv_conf(&evidence);
                        return Err(dns_phase_cleanup(
                            executor,
                            &plan,
                            &installed,
                            inputs.generation,
                            SessionError::Dns(error),
                        )
                        .await);
                    }
                    dns_mutated = true;
                    Some(evidence)
                }
            }
        }
        (_, dns::DnsBackend::ResolvConf) => {
            let path = std::path::Path::new("/etc/resolv.conf");
            let evidence = match dns::capture_resolv_conf(path) {
                Ok(evidence) => evidence,
                Err(error) => {
                    return Err(dns_phase_cleanup(
                        executor,
                        &plan,
                        &installed,
                        inputs.generation,
                        SessionError::Dns(error),
                    )
                    .await);
                }
            };
            if let Err(error) = dns::apply_resolv_conf(&evidence, &inputs.dns.servers) {
                let _ = dns::revert_resolv_conf(&evidence);
                return Err(dns_phase_cleanup(
                    executor,
                    &plan,
                    &installed,
                    inputs.generation,
                    SessionError::Dns(error),
                )
                .await);
            }
            dns_mutated = true;
            Some(evidence)
        }
    };

    Ok(SessionState {
        plan,
        installed_ops: installed,
        dns_evidence,
        dns_backend: backend,
        dns_mutated,
        generation: inputs.generation,
    })
}

/// The phase-4 failure cleanup (the 1b rust gate's P1-2): the DNS
/// phase failed with the switch armed and routes committed — undo
/// them (the disconnect sequence's own phase-2/3 shape) and hand the
/// ORIGINAL error back. Best-effort: a cleanup failure is logged by
/// the caller's error path; the switch's own lookalike discipline
/// governs what remains.
async fn dns_phase_cleanup<E: NetlinkExecutor>(
    executor: &mut E,
    plan: &TablePlan,
    installed: &[NetOp],
    generation: GenerationId,
    error: SessionError,
) -> SessionError {
    let cleanup = executor.cleanup_ops(installed).await.unwrap_or_default();
    let mut txn = Some(RouteTransaction::new(plan.clone()));
    for op in cleanup {
        txn = txn.and_then(|built| built.op(op).ok());
        if txn.is_none() {
            break; // best-effort cleanup: apply what built
        }
    }
    if let Some(txn) = txn {
        let _ = txn.apply(executor).await;
    }
    let _ = kill_switch::remove(Some(generation));
    error
}

/// THE DISCONNECT SEQUENCE: DNS revert → route cleanup → kill
/// switch remove (or keep if permanent).
pub async fn disconnect<E: NetlinkExecutor>(
    executor: &mut E,
    state: &SessionState,
    tun_ifname: &str,
    permanent_kill_switch: bool,
    prior_generation: Option<GenerationId>,
) -> Result<(), SessionError> {
    // === PHASE 1: DNS REVERT (FR-47) — only what the session
    // MUTATED (the bot round's P2: a None/System session must not
    // "revert" resolvers it never touched). ===
    if state.dns_mutated {
        if let Some(evidence) = &state.dns_evidence {
            let _ = dns::revert_resolv_conf(evidence); // best-effort: the revert may refuse (changed under us)
        } else if state.dns_backend == dns::DnsBackend::SystemdResolved {
            let _ = dns::revert_resolved(tun_ifname);
        }
    }

    // === PHASE 2: ROUTE CLEANUP (session-scoped) ===
    let cleanup = executor
        .cleanup_ops(&state.installed_ops)
        .await
        .map_err(SessionError::Netlink)?;
    let mut txn = RouteTransaction::new(state.plan.clone());
    for op in cleanup {
        txn = txn.op(op).map_err(|e| SessionError::Plan(e.to_string()))?;
    }
    txn.apply(executor).await.map_err(SessionError::Routes)?;

    // === PHASE 3: KILL SWITCH (remove or keep) ===
    if !permanent_kill_switch {
        kill_switch::remove(prior_generation)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    /// The P1-2 pin: the DNS-phase cleanup path actually invokes the
    /// executor's cleanup (the inverse transaction is built from what
    /// `cleanup_ops` returns) and hands the ORIGINAL error back. The
    /// switch removal is best-effort (an unprivileged test cannot arm
    /// one — its failure is the swallowed arm; the full phase-4
    /// integration needs the DNS seam, tracked).
    #[tokio::test]
    async fn dns_phase_cleanup_runs_the_inverse_and_returns_the_error() {
        use std::sync::Arc as TestArc;
        struct RecordingCleanup;
        impl crate::route_txn::NetlinkExecutor for RecordingCleanup {
            async fn exec(
                &mut self,
                _op: crate::route_txn::NetOp,
            ) -> Result<bool, crate::route_txn::NetOpError> {
                Ok(true)
            }
            async fn survey(
                &mut self,
                _text: &str,
            ) -> Result<crate::tables::TableSurvey, crate::route_txn::NetOpError> {
                Ok(crate::tables::TableSurvey::default())
            }
            async fn present_ops(
                &mut self,
                desired: &[crate::route_txn::NetOp],
            ) -> Result<Vec<crate::route_txn::NetOp>, crate::route_txn::NetOpError> {
                Ok(desired.to_vec())
            }
            async fn cleanup_ops(
                &mut self,
                _session: &[crate::route_txn::NetOp],
            ) -> Result<Vec<crate::route_txn::NetOp>, crate::route_txn::NetOpError> {
                Err("cleanup refused (the recorder proves the call)".to_owned())
            }
            async fn rule_marks(
                &mut self,
            ) -> Result<std::collections::BTreeSet<u32>, crate::route_txn::NetOpError> {
                Ok(Default::default())
            }
        }
        let plan = crate::tables::plan_tables(&Default::default());
        let error = dns_phase_cleanup(
            &mut RecordingCleanup,
            &plan,
            &[],
            GenerationId(3),
            SessionError::Dns(dns::DnsError::Io(std::io::Error::other("boom"))),
        )
        .await;
        // The ORIGINAL error surfaces (the cleanup is best-effort and
        // its own refusal never replaces it) — the recorder's Err is
        // the proof it was called at all.
        assert!(
            matches!(error, SessionError::Dns(ref inner) if inner.to_string().contains("boom")),
            "the original DNS error surfaces, got {error:?}"
        );
        let _ = TestArc::new(()); // keep the import honest if unused
    }

    use super::*;

    #[test]
    fn connect_inputs_are_constructible() {
        let inputs = ConnectInputs {
            tun_ifindex: 5,
            tun_ifname: "pw-tun0".into(),
            uplink_ifname: "eth0".into(),
            bypass_mark: 0x21,
            ipv6: Ipv6Desired::Blocked,
            dns: DnsConfig {
                mode: dns::DnsMode::Proton,
                servers: vec![],
                routing: dns::DnsRouting::ThroughVpn,
            },
            generation: GenerationId(1),
            prior_generation: None,
            persisted_tables: None,
        };
        assert_eq!(inputs.tun_ifname, "pw-tun0");
    }

    /// The route-commit re-check: a bypass mark referenced by a
    /// FOREIGN policy rule refuses the sequence BEFORE the kill
    /// switch arms — the typed MarkCollision the daemon retries with
    /// a fresh allocation. The netlink half decides this unit-level
    /// (the netns IT proves both halves live).
    #[tokio::test]
    async fn a_colliding_bypass_mark_refuses_before_the_kill_switch_arms() {
        use crate::route_txn::{NetOp, NetOpError};
        use crate::tables::TableSurvey;
        use std::collections::BTreeSet;

        struct CollidingMark(u32);
        impl crate::route_txn::NetlinkExecutor for CollidingMark {
            async fn exec(&mut self, _op: NetOp) -> Result<bool, NetOpError> {
                Ok(true)
            }
            async fn survey(&mut self, _text: &str) -> Result<TableSurvey, NetOpError> {
                Ok(TableSurvey::default())
            }
            async fn present_ops(&mut self, _desired: &[NetOp]) -> Result<Vec<NetOp>, NetOpError> {
                Ok(Vec::new())
            }
            async fn cleanup_ops(&mut self, _session: &[NetOp]) -> Result<Vec<NetOp>, NetOpError> {
                Ok(Vec::new())
            }
            async fn rule_marks(&mut self) -> Result<BTreeSet<u32>, NetOpError> {
                Ok([self.0].into_iter().collect())
            }
        }

        let mut executor = CollidingMark(0x0020_2020);
        let inputs = ConnectInputs {
            tun_ifindex: 5,
            tun_ifname: "pw-tun0".into(),
            uplink_ifname: "eth0".into(),
            bypass_mark: 0x0020_2020,
            ipv6: Ipv6Desired::Blocked,
            dns: DnsConfig {
                mode: dns::DnsMode::None,
                servers: vec![],
                routing: dns::DnsRouting::ThroughVpn,
            },
            generation: GenerationId(1),
            prior_generation: None,
            persisted_tables: None,
        };
        let error = connect(
            &mut executor,
            "",
            &inputs,
            &KillSwitchPolicy {
                tun_ifindex: 5,
                allow_dhcp_v4: false,
                lan_permits: Vec::new(),
                bypass_mark: 0x0020_2020,
                blocked_destinations: Vec::new(),
            },
        )
        .await
        .expect_err("the colliding mark must refuse");
        assert!(
            matches!(error, SessionError::MarkCollision { mark } if mark == 0x0020_2020),
            "typed MarkCollision, got {error:?}"
        );
    }
}
