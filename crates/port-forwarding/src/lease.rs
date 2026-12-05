//! The NAT-PMP lease state machine (T-40): pure, clock-injected, no
//! I/O. The daemon's worker feeds it [`Event`]s with `now`, performs
//! the returned [`Step`]'s send (via `map_proton_pair` /
//! `release_proton_pair`), feeds the outcome back, and sleeps until
//! [`LeaseFsm::next_deadline`]. For `Mapped`/`Failed`, the worker passes
//! the instant the owed `Map` send BEGAN as `now`, so the lease timing
//! is anchored no later than the gateway's own (the grant's clock
//! started when the request arrived there).
//!
//! Lifecycle (FR-90/91/93):
//! - `Start` → REQUESTING: a map request is owed; a failed request
//!   retries after 2 s, doubling, capped at 30 s, for as long as the
//!   worker runs — the tunnel being up is the worker's precondition,
//!   not the FSM's. A dropped answer cannot stall it: every owed send
//!   arms a retry deadline (1 s after `Start`).
//! - a grant shorter than [`MIN_LIFETIME`] (after clamping to the
//!   requested lifetime) or on public port 0 is unusable — its port is
//!   NOT adopted. While REQUESTING it counts as a failure; while a port
//!   is HELD it is not a miss (the gateway answered, so it has already
//!   replaced the held mapping): the port is lost at once and the
//!   lease reacquires through REQUESTING.
//! - a mapping → ACTIVE: renewal due at HALF the granted lifetime, and
//!   the mapping's own expiry horizon is tracked.
//! - a failed renewal → EXPIRING: retried every 5 s, never past the
//!   expiry horizon. Reaching the horizon loses the port (the gateway
//!   has dropped it) and drops back to REQUESTING, suggesting the old
//!   port.
//! - every port appearance/change/loss is a [`PortEvent`] — the
//!   worker's single trigger for publication and the FR-93 event.
//!
//! The gateway epoch (RFC 6886 §3.6) is deliberately not tracked: it
//! only arrives in answers to our own requests, every one of which
//! already re-establishes the mapping and carries the current port —
//! a reboot surfaces as a `Changed`/`Lost` event at the same moment
//! an epoch check would. (Unsolicited announcements are multicast and
//! do not cross the tunnel.)

use std::time::{Duration, Instant};

use crate::nat_pmp::PROTON_LIFETIME_SECS;

/// A successful mapping as the FSM consumes it (for Proton: the
/// UDP+TCP pair on one port, the shorter lifetime).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapping {
    /// The external port the gateway assigned.
    pub public_port: u16,
    /// The granted lifetime.
    pub lifetime: Duration,
}

/// What happened, fed to [`LeaseFsm::handle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The tunnel is up and port forwarding is on (FR-90).
    Start,
    /// The worker woke (at or after [`LeaseFsm::next_deadline`]).
    Tick,
    /// The owed map request succeeded.
    Mapped(Mapping),
    /// The owed map request failed without replacing the held
    /// mapping (silence, a refusal, I/O): a miss.
    Failed,
    /// The gateway ANSWERED but the result is unusable as a pair — the
    /// transport's `PortMismatch` (UDP and TCP granted on different
    /// ports). At least one grant already replaced the held mapping,
    /// so a held port is lost at once, not kept to its old horizon.
    Invalidated,
    /// The UDP leg was granted (`mapping`) but the TCP leg failed (the
    /// transport's `Partial`): the UDP grant replaced the held UDP
    /// mapping. A different or unusable UDP grant loses a held port at
    /// once; a usable same-port grant is a miss whose horizon is cut
    /// to the UDP grant's expiry when that comes sooner.
    PartiallyMapped(Mapping),
    /// The user or teardown releases the lease.
    Release,
    /// The tunnel died: the mapping is meaningless without it.
    TunnelDown,
}

/// The I/O a step owes the gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owed {
    /// Request (or renew) the mapping pair.
    Map {
        /// 0 on a fresh request; the held/last port otherwise.
        suggested_external_port: u16,
    },
    /// Release the mapping pair (lifetime 0).
    Release,
}

/// A change in the forwarded port — publication and the FR-93 event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortEvent {
    /// A port is now forwarded (none was before).
    Assigned(u16),
    /// The forwarded port changed.
    Changed {
        /// The port that is no longer forwarded.
        old: u16,
        /// The port forwarded from now on.
        new: u16,
    },
    /// No port is forwarded any more.
    Lost,
}

/// The outcome of one [`LeaseFsm::handle`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Step {
    /// The send owed now, if any. A `Map` send must be answered with
    /// `Mapped`/`Failed`.
    pub send: Option<Owed>,
    /// The port change to publish, if any.
    pub port_event: Option<PortEvent>,
}

/// The lease's phase, as status shows it (FR-92).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    /// No lease.
    Inactive,
    /// No port held; a request is in flight or backing off.
    Requesting {
        /// Consecutive failed requests.
        failures: u32,
    },
    /// A port is mapped and the last renewal succeeded.
    Active {
        /// The forwarded port.
        port: u16,
    },
    /// A port is held but renewals are failing.
    Expiring {
        /// The forwarded port (still valid until its horizon).
        port: u16,
        /// Consecutive failed renewals.
        misses: u32,
    },
}

/// Timing of a held lease, for status (FR-92).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseInfo {
    /// The forwarded port.
    pub port: u16,
    /// When the next renewal (or renewal retry) is due.
    pub renew_at: Instant,
    /// When the gateway drops the mapping unless renewed.
    pub expires_at: Instant,
}

/// Mappings shorter than this are unusable (a 0/1-second grant would
/// otherwise turn renewal into a tight loop): treated as a failure.
pub const MIN_LIFETIME: Duration = Duration::from_secs(4);
/// The retry interval for a failing renewal (capped at the horizon).
pub const RENEW_RETRY: Duration = Duration::from_secs(5);
/// The first request-retry backoff; doubles per failure.
pub const REQUEST_BACKOFF_BASE: Duration = Duration::from_secs(1);
/// The request-retry backoff cap.
pub const REQUEST_BACKOFF_MAX: Duration = Duration::from_secs(30);

fn request_backoff(failures: u32) -> Duration {
    REQUEST_BACKOFF_BASE
        .saturating_mul(1u32.checked_shl(failures).unwrap_or(u32::MAX))
        .min(REQUEST_BACKOFF_MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Inner {
    Inactive,
    Requesting {
        failures: u32,
        suggest: u16,
        /// When to (re)send — also guards against a dropped answer
        /// stalling the FSM.
        retry_at: Instant,
    },
    Held {
        port: u16,
        misses: u32,
        renew_at: Instant,
        expires_at: Instant,
    },
}

/// The lease FSM. Created per connection; the clock enters as `now`.
#[derive(Debug, Clone)]
pub struct LeaseFsm {
    inner: Inner,
    /// The lifetime we ask for — a grant above it is clamped (the RFC
    /// lets a gateway grant less, never more).
    requested_lifetime: Duration,
}

impl Default for LeaseFsm {
    fn default() -> Self {
        Self::new(Duration::from_secs(u64::from(PROTON_LIFETIME_SECS)))
    }
}

impl LeaseFsm {
    /// A fresh, INACTIVE FSM asking for `requested_lifetime` leases
    /// (raised to [`MIN_LIFETIME`] — a shorter request could never
    /// yield a usable grant).
    pub fn new(requested_lifetime: Duration) -> Self {
        Self {
            inner: Inner::Inactive,
            requested_lifetime: requested_lifetime.max(MIN_LIFETIME),
        }
    }

    /// Whether a grant is usable once clamped to the request.
    fn usable(&self, mapping: &Mapping) -> bool {
        mapping.public_port != 0 && mapping.lifetime.min(self.requested_lifetime) >= MIN_LIFETIME
    }

    /// The phase, for status.
    pub fn state(&self) -> LeaseState {
        match self.inner {
            Inner::Inactive => LeaseState::Inactive,
            Inner::Requesting { failures, .. } => LeaseState::Requesting { failures },
            Inner::Held {
                port, misses: 0, ..
            } => LeaseState::Active { port },
            Inner::Held { port, misses, .. } => LeaseState::Expiring { port, misses },
        }
    }

    /// The held lease's timing, if a port is held.
    pub fn lease_info(&self) -> Option<LeaseInfo> {
        match self.inner {
            Inner::Held {
                port,
                renew_at,
                expires_at,
                ..
            } => Some(LeaseInfo {
                port,
                renew_at,
                expires_at,
            }),
            _ => None,
        }
    }

    /// When the worker must next deliver `Tick` (`None`: idle).
    pub fn next_deadline(&self) -> Option<Instant> {
        match self.inner {
            Inner::Inactive => None,
            Inner::Requesting { retry_at, .. } => Some(retry_at),
            Inner::Held { renew_at, .. } => Some(renew_at),
        }
    }

    /// Applies one event at `now`.
    pub fn handle(&mut self, event: Event, now: Instant) -> Step {
        match (event, self.inner) {
            (Event::Start, Inner::Inactive) => self.request(0, 0, now),
            (
                Event::Tick,
                Inner::Requesting {
                    failures,
                    suggest,
                    retry_at,
                },
            ) if now >= retry_at => self.request(failures, suggest, now),
            (
                Event::Tick,
                Inner::Held {
                    port, expires_at, ..
                },
            ) if now >= expires_at => {
                // The horizon passed unrenewed: the gateway dropped it.
                let mut step = self.request(0, port, now);
                step.port_event = Some(PortEvent::Lost);
                step
            }
            (
                Event::Tick,
                Inner::Held {
                    port,
                    misses,
                    renew_at,
                    expires_at,
                },
            ) if now >= renew_at => {
                // Push the deadline out so a duplicate Tick before the
                // answer cannot double-send.
                self.inner = Inner::Held {
                    port,
                    misses,
                    renew_at: (now + RENEW_RETRY).min(expires_at),
                    expires_at,
                };
                Step {
                    send: Some(Owed::Map {
                        suggested_external_port: port,
                    }),
                    port_event: None,
                }
            }
            (Event::Mapped(mapping), Inner::Requesting { .. } | Inner::Held { .. })
                if self.usable(&mapping) =>
            {
                self.mapped(mapping, now)
            }
            (
                Event::Mapped(_) | Event::Failed | Event::Invalidated | Event::PartiallyMapped(_),
                Inner::Requesting {
                    failures, suggest, ..
                },
            ) => {
                let failures = failures.saturating_add(1);
                self.inner = Inner::Requesting {
                    failures,
                    suggest,
                    retry_at: now + request_backoff(failures),
                };
                Step::default()
            }
            (
                Event::PartiallyMapped(udp),
                Inner::Held {
                    port,
                    misses,
                    expires_at,
                    ..
                },
            ) if udp.public_port == port && self.usable(&udp) => {
                // The UDP leg renewed the held port; the TCP leg did
                // not answer — a miss (TCP's mapping may still hold to
                // the old horizon), but never past the UDP grant's
                // own expiry.
                let expires_at = expires_at.min(now + udp.lifetime.min(self.requested_lifetime));
                self.inner = Inner::Held {
                    port,
                    misses: misses.saturating_add(1),
                    renew_at: (now + RENEW_RETRY).min(expires_at),
                    expires_at,
                };
                Step::default()
            }
            (
                Event::Mapped(_) | Event::Invalidated | Event::PartiallyMapped(_),
                Inner::Held { port, .. },
            ) => {
                // The gateway ANSWERED with an unusable grant: it has
                // already replaced the held mapping (a 1 s grant ends
                // it within the second; a port-0 or different port
                // makes the publication stale). Unlike a transport
                // failure, the old horizon is no longer the gateway's:
                // lose the port now and reacquire — backed off, so a
                // gateway that keeps granting too little cannot spin
                // the worker — suggesting the old port.
                let failures = 1;
                self.inner = Inner::Requesting {
                    failures,
                    suggest: port,
                    retry_at: now + request_backoff(failures),
                };
                Step {
                    send: None,
                    port_event: Some(PortEvent::Lost),
                }
            }
            (
                Event::Failed,
                Inner::Held {
                    port,
                    misses,
                    expires_at,
                    ..
                },
            ) => {
                self.inner = Inner::Held {
                    port,
                    misses: misses.saturating_add(1),
                    renew_at: (now + RENEW_RETRY).min(expires_at),
                    expires_at,
                };
                Step::default()
            }
            (Event::Release, Inner::Requesting { .. }) => {
                // A request may have landed gateway-side unanswered.
                self.inner = Inner::Inactive;
                Step {
                    send: Some(Owed::Release),
                    port_event: None,
                }
            }
            (Event::Release, Inner::Held { .. }) => {
                self.inner = Inner::Inactive;
                Step {
                    send: Some(Owed::Release),
                    port_event: Some(PortEvent::Lost),
                }
            }
            (Event::TunnelDown, inner) => {
                self.inner = Inner::Inactive;
                Step {
                    send: None,
                    port_event: matches!(inner, Inner::Held { .. }).then_some(PortEvent::Lost),
                }
            }
            // Start while running, an early Tick, a late answer after
            // Release/TunnelDown, Release while Inactive: nothing owed.
            _ => Step::default(),
        }
    }

    fn request(&mut self, failures: u32, suggest: u16, now: Instant) -> Step {
        self.inner = Inner::Requesting {
            failures,
            suggest,
            retry_at: now + request_backoff(failures),
        };
        Step {
            send: Some(Owed::Map {
                suggested_external_port: suggest,
            }),
            port_event: None,
        }
    }

    fn mapped(&mut self, mapping: Mapping, now: Instant) -> Step {
        let lifetime = mapping.lifetime.min(self.requested_lifetime);
        let port = mapping.public_port;
        let port_event = match self.inner {
            Inner::Held { port: old, .. } if old != port => {
                Some(PortEvent::Changed { old, new: port })
            }
            Inner::Held { .. } => None,
            _ => Some(PortEvent::Assigned(port)),
        };
        self.inner = Inner::Held {
            port,
            misses: 0,
            renew_at: now + lifetime / 2,
            expires_at: now + lifetime,
        };
        Step {
            send: None,
            port_event,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn mapping(port: u16, lifetime: u64) -> Mapping {
        Mapping {
            public_port: port,
            lifetime: secs(lifetime),
        }
    }

    fn map_send(port: u16) -> Option<Owed> {
        Some(Owed::Map {
            suggested_external_port: port,
        })
    }

    /// An FSM holding 41234 for 60 s from t0.
    fn active(t0: Instant) -> LeaseFsm {
        let mut fsm = LeaseFsm::default();
        fsm.handle(Event::Start, t0);
        fsm.handle(Event::Mapped(mapping(41234, 60)), t0);
        fsm
    }

    /// T-40 happy path on Proton's 60 s lease: start owes a fresh
    /// request; the grant is Assigned with renewal at 30 s and expiry
    /// at 60 s; an early tick owes nothing; the due tick renews
    /// suggesting the held port; a same-port renewal emits no event.
    #[test]
    fn t40_the_lease_lifecycle_renews_at_half_life() {
        let t0 = Instant::now();
        let mut fsm = LeaseFsm::default();
        assert_eq!(fsm.state(), LeaseState::Inactive);
        assert_eq!(fsm.next_deadline(), None);
        assert_eq!(fsm.handle(Event::Start, t0).send, map_send(0));
        assert_eq!(fsm.state(), LeaseState::Requesting { failures: 0 });

        let step = fsm.handle(Event::Mapped(mapping(41234, 60)), t0);
        assert_eq!(step.port_event, Some(PortEvent::Assigned(41234)));
        assert_eq!(fsm.state(), LeaseState::Active { port: 41234 });
        assert_eq!(
            fsm.lease_info(),
            Some(LeaseInfo {
                port: 41234,
                renew_at: t0 + secs(30),
                expires_at: t0 + secs(60),
            })
        );

        assert_eq!(fsm.handle(Event::Tick, t0 + secs(29)), Step::default());
        assert_eq!(fsm.handle(Event::Tick, t0 + secs(30)).send, map_send(41234));
        let step = fsm.handle(Event::Mapped(mapping(41234, 60)), t0 + secs(31));
        assert_eq!(step, Step::default(), "same port: no event");
        assert_eq!(fsm.next_deadline(), Some(t0 + secs(61)));
    }

    /// FR-93: a renewal that returns a DIFFERENT port is a Changed event.
    #[test]
    fn a_renewal_on_a_new_port_is_a_change_event() {
        let t0 = Instant::now();
        let mut fsm = active(t0);
        fsm.handle(Event::Tick, t0 + secs(30));
        let step = fsm.handle(Event::Mapped(mapping(50000, 60)), t0 + secs(30));
        assert_eq!(
            step.port_event,
            Some(PortEvent::Changed {
                old: 41234,
                new: 50000,
            })
        );
        assert_eq!(fsm.state(), LeaseState::Active { port: 50000 });
    }

    /// A failed renewal → EXPIRING, retried every 5 s via Tick (the
    /// retry actually FIRES), recovering to ACTIVE on success.
    #[test]
    fn a_failed_renewal_retries_on_tick_and_recovers() {
        let t0 = Instant::now();
        let mut fsm = active(t0);
        fsm.handle(Event::Tick, t0 + secs(30));
        assert_eq!(fsm.handle(Event::Failed, t0 + secs(32)), Step::default());
        assert_eq!(
            fsm.state(),
            LeaseState::Expiring {
                port: 41234,
                misses: 1,
            }
        );
        assert_eq!(fsm.next_deadline(), Some(t0 + secs(37)));
        assert_eq!(fsm.handle(Event::Tick, t0 + secs(36)), Step::default());
        assert_eq!(fsm.handle(Event::Tick, t0 + secs(37)).send, map_send(41234));
        let step = fsm.handle(Event::Mapped(mapping(41234, 60)), t0 + secs(38));
        assert_eq!(step.port_event, None);
        assert_eq!(fsm.state(), LeaseState::Active { port: 41234 });
    }

    /// Renewal retries never go past the horizon; reaching it loses
    /// the port and re-requests suggesting the old one — no release
    /// (the gateway already dropped the mapping).
    #[test]
    fn the_expiry_horizon_loses_the_port_and_re_requests() {
        let t0 = Instant::now();
        let mut fsm = active(t0);
        let mut now = t0 + secs(30);
        while let Some(Owed::Map { .. }) = fsm.handle(Event::Tick, now).send {
            fsm.handle(Event::Failed, now);
            now = fsm.next_deadline().expect("held");
            assert!(now <= t0 + secs(60), "never scheduled past the horizon");
            if now == t0 + secs(60) {
                break;
            }
        }
        let step = fsm.handle(Event::Tick, t0 + secs(60));
        assert_eq!(step.port_event, Some(PortEvent::Lost));
        assert_eq!(step.send, map_send(41234));
        assert_eq!(fsm.state(), LeaseState::Requesting { failures: 0 });
        assert_eq!(fsm.lease_info(), None);
        // The re-request carries its own stall guard …
        assert_eq!(fsm.next_deadline(), Some(t0 + secs(61)));
        // … and a NEW port after a loss is Assigned, not Changed.
        let step = fsm.handle(Event::Mapped(mapping(50000, 60)), t0 + secs(60));
        assert_eq!(step.port_event, Some(PortEvent::Assigned(50000)));
    }

    /// A dropped answer cannot stall REQUESTING: the send armed a 1 s
    /// guard, an earlier tick is a no-op, the due tick re-sends.
    #[test]
    fn a_dropped_request_answer_is_resent_by_the_stall_guard() {
        let t0 = Instant::now();
        let mut fsm = LeaseFsm::default();
        fsm.handle(Event::Start, t0);
        assert_eq!(fsm.next_deadline(), Some(t0 + secs(1)));
        assert_eq!(
            fsm.handle(Event::Tick, t0 + Duration::from_millis(999)),
            Step::default()
        );
        assert_eq!(fsm.handle(Event::Tick, t0 + secs(1)).send, map_send(0));
    }

    /// An unusable SUCCESSFUL grant while HELD (sub-minimum or port 0)
    /// is not a miss: the gateway answered, so it has already replaced
    /// the 60 s mapping (a 1 s grant at t=30 ends it at t=31, and a
    /// different port makes the held publication stale). The port is
    /// Lost at once — never kept to the old horizon — and the lease
    /// reacquires through REQUESTING (backed off, so a gateway that
    /// keeps granting 1 s cannot spin it), suggesting the old port.
    #[test]
    fn an_unusable_grant_while_held_loses_the_port_and_reacquires() {
        let t0 = Instant::now();
        for bad in [mapping(50000, 1), mapping(41234, 1), mapping(0, 60)] {
            let mut fsm = active(t0);
            fsm.handle(Event::Tick, t0 + secs(30));
            let step = fsm.handle(Event::Mapped(bad), t0 + secs(30));
            assert_eq!(
                step,
                Step {
                    send: None,
                    port_event: Some(PortEvent::Lost),
                },
                "{bad:?}"
            );
            assert_eq!(fsm.state(), LeaseState::Requesting { failures: 1 });
            assert_eq!(fsm.lease_info(), None, "no stale expiry is kept");
            let due = fsm.next_deadline().expect("a reacquire is scheduled");
            assert_eq!(due, t0 + secs(32));
            assert_eq!(fsm.handle(Event::Tick, due).send, map_send(41234));
            // The reacquired port is a fresh Assigned, not a Change.
            let step = fsm.handle(Event::Mapped(mapping(50001, 60)), due);
            assert_eq!(step.port_event, Some(PortEvent::Assigned(50001)));
            assert_eq!(fsm.state(), LeaseState::Active { port: 50001 });
        }
    }

    /// An unusable grant while EXPIRING (renewals already failing) is
    /// handled the same way: Lost now, not at the old horizon.
    #[test]
    fn an_unusable_grant_while_expiring_loses_the_port_too() {
        let t0 = Instant::now();
        let mut fsm = active(t0);
        fsm.handle(Event::Tick, t0 + secs(30));
        fsm.handle(Event::Failed, t0 + secs(30));
        fsm.handle(Event::Tick, t0 + secs(35));
        let step = fsm.handle(Event::Mapped(mapping(41234, 1)), t0 + secs(35));
        assert_eq!(step.port_event, Some(PortEvent::Lost));
        assert_eq!(fsm.state(), LeaseState::Requesting { failures: 1 });
    }

    /// The bot round's split-port P2: a renewal whose pair came back
    /// on DIFFERENT ports (the transport's `PortMismatch`) was
    /// answered — at least one grant already replaced the held
    /// mapping, so the held port no longer forwards both protocols.
    /// `Invalidated` loses it now (held or expiring) and reacquires;
    /// while REQUESTING it is an ordinary backed-off miss.
    #[test]
    fn a_split_port_renewal_invalidates_the_held_port() {
        let t0 = Instant::now();
        let mut fsm = active(t0);
        fsm.handle(Event::Tick, t0 + secs(30));
        let step = fsm.handle(Event::Invalidated, t0 + secs(30));
        assert_eq!(
            step,
            Step {
                send: None,
                port_event: Some(PortEvent::Lost),
            }
        );
        assert_eq!(fsm.state(), LeaseState::Requesting { failures: 1 });
        assert_eq!(fsm.lease_info(), None, "no stale expiry is kept");
        let due = fsm.next_deadline().expect("a reacquire is scheduled");
        assert_eq!(due, t0 + secs(32));
        assert_eq!(fsm.handle(Event::Tick, due).send, map_send(41234));

        let mut expiring = active(t0);
        expiring.handle(Event::Tick, t0 + secs(30));
        expiring.handle(Event::Failed, t0 + secs(30));
        expiring.handle(Event::Tick, t0 + secs(35));
        let step = expiring.handle(Event::Invalidated, t0 + secs(35));
        assert_eq!(step.port_event, Some(PortEvent::Lost));

        let mut fresh = LeaseFsm::default();
        fresh.handle(Event::Start, t0);
        assert_eq!(fresh.handle(Event::Invalidated, t0), Step::default());
        assert_eq!(fresh.state(), LeaseState::Requesting { failures: 1 });
    }

    /// The bot round's partial-pair P2: the UDP leg was granted, then
    /// the TCP leg failed. The UDP grant already replaced the held UDP
    /// mapping — a DIFFERENT or unusable UDP grant makes the held port
    /// stale for UDP, so it is lost at once; a usable same-port UDP
    /// grant is a miss (TCP may still hold), its horizon cut to the
    /// UDP grant's own expiry when that comes sooner.
    #[test]
    fn a_partial_pair_loses_a_stale_port_and_misses_otherwise() {
        let t0 = Instant::now();
        for stale in [mapping(50000, 60), mapping(41234, 1), mapping(0, 60)] {
            let mut fsm = active(t0);
            fsm.handle(Event::Tick, t0 + secs(30));
            let step = fsm.handle(Event::PartiallyMapped(stale), t0 + secs(30));
            assert_eq!(step.port_event, Some(PortEvent::Lost), "{stale:?}");
            assert_eq!(fsm.state(), LeaseState::Requesting { failures: 1 });
        }

        let mut same = active(t0);
        same.handle(Event::Tick, t0 + secs(30));
        let step = same.handle(Event::PartiallyMapped(mapping(41234, 60)), t0 + secs(30));
        assert_eq!(step, Step::default());
        assert_eq!(
            same.state(),
            LeaseState::Expiring {
                port: 41234,
                misses: 1,
            }
        );
        assert_eq!(
            same.lease_info().expect("held").expires_at,
            t0 + secs(60),
            "TCP still ends at the old horizon"
        );

        let mut shorter = active(t0);
        shorter.handle(Event::Tick, t0 + secs(30));
        shorter.handle(Event::PartiallyMapped(mapping(41234, 20)), t0 + secs(30));
        let info = shorter.lease_info().expect("held");
        assert_eq!(info.expires_at, t0 + secs(50), "the UDP leg ends sooner");
        assert!(info.renew_at <= info.expires_at);

        let mut fresh = LeaseFsm::default();
        fresh.handle(Event::Start, t0);
        assert_eq!(
            fresh.handle(Event::PartiallyMapped(mapping(41234, 60)), t0),
            Step::default()
        );
        assert_eq!(fresh.state(), LeaseState::Requesting { failures: 1 });
    }

    /// A transport failure while HELD is still a miss (the gateway may
    /// never have seen the renewal): EXPIRING, no event, port kept.
    #[test]
    fn a_failed_renewal_is_a_miss_that_keeps_the_port() {
        let t0 = Instant::now();
        {
            let mut fsm = active(t0);
            fsm.handle(Event::Tick, t0 + secs(30));
            assert_eq!(fsm.handle(Event::Failed, t0 + secs(30)), Step::default());
            assert_eq!(
                fsm.state(),
                LeaseState::Expiring {
                    port: 41234,
                    misses: 1,
                }
            );
        }
    }

    /// A failed first request backs off 2 s, 4 s, … capped at 30 s,
    /// re-sending on each due tick — never stuck in REQUESTING.
    #[test]
    fn failed_requests_back_off_exponentially_and_retry() {
        let t0 = Instant::now();
        let mut fsm = LeaseFsm::default();
        fsm.handle(Event::Start, t0);
        let mut now = t0;
        let mut waits = Vec::new();
        for _ in 0..7 {
            fsm.handle(Event::Failed, now);
            let due = fsm.next_deadline().expect("a retry is scheduled");
            waits.push((due - now).as_secs());
            assert_eq!(fsm.handle(Event::Tick, due).send, map_send(0));
            now = due;
        }
        assert_eq!(waits, [2, 4, 8, 16, 30, 30, 30]);
        assert_eq!(fsm.state(), LeaseState::Requesting { failures: 7 });
    }

    /// A duplicate Tick before the answer does not double-send.
    #[test]
    fn a_duplicate_tick_before_the_answer_is_idempotent() {
        let t0 = Instant::now();
        let mut fsm = active(t0);
        assert_eq!(fsm.handle(Event::Tick, t0 + secs(30)).send, map_send(41234));
        assert_eq!(fsm.handle(Event::Tick, t0 + secs(30)), Step::default());
    }

    /// Grants are clamped to the requested lifetime; a sub-minimum
    /// grant is a failure, not a tight renewal loop.
    #[test]
    fn grants_are_clamped_and_tiny_lifetimes_fail() {
        let t0 = Instant::now();
        let mut fsm = LeaseFsm::default();
        fsm.handle(Event::Start, t0);
        fsm.handle(Event::Mapped(mapping(41234, 7200)), t0);
        assert_eq!(fsm.lease_info().expect("held").expires_at, t0 + secs(60));

        let mut fresh = LeaseFsm::default();
        fresh.handle(Event::Start, t0);
        assert_eq!(
            fresh.handle(Event::Mapped(mapping(41234, 1)), t0),
            Step::default()
        );
        assert_eq!(fresh.state(), LeaseState::Requesting { failures: 1 });

        // Port 0 is never adopted (it would publish "0").
        assert_eq!(
            fresh.handle(Event::Mapped(mapping(0, 60)), t0),
            Step::default()
        );
        assert_eq!(fresh.state(), LeaseState::Requesting { failures: 2 });

        // The guard applies AFTER clamping: a tiny requested lifetime
        // is raised to the minimum, never a zero-length lease loop.
        let mut tiny = LeaseFsm::new(Duration::ZERO);
        tiny.handle(Event::Start, t0);
        tiny.handle(Event::Mapped(mapping(41234, 60)), t0);
        assert_eq!(
            tiny.lease_info().expect("held").expires_at,
            t0 + MIN_LIFETIME
        );
    }

    /// Release: a held lease owes the release send and loses the port;
    /// a requesting lease owes the send only; INACTIVE owes nothing;
    /// a late answer after release is ignored.
    #[test]
    fn release_is_explicit_idempotent_and_ignores_late_answers() {
        let t0 = Instant::now();
        let mut fsm = active(t0);
        assert_eq!(
            fsm.handle(Event::Release, t0),
            Step {
                send: Some(Owed::Release),
                port_event: Some(PortEvent::Lost),
            }
        );
        assert_eq!(fsm.handle(Event::Release, t0), Step::default());
        assert_eq!(
            fsm.handle(Event::Mapped(mapping(41234, 60)), t0),
            Step::default()
        );
        assert_eq!(fsm.state(), LeaseState::Inactive);

        let mut requesting = LeaseFsm::default();
        requesting.handle(Event::Start, t0);
        assert_eq!(
            requesting.handle(Event::Release, t0),
            Step {
                send: Some(Owed::Release),
                port_event: None,
            }
        );
    }

    /// Tunnel down: no send; Lost only if a port was held; Start then
    /// restarts cleanly; Start while running is a no-op.
    #[test]
    fn tunnel_down_resets_without_a_release_and_start_restarts() {
        let t0 = Instant::now();
        let mut fsm = active(t0);
        assert_eq!(
            fsm.handle(Event::Start, t0),
            Step::default(),
            "already running"
        );
        assert_eq!(
            fsm.handle(Event::TunnelDown, t0),
            Step {
                send: None,
                port_event: Some(PortEvent::Lost),
            }
        );
        assert_eq!(fsm.handle(Event::TunnelDown, t0), Step::default());
        assert_eq!(fsm.handle(Event::Start, t0).send, map_send(0));
        // From REQUESTING no port was held: no Lost.
        assert_eq!(fsm.handle(Event::TunnelDown, t0), Step::default());
        assert_eq!(fsm.state(), LeaseState::Inactive);
    }
}
