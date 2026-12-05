//! The UDP transport to the NAT-PMP gateway (RFC 6886, port 5351 —
//! through the tunnel, the gateway is the NAT's inside address): a
//! connected socket, a bounded doubling retry, response matching, and
//! the Proton UDP+TCP mapping pair the lease FSM consumes. A gateway
//! REFUSAL (nonzero result code) is definitive — never retried into a
//! guess.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::lease::{Event, Mapping};
use crate::nat_pmp::{
    MapRequest, MappingResponse, PROTON_INTERNAL_PORT, Protocol, RESPONSE_LEN, decode_response,
};

/// The NAT-PMP gateway port (RFC 6886: UDP 5351).
pub const NAT_PMP_PORT: u16 = 5351;

/// Receive buffer: larger than any valid answer, so an oversized
/// datagram is SEEN as oversized (and refused by the decoder) instead
/// of being silently truncated to a plausible 16 bytes.
const RECV_BUF_LEN: usize = 64;

/// How long a release waits for (and discards) the gateway's answer.
const RELEASE_DRAIN: Duration = Duration::from_millis(250);

/// The send/recv seam against the gateway — tests double this; the
/// daemon's worker drives [`UdpGateway`] through it.
pub trait GatewayStream {
    /// Send one request datagram to the gateway.
    fn send(&mut self, bytes: &[u8]) -> io::Result<()>;
    /// Receive one datagram, waiting no later than `deadline`. Silence
    /// is `WouldBlock` or `TimedOut`.
    fn recv_until(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<usize>;
    /// Discards every datagram already queued — called before each
    /// exchange so a LATE answer to an earlier (timed-out) exchange or
    /// a release echo is never taken for the new request's answer
    /// (NAT-PMP has no transaction id).
    fn drain(&mut self) {}
    /// The stream's clock (doubles inject a virtual one).
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// A connected UDP socket to the gateway: the kernel filters foreign
/// sources (a connected socket only accepts the connected peer) and
/// surfaces ICMP-derived failures on send/recv. In production the
/// gateway (`10.2.0.1:5351`) is reachable only through the tunnel — the
/// daemon's own unmarked sockets route via the tunnel table.
#[derive(Debug)]
pub struct UdpGateway {
    socket: UdpSocket,
}

impl UdpGateway {
    /// Binds a local socket of the gateway's family and connects it.
    pub fn connect(gateway: SocketAddr) -> io::Result<Self> {
        Self::open(gateway, None)
    }

    /// As [`UdpGateway::connect`], with the socket PINNED to `device`
    /// (`SO_BINDTODEVICE`; root suffices, and since Linux 5.7 pinning an
    /// unbound socket needs no `CAP_NET_RAW` — a daemon whose bounding
    /// set drops it needs a 5.7+ kernel): requests leave and
    /// answers are accepted only through the tunnel interface — once
    /// the tunnel is gone a send FAILS instead of following the host's
    /// main table out of the uplink (the production path).
    pub fn connect_on_device(gateway: SocketAddr, device: &str) -> io::Result<Self> {
        Self::open(gateway, Some(device))
    }

    fn open(gateway: SocketAddr, device: Option<&str>) -> io::Result<Self> {
        let bind_addr: &str = if gateway.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind_addr)?;
        if let Some(device) = device {
            nix::sys::socket::setsockopt(
                &socket,
                nix::sys::socket::sockopt::BindToDevice,
                &std::ffi::OsString::from(device),
            )
            .map_err(io::Error::from)?;
        }
        socket.connect(gateway)?;
        Ok(Self { socket })
    }
}

impl GatewayStream for UdpGateway {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.socket.send(bytes).map(|_| ())
    }

    fn drain(&mut self) {
        if self.socket.set_nonblocking(true).is_err() {
            return;
        }
        let mut buf = [0u8; RECV_BUF_LEN];
        // Any error (WouldBlock = empty, or a stale ICMP report) ends
        // the drain; the exchange then surfaces live failures itself.
        while self.socket.recv(&mut buf).is_ok() {}
        let _ = self.socket.set_nonblocking(false);
    }

    fn recv_until(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            // set_read_timeout(Some(ZERO)) is InvalidInput — the
            // deadline passing IS the silence answer.
            return Err(io::ErrorKind::TimedOut.into());
        }
        self.socket.set_read_timeout(Some(remaining))?;
        self.socket.recv(buf)
    }
}

/// The bounded retry budget: `attempts` sends, the wait doubling from
/// `initial_timeout` by `growth` after each silent attempt.
///
/// Deliberately shorter than RFC 6886 §3.1's nine-attempt schedule
/// (~64 s): Proton leases live 60 s, and persistence belongs to the
/// lease FSM (renewal retries up to the expiry horizon, request
/// backoff) — one exchange must fail fast enough to leave it room.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPlan {
    /// Total request sends (including the first).
    pub attempts: u32,
    /// The first wait for an answer.
    pub initial_timeout: Duration,
    /// The per-attempt timeout multiplier (2 = doubling).
    pub growth: u32,
}

impl RetryPlan {
    /// 3 attempts, 250 ms → 500 ms → 1000 ms (1.75 s worst case).
    pub fn default_plan() -> Self {
        Self {
            attempts: 3,
            initial_timeout: Duration::from_millis(250),
            growth: 2,
        }
    }
}

impl Default for RetryPlan {
    fn default() -> Self {
        Self::default_plan()
    }
}

/// Why an exchange failed.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum ExchangeError {
    /// No matching answer survived the retry budget.
    #[error("the NAT-PMP gateway stayed silent")]
    Timeout,
    /// The gateway definitively refused this protocol's mapping.
    #[error("the NAT-PMP gateway refused the {protocol:?} mapping (result code {result_code})")]
    Refused {
        /// Which mapping was refused.
        protocol: Protocol,
        /// The RFC 6886 result code.
        result_code: u16,
    },
    /// UDP and TCP were granted DIFFERENT public ports — one forwarded
    /// port cannot be published for both, so the pair is a failure.
    #[error("the gateway mapped UDP {udp} and TCP {tcp} to different ports")]
    PortMismatch {
        /// The UDP public port.
        udp: u16,
        /// The TCP public port.
        tcp: u16,
    },
    /// The UDP leg was GRANTED (the gateway already replaced its UDP
    /// mapping), then the TCP leg failed: the UDP grant is kept so the
    /// lease can tell whether the held port is now stale.
    #[error("UDP mapped to port {} but TCP failed: {tcp}", udp.public_port)]
    Partial {
        /// The granted UDP mapping.
        udp: Mapping,
        /// Why the TCP leg failed.
        tcp: Box<ExchangeError>,
    },
    /// Socket-level failure — the tunnel itself may be down.
    #[error("NAT-PMP transport failure ({kind:?}): {message}")]
    Io {
        /// The I/O error class (kept for policy decisions).
        kind: io::ErrorKind,
        /// The rendered error.
        message: String,
    },
}

impl ExchangeError {
    /// The lease-FSM input this failure is (the transport/FSM
    /// boundary): a [`PortMismatch`](Self::PortMismatch) was ANSWERED
    /// — at least one grant replaced the held mapping — so it
    /// invalidates the lease ([`Event::Invalidated`]); every other
    /// failure left the gateway's mapping as it was ([`Event::Failed`],
    /// a miss).
    pub fn lease_event(&self) -> Event {
        match self {
            ExchangeError::PortMismatch { .. } => Event::Invalidated,
            ExchangeError::Partial { udp, .. } => Event::PartiallyMapped(*udp),
            ExchangeError::Timeout | ExchangeError::Refused { .. } | ExchangeError::Io { .. } => {
                Event::Failed
            }
        }
    }
}

impl From<io::Error> for ExchangeError {
    fn from(e: io::Error) -> Self {
        Self::Io {
            kind: e.kind(),
            message: e.to_string(),
        }
    }
}

fn is_silence(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Whether `response` answers `request`: same protocol, and — for a
/// success — the same internal port (the mapping's identity). A
/// refusal carries undefined ports, so the protocol is its only key.
fn answers(response: &MappingResponse, request: &MapRequest) -> bool {
    match *response {
        MappingResponse::Mapped {
            protocol,
            internal_port,
            ..
        } => protocol == request.protocol && internal_port == request.internal_port,
        MappingResponse::Refused { protocol, .. } => protocol == request.protocol,
    }
}

/// One request/answer exchange under the retry plan. Within an
/// attempt's window, foreign, stale, or malformed datagrams are
/// dropped and the wait CONTINUES to that window's deadline; only the
/// window running out triggers the resend.
pub fn exchange<S: GatewayStream + ?Sized>(
    stream: &mut S,
    request: &MapRequest,
    plan: &RetryPlan,
) -> Result<Mapping, ExchangeError> {
    let bytes = request.encode();
    stream.drain();
    let mut wait = plan.initial_timeout;
    for _ in 0..plan.attempts {
        stream.send(&bytes)?;
        let deadline = stream.now() + wait;
        loop {
            let mut buf = [0u8; RECV_BUF_LEN];
            match stream.recv_until(&mut buf, deadline) {
                Ok(n) => match decode_response(&buf[..n]) {
                    Some(response) if answers(&response, request) => {
                        return match response {
                            MappingResponse::Mapped {
                                public_port,
                                lifetime_secs,
                                ..
                            } => Ok(Mapping {
                                public_port,
                                lifetime: Duration::from_secs(u64::from(lifetime_secs)),
                            }),
                            MappingResponse::Refused {
                                protocol,
                                result_code,
                            } => Err(ExchangeError::Refused {
                                protocol,
                                result_code,
                            }),
                        };
                    }
                    // Foreign/stale/malformed: drop, keep waiting.
                    _ => {}
                },
                Err(e) if is_silence(&e) => break,
                Err(e) => return Err(e.into()),
            }
        }
        wait = wait.saturating_mul(plan.growth);
    }
    Err(ExchangeError::Timeout)
}

/// Requests (or renews) Proton's forwarded port: the UDP mapping, then
/// the TCP mapping suggesting the UDP port. Both must succeed on the
/// SAME public port; the granted lifetime is the shorter of the two.
/// `suggested_external_port` is 0 on a fresh request (sent as Proton's
/// documented hint, 1 — see [`MapRequest::proton`]) and the held port
/// on a renewal.
///
/// A TCP failure after the UDP grant is [`ExchangeError::Partial`],
/// carrying the UDP grant (it replaced the held UDP mapping, which the
/// lease must judge). The UDP mapping is left in place
/// deliberately: the lease's retry re-requests it (same internal port,
/// so the same mapping is renewed, not duplicated), and an abandoned
/// one dies at its 60 s lifetime.
pub fn map_proton_pair<S: GatewayStream + ?Sized>(
    stream: &mut S,
    suggested_external_port: u16,
    plan: &RetryPlan,
) -> Result<Mapping, ExchangeError> {
    let udp = exchange(
        stream,
        &MapRequest::proton(Protocol::Udp, suggested_external_port),
        plan,
    )?;
    let tcp = exchange(
        stream,
        &MapRequest::proton(Protocol::Tcp, udp.public_port),
        plan,
    )
    .map_err(|tcp| ExchangeError::Partial {
        udp,
        tcp: Box::new(tcp),
    })?;
    if udp.public_port != tcp.public_port {
        return Err(ExchangeError::PortMismatch {
            udp: udp.public_port,
            tcp: tcp.public_port,
        });
    }
    Ok(Mapping {
        public_port: udp.public_port,
        lifetime: udp.lifetime.min(tcp.lifetime),
    })
}

/// Best-effort release of both Proton mappings (lifetime 0, internal
/// port 0 — as mapped): each release is sent and its answer briefly drained; a
/// silent gateway is NOT an error — the lease lifetime expires the
/// mappings regardless. Both sends are always attempted; the first
/// send failure is surfaced.
pub fn release_proton_pair<S: GatewayStream + ?Sized>(stream: &mut S) -> Result<(), ExchangeError> {
    let mut first_error = None;
    for protocol in Protocol::BOTH {
        let request = MapRequest::release(protocol, PROTON_INTERNAL_PORT);
        match stream.send(&request.encode()) {
            Ok(()) => {
                let mut buf = [0u8; RESPONSE_LEN];
                let deadline = stream.now() + RELEASE_DRAIN;
                // Answer or silence alike: the release is done.
                let _ = stream.recv_until(&mut buf, deadline);
            }
            Err(e) => {
                first_error.get_or_insert(ExchangeError::from(e));
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat_pmp::tests::golden_success;

    /// A split-port pair is an answered, mapping-replacing failure:
    /// it invalidates the lease; silence, refusals and I/O are misses.
    #[test]
    fn a_port_mismatch_invalidates_and_other_failures_miss() {
        let mismatch = ExchangeError::PortMismatch {
            udp: 41234,
            tcp: 50000,
        };
        assert_eq!(mismatch.lease_event(), Event::Invalidated);
        assert_eq!(ExchangeError::Timeout.lease_event(), Event::Failed);
        let io: ExchangeError = io::Error::from(io::ErrorKind::NetworkUnreachable).into();
        assert_eq!(io.lease_event(), Event::Failed);
        let udp = Mapping {
            public_port: 50000,
            lifetime: Duration::from_secs(60),
        };
        let partial = ExchangeError::Partial {
            udp,
            tcp: Box::new(ExchangeError::Timeout),
        };
        assert_eq!(partial.lease_event(), Event::PartiallyMapped(udp));
    }
    use std::collections::VecDeque;

    /// An in-memory gateway on a virtual clock: records every sent
    /// datagram and every receive deadline (as offsets from its
    /// anchor), replays queued datagrams; an empty queue is silence,
    /// which advances the clock to the deadline.
    struct FakeGateway {
        anchor: Instant,
        now: Instant,
        sent: Vec<Vec<u8>>,
        deadlines: Vec<Duration>,
        replies: VecDeque<Vec<u8>>,
    }

    impl FakeGateway {
        fn with_replies<const N: usize>(replies: [Vec<u8>; N]) -> Self {
            let anchor = Instant::now();
            Self {
                anchor,
                now: anchor,
                sent: Vec::new(),
                deadlines: Vec::new(),
                replies: replies.into(),
            }
        }
    }

    impl GatewayStream for FakeGateway {
        fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
            self.sent.push(bytes.to_vec());
            Ok(())
        }

        fn recv_until(&mut self, buf: &mut [u8], deadline: Instant) -> io::Result<usize> {
            self.deadlines.push(deadline - self.anchor);
            match self.replies.pop_front() {
                Some(bytes) => {
                    let n = bytes.len().min(buf.len());
                    buf[..n].copy_from_slice(&bytes[..n]);
                    Ok(n)
                }
                None => {
                    self.now = self.now.max(deadline);
                    Err(io::ErrorKind::WouldBlock.into())
                }
            }
        }

        fn now(&self) -> Instant {
            self.now
        }
    }

    fn tiny_plan() -> RetryPlan {
        RetryPlan {
            attempts: 3,
            initial_timeout: Duration::from_millis(1),
            growth: 2,
        }
    }

    fn udp_request() -> MapRequest {
        MapRequest::proton(Protocol::Udp, 0)
    }

    fn refused(protocol: Protocol, code: u8) -> Vec<u8> {
        let mut bytes = golden_success(protocol).to_vec();
        bytes[3] = code;
        bytes
    }

    /// FR-90 at the transport seam: the exact request rides the socket
    /// once; the golden answer is the mapping.
    #[test]
    fn a_successful_exchange_sends_the_request_once() {
        let mut gateway = FakeGateway::with_replies([golden_success(Protocol::Udp).to_vec()]);
        let mapping = exchange(&mut gateway, &udp_request(), &tiny_plan()).expect("mapped");
        assert_eq!(
            mapping,
            Mapping {
                public_port: 41234,
                lifetime: Duration::from_secs(60),
            }
        );
        assert_eq!(gateway.sent, vec![udp_request().encode().to_vec()]);
    }

    /// A refusal is definitive: typed with protocol + code, one send.
    #[test]
    fn a_refusal_is_definitive_and_never_retried() {
        let mut gateway = FakeGateway::with_replies([refused(Protocol::Udp, 2)]);
        assert_eq!(
            exchange(&mut gateway, &udp_request(), &tiny_plan()),
            Err(ExchangeError::Refused {
                protocol: Protocol::Udp,
                result_code: 2,
            })
        );
        assert_eq!(gateway.sent.len(), 1);
    }

    /// Silence exhausts the budget: every attempt sent, each window
    /// opening where the last closed and doubling (1 → 2 → 4 ms).
    #[test]
    fn silence_exhausts_the_budget_with_doubling_windows() {
        let mut gateway = FakeGateway::with_replies([]);
        assert_eq!(
            exchange(&mut gateway, &udp_request(), &tiny_plan()),
            Err(ExchangeError::Timeout)
        );
        assert_eq!(gateway.sent.len(), 3);
        assert_eq!(
            gateway.deadlines,
            [1, 3, 7].map(Duration::from_millis).to_vec()
        );
    }

    /// Junk, an oversized copy, the OTHER protocol's answer, and a
    /// stale answer for another internal port are all dropped INSIDE
    /// the same window — no resend — and the real answer still lands.
    #[test]
    fn foreign_and_malformed_datagrams_do_not_cost_a_resend() {
        let mut oversized = golden_success(Protocol::Udp).to_vec();
        oversized.push(0);
        let mut other_internal = golden_success(Protocol::Udp);
        other_internal[9] = 7;
        let mut gateway = FakeGateway::with_replies([
            vec![0u8; 7],
            oversized,
            golden_success(Protocol::Tcp).to_vec(),
            refused(Protocol::Tcp, 4),
            other_internal.to_vec(),
            golden_success(Protocol::Udp).to_vec(),
        ]);
        let mapping = exchange(&mut gateway, &udp_request(), &tiny_plan()).expect("mapped");
        assert_eq!(mapping.public_port, 41234);
        assert_eq!(gateway.sent.len(), 1, "one window, one send");
        assert!(
            gateway
                .deadlines
                .iter()
                .all(|d| *d == Duration::from_millis(1)),
            "every receive shared the first window's deadline"
        );
    }

    /// The Proton pair: UDP first, then TCP suggesting the UDP port;
    /// the shorter lifetime wins.
    #[test]
    fn the_proton_pair_maps_udp_then_tcp_on_one_port() {
        let mut tcp = golden_success(Protocol::Tcp);
        tcp[15] = 45; // TCP granted 45 s
        let mut gateway =
            FakeGateway::with_replies([golden_success(Protocol::Udp).to_vec(), tcp.to_vec()]);
        let mapping = map_proton_pair(&mut gateway, 0, &tiny_plan()).expect("pair");
        assert_eq!(
            mapping,
            Mapping {
                public_port: 41234,
                lifetime: Duration::from_secs(45),
            }
        );
        assert_eq!(
            gateway.sent,
            vec![
                MapRequest::proton(Protocol::Udp, 0).encode().to_vec(),
                MapRequest::proton(Protocol::Tcp, 41234).encode().to_vec(),
            ]
        );

        // And the other way round: a shorter UDP grant wins too.
        let mut udp = golden_success(Protocol::Udp);
        udp[15] = 30;
        let mut gateway =
            FakeGateway::with_replies([udp.to_vec(), golden_success(Protocol::Tcp).to_vec()]);
        let mapping = map_proton_pair(&mut gateway, 0, &tiny_plan()).expect("pair");
        assert_eq!(mapping.lifetime, Duration::from_secs(30));
    }

    /// A TCP refusal after the UDP grant fails the pair (typed), with
    /// exactly the two requests sent — no release of the UDP leg (see
    /// `map_proton_pair`'s doc).
    #[test]
    fn a_tcp_refusal_after_the_udp_grant_fails_the_pair() {
        let mut gateway = FakeGateway::with_replies([
            golden_success(Protocol::Udp).to_vec(),
            refused(Protocol::Tcp, 4),
        ]);
        assert_eq!(
            map_proton_pair(&mut gateway, 0, &tiny_plan()),
            Err(ExchangeError::Partial {
                udp: Mapping {
                    public_port: 41234,
                    lifetime: Duration::from_secs(60),
                },
                tcp: Box::new(ExchangeError::Refused {
                    protocol: Protocol::Tcp,
                    result_code: 4,
                }),
            })
        );
        assert_eq!(gateway.sent.len(), 2);
    }

    /// Different UDP/TCP ports are a typed failure, never a guess.
    #[test]
    fn a_split_port_pair_is_a_mismatch() {
        let mut tcp = golden_success(Protocol::Tcp);
        tcp[11] = 0x13; // 41235
        let mut gateway =
            FakeGateway::with_replies([golden_success(Protocol::Udp).to_vec(), tcp.to_vec()]);
        assert_eq!(
            map_proton_pair(&mut gateway, 0, &tiny_plan()),
            Err(ExchangeError::PortMismatch {
                udp: 41234,
                tcp: 41235,
            })
        );
    }

    /// A UDP refusal stops the pair before TCP is requested.
    #[test]
    fn a_udp_refusal_stops_the_pair() {
        let mut gateway = FakeGateway::with_replies([refused(Protocol::Udp, 2)]);
        assert!(matches!(
            map_proton_pair(&mut gateway, 0, &tiny_plan()),
            Err(ExchangeError::Refused {
                protocol: Protocol::Udp,
                ..
            })
        ));
        assert_eq!(gateway.sent.len(), 1);
    }

    /// Release sends both lifetime-0 requests (internal port 0, as
    /// mapped) and tolerates silence.
    #[test]
    fn release_sends_both_zero_lifetime_requests_and_tolerates_silence() {
        let mut gateway = FakeGateway::with_replies([]);
        release_proton_pair(&mut gateway).expect("silence is not a failure");
        assert_eq!(
            gateway.sent,
            vec![
                vec![0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                vec![0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ]
        );
    }

    /// The real socket: a datagram from a NON-gateway source is
    /// filtered by the connected socket, and the gateway's answer
    /// lands.
    #[test]
    fn the_real_socket_ignores_foreign_sources_and_round_trips() {
        let responder = UdpSocket::bind("127.0.0.1:0").expect("bind responder");
        let mut gateway =
            UdpGateway::connect(responder.local_addr().expect("addr")).expect("connect");
        let client = gateway.socket.local_addr().expect("client addr");
        responder
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        // A LATE answer from the real gateway address (an earlier,
        // timed-out exchange) is already queued: drain must discard it.
        let mut stale = golden_success(Protocol::Udp);
        stale[11] = 0x77;
        responder.send_to(&stale, client).expect("stale");

        let thread = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (n, from) = responder.recv_from(&mut buf).expect("request");
            assert_eq!(&buf[..n], &MapRequest::proton(Protocol::Udp, 0).encode());
            // A spoofing local socket answers first — it must be ignored.
            let intruder = UdpSocket::bind("127.0.0.1:0").expect("bind intruder");
            let mut forged = golden_success(Protocol::Udp);
            forged[11] = 0x99;
            intruder.send_to(&forged, client).expect("forge");
            responder
                .send_to(&golden_success(Protocol::Udp), from)
                .expect("answer");
        });

        let plan = RetryPlan {
            attempts: 2,
            initial_timeout: Duration::from_millis(500),
            growth: 2,
        };
        let mapping = exchange(&mut gateway, &udp_request(), &plan).expect("real socket");
        assert_eq!(
            mapping.public_port, 41234,
            "neither the stale nor the forged port landed"
        );
        thread.join().expect("responder");
    }

    /// The real socket: a closed gateway port surfaces as a typed I/O
    /// failure (ICMP port unreachable → ECONNREFUSED), not a Timeout.
    #[test]
    fn the_real_socket_surfaces_a_closed_port_as_io() {
        let closed = {
            let s = UdpSocket::bind("127.0.0.1:0").expect("bind");
            s.local_addr().expect("addr")
        }; // dropped: nothing listens there now
        let mut gateway = UdpGateway::connect(closed).expect("connect");
        let err = exchange(&mut gateway, &udp_request(), &RetryPlan::default_plan())
            .expect_err("closed port");
        assert!(
            matches!(
                err,
                ExchangeError::Io {
                    kind: io::ErrorKind::ConnectionRefused,
                    ..
                }
            ),
            "got {err:?}"
        );
    }

    /// The device pin is never silently skipped: pinning to a device
    /// that does not exist FAILS (ENODEV as root, EPERM without
    /// CAP_NET_RAW) — no unpinned socket is handed back.
    #[test]
    fn a_device_pin_that_cannot_apply_fails_closed() {
        let target: SocketAddr = "127.0.0.1:5351".parse().unwrap();
        assert!(UdpGateway::connect_on_device(target, "pw-no-such-dev0").is_err());
    }
}
