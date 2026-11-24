//! The UDP transport to the NAT-PMP gateway (RFC 6886, port 5351 —
//! through the tunnel, the gateway is the NAT's inside address): a
//! connected socket, a bounded doubling retry, and the exchange that
//! feeds decoded mappings into the lease FSM. A gateway REFUSAL
//! (nonzero result code) is definitive — never retried into a guess.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use crate::lease::Mapping;
use crate::nat_pmp::{decode_mapping_response, encode_map_request, encode_release, success};

/// The NAT-PMP gateway port (RFC 6886: UDP 5351).
pub const NAT_PMP_PORT: u16 = 5351;

/// The send/recv seam against the gateway — tests double this; the
/// daemon's worker drives [`UdpGateway`] through it.
pub trait GatewayStream {
    /// Send one request datagram to the gateway.
    fn send(&mut self, bytes: &[u8]) -> io::Result<()>;
    /// Receive one datagram, waiting at most `timeout`.
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize>;
}

/// A connected UDP socket to the gateway: the kernel filters foreign
/// sources (a connected socket only accepts the connected peer) and
/// surfaces ICMP-derived failures on send/recv.
#[derive(Debug)]
pub struct UdpGateway {
    socket: UdpSocket,
}

impl UdpGateway {
    /// Binds a local socket of the gateway's family and connects it to
    /// the gateway (`10.2.0.1:5351` — the tunnel-side NAT gateway —
    /// in production).
    pub fn connect(gateway: SocketAddr) -> io::Result<Self> {
        let bind_addr: &str = if gateway.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind_addr)?;
        socket.connect(gateway)?;
        Ok(Self { socket })
    }
}

impl GatewayStream for UdpGateway {
    fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.socket.send(bytes).map(|_| ())
    }

    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.socket.set_read_timeout(Some(timeout))?;
        self.socket.recv(buf)
    }
}

/// The bounded retry budget: `attempts` sends, the wait doubling from
/// `initial_timeout` by `growth` after each silent attempt. Kept
/// explicit so tests shrink it instead of sleeping.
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
    /// 3 attempts, 250 ms → 500 ms → 1000 ms — small enough to fail
    /// fast inside a connect path, wide enough for a slow gateway.
    pub fn default_plan() -> Self {
        Self {
            attempts: 3,
            initial_timeout: Duration::from_millis(250),
            growth: 2,
        }
    }
}

/// Why an exchange failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ExchangeError {
    /// No answer survived the retry budget.
    #[error("the NAT-PMP gateway stayed silent")]
    Timeout,
    /// The gateway answered with this nonzero result code — a
    /// definitive refusal (e.g. 4 = out of resources).
    #[error("the NAT-PMP gateway refused the mapping (result code {0})")]
    Refused(u16),
    /// Socket-level failure — the tunnel itself may be down.
    #[error("NAT-PMP transport failure: {0}")]
    Io(String),
}

/// Requests (or renews) the mapping for `port`: sends the RFC 6886
/// public-port request and waits under the retry plan. A decoded
/// success is the mapping; a decoded nonzero result code is a
/// definitive [`ExchangeError::Refused`]; anything else (silence,
/// malformed datagram) consumes an attempt.
pub fn exchange<S: GatewayStream + ?Sized>(
    stream: &mut S,
    port: u16,
    plan: &RetryPlan,
) -> Result<Mapping, ExchangeError> {
    let request = encode_map_request(port);
    let mut timeout = plan.initial_timeout;
    for _ in 0..plan.attempts {
        stream
            .send(&request)
            .map_err(|e| ExchangeError::Io(e.to_string()))?;
        let mut buf = [0u8; 16];
        match stream.recv(&mut buf, timeout) {
            Ok(n) => match decode_mapping_response(&buf[..n]) {
                Some(response) => {
                    // A decoded answer is final either way: success
                    // maps, a nonzero result code refuses — no retry.
                    return match success(&response) {
                        Some(mapping) => Ok(mapping),
                        None => Err(ExchangeError::Refused(response.result_code)),
                    };
                }
                None => {
                    // Not a public-port response: the attempt is
                    // consumed (foreign or malformed datagram).
                }
            },
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                // Silence: the attempt is consumed.
            }
            Err(e) => return Err(ExchangeError::Io(e.to_string())),
        }
        timeout *= plan.growth;
    }
    Err(ExchangeError::Timeout)
}

/// Best-effort release (lifetime 0): sent, one short wait, and a
/// silent gateway is NOT an error — the server's own lease lifetime
/// expires the mapping regardless. Only a failure to even send is
/// surfaced.
pub fn release<S: GatewayStream + ?Sized>(stream: &mut S, port: u16) -> Result<(), ExchangeError> {
    stream
        .send(&encode_release(port))
        .map_err(|e| ExchangeError::Io(e.to_string()))?;
    // One short drain: silence and answers alike are acceptable —
    // the server's lease lifetime expires the mapping regardless.
    let mut buf = [0u8; 16];
    match stream.recv(&mut buf, Duration::from_millis(250)) {
        Ok(_) | Err(_) => Ok(()),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::VecDeque;

    /// An in-memory gateway: records every sent datagram and every
    /// wait, replays canned answers.
    #[derive(Default)]
    pub(crate) struct FakeGateway {
        sent: Vec<Vec<u8>>,
        timeouts: Vec<Duration>,
        replies: VecDeque<Reply>,
    }

    /// Canned answers; an exhausted queue is silence (WouldBlock).
    enum Reply {
        Data(Vec<u8>),
    }

    impl FakeGateway {
        pub(crate) fn silent() -> Self {
            Self::default()
        }

        pub(crate) fn answering(bytes: Vec<u8>) -> Self {
            let mut g = Self::default();
            g.replies.push_back(Reply::Data(bytes));
            g
        }

        pub(crate) fn sent_datagrams(&self) -> &[Vec<u8>] {
            &self.sent
        }

        pub(crate) fn seen_timeouts(&self) -> &[Duration] {
            &self.timeouts
        }
    }

    impl GatewayStream for FakeGateway {
        fn send(&mut self, bytes: &[u8]) -> io::Result<()> {
            self.sent.push(bytes.to_vec());
            Ok(())
        }

        fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
            self.timeouts.push(timeout);
            match self.replies.pop_front() {
                Some(Reply::Data(bytes)) => {
                    let n = bytes.len().min(buf.len());
                    buf[..n].copy_from_slice(&bytes[..n]);
                    Ok(n)
                }
                _ => Err(io::Error::new(io::ErrorKind::WouldBlock, "silent")),
            }
        }
    }

    fn tiny_plan() -> RetryPlan {
        RetryPlan {
            attempts: 3,
            initial_timeout: Duration::from_millis(1),
            growth: 2,
        }
    }

    /// A successful response body for port 61234, 7200 s, epoch 500.
    fn success_response() -> Vec<u8> {
        let mut bytes = vec![0u8; 16];
        bytes[1] = 2 + 128;
        bytes[4..8].copy_from_slice(&500u32.to_be_bytes());
        bytes[8..12].copy_from_slice(&7200u32.to_be_bytes());
        bytes[12..14].copy_from_slice(&61234u16.to_be_bytes());
        bytes
    }

    /// FR-90 happy path at the transport seam: the exact 12-byte
    /// request rides the socket; the decoded success is the mapping
    /// the FSM consumes; exactly one send (answers stop the budget).
    #[test]
    fn a_successful_exchange_sends_the_wire_request_once() {
        let mut gateway = FakeGateway::answering(success_response());
        let mapping = exchange(&mut gateway, 54321, &tiny_plan()).expect("the mapping lands");
        assert_eq!(mapping.public_port, 61234);
        assert_eq!(mapping.lifetime, Duration::from_secs(7200));
        assert_eq!(mapping.gateway_epoch, 500);
        assert_eq!(gateway.sent_datagrams().len(), 1);
        assert_eq!(
            gateway.sent_datagrams()[0],
            encode_map_request(54321).to_vec()
        );
    }

    /// A nonzero result code is definitive: reported as Refused with
    /// the code, and NEVER retried (one send total).
    #[test]
    fn a_refusal_is_definitive_and_never_retried() {
        let mut refused = success_response();
        refused[2..4].copy_from_slice(&4u16.to_be_bytes()); // out of resources
        let mut gateway = FakeGateway::answering(refused);
        assert_eq!(
            exchange(&mut gateway, 54321, &tiny_plan()),
            Err(ExchangeError::Refused(4))
        );
        assert_eq!(gateway.sent_datagrams().len(), 1, "no retry after refusal");
    }

    /// Silence exhausts the budget: every attempt sent, the waits
    /// doubling per the plan, and the failure is Timeout.
    #[test]
    fn silence_exhausts_the_budget_with_doubling_waits() {
        let mut gateway = FakeGateway::silent();
        assert_eq!(
            exchange(&mut gateway, 54321, &tiny_plan()),
            Err(ExchangeError::Timeout)
        );
        assert_eq!(gateway.sent_datagrams().len(), 3);
        assert_eq!(
            gateway.seen_timeouts(),
            &[
                Duration::from_millis(1),
                Duration::from_millis(2),
                Duration::from_millis(4),
            ]
        );
    }

    /// A malformed datagram (here: truncated) consumes the attempt —
    /// the NEXT attempt's valid answer still lands the mapping.
    #[test]
    fn a_malformed_datagram_consumes_the_attempt_not_the_exchange() {
        let mut gateway = FakeGateway::default();
        gateway.replies.push_back(Reply::Data(vec![0u8; 7])); // junk
        gateway.replies.push_back(Reply::Data(success_response()));
        let mapping = exchange(&mut gateway, 54321, &tiny_plan()).expect("second attempt lands");
        assert_eq!(mapping.public_port, 61234);
        assert_eq!(gateway.sent_datagrams().len(), 2);
    }

    /// Release sends the lifetime-0 request and tolerates silence
    /// (the server lifetime expires the mapping anyway).
    #[test]
    fn release_sends_the_zero_lifetime_request_and_tolerates_silence() {
        let mut gateway = FakeGateway::silent();
        release(&mut gateway, 61234).expect("silence is not a release failure");
        assert_eq!(gateway.sent_datagrams().len(), 1);
        assert_eq!(gateway.sent_datagrams()[0], encode_release(61234).to_vec());
    }

    /// The real socket path: `UdpGateway::connect` + send + timed
    /// recv round-trips against a local fake gateway responder.
    #[test]
    fn the_real_udp_socket_round_trips_against_a_local_gateway() {
        let responder = UdpSocket::bind("127.0.0.1:0").expect("bind responder");
        let gateway_addr: SocketAddr = responder.local_addr().expect("responder addr");
        let mut gateway = UdpGateway::connect(gateway_addr).expect("connect the gateway");
        let reply = success_response();

        let responder_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 16];
            let (n, client) = responder.recv_from(&mut buf).expect("responder recv");
            assert_eq!(n, 12, "the request is 12 bytes");
            assert_eq!(buf[1], 2, "opcode 2 on the wire");
            responder.send_to(&reply, client).expect("responder send");
        });

        let plan = RetryPlan {
            attempts: 3,
            initial_timeout: Duration::from_millis(500),
            growth: 2,
        };
        let mapping = exchange(&mut gateway, 54321, &plan).expect("the real socket lands it");
        assert_eq!(mapping.public_port, 61234);
        responder_thread.join().expect("responder thread");
    }
}
