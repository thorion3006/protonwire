//! THE M4 exit test (PRD §18, Milestone 4): the full
//! connect/disconnect lifecycle against a MOCKED WireGuard peer,
//! inside the netns harness (NFR-31).
//!
//! The mocked peer is a real boringtun `Tunn` (the SAME WireGuard
//! implementation the tunnel's data plane uses, already in-graph via
//! protun → pvpnclient) bound to a loopback UDP socket: it answers
//! the engine's handshake, the connection reaches `Connected`, stats
//! flow, and the teardown leaves no device behind.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use proton_boringtun::x25519::{PublicKey, StaticSecret};
use protonwire_net::netns;
use protonwire_protocol::Protocol;
use protonwire_protocol::engine::{
    ConnectionEngine, EngineConfig, EngineConnectionState, EngineEvent, EngineMode, EnginePeerRef,
    EngineTransport, EngineVpnState,
};
use protonwire_protocol::params::{ClientPrivateKey, PeerParams, SniStrategy, TunnelParams};

const IF_NAME: &str = "pwm4exit0";

// Test-side observation of the responder thread (the probe).
static RESPONDER_RECEIVED: AtomicBool = AtomicBool::new(false);
const DEADLINE: Duration = Duration::from_secs(30);

fn key(bytes: u8) -> String {
    base64::engine::general_purpose::STANDARD.encode([bytes; 32])
}

/// The mocked WG peer: answers handshakes on one loopback socket
/// ProTUN logs through the `log` facade; without a logger those lines
/// vanish. Same harness rule as it_engine_lifecycle: stderr, never
/// above Debug.
struct StderrLogger;
impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Debug
    }
    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            eprintln!("[protun] {}", record.args());
        }
    }
    fn flush(&self) {}
}
static INSTALL_LOGGER: std::sync::Once = std::sync::Once::new();
fn install_logger() {
    INSTALL_LOGGER.call_once(|| {
        let _ = log::set_logger(&StderrLogger);
        log::set_max_level(log::LevelFilter::Debug);
    });
}
/// until `stop`. Returns its public key (base64) and address.
fn spawn_mocked_peer(stop: Arc<AtomicBool>) -> (String, SocketAddr) {
    let mut server_key = [0u8; 32];
    getrandom::fill(&mut server_key).expect("server key entropy");
    let server_secret = StaticSecret::from(server_key);
    let server_public = PublicKey::from(&server_secret);

    // The CLIENT's fixed key (the engine side mirrors it below); the
    // responder must know it to complete the handshake.
    let client_secret = StaticSecret::from([0x7A; 32]);
    let client_public = PublicKey::from(&client_secret);

    let socket =
        std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 0))
            .expect("bind the mocked peer");
    let address = socket.local_addr().expect("peer address");
    let public_base64 = base64::engine::general_purpose::STANDARD.encode(server_public.as_bytes());

    std::thread::spawn(move || {
        // boringtun 4 is PURE: no StdTunn/StdEnv batteries — the caller
        // supplies the clock (os-interface nanosecond instants anchored
        // to this thread's std Instant), the wall clock, the OS-seeded
        // RNG, and the lock factory. Loose panics on contention, which
        // is exactly right for this single-threaded responder.
        use proton_boringtun::noise::Tunn;
        use proton_boringtun::proton_os_interface::lock::Loose;
        use proton_boringtun::proton_os_interface::time::Instant as OsInstant;
        use proton_boringtun::proton_os_interface::time::SinceUnixEpoch as _;
        use proton_boringtun::proton_os_interface::time::SystemTime as OsSystemTime;
        use proton_boringtun::rand::SeedableRng;
        // StdRng exists through this re-export only because protun's
        // own rand = "0.10" (default features) unifies std_rng on —
        // if that anchor ever moves, this fails loudly at compile time.
        use proton_boringtun::rand::rngs::StdRng;

        let epoch = Instant::now();
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .expect("wall clock after the epoch");
        let mut rng_seed = <StdRng as SeedableRng>::Seed::default();
        getrandom::fill(&mut rng_seed).expect("responder RNG entropy");
        let mut tunnel: Tunn<StdRng, Loose> = Tunn::new(
            server_secret,
            client_public,
            None,
            None,
            0x5151_0002,
            None,
            OsInstant::from_duration(epoch.elapsed()),
            OsSystemTime::since_unix_epoch(unix),
            StdRng::from_seed(rng_seed),
        );
        let mut buf = [0u8; 1500];
        let mut out = [0u8; 2048];
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .expect("peer read timeout");
        while !stop.load(Ordering::Relaxed) {
            let Ok((len, peer)) = socket.recv_from(&mut buf) else {
                continue; // read timeout: poll the stop flag
            };
            eprintln!("[m4-peer] received {len} bytes from {peer}");
            RESPONDER_RECEIVED.store(true, Ordering::Relaxed);
            // The pure-Tunn contract: advance the timers at the start of
            // every wake-up, BEFORE decapsulate — events are stamped
            // with that time, and a timer-fired network write goes back
            // to the peer we just heard from.
            if let proton_boringtun::noise::TunnResult::WriteToNetwork(bytes) =
                tunnel.update_timers(&mut out, OsInstant::from_duration(epoch.elapsed()))
            {
                let _ = socket.send_to(bytes, peer);
            }
            // decapsulate answers handshakes/messages; per its
            // contract a WriteToNetwork is followed by
            // empty-datagram calls until Done (queued packets drain).
            match tunnel.decapsulate(None, &buf[..len], &mut out) {
                proton_boringtun::noise::TunnResult::WriteToNetwork(bytes) => {
                    eprintln!("[m4-peer] answering {} bytes", bytes.len());
                    let _ = socket.send_to(bytes, peer);
                    while let proton_boringtun::noise::TunnResult::WriteToNetwork(bytes) =
                        tunnel.decapsulate(None, &[], &mut out)
                    {
                        let _ = socket.send_to(bytes, peer);
                    }
                }
                // pvpnclient ≥ 4.4 holds Connected until its in-tunnel
                // ICMP probe (client → gateway echo request) is answered
                // through the tunnel: the mocked peer plays the gateway.
                proton_boringtun::noise::TunnResult::WriteToTunnelV4(packet, _) => {
                    if let Some(reply) = icmp_echo_reply(packet) {
                        let mut sealed = [0u8; 2048];
                        if let proton_boringtun::noise::TunnResult::WriteToNetwork(bytes) =
                            tunnel.encapsulate(&reply, &mut sealed)
                        {
                            eprintln!("[m4-peer] answering the in-tunnel ping");
                            let _ = socket.send_to(bytes, peer);
                        }
                    }
                }
                _ => {}
            }
        }
    });
    (public_base64, address)
}

/// The RFC 1071 Internet checksum.
fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|c| u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An IPv4 ICMP echo request → its echo reply (addresses swapped, type
/// 0, both checksums recomputed); `None` for anything else.
fn icmp_echo_reply(request: &[u8]) -> Option<Vec<u8>> {
    let header_len = usize::from(request.first()? & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([*request.get(2)?, *request.get(3)?]));
    // A well-formed IPv4 header (IHL ≥ 5) carrying a whole ICMP header.
    if request[0] >> 4 != 4
        || header_len < 20
        || total < header_len + 8
        || total > request.len()
        || request.get(9) != Some(&1)
    {
        return None;
    }
    let mut reply = request[..total].to_vec();
    if reply.get(header_len) != Some(&8) {
        return None; // not an echo request
    }
    let (src, dst) = (reply[12..16].to_vec(), reply[16..20].to_vec());
    reply[12..16].copy_from_slice(&dst);
    reply[16..20].copy_from_slice(&src);
    reply[header_len] = 0; // echo reply
    reply[header_len + 2..header_len + 4].fill(0);
    let icmp = internet_checksum(&reply[header_len..]);
    reply[header_len + 2..header_len + 4].copy_from_slice(&icmp.to_be_bytes());
    reply[10..12].fill(0);
    let ip = internet_checksum(&reply[..header_len]);
    reply[10..12].copy_from_slice(&ip.to_be_bytes());
    Some(reply)
}

#[test]
fn icmp_echo_reply_swaps_and_checksums() {
    // 10.2.0.2 → 10.2.0.1 echo request, id 0x1234, seq 0, payload "hi".
    let mut request = vec![
        0x45, 0, 0, 30, 0, 0, 0, 0, 64, 1, 0, 0, 10, 2, 0, 2, 10, 2, 0, 1, 8, 0, 0, 0, 0x12, 0x34,
        0, 0, b'h', b'i',
    ];
    let ip = internet_checksum(&request[..20]);
    request[10..12].copy_from_slice(&ip.to_be_bytes());
    let icmp = internet_checksum(&request[20..]);
    request[22..24].copy_from_slice(&icmp.to_be_bytes());
    let reply = icmp_echo_reply(&request).expect("an echo request");
    assert_eq!(&reply[12..20], &[10, 2, 0, 1, 10, 2, 0, 2]);
    assert_eq!(reply[20], 0);
    assert_eq!(&reply[24..], &request[24..], "id, seq and payload kept");
    assert_eq!(internet_checksum(&reply[..20]), 0, "valid IP checksum");
    assert_eq!(internet_checksum(&reply[20..]), 0, "valid ICMP checksum");
    request[20] = 0;
    assert_eq!(
        icmp_echo_reply(&request),
        None,
        "only requests are answered"
    );
    assert_eq!(icmp_echo_reply(&request[..22]), None, "a truncated packet");
    let mut short_header = request.clone();
    short_header[0] = 0x44;
    assert_eq!(icmp_echo_reply(&short_header), None, "IHL below 5");
}

#[test]
fn m4_exit_connect_disconnect_lifecycle() {
    install_logger();
    if !netns::gate("M4 exit: connect/disconnect against the mocked WG peer") {
        return;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let (peer_public, peer_addr) = spawn_mocked_peer(Arc::clone(&stop));

    // Loopback probe: a plain UDP datagram must reach the responder
    // before the engine enters the picture (isolates netns/lo from
    // the engine socket path).
    {
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").expect("probe bind");
        let address = peer_addr;
        probe.send_to(b"probe", address).expect("probe send");
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(2) {
            if RESPONDER_RECEIVED.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            RESPONDER_RECEIVED.load(Ordering::Relaxed),
            "the loopback probe never reached the mocked peer (lo is down in this namespace?)"
        );
        eprintln!("[m4-exit] loopback probe received");
    }

    let params = TunnelParams {
        peers: vec![PeerParams {
            id: "m4-exit-peer".to_owned(),
            public_key_base64: peer_public,
            udp: Some(protonwire_protocol::params::TransportEndpoint {
                entry_ip: peer_addr.ip(),
                ports: vec![peer_addr.port()],
            }),
            tcp: None,
            tls: None,
            priority: 1,
            exit_label: Some("m4-exit".to_owned()),
            // The mocked loopback peer has no certificate — a name
            // here would make the agent path expect TLS identity.
            server_name: None,
        }],
        protocol: Protocol::WireGuardUdp,
        network_available: true,
        client_private_key: Some(ClientPrivateKey::new(key(0x7A))),
        sni_strategy: SniStrategy::Random,
    };

    let engine = ConnectionEngine::new(EngineConfig {
        if_name: IF_NAME.to_owned(),
        bypass_mark: 0x51820,
        mode: EngineMode::NoLocalAgent,
    });
    let mut connection = engine
        .connect(&params, Box::new(protonwire_protocol::NullCache::default()))
        .expect("the engine starts against the mocked peer");

    // THE milestone line: the handshake completes against the real
    // WireGuard implementation — Connected, with the deterministic
    // peer, transport, and port the engine chose.
    let connected = {
        let start = Instant::now();
        loop {
            if start.elapsed() > DEADLINE {
                panic!("no Connected state within {DEADLINE:?}");
            }
            match connection.events().recv_timeout(Duration::from_millis(200)) {
                Ok(EngineEvent::State(EngineVpnState {
                    connection: EngineConnectionState::Connected { peer, .. },
                    ..
                })) => break peer,
                Ok(_) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(other) => panic!("event channel died: {other:?}"),
            }
        }
    };
    assert_eq!(
        connected,
        EnginePeerRef {
            peer_id: "m4-exit-peer".to_owned(),
            entry_ip: peer_addr.ip(),
            protocol: EngineTransport::WireGuardUdp,
            port: peer_addr.port(),
        }
    );

    // Stats flow over the live session (FR-30's pull).
    connection.request_stats();
    let stats_seen = {
        let start = Instant::now();
        loop {
            if start.elapsed() > DEADLINE {
                break false;
            }
            match connection.events().recv_timeout(Duration::from_millis(200)) {
                Ok(EngineEvent::Stats(_)) => break true,
                Ok(_) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(_) => break false,
            }
        }
    };
    assert!(stats_seen, "the live session answers a stats pull");

    // The mark seam held for the whole session (FR-32B live).
    assert!(connection.mark_health().healthy());

    // Teardown: the device dies with the connection (FR-24/31).
    connection.disconnect();
    assert!(nix::net::if_::if_nametoindex(IF_NAME).is_err());

    stop.store(true, Ordering::Relaxed);
}
