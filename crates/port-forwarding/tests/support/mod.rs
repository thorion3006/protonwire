//! IT-34's shared harness (M6 3c): an in-namespace NAT-PMP gateway double
//! and the device topology. Included by the pf ITs as a module and by the
//! daemon's worker IT through `#[path]` — one responder, one topology.
//!
//! The responder speaks the RFC 6886 §3.3 subset Proton's gateway serves:
//! a mapping per (protocol, internal port); a renewal keeps its external
//! port; a suggested external port is granted when free and unprivileged
//! (Proton allocates its own port for the placeholder suggestion 1 of
//! `natpmpc -a 1 0`); lifetime 0 is a
//! release; the granted lifetime is capped (`lifetime_cap`), so ITs can
//! drive renewals in seconds.

#![allow(dead_code)] // each including test binary uses a subset

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Proton's in-tunnel gateway address (the daemon's constant).
pub const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 1);
/// The tunnel-side client address.
pub const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 2, 0, 2);
/// The first external port the responder hands out.
pub const FIRST_PORT: u16 = 41_000;

/// One request the responder received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub opcode: u8,
    pub internal: u16,
    pub suggested: u16,
    pub lifetime: u32,
}

#[derive(Default)]
struct State {
    /// (opcode, internal port) → external port.
    mappings: BTreeMap<(u8, u16), u16>,
    requests: Vec<Seen>,
    next_port: u16,
    /// While set, requests are swallowed (a silent gateway).
    silent: bool,
}

/// The gateway double: a thread serving `GATEWAY_IP:5351`.
pub struct Responder {
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl Responder {
    /// Binds the gateway address (it must already be assigned) and
    /// serves until dropped.
    pub fn start(lifetime_cap: u32) -> Self {
        let socket = UdpSocket::bind(SocketAddrV4::new(GATEWAY_IP, 5351)).expect("bind gateway");
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .expect("read timeout");
        let state = Arc::new(Mutex::new(State {
            next_port: FIRST_PORT,
            ..State::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let join = {
            let (state, stop) = (Arc::clone(&state), Arc::clone(&stop));
            let started = Instant::now();
            std::thread::spawn(move || {
                let mut buf = [0u8; 64];
                while !stop.load(Ordering::SeqCst) {
                    let Ok((n, from)) = socket.recv_from(&mut buf) else {
                        continue;
                    };
                    let reply = answer(&state, &buf[..n], lifetime_cap, started);
                    if let Some(reply) = reply {
                        let _ = socket.send_to(&reply, from);
                    }
                }
            })
        };
        Self {
            state,
            stop,
            join: Some(join),
        }
    }

    /// The live mappings: (opcode, internal, external).
    pub fn mappings(&self) -> Vec<(u8, u16, u16)> {
        let state = self.state.lock().unwrap();
        state
            .mappings
            .iter()
            .map(|(&(op, internal), &external)| (op, internal, external))
            .collect()
    }

    /// Every request received, in order.
    pub fn requests(&self) -> Vec<Seen> {
        self.state.lock().unwrap().requests.clone()
    }

    /// Swallows (true) or serves (false) requests from now on.
    pub fn set_silent(&self, silent: bool) {
        self.state.lock().unwrap().silent = silent;
    }

    /// Waits (bounded) until `pred` holds over the request log.
    pub fn wait_for(&self, what: &str, pred: impl Fn(&[Seen]) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !pred(&self.requests()) {
            assert!(Instant::now() < deadline, "responder: {what} not reached");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn answer(
    state: &Mutex<State>,
    request: &[u8],
    lifetime_cap: u32,
    started: Instant,
) -> Option<Vec<u8>> {
    if request.len() != 12 || request[0] != 0 || !matches!(request[1], 1 | 2) {
        return None;
    }
    let opcode = request[1];
    let internal = u16::from_be_bytes([request[4], request[5]]);
    let suggested = u16::from_be_bytes([request[6], request[7]]);
    let lifetime = u32::from_be_bytes([request[8], request[9], request[10], request[11]]);
    let mut state = state.lock().unwrap();
    state.requests.push(Seen {
        opcode,
        internal,
        suggested,
        lifetime,
    });
    if state.silent {
        return None;
    }
    let (external, granted) = if lifetime == 0 {
        state.mappings.remove(&(opcode, internal));
        (0, 0)
    } else {
        let external = match state.mappings.get(&(opcode, internal)) {
            Some(&held) => held,
            None => {
                let taken = state
                    .mappings
                    .iter()
                    .any(|(&(op, _), &ext)| op == opcode && ext == suggested);
                if suggested >= 1024 && !taken {
                    suggested
                } else {
                    let port = state.next_port;
                    state.next_port += 1;
                    port
                }
            }
        };
        state.mappings.insert((opcode, internal), external);
        (external, lifetime.min(lifetime_cap))
    };
    let mut reply = vec![0, opcode + 128, 0, 0];
    let epoch = u32::try_from(started.elapsed().as_secs()).unwrap_or(u32::MAX);
    reply.extend_from_slice(&epoch.to_be_bytes());
    reply.extend_from_slice(&internal.to_be_bytes());
    reply.extend_from_slice(&external.to_be_bytes());
    reply.extend_from_slice(&granted.to_be_bytes());
    Some(reply)
}

/// Runs `ip` (iproute2) with `args`, asserting success.
pub fn ip(args: &[&str]) {
    let status = std::process::Command::new("ip")
        .args(args)
        .status()
        .expect("run ip");
    assert!(status.success(), "ip {args:?} failed");
}

/// The IT topology: a "tunnel" dummy carrying both the client and the
/// gateway address (gateway traffic is local, pinned to the device), and
/// an "uplink" dummy holding the default route — the path an UNPINNED
/// socket would leak through once the tunnel is gone. Removed on drop.
pub struct Topology {
    pub tun: String,
    pub uplink: String,
}

impl Topology {
    pub fn up(tun: &str, uplink: &str) -> Self {
        ip(&["link", "add", tun, "type", "dummy"]);
        ip(&["link", "add", uplink, "type", "dummy"]);
        // No IPv6 link-local address → no router solicitations: the
        // uplink counter must see ONLY what a socket leaks (the 3c QA
        // gate's P2 — a fresh dummy otherwise transmits RS packets at
        // ~0 s, ~4 s, ~8 s, inside every assertion window).
        for dev in [tun, uplink] {
            ip(&["link", "set", "dev", dev, "addrgenmode", "none"]);
        }
        ip(&["addr", "add", &format!("{CLIENT_IP}/32"), "dev", tun]);
        ip(&["addr", "add", &format!("{GATEWAY_IP}/32"), "dev", tun]);
        ip(&["addr", "add", "192.0.2.254/24", "dev", uplink]);
        ip(&["link", "set", tun, "up"]);
        ip(&["link", "set", uplink, "up"]);
        ip(&["route", "add", "default", "via", "192.0.2.1", "dev", uplink]);
        Self {
            tun: tun.to_owned(),
            uplink: uplink.to_owned(),
        }
    }

    /// The tunnel vanishes (engine death): the device and its addresses go.
    pub fn drop_tunnel(&self) {
        ip(&["link", "del", &self.tun]);
    }

    /// The uplink's transmitted-packet counter (`/proc/net/dev`, the
    /// netns-scoped view — never sysfs).
    pub fn uplink_tx_packets(&self) -> u64 {
        let dev = std::fs::read_to_string("/proc/net/dev").expect("/proc/net/dev");
        dev.lines()
            .find_map(|line| {
                let (name, counters) = line.split_once(':')?;
                (name.trim() == self.uplink).then(|| {
                    counters
                        .split_whitespace()
                        .nth(9)
                        .and_then(|tx| tx.parse().ok())
                })?
            })
            .expect("uplink counters")
    }
}

impl Drop for Topology {
    fn drop(&mut self) {
        for dev in [&self.tun, &self.uplink] {
            let _ = std::process::Command::new("ip")
                .args(["link", "del", dev])
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
}

/// The gateway socket address.
pub fn gateway() -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(GATEWAY_IP, 5351))
}
