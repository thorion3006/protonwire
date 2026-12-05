//! The NAT-PMP wire protocol (RFC 6886 §3.3/§3.4) — mapping requests
//! (opcode 1 = UDP, 2 = TCP) and their responses, as pure encode/decode
//! over byte buffers. No socket: the transport owns the UDP exchange.
//!
//! Wire shapes (all big-endian per RFC 6886 §3.3):
//! - request (12 bytes): version(0) opcode(1|2) reserved(u16)
//!   internal_port(u16) suggested_external_port(u16) lifetime(u32);
//! - response (16 bytes): version(0) opcode(128+op) result_code(u16)
//!   seconds_since_epoch(u32) internal_port(u16) mapped_external_port(u16)
//!   lifetime(u32).
//!
//! Proton's convention (its documented `natpmpc -a 1 0 udp 60` / `tcp`
//! pair against the in-tunnel gateway). libnatpmp's usage is
//! `natpmpc -a <public port> <private port> <protocol> [lifetime]`, and
//! it calls `sendnewportmappingrequest(p, protocol, privateport,
//! publicport, lifetime)`, which writes the PRIVATE port at bytes 4..6
//! and the PUBLIC port at 6..8. So the documented `1 0` is internal
//! port 0, suggested external 1, a 60-second lifetime — renewed by
//! repeating the request. A mapping is identified by (protocol,
//! internal port) — so renewals and the release MUST carry the same
//! internal port as the request.

/// The NAT-PMP protocol version (RFC 6886: version 0).
const VERSION: u8 = 0;
/// The response opcode is the request opcode + 128.
const RESPONSE_OPCODE_BASE: u8 = 128;
/// The RFC 6886 success result code.
const RESULT_SUCCESS: u16 = 0;
/// A mapping request is exactly 12 bytes.
pub const REQUEST_LEN: usize = 12;
/// A mapping response is exactly 16 bytes (a refusal may be cut to the
/// 8-byte common header — RFC 6886 §3.5 leaves the rest undefined).
pub const RESPONSE_LEN: usize = 16;
/// The common response header (version, opcode, result, epoch).
const HEADER_LEN: usize = 8;

/// Proton's internal-port convention: the `<private port>` (second)
/// argument of the documented `natpmpc -a 1 0`.
pub const PROTON_INTERNAL_PORT: u16 = 0;
/// Proton's suggested-external-port convention for a fresh request:
/// the `<public port>` (first) argument of the documented
/// `natpmpc -a 1 0`.
pub const PROTON_SUGGESTED_EXTERNAL_PORT: u16 = 1;
/// Proton's requested lease lifetime in seconds (the official client
/// asks for 60 and renews well inside it).
pub const PROTON_LIFETIME_SECS: u32 = 60;

/// Which transport protocol a mapping covers (the request opcode).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    /// Opcode 1.
    Udp,
    /// Opcode 2.
    Tcp,
}

impl Protocol {
    /// Both protocols, in the order Proton's client maps them.
    pub const BOTH: [Protocol; 2] = [Protocol::Udp, Protocol::Tcp];

    fn opcode(self) -> u8 {
        match self {
            Protocol::Udp => 1,
            Protocol::Tcp => 2,
        }
    }

    fn from_response_opcode(op: u8) -> Option<Self> {
        match op.checked_sub(RESPONSE_OPCODE_BASE)? {
            1 => Some(Protocol::Udp),
            2 => Some(Protocol::Tcp),
            _ => None,
        }
    }
}

/// One mapping request (a fresh request, a renewal, or — lifetime 0 —
/// a release).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapRequest {
    /// UDP or TCP.
    pub protocol: Protocol,
    /// The mapping's identity on the gateway side — constant for the
    /// lease's whole life.
    pub internal_port: u16,
    /// A hint (0 = no preference); renewals pass the port already held.
    pub suggested_external_port: u16,
    /// Requested lifetime in seconds; 0 releases the mapping.
    pub lifetime_secs: u32,
}

impl MapRequest {
    /// A Proton-convention request (internal 0, 60 s) suggesting
    /// `suggested_external_port` — the held port on a renewal. 0 (no
    /// port held: the first request) sends Proton's documented hint,
    /// [`PROTON_SUGGESTED_EXTERNAL_PORT`], so a fresh request is
    /// `natpmpc -a 1 0 <proto> 60` byte for byte.
    pub fn proton(protocol: Protocol, suggested_external_port: u16) -> Self {
        Self {
            protocol,
            internal_port: PROTON_INTERNAL_PORT,
            suggested_external_port: match suggested_external_port {
                0 => PROTON_SUGGESTED_EXTERNAL_PORT,
                held => held,
            },
            lifetime_secs: PROTON_LIFETIME_SECS,
        }
    }

    /// The release for a mapping (RFC 6886 §3.4: same internal port,
    /// suggested external 0, lifetime 0).
    pub fn release(protocol: Protocol, internal_port: u16) -> Self {
        Self {
            protocol,
            internal_port,
            suggested_external_port: 0,
            lifetime_secs: 0,
        }
    }

    /// The 12-byte wire form.
    pub fn encode(&self) -> [u8; REQUEST_LEN] {
        let mut packet = [0u8; REQUEST_LEN];
        packet[0] = VERSION;
        packet[1] = self.protocol.opcode();
        // [2..4] reserved, zero.
        packet[4..6].copy_from_slice(&self.internal_port.to_be_bytes());
        packet[6..8].copy_from_slice(&self.suggested_external_port.to_be_bytes());
        packet[8..12].copy_from_slice(&self.lifetime_secs.to_be_bytes());
        packet
    }
}

/// A decoded gateway answer to a mapping request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingResponse {
    /// Result code 0: the mapping exists.
    Mapped {
        /// Which protocol was mapped (from the response opcode).
        protocol: Protocol,
        /// The gateway's seconds-since-epoch.
        seconds_since_epoch: u32,
        /// Echo of the request's internal port (the match key).
        internal_port: u16,
        /// The external port the gateway assigned.
        public_port: u16,
        /// The granted lifetime in seconds (may be below the request).
        lifetime_secs: u32,
    },
    /// A nonzero result code: a definitive refusal. Ports and lifetime
    /// are undefined in a refusal, so only the protocol is kept.
    Refused {
        /// Which request was refused.
        protocol: Protocol,
        /// The RFC 6886 result code (e.g. 2 = not authorized, 4 = out
        /// of resources).
        result_code: u16,
    },
}

impl MappingResponse {
    /// The protocol this answer belongs to.
    pub fn protocol(&self) -> Protocol {
        match *self {
            MappingResponse::Mapped { protocol, .. }
            | MappingResponse::Refused { protocol, .. } => protocol,
        }
    }
}

/// Decodes a gateway datagram. `None` for anything that is not a
/// mapping response: wrong version, a non-mapping opcode, a success
/// whose length is not exactly 16, or anything shorter than the
/// 8-byte header.
pub fn decode_response(bytes: &[u8]) -> Option<MappingResponse> {
    if bytes.len() < HEADER_LEN || bytes[0] != VERSION {
        return None;
    }
    let protocol = Protocol::from_response_opcode(bytes[1])?;
    let result_code = u16::from_be_bytes([bytes[2], bytes[3]]);
    if result_code != RESULT_SUCCESS {
        return (bytes.len() <= RESPONSE_LEN).then_some(MappingResponse::Refused {
            protocol,
            result_code,
        });
    }
    if bytes.len() != RESPONSE_LEN {
        return None;
    }
    Some(MappingResponse::Mapped {
        protocol,
        seconds_since_epoch: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        internal_port: u16::from_be_bytes([bytes[8], bytes[9]]),
        public_port: u16::from_be_bytes([bytes[10], bytes[11]]),
        lifetime_secs: u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A byte-literal RFC 6886 §3.3 success: op 129 (UDP) or 130 (TCP),
    /// epoch 1000, internal 0 (Proton's), external 41234 (0xA112),
    /// lifetime 60.
    pub(crate) fn golden_success(protocol: Protocol) -> [u8; 16] {
        let op = match protocol {
            Protocol::Udp => 129,
            Protocol::Tcp => 130,
        };
        [0, op, 0, 0, 0, 0, 0x03, 0xE8, 0, 0, 0xA1, 0x12, 0, 0, 0, 60]
    }

    /// The Proton request, byte for byte — `natpmpc -a 1 0 udp 60`.
    /// libnatpmp's usage is `-a <public port> <private port> …`, and
    /// `sendnewportmappingrequest(p, proto, privateport, publicport,
    /// lifetime)` writes private at [4..6] and public at [6..8]: so the
    /// documented `1 0` is internal port 0, suggested external 1.
    #[test]
    fn the_proton_udp_request_is_natpmpc_byte_for_byte() {
        assert_eq!(
            MapRequest::proton(Protocol::Udp, 0).encode(),
            [0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 60]
        );
    }

    /// TCP differs only in the opcode; a renewal carries the held port
    /// as the SUGGESTED external, never in the internal-port field
    /// (which stays Proton's 0).
    #[test]
    fn a_tcp_renewal_suggests_the_held_port_in_bytes_6_to_8() {
        assert_eq!(
            MapRequest::proton(Protocol::Tcp, 41234).encode(),
            [0, 2, 0, 0, 0, 0, 0xA1, 0x12, 0, 0, 0, 60]
        );
    }

    /// RFC 6886 §3.4: release = same internal port, external 0,
    /// lifetime 0 — on Proton's internal port 0 that is the RFC's
    /// "delete all of this client's mappings" for the protocol.
    #[test]
    fn the_release_keeps_the_internal_port_and_zeroes_the_rest() {
        assert_eq!(
            MapRequest::release(Protocol::Udp, PROTON_INTERNAL_PORT).encode(),
            [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    /// The golden success decodes field by field — internal at [8..10],
    /// external at [10..12], lifetime at [12..16].
    #[test]
    fn the_golden_success_decodes_at_the_rfc_offsets() {
        for protocol in Protocol::BOTH {
            assert_eq!(
                decode_response(&golden_success(protocol)),
                Some(MappingResponse::Mapped {
                    protocol,
                    seconds_since_epoch: 1000,
                    internal_port: 0,
                    public_port: 41234,
                    lifetime_secs: 60,
                })
            );
        }
    }

    /// A refusal decodes from the full 16 bytes or the bare 8-byte
    /// header; ports are not invented.
    #[test]
    fn refusals_decode_from_full_or_header_only_datagrams() {
        let mut full = golden_success(Protocol::Tcp);
        full[3] = 4; // out of resources
        let expected = Some(MappingResponse::Refused {
            protocol: Protocol::Tcp,
            result_code: 4,
        });
        assert_eq!(decode_response(&full), expected);
        assert_eq!(decode_response(&full[..8]), expected);
    }

    /// Not a mapping response: short, long, wrong version, the
    /// external-address opcode (128), an unknown opcode, a request echo.
    #[test]
    fn non_mapping_datagrams_refuse_to_decode() {
        let good = golden_success(Protocol::Udp);
        assert_eq!(decode_response(&good[..15]), None, "short success");
        let mut long = good.to_vec();
        long.push(0);
        assert_eq!(decode_response(&long), None, "long success");
        assert_eq!(decode_response(&good[..7]), None, "below the header");
        let mut long_refusal = good.to_vec();
        long_refusal[3] = 4;
        long_refusal.push(0);
        assert_eq!(decode_response(&long_refusal), None, "oversized refusal");
        let mut v1 = good;
        v1[0] = 1;
        assert_eq!(decode_response(&v1), None, "version");
        for op in [128u8, 131, 1, 2] {
            let mut other = good;
            other[1] = op;
            assert_eq!(decode_response(&other), None, "opcode {op}");
        }
    }
}
