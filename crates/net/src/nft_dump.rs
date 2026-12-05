//! A tolerant nftables rule dump for the bypass-mark survey.
//!
//! Why not `rustables::list_rules_for_chain`: rustables decodes every
//! expression into closed enums and aborts the WHOLE dump on the first
//! value it does not model. Concatenations (`udp sport . udp dport
//! { 67 . 68 }`, `meta l4proto . th dport @set`) use the 32-bit
//! registers its `Register` enum lacks, so a stock NixOS firewall made
//! the survey — and with it daemon startup — fail on every such host
//! (found 2026-12-05 on a real NixOS + netbird host; reproduced with
//! one concatenation rule in a throwaway namespace).
//!
//! This module speaks the netlink dump itself. Fail-closed where it
//! matters: a transport failure, a kernel error reply, a structurally
//! broken message, or a dump the kernel keeps interrupting
//! (`NLM_F_DUMP_INTR`) is an error — the survey never reports "no
//! foreign marks" from a dump it did not completely read.
//!
//! # What the survey reports (every table except the caller's)
//!
//! * **Exact marks** — `meta mark` compared (`==` or `!=`: either way
//!   the value names someone's mark) against a 4-byte constant, and
//!   `meta mark set <constant>` (setting a mark is using it).
//! * **Masked marks** — `meta mark & M == V` (any chain of `&`/`^`
//!   bitwise ops, folded): every mark `m` with `m & M == V` is taken.
//!   This is how Tailscale and similar daemons carve up the mark space;
//!   reading the mask keeps the allocator exact instead of refusing.
//! * **Unresolved mark uses** — the rule reads the mark through an
//!   expression this module does not model (a set or map lookup, a
//!   concatenation, `ct mark set meta mark`, a range comparison, a
//!   shift), or sets the mark from a non-constant (`meta mark set ct
//!   mark`, a map). The survey cannot say which marks these touch; the
//!   owner decision (2026-12-05) is warn-and-continue, so they are
//!   reported, with the rule's location, for the caller to log.
//!
//! Expressions that never touch a mark-derived register (ports,
//! addresses, concatenations of other keys, counters, verdicts…) are
//! skipped: they cannot collide with a mark.
//!
//! Zero is not a mark: `meta mark 0` / `meta mark & M == 0` match
//! UNMARKED traffic and constrain nothing the allocator draws.
//!
//! Byte order: register values are host order; like the kill switch's
//! own rendering, 4-byte values are read little-endian.

use std::collections::BTreeSet;
use std::collections::HashMap;
use std::fmt;
use std::os::fd::AsRawFd as _;
use std::time::Duration;

const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFT_MSG_NEWRULE: u16 = 6;
const NFT_MSG_GETRULE: u16 = 7;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLMSG_HDRLEN: usize = 16;
const NFGENMSG_LEN: usize = 4;

/// The attribute-type flag bits (nested, network byte order).
const NLA_TYPE_MASK: u16 = !(0x8000 | 0x4000);

const NFTA_RULE_TABLE: u16 = 1;
const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_HANDLE: u16 = 3;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;

const NFTA_META_DREG: u16 = 1;
const NFTA_META_KEY: u16 = 2;
const NFTA_META_SREG: u16 = 3;
const NFT_META_MARK: u32 = 3;

const NFTA_CMP_SREG: u16 = 1;
const NFTA_CMP_OP: u16 = 2;
const NFTA_CMP_DATA: u16 = 3;
const NFT_CMP_EQ: u32 = 0;
const NFT_CMP_NEQ: u32 = 1;

const NFTA_BITWISE_SREG: u16 = 1;
const NFTA_BITWISE_DREG: u16 = 2;
const NFTA_BITWISE_MASK: u16 = 4;
const NFTA_BITWISE_XOR: u16 = 5;
const NFTA_BITWISE_OP: u16 = 6;
const NFT_BITWISE_BOOL: u32 = 0;

const NFTA_IMMEDIATE_DREG: u16 = 1;
const NFTA_IMMEDIATE_DATA: u16 = 2;

const NFTA_DATA_VALUE: u16 = 1;

/// How long one receive may wait (startup must not hang on netlink).
const RECV_TIMEOUT: Duration = Duration::from_secs(5);
/// Whole-dump retries when the ruleset changes mid-dump.
const DUMP_ATTEMPTS: usize = 3;
/// Receive buffer: dump chunks are page-sized; truncation is detected.
const RECV_BUF: usize = 64 * 1024;

/// Why the dump could not be read completely.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DumpError {
    /// The netlink socket failed.
    #[error("netlink socket: {0}")]
    Io(String),
    /// The kernel answered the dump with an error.
    #[error("the kernel refused the rule dump (errno {0})")]
    Kernel(i32),
    /// A message did not have netlink's shape.
    #[error("malformed rule dump: {0}")]
    Malformed(&'static str),
    /// The ruleset kept changing while it was dumped.
    #[error("the ruleset changed during every dump attempt")]
    Interrupted,
}

/// Every mark `m` with `m & mask == value` is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MaskedMark {
    pub mask: u32,
    pub value: u32,
}

/// A rule that uses the mark in a way the survey cannot resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnresolvedMarkUse {
    /// nftables family (`inet`, `ip`, `ip6`, …).
    pub family: &'static str,
    pub table: String,
    pub chain: String,
    pub handle: Option<u64>,
    /// What the rule does with the mark.
    pub reason: String,
}

impl fmt::Display for UnresolvedMarkUse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.family, self.table, self.chain)?;
        if let Some(handle) = self.handle {
            write!(f, " handle {handle}")?;
        }
        write!(f, ": {}", self.reason)
    }
}

/// The nftables half of the collision survey.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForeignMarks {
    pub exact: BTreeSet<u32>,
    pub masked: BTreeSet<MaskedMark>,
    pub unresolved: Vec<UnresolvedMarkUse>,
}

impl ForeignMarks {
    /// Whether `mark` is taken by an exact or masked use. Unresolved
    /// uses are reported, not counted (warn-and-continue).
    #[must_use]
    pub fn collides(&self, mark: u32) -> bool {
        self.exact.contains(&mark) || self.masked.iter().any(|m| mark & m.mask == m.value)
    }
}

/// The survey: every mark use by a rule outside `skip_table`.
///
/// # Errors
/// [`DumpError`] when the dump could not be read completely.
pub fn foreign_marks(skip_table: &str) -> Result<ForeignMarks, DumpError> {
    for _ in 0..DUMP_ATTEMPTS {
        let mut marks = ForeignMarks::default();
        let outcome = dump_rules(&mut |rule| {
            if rule.table.as_deref() == Some(skip_table) {
                return;
            }
            marks.exact.extend(&rule.exact);
            marks.masked.extend(&rule.masked);
            for reason in rule.unresolved {
                marks.unresolved.push(UnresolvedMarkUse {
                    family: family_name(rule.family),
                    table: rule.table.clone().unwrap_or_default(),
                    chain: rule.chain.clone().unwrap_or_default(),
                    handle: rule.handle,
                    reason,
                });
            }
        })?;
        if !outcome.interrupted {
            return Ok(marks);
        }
    }
    Err(DumpError::Interrupted)
}

fn family_name(family: u8) -> &'static str {
    match family {
        1 => "inet",
        2 => "ip",
        3 => "arp",
        5 => "netdev",
        7 => "bridge",
        10 => "ip6",
        _ => "unknown-family",
    }
}

struct DumpOutcome {
    interrupted: bool,
}

/// One full `NFT_MSG_GETRULE` dump over all families and tables.
fn dump_rules(on_rule: &mut dyn FnMut(RuleSurvey)) -> Result<DumpOutcome, DumpError> {
    use nix::sys::socket::{
        AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType, recv, send, setsockopt, socket,
        sockopt,
    };
    let io = |error: nix::Error| DumpError::Io(error.to_string());
    let sock = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkNetFilter,
    )
    .map_err(io)?;
    setsockopt(
        &sock,
        sockopt::ReceiveTimeout,
        &nix::sys::time::TimeVal::new(i64::try_from(RECV_TIMEOUT.as_secs()).unwrap_or(5), 0),
    )
    .map_err(io)?;
    let seq = 1;
    send(sock.as_raw_fd(), &dump_request(seq), MsgFlags::empty()).map_err(io)?;

    let mut buf = vec![0u8; RECV_BUF];
    let mut interrupted = false;
    loop {
        let n = recv(sock.as_raw_fd(), &mut buf, MsgFlags::MSG_TRUNC).map_err(io)?;
        if n > buf.len() {
            return Err(DumpError::Malformed(
                "a dump chunk exceeded the receive buffer",
            ));
        }
        match parse_chunk(&buf[..n], seq, on_rule)? {
            Chunk::More { interrupted: i } => interrupted |= i,
            Chunk::Done { interrupted: i } => {
                return Ok(DumpOutcome {
                    interrupted: interrupted || i,
                });
            }
        }
    }
}

/// The dump request: nlmsghdr + nfgenmsg (AF_UNSPEC, NFNETLINK_V0).
fn dump_request(seq: u32) -> Vec<u8> {
    let len = u32::try_from(NLMSG_HDRLEN + NFGENMSG_LEN).expect("constant");
    let mut msg = Vec::with_capacity(NLMSG_HDRLEN + NFGENMSG_LEN);
    msg.extend_from_slice(&len.to_ne_bytes());
    msg.extend_from_slice(&((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETRULE).to_ne_bytes());
    msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes()); // pid: the kernel
    msg.extend_from_slice(&[0, 0, 0, 0]); // family unspec, version 0, res_id 0
    msg
}

enum Chunk {
    More { interrupted: bool },
    Done { interrupted: bool },
}

const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

fn ne_u16(bytes: &[u8]) -> u16 {
    u16::from_ne_bytes([bytes[0], bytes[1]])
}

fn ne_u32(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Parses one received buffer of netlink messages.
fn parse_chunk(
    buf: &[u8],
    seq: u32,
    on_rule: &mut dyn FnMut(RuleSurvey),
) -> Result<Chunk, DumpError> {
    let mut offset = 0;
    let mut interrupted = false;
    while offset + NLMSG_HDRLEN <= buf.len() {
        let header = &buf[offset..];
        let len = ne_u32(&header[0..4]) as usize;
        let kind = ne_u16(&header[4..6]);
        let flags = ne_u16(&header[6..8]);
        let msg_seq = ne_u32(&header[8..12]);
        if len < NLMSG_HDRLEN || offset + len > buf.len() {
            return Err(DumpError::Malformed(
                "a netlink message length is out of bounds",
            ));
        }
        let payload = &buf[offset + NLMSG_HDRLEN..offset + len];
        offset += align4(len);
        if msg_seq != seq {
            continue; // not our dump
        }
        interrupted |= flags & NLM_F_DUMP_INTR != 0;
        match kind {
            NLMSG_DONE => return Ok(Chunk::Done { interrupted }),
            NLMSG_ERROR => {
                if payload.len() < 4 {
                    return Err(DumpError::Malformed("a netlink error reply is truncated"));
                }
                let errno = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if errno != 0 {
                    return Err(DumpError::Kernel(-errno));
                }
            }
            k if k == (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE => {
                if payload.len() < NFGENMSG_LEN {
                    return Err(DumpError::Malformed(
                        "a rule message lacks its nfgenmsg header",
                    ));
                }
                let mut rule = survey_rule(&payload[NFGENMSG_LEN..])?;
                rule.family = payload[0];
                on_rule(rule);
            }
            _ => {} // other message types carry no rules
        }
    }
    Ok(Chunk::More { interrupted })
}

/// Iterates one attribute stream: `(type without flags, payload)`.
fn attributes(buf: &[u8]) -> impl Iterator<Item = Result<(u16, &[u8]), DumpError>> {
    let mut offset = 0;
    std::iter::from_fn(move || {
        if offset + 4 > buf.len() {
            return None; // trailing padding, or the end
        }
        let len = ne_u16(&buf[offset..offset + 2]) as usize;
        let kind = ne_u16(&buf[offset + 2..offset + 4]) & NLA_TYPE_MASK;
        if len < 4 || offset + len > buf.len() {
            offset = buf.len();
            return Some(Err(DumpError::Malformed(
                "an attribute length is out of bounds",
            )));
        }
        let payload = &buf[offset + 4..offset + len];
        offset += align4(len);
        Some(Ok((kind, payload)))
    })
}

/// Netlink u32 attributes in nftables are big-endian.
fn be_u32(payload: &[u8]) -> Option<u32> {
    payload.try_into().ok().map(u32::from_be_bytes)
}

/// The `NFTA_DATA_VALUE` bytes inside a nested data attribute.
fn data_value(nested: &[u8]) -> Result<Option<Vec<u8>>, DumpError> {
    for attribute in attributes(nested) {
        let (kind, payload) = attribute?;
        if kind == NFTA_DATA_VALUE {
            return Ok(Some(payload.to_vec()));
        }
    }
    Ok(None)
}

fn nul_terminated(payload: &[u8]) -> String {
    let name = payload.split(|b| *b == 0).next().unwrap_or_default();
    String::from_utf8_lossy(name).into_owned()
}

/// A register's content, as far as the survey models it.
#[derive(Clone, Copy)]
enum Reg {
    /// The packet mark: `(mark & mask) ^ xor` (`mask` all-ones and
    /// `xor` zero for a plain `meta mark` load).
    Mark { mask: u32, xor: u32 },
    /// Derived from the mark by an op the survey does not fold.
    MarkDerived,
    /// A 4-byte constant (`immediate`).
    Const(u32),
}

impl Reg {
    const fn is_mark(self) -> bool {
        matches!(self, Reg::Mark { .. } | Reg::MarkDerived)
    }
}

/// What one rule does with marks.
#[derive(Debug, Default)]
struct RuleSurvey {
    family: u8,
    table: Option<String>,
    chain: Option<String>,
    handle: Option<u64>,
    exact: BTreeSet<u32>,
    masked: BTreeSet<MaskedMark>,
    unresolved: Vec<String>,
}

fn survey_rule(attrs: &[u8]) -> Result<RuleSurvey, DumpError> {
    let mut rule = RuleSurvey::default();
    for attribute in attributes(attrs) {
        let (kind, payload) = attribute?;
        match kind {
            NFTA_RULE_TABLE => rule.table = Some(nul_terminated(payload)),
            NFTA_RULE_CHAIN => rule.chain = Some(nul_terminated(payload)),
            NFTA_RULE_HANDLE => {
                rule.handle = payload.try_into().ok().map(u64::from_be_bytes);
            }
            NFTA_RULE_EXPRESSIONS => survey_expressions(payload, &mut rule)?,
            _ => {}
        }
    }
    Ok(rule)
}

fn four_bytes(bytes: &[u8]) -> Option<u32> {
    bytes.try_into().ok().map(u32::from_le_bytes)
}

/// Records `(mark & mask) ^ xor == value` as a constraint on marks.
fn record_comparison(rule: &mut RuleSurvey, mask: u32, xor: u32, value: u32) {
    let value = (value ^ xor) & mask;
    if value == 0 {
        return; // matches unmarked traffic: constrains nothing we draw
    }
    if mask == u32::MAX {
        rule.exact.insert(value);
    } else {
        rule.masked.insert(MaskedMark { mask, value });
    }
}

/// Walks one rule's expression list with register tracking.
///
/// A mark-derived register is "live" from its load until a modelled
/// consumer (`cmp`, a bitwise fold) reads it. Any expression this
/// module does not model clears all tracking — it may overwrite
/// registers — but if a mark-derived register was live at that point,
/// the rule is reported as an unresolved mark use first: the unknown
/// expression (a lookup, a concatenation, `ct mark set meta mark`) is
/// what reads the mark.
fn survey_expressions(list: &[u8], rule: &mut RuleSurvey) -> Result<(), DumpError> {
    let mut regs: HashMap<u32, Reg> = HashMap::new();
    for element in attributes(list) {
        let (kind, element) = element?;
        if kind != NFTA_LIST_ELEM {
            continue;
        }
        let mut name = String::new();
        let mut data: &[u8] = &[];
        for attribute in attributes(element) {
            let (kind, payload) = attribute?;
            match kind {
                NFTA_EXPR_NAME => name = nul_terminated(payload),
                NFTA_EXPR_DATA => data = payload,
                _ => {}
            }
        }
        let mut fields: HashMap<u16, &[u8]> = HashMap::new();
        for attribute in attributes(data) {
            let (kind, payload) = attribute?;
            fields.insert(kind, payload);
        }
        let u32_field = |key: u16| fields.get(&key).and_then(|p| be_u32(p));
        let nested_value = |key: u16| -> Result<Option<Vec<u8>>, DumpError> {
            match fields.get(&key) {
                Some(nested) => data_value(nested),
                None => Ok(None),
            }
        };
        match name.as_str() {
            "meta" => {
                let is_mark = u32_field(NFTA_META_KEY) == Some(NFT_META_MARK);
                if let Some(dreg) = u32_field(NFTA_META_DREG) {
                    if is_mark {
                        regs.insert(
                            dreg,
                            Reg::Mark {
                                mask: u32::MAX,
                                xor: 0,
                            },
                        );
                    } else {
                        regs.remove(&dreg);
                    }
                }
                if let Some(sreg) = u32_field(NFTA_META_SREG)
                    && is_mark
                {
                    match regs.get(&sreg) {
                        Some(Reg::Const(value)) => {
                            if *value != 0 {
                                rule.exact.insert(*value);
                            }
                        }
                        _ => rule
                            .unresolved
                            .push("sets the mark from a value the survey cannot resolve".into()),
                    }
                }
            }
            "cmp" => {
                let Some(sreg) = u32_field(NFTA_CMP_SREG) else {
                    continue;
                };
                let Some(reg) = regs.get(&sreg).copied() else {
                    continue;
                };
                if !reg.is_mark() {
                    continue;
                }
                regs.remove(&sreg); // consumed
                let op = u32_field(NFTA_CMP_OP).unwrap_or(NFT_CMP_EQ);
                let value = nested_value(NFTA_CMP_DATA)?.and_then(|v| four_bytes(&v));
                match (reg, op, value) {
                    (Reg::Mark { mask, xor }, NFT_CMP_EQ | NFT_CMP_NEQ, Some(value)) => {
                        record_comparison(rule, mask, xor, value);
                    }
                    (Reg::Mark { .. }, NFT_CMP_EQ | NFT_CMP_NEQ, None) => rule
                        .unresolved
                        .push("compares the mark against a non-4-byte value".into()),
                    (Reg::Mark { .. }, _, _) => rule
                        .unresolved
                        .push("compares the mark by range (<, <=, >, >=)".into()),
                    _ => rule
                        .unresolved
                        .push("compares a value derived from the mark (shifted)".into()),
                }
            }
            "bitwise" => {
                let (Some(sreg), Some(dreg)) =
                    (u32_field(NFTA_BITWISE_SREG), u32_field(NFTA_BITWISE_DREG))
                else {
                    regs.clear();
                    continue;
                };
                let source = regs.get(&sreg).copied();
                let op = u32_field(NFTA_BITWISE_OP).unwrap_or(NFT_BITWISE_BOOL);
                let mask = nested_value(NFTA_BITWISE_MASK)?.and_then(|v| four_bytes(&v));
                let xor = nested_value(NFTA_BITWISE_XOR)?.and_then(|v| four_bytes(&v));
                let result = match (source, op, mask, xor) {
                    // ((r & m1) ^ x1) & m2 ^ x2 == (r & m1&m2) ^ ((x1 & m2) ^ x2)
                    (
                        Some(Reg::Mark { mask: m1, xor: x1 }),
                        NFT_BITWISE_BOOL,
                        Some(m2),
                        Some(x2),
                    ) => Some(Reg::Mark {
                        mask: m1 & m2,
                        xor: (x1 & m2) ^ x2,
                    }),
                    (Some(reg), _, _, _) if reg.is_mark() => Some(Reg::MarkDerived),
                    _ => None,
                };
                if source.is_some_and(Reg::is_mark) {
                    regs.remove(&sreg); // consumed (re-inserted below when sreg == dreg)
                }
                match result {
                    Some(reg) => {
                        regs.insert(dreg, reg);
                    }
                    None => {
                        regs.remove(&dreg);
                    }
                }
            }
            "immediate" => {
                if let Some(dreg) = u32_field(NFTA_IMMEDIATE_DREG) {
                    match nested_value(NFTA_IMMEDIATE_DATA)?.and_then(|v| four_bytes(&v)) {
                        Some(value) => {
                            regs.insert(dreg, Reg::Const(value));
                        }
                        None => {
                            regs.remove(&dreg);
                        }
                    }
                }
            }
            other => {
                if regs.values().any(|reg| reg.is_mark()) {
                    rule.unresolved.push(format!(
                        "reads the mark through `{other}` (a set or map lookup, a \
                         concatenation, or a copy the survey does not model)"
                    ));
                }
                regs.clear();
            }
        }
    }
    if regs.values().any(|reg| reg.is_mark()) {
        rule.unresolved
            .push("loads the mark without a comparison the survey can read".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- a tiny netlink attribute builder (the kernel's encoding) ----

    fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
        let len = u16::try_from(4 + payload.len()).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(payload);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    fn nested(kind: u16, children: &[Vec<u8>]) -> Vec<u8> {
        attr(kind | 0x8000, &children.concat())
    }

    fn be(value: u32) -> Vec<u8> {
        value.to_be_bytes().to_vec()
    }

    fn cstr(s: &str) -> Vec<u8> {
        let mut v = s.as_bytes().to_vec();
        v.push(0);
        v
    }

    fn data(kind: u16, value: u32) -> Vec<u8> {
        nested(kind, &[attr(NFTA_DATA_VALUE, &value.to_le_bytes())])
    }

    fn expr(name: &str, data: &[Vec<u8>]) -> Vec<u8> {
        nested(
            NFTA_LIST_ELEM,
            &[
                attr(NFTA_EXPR_NAME, &cstr(name)),
                nested(NFTA_EXPR_DATA, data),
            ],
        )
    }

    fn meta_load(key: u32, dreg: u32) -> Vec<u8> {
        expr(
            "meta",
            &[
                attr(NFTA_META_KEY, &be(key)),
                attr(NFTA_META_DREG, &be(dreg)),
            ],
        )
    }

    fn meta_set_mark(sreg: u32) -> Vec<u8> {
        expr(
            "meta",
            &[
                attr(NFTA_META_KEY, &be(NFT_META_MARK)),
                attr(NFTA_META_SREG, &be(sreg)),
            ],
        )
    }

    fn cmp(sreg: u32, op: u32, value: u32) -> Vec<u8> {
        expr(
            "cmp",
            &[
                attr(NFTA_CMP_SREG, &be(sreg)),
                attr(NFTA_CMP_OP, &be(op)),
                data(NFTA_CMP_DATA, value),
            ],
        )
    }

    fn bitwise(sreg: u32, dreg: u32, mask: u32, xor: u32) -> Vec<u8> {
        expr(
            "bitwise",
            &[
                attr(NFTA_BITWISE_SREG, &be(sreg)),
                attr(NFTA_BITWISE_DREG, &be(dreg)),
                attr(3, &be(4)),
                data(NFTA_BITWISE_MASK, mask),
                data(NFTA_BITWISE_XOR, xor),
            ],
        )
    }

    fn shift(sreg: u32, dreg: u32) -> Vec<u8> {
        expr(
            "bitwise",
            &[
                attr(NFTA_BITWISE_SREG, &be(sreg)),
                attr(NFTA_BITWISE_DREG, &be(dreg)),
                attr(NFTA_BITWISE_OP, &be(2)),
                data(7, 8),
            ],
        )
    }

    fn immediate(dreg: u32, value: u32) -> Vec<u8> {
        expr(
            "immediate",
            &[
                attr(NFTA_IMMEDIATE_DREG, &be(dreg)),
                data(NFTA_IMMEDIATE_DATA, value),
            ],
        )
    }

    fn lookup(sreg: u32) -> Vec<u8> {
        expr("lookup", &[attr(1, &cstr("s")), attr(2, &be(sreg))])
    }

    fn payload_load(dreg: u32) -> Vec<u8> {
        expr("payload", &[attr(1, &be(dreg)), attr(2, &be(2))])
    }

    fn ct_load(dreg: u32) -> Vec<u8> {
        expr("ct", &[attr(1, &be(dreg)), attr(2, &be(3))])
    }

    fn rule(table: &str, exprs: &[Vec<u8>]) -> Vec<u8> {
        [
            attr(NFTA_RULE_TABLE, &cstr(table)),
            attr(NFTA_RULE_CHAIN, &cstr("chain")),
            attr(NFTA_RULE_HANDLE, &7u64.to_be_bytes()),
            nested(NFTA_RULE_EXPRESSIONS, exprs),
        ]
        .concat()
    }

    fn message(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(NLMSG_HDRLEN + payload.len()).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&flags.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(payload);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }

    fn rule_message(seq: u32, rule_attrs: &[u8]) -> Vec<u8> {
        let mut payload = vec![1, 0, 0, 0]; // nfgenmsg: inet, v0
        payload.extend_from_slice(rule_attrs);
        message(
            (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE,
            2,
            seq,
            &payload,
        )
    }

    fn survey(exprs: &[Vec<u8>]) -> RuleSurvey {
        survey_rule(&rule("t", exprs)).unwrap()
    }

    const MARK: u32 = 0x0022_0002;
    const REG1: u32 = 1;
    const REG32_00: u32 = 8;

    #[test]
    fn a_meta_mark_comparison_is_found() {
        let r = survey(&[meta_load(NFT_META_MARK, REG1), cmp(REG1, NFT_CMP_EQ, MARK)]);
        assert_eq!(r.exact, BTreeSet::from([MARK]));
        assert!(r.unresolved.is_empty());
    }

    #[test]
    fn inequality_still_names_the_mark() {
        let r = survey(&[meta_load(NFT_META_MARK, REG1), cmp(REG1, NFT_CMP_NEQ, MARK)]);
        assert_eq!(r.exact, BTreeSet::from([MARK]));
    }

    #[test]
    fn setting_a_constant_mark_is_using_it() {
        let r = survey(&[immediate(REG1, MARK), meta_set_mark(REG1)]);
        assert_eq!(r.exact, BTreeSet::from([MARK]));
        assert!(r.unresolved.is_empty());
    }

    /// The Tailscale shape: `meta mark & 0x00ff0000 == 0x00040000`.
    #[test]
    fn a_masked_comparison_becomes_a_constraint() {
        let r = survey(&[
            meta_load(NFT_META_MARK, REG1),
            bitwise(REG1, REG1, 0x00ff_0000, 0),
            cmp(REG1, NFT_CMP_EQ, 0x0004_0000),
        ]);
        assert!(r.exact.is_empty());
        assert_eq!(
            r.masked,
            BTreeSet::from([MaskedMark {
                mask: 0x00ff_0000,
                value: 0x0004_0000
            }])
        );
        assert!(r.unresolved.is_empty());
    }

    #[test]
    fn chained_bitwise_ops_fold() {
        // ((mark & 0xffff0000) ^ 0x00010000) & 0x00ffff00 == 0x00230000
        //   ⇔ mark & 0x00ff0000 == 0x00220000 (masks intersect, xor folds)
        let r = survey(&[
            meta_load(NFT_META_MARK, REG1),
            bitwise(REG1, REG1, 0xffff_0000, 0x0001_0000),
            bitwise(REG1, REG1, 0x00ff_ff00, 0),
            cmp(REG1, NFT_CMP_EQ, 0x0023_0000),
        ]);
        assert_eq!(
            r.masked,
            BTreeSet::from([MaskedMark {
                mask: 0x00ff_0000,
                value: 0x0022_0000
            }])
        );
    }

    #[test]
    fn zero_matches_unmarked_traffic_and_constrains_nothing() {
        let r = survey(&[
            meta_load(NFT_META_MARK, REG1),
            cmp(REG1, NFT_CMP_EQ, 0),
            meta_load(NFT_META_MARK, REG1),
            bitwise(REG1, REG1, 0x00ff_0000, 0),
            cmp(REG1, NFT_CMP_NEQ, 0),
        ]);
        assert!(r.exact.is_empty() && r.masked.is_empty() && r.unresolved.is_empty());
    }

    #[test]
    fn non_mark_comparisons_are_not_marks() {
        let r = survey(&[meta_load(16, REG1), cmp(REG1, NFT_CMP_EQ, 6)]);
        assert!(r.exact.is_empty() && r.masked.is_empty() && r.unresolved.is_empty());
    }

    /// The rustables failure class: concatenations over 32-bit
    /// registers that never touch the mark are skipped silently.
    #[test]
    fn concatenations_without_the_mark_are_silent() {
        let r = survey(&[
            meta_load(16, REG32_00),
            payload_load(REG32_00 + 1),
            lookup(REG32_00),
            expr("counter", &[]),
            meta_load(NFT_META_MARK, REG1),
            cmp(REG1, NFT_CMP_EQ, MARK),
        ]);
        assert_eq!(r.exact, BTreeSet::from([MARK]));
        assert!(r.unresolved.is_empty(), "{:?}", r.unresolved);
    }

    #[test]
    fn a_set_lookup_on_the_mark_is_unresolved() {
        let r = survey(&[meta_load(NFT_META_MARK, REG1), lookup(REG1)]);
        assert_eq!(r.unresolved.len(), 1);
        assert!(r.unresolved[0].contains("`lookup`"), "{:?}", r.unresolved);
    }

    #[test]
    fn a_concatenation_including_the_mark_is_unresolved() {
        let r = survey(&[
            meta_load(NFT_META_MARK, REG32_00),
            payload_load(REG32_00 + 1),
            lookup(REG32_00),
        ]);
        assert_eq!(r.unresolved.len(), 1);
    }

    #[test]
    fn setting_the_mark_from_the_connection_mark_is_unresolved() {
        let r = survey(&[ct_load(REG1), meta_set_mark(REG1)]);
        assert_eq!(r.unresolved.len(), 1);
        assert!(r.unresolved[0].contains("sets the mark"));
    }

    #[test]
    fn a_range_comparison_is_unresolved() {
        let r = survey(&[meta_load(NFT_META_MARK, REG1), cmp(REG1, 4, MARK)]);
        assert!(r.exact.is_empty());
        assert_eq!(r.unresolved.len(), 1);
    }

    #[test]
    fn a_shifted_mark_is_unresolved() {
        let r = survey(&[
            meta_load(NFT_META_MARK, REG1),
            shift(REG1, REG1),
            cmp(REG1, NFT_CMP_EQ, 2),
        ]);
        assert_eq!(r.unresolved.len(), 1);
        assert!(r.unresolved[0].contains("derived"));
    }

    #[test]
    fn rule_location_is_reported() {
        let r = survey_rule(&rule("protonwire", &[])).unwrap();
        assert_eq!(r.table.as_deref(), Some("protonwire"));
        assert_eq!(r.chain.as_deref(), Some("chain"));
        assert_eq!(r.handle, Some(7));
    }

    #[test]
    fn collides_checks_exact_and_masked() {
        let marks = ForeignMarks {
            exact: BTreeSet::from([MARK]),
            masked: BTreeSet::from([MaskedMark {
                mask: 0x00ff_0000,
                value: 0x0004_0000,
            }]),
            unresolved: Vec::new(),
        };
        assert!(marks.collides(MARK));
        assert!(marks.collides(0x0104_1234));
        assert!(!marks.collides(0x0105_1234));
    }

    #[test]
    fn a_truncated_attribute_fails_closed() {
        let mut r = rule(
            "t",
            &[meta_load(NFT_META_MARK, REG1), cmp(REG1, NFT_CMP_EQ, MARK)],
        );
        // Cut the last expression short: its attribute now overruns.
        r.truncate(r.len() - 4);
        assert!(matches!(survey_rule(&r), Err(DumpError::Malformed(_))));
    }

    #[test]
    fn a_chunk_collects_rules_skips_other_seqs_and_ends_at_done() {
        let ours = rule(
            "foreign",
            &[meta_load(NFT_META_MARK, REG1), cmp(REG1, NFT_CMP_EQ, MARK)],
        );
        let theirs = rule(
            "other",
            &[meta_load(NFT_META_MARK, REG1), cmp(REG1, NFT_CMP_EQ, 7)],
        );
        let buf = [
            rule_message(5, &ours),
            rule_message(99, &theirs), // a different sequence: not our dump
            message(NLMSG_DONE, 2, 5, &[0, 0, 0, 0]),
        ]
        .concat();
        let mut seen = Vec::new();
        let chunk = parse_chunk(&buf, 5, &mut |rule| {
            seen.push((rule.family, rule.table, rule.exact));
        })
        .unwrap();
        assert!(matches!(chunk, Chunk::Done { interrupted: false }));
        assert_eq!(
            seen,
            [(1, Some("foreign".to_owned()), BTreeSet::from([MARK]))]
        );
    }

    #[test]
    fn an_interrupted_dump_is_flagged_and_a_kernel_error_fails() {
        let buf = message(NLMSG_DONE, NLM_F_DUMP_INTR, 5, &[0, 0, 0, 0]);
        let chunk = parse_chunk(&buf, 5, &mut |_| {}).unwrap();
        assert!(matches!(chunk, Chunk::Done { interrupted: true }));

        let error = message(NLMSG_ERROR, 0, 5, &(-1i32).to_ne_bytes());
        assert_eq!(
            parse_chunk(&error, 5, &mut |_| {}).err(),
            Some(DumpError::Kernel(1))
        );
    }

    #[test]
    fn a_message_overrunning_the_chunk_fails_closed() {
        let mut buf = rule_message(5, &rule("t", &[]));
        buf.truncate(buf.len() - 4);
        assert!(matches!(
            parse_chunk(&buf, 5, &mut |_| {}),
            Err(DumpError::Malformed(_))
        ));
    }

    #[test]
    fn the_request_is_a_getrule_dump() {
        let request = dump_request(5);
        assert_eq!(request.len(), 20);
        assert_eq!(ne_u32(&request[0..4]), 20);
        assert_eq!(ne_u16(&request[4..6]), (10 << 8) | 7);
        assert_eq!(ne_u16(&request[6..8]), NLM_F_REQUEST | NLM_F_DUMP);
        assert_eq!(ne_u32(&request[8..12]), 5);
    }
}
