//! NAT-PMP port forwarding (PRD 7.10, Milestone 6 slice 3).
//!
//! Port forwarding requires a paid plan and is incompatible with
//! Moderate NAT — both enforced daemon-side (`features.rs`, FR-7/T-18)
//! before this crate is ever driven. The server-side enable rides the
//! ProTUN LocalAgent `port_forwarding` setting (FR-85); the pinned
//! upstream ships no NAT-PMP client, so the gateway exchange is ours:
//!
//! - [`nat_pmp`]: the RFC 6886 wire codec (UDP + TCP mapping opcodes);
//! - [`transport`]: the UDP exchange, retries, and the Proton UDP+TCP
//!   mapping pair;
//! - [`lease`]: the clock-injected lease FSM (T-40) a daemon worker
//!   drives — requests, renewals, expiry, port-change events (FR-90..93);
//! - [`publish`]: FR-94A's safe publication into the user's runtime dir.

pub mod lease;
pub mod nat_pmp;
pub mod publish;
pub mod transport;

pub use lease::{Event, LeaseFsm, LeaseInfo, LeaseState, Mapping, Owed, PortEvent, Step};
pub use publish::{PortFileOwner, PublishError, publish_port, unpublish_port};
pub use transport::{
    ExchangeError, GatewayStream, NAT_PMP_PORT, RetryPlan, UdpGateway, map_proton_pair,
    release_proton_pair,
};
