//! NAT-PMP port forwarding (PRD 7.10, Milestone 6).
//!
//! Port forwarding requires a paid plan, is incompatible with Moderate NAT
//! (validated in `protonwire-store`'s config and revalidated server-side),
//! and exposes a lease the daemon must renew and release cleanly. The
//! LocalAgent-mediated communication path arrives with Milestone 4's
//! LocalAgent integration; NAT-PMP itself with Milestone 6.

mod lease;
pub mod nat_pmp;
mod transport;

pub use lease::{Action, LeaseFsm, LeaseState, Mapping};
pub use transport::{
    ExchangeError, GatewayStream, NAT_PMP_PORT, RetryPlan, UdpGateway, exchange, release,
};

/// The port-forwarding surface core programs against (Milestone 6).
pub trait PortForwardingService: Send + Sync {
    /// Current lease state.
    fn lease_state(&self) -> Result<LeaseState, PortForwardingError>;
}

/// Errors from the port-forwarding service.
#[derive(Debug, thiserror::Error)]
pub enum PortForwardingError {
    /// The account is not entitled to port forwarding.
    #[error("port forwarding requires a paid plan")]
    NotEntitled,
    /// Moderate NAT is active, which excludes port forwarding.
    #[error("port forwarding is incompatible with moderate NAT")]
    ModerateNatConflict,
    /// The NAT-PMP exchange failed.
    #[error("NAT-PMP failure: {0}")]
    Transport(String),
}
