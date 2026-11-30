//! Advance a retained IRQ session's Reply after one authenticated exchange.
//!
//! The native caller must authenticate the exchange's physical route, executor, completed
//! protocol and live Reply binding before applying this decision. A service step cannot infer
//! the next Reply merely by observing a different numeric canonical capability.

use crate::HostedIrqLaneIdentity;

pub fn advance_authenticated_irq_session_reply(
    session_lane: HostedIrqLaneIdentity,
    exchange_lane: HostedIrqLaneIdentity,
    saved_reply: u64,
    authenticated_exchange_reply: u64,
    current_reply: Option<u64>,
) -> Option<u64> {
    (session_lane == exchange_lane
        && saved_reply != 0
        && authenticated_exchange_reply != 0
        && current_reply == Some(authenticated_exchange_reply))
    .then_some(authenticated_exchange_reply)
}
