//! The root's current arrival when a pass starts with a selected Receive child pending (#710).
//!
//! The held Receive parent's child runs alone: the pass skips every settlement and admits only
//! that child. Provider work the root runs before sampling that guard can select the child
//! after the turn's event was received, so the event is not always the child. A notification
//! is an executive event: it is latched for the root to serve once the child settles. An
//! unrelated Call returns, unexecuted, to its own ingress row. A no-message rescan pass has no
//! current arrival at all. In each of those cases the root receives again, and the hosted
//! selector delivers the pending child ahead of any native arrival.

use crate::receive_child_pagein::ReceiveChildRootEvent;

/// What the root does with its current arrival while a Receive child is pending and no
/// page-in owns that child.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PendingChildArrival {
    /// The arrival is the selected child: admit it, alone.
    AdmitChild,
    /// A timer or IRQ: latch it as an executive event, then receive again.
    LatchNotification,
    /// Another hosted Call: return it to its row unexecuted, then receive again.
    ReturnUnrelated,
    /// A rescan pass's message was already consumed: receive again.
    ReceiveAgain,
}

/// `rescan`: the pass is a no-message selection pass, so `event` describes a consumed message.
pub const fn pending_child_arrival(
    event: ReceiveChildRootEvent,
    rescan: bool,
) -> PendingChildArrival {
    if rescan {
        return PendingChildArrival::ReceiveAgain;
    }
    match event {
        ReceiveChildRootEvent::SelectedChild => PendingChildArrival::AdmitChild,
        ReceiveChildRootEvent::Notification => PendingChildArrival::LatchNotification,
        ReceiveChildRootEvent::Unrelated => PendingChildArrival::ReturnUnrelated,
    }
}
