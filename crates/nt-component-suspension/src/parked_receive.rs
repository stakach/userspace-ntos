//! What root does with each arrival of a parked dispatch's receive (#382 step 2c).
//!
//! While a root turn is parked on a pool member at its provider's receive, root performs that
//! receive itself, so root sees every arrival first. Each arrival kind has exactly one owner:
//! - `PumpOwned`: it belongs to the parked pump's own state (its Call or hosted completion, or
//!   the empty poll its scheduler checkpoint asked for). Root resumes the member with it.
//! - `RootOwned`: it is an executive event (timer, IRQ, or an event-less notification). Root
//!   handles it under its own witness, exactly as the pump did on root before. If the event
//!   must also reach the pump's state, root resumes the member with only that remainder
//!   ([`ExecutiveEventSeen`]); otherwise root receives again.

use crate::badge::{ENDPOINT_BADGE_MAX, IRQ_BADGE, TIMER_BADGE};

/// Every kind of arrival a parked dispatch's receive can return.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkedArrivalKind {
    /// A hosted completion delivered through the shared ingress.
    HostedCompletion,
    /// A Call; the ingress has already retained any Call not for this route in its own row.
    Call,
    /// A nonblocking poll found nothing (badge and message info zero).
    EmptyProbe,
    /// The delay timer's notification.
    Timer,
    /// One or more hosted IRQ lines.
    Irq,
    /// A timer and IRQ lines coalesced into one delivery.
    TimerAndIrq,
    /// A notification that is neither a timer nor an IRQ.
    NonEvent,
}

impl ParkedArrivalKind {
    pub const ALL: [Self; 7] = [
        Self::HostedCompletion,
        Self::Call,
        Self::EmptyProbe,
        Self::Timer,
        Self::Irq,
        Self::TimerAndIrq,
        Self::NonEvent,
    ];

    /// The kind of a notification, from the same predicates the pump's executive-event
    /// handling uses: the timer bit, and IRQ lines under the IRQ marker.
    pub const fn of_notification(badge: u64, info: u64) -> Self {
        if badge == 0 && info == 0 {
            return Self::EmptyProbe;
        }
        let timer = badge & TIMER_BADGE != 0;
        let irq = badge & IRQ_BADGE != 0 && badge & ENDPOINT_BADGE_MAX != 0;
        match (timer, irq) {
            (true, true) => Self::TimerAndIrq,
            (true, false) => Self::Timer,
            (false, true) => Self::Irq,
            (false, false) => Self::NonEvent,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArrivalOwner {
    RootOwned,
    PumpOwned,
}

/// Who handles an arrival kind. Exhaustive by construction: a new kind must choose.
pub const fn arrival_owner(kind: ParkedArrivalKind) -> ArrivalOwner {
    match kind {
        ParkedArrivalKind::HostedCompletion
        | ParkedArrivalKind::Call
        | ParkedArrivalKind::EmptyProbe => ArrivalOwner::PumpOwned,
        ParkedArrivalKind::Timer
        | ParkedArrivalKind::Irq
        | ParkedArrivalKind::TimerAndIrq
        | ParkedArrivalKind::NonEvent => ArrivalOwner::RootOwned,
    }
}

/// What a root-owned executive event leaves for the parked pump's state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExecutiveEventSeen {
    pub timer: bool,
    pub irq: bool,
}

/// The remainder root resumes the member with after handling a root-owned arrival, or `None`
/// when the pump's state needs nothing and root receives again. Pump-owned kinds have no
/// remainder: they are delivered whole.
pub const fn executive_remainder(kind: ParkedArrivalKind) -> Option<ExecutiveEventSeen> {
    const fn seen(timer: bool, irq: bool) -> Option<ExecutiveEventSeen> {
        Some(ExecutiveEventSeen { timer, irq })
    }
    match kind {
        ParkedArrivalKind::HostedCompletion
        | ParkedArrivalKind::Call
        | ParkedArrivalKind::EmptyProbe
        | ParkedArrivalKind::NonEvent => None,
        ParkedArrivalKind::Timer => seen(true, false),
        ParkedArrivalKind::Irq => seen(false, true),
        ParkedArrivalKind::TimerAndIrq => seen(true, true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ArrivalOwner::{PumpOwned, RootOwned};
    use ParkedArrivalKind::*;

    #[test]
    fn every_kind_has_exactly_one_owner() {
        let owners = ParkedArrivalKind::ALL.map(|kind| (kind, arrival_owner(kind)));
        assert_eq!(
            owners,
            [
                (HostedCompletion, PumpOwned),
                (Call, PumpOwned),
                (EmptyProbe, PumpOwned),
                (Timer, RootOwned),
                (Irq, RootOwned),
                (TimerAndIrq, RootOwned),
                (NonEvent, RootOwned),
            ]
        );
    }

    #[test]
    fn only_root_owned_events_leave_a_remainder_and_only_their_own_bits() {
        let seen = |timer, irq| Some(ExecutiveEventSeen { timer, irq });
        for kind in ParkedArrivalKind::ALL {
            let expected = match kind {
                HostedCompletion | Call | EmptyProbe | NonEvent => None,
                Timer => seen(true, false),
                Irq => seen(false, true),
                TimerAndIrq => seen(true, true),
            };
            assert_eq!(executive_remainder(kind), expected, "{kind:?}");
            if arrival_owner(kind) == PumpOwned {
                assert_eq!(
                    executive_remainder(kind),
                    None,
                    "{kind:?} is delivered whole"
                );
            }
        }
    }

    #[test]
    fn notification_kinds_follow_the_pumps_event_predicates() {
        assert_eq!(ParkedArrivalKind::of_notification(0, 0), EmptyProbe);
        assert_eq!(ParkedArrivalKind::of_notification(TIMER_BADGE, 0), Timer);
        assert_eq!(
            ParkedArrivalKind::of_notification(IRQ_BADGE | 0b101, 0),
            Irq
        );
        assert_eq!(
            ParkedArrivalKind::of_notification(TIMER_BADGE | IRQ_BADGE | 1, 0),
            TimerAndIrq
        );
        // A bare IRQ marker names no line; payload bits without the marker are no IRQ.
        assert_eq!(ParkedArrivalKind::of_notification(IRQ_BADGE, 0), NonEvent);
        assert_eq!(ParkedArrivalKind::of_notification(0b11, 0), NonEvent);
        // A zero badge with a message is not the empty poll.
        assert_eq!(ParkedArrivalKind::of_notification(0, 1), NonEvent);
        // The pump treats an all-ones delivery as timer plus IRQ lines; so does root.
        assert_eq!(ParkedArrivalKind::of_notification(u64::MAX, 0), TimerAndIrq);
        assert_eq!(ENDPOINT_BADGE_MAX & IRQ_BADGE, 0);
    }
}
