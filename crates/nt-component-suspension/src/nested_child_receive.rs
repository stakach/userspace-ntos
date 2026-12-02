//! Value-only preflight for a receive after a nested child step.
//!
//! The native adapter still owns the physical parent, restored receipt, Reply and channel.
//! These observations cannot restore a parent or authorize a physical receive themselves.

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NestedChildReceiveFlags {
    pub completed: bool,
    pub callback_suspended: bool,
    pub provider_wait_suspended: bool,
    pub lpc_wait_suspended: bool,
    pub scheduler_yielded: bool,
    pub receive_yielded: bool,
    pub root_ingress_yielded: bool,
    pub service_wait_yielded: bool,
    pub maintenance_yielded: bool,
    pub nested_restore_yielded: bool,
    pub nested_restore_quarantined: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NestedChildReceiveObservation<T, R, D> {
    pub parent: Option<T>,
    pub restored: Option<T>,
    pub expected_outer_route: R,
    pub observed_outer_route: Option<R>,
    pub expected_outer_dispatch: D,
    pub observed_outer_dispatch: Option<D>,
    pub previous_reply: u64,
    pub channel_reply: u64,
    pub current_reply: Option<u64>,
    pub flags: NestedChildReceiveFlags,
}

/// Preserve each independent refusal bit for native diagnosis. A zero result only passes this
/// value preflight; the scheduler and receive owner still revalidate physical state.
pub fn nested_child_receive_refusal_bits<T: Eq, R: Eq, D: Eq>(
    observed: NestedChildReceiveObservation<T, R, D>,
) -> u64 {
    let (parent_shape, parent_ticket) =
        match (observed.parent, observed.restored) {
            (None, None) => (false, false),
            (Some(parent), Some(restored)) => (false, parent != restored),
            _ => (true, false),
        };
    let flags = observed.flags;
    let refused = [
        // Authenticate the retained outer receive against its own live identity. The inner
        // ticket is authenticated only against the exact physical restore receipt above.
        parent_shape, parent_ticket,
        observed.observed_outer_route.as_ref() != Some(&observed.expected_outer_route),
        observed.observed_outer_dispatch.as_ref() != Some(&observed.expected_outer_dispatch),
        observed.previous_reply == 0,
        observed.previous_reply != observed.channel_reply,
        observed.current_reply != Some(observed.previous_reply),
        flags.completed, flags.callback_suspended, flags.provider_wait_suspended,
        flags.lpc_wait_suspended, flags.scheduler_yielded, flags.receive_yielded,
        flags.root_ingress_yielded, flags.service_wait_yielded, flags.maintenance_yielded,
        flags.nested_restore_yielded, flags.nested_restore_quarantined,
    ];
    refused.into_iter().enumerate().fold(0u64, |bits, (bit, refusal)| {
        bits | (u64::from(refusal) << bit)
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedChildReceiveDisposition {
    Receive,
    Defer,
    Refuse(u64),
}

/// The retained receive has one scheduler-service obligation. A busy physical owner does not
/// consume it; once serviced, a retry is receive-only and must not service the IRQ twice.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedChildSchedulerPhase { ServiceOwed, ReceiveOwed }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NestedChildSchedulerTurn {
    Defer(NestedChildSchedulerPhase),
    ServiceScheduler,
    Receive,
    Refuse,
}

pub const fn nested_child_scheduler_turn(
    phase: NestedChildSchedulerPhase,
    another_execution_owner: bool,
    invalid_identity: bool,
) -> NestedChildSchedulerTurn {
    if invalid_identity {
        NestedChildSchedulerTurn::Refuse
    } else if another_execution_owner {
        NestedChildSchedulerTurn::Defer(phase)
    } else {
        match phase {
            NestedChildSchedulerPhase::ServiceOwed => NestedChildSchedulerTurn::ServiceScheduler,
            NestedChildSchedulerPhase::ReceiveOwed => NestedChildSchedulerTurn::Receive,
        }
    }
}

/// A restored inner parent is not permission to receive while another lane still executes.
/// The native adapter must authenticate the current execution owner before using this policy.
pub fn nested_child_receive_disposition(
    refusal_bits: u64,
    another_execution_owner: bool,
) -> NestedChildReceiveDisposition {
    if refusal_bits != 0 {
        NestedChildReceiveDisposition::Refuse(refusal_bits)
    } else if another_execution_owner {
        NestedChildReceiveDisposition::Defer
    } else {
        NestedChildReceiveDisposition::Receive
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Ticket { selector: u64, route: u64, dispatch: u64 }

    fn exact() -> NestedChildReceiveObservation<Ticket, u64, u64> {
        NestedChildReceiveObservation {
            parent: Some(Ticket { selector: 7, route: 11, dispatch: 12 }),
            restored: Some(Ticket { selector: 7, route: 11, dispatch: 12 }),
            expected_outer_route: 21,
            observed_outer_route: Some(21),
            expected_outer_dispatch: 22,
            observed_outer_dispatch: Some(22),
            previous_reply: 13,
            channel_reply: 13,
            current_reply: Some(13),
            flags: NestedChildReceiveFlags::default(),
        }
    }

    #[test]
    fn exact_child_parent_and_outer_receive_have_no_refusal() {
        assert_eq!(nested_child_receive_refusal_bits(exact()), 0);
        assert_eq!(nested_child_receive_refusal_bits(NestedChildReceiveObservation {
            parent: None, restored: None, ..exact()
        }), 0);
    }

    #[test]
    fn stale_receipt_reply_and_conflicting_yield_keep_distinct_refusal_bits() {
        assert_eq!(nested_child_receive_refusal_bits(NestedChildReceiveObservation {
            restored: Some(Ticket { selector: 8, route: 11, dispatch: 12 }), ..exact()
        }), 1 << 1);
        assert_eq!(nested_child_receive_refusal_bits(NestedChildReceiveObservation {
            current_reply: Some(14), ..exact()
        }), 1 << 6);
        assert_eq!(nested_child_receive_refusal_bits(NestedChildReceiveObservation {
            flags: NestedChildReceiveFlags {
                scheduler_yielded: true, ..NestedChildReceiveFlags::default()
            }, ..exact()
        }), 1 << 11);
        assert_eq!(nested_child_receive_refusal_bits(NestedChildReceiveObservation {
            parent: None, ..exact()
        }), 1);
    }

    #[test]
    fn exact_restored_inner_on_another_route_defers_outer_receive_until_owner_clears() {
        // KVM 46951056589: the inner parent and its physical restore receipt match,
        // while the retained outer bochsmp START uses a different route and dispatch.
        let cross_route = NestedChildReceiveObservation {
            parent: Some(Ticket { selector: 7, route: 99, dispatch: 100 }),
            restored: Some(Ticket { selector: 7, route: 99, dispatch: 100 }),
            ..exact()
        };
        let bits = nested_child_receive_refusal_bits(cross_route);
        assert_eq!(bits, 0);
        assert_eq!(nested_child_receive_disposition(bits, true),
            NestedChildReceiveDisposition::Defer);
        assert_eq!(nested_child_receive_disposition(bits, false),
            NestedChildReceiveDisposition::Receive);
        // A stale restore receipt never becomes retryable merely because a lane is busy.
        let stale = nested_child_receive_refusal_bits(NestedChildReceiveObservation {
            restored: Some(Ticket { selector: 8, route: 99, dispatch: 100 }), ..cross_route
        });
        assert!(matches!(nested_child_receive_disposition(stale, true),
            NestedChildReceiveDisposition::Refuse(_)));
    }

    #[test]
    fn stale_outer_route_or_dispatch_refuses_even_with_exact_inner_receipt() {
        let stale_route = nested_child_receive_refusal_bits(NestedChildReceiveObservation {
            observed_outer_route: Some(23), ..exact()
        });
        assert_eq!(stale_route, 1 << 2);
        assert_eq!(nested_child_receive_disposition(stale_route, true),
            NestedChildReceiveDisposition::Refuse(1 << 2));
        let stale_dispatch = nested_child_receive_refusal_bits(NestedChildReceiveObservation {
            observed_outer_dispatch: Some(24), ..exact()
        });
        assert_eq!(stale_dispatch, 1 << 3);
        assert_eq!(nested_child_receive_disposition(stale_dispatch, true),
            NestedChildReceiveDisposition::Refuse(1 << 3));
        assert_eq!(nested_child_receive_refusal_bits(NestedChildReceiveObservation {
            observed_outer_route: None, observed_outer_dispatch: None, ..exact()
        }), (1 << 2) | (1 << 3));
    }

    #[test]
    fn scheduler_child_waits_for_exact_owner_without_replaying_service() {
        use NestedChildSchedulerPhase as Phase;
        use NestedChildSchedulerTurn as Turn;

        // Boot 2 of KVM 46991860899 kept lane 39's START Reply while lane 1 ran.
        // The first Busy is before scheduler work; the second is after that work.
        assert_eq!(nested_child_scheduler_turn(Phase::ServiceOwed, true, false),
            Turn::Defer(Phase::ServiceOwed));
        assert_eq!(nested_child_scheduler_turn(Phase::ServiceOwed, false, false),
            Turn::ServiceScheduler);
        assert_eq!(nested_child_scheduler_turn(Phase::ReceiveOwed, true, false),
            Turn::Defer(Phase::ReceiveOwed));
        assert_eq!(nested_child_scheduler_turn(Phase::ReceiveOwed, false, false),
            Turn::Receive);
        assert_eq!(nested_child_scheduler_turn(Phase::ReceiveOwed, false, true),
            Turn::Refuse);
        assert_eq!(nested_child_scheduler_turn(Phase::ReceiveOwed, true, true),
            Turn::Refuse);
        // The scheduler preflight can pass, but pump bookkeeping can run another lane before
        // the final physical receive admission. That late Busy has the same receive-only phase.
        let phase_after_pump_work = Phase::ReceiveOwed;
        assert_eq!(nested_child_scheduler_turn(phase_after_pump_work, true, false),
            Turn::Defer(Phase::ReceiveOwed));
        assert_eq!(nested_child_scheduler_turn(phase_after_pump_work, false, false),
            Turn::Receive);
    }
}
