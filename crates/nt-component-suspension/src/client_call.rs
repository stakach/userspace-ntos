//! Whether a client thread still has a component call that ends without the client.
//!
//! A thread ends only after its call has left the component. A call that waits for something
//! can be cancelled; one that runs, or that only has to get its lane back, ends by itself and
//! still names the thread until then.

use crate::{ComponentSuspensionLanes, SuspensionFrame, SuspensionKind, SuspensionPhase, TerminalPhase};

impl<C, R> SuspensionFrame<C, R> {
    fn ends_by_itself(&self) -> bool {
        match self.phase {
            SuspensionPhase::Resuming { .. }
            | SuspensionPhase::ResumingChildParked { .. }
            | SuspensionPhase::MaintenanceResuming { .. } => true,
            // Nothing drives these any more.
            SuspensionPhase::ResumingChildQuarantined { .. }
            | SuspensionPhase::ResumeRefused { .. } => false,
            SuspensionPhase::Waiting
            | SuspensionPhase::Selected { .. }
            | SuspensionPhase::Cancelled { .. }
            | SuspensionPhase::MaintenanceWaiting { .. }
            | SuspensionPhase::MaintenanceReady { .. }
            | SuspensionPhase::NestedTerminal => !matches!(
                self.key.kind,
                SuspensionKind::ProviderWait | SuspensionKind::LpcRequest
            ),
        }
    }
}

impl<C, R, T> ComponentSuspensionLanes<C, R, T> {
    /// Whether thread `client_tid` has a call that ends by itself. A call whose result could
    /// not be delivered is not one: it stays with its owner for good.
    pub fn client_call_ends_by_itself(&self, client_tid: u64) -> bool {
        self.slots.iter().filter_map(|slot| slot.lane.as_ref()).any(|lane| {
            let is_clients = |frame: &SuspensionFrame<C, R>| {
                frame.owner.hosted_client().is_some_and(|client| client.client_tid == client_tid)
            };
            match &lane.terminal {
                Some(terminal) => {
                    !matches!(terminal.phase, TerminalPhase::Indeterminate { .. })
                        && lane.suspensions.top().is_some_and(is_clients)
                }
                None => lane
                    .suspensions
                    .frames()
                    .iter()
                    .any(|frame| is_clients(frame) && frame.ends_by_itself()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::*;

    type Lanes = ComponentSuspensionLanes<u64, u32, u64>;
    const CLIENT: u64 = 908;
    const OTHER: u64 = 940;
    const REPLY: u64 = 13;

    fn owner() -> SuspensionOwner {
        SuspensionOwner {
            provider_domain: 1,
            provider_generation: 2,
            dispatch_id: 5,
            caller: SuspensionCaller::Hosted(SuspensionHostedClient {
                client_pi: 15,
                client_generation: 34,
                client_tid: CLIENT,
                client_badge: 37,
            }),
        }
    }

    fn running() -> (Lanes, LaneHandle) {
        let mut lanes = Lanes::new(2, 4);
        let lane = lanes
            .allocate(LaneBinding { executor_id: 11, receive_endpoint: 12, reply_object: REPLY })
            .unwrap();
        lanes.begin_dispatch(lane, REPLY).unwrap();
        (lanes, lane)
    }

    fn waiting(key: SuspensionKey) -> (Lanes, LaneHandle) {
        let (mut lanes, lane) = running();
        lanes.admit_running(lane, REPLY, key, 1, owner(), 100).unwrap();
        (lanes, lane)
    }

    #[test]
    fn a_wait_is_cancelled_and_not_waited_for() {
        for key in [SuspensionKey::provider_wait(1), SuspensionKey::lpc_request(1)] {
            let (mut lanes, _) = waiting(key);
            assert!(!lanes.client_call_ends_by_itself(CLIENT));
            lanes.select(key, 0).unwrap();
            assert!(!lanes.client_call_ends_by_itself(CLIENT));
        }
    }

    #[test]
    fn a_service_wait_is_waited_for() {
        let (mut lanes, lane) = running();
        let dispatch = lanes.active_dispatch_identity(lane).unwrap().unwrap();
        lanes.suspend_running(lane, REPLY, 41).unwrap();
        assert!(!lanes.client_call_ends_by_itself(CLIENT));
        let key = SuspensionKey::service_wait(1);
        lanes.admit_service_wait_external_owned(lane, REPLY, dispatch, 41, key, 1, owner(), 100)
            .unwrap();
        assert!(lanes.client_call_ends_by_itself(CLIENT));
        assert!(!lanes.client_call_ends_by_itself(OTHER));
    }

    #[test]
    fn a_resumed_call_is_waited_for_until_its_result_is_delivered() {
        let key = SuspensionKey::provider_wait(1);
        let (mut lanes, lane) = waiting(key);
        lanes.select(key, 0).unwrap();
        lanes.begin_resume(lane, REPLY, key).unwrap();
        assert!(lanes.client_call_ends_by_itself(CLIENT));
        let result = lanes.retain_terminal_running(lane, REPLY, key, owner(), 7).unwrap();
        for stage in [TerminalStage::Output, TerminalStage::Context,
            TerminalStage::Publication, TerminalStage::Reply]
        {
            assert!(lanes.client_call_ends_by_itself(CLIENT));
            assert!(!lanes.client_call_ends_by_itself(OTHER));
            let mut attempt = lanes.begin_terminal_stage(result, REPLY, stage).unwrap();
            assert!(lanes.client_call_ends_by_itself(CLIENT));
            lanes.record_terminal_stage(&mut attempt, REPLY, TerminalStageOutcome::Acknowledged)
                .unwrap();
        }
        assert!(lanes.client_call_ends_by_itself(CLIENT));
        lanes.finish_terminal(result, REPLY, Ok(())).unwrap();
        assert!(!lanes.client_call_ends_by_itself(CLIENT));
    }

    #[test]
    fn a_call_that_nothing_drives_is_not_waited_for() {
        let key = SuspensionKey::provider_wait(1);
        let (mut lanes, lane) = waiting(key);
        lanes.select(key, 0).unwrap();
        lanes.begin_resume(lane, REPLY, key).unwrap();
        lanes.refuse_resume_no_effects(lane, REPLY, key, owner(), 0xC000_000D).unwrap();
        assert!(!lanes.client_call_ends_by_itself(CLIENT));

        let (mut lanes, lane) = waiting(key);
        lanes.select(key, 0).unwrap();
        lanes.begin_resume(lane, REPLY, key).unwrap();
        let result = lanes.retain_terminal_running(lane, REPLY, key, owner(), 7).unwrap();
        let mut attempt = lanes.begin_terminal_stage(result, REPLY, TerminalStage::Output).unwrap();
        lanes.record_terminal_stage(&mut attempt, REPLY, TerminalStageOutcome::Indeterminate(1))
            .unwrap();
        assert!(!lanes.client_call_ends_by_itself(CLIENT));
    }
}
