//! One turn of the service loop (issue #382, loop hoist).
//!
//! `service_sec_image()` sets the executive up, runs `turn` until it ends the loop and then
//! reports. A turn is between-event maintenance, admission of one event and the arm for
//! that event's label; every arm ends the turn by replying or parking and receiving the
//! next event into `lp.msg`.

use super::*;
use crate::turn_phase_census::{enter, TurnPhase};

/// One turn. `Continue` asks for the next turn; `Break` ends the service loop, with the
/// reason recorded in `lp.exit`.
pub(super) unsafe fn turn(lp: &mut LoopState<'_>) -> ControlFlow<()> {
    match serve(lp) {
        ControlFlow::Break(Turn::Next) => ControlFlow::Continue(()),
        ControlFlow::Break(Turn::Rescan) => {
            lp.ingress.parked_turns.begin_rescan();
            ControlFlow::Continue(())
        }
        ControlFlow::Break(Turn::Exit) => ControlFlow::Break(()),
    }
}

unsafe fn serve(lp: &mut LoopState<'_>) -> ControlFlow<Turn, core::convert::Infallible> {
    if let Some(blocker) = lp.ingress.pending_page_busy.take() {
        use crate::executive_ingress::PageBusyRetry as Retry;
        use nt_user_host::receive_stop_receipt::{PageBoundaryStop, ReceiveStopReceipt};
        let stop = match crate::executive_ingress::retry_page_busy_boundary(blocker) {
            Retry::PageBusy(current) if current == blocker => {
                return ControlFlow::Break(super::loop_receive::page_busy_turn(
                    &mut lp.ingress, &mut *lp.handler, &mut lp.exit, current));
            }
            Retry::PageBusy(other) => PageBoundaryStop::OtherBlocker {
                child: other.child.admission_sequence(),
                parent: other.parent.sequence(),
            },
            Retry::OuterBoundary(boundary) => {
                let key = boundary.key;
                lp.ingress.receive_boundary = Some(boundary);
                if key == blocker {
                    lp.ingress.receive_page_progress.clear();
                    lp.ingress.receive_page_holder_ingress.clear();
                    return ControlFlow::Break(Turn::Next);
                }
                PageBoundaryStop::OtherBoundary {
                    child: key.child.admission_sequence(),
                    parent: key.parent.sequence(),
                }
            }
            // The parent waits outside the loop or is quarantined: go on without an event.
            Retry::Contained => {
                lp.ingress.receive_page_progress.clear();
                lp.ingress.receive_page_holder_ingress.clear();
                return ControlFlow::Break(Turn::Rescan);
            }
            Retry::Retained(stop) => stop,
        };
        lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
        lp.exit.stop_ssn = 0;
        lp.exit.record_receive_stop(ReceiveStopReceipt::PageBoundary {
            child: blocker.child.admission_sequence(),
            parent: blocker.parent.sequence(),
            stop,
        });
        return ControlFlow::Break(Turn::Exit);
    }
    lp.ingress.served_call = None;
    let turn_started = monotonic_time_100ns();
    enter(TurnPhase::Maintenance);
    // A rescan turn has no event: maintenance ends it with the turn's own receive.
    let rescan = lp.ingress.parked_turns.take_rescan();
    let (ingress, native_ingress_request) = loop_maintenance::maintain(lp, rescan)?;
    if rescan {
        lp.exit.stop = nt_status::NtStatus::DEVICE_BUSY.raw() as u32 as u64;
        lp.exit.stop_ssn = 0;
        lp.exit.record(b"rescan-admission");
        return ControlFlow::Break(Turn::Exit);
    }
    enter(TurnPhase::Admission);
    let ev = loop_admission::admit(lp, ingress, native_ingress_request)?;
    lp.ingress.served_call =
        Some(super::service_quantum::ServedCall::new(&ev.event_runtime, turn_started));
    enter(TurnPhase::Other);
    // A CPU exception (label 3). The DEBUG ntdll emits `int 0x2d` (DebugService/DPRINT),
    // which #GPs with no kernel debugger; emulate it as a no-op by skipping past the
    // `int 0x2d; int3` pair (echo the registers, advance the fault IP by 3, restart).
    if (lp.msg.mi >> 12) == 3 {
        return loop_exceptions::cpu_exception(lp, &ev);
    }
    // DebugException (label 4 = seL4's #DB/#BP bucket). The microkernel payload is
    // m0=FaultIP, m1=ExceptionReason, m2=TriggerAddress, m3=BreakpointNumber. OUR ntdll's
    // `RtlRaiseException` / `RtlRaiseStatus` seams issue int3, so software-break requests also
    // decode WHAT exception the caller is raising: recover winlogon's full GPRs (RCX =
    // PEXCEPTION_RECORD arg, RSP), read the EXCEPTION_RECORD from its demand-faulted memory, and
    // walk the stack for the raise site.
    if (lp.msg.mi >> 12) == 4 {
        return loop_exceptions::debug_exception(lp, &ev);
    }
    if (lp.msg.mi >> 12) == 6 {
        enter(TurnPhase::PageFault);
        return loop_vm_fault::vm_fault(lp, &ev);
    }
    // ntdll_plan Step 6.A — NATIVE seL4-Call transport. OUR ntdll (native-transport smss) does a
    // real seL4 `Call(CT_FAULT)` instead of a Windows-`syscall` UnknownSyscall trap. The request
    // carries MR0=SSN, MR1=caller RSP, and the complete argument vector in MR2 onward. We
    // NORMALIZE it into the fault-frame register slots the `(mi>>12)==2` arm reads, then re-label
    // the message as UnknownSyscall (2) so it flows through that arm's FULL servicing body
    // unchanged (dispatch + out-writes + spawn/park/delay post-actions). The reply is a NORMAL IPC
    // reply (the native caller has NO pending fault): `component_reply_recv!(..,result,..)` fans
    // result→MR0→the caller's r10, which our native stub reads as NTSTATUS.
    let native_call_transport = (lp.msg.mi >> 12) == nt_syscall_abi::NT_NATIVE_SYSCALL_LABEL;
    if native_call_transport {
        loop_native_call::native_call(lp, &ev)?;
    }
    if (lp.msg.mi >> 12) == 2 {
        return loop_syscall::syscall(lp, &ev, native_call_transport);
    }
    // A non-VMFault, non-syscall fault (e.g. #GP) the loop can't service — unrecoverable. Park+log.
    ControlFlow::Break(lp.park_and_log(ev.pi, b"other-fault", lp.msg.m1, lp.msg.m1))
}
