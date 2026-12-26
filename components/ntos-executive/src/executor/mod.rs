//! Executors: the threads that run executive code (issue #382, stage 1).
//!
//! This is the first directory of the executive's target layout. `local.rs` holds the
//! executor-local context. The other files are the hoisted service loop: `LoopState`
//! (`loop_state.rs`), one turn (`body.rs`), between-event maintenance, admission, one file
//! per event arm, and the receive and park helpers. Those files are declared from
//! `service_sec_image.rs`, not from here, because the loop still reaches that module's
//! private helpers; they move under this module as those helpers are ported. The pool and the
//! yield/resume glue come with later steps. There is still exactly one executor, the root TCB.
//!
//! Layout rule, enforced in CI by `scripts/check_executive_layout_statics.sh`: the only
//! `static` permitted under the target-layout directories is the executor-local block in
//! `local.rs`. State ported here becomes a field of an owner struct.

mod local;
#[cfg(feature = "executor-passive-worker-probe")]
mod native_probe_resources;
#[cfg(feature = "executor-passive-worker-probe")]
mod native_worker;
#[cfg(feature = "executor-fault-supervisor-probe")]
mod native_supervisor;
#[cfg(feature = "executor-fault-supervisor-probe")]
pub(crate) mod supervisor_thread;
#[cfg(feature = "executor-fault-supervisor-probe")]
mod root_fault_supervisor;

pub(crate) use local::{
    local, publish_root_ipc_buffer, root_scheduling_witness, ParkedTurnPublisher,
    RootSchedulingWitness, ClientContext, MemberSeed, TransientLane, REPLY_MAIN_SLOT,
    RECEIVE_TRACE_DEPTH,
};
#[cfg(feature = "executor-local-fs-probe")]
pub(crate) use local::{install_root, probe_fs_selection, ExecutorLocal};
#[cfg(feature = "executor-passive-worker-probe")]
pub(crate) use native_worker::NativeWorkerProbe;
#[cfg(feature = "executor-fault-supervisor-probe")]
pub(crate) use root_fault_supervisor::RootFaultSupervisor;
#[cfg(feature = "executor-processor-number-route")]
pub(crate) use native_worker::{park_current_processor_number, ProcessorDispatch};
#[cfg(feature = "executor-processor-number-route")]
pub(crate) use native_worker::{
    member_release_epoch, on_turn_member, park_receive, ParkedReceive, ParkedReceiveOutcome,
    PumpTurnError,
    PumpTurnSelector,
};
/// With no driver-turn pool no member is ever released.
#[cfg(not(feature = "executor-processor-number-route"))]
pub(crate) fn member_release_epoch() -> u64 {
    0
}
/// With no driver-turn pool root is the only executor.
#[cfg(not(feature = "executor-processor-number-route"))]
pub(crate) fn on_turn_member() -> bool {
    false
}
