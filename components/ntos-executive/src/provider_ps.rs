//! Ps provider requests use one canonical manager before and after live-handler transfer.

use super::*;
use nt_process::native_handle::{NativeHandleCaller, PsHandleType};
use nt_types::AccessMode;

/// What `ObReferenceObjectByHandle` asks of a Process or Thread handle, in one message word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HandleReference {
    /// `None` accepts either type.
    pub expected: Option<PsHandleType>,
    pub mode: AccessMode,
    pub desired_access: u32,
}

impl HandleReference {
    pub(crate) fn encode(self) -> u64 {
        let expected = match self.expected {
            None => 0,
            Some(PsHandleType::Process) => 1,
            Some(PsHandleType::Thread) => 2,
        };
        let user = u64::from(self.mode == AccessMode::UserMode);
        u64::from(self.desired_access) | expected << 32 | user << 34
    }

    fn decode(word: u64) -> Option<Self> {
        let expected = match (word >> 32) & 3 {
            0 => None,
            1 => Some(PsHandleType::Process),
            2 => Some(PsHandleType::Thread),
            _ => return None,
        };
        let mode = match word >> 34 {
            0 => AccessMode::KernelMode,
            1 => AccessMode::UserMode,
            _ => return None,
        };
        Some(Self { expected, mode, desired_access: word as u32 })
    }
}

/// Reference the Process or Thread a handle of `caller` names. Replies with the body, the granted
/// access and the handle's attributes; the provider releases the pointer it was given.
pub(crate) fn reference_handle(
    pm: &mut nt_process::ProcessManager,
    caller: NativeHandleCaller,
    handle: u64,
    request: u64,
    mut project: impl FnMut(&nt_process::ProcessManager, u64) -> Result<(), u32>,
) -> Result<(u64, u64, u64), u32> {
    let request = HandleReference::decode(request).ok_or(nt_process::STATUS_INVALID_PARAMETER)?;
    let reference = pm.reference_native_ps_handle(
        caller.restricted_to(request.mode),
        handle,
        request.expected,
        request.desired_access,
    )?;
    let information = reference.information();
    let (body, _) = project_reference(pm, reference.into_body()?, 0, &mut project)?;
    let granted = information.granted_access.unwrap_or(u32::MAX);
    Ok((body, u64::from(granted), u64::from(information.attributes)))
}

/// The enclosing pump authenticates the caller before entering this request decoder. No borrowed
/// manager state crosses provider IPC; yielding below only yields the executive's physical TCB.
pub(crate) fn dispatch(
    pm: &mut nt_process::ProcessManager,
    op: u64,
    object: u64,
    value: u64,
    mut materialize_job: impl FnMut(
        &mut nt_process::ProcessManager,
        nt_process::job::JobId,
    ) -> Result<u64, u32>,
    mut project: impl FnMut(&nt_process::ProcessManager, u64) -> Result<(), u32>,
) -> (i32, u64, u64, u64) {
    use win32k_subsystem::*;
    const INVALID_HANDLE: u32 = 0xc000_0008;
    const INVALID_PARAMETER: u32 = 0xc000_000d;
    let result = match op {
        W32_PS_OP_QUERY_PROCESS => pm
            .kernel_process_state(object)
            .map(|state| {
                (
                    u64::from(state.exit_status),
                    u64::from(state.session_id),
                    u64::from(state.exit_process_called),
                )
            })
            .ok_or(INVALID_HANDLE),
        W32_PS_OP_QUERY_THREAD => pm
            .kernel_thread_state(object)
            .map(|state| {
                let flags = u64::from(state.terminating) | (u64::from(state.system_thread) << 1);
                (
                    u64::from(state.exit_status),
                    u64::from(state.freeze_count),
                    flags | (u64::from(state.priority as u32) << 32),
                )
            })
            .ok_or(INVALID_HANDLE),
        W32_PS_OP_QUERY_OBJECT_KIND => {
            let kind = if pm.pid_for_kernel_process_object(object).is_some() {
                1
            } else if pm.tid_for_kernel_thread_object(object).is_some() {
                2
            } else {
                0
            };
            Ok((kind, 0, 0))
        }
        W32_PS_OP_QUERY_WOW64_PROCESS if value == 0 => pm
            .wow64_pointer_for_kernel_process_object(object)
            .map(|pointer| (pointer, 0, 0)),
        W32_PS_OP_QUERY_MITIGATION_FLAGS => u32::try_from(value)
            .map_err(|_| INVALID_PARAMETER)
            .and_then(|selector| {
                pm.process_mitigation_policy_flags_by_kernel_object(object, selector)
            })
            .map(|flags| (u64::from(flags), 0, 0)),
        W32_PS_OP_QUERY_PROCESS_PEB if value == 0 => pm
            .peb_for_kernel_process_object(object)
            .map(|peb| (peb, 0, 0)),
        W32_PS_OP_QUERY_PROCESS_PEB32 if value == 0 => pm
            .peb32_for_kernel_process_object(object)
            .map(|peb32| (peb32, 0, 0)),
        W32_PS_OP_QUERY_PROCESS_SEQUENCE if value == 0 => pm
            .process_sequence_for_kernel_process_object(object)
            .map(|sequence| (sequence, 0, 0)),
        W32_PS_OP_QUERY_PROCESS_PRIORITY_CLASS if value == 0 => pm
            .priority_class_for_kernel_process_object(object)
            .map(|priority_class| (u64::from(priority_class), 0, 0)),
        W32_PS_OP_QUERY_PROCESS_SESSION_ID_EX if value == 0 => pm
            .kernel_process_session_id_ex(object)
            .map(|session_id| (u64::from(session_id), 0, 0))
            .ok_or(INVALID_HANDLE),
        W32_PS_OP_SET_PROCESS_PRIORITY_CLASS => u8::try_from(value)
            .map_err(|_| INVALID_PARAMETER)
            .and_then(|priority_class| {
                pm.set_priority_class_for_kernel_process_object(object, priority_class)
            })
            .map(|()| (0, 0, 0)),
        W32_PS_OP_LOOKUP_PROCESS => nt_process::ProcessId::try_from(object)
            .map_err(|_| INVALID_PARAMETER)
            .and_then(|pid| pm.lookup_kernel_process_by_id(pid))
            .and_then(|(body, references)| project_reference(pm, body, references, &mut project))
            .map(|(body, references)| (body, u64::from(references), 0)),
        W32_PS_OP_LOOKUP_THREAD => nt_process::ThreadId::try_from(object)
            .map_err(|_| INVALID_PARAMETER)
            .and_then(|tid| pm.lookup_kernel_thread_by_id(tid))
            .and_then(|(body, references)| project_reference(pm, body, references, &mut project))
            .map(|(body, references)| (body, u64::from(references), 0)),
        W32_PS_OP_RETAIN_POINTER => pm
            .retain_kernel_object_pointer(object)
            .and_then(|references| project_reference(pm, object, references, &mut project))
            .map(|(_, references)| references)
            .map(|references| (u64::from(references), 0, 0)),
        W32_PS_OP_RELEASE_POINTER => pm
            .release_kernel_object_pointer(object)
            .map(|references| (u64::from(references), 0, 0)),
        W32_PS_OP_YIELD_EXECUTION => pm
            .tid_for_kernel_thread_object(object)
            .ok_or(INVALID_HANDLE)
            .and_then(|tid| {
                if !pm.has_yield_candidate(tid) {
                    return Err(0x4000_0024);
                }
                crate::yield_now();
                Ok((0, 0, 0))
            }),
        W32_PS_OP_QUERY_PROCESS_JOB if value == 0 => pm
            .pid_for_kernel_process_object(object)
            .ok_or(INVALID_HANDLE)
            .and_then(|pid| match pm.process_job(pid) {
                Some(job) => materialize_job(pm, job).map(|body| (body, 0, 0)),
                None => Ok((0, 0, 0)),
            }),
        W32_PS_OP_QUERY_JOB_UI_RESTRICTIONS if value == 0 => pm
            .job_for_kernel_object(object)
            .ok_or(INVALID_HANDLE)
            .and_then(|job| pm.job_ui_restrictions(job))
            .map(|restrictions| (u64::from(restrictions), 0, 0)),
        _ => Err(INVALID_PARAMETER),
    };
    match result {
        Ok((out1, out2, out3)) => (0, out1, out2, out3),
        Err(status) => (status as i32, 0, 0, 0),
    }
}

/// The acquired reference pins the canonical body while its exact provider alias is admitted.
/// A rejected unpublished pointer releases only that reference; backing owns all mapping effects.
fn project_reference(
    pm: &mut nt_process::ProcessManager,
    body: u64,
    references: u32,
    project: &mut impl FnMut(&nt_process::ProcessManager, u64) -> Result<(), u32>,
) -> Result<(u64, u32), u32> {
    if let Err(status) = project(pm, body) {
        pm.release_kernel_object_pointer(body)
            .expect("unpublished Ps lookup retains its exact acquired reference");
        return Err(status);
    }
    Ok((body, references))
}
