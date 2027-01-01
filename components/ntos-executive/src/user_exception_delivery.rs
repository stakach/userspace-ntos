//! First-chance delivery of a user thread's hardware exception (#285), as ReactOS
//! `KiDispatchExceptionToUser` does it: the faulting CONTEXT and EXCEPTION_RECORD go onto the
//! thread's stack and the thread resumes at `ntdll!KiUserExceptionDispatcher`. The dispatcher
//! runs the vectored and frame handlers; a handled exception resumes with `NtContinue`, an
//! unhandled one comes back as `NtRaiseException(FirstChance = FALSE)`, which terminates the
//! process with the exception code.

use crate::*;
use nt_thread_start::amd64_context::LegacyContextRestore;
use nt_thread_start::user_exception::{ExceptionRecord, HardwareFault};

/// Why an exception could not be handed to the thread; the caller keeps its current handling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NotDelivered {
    /// The faulting badge is not an executable thread of `pi`.
    UnknownThread,
    /// The thread's state could not be read.
    ThreadState,
    /// ntdll does not export the dispatcher.
    NoDispatcher,
    /// The frame does not fit the thread's stack, the CONTEXT is not restorable, or writing
    /// the frame to the stack failed. KiDispatchException then terminates the process.
    Unwritable(Unwritable),
    /// The fault Call cannot be restarted, or the kernel refused the restart; it is unchanged.
    Restart,
}

/// The thread whose exception can never reach a handler, and that exception's code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Unwritable {
    pub(crate) tid: u64,
    pub(crate) code: u32,
}

impl NotDelivered {
    pub(crate) fn label(self) -> &'static [u8] {
        match self {
            Self::UnknownThread => b"thread",
            Self::ThreadState => b"state",
            Self::NoDispatcher => b"dispatcher",
            Self::Unwritable(_) => b"unwritable-frame",
            Self::Restart => b"restart",
        }
    }
}

static DELIVERY_TRACE_N: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Whether this delivery is among the first 16, which are traced.
pub(crate) fn trace_delivery() -> bool {
    DELIVERY_TRACE_N.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 16
}

/// The CPU exception a user `vector` raised at `ip` by the thread behind `badge` reports. A
/// #GP decodes the instruction bytes the thread can read there
/// (KiGeneralProtectionFaultUserMode); an x87 or SIMD floating-point fault reads the thread's
/// floating-point status (KiNpxHandler, KiXmmExceptionHandler).
pub(crate) unsafe fn cpu_fault(
    handler: &mut ExecNtHandler,
    pi: usize,
    badge: u64,
    vector: u64,
    ip: u64,
) -> Option<HardwareFault> {
    const GENERAL_PROTECTION: u64 = 13;
    const X87_FLOATING_POINT: u64 = 16;
    const SIMD_FLOATING_POINT: u64 = 19;
    if matches!(vector, X87_FLOATING_POINT | SIMD_FLOATING_POINT) {
        let (_, tcb) = faulting_thread(handler, pi, badge).ok()?;
        let context = crate::thread_context::LegacyThreadContext::read(tcb).ok()?;
        let state = nt_thread_start::user_exception::FloatingPointState::from_fx_save(
            &context.floating_point,
        )?;
        return HardwareFault::floating_point(vector, &state);
    }
    if vector != GENERAL_PROTECTION {
        return HardwareFault::from_vector(vector);
    }
    use nt_thread_start::user_exception::PRIVILEGED_INSTRUCTION_WINDOW;
    let mut bytes = [0u8; PRIVILEGED_INSTRUCTION_WINDOW];
    // The window may run into an unreadable page; the bytes before it still decode.
    let to_page_end = (0x1000 - (ip & 0xfff)) as usize;
    let readable = [PRIVILEGED_INSTRUCTION_WINDOW, to_page_end.min(PRIVILEGED_INSTRUCTION_WINDOW)]
        .into_iter()
        .find(|len| handler.process_memory_read_status(pi, ip, &mut bytes[..*len]).is_ok())
        .unwrap_or(0);
    Some(HardwareFault::general_protection(&bytes[..readable]))
}

/// The executable thread of `pi` behind the faulting `badge`, and its bound TCB.
unsafe fn faulting_thread(
    handler: &ExecNtHandler,
    pi: usize,
    badge: u64,
) -> Result<(crate::hosted_thread_runtime::HostedThreadRuntime, u64), NotDelivered> {
    let runtime = handler
        .thread_runtime
        .executable_by_badge(badge)
        .filter(|runtime| runtime.pi == pi)
        .ok_or(NotDelivered::UnknownThread)?;
    let tcb = handler
        .hosted_thread_tcb(runtime.tid)
        .filter(|tcb| *tcb > 1)
        .ok_or(NotDelivered::UnknownThread)?;
    Ok((runtime, tcb))
}

/// The DBGKM_EXCEPTION record a debugger sees for `fault` at `ip`: the same record the
/// thread's own handlers receive.
pub(crate) fn debug_record(fault: HardwareFault, ip: u64) -> nt_process::dbgk::ExceptionRecord {
    let (record, _) = nt_thread_start::user_exception::classify(fault, ip);
    nt_process::dbgk::ExceptionRecord::new(record.code, record.address)
        .with_parameters(&record.parameters[..record.parameter_count as usize])
}

/// The record that the thread's own handlers get for an exception a debugger declined.
pub(crate) fn user_record(record: &nt_process::dbgk::ExceptionRecord) -> ExceptionRecord {
    ExceptionRecord {
        code: record.exception_code,
        flags: record.exception_flags,
        chained: record.exception_record,
        address: record.exception_address,
        parameter_count: record.number_parameters,
        parameters: record.exception_information,
    }
}

/// The lowest address of the stack the frame goes on. A WOW64 thread has two stacks: its 32-bit
/// code faults on the one its creator allocated, not on the 64-bit one the kernel recorded.
unsafe fn exception_stack_bottom(
    pi: usize,
    runtime: &crate::hosted_thread_runtime::HostedThreadRuntime,
    stack_pointer: u64,
    flags: u64,
) -> Option<u64> {
    if flags & nt_thread_start::amd64_context::CODE32_FLAG == 0 {
        return Some(runtime.user_stack_allocation_base);
    }
    process_vm_region_map(pi)?
        .extent_at(stack_pointer.checked_sub(1)?)
        .map(|extent| extent.allocation_base)
}

/// Deliver `fault` raised at `ip` by the thread behind `badge` in process `pi`.
/// On success the thread has been restarted at the dispatcher and its fault Call retired.
pub(crate) unsafe fn deliver_user_exception(
    handler: &mut ExecNtHandler,
    pi: usize,
    badge: u64,
    fault: HardwareFault,
    ip: u64,
    reply: u64,
    ntdll: (u64, &nt_pe_loader::PeFile<'_>),
) -> Result<u32, NotDelivered> {
    let (record, delivered_ip) = nt_thread_start::user_exception::classify(fault, ip);
    deliver_user_record(handler, pi, badge, &record, Some(delivered_ip), reply, ntdll)
}

/// Deliver the exception `record` to the thread behind `badge`, whose Call or fault waits under
/// `reply`. Its CONTEXT is the thread's present state, with `ip` if that is given.
pub(crate) unsafe fn deliver_user_record(
    handler: &mut ExecNtHandler,
    pi: usize,
    badge: u64,
    record: &ExceptionRecord,
    ip: Option<u64>,
    reply: u64,
    ntdll: (u64, &nt_pe_loader::PeFile<'_>),
) -> Result<u32, NotDelivered> {
    let (tcb, install) = prepare_dispatch(handler, pi, badge, record, ip, reply, ntdll)?;
    match crate::spawn_hosts::shared_ingress::owner::runtime::restart_hosted(reply, tcb, &install) {
        Ok(Ok(())) => Ok(record.code),
        Ok(Err(_)) => Err(NotDelivered::Restart),
        Err(_) => panic!("uncertain exception-dispatch restart retains its hosted Call owner"),
    }
}

/// Write the exception frame to the thread's stack. Returns the thread's TCB and the state that
/// enters the dispatcher.
pub(crate) unsafe fn prepare_dispatch(
    handler: &mut ExecNtHandler,
    pi: usize,
    badge: u64,
    record: &ExceptionRecord,
    ip: Option<u64>,
    reply: u64,
    ntdll: (u64, &nt_pe_loader::PeFile<'_>),
) -> Result<(u64, LegacyContextRestore), NotDelivered> {
    let (runtime, tcb) = faulting_thread(handler, pi, badge)?;
    let snapshot =
        crate::thread_context::LegacyThreadContext::read(tcb).map_err(|_| NotDelivered::ThreadState)?;
    // The fault saved the thread's full user state; only the reported RIP can differ.
    let mut live = snapshot.registers;
    live[0] = ip.unwrap_or(live[0]);
    let stack_bottom = exception_stack_bottom(pi, &runtime, live[1], live[2])
        .ok_or(NotDelivered::Unwritable(Unwritable { tid: runtime.tid, code: record.code }))?;
    let (ntdll_base, ntdll_pe) = ntdll;
    let dispatcher = ntdll_pe
        .export_rva_by_name("KiUserExceptionDispatcher")
        .ok()
        .flatten()
        .map(|rva| ntdll_base + u64::from(rva))
        .ok_or(NotDelivered::NoDispatcher)?;
    let prepared = nt_thread_start::amd64_context::prepare_user_exception(
        &live,
        &snapshot.floating_point,
        &snapshot.debug,
        record,
        dispatcher,
        stack_bottom,
        crate::exec_handler::HIGHEST_USER_ADDRESS,
    )
    .map_err(|_| NotDelivered::Unwritable(Unwritable { tid: runtime.tid, code: record.code }))?;
    if !crate::spawn_hosts::shared_ingress::owner::runtime::can_restart_hosted(reply, tcb) {
        return Err(NotDelivered::Restart);
    }
    handler
        .process_memory_write_status(pi, prepared.frame_va, &prepared.frame)
        .map_err(|_| NotDelivered::Unwritable(Unwritable { tid: runtime.tid, code: record.code }))?;
    Ok((tcb, prepared.install))
}
