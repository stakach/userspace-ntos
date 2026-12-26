//! `IoSetCompletionRoutineEx`: the driver's device object stays referenced until its completion
//! routine has returned, so the driver cannot unload under it.

use super::*;
use nt_kernel_exec::unload_safe_completion::{
    set_completion_routine, InvokeOn, UnloadSafeCompletion,
};

type CompletionRoutine = extern "win64" fn(u64, u64, u64) -> i32;

/// The routine placed in the IRP. The driver may have freed the IRP when its own routine returns.
extern "win64" fn unload_safe_completion(device: u64, irp: u64, context: u64) -> i32 {
    unsafe {
        let completion = read_unaligned(context as *const UnloadSafeCompletion);
        let routine: CompletionRoutine = core::mem::transmute(completion.routine as usize);
        let status = routine(device, irp, completion.context);
        s_obf_dereference_object(completion.device);
        s_ex_free_pool(context);
        status
    }
}

/// `NTSTATUS IoSetCompletionRoutineEx(PDEVICE_OBJECT, PIRP, PIO_COMPLETION_ROUTINE, PVOID,
/// BOOLEAN InvokeOnSuccess, BOOLEAN InvokeOnError, BOOLEAN InvokeOnCancel)`.
extern "win64" fn io_set_completion_routine_ex(
    device: u64,
    irp: u64,
    routine: u64,
    context: u64,
    invoke_on_success: u8,
    invoke_on_error: u8,
    invoke_on_cancel: u8,
) -> i32 {
    unsafe {
        let record = pool_alloc(core::mem::size_of::<UnloadSafeCompletion>() as u64);
        if record == 0 {
            return nt_process::STATUS_INSUFFICIENT_RESOURCES as i32;
        }
        write_unaligned(
            record as *mut UnloadSafeCompletion,
            UnloadSafeCompletion { device, routine, context },
        );
        // The caller is running, so its driver is loaded now. Referencing here rather than when the
        // IRP completes also keeps the reference out of the completing DPC.
        s_obf_reference_object(device);
        set_completion_routine(
            irp,
            unload_safe_completion as *const () as usize as u64,
            record,
            InvokeOn {
                success: invoke_on_success != 0,
                error: invoke_on_error != 0,
                cancel: invoke_on_cancel != 0,
            },
        );
    }
    STATUS_SUCCESS
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind(
        "IoSetCompletionRoutineEx",
        io_set_completion_routine_ex as *const () as usize as u64,
    );
}
