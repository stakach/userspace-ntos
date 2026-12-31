//! How the first thread of a process starts: like every other thread, it runs the loader and then
//! continues from the CONTEXT behind its TEB. Its creator replaces that context
//! (`exec_handler::first_thread_context`); a process nobody creates keeps this one.

use crate::img_spawn::SecImageSpawnError;
use crate::*;
use nt_thread_start::amd64_context::{
    initial_context_trampoline, InitialAmd64Context, InitialContextTrampoline,
};

pub(crate) struct ProcessStart {
    pub(crate) trampoline: InitialContextTrampoline,
    pub(crate) context: InitialAmd64Context,
}

/// Every entry point is resolved in the ntdll the process maps.
pub(crate) fn prepare(
    ntdll: Option<(u64, &nt_pe_loader::PeFile)>,
    image_entry: u64,
    stack_top: u64,
    environment: ClientEnvironment,
) -> Result<ProcessStart, SecImageSpawnError> {
    let (ntdll_base, ntdll) = ntdll.ok_or(SecImageSpawnError::Startup)?;
    let export = |name| {
        let rva = ntdll.export_rva_by_name(name).ok().flatten()?;
        ntdll_base.checked_add(u64::from(rva))
    };
    let entry = |name| export(name).ok_or(SecImageSpawnError::Startup);
    let trampoline = initial_context_trampoline(
        environment.start_context(),
        entry("NtContinue")?,
        Some((entry("LdrInitializeThunk")?, ntdll_base)),
    );
    let context = InitialAmd64Context::constructor(
        nt_thread_start::Amd64ThreadContext {
            rip: entry("RtlUserThreadStart")?,
            rsp: stack_top,
            rcx: image_entry,
            rdx: environment.peb,
        },
        exec_handler::HIGHEST_USER_ADDRESS,
    );
    match (trampoline, context) {
        (Ok(trampoline), Ok(context)) => Ok(ProcessStart { trampoline, context }),
        _ => Err(SecImageSpawnError::Startup),
    }
}
