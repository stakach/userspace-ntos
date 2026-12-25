//! win32k's access to a page of its client that is guarded or that a driver must read.
//!
//! A guard page raises its exception for the thread that called win32k, once; the guard of that
//! thread's own stack grows the stack instead. The page-in workers read the page as they would for the client's own thread. win32k repeats its
//! instruction until the page is there or the failure is reported.

use nt_user_host::process_identity::ProcessIdentity;
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;
use crate::routed_pagein_source::{self, PageInCoordinator};
use super::*;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_address_space::FaultAccess;

const STATUS_IN_PAGE_ERROR: u32 = 0xC000_0006;

struct Read {
    token: u64,
    pi: usize,
    process: ProcessIdentity,
    page: u64,
    /// Set once the read has failed and until win32k is told.
    failure: Option<u32>,
}

static mut READS: Vec<Read> = Vec::new();
static NEXT_TOKEN: AtomicU64 = AtomicU64::new(1);

unsafe fn as_caller<R>(
    handler: &mut ExecNtHandler,
    caller: ProviderLogicalCaller,
    pi: usize,
    run: impl FnOnce(&mut ExecNtHandler) -> R,
) -> Option<R> {
    with_pagein_caller_target_context(
        handler, caller.pi(), pi, u64::from(caller.thread().thread_id()), caller.badge(),
        0, 0, 0, false, 0, run,
    )
}

/// win32k, called by `caller`, was refused `page`. Ask again as that thread, which grows its stack
/// or takes the guard off a guard page. `Ok` when the page can be used after all.
pub(crate) unsafe fn access(
    caller: Option<ProviderLogicalCaller>,
    client: u64,
    page: u64,
    write: bool,
) -> Result<(), u32> {
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    let (Some(caller), Ok(pi), false) = (caller, usize::try_from(client), handler.is_null()) else {
        return Err(nt_address_space::STATUS_ACCESS_VIOLATION);
    };
    let access = if write { FaultAccess::Write } else { FaultAccess::Read };
    as_caller(&mut *handler, caller, pi, |handler| {
        if crate::hosted_stack_growth::grow_for_call(handler, pi, caller.badge(), page, access)? {
            return Ok(());
        }
        handler.prepare_copy_page(pi, page, access)
    })
    .unwrap_or(Err(nt_address_space::STATUS_ACCESS_VIOLATION))
}

/// win32k, called by `caller`, was refused `page` because a driver must read it first. `Ok` when
/// it is being read and the instruction can be repeated.
pub(crate) unsafe fn fault(
    caller: Option<ProviderLogicalCaller>,
    client: u64,
    page: u64,
    write: bool,
) -> Result<(), u32> {
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *mut ExecNtHandler;
    // Without a client thread there is nobody the driver could read for.
    let (Some(caller), Ok(pi), false) = (caller, usize::try_from(client), handler.is_null()) else {
        return Err(STATUS_IN_PAGE_ERROR);
    };
    let handler = &mut *handler;
    let process = handler.capture_process_identity(pi).ok_or(STATUS_IN_PAGE_ERROR)?;
    let _durable = allocator::enter_durable();
    let reads = &mut *core::ptr::addr_of_mut!(READS);
    reads.retain(|read| {
        read.failure.is_none() || handler.capture_process_identity(read.pi) == Some(read.process)
    });
    if let Some(index) = reads.iter().position(|read| read.process == process && read.pi == pi && read.page == page) {
        let Some(status) = reads[index].failure else { return Ok(()) };
        reads.swap_remove(index);
        return Err(status);
    }
    reads.try_reserve(1).map_err(|_| nt_address_space::STATUS_INSUFFICIENT_RESOURCES)?;
    let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
    let coordinator = PageInCoordinator::Provider { token, caller_pi: caller.pi() };
    let access = if write { FaultAccess::Write } else { FaultAccess::Read };
    // The worker serves the handler's current thread; that is the client's. Its Reply stays with
    // the call win32k is running.
    let submitted = as_caller(handler, caller, pi, |handler| {
        routed_pagein_source::submit(handler, coordinator, pi, page, access, 0)
    })
    .unwrap_or(Err(STATUS_IN_PAGE_ERROR));
    trace(token, pi, page, submitted.as_ref().map_or_else(|status| *status, |_| 0));
    submitted?.ok_or(STATUS_IN_PAGE_ERROR)?;
    (&mut *core::ptr::addr_of_mut!(READS)).push(Read { token, pi, process, page, failure: None });
    Ok(())
}

/// The page is mapped in the client, or `status` says why it is not.
pub(crate) unsafe fn page_completed(token: u64, pi: usize, page: u64, status: u32) -> bool {
    let reads = &mut *core::ptr::addr_of_mut!(READS);
    let known = |read: &Read| {
        read.token == token && read.pi == pi && read.page == page && read.failure.is_none()
    };
    let Some(index) = reads.iter().position(known) else { return false };
    if status == 0 {
        reads.swap_remove(index);
    } else {
        reads[index].failure = Some(status);
    }
    true
}

#[cold]
fn trace(count: u64, pi: usize, page: u64, status: u32) {
    if count > 16 && !count.is_power_of_two() {
        return;
    }
    print_str(b"[w32-view-pagein] #");
    print_u64(count);
    print_str(b" pi=");
    print_u64(pi as u64);
    print_str(b" page=");
    print_hex_u64(page);
    print_str(b" status=");
    print_hex_u64(u64::from(status));
    print_str(b"\n");
}
