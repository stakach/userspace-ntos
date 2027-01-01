//! A driver's access to the memory of the thread whose request it runs.

use super::hosted_seh_pump::CpuFault;
use super::*;
use crate::service_sec_image::{pagefile_work, SERVICE_DELAY_DRAIN_HANDLER};
use crate::win32k_glue::driver_window;
use nt_user_host::client_alias_window::WindowOwner;
use nt_user_host::process_identity::ProcessGeneration;
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;

struct Client {
    owner: WindowOwner,
    generation: u64,
    caller: Option<ProviderLogicalCaller>,
}

/// The process that the lane works for. `None` for a lane that runs no request of a hosted
/// process, such as an interrupt or a system thread.
unsafe fn client(ch: &PumpChannel) -> Option<Client> {
    let requestor = crate::driver_launch::lane_requestor(ch)?;
    let handler = SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) as *const ExecNtHandler;
    if handler.is_null() {
        return None;
    }
    let handler = &*handler;
    let thread = requestor.original_thread();
    if handler.pm.thread_lifetime(thread.thread_id()) != Some(thread) {
        return None;
    }
    let pi = handler.pi_for_pid(requestor.effective_process())?;
    let process = handler.capture_process_identity(pi)?;
    let ProcessGeneration::Hosted(generation) = process.generation else {
        return None;
    };
    let caller = handler.thread_runtime.get_by_tid(u64::from(thread.thread_id())).and_then(|runtime| {
        handler.capture_provider_logical_caller(runtime.pi, runtime.tid, runtime.badge, runtime.tcb)
    });
    Some(Client { owner: WindowOwner { pi, process, vspace: ch.pml4 }, generation, caller })
}

/// The process whose memory the lane's driver may use, for a lock that outlives the lane.
pub(crate) unsafe fn window_owner(ch: &PumpChannel) -> Option<WindowOwner> {
    client(ch).map(|client| client.owner)
}

/// Addresses at which a driver has mappings of its own, or the executive places them for it.
unsafe fn is_driver_address(ch: &PumpChannel, page: u64) -> bool {
    page >= crate::USER_ADDRESS_LIMIT
        || nt_executive_layout::component::driver_owns(page)
        || pump_addr_in_root_image(page)
        || crate::ps_object_backing::contains_address(page)
        || crate::driver_launch::hosted_published_dma_aperture_contains(ch.pml4, page)
}

/// Before a lane of a driver runs: the driver may still have pages of the caller of an outer
/// request, which this pump interrupted.
pub(super) unsafe fn enter(ch: &PumpChannel) {
    if ch.caps.kind == ReqKind::Irp {
        driver_window::clear(ch.pml4);
    }
}

/// Before a retained lane runs whose channel is known only once it stopped.
pub(super) unsafe fn enter_unknown() {
    driver_window::clear_all();
}

/// After a lane of a driver stopped, finished or parked. Whoever runs next is another caller.
pub(super) unsafe fn leave(ch: &PumpChannel) {
    enter(ch);
}

/// What a driver's fault at `addr` comes to. `None` when the address is not one of a client, and
/// the driver's own memory rules apply.
#[inline(never)]
pub(super) unsafe fn service(ch: &PumpChannel, addr: u64, fsr: u64) -> Option<Result<(), CpuFault>> {
    let page = addr & !0xFFF;
    if fsr & 1 == 0 && crate::driver_launch::locked_pages::mapped_again(ch.pml4, page) {
        return Some(Ok(()));
    }
    if ch.caps.kind == ReqKind::Irp && fsr & 0x11 == 0 {
        // An empty page of the driver's own would stand for win32k's data here (#1541).
        if let Some(shared) = crate::driver_launch::share_win32k_page(ch.pml4, addr) {
            return Some(shared.map_err(|status| {
                trace_refusal(ch, addr, fsr, 0);
                match status {
                    nt_process::STATUS_INSUFFICIENT_RESOURCES => CpuFault::PageFailed(status),
                    _ => CpuFault::Exception,
                }
            }));
        }
    }
    if ch.caps.kind != ReqKind::Irp || fsr & 0x10 != 0 || addr < 0x10000 || is_driver_address(ch, page) {
        return None;
    }
    let write = fsr & 2 != 0;
    let Some(client) = client(ch) else {
        // The fixed low band also has pages the executive maps on demand for the driver itself.
        if nt_executive_layout::component::in_shared_band(page) {
            return None;
        }
        trace_refusal(ch, addr, fsr, 0);
        return Some(Err(CpuFault::Exception));
    };
    let pi = client.owner.pi as u64;
    // A read maps the page as the client's rules allow, so a first write can fault on a page that
    // is present. Any other fault on a present page is an exception.
    if fsr & 1 != 0 && !(write && driver_window::is_mapped(client.owner, page)) {
        return None;
    }
    if let Some(away) = pagefile_work::provider_fault(pi, client.generation, page) {
        return Some(Err(away.map_or_else(CpuFault::PageFailed, |()| CpuFault::PageAway)));
    }
    if !crate::win32k_glue::is_client_page(pi, page) {
        if nt_executive_layout::component::in_shared_band(page) {
            return None;
        }
        trace_refusal(ch, addr, fsr, pi);
        return Some(Err(CpuFault::Exception));
    }
    match driver_window::map(client.owner, page, write) {
        Ok(true) => Some(Ok(())),
        Ok(false) => Some(Err(CpuFault::Exception)),
        Err(status) => Some(
            client_refusal(client.caller, pi, page, write, status)
                .unwrap_or(Err(CpuFault::PageFailed(status))),
        ),
    }
}

/// A driver used an address that is neither its own nor its caller's.
#[cold]
fn trace_refusal(ch: &PumpChannel, addr: u64, fsr: u64, pi: u64) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count > 64 && !count.is_power_of_two() {
        return;
    }
    crate::print_str(b"[driver-client-refused] #");
    crate::print_u64(count);
    crate::print_str(b" pml4=");
    crate::print_hex_u64(ch.pml4);
    crate::print_str(b" pi=");
    crate::print_u64(pi);
    crate::print_str(b" addr=");
    crate::print_hex_u64(addr);
    crate::print_str(b" error=");
    crate::print_hex_u64(fsr);
    crate::print_str(b"\n");
}
