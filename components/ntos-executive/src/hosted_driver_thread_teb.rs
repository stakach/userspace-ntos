//! `PsGetCurrentThreadTeb` for hosted drivers (#1141).
//!
//! A driver has its own address space: the client's TEB address is another mapping there, or
//! none. The root copies the calling thread's TEB out, and the driver gets a copy that belongs
//! to its lane. Each call refreshes it, and it stays readable for as long as the lane runs.
//! What a driver writes to it does not reach the client.

use super::*;
use nt_ntdll_layout::Teb;

pub(super) const LABEL: u64 = 0x7F6;
const TEB_BYTES: u64 = core::mem::size_of::<Teb>() as u64;
/// The lane's copy, in the last word of its private KPCR page.
const KPCR_TEB_COPY: u64 = 0xff8;
const _: () = assert!(TEB_BYTES <= FSD_ARG_BYTES);

/// `PTEB PsGetCurrentThreadTeb()`. NULL for a thread without a TEB, as on NT.
pub(super) extern "win64" fn ps_get_current_thread_teb() -> u64 {
    if current_ps_value(5) == 0 {
        return 0;
    }
    unsafe {
        let Some(kpcr) = current_hosted_kpcr() else {
            crate::provider_bugcheck::report(0xc4, [LABEL, 1, 0, 0]);
        };
        let slot = (kpcr + KPCR_TEB_COPY) as *mut u64;
        let mut copy = read_volatile(slot);
        if copy == 0 {
            copy = pool_alloc(TEB_BYTES);
            if copy == 0 {
                return 0;
            }
            write_volatile(slot, copy);
        }
        let page = hosted_provider_export_lane::current_component_arg()
            .or_else(hosted_class_irp_lane::current_component_arg)
            .unwrap_or(FSD_ARG_VADDR);
        let _reply_guard = component_device_reply_lock();
        let (words, status, length, _, _) = call_on4_raw((LABEL << 12) | 1, TEB_BYTES, 0, 0, 0);
        if words != 2 || status as u32 as i32 != STATUS_SUCCESS || length != TEB_BYTES {
            crate::provider_bugcheck::report(0xc4, [LABEL, 2, status, length]);
        }
        core::ptr::copy_nonoverlapping(page as *const u8, copy as *mut u8, TEB_BYTES as usize);
        copy
    }
}

// ---- Root side ----

/// Leave the calling thread's TEB on the lane's argument page and return its length.
pub(crate) unsafe fn service(
    channel: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    length: u64,
) -> (i32, u64) {
    let answer = (|| {
        let (_, provider) =
            instance_for_pump_channel(channel, reply_cap).ok_or(STATUS_INVALID_HANDLE)?;
        hosted_driver_pump_caller_tcb(channel, reply_cap, badge).ok_or(STATUS_INVALID_HANDLE)?;
        let page = hosted_provider_export_lane::executive_arg_for_shared(channel.shared_va)
            .or_else(|| hosted_class_irp_lane::executive_arg_for_shared(channel.shared_va))
            .unwrap_or(provider.exec_arg_va);
        if page == 0 || length != TEB_BYTES {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let caller = crate::provider_registry_caller::resolve(channel).map_err(|s| s as i32)?;
        let thread = caller.original_thread();
        let handler = crate::service_sec_image::registry_live_handler().map_err(|s| s as i32)?;
        let teb = handler
            .pm
            .thread(thread.thread_id())
            .map(|thread| thread.teb_base)
            .filter(|teb| *teb != 0)
            .ok_or(STATUS_INVALID_HANDLE)?;
        let pi = handler.pi_for_pid(thread.process_id()).ok_or(STATUS_INVALID_HANDLE)?;
        let output = core::slice::from_raw_parts_mut(page as *mut u8, TEB_BYTES as usize);
        handler.process_memory_inspect_status(pi, teb, output).map_err(|s| s as i32)?;
        Ok(TEB_BYTES)
    })();
    match answer {
        Ok(length) => (STATUS_SUCCESS, length),
        Err(status) => (status, 0),
    }
}
