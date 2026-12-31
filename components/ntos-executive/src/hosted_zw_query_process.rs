//! `ZwQueryInformationProcess` for hosted drivers, for the classes they ask for: the basic
//! information of a process, and whether it runs under WOW64.

use super::*;
use hosted_driver_process_identity::{request, QUERY_INFORMATION};
use nt_process::native_handle::NativeHandleCaller;

const PROCESS_BASIC_INFORMATION: u32 = 0;
const PROCESS_WOW64_INFORMATION: u32 = 26;
const LARGEST: usize = 0x30;

/// The argument page: what the driver asks, then what root answers.
#[repr(C)]
#[derive(Clone, Copy)]
struct Query {
    handle: u64,
    class: u32,
    length: u32,
    answer: [u8; LARGEST],
}

const _: () = assert!(core::mem::size_of::<Query>() as u64 <= FSD_ARG_BYTES);

/// The answer's length, which the caller's buffer has to have exactly.
const fn length_of(class: u32) -> Option<u32> {
    match class {
        PROCESS_BASIC_INFORMATION => Some(LARGEST as u32),
        PROCESS_WOW64_INFORMATION => Some(8),
        _ => None,
    }
}

/// `NTSTATUS ZwQueryInformationProcess(HANDLE, PROCESSINFOCLASS, PVOID, ULONG, PULONG)`.
unsafe extern "win64" fn query_information_process(
    handle: u64, class: u32, information: *mut u8, length: u32, return_length: *mut u32,
) -> i32 {
    let Some(needed) = length_of(class) else {
        return nt_process::STATUS_INVALID_INFO_CLASS as i32;
    };
    if length != needed {
        return nt_process::STATUS_INFO_LENGTH_MISMATCH as i32;
    }
    if information.is_null() {
        return STATUS_ACCESS_VIOLATION;
    }
    let (status, answer) = {
        let _guard = component_device_reply_lock();
        let page = hosted_lane_window::component_arg() as *mut Query;
        write_volatile(page, Query { handle, class, length, answer: [0; LARGEST] });
        let (status, _) = request(QUERY_INFORMATION, 0);
        (status, read_volatile(page).answer)
    };
    if status == STATUS_SUCCESS {
        information.copy_from_nonoverlapping(answer.as_ptr(), length as usize);
        if !return_length.is_null() {
            return_length.write_unaligned(length);
        }
    }
    status
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("ZwQueryInformationProcess", query_information_process as *const () as usize as u64);
}

/// Root: the current process of the driver's thread is the one whose request it handles.
pub(super) unsafe fn service(
    channel: &crate::spawn_hosts::PumpChannel, inst: DriverInstance, caller: NativeHandleCaller,
) -> i32 {
    let page = hosted_lane_window::executive_arg(channel.shared_va, inst.exec_arg_va) as *mut Query;
    if page.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut query = read_volatile(page);
    let answered = crate::service_sec_image::with_provider_process_manager(|pm| {
        pm.validate_native_handle_caller(caller)?;
        let process = caller.effective_process();
        match query.class {
            PROCESS_BASIC_INFORMATION => {
                query.answer = pm.query_process_basic(process, query.handle)?.encode();
            }
            PROCESS_WOW64_INFORMATION => {
                let access = nt_process::PROCESS_QUERY_INFORMATION;
                let target = pm.resolve_process_handle(process, query.handle, access)?;
                let pointer = pm.process_wow64_pointer(target)?;
                query.answer[..8].copy_from_slice(&pointer.to_le_bytes());
            }
            _ => return Err(nt_process::STATUS_INVALID_INFO_CLASS),
        }
        Ok(())
    });
    match answered {
        Ok(()) => {
            write_volatile(page, query);
            STATUS_SUCCESS
        }
        Err(status) => status as i32,
    }
}
