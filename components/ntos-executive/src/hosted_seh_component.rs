//! Component-side, nonreturning SEH exchange on the interrupted hosted-driver thread.

use core::{
    mem::{offset_of, MaybeUninit},
    ptr,
};
use nt_unwind::{
    raw_exception::RawExceptionRecord,
    seh_handler_packet::SehHandlerPacket,
    seh_transport::{SehCall, SehCommand},
    Disposition, EXCEPTION_UNWIND,
};

use super::call_on4_raw;

fn exchange(call: SehCall) -> SehCommand {
    let (info, words) = call.encode();
    let (reply_info, m0, m1, m2, m3) =
        unsafe { call_on4_raw(info, words[0], words[1], words[2], words[3]) };
    let Some(command) = SehCommand::parse(reply_info, [m0, m1, m2, m3]) else {
        crate::print_str(b"[seh-exchange] invalid command sent-info=");
        crate::print_hex((info >> 32) as u32);
        crate::print_hex(info as u32);
        for word in words {
            crate::print_str(b" sent-word=");
            crate::print_hex((word >> 32) as u32);
            crate::print_hex(word as u32);
        }
        crate::print_str(b" reply-info=");
        crate::print_hex((reply_info >> 32) as u32);
        crate::print_hex(reply_info as u32);
        for word in [m0, m1, m2, m3] {
            crate::print_str(b" word=");
            crate::print_hex((word >> 32) as u32);
            crate::print_hex(word as u32);
        }
        crate::print_str(b"\n");
        panic!("hosted SEH transport received an unexpected command");
    };
    command
}

fn packet_field(packet_va: u64, offset: usize) -> u64 {
    unsafe { ptr::read_volatile((packet_va + offset as u64) as *const u64) }
}

fn invoke(packet_va: u64, token: u64) -> i32 {
    if packet_field(packet_va, offset_of!(SehHandlerPacket, token)) != token {
        panic!("hosted SEH invoked a different packet token");
    }
    let packet = packet_va as *const SehHandlerPacket;
    let exception_va = packet_va + offset_of!(SehHandlerPacket, exception) as u64;
    let context_va = packet_va + offset_of!(SehHandlerPacket, original_context) as u64;
    let dispatcher_va = packet_va + offset_of!(SehHandlerPacket, dispatcher) as u64;
    let frame =
        unsafe { ptr::read_volatile(ptr::addr_of!((*packet).dispatcher.establisher_frame)) };
    let flags = unsafe { ptr::read_volatile(ptr::addr_of!((*packet).exception.flags)) };
    let wrapper_offset = if flags & EXCEPTION_UNWIND == 0 {
        offset_of!(SehHandlerPacket, search_wrapper)
    } else {
        offset_of!(SehHandlerPacket, unwind_wrapper)
    };
    let wrapper = packet_field(packet_va, wrapper_offset);
    if wrapper == 0 {
        panic!("hosted SEH handler wrapper is unbound");
    }
    let wrapper: unsafe extern "win64" fn(u64, u64, u64, u64) -> i32 =
        unsafe { core::mem::transmute(wrapper as usize) };
    let disposition = unsafe { wrapper(exception_va, frame, context_va, dispatcher_va) };
    if Disposition::try_from_raw(disposition).is_none() {
        panic!("hosted SEH language handler returned an invalid disposition");
    }
    disposition
}

fn restore(packet_va: u64, token: u64, context_va: u64) -> ! {
    if packet_field(packet_va, offset_of!(SehHandlerPacket, token)) != token {
        panic!("hosted SEH restore token does not own this packet");
    }
    let original = packet_va + offset_of!(SehHandlerPacket, original_context) as u64;
    let unwound = packet_va + offset_of!(SehHandlerPacket, unwound_context) as u64;
    if context_va != original && context_va != unwound {
        panic!("hosted SEH restore context is outside the owned packet");
    }
    let resume = packet_field(packet_va, offset_of!(SehHandlerPacket, resume_va));
    if resume == 0 {
        panic!("hosted SEH resume entry is unbound");
    }
    let resume: unsafe extern "win64" fn(u64) -> ! =
        unsafe { core::mem::transmute(resume as usize) };
    unsafe { resume(context_va) }
}

fn command_loop(mut command: SehCommand, packet_va: u64) -> ! {
    let mut prepared = None;
    loop {
        command = match command {
            SehCommand::Prepare { token } => {
                if prepared.is_some() {
                    panic!("hosted SEH prepared a second handler before Invoke");
                }
                prepared = Some(token);
                exchange(SehCall::Prepare { token, packet_va })
            }
            SehCommand::Invoke { token } => {
                if prepared.take() != Some(token) {
                    panic!("hosted SEH Invoke does not match its Prepare");
                }
                let disposition = invoke(packet_va, token);
                exchange(SehCall::HandlerResult {
                    token,
                    packet_va,
                    disposition,
                })
            }
            SehCommand::Restore { token, context_va } => restore(packet_va, token, context_va),
            SehCommand::PageIn { .. } => {
                panic!("hosted SEH was told to wait for a page outside a fault that can wait")
            }
            SehCommand::SecondChance { code, address, .. } => unsafe {
                crate::provider_bugcheck::report(0x1e, [u64::from(code), address, 0, 0])
            },
        };
    }
}

/// Bound per instance into the support PE's initially zero `SehRaiseDispatch` slot. The component
/// never returns to `SehRaiseStatus`: it is either restored through the support PE or contained.
/// `record` is the caller's exception record, null when it raised a bare status.
#[inline(never)]
pub(crate) extern "win64" fn raise_dispatch(
    context_va: u64,
    status: u32,
    record: *const RawExceptionRecord,
) -> ! {
    let mut packet = MaybeUninit::<SehHandlerPacket>::uninit();
    let packet_va = packet.as_mut_ptr() as u64;
    let record_va = if record.is_null() {
        0
    } else {
        snapshot_record(&mut packet, record)
    };
    let command = exchange(SehCall::Raise {
        context_va,
        status,
        record_va,
    });
    command_loop(command, packet_va)
}

/// Copy a native record, which may lie anywhere in the driver, into the packet on this stack,
/// where root can read it under the stack lease.
#[inline(always)]
fn snapshot_record(
    packet: &mut MaybeUninit<SehHandlerPacket>,
    record: *const RawExceptionRecord,
) -> u64 {
    unsafe {
        let copy = ptr::addr_of_mut!((*packet.as_mut_ptr()).exception).cast::<RawExceptionRecord>();
        ptr::copy_nonoverlapping(
            record.cast::<u8>(),
            copy.cast::<u8>(),
            core::mem::size_of::<RawExceptionRecord>(),
        );
        copy as u64
    }
}

/// Bound into the instance's admitted `SehUnwindDispatch` slot. A target unwind restores from
/// this packet even when there is no intervening language handler to prepare one.
#[inline(never)]
pub(crate) extern "win64" fn unwind_dispatch(request_va: u64) -> ! {
    let mut packet = MaybeUninit::<SehHandlerPacket>::uninit();
    let packet_va = packet.as_mut_ptr() as u64;
    let record = unsafe { ptr::read_volatile((request_va + 0x10) as *const u64) }
        as *const RawExceptionRecord;
    if !record.is_null() {
        snapshot_record(&mut packet, record);
    }
    let command = exchange(SehCall::BeginUnwind {
        request_va,
        packet_va,
    });
    command_loop(command, packet_va)
}

/// Entered once by a fault Reply after the executive has retained the original CPU snapshot.
/// The token is not authority on its own: the owning pump also matches the physical route and
/// dispatch before it reads this packet or advances the saved exception walk.
#[inline(never)]
pub(crate) extern "win64" fn fault_dispatch(token: u64) -> ! {
    let can_wait = super::current_lane_can_wait();
    dispatch_fault(token, can_wait.then_some(super::wait_for_client_page as fn()))
}

/// `page_wait` blocks the interrupted thread for a moment. It is `None` when the thread cannot
/// block, and then a fault on a page that is away is an in-page error.
#[inline(always)]
pub(crate) fn dispatch_fault(token: u64, page_wait: Option<fn()>) -> ! {
    let mut packet = MaybeUninit::<SehHandlerPacket>::uninit();
    let packet_va = packet.as_mut_ptr() as u64;
    let can_wait = page_wait.is_some();
    let command = exchange(SehCall::FaultBegin { token, packet_va, can_wait });
    if let (SehCommand::PageIn { token, context_va }, Some(wait)) = (command, page_wait) {
        wait();
        restore(packet_va, token, context_va)
    }
    command_loop(command, packet_va)
}

/// Enter target unwind while the search-handler wrapper frame remains suspended. A status Reply
/// here would return into an `__except` branch that has not executed.
#[inline(never)]
pub(super) fn unwind_request(packet_va: u64, target_frame: u64, target_ip: u64) -> ! {
    let token = packet_field(packet_va, offset_of!(SehHandlerPacket, token));
    if token == 0 {
        panic!("hosted SEH unwind lacks an owned handler token");
    }
    let command = exchange(SehCall::UnwindRequest {
        token,
        target_frame,
        target_ip,
        packet_va,
    });
    command_loop(command, packet_va)
}
