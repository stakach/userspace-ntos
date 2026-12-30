//! `NdisMIndicateReceiveNetBufferLists`, as an NDIS 6 driver makes it (#1164).
//!
//! `ndis.sys` works on a copy of the frames that ends with the call, so the driver's own lists
//! are free as soon as the call returns. NDIS gives such lists back through the driver's
//! `MiniportReturnNetBufferLists`; the indicating thread does that here, in its own driver.

use super::*;

const LISTS: usize = 1;
const FLAGS: usize = 4;
/// Beyond what NDIS declares: where root says which routine takes the lists back.
const RETURN_ROUTINE: usize = 5;

/// `NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL` and `NDIS_RETURN_FLAGS_DISPATCH_LEVEL`.
const DISPATCH_LEVEL: u32 = 1;
/// `NDIS_RECEIVE_FLAGS_RESOURCES`: the driver has its lists back when the call returns.
const RESOURCES: u32 = 2;

type ReturnLists = extern "win64" fn(u64, u64, u32);

/// Zero when the driver has no such routine.
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct ReturnRoutine {
    pub target: u64,
    pub context: u64,
}

provider_export_gate!("hosted_driver_receive_gate", "s_hosted_driver_receive_gate_body");

extern "win64" {
    fn hosted_driver_receive_gate();
}

/// The gate a driver's import of `name` goes through, when it is not the ordinary one.
pub(super) fn gate(dll: &str, name: &str) -> Option<u64> {
    (dll.eq_ignore_ascii_case("ndis.sys") && name == "NdisMIndicateReceiveNetBufferLists")
        .then_some(hosted_driver_receive_gate as *const () as usize as u64)
}

#[no_mangle]
extern "win64" fn s_hosted_driver_receive_gate_body(
    provider_export_rva: u64,
    provider_publication_cookie: u64,
    provider_domain_id: u64,
    provider_domain_cookie: u64,
    arg0: u64,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    caller_rsp: u64,
) -> u64 {
    unsafe {
        let mut arguments = capture_hosted_provider_arguments(arg0, arg1, arg2, arg3, caller_rsp);
        let call = |arguments| call_hosted_provider_export(
            provider_export_rva, provider_publication_cookie, provider_domain_id,
            provider_domain_cookie, arguments, caller_rsp,
        );
        let flags = arguments[FLAGS] as u32;
        if flags & RESOURCES != 0 {
            arguments[RETURN_ROUTINE] = 0;
            return call(arguments);
        }
        let mut routine = ReturnRoutine { target: 0, context: 0 };
        arguments[FLAGS] = (flags | RESOURCES).into();
        arguments[RETURN_ROUTINE] = core::ptr::addr_of_mut!(routine) as u64;
        let result = call(arguments);
        let routine = read_volatile(core::ptr::addr_of!(routine));
        if routine.target != 0 {
            let give_back: ReturnLists = core::mem::transmute(routine.target);
            give_back(routine.context, arguments[LISTS], flags & DISPATCH_LEVEL);
        }
        result
    }
}
