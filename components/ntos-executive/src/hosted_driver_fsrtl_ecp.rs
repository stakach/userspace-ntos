//! Extra create parameters for file system drivers and filters (`FsRtl*ExtraCreateParameter*`).
//!
//! Everything here is in the driver's own memory. A parameter list travels with a create IRP
//! only inside that driver's domain; a forward to another driver does not carry it.

use super::*;
use nt_fsrtl::ecp::{self, EcpList, Guid};
use nt_kernel_exec::general_lookaside as lookaside_layout;

/// `Tail.Overlay.IrpExtension`, which no driver reads itself.
const IRP_EXTENSION: u64 = 0xC8;

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    let exports: [(&'static str, u64); 17] = [
        ("FsRtlAllocateExtraCreateParameterList", allocate_list as *const () as u64),
        ("FsRtlFreeExtraCreateParameterList", free_list as *const () as u64),
        ("FsRtlAllocateExtraCreateParameter", allocate as *const () as u64),
        ("FsRtlFreeExtraCreateParameter", free as *const () as u64),
        ("FsRtlInitExtraCreateParameterLookasideList", initialize_lookaside as *const () as u64),
        ("FsRtlDeleteExtraCreateParameterLookasideList", delete_lookaside as *const () as u64),
        ("FsRtlAllocateExtraCreateParameterFromLookasideList",
            allocate_from_lookaside as *const () as u64),
        ("FsRtlInsertExtraCreateParameter", insert as *const () as u64),
        ("FsRtlFindExtraCreateParameter", find as *const () as u64),
        ("FsRtlRemoveExtraCreateParameter", remove as *const () as u64),
        ("FsRtlGetNextExtraCreateParameter", next as *const () as u64),
        ("FsRtlGetEcpListFromIrp", list_from_irp as *const () as u64),
        ("FsRtlSetEcpListIntoIrp", list_into_irp as *const () as u64),
        ("FsRtlAcknowledgeEcp", acknowledge as *const () as u64),
        ("FsRtlPrepareToReuseEcp", prepare_to_reuse as *const () as u64),
        ("FsRtlIsEcpAcknowledged", is_acknowledged as *const () as u64),
        ("FsRtlIsEcpFromUserMode", is_from_user_mode as *const () as u64),
    ];
    for (name, address) in exports {
        reg.bind(name, address);
    }
}

unsafe fn store<T>(target: *mut T, value: T) {
    if !target.is_null() {
        target.write_unaligned(value);
    }
}

unsafe extern "win64" fn allocate_list(_flags: u32, out: *mut u64) -> i32 {
    if out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    store(out, 0);
    let list = pool_alloc(ecp::LIST_BYTES as u64);
    if list == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    ecp::initialize_list(list as *mut EcpList);
    store(out, list);
    STATUS_SUCCESS
}

/// Every parameter still in the list is freed with it.
unsafe extern "win64" fn free_list(list: *mut EcpList) {
    while let Some(context) = ecp::detach_first(list) {
        free(context);
    }
    if ecp::retire_list(list) {
        s_ex_free_pool(list as u64);
    }
}

unsafe extern "win64" fn allocate(
    kind: *const Guid,
    context_size: u32,
    _flags: u32,
    cleanup: u64,
    _pool_tag: u32,
    out: *mut *mut u8,
) -> i32 {
    allocate_with(kind, context_size, cleanup, 0, out, |bytes| pool_alloc(u64::from(bytes)))
}

unsafe fn allocate_with(
    kind: *const Guid,
    context_size: u32,
    cleanup: u64,
    lookaside: u64,
    out: *mut *mut u8,
    allocate: impl FnOnce(u32) -> u64,
) -> i32 {
    if kind.is_null() || out.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    store(out, core::ptr::null_mut());
    let Some(bytes) = ecp::block_bytes(context_size) else { return STATUS_INVALID_PARAMETER; };
    let block = allocate(bytes);
    if block == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    store(out, ecp::initialize(
        block as *mut u8, kind.read_unaligned(), context_size, cleanup, lookaside,
    ));
    STATUS_SUCCESS
}

/// A parameter that is still in a list is not freed: the list would keep a dead entry.
unsafe extern "win64" fn free(context: *mut u8) {
    let Some(released) = ecp::release(context) else { return; };
    if released.cleanup != 0 {
        call_hosted_pe(released.cleanup, &[
            released.context as u64, &raw const released.kind as u64,
        ]);
    }
    if released.lookaside == 0 {
        s_ex_free_pool(released.block as u64);
    } else {
        let free = lookaside_word(released.lookaside, lookaside_layout::FREE);
        call_hosted_pe(free, &[released.block as u64]);
    }
}

unsafe fn lookaside_word(lookaside: u64, offset: usize) -> u64 {
    read_unaligned((lookaside + offset as u64) as *const u64)
}

unsafe fn lookaside_dword(lookaside: u64, offset: usize) -> u32 {
    read_unaligned((lookaside + offset as u64) as *const u32)
}

/// `size` is that of the context; the entries also hold the header in front of it.
unsafe extern "win64" fn initialize_lookaside(lookaside: u64, flags: u32, size: u64, tag: u32) {
    const NONPAGED: u32 = 2; // FSRTL_ECP_LOOKASIDE_FLAG_NONPAGED_POOL
    let entry = size + ecp::HEADER_BYTES as u64;
    if flags & NONPAGED != 0 {
        s_ex_initialize_npaged_lookaside_list(lookaside, 0, 0, 0, entry, u64::from(tag), 0);
    } else {
        s_ex_initialize_paged_lookaside_list(lookaside, 0, 0, 0, entry, u64::from(tag), 0);
    }
}

unsafe extern "win64" fn delete_lookaside(lookaside: u64, _flags: u32) {
    s_ex_delete_npaged_lookaside_list(lookaside);
}

/// The list's own allocate routine gives the block, and its free routine takes it back.
unsafe extern "win64" fn allocate_from_lookaside(
    kind: *const Guid,
    context_size: u32,
    _flags: u32,
    cleanup: u64,
    lookaside: u64,
    out: *mut *mut u8,
) -> i32 {
    if lookaside == 0
        || ecp::block_bytes(context_size)
            .is_none_or(|bytes| bytes > lookaside_dword(lookaside, lookaside_layout::SIZE))
    {
        return STATUS_INVALID_PARAMETER;
    }
    allocate_with(kind, context_size, cleanup, lookaside, out, |_| {
        call_hosted_pe(lookaside_word(lookaside, lookaside_layout::ALLOCATE), &[
            u64::from(lookaside_dword(lookaside, lookaside_layout::TYPE)),
            u64::from(lookaside_dword(lookaside, lookaside_layout::SIZE)),
            u64::from(lookaside_dword(lookaside, lookaside_layout::TAG)),
        ])
    })
}

unsafe extern "win64" fn insert(list: *mut EcpList, context: *mut u8) -> i32 {
    ecp::insert(list, context).err().unwrap_or(STATUS_SUCCESS)
}

unsafe fn give(found: Result<(*mut u8, u32), i32>, context: *mut *mut u8, size: *mut u32) -> i32 {
    let (found, bytes, status) = match found {
        Ok((found, bytes)) => (found, bytes, STATUS_SUCCESS),
        Err(status) => (core::ptr::null_mut(), 0, status),
    };
    store(context, found);
    store(size, bytes);
    status
}

unsafe extern "win64" fn find(
    list: *const EcpList,
    kind: *const Guid,
    context: *mut *mut u8,
    size: *mut u32,
) -> i32 {
    if kind.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    give(ecp::find(list, &kind.read_unaligned()), context, size)
}

unsafe extern "win64" fn remove(
    list: *mut EcpList,
    kind: *const Guid,
    context: *mut *mut u8,
    size: *mut u32,
) -> i32 {
    // Without `context` nobody would own the parameter afterwards.
    if kind.is_null() || context.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    give(ecp::remove(list, &kind.read_unaligned()), context, size)
}

unsafe extern "win64" fn next(
    list: *const EcpList,
    current: *mut u8,
    kind: *mut Guid,
    context: *mut *mut u8,
    size: *mut u32,
) -> i32 {
    let found = ecp::next(list, current);
    if let Ok((_, _, found_kind)) = found {
        store(kind, found_kind);
    }
    give(found.map(|(context, size, _)| (context, size)), context, size)
}

unsafe fn is_create(irp: u64) -> bool {
    let stack = irp_current_stack_location(irp);
    stack != 0 && read_unaligned(stack as *const u8) == major::IRP_MJ_CREATE
}

unsafe extern "win64" fn list_from_irp(irp: u64, out: *mut u64) -> i32 {
    if out.is_null() || !is_create(irp) {
        return STATUS_INVALID_PARAMETER;
    }
    store(out, read_unaligned((irp + IRP_EXTENSION) as *const u64));
    STATUS_SUCCESS
}

/// An IRP takes one list.
unsafe extern "win64" fn list_into_irp(irp: u64, list: *mut EcpList) -> i32 {
    let slot = (irp + IRP_EXTENSION) as *mut u64;
    if !is_create(irp) || !ecp::is_list(list) || read_unaligned(slot) != 0 {
        return STATUS_INVALID_PARAMETER;
    }
    write_unaligned(slot, list as u64);
    STATUS_SUCCESS
}

unsafe extern "win64" fn acknowledge(context: *mut u8) {
    ecp::acknowledge(context);
}

unsafe extern "win64" fn prepare_to_reuse(context: *mut u8) {
    ecp::prepare_to_reuse(context);
}

unsafe extern "win64" fn is_acknowledged(context: *mut u8) -> u8 {
    u8::from(ecp::is_acknowledged(context))
}

unsafe extern "win64" fn is_from_user_mode(context: *mut u8) -> u8 {
    u8::from(ecp::is_from_user_mode(context))
}
