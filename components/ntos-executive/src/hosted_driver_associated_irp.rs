//! `IoMakeAssociatedIrp`: a driver splits a request into several of its own. The one that ends
//! last completes the request.

use super::*;
use nt_io_manager::irp_request_flags::IRP_ASSOCIATED_IRP;

const IRP_MDL: u64 = 0x08;
const IRP_FLAGS: u64 = 0x10;
/// `AssociatedIrp`: `MasterIrp` in the part, `IrpCount` in the whole.
const IRP_ASSOCIATED: u64 = 0x18;
const IRP_THREAD: u64 = 0x98;

/// `PIRP IoMakeAssociatedIrp(PIRP, CCHAR StackSize)`.
unsafe extern "win64" fn make(master: u64, stack_size: u8) -> u64 {
    let irp = s_io_allocate_irp(stack_size, 0);
    if irp != 0 {
        write_unaligned((irp + IRP_FLAGS) as *mut u32, IRP_ASSOCIATED_IRP);
        write_unaligned((irp + IRP_ASSOCIATED) as *mut u64, master);
        let thread = read_unaligned((master + IRP_THREAD) as *const u64);
        write_unaligned((irp + IRP_THREAD) as *mut u64, thread);
    }
    irp
}

/// End an IRP that no completion routine kept. False if it is no associated one.
pub(super) unsafe fn finish(irp: u64, boost: u8) -> bool {
    if read_unaligned((irp + IRP_FLAGS) as *const u32) & IRP_ASSOCIATED_IRP == 0 { return false; }
    let master = read_unaligned((irp + IRP_ASSOCIATED) as *const u64);
    let mut mdl = read_unaligned((irp + IRP_MDL) as *const u64);
    while mdl != 0 {
        let next = read_unaligned((mdl + nt_mdl::MDL_OFF_NEXT) as *const u64);
        s_io_free_mdl(mdl);
        mdl = next;
    }
    s_io_free_irp(irp);
    let count = AtomicU32::from_ptr((master + IRP_ASSOCIATED) as *mut u32);
    if count.fetch_sub(1, Ordering::AcqRel) == 1 {
        s_io_complete_request(master, u64::from(boost));
    }
    true
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("IoMakeAssociatedIrp", make as *const () as usize as u64);
}
