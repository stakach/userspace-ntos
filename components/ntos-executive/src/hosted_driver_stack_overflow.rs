//! What a file system does when its stack is nearly full: go on in a system worker, or call a
//! routine only if the stack still has room for it.

use super::*;

const STATUS_NO_MEMORY: i32 = 0xc000_0017u32 as i32;
const STATUS_INVALID_PARAMETER_3: i32 = 0xc000_00f1u32 as i32;
const CRITICAL_WORK_QUEUE: u32 = 0;
/// `MAXIMUM_EXPANSION_SIZE`: a large kernel stack less half a page.
const MAXIMUM_EXPANSION: u64 = 0x1_2000 - 0x800;

/// A `WORK_QUEUE_ITEM` and what its routine calls.
#[repr(C)]
struct Overflow {
    links: [u64; 2],
    worker: u64,
    parameter: u64,
    routine: u64,
    context: u64,
    event: u64,
}

/// `VOID FsRtlPostStackOverflow(PVOID Context, PKEVENT Event, PFSRTL_STACK_OVERFLOW_ROUTINE)`,
/// and the same for a paging file. False when there is no memory for the request.
pub(super) unsafe fn post(context: u64, event: u64, routine: u64) -> bool {
    let item = pool_alloc(core::mem::size_of::<Overflow>() as u64);
    if item == 0 {
        return false;
    }
    (item as *mut Overflow).write(Overflow {
        links: [0; 2],
        worker: run as *const () as usize as u64,
        parameter: item,
        routine,
        context,
        event,
    });
    s_ex_queue_work_item(item, CRITICAL_WORK_QUEUE);
    true
}

unsafe extern "win64" fn run(item: *mut Overflow) {
    let Overflow { routine, context, event, .. } = item.read();
    s_ex_free_pool(item as u64);
    call_hosted_pe(routine, &[context, event]);
}

/// `NTSTATUS KeExpandKernelStackAndCalloutEx(PEXPAND_STACK_CALLOUT, PVOID Parameter, SIZE_T Size,
/// BOOLEAN Wait, PVOID Context)`. A driver's stack has a fixed size, larger than a large stack of
/// NT, so the routine runs on it or, without enough room, not at all.
unsafe extern "win64" fn call_with_stack(
    routine: u64, parameter: u64, size: u64, _wait: u8, _context: u64,
) -> i32 {
    if size > MAXIMUM_EXPANSION {
        return STATUS_INVALID_PARAMETER_3;
    }
    let used = current_component_stack().expect("a driver runs on one of its stacks");
    if used.start - (used.end - FSD_STACK_BYTES) < size {
        return STATUS_NO_MEMORY;
    }
    call_hosted_pe(routine, &[parameter]);
    STATUS_SUCCESS
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("KeExpandKernelStackAndCalloutEx", call_with_stack as *const () as usize as u64);
}
