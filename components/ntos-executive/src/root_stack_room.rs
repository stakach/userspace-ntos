//! The root boot stack's remaining room, checked where root waits in place for a driver (#1192).

use core::sync::atomic::{AtomicU64, Ordering};

use nt_stack_diagnostics::root_stack::RootStack;
use nt_stack_diagnostics::stack_room::StackRoom;

static ROOM: StackRoom = StackRoom::unpublished();
static REFUSED: AtomicU64 = AtomicU64::new(0);

/// Publish the bounds. Without them nothing is limited.
pub(crate) fn publish(ipc_buffer: u64, within_root_stack: u64) {
    match RootStack::from_boot(crate::allocator::executive_image_end(), ipc_buffer) {
        Some(stack) if stack.stack().contains(&within_root_stack) => ROOM.publish(&stack),
        _ => crate::print_str(b"[root-stack-room] FAIL stage=boot-stack-layout\n"),
    }
}

/// Whether work that this wait does not need may be nested on the current stack.
/// Reports the lowest wait of the boot as it falls.
pub(crate) fn admits_nested_work() -> bool {
    let stack_pointer: u64;
    // SAFETY: reads one register.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) stack_pointer,
            options(nostack, nomem, preserves_flags));
    }
    if let Some(left) = ROOM.note(stack_pointer) {
        crate::print_str(b"[root-stack-room] lowest-wait left=");
        crate::print_u64(left);
        crate::print_str(b"\n");
    }
    let admitted = ROOM.admits_nested_work(stack_pointer);
    if !admitted {
        let count = REFUSED.fetch_add(1, Ordering::Relaxed) + 1;
        if count.is_power_of_two() {
            crate::print_str(b"[root-stack-room] nested work left for an outer turn n=");
            crate::print_u64(count);
            crate::print_str(b"\n");
        }
    }
    admitted
}
