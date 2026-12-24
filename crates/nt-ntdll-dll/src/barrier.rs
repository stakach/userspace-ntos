//! Synchronization barrier exports over the process-local address waits.

use nt_ntdll::rtl::barrier::{self, Barrier};

use crate::wait_address::Waits;

/// `RtlInitBarrier(Barrier, TotalThreads, SpinCount) -> NTSTATUS`.
///
/// # Safety
/// `barrier` is null or writable `RTL_BARRIER` storage.
#[export_name = "RtlInitBarrier"]
pub unsafe extern "system" fn rtl_init_barrier(
    barrier: *mut Barrier,
    threads: i32,
    spin_count: i32,
) -> u32 {
    // SAFETY: caller contract.
    unsafe { barrier::init(barrier, threads, spin_count) }
}

/// `RtlBarrier(Barrier, Flags) -> BOOLEAN`: true for the last thread to arrive.
///
/// # Safety
/// `barrier` is null or an initialized `RTL_BARRIER`.
#[export_name = "RtlBarrier"]
pub unsafe extern "system" fn rtl_barrier(barrier: *mut Barrier, flags: u32) -> u8 {
    // SAFETY: caller contract.
    u8::from(unsafe { barrier::enter(barrier, flags, &Waits) })
}

/// `RtlDeleteBarrier(Barrier)`.
///
/// # Safety
/// `barrier` is null or an initialized `RTL_BARRIER`.
#[export_name = "RtlDeleteBarrier"]
pub unsafe extern "system" fn rtl_delete_barrier(barrier: *mut Barrier) {
    // SAFETY: caller contract.
    unsafe { barrier::delete(barrier, &Waits) }
}

/// Linker retention anchor; never called.
///
/// # Safety
/// This routine is stored only in a `#[used]` static.
pub unsafe extern "C" fn barrier_export_anchor() {
    core::hint::black_box([
        rtl_init_barrier as *const () as usize,
        rtl_barrier as *const () as usize,
        rtl_delete_barrier as *const () as usize,
    ]);
}
