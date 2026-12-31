//! Loader function pointer block consumed by the released WOW64 bootstrap.
//!
//! The pinned DLL exports a 0xf0-byte writable data object. The documented first twelve
//! pointer-sized words use the Windows 10 2004 layout from Wine's `winternl.h`; the remainder
//! is reserved for loader state that this userspace does not publish.

use core::sync::atomic::{AtomicU64, Ordering};

#[repr(C)]
pub struct SystemDllInitBlock {
    version: AtomicU64,
    rest: [AtomicU64; 29],
}

impl SystemDllInitBlock {
    pub const fn new() -> Self {
        Self {
            version: AtomicU64::new(0xf0),
            rest: [const { AtomicU64::new(0) }; 29],
        }
    }

    fn set(&self, index: usize, value: usize) {
        debug_assert!((1..30).contains(&index));
        self.rest[index - 1].store(value as u64, Ordering::Release);
    }

    /// What `wow64.dll` and the kernel need of the 32-bit `ntdll`.
    fn populate_guest(&self, module: u64, entries: GuestEntries) {
        for (index, value) in [
            (3, entries.initialize_thunk),
            (4, entries.exception_dispatcher),
            (5, entries.apc_dispatcher),
            (6, entries.callback_dispatcher),
            (THREAD_START, entries.thread_start),
            (8, entries.query_debug_information),
            (10, entries.init_block),
            (11, entries.freeze_time_bias),
        ] {
            self.set(index, value as usize);
        }
        self.set(9, module as usize);
    }

    /// Write the block to the 32-bit `ntdll`.
    ///
    /// # Safety
    /// `target` is that image's block, and no thread uses it yet.
    unsafe fn copy_defined_words(&self, target: *mut u64) {
        // SAFETY: the target has `DEFINED_WORDS` words, and this block has more.
        unsafe {
            core::ptr::copy_nonoverlapping(
                core::ptr::from_ref(self).cast::<u64>(),
                target,
                DEFINED_WORDS,
            );
        }
    }

    fn populate(&self, module: usize, entries: [usize; 5]) {
        for (index, entry) in entries.into_iter().enumerate() {
            self.set(index + 3, entry);
        }
        self.set(9, module);
        self.set(10, self as *const Self as usize);
    }

    fn get(&self, index: usize) -> u64 {
        if index == 0 {
            self.version.load(Ordering::Acquire)
        } else {
            self.rest[index - 1].load(Ordering::Acquire)
        }
    }
}

/// Addresses of exports of the 32-bit `ntdll`, 0 for one it does not have.
#[derive(Clone, Copy)]
pub struct GuestEntries {
    pub initialize_thunk: u32,
    pub exception_dispatcher: u32,
    pub apc_dispatcher: u32,
    pub callback_dispatcher: u32,
    pub thread_start: u32,
    pub query_debug_information: u32,
    pub init_block: u32,
    pub freeze_time_bias: u32,
}

const _: () = assert!(core::mem::size_of::<SystemDllInitBlock>() == 0xf0);

/// `pRtlUserThreadStart`.
const THREAD_START: usize = 7;

/// The words with a meaning. The 32-bit `ntdll` has room for these only, although its block also
/// says it has 0xf0 bytes; its other data follows directly.
const DEFINED_WORDS: usize = 12;

/// Data export, not a function. The object is initialized on DLL process attach.
#[unsafe(no_mangle)]
pub static LdrSystemDllInitBlock: SystemDllInitBlock = SystemDllInitBlock::new();

/// Publish the actual loaded image and implemented bootstrap entry points.
#[cfg(not(test))]
pub fn install(module: usize) {
    let block = &LdrSystemDllInitBlock;
    block.populate(
        module,
        [
            crate::exports::ldr_initialize_thunk as *const () as usize,
            crate::exports::ki_user_exception_dispatcher as *const () as usize,
            crate::exports::ki_user_apc_dispatcher as *const () as usize,
            crate::exports::ki_user_callback_dispatcher as *const () as usize,
            crate::user_thread_start::rtl_user_thread_start as *const () as usize,
        ],
    );
}

/// In a WOW64 process the block describes the 32-bit `ntdll`, and that one has a copy.
///
/// # Safety
/// `entries` are addresses in the 32-bit `ntdll` mapped at `module`.
#[cfg(not(test))]
pub unsafe fn install_guest(module: u64, entries: GuestEntries) {
    LdrSystemDllInitBlock.populate_guest(module, entries);
    // SAFETY: the export is a writable object with the same layout; no thread uses it yet.
    unsafe { LdrSystemDllInitBlock.copy_defined_words(entries.init_block as *mut u64) };
}

/// Where a thread of a WOW64 process starts to run 32-bit code.
#[cfg(not(test))]
pub fn guest_thread_start() -> u32 {
    LdrSystemDllInitBlock.get(THREAD_START) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_32_bit_copy_leaves_the_data_behind_the_block() {
        let block = SystemDllInitBlock::new();
        block.populate_guest(
            0x7c92_0000,
            GuestEntries {
                initialize_thunk: 1,
                exception_dispatcher: 2,
                apc_dispatcher: 3,
                callback_dispatcher: 4,
                thread_start: 5,
                query_debug_information: 6,
                init_block: 7,
                freeze_time_bias: 8,
            },
        );
        let mut guest = [u64::MAX; 30];
        // SAFETY: the array is longer than the block.
        unsafe { block.copy_defined_words(guest.as_mut_ptr()) };
        assert_eq!(guest[..12], [0xf0, 0, 0, 1, 2, 3, 4, 5, 6, 0x7c92_0000, 7, 8]);
        assert_eq!(guest[12..], [u64::MAX; 18]);
    }

    #[test]
    fn block_has_released_size_and_reserved_words() {
        let block = SystemDllInitBlock::new();
        assert_eq!(core::mem::size_of_val(&block), 0xf0);
        assert_eq!(block.get(0), 0xf0);
        for index in 1..30 {
            assert_eq!(block.get(index), 0);
        }
        block.populate(0x1234, [3, 4, 5, 6, 7]);
        for index in 3..=7 {
            assert_eq!(block.get(index), index as u64);
        }
        assert_eq!(block.get(9), 0x1234);
        assert_eq!(block.get(10), &block as *const SystemDllInitBlock as u64);
        for index in [1, 2, 8, 11, 29] {
            assert_eq!(block.get(index), 0);
        }
    }
}
