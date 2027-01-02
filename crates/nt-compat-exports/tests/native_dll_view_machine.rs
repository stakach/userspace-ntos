//! What the loader does with a view of another machine's DLL.

extern crate alloc;

use std::cell::RefCell;

#[path = "../../nt-ntdll-dll/src/dll_relocation.rs"]
#[allow(dead_code)]
mod dll_relocation;

const NT_CURRENT_PROCESS: u64 = u64::MAX;
const SSN_NT_PROTECT_VIRTUAL_MEMORY: u32 = 0x89;
const MACHINE_TYPE_MISMATCH: u32 = 0x4000_000e;
const INVALID_IMAGE_FORMAT: u32 = 0xc000_007b;
const IN_PAGE_ERROR: u32 = 0xc000_0006;

thread_local! {
    static UNMAPPED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
}

unsafe fn syscall4(_: u32, _: u64, _: u64, _: u64, _: u64) -> u64 {
    unreachable!("no other system call belongs to a refused view")
}

unsafe fn syscall6(_: u32, _: u64, _: u64, _: u64, _: u64, _: u64, _: u64) -> u64 {
    unreachable!("a refused view is not relocated")
}

unsafe fn nt_unmap_view_of_section(base: u64) -> u32 {
    UNMAPPED.with_borrow_mut(|views| views.push(base));
    0
}

unsafe fn process_heap_alloc(size: usize) -> *mut u8 {
    unsafe { std::alloc::alloc(std::alloc::Layout::from_size_align(size, 16).unwrap()) }
}

/// The blocks are few and small; the test process ends with them.
unsafe fn process_heap_free(_: *mut u8) -> bool {
    true
}

fn name(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

// The loader lock serializes the module's list of views, so one test drives it.
#[test]
fn a_view_of_another_machines_dll_is_given_back() {
    unsafe {
        let load = dll_relocation::DllLoad::reserve(name("other.dll")).unwrap();
        assert_eq!(load.finish(0x1000_0000, 0x4000, MACHINE_TYPE_MISMATCH), Err(INVALID_IMAGE_FORMAT));
        assert_eq!(UNMAPPED.take(), [0x1000_0000]);
        // Nothing of it is kept: the same name can be loaded again.
        let again = dll_relocation::DllLoad::reserve(name("other.dll")).ok().expect("a free name");
        assert_eq!(again.finish(0x1000_0000, 0x4000, 0), Ok(()));
        assert!(UNMAPPED.take().is_empty());

        // A failure still leaves the view with its owner.
        let failed = dll_relocation::DllLoad::reserve(name("failed.dll")).ok().expect("a free name");
        assert_eq!(failed.finish(0, 0, IN_PAGE_ERROR), Err(IN_PAGE_ERROR));
        assert!(UNMAPPED.take().is_empty());
        assert!(dll_relocation::DllLoad::reserve(name("failed.dll")).is_err());
    }
}
