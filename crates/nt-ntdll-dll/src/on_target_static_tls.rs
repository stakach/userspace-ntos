//! Static TLS (`__declspec(thread)`): each thread has a block for each image with a TLS
//! directory, also when the DLL loads after the thread began.
//!
//! The loader lock serializes everything here. The threads read their vectors without it.

use super::*;
use core::sync::atomic::AtomicPtr;
use nt_ntdll::loader::tls::{ImageTlsDirectory, StaticTlsCatalog, StaticTlsEntry};
use nt_ntdll::loader::tls_vector::ThreadVectors;
use nt_ntdll::trap_stubs::{nt_read_virtual_memory, nt_write_virtual_memory};

const NO_MEMORY: u32 = STATUS_NO_MEMORY as u32;
const INVALID_IMAGE_FORMAT: u32 = 0xC000_007B;

/// Whoever uses these holds the loader lock.
static mut CATALOG: StaticTlsCatalog = StaticTlsCatalog::new();
static mut THREADS: ThreadVectors = ThreadVectors::new();

/// # Safety
/// The process has one thread, and nothing of the loader has run in it yet.
pub(super) unsafe fn reset_for_new_process() {
    unsafe {
        CATALOG = StaticTlsCatalog::new();
        THREADS = ThreadVectors::new();
    }
}

/// Whether this loader makes TLS blocks for the image. The 32-bit `ntdll` does it for a PE32 one.
///
/// # Safety
/// `base` must be a mapped PE image.
pub(super) unsafe fn has_static_tls(base: u64) -> bool {
    // SAFETY: reading the mapped PE headers per the contract.
    unsafe {
        let (rva, size) = data_directory(base, 9);
        rva != 0 && size >= 0x28 && rd16(base, u64::from(rd32(base, 0x3c)) + 24) == 0x20b
    }
}

/// # Safety
/// `base` must be a mapped PE image.
unsafe fn tls_directory(base: u64) -> Option<ImageTlsDirectory> {
    // SAFETY: the directory is in the image.
    unsafe {
        if !has_static_tls(base) {
            return None;
        }
        let directory = base + u64::from(data_directory(base, 9).0);
        let address = |offset: u64| core::ptr::read_unaligned((directory + offset) as *const u64);
        Some(ImageTlsDirectory {
            start_address_of_raw_data: address(0),
            end_address_of_raw_data: address(0x08),
            address_of_index: address(0x10),
            address_of_callbacks: address(0x18),
            size_of_zero_fill: rd32_at(directory + 0x20),
        })
    }
}

/// A new block with the initial data of `entry`. `None` without memory.
///
/// # Safety
/// The image of `entry` is mapped.
unsafe fn new_block(entry: &StaticTlsEntry) -> Option<*mut u8> {
    let size = entry.allocation_size()?;
    unsafe {
        let block = crate::process_heap_alloc(size.max(1));
        if block.is_null() {
            return None;
        }
        let data = entry.raw_data_size;
        if data != 0 {
            core::ptr::copy_nonoverlapping(entry.raw_data_address as *const u8, block, data);
        }
        core::ptr::write_bytes(block.add(data), 0, entry.zero_fill_size);
        Some(block)
    }
}

fn free_block(block: *mut u8) {
    // SAFETY: only blocks of `new_block` come here, when no thread uses them any more.
    let _ = unsafe { crate::process_heap_free(block) };
}

/// Point the TEB of a thread from its vector `old` to the longer `new` one.
///
/// Another thread can be terminated at any time, and its TEB is gone then or is something else.
/// So the system reads and writes it, and only where the old vector is.
fn publish_vector(teb: u64, old: *mut AtomicPtr<u8>, new: *mut AtomicPtr<u8>) {
    const CURRENT_PROCESS: u64 = u64::MAX;
    const SIZE: u64 = size_of::<u64>() as u64;
    let field = teb + core::mem::offset_of!(Teb, thread_local_storage_pointer) as u64;
    let (mut current, new) = (0u64, new as u64);
    // SAFETY: the values are locals, and the system checks the address of the TEB.
    unsafe {
        let status = nt_read_virtual_memory(CURRENT_PROCESS, field, (&raw mut current) as u64, SIZE, 0);
        if (status as i32) >= 0 && current == old as u64 {
            let _ = nt_write_virtual_memory(CURRENT_PROCESS, field, (&raw const new) as u64, SIZE, 0);
        }
    }
}

/// Give the current thread a vector with a block for every image that has static TLS.
///
/// # Safety
/// The loader lock is held, and the thread has no vector.
pub(super) unsafe fn allocate_for_current_thread() -> u32 {
    let catalog = unsafe { &*core::ptr::addr_of!(CATALOG) };
    let threads = unsafe { &mut *core::ptr::addr_of_mut!(THREADS) };
    let teb = unsafe { current_teb() };
    let used = catalog.entries().iter().filter(|entry| entry.module_base != 0);
    let made = threads.add_thread(
        teb as u64,
        used.map(|entry| entry.index as usize),
        // SAFETY: the images of the catalog are mapped.
        |index| unsafe { new_block(&catalog.entries()[index]) },
        free_block,
    );
    let Ok(vector) = made else {
        return NO_MEMORY;
    };
    unsafe { (*teb).thread_local_storage_pointer = vector as u64 };
    0
}

/// Free the vector and the blocks of the current thread.
///
/// # Safety
/// The loader lock is held, and the thread runs no more code of the program.
pub unsafe fn free_current_thread_static_tls() {
    unsafe {
        let teb = current_teb();
        (*teb).thread_local_storage_pointer = 0;
        (*core::ptr::addr_of_mut!(THREADS)).remove_thread(teb as u64, free_block);
    }
}

/// Tell the image its index, and mark its loader entry.
unsafe fn publish_index(entry: &StaticTlsEntry) {
    unsafe {
        core::ptr::write_unaligned(entry.address_of_index as *mut u32, entry.index);
        let ldr_entry = ldr_entry_for_base(entry.module_base);
        if ldr_entry != 0 {
            core::ptr::write_unaligned((ldr_entry + 0x6e) as *mut u16, u16::MAX);
        }
    }
}

/// Give every thread a block for the image at `base`, before any code of it runs.
///
/// # Safety
/// The loader lock is held, and the image is mapped and snapped.
pub(super) unsafe fn add_module(base: u64) -> u32 {
    let catalog = core::ptr::addr_of_mut!(CATALOG);
    let Some(directory) = (unsafe { tls_directory(base) }) else {
        return 0;
    };
    if unsafe { (*catalog).entry_for_module(base) }.is_some() {
        return 0;
    }
    let entry = match unsafe { (*catalog).add(base, directory) } {
        Ok(entry) => *entry,
        Err(_) => return INVALID_IMAGE_FORMAT,
    };
    let given = unsafe {
        (*core::ptr::addr_of_mut!(THREADS)).add_index(
            entry.index as usize,
            || new_block(&entry),
            publish_vector,
        )
    };
    if given.is_err() {
        unsafe { remove_module(base) };
        return NO_MEMORY;
    }
    unsafe { publish_index(&entry) };
    0
}

/// Take the blocks of the image at `base` from every thread. Its index becomes free.
///
/// # Safety
/// The loader lock is held, and no code of the image runs any more.
pub(super) unsafe fn remove_module(base: u64) {
    unsafe {
        if let Some(entry) = (*core::ptr::addr_of_mut!(CATALOG)).forget_module(base) {
            (*core::ptr::addr_of_mut!(THREADS)).remove_index(entry.index as usize, free_block);
        }
    }
}

/// Collect the images the process starts with, and give its first thread their blocks.
///
/// # Safety
/// The loader lock is held, and the images are mapped.
pub(super) unsafe fn initialize_process(exe_base: u64, table: &ModuleTable) -> u32 {
    let catalog = unsafe { &mut *core::ptr::addr_of_mut!(CATALOG) };
    catalog.clear();
    let modules = table.mods.iter().map(|module| module.base);
    for base in core::iter::once(exe_base).chain(modules.filter(|&base| base != exe_base)) {
        if let Some(directory) = unsafe { tls_directory(base) } {
            if catalog.add(base, directory).is_err() {
                return INVALID_IMAGE_FORMAT;
            }
        }
    }
    for entry in catalog.entries() {
        unsafe { publish_index(entry) };
    }
    unsafe { allocate_for_current_thread() }
}
