//! The images in a hosted driver's address space: the driver, the DLLs it imports and the
//! framework libraries it binds to.
//!
//! The root fills the table when it maps them. The driver reads it for `SystemModuleInformation`,
//! `DllInitialize` and `ZwLoadDriver` of a library. Other drivers' images have the same addresses
//! in their own address spaces, so they are not in it.

use super::*;
use nt_syscall::system_information::{
    encode_system_module_information, system_module_information_required_length, SystemModuleEntry,
    SYSTEM_MODULE_INFORMATION_CLASS,
};

/// Images one driver may bring along.
pub(super) const DEPENDENCIES: u64 = 16;
const CAPACITY: u64 = DEPENDENCIES + 1;
pub(super) const ARENA_BYTES: u64 = CAPACITY * core::mem::size_of::<PrivateImage>() as u64;
const NAME_MAX: usize = 128;

#[repr(C)]
pub(super) struct PrivateImage {
    pub base: u64,
    pub size: u32,
    /// `DriverEntry`, called for the driver itself and for a library that is loaded.
    pub entry: u64,
    /// Zero without one.
    pub dll_initialize: u64,
    /// As `SystemModuleInformation` reports it.
    pub path: HostedAscii<NAME_MAX>,
    /// The service of the driver or of a guest; a DLL has none.
    pub service: HostedAscii<NAME_MAX>,
    /// The name of the driver object; a DLL has none.
    pub object_name: HostedAscii<NAME_MAX>,
    /// Whether this DLL is a driver too and has its driver object here: a framework library, or
    /// a service that was started ([`hosted_joined_service`]).
    pub guest: AtomicBool,
    /// A guest's driver object, see [`hosted_framework_library`].
    pub driver_object: AtomicU64,
}

const _: () = assert!(SH_PRIVATE_IMAGES % core::mem::align_of::<PrivateImage>() as u64 == 0);

fn slot(shared_va: u64, index: u64) -> u64 {
    shared_va + SH_PRIVATE_IMAGES + index * core::mem::size_of::<PrivateImage>() as u64
}

/// The path that a module is known by.
pub(super) fn module_path(path: &[u8]) -> Option<HostedAscii<NAME_MAX>> {
    let mut canonical = [0; NAME_MAX];
    let length = crate::system_modules::canonical_module_path(path, &mut canonical)?;
    let mut name = HostedAscii::empty();
    name.set_str(core::str::from_utf8(&canonical[..length]).ok()?).then_some(name)
}

// --- in the root, before the driver runs ---

pub(super) unsafe fn clear(shared_va: u64) {
    write_volatile((shared_va + SH_PRIVATE_IMAGE_COUNT) as *mut u32, 0);
    write_volatile((shared_va + SH_DLL_INITIALIZE_STATUS) as *mut i32, 0);
}

pub(super) unsafe fn append(shared_va: u64, image: PrivateImage) -> Option<()> {
    let count = read_volatile((shared_va + SH_PRIVATE_IMAGE_COUNT) as *const u32);
    if u64::from(count) >= CAPACITY {
        return None;
    }
    core::ptr::write(slot(shared_va, u64::from(count)) as *mut PrivateImage, image);
    write_volatile((shared_va + SH_PRIVATE_IMAGE_COUNT) as *mut u32, count + 1);
    Some(())
}

/// The DLL at `index` is a driver with this service from now on.
pub(super) unsafe fn make_guest(
    shared_va: u64,
    index: usize,
    service: HostedAscii<NAME_MAX>,
    object_name: HostedAscii<NAME_MAX>,
) -> bool {
    let count = read_volatile((shared_va + SH_PRIVATE_IMAGE_COUNT) as *const u32);
    if index as u64 >= u64::from(count).min(CAPACITY) {
        return false;
    }
    let image = slot(shared_va, index as u64) as *mut PrivateImage;
    if (*image).guest.load(Ordering::Acquire) {
        return false;
    }
    core::ptr::addr_of_mut!((*image).service).write(service);
    core::ptr::addr_of_mut!((*image).object_name).write(object_name);
    (*image).guest.store(true, Ordering::Release);
    true
}

// --- in either ---

pub(super) unsafe fn images(shared_va: u64) -> impl Iterator<Item = &'static PrivateImage> {
    let count = read_volatile((shared_va + SH_PRIVATE_IMAGE_COUNT) as *const u32);
    (0..u64::from(count).min(CAPACITY))
        .map(move |index| &*(slot(shared_va, index) as *const PrivateImage))
}

// --- in the driver ---

/// The image the domain was made for. The root adds it last.
pub(super) unsafe fn primary() -> Option<&'static PrivateImage> {
    images(FSD_SHARED_VADDR).last()
}

/// `NTSTATUS ZwQuerySystemInformation(CLASS, PVOID, ULONG, PULONG)`.
pub(super) extern "win64" fn zw_query_system_information(
    class: u32,
    buffer: u64,
    length: u32,
    return_length: *mut u32,
) -> i32 {
    if class != SYSTEM_MODULE_INFORMATION_CLASS {
        return crate::ntoskrnl_shared::s_query_system_information(class, buffer, length, return_length);
    }
    unsafe {
        let mut modules = Vec::new();
        if modules.try_reserve_exact(CAPACITY as usize).is_err() {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        for (index, image) in images(FSD_SHARED_VADDR).enumerate() {
            modules.push(module(index as u16, image));
        }
        let required = system_module_information_required_length(modules.len()).unwrap_or(usize::MAX);
        if !return_length.is_null() {
            write_unaligned(return_length, u32::try_from(required).unwrap_or(u32::MAX));
        }
        let length = (length as usize).min(required);
        if buffer == 0 && length != 0 {
            return STATUS_ACCESS_VIOLATION;
        }
        let output = match length {
            0 => &mut [],
            length => core::slice::from_raw_parts_mut(buffer as *mut u8, length),
        };
        match encode_system_module_information(output, &modules) {
            Ok(_) => STATUS_SUCCESS,
            Err(error) => error.status as i32,
        }
    }
}

fn module(index: u16, image: &PrivateImage) -> SystemModuleEntry {
    let path = image.path.as_str().as_bytes();
    let mut entry = SystemModuleEntry {
        mapped_base: image.base,
        image_base: image.base,
        image_size: image.size,
        load_order_index: index,
        load_count: 1,
        full_path_name_len: path.len() as u16,
        offset_to_file_name: crate::system_modules::module_file_name_offset(path),
        ..SystemModuleEntry::EMPTY
    };
    entry.full_path_name[..path.len()].copy_from_slice(path);
    entry
}
