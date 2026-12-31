//! Framework libraries (`Wdf01000` and the class extensions) in their client's address space.
//!
//! The loader DLL starts such a library with `ZwLoadDriver` while the client's `DriverEntry` runs,
//! and from then on client and library call each other. So the root maps the library with the
//! client's DLLs, and the load only runs its `DriverEntry`, on the calling thread and with a
//! driver object of its own. Every client has its own instance.
//!
//! Which libraries those are is said by the client's bind records and by
//! `Control\Wdf\Kmdf\<component>\Versions\<major>[\<minor>]`, where the loader DLL looks too.

use super::*;
use hosted_private_images::PrivateImage;

const VERSIONS: &str = r"\Registry\Machine\System\CurrentControlSet\Control\Wdf\Kmdf";
const STATUS_IMAGE_ALREADY_LOADED: i32 = 0xC000_010E_u32 as i32;
const REG_SZ: u32 = 1;
const DRIVER_DEVICE_OBJECT: u64 = 0x08;
const DEVICE_NEXT: u64 = 0x10;
/// The library ran and is gone. Its data are used up, so it cannot run again.
const SPENT: u64 = u64::MAX;

// --- in the root, before the client runs ---

/// A library that an image needs.
pub(super) struct Library {
    pub service: HostedAscii<128>,
    /// The image's file name.
    pub file: HostedAscii<HOSTED_DEP_PROVIDER_MAX>,
}

/// The libraries that the image file at `va` binds to. One that the registry does not have is
/// reported and left out: the loader DLL then refuses the client.
pub(super) unsafe fn libraries(va: u64, size: u32) -> Vec<Library> {
    let mut libraries = Vec::new();
    let file = core::slice::from_raw_parts(va as *const u8, size as usize);
    let Ok(pe) = nt_pe_loader::PeFile::parse(file) else { return libraries };
    for binding in nt_pe_loader::framework_bindings(&pe) {
        match library(&binding) {
            Some(library) => libraries.push(library),
            None => {
                print_str(b"[framework-library] not installed component=");
                print_str(binding.component.as_bytes());
                print_str(b" version=");
                print_u64(u64::from(binding.major));
                print_str(b".");
                print_u64(u64::from(binding.minor));
                print_str(b"\n");
            }
        }
    }
    libraries
}

unsafe fn library(binding: &nt_pe_loader::FrameworkBinding) -> Option<Library> {
    let major = alloc::format!(r"{VERSIONS}\{}\Versions\{}", binding.component, binding.major);
    let minor = alloc::format!(r"{major}\{}", binding.minor);
    let name = [major, minor].iter().find_map(|key| service_value(key))?;
    let binding = crate::config_manager_query_driver_service(&name).ok()?;
    let path = crate::registry_ascii_path(&binding.image_path)?;
    // A library is a driver file like any other image the client brings along.
    let leaf = path.strip_prefix(HOSTED_DRIVER_DEP_PATH_PREFIX)?;
    let (mut service, mut file) = (HostedAscii::empty(), HostedAscii::empty());
    (service.set_str(&binding.service_name) && file.set_str(core::str::from_utf8(leaf).ok()?))
        .then_some(Library { service, file })
}

unsafe fn service_value(key: &str) -> Option<String> {
    let key = crate::config_manager_query_system_hive_key(key).ok()?;
    let value = key.values.iter().find(|value| value.name.eq_ignore_ascii_case("Service"))?;
    if value.value_type != REG_SZ {
        return None;
    }
    let units = value.data.chunks_exact(2).map(|unit| u16::from_le_bytes([unit[0], unit[1]]));
    let name: Vec<u16> = units.take_while(|unit| *unit != 0).collect();
    String::from_utf16(&name).ok().filter(|name| !name.is_empty())
}

// --- in the root, for the running client ---

/// The library whose `DriverEntry` is about to run, or whose unload is over, has its driver
/// object at `address`.
pub(super) fn service_driver_object(
    ch: &crate::spawn_hosts::PumpChannel,
    address: u64,
    present: bool,
    reply_cap: u64,
) -> i32 {
    let Some((_, inst)) = instance_for_pump_channel(ch, reply_cap) else {
        return STATUS_ACCESS_DENIED;
    };
    let Some(domain) = instance_domain_identity(inst).filter(|_| inst.driver_id != 0) else {
        return STATUS_ACCESS_DENIED;
    };
    let driver = DriverId(inst.driver_id);
    if !present {
        return match io_manager_mut().unbind_hosted_library_driver(domain, address, driver) {
            true => STATUS_SUCCESS,
            false => STATUS_INVALID_PARAMETER,
        };
    }
    let known = unsafe { hosted_private_images::images(inst.exec_shared_va) }
        .any(|image| image.guest.load(Ordering::Acquire) && image.driver_object.load(Ordering::Acquire) == address);
    if !known {
        return STATUS_ACCESS_DENIED;
    }
    match io_manager_mut().bind_hosted_library_driver(domain, address, driver) {
        Ok(()) => STATUS_SUCCESS,
        Err(status) => status.raw(),
    }
}

// --- in the client ---

/// The library that the service at the registry path `name` is, if it is in this address space.
unsafe fn hosted(name: u64) -> Option<&'static PrivateImage> {
    let path = unicode_string_to_hosted_ascii::<HOSTED_REGISTRY_PATH_MAX>(name, false)?;
    let service = nt_hosted_runtime::driver_service_of_registry_path(path.as_str())?;
    hosted_private_images::images(FSD_SHARED_VADDR)
        .filter(|image| image.guest.load(Ordering::Acquire))
        .find(|image| image.service.as_str().eq_ignore_ascii_case(service))
}

/// `ZwLoadDriver` for a library of this client. `None`: it is a driver like any other.
pub(super) unsafe fn load(name: u64) -> Option<i32> {
    Some(start(hosted(name)?, name))
}

/// Run the `DriverEntry` of a guest, whose registry path is `name`, on this thread.
pub(super) unsafe fn start(image: &PrivateImage, name: u64) -> i32 {
    let driver = crate::spawn_hosts::new_driver_object(&fsd_driver_object_spec());
    if driver == 0 {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if !hosted_driver_object_image::describe(driver, image) {
        hosted_driver_object_image::free(driver);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    if image.driver_object.compare_exchange(0, driver, Ordering::AcqRel, Ordering::Acquire).is_err() {
        hosted_driver_object_image::free(driver);
        return STATUS_IMAGE_ALREADY_LOADED;
    }
    let mut status = announce(driver, true);
    if status == STATUS_SUCCESS {
        status = call_hosted_pe(image.entry, &[driver, name]) as u32 as i32;
        if status < 0 {
            retire(image, driver);
        }
    } else {
        hosted_driver_object_image::free(driver);
        image.driver_object.store(0, Ordering::Release);
    }
    print_str(b"[guest-driver] load ");
    print_str(image.service.as_str().as_bytes());
    print_str(b" status=0x");
    print_hex(status as u32);
    print_str(b"\n");
    status
}

/// `ZwUnloadDriver` for a library of this client. `None`: it is a driver like any other.
pub(super) unsafe fn unload(name: u64) -> Option<i32> {
    let image = hosted(name)?;
    let driver = image.driver_object.load(Ordering::Acquire);
    if driver == 0 || driver == SPENT {
        return Some(nt_status::NtStatus::OBJECT_NAME_NOT_FOUND.raw());
    }
    let routine = read_unaligned((driver + WDM_X64_DRIVER_UNLOAD_OFFSET as u64) as *const u64);
    if routine == 0 {
        return Some(STATUS_INVALID_DEVICE_REQUEST);
    }
    call_hosted_pe(routine, &[driver]);
    retire(image, driver);
    Some(STATUS_SUCCESS)
}

unsafe fn retire(image: &PrivateImage, driver: u64) {
    if read_unaligned((driver + DRIVER_DEVICE_OBJECT) as *const u64) != 0 {
        // DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS: a device outlived its driver.
        crate::provider_bugcheck::report(0xCE, [driver, image.base, 0, 0]);
    }
    clear_component_driver_object_extensions(driver);
    image.driver_object.store(SPENT, Ordering::Release);
    if announce(driver, false) != STATUS_SUCCESS {
        crate::provider_bugcheck::report(0xC4, [FSD_SERVICE_DEVICE_LABEL, driver, image.base, 0]);
    }
    hosted_driver_object_image::free(driver);
}

unsafe fn announce(driver: u64, present: bool) -> i32 {
    let (words, status, _, _, _) = call_on4_raw(
        (FSD_SERVICE_DEVICE_LABEL << 12) | 4,
        HOSTED_DEVICE_OP_LIBRARY_DRIVER_OBJECT,
        driver,
        u64::from(present),
        0,
    );
    if words != 4 {
        crate::provider_bugcheck::report(0xC4, [FSD_SERVICE_DEVICE_LABEL, driver, words, status]);
    }
    status as u32 as i32
}

/// The driver objects of the libraries that run.
unsafe fn running() -> impl Iterator<Item = u64> {
    hosted_private_images::images(FSD_SHARED_VADDR)
        .filter(|image| image.guest.load(Ordering::Acquire))
        .map(|image| image.driver_object.load(Ordering::Acquire))
        .filter(|driver| !matches!(*driver, 0 | SPENT))
}

/// The driver object whose routines serve `device`: the client's, unless a library made it.
pub(super) unsafe fn driver_of_device(device: u64, client: u64) -> u64 {
    running().find(|driver| devices(*driver).any(|own| own == device)).unwrap_or(client)
}

unsafe fn devices(driver: u64) -> impl Iterator<Item = u64> {
    let next = |address: u64| match read_unaligned(address as *const u64) {
        0 => None,
        device => Some(device),
    };
    core::iter::successors(next(driver + DRIVER_DEVICE_OBJECT), move |device| {
        next(*device + DEVICE_NEXT)
    })
}

/// The device of a library in this address space that the UNICODE_STRING `name` names.
///
/// The root cannot send it an open: the library is opened while the client's `DriverEntry`, and so
/// the client's only thread, is busy.
pub(super) unsafe fn device_named(name: u64) -> Option<u64> {
    let name = unicode_string_to_hosted_ascii::<HOSTED_REGISTRY_PATH_MAX>(name, false)?;
    running().flat_map(|driver| devices(driver)).find(|device| {
        hosted_driver_named_objects::name_of_device(*device)
            .is_some_and(|own| own.as_str().eq_ignore_ascii_case(name.as_str()))
    })
}
