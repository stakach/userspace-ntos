//! Small routines file system drivers use on their own data: descriptors, short names, numbers,
//! decompression, bit counts, local and Unix time, zones, request checks and the VPB lock.

use super::*;
use nt_io_manager::irp_request_flags::is_operation_synchronous;
use nt_kernel_exec::rtl_time;
use nt_ntdll_layout::UnicodeString;
use nt_rtl::dos8dot3::{generate_8dot3_name, GenerateNameContext};
use nt_security::descriptor_memory as descriptor;
use nt_security::raw_rtl::DescriptorAcl;

fn time_zone_bias() -> i64 {
    use nt_ntdll_layout::kuser;
    // SAFETY: every driver domain maps the shared data page at this alias.
    unsafe { kuser::mapped_time_zone_bias(kuser::KERNEL_ALIAS_VA as *const u8) }
}

unsafe extern "win64" fn local_time_to_system_time(local: *const i64, system: *mut i64) {
    system.write_unaligned(rtl_time::local_time_to_system_time(local.read_unaligned(), time_zone_bias()));
}

unsafe extern "win64" fn system_time_to_local_time(system: *const i64, local: *mut i64) {
    local.write_unaligned(rtl_time::system_time_to_local_time(system.read_unaligned(), time_zone_bias()));
}

/// `BOOLEAN RtlTimeFieldsToTime(PTIME_FIELDS, PLARGE_INTEGER)`.
unsafe extern "win64" fn time_fields_to_time(fields: *const [i16; 8], time: *mut i64) -> u8 {
    let [year, month, day, hour, minute, second, milliseconds, weekday] = fields.read_unaligned();
    let fields = rtl_time::TimeFields {
        year, month, day, hour, minute, second, milliseconds, weekday,
    };
    let Some(value) = rtl_time::time_fields_to_time(&fields) else {
        return 0;
    };
    time.write_unaligned(value);
    1
}

/// `BOOLEAN RtlTimeToSecondsSince1970(PLARGE_INTEGER, PULONG)`.
unsafe extern "win64" fn time_to_seconds_since_1970(time: *const i64, seconds: *mut u32) -> u8 {
    let Some(value) = rtl_time::time_to_seconds_since_1970(time.read_unaligned()) else {
        return 0;
    };
    seconds.write_unaligned(value);
    1
}

unsafe extern "win64" fn seconds_since_1970_to_time(seconds: u32, time: *mut i64) {
    time.write_unaligned(rtl_time::seconds_since_1970_to_time(seconds));
}

/// `BOOLEAN MmIsThisAnNtAsSystem(VOID)`: whether this is a server.
extern "win64" fn is_server() -> u8 {
    use nt_ntdll_layout::kuser;
    // SAFETY: every driver domain maps the shared data page at this alias.
    u8::from(unsafe { kuser::mapped_product_is_server(kuser::KERNEL_ALIAS_VA as *const u8) })
}

/// `NTSTATUS ExInitializeZone(PZONE_HEADER, ULONG BlockSize, PVOID Segment, ULONG SegmentSize)`.
unsafe extern "win64" fn initialize_zone(
    zone: *mut nt_kernel_exec::zone::ZoneHeader, block_size: u32, segment: *mut u8, size: u32,
) -> i32 {
    if nt_kernel_exec::zone::initialize(zone, block_size, segment, size) {
        STATUS_SUCCESS
    } else {
        STATUS_INVALID_PARAMETER
    }
}

/// `CCHAR RtlFindLeastSignificantBit(ULONGLONG)`: -1 when no bit is set.
extern "win64" fn find_least_significant_bit(set: u64) -> i8 {
    if set == 0 { -1 } else { set.trailing_zeros() as i8 }
}

/// `SIZE_T MmSizeOfMdl(PVOID Base, SIZE_T Length)`.
extern "win64" fn size_of_mdl(base: u64, length: u64) -> u64 {
    nt_mdl::size_of_mdl(base, length)
}

unsafe extern "win64" fn get_owner(sd: *const u8, owner: *mut *mut u8, defaulted: *mut u8) -> u32 {
    descriptor::get_owner(sd, owner, defaulted)
}

unsafe extern "win64" fn get_group(sd: *const u8, group: *mut *mut u8, defaulted: *mut u8) -> u32 {
    descriptor::get_group(sd, group, defaulted)
}

unsafe extern "win64" fn get_dacl(
    sd: *const u8,
    present: *mut u8,
    acl: *mut *mut u8,
    defaulted: *mut u8,
) -> u32 {
    descriptor::get_acl(sd, DescriptorAcl::Dacl, present, acl, defaulted)
}

unsafe extern "win64" fn get_sacl(
    sd: *const u8,
    present: *mut u8,
    acl: *mut *mut u8,
    defaulted: *mut u8,
) -> u32 {
    descriptor::get_acl(sd, DescriptorAcl::Sacl, present, acl, defaulted)
}

unsafe extern "win64" fn descriptor_length(sd: *const u8) -> u32 {
    if sd.is_null() { 0 } else { descriptor::length(sd) }
}

unsafe extern "win64" fn equal_sid(first: *const u8, second: *const u8) -> u8 {
    u8::from(descriptor::equal_sid(first, second))
}

/// `BOOLEAN RtlValidRelativeSecurityDescriptor(PSECURITY_DESCRIPTOR, ULONG, SECURITY_INFORMATION)`.
unsafe extern "win64" fn valid_relative(sd: *const u8, length: u32, required: u32) -> u8 {
    u8::from(descriptor::valid_relative(sd, length, required))
}

/// `NTSTATUS RtlSelfRelativeToAbsoluteSD(...)`: every component's memory comes with its size.
#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn to_absolute(
    relative: *const u8,
    absolute: *mut u8, absolute_size: *mut u32,
    dacl: *mut u8, dacl_size: *mut u32,
    sacl: *mut u8, sacl_size: *mut u32,
    owner: *mut u8, owner_size: *mut u32,
    group: *mut u8, group_size: *mut u32,
) -> u32 {
    let buffer = |address, size| descriptor::PartBuffer { address, size };
    let parts = [
        buffer(owner, owner_size),
        buffer(group, group_size),
        buffer(sacl, sacl_size),
        buffer(dacl, dacl_size),
    ];
    descriptor::make_absolute(relative, buffer(absolute, absolute_size), parts)
}

unsafe extern "win64" fn random(seed: *mut u32) -> u32 {
    let mut value = seed.read_unaligned();
    let number = nt_rtl::random::random_ex(&mut value);
    seed.write_unaligned(value);
    number
}

unsafe extern "win64" fn number_of_clear_bits(bitmap: *const u8) -> u32 {
    if bitmap.is_null() { 0 } else { rtl_bitmap::number_of_clear_bits(bitmap) }
}

/// `NTSTATUS RtlGenerate8dot3Name(PCUNICODE_STRING Name, BOOLEAN AllowExtendedCharacters,
/// PGENERATE_NAME_CONTEXT, PUNICODE_STRING Name8dot3)`. The caller's buffer holds 12 characters.
/// The kernel has no OEM table yet, so a character outside ASCII never enters a short name.
unsafe extern "win64" fn generate_short_name(
    name: *const UnicodeString,
    allow_extended: u8,
    context: *mut GenerateNameContext,
    short_name: *mut UnicodeString,
) -> i32 {
    let name = name.read_unaligned();
    let units: &[u16] = if name.buffer == 0 {
        &[]
    } else {
        core::slice::from_raw_parts(name.buffer as *const u16, usize::from(name.length) / 2)
    };
    let generated = generate_8dot3_name(units, allow_extended != 0, &mut *context, |_| None);
    let mut output = short_name.read_unaligned();
    core::ptr::copy_nonoverlapping(generated.as_ptr(), output.buffer as *mut u16, generated.len());
    output.length = (generated.len() * 2) as u16;
    short_name.write_unaligned(output);
    STATUS_SUCCESS
}

/// `NTSTATUS RtlDecompressBuffer(USHORT Format, PUCHAR, ULONG, PUCHAR, ULONG, PULONG FinalSize)`.
unsafe extern "win64" fn decompress_buffer(
    format: u16,
    uncompressed: *mut u8,
    uncompressed_size: u32,
    compressed: *const u8,
    compressed_size: u32,
    final_size: *mut u32,
) -> u32 {
    if uncompressed.is_null() || compressed.is_null() {
        return STATUS_INVALID_PARAMETER as u32;
    }
    let output = core::slice::from_raw_parts_mut(uncompressed, uncompressed_size as usize);
    let input = core::slice::from_raw_parts(compressed, compressed_size as usize);
    match nt_rtl::compression::decompress_buffer(format, output, input) {
        Ok(written) => {
            final_size.write_unaligned(written as u32);
            0
        }
        Err(status) => status,
    }
}

/// `NTSTATUS IoCheckEaBufferValidity(PFILE_FULL_EA_INFORMATION, ULONG Length, PULONG ErrorOffset)`.
unsafe extern "win64" fn check_ea_buffer(list: *const u8, length: u32, error: *mut u32) -> i32 {
    let list: &[u8] =
        if length == 0 { &[] } else { core::slice::from_raw_parts(list, length as usize) };
    match nt_io_manager::validate_ea_buffer(list) {
        Ok(()) => STATUS_SUCCESS,
        Err(bad) => {
            error.write_unaligned(bad.offset as u32);
            nt_status::NtStatus::EA_LIST_INCONSISTENT.raw()
        }
    }
}

/// `BOOLEAN IoIsOperationSynchronous(PIRP)`.
pub(super) unsafe extern "win64" fn is_synchronous(irp: u64) -> u8 {
    let irp_flags = read_unaligned((irp + 0x10) as *const u32);
    let stack = read_unaligned((irp + 0xB8) as *const u64);
    let file = read_unaligned((stack + 0x30) as *const u64);
    // A request a driver built itself may name no file.
    let file_flags = if file == 0 { 0 } else { read_unaligned((file + 0x50) as *const u32) };
    u8::from(is_operation_synchronous(irp_flags, file_flags))
}

/// `VOID IoGetStackLimits(PULONG_PTR LowLimit, PULONG_PTR HighLimit)`.
unsafe extern "win64" fn stack_limits(low: *mut u64, high: *mut u64) {
    const _: () = assert!(FSD_STACK_FRAMES == FSD_WORKER_STACK_FRAMES);
    let used = current_component_stack().expect("a driver runs on one of its stacks");
    low.write_unaligned(used.end - FSD_STACK_BYTES);
    high.write_unaligned(used.end);
}

/// `MM_SYSTEMSIZE MmQuerySystemSize(VOID)`: `MmLargeSystem`, which is any workstation with 32 MB.
extern "win64" fn system_size() -> u32 { 2 }

/// `BOOLEAN FsRtlAreVolumeStartupApplicationsComplete(VOID)`.
extern "win64" fn boot_programs_ended() -> u8 {
    crate::exec_handler::registry_boot::boot_programs_ended().into()
}

static VPB_SPIN_LOCK: AtomicU64 = AtomicU64::new(0);

/// `VOID IoAcquireVpbSpinLock(PKIRQL)`.
unsafe extern "win64" fn acquire_vpb_lock(old_irql: *mut u8) {
    old_irql.write(hosted_driver_spin_lock::acquire_raise_to_dpc(VPB_SPIN_LOCK.as_ptr() as u64));
}

/// `VOID IoReleaseVpbSpinLock(KIRQL)`.
extern "win64" fn release_vpb_lock(old_irql: u8) {
    hosted_driver_spin_lock::release_restore_irql(VPB_SPIN_LOCK.as_ptr() as u64, old_irql);
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("ExLocalTimeToSystemTime", local_time_to_system_time as *const () as usize as u64);
    reg.bind("ExSystemTimeToLocalTime", system_time_to_local_time as *const () as usize as u64);
    reg.bind("RtlTimeFieldsToTime", time_fields_to_time as *const () as usize as u64);
    reg.bind(
        "RtlTimeToSecondsSince1970",
        time_to_seconds_since_1970 as *const () as usize as u64,
    );
    reg.bind(
        "RtlSecondsSince1970ToTime",
        seconds_since_1970_to_time as *const () as usize as u64,
    );
    reg.bind("ExInitializeZone", initialize_zone as *const () as usize as u64);
    reg.bind("MmIsThisAnNtAsSystem", is_server as *const () as usize as u64);
    // Nothing that a driver has through system addresses is ever paged out.
    reg.bind("MmIsNonPagedSystemAddressValid", s_mm_is_address_valid as *const () as usize as u64);
    reg.bind(
        "RtlFindLeastSignificantBit",
        find_least_significant_bit as *const () as usize as u64,
    );
    reg.bind("MmSizeOfMdl", size_of_mdl as *const () as usize as u64);
    reg.bind("RtlGetOwnerSecurityDescriptor", get_owner as *const () as usize as u64);
    reg.bind("RtlGetGroupSecurityDescriptor", get_group as *const () as usize as u64);
    reg.bind("RtlGetDaclSecurityDescriptor", get_dacl as *const () as usize as u64);
    reg.bind("RtlGetSaclSecurityDescriptor", get_sacl as *const () as usize as u64);
    reg.bind("RtlLengthSecurityDescriptor", descriptor_length as *const () as usize as u64);
    reg.bind("RtlEqualSid", equal_sid as *const () as usize as u64);
    reg.bind("RtlValidRelativeSecurityDescriptor", valid_relative as *const () as usize as u64);
    reg.bind("RtlSelfRelativeToAbsoluteSD", to_absolute as *const () as usize as u64);
    reg.bind("RtlRandomEx", random as *const () as usize as u64);
    reg.bind("RtlNumberOfClearBits", number_of_clear_bits as *const () as usize as u64);
    reg.bind("RtlGenerate8dot3Name", generate_short_name as *const () as usize as u64);
    reg.bind("RtlDecompressBuffer", decompress_buffer as *const () as usize as u64);
    reg.bind("IoCheckEaBufferValidity", check_ea_buffer as *const () as usize as u64);
    reg.bind("IoGetStackLimits", stack_limits as *const () as usize as u64);
    reg.bind("FsRtlAreVolumeStartupApplicationsComplete", boot_programs_ended as *const () as usize as u64);
    reg.bind("MmQuerySystemSize", system_size as *const () as usize as u64);
    reg.bind("IoIsOperationSynchronous", is_synchronous as *const () as usize as u64);
    reg.bind("IoAcquireVpbSpinLock", acquire_vpb_lock as *const () as usize as u64);
    reg.bind("IoReleaseVpbSpinLock", release_vpb_lock as *const () as usize as u64);
}
