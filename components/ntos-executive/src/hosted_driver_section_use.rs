//! `MmFlushImageSection`, `MmCanFileBeTruncated` and `MmDoesFileHaveUserWritableReferences` for a
//! driver's files. The driver names a file by
//! its `SECTION_OBJECT_POINTERS`; root, which has the sections, knows which file that is from the
//! moment one is made.

use super::*;
use nt_memory_manager::file_section_use::FlushFor;
use nt_memory_manager::section_pointer_files::SectionPointerFiles;
use nt_memory_manager::SectionFileIdentity;
use nt_status::NtStatus;

const OP_FLUSH_IMAGE: u64 = 1;
const OP_CAN_TRUNCATE: u64 = 2;
const OP_WRITERS: u64 = 3;

const FILE_SECTION_OBJECT_POINTER: u64 = 0x28;
const MM_FLUSH_FOR_DELETE: u64 = 0;
const MM_FLUSH_FOR_WRITE: u64 = 1;

// --- in the driver ---

unsafe fn ask(operation: u64, pointers: u64, argument: u64) -> Option<u64> {
    let (info, status, answer, _, _) = call_on4_raw(
        (FSD_SERVICE_SECTION_USE_LABEL << 12) | 4, operation, pointers, argument, 0);
    (info == 2 && status as u32 as i32 == STATUS_SUCCESS).then_some(answer)
}

/// Without a well-formed answer nobody may change the file.
unsafe fn may(operation: u64, pointers: u64, argument: u64) -> u8 {
    (ask(operation, pointers, argument) == Some(1)).into()
}

/// `BOOLEAN MmFlushImageSection(PSECTION_OBJECT_POINTERS, MMFLUSH_TYPE)`.
unsafe extern "win64" fn flush_image_section(pointers: u64, flush_type: u32) -> u8 {
    may(OP_FLUSH_IMAGE, pointers, u64::from(flush_type))
}

/// `BOOLEAN MmCanFileBeTruncated(PSECTION_OBJECT_POINTERS, PLARGE_INTEGER NewFileSize)`. Without a
/// size the file is about to be deleted.
unsafe extern "win64" fn can_file_be_truncated(pointers: u64, new_size: u64) -> u8 {
    let size = if new_size == 0 { 0 } else { read_unaligned(new_size as *const u64) };
    may(OP_CAN_TRUNCATE, pointers, size)
}

/// `ULONG MmDoesFileHaveUserWritableReferences(PSECTION_OBJECT_POINTERS)`. Without an answer
/// somebody may be writing.
unsafe extern "win64" fn writable_references(pointers: u64) -> u32 {
    ask(OP_WRITERS, pointers, 0).map_or(1, |writers| writers as u32)
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("MmFlushImageSection", flush_image_section as *const () as usize as u64);
    reg.bind("MmDoesFileHaveUserWritableReferences", writable_references as *const () as usize as u64);
    reg.bind("MmCanFileBeTruncated", can_file_be_truncated as *const () as usize as u64);
}

// --- in root ---

static mut FILES: SectionPointerFiles<HostedDomainIdentity> = SectionPointerFiles::new();

/// Before a section of `file` is made from the File `file_id`: remember by which pointers its
/// drivers know it. A volume of the executive has no FILE_OBJECT and asks by the file itself.
pub(crate) unsafe fn record_section_file(
    file_id: u64,
    file: SectionFileIdentity,
) -> Result<(), u32> {
    let _durable = crate::allocator::enter_durable();
    let files = &mut *core::ptr::addr_of_mut!(FILES);
    let identities = io_manager_mut()
        .hosted_file_identities(FileId(file_id))
        .map_err(|status| status.raw() as u32)?;
    for identity in identities {
        let Some((index, inst)) = driver_instances().and_then(|instances| {
            instances.iter().copied().enumerate().find(|(_, inst)| {
                inst.used && instance_domain_identity(*inst) == Some(identity.domain())
            })
        }) else {
            continue;
        };
        let Some(object) = component_to_exec_va_for_instance(
            index, inst, identity.address(), WDM_X64_FILE_OBJECT_SIZE as u64,
        ) else {
            crate::print_str(b"[section-file-object] instance/address=");
            crate::print_u64(index as u64);
            crate::print_str(b"/0x");
            crate::print_hex_u64(identity.address());
            crate::print_str(b" is not in the driver's memory\n");
            return Err(STATUS_INVALID_HANDLE as u32);
        };
        let pointers = read_volatile((object + FILE_SECTION_OBJECT_POINTER) as *const u64);
        let has_sections = |file| crate::mapped_file_checks::file_use().has_sections(file);
        if pointers != 0 && !files.record(identity.domain(), pointers, file, has_sections) {
            return Err(STATUS_INSUFFICIENT_RESOURCES as u32);
        }
    }
    Ok(())
}

pub(crate) unsafe fn service(
    channel: &PumpChannel,
    reply_cap: u64,
    badge: u64,
    words: [u64; 4],
) -> (i32, u64) {
    match serve(channel, reply_cap, badge, words) {
        Ok(answer) => (STATUS_SUCCESS, answer),
        Err(status) => (status.raw(), 0),
    }
}

unsafe fn serve(
    channel: &PumpChannel,
    reply_cap: u64,
    badge: u64,
    [operation, pointers, argument, reserved]: [u64; 4],
) -> Result<u64, NtStatus> {
    let (index, inst) = instance_for_pump_channel(channel, reply_cap)
        .ok_or(NtStatus::ACCESS_DENIED)?;
    let domain = instance_domain_identity(inst).ok_or(NtStatus::ACCESS_DENIED)?;
    hosted_driver_caller(index, inst, badge).ok_or(NtStatus::ACCESS_DENIED)?;
    if reserved != 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let file = (*core::ptr::addr_of!(FILES)).file(domain, pointers);
    let sections = crate::mapped_file_checks::file_use();
    let flush = |purpose| file.is_none_or(|file| sections.flush_image(file, purpose)).into();
    Ok(match (operation, argument) {
        (OP_FLUSH_IMAGE, MM_FLUSH_FOR_DELETE) => flush(FlushFor::Delete),
        (OP_FLUSH_IMAGE, MM_FLUSH_FOR_WRITE) => flush(FlushFor::Write),
        (OP_CAN_TRUNCATE, size) if i64::try_from(size).is_ok() => {
            file.is_none_or(|file| sections.can_be_truncated(file, size)).into()
        }
        (OP_WRITERS, 0) => file.map_or(0, |file| sections.writers(file)).into(),
        _ => return Err(NtStatus::INVALID_PARAMETER),
    })
}
