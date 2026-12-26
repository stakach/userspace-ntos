//! Device object security: the descriptor `IoCreateDevice` gives a device
//! (`IopCreateDefaultDeviceSecurityDescriptor`, `io/iomgr/device.c`) and the check
//! `IopParseDevice` makes when one is opened (`io/iomgr/file.c`).

use super::bootstrap_directory_security::{directory_template, ADMIN, RESTRICTED, SYSTEM, WORLD};
use crate::{CapturedSubjectTokens, ProcessorMode, SecurityAssignmentAudit, FILE_GENERIC_MAPPING};
use alloc::vec::Vec;

const FILE_TRAVERSE: u32 = 0x20;
const FILE_FLOPPY_DISKETTE: u32 = 0x04;
const FILE_DEVICE_SECURE_OPEN: u32 = 0x100;

const CD_ROM: u32 = 0x02;
const CD_ROM_FILE_SYSTEM: u32 = 0x03;
const DFS_FILE_SYSTEM: u32 = 0x35;
const DISK: u32 = 0x07;
const DISK_FILE_SYSTEM: u32 = 0x08;
const FILE_SYSTEM: u32 = 0x09;
const MASS_STORAGE: u32 = 0x2d;
const NETWORK: u32 = 0x12;
const NETWORK_FILE_SYSTEM: u32 = 0x14;
const TAPE_FILE_SYSTEM: u32 = 0x20;
const VIRTUAL_DISK: u32 = 0x24;

/// The self-relative descriptor of a volume's `System Volume Information` folder: full control
/// for the system, inherited by everything below it, and nothing for anyone else
/// (`RtlpSysVolCreateSecurityDescriptor`, `sdk/lib/rtl/sysvol.c`).
#[rustfmt::skip]
pub const SYSTEM_VOLUME_FOLDER_DESCRIPTOR: [u8; 48] = [
    1, 0, 0x04, 0x80,       // revision; SE_DACL_PRESENT | SE_SELF_RELATIVE
    0, 0, 0, 0,             // no owner
    0, 0, 0, 0,             // no group
    0, 0, 0, 0,             // no SACL
    20, 0, 0, 0,            // DACL offset
    2, 0, 28, 0, 1, 0, 0, 0, // ACL: one entry
    0, 3, 20, 0,            // allow; object and container inherit
    0xff, 0xff, 0x1f, 0,    // STANDARD_RIGHTS_ALL | SPECIFIC_RIGHTS_ALL
    1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0, // S-1-5-18
];

/// What `IopParseDevice` looks at on the device being opened.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DeviceOpenTarget {
    pub device_type: u32,
    pub characteristics: u32,
    /// The path names the device itself, with nothing after it.
    pub device_itself: bool,
}

/// The descriptor a device starts with when its driver names none.
pub fn default_device_security_descriptor(
    device_type: u32,
    characteristics: u32,
    named: bool,
) -> Result<Vec<u8>, u32> {
    let file_system = matches!(
        device_type,
        TAPE_FILE_SYSTEM | CD_ROM_FILE_SYSTEM | DISK_FILE_SYSTEM | FILE_SYSTEM
    );
    let storage_or_network = matches!(
        device_type,
        VIRTUAL_DISK | MASS_STORAGE | CD_ROM | DISK | DFS_FILE_SYSTEM | NETWORK
            | NETWORK_FILE_SYSTEM
    );
    let floppy = named && characteristics & FILE_FLOPPY_DISKETTE != 0;
    if file_system || (storage_or_network && !floppy) {
        // SePublicDefaultUnrestrictedDacl; everyone may also read a CD-ROM.
        let world = if device_type == CD_ROM {
            crate::GENERIC_EXECUTE | crate::GENERIC_READ
        } else {
            crate::GENERIC_EXECUTE
        };
        directory_template(&[
            (WORLD.as_slice(), world, 0),
            (SYSTEM.as_slice(), crate::GENERIC_ALL, 0),
            (ADMIN.as_slice(), crate::GENERIC_ALL, 0),
            (
                RESTRICTED.as_slice(),
                crate::GENERIC_READ | crate::GENERIC_EXECUTE | crate::READ_CONTROL,
                0,
            ),
        ])
    } else {
        // SePublicOpenUnrestrictedDacl.
        directory_template(&[
            (WORLD.as_slice(), crate::GENERIC_ALL, 0),
            (SYSTEM.as_slice(), crate::GENERIC_ALL, 0),
            (ADMIN.as_slice(), crate::GENERIC_ALL, 0),
            (RESTRICTED.as_slice(), crate::GENERIC_READ | crate::GENERIC_EXECUTE, 0),
        ])
    }
}

/// Give a new device its owner and group, and `creator`'s DACL with its generic rights mapped.
pub fn assign_device_security(
    subject: &CapturedSubjectTokens<'_>,
    creator: &[u8],
    audit: &mut SecurityAssignmentAudit,
) -> Result<Vec<u8>, u32> {
    crate::object_security::assign(
        subject,
        Some(creator),
        None,
        ProcessorMode::KernelMode,
        &FILE_GENERIC_MAPPING,
        false,
        audit,
    )
}

/// The access a kernel-mode open of any file gets: what it asks for, without looking at the
/// file's security.
pub fn kernel_file_access(desired_access: u32) -> u32 {
    crate::access::kernel_access_grant(desired_access, &FILE_GENERIC_MAPPING).granted_access
}

/// The access an open of `target` gets, or the status it fails with. Only an open by absolute
/// path is checked: one relative to an open file was checked when that file was opened.
pub fn authorize_device_open(
    subject: &CapturedSubjectTokens<'_>,
    descriptor: &[u8],
    target: DeviceOpenTarget,
    desired_access: u32,
    mode: ProcessorMode,
) -> Result<u32, u32> {
    if mode == ProcessorMode::KernelMode {
        return Ok(desired_access);
    }
    let check = |access| {
        let result = crate::object_security::authorize(
            subject,
            descriptor,
            access,
            mode,
            &FILE_GENERIC_MAPPING,
        )?;
        if result.status == crate::STATUS_SUCCESS {
            Ok(result.granted_access)
        } else {
            Err(result.status)
        }
    };
    if target.device_itself || target.characteristics & FILE_DEVICE_SECURE_OPEN != 0 {
        return check(desired_access);
    }
    // Bypassing traverse checks does not extend to the raw disks.
    let (token, _) = subject.effective_token();
    if matches!(target.device_type, DISK | CD_ROM)
        || !token.has_privilege(crate::token::SE_CHANGE_NOTIFY)
    {
        check(FILE_TRAVERSE)?;
    }
    Ok(desired_access)
}

#[cfg(test)]
#[path = "device_object_security_tests.rs"]
mod tests;
