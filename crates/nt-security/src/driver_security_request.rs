//! What a driver in its own domain asks the executive to decide: `SeAccessCheck`,
//! `SeAssignSecurity`, `SeOpenObjectAuditAlarm` and `ObSetSecurityObjectByPointer`.
//!
//! The driver sends its arguments, the descriptors' bytes and what its subject context holds. The
//! tokens there are claims: the executive finds the driver's live token at each address, or
//! resolves the retained subject itself, so nothing here is authority.

use alloc::vec::Vec;

use crate::{
    create_token::luid_for_privilege_name, AccessCheckResult, AccessMask, GenericMapping,
    ObjectTypeGuid, ProcessorMode, SecurityAssignmentInheritance,
};

const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
const HEADER_WORDS: usize = 24;
const SUBJECT_AT: usize = 64;

const ASSIGN_EXTENDED: u32 = 1;
const ASSIGN_OBJECT_TYPE: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverSecurityOperation {
    AccessCheck,
    /// `SeAssignSecurity` or, with an extended inheritance, `SeAssignSecurityEx`.
    Assign {
        is_container: bool,
        inheritance: SecurityAssignmentInheritance,
        object_type: Option<ObjectTypeGuid>,
    },
    /// Audit an open that was granted or refused `desired_access`.
    AuditOpen { granted: bool },
    /// Change the security of one of the driver's devices. The message goes with the device in
    /// place of a subject.
    SetDevice,
}

#[derive(Clone, Copy, Debug)]
pub struct DriverSecurityRequest<'a> {
    pub operation: DriverSecurityOperation,
    pub mode: ProcessorMode,
    /// For `SetDevice`, the `SECURITY_INFORMATION` to change.
    pub desired_access: AccessMask,
    pub previously_granted: AccessMask,
    pub mapping: GenericMapping,
    /// The driver's `SECURITY_SUBJECT_CONTEXT`, wherever it keeps it. Zero for `SetDevice`.
    pub subject: [u8; 32],
    /// The object's descriptor for a check, the parent's for an assignment.
    pub object: Option<&'a [u8]>,
    /// The creator's descriptor for an assignment, the object's UTF-16 name for an audit, the new
    /// descriptor for a device; a check has none.
    pub creator: Option<&'a [u8]>,
}

impl<'a> DriverSecurityRequest<'a> {
    pub const HEADER_SIZE: usize = HEADER_WORDS * 4;

    fn header(&self) -> Option<[u32; HEADER_WORDS]> {
        let length = |bytes: Option<&[u8]>| match bytes {
            None => Some(0),
            Some([]) => None,
            Some(bytes) => u32::try_from(bytes.len()).ok(),
        };
        let operation = match self.operation {
            DriverSecurityOperation::AccessCheck if self.creator.is_some() => return None,
            DriverSecurityOperation::AccessCheck => 1,
            DriverSecurityOperation::Assign { is_container: false, .. } => 2,
            DriverSecurityOperation::Assign { is_container: true, .. } => 3,
            // Only an object with a descriptor can ask for an audit.
            DriverSecurityOperation::AuditOpen { .. } if self.object.is_none() => return None,
            DriverSecurityOperation::AuditOpen { granted: false } => 4,
            DriverSecurityOperation::AuditOpen { granted: true } => 5,
            DriverSecurityOperation::SetDevice if self.creator.is_none() => return None,
            DriverSecurityOperation::SetDevice => 6,
        };
        let mut assignment = [0u32; 6];
        if let DriverSecurityOperation::Assign { inheritance, object_type, .. } = self.operation {
            if let SecurityAssignmentInheritance::Extended { flags } = inheritance {
                assignment[0] = ASSIGN_EXTENDED;
                assignment[1] = flags;
            }
            if let Some(guid) = object_type {
                assignment[0] |= ASSIGN_OBJECT_TYPE;
                for (word, bytes) in assignment[2..].iter_mut().zip(guid.as_chunks::<4>().0) {
                    *word = u32::from_le_bytes(*bytes);
                }
            }
        }
        let [options, flags, guid @ ..] = assignment;
        let subject = self.subject.as_chunks::<4>().0;
        let subject = |index: usize| u32::from_le_bytes(subject[index]);
        Some([
            operation,
            u32::from(self.mode == ProcessorMode::UserMode),
            self.desired_access,
            self.previously_granted,
            self.mapping.generic_read,
            self.mapping.generic_write,
            self.mapping.generic_execute,
            self.mapping.generic_all,
            length(self.object)?,
            length(self.creator)?,
            options,
            flags,
            guid[0],
            guid[1],
            guid[2],
            guid[3],
            subject(0),
            subject(1),
            subject(2),
            subject(3),
            subject(4),
            subject(5),
            subject(6),
            subject(7),
        ])
    }

    /// Bytes written, or `None` when the request is malformed or does not fit.
    pub fn encode(&self, output: &mut [u8]) -> Option<usize> {
        let header = self.header()?;
        let object = self.object.unwrap_or(&[]);
        let creator = self.creator.unwrap_or(&[]);
        let creator_at = Self::HEADER_SIZE.checked_add(object.len())?;
        let end = creator_at.checked_add(creator.len())?;
        let output = output.get_mut(..end)?;
        for (bytes, word) in output.chunks_exact_mut(4).zip(header) {
            bytes.copy_from_slice(&word.to_le_bytes());
        }
        output[Self::HEADER_SIZE..creator_at].copy_from_slice(object);
        output[creator_at..].copy_from_slice(creator);
        Some(end)
    }

    /// Read a request that must fill `input` exactly.
    pub fn decode(input: &'a [u8]) -> Option<Self> {
        let (header, body) = input.split_at_checked(Self::HEADER_SIZE)?;
        let word = |index: usize| {
            u32::from_le_bytes(header[index * 4..index * 4 + 4].try_into().unwrap())
        };
        let (object, creator) = body.split_at_checked(word(8) as usize)?;
        if creator.len() != word(9) as usize {
            return None;
        }
        let present = |bytes: &'a [u8]| (!bytes.is_empty()).then_some(bytes);
        let operation = match word(0) {
            1 if creator.is_empty() => DriverSecurityOperation::AccessCheck,
            2 | 3 if word(10) & !(ASSIGN_EXTENDED | ASSIGN_OBJECT_TYPE) == 0 => {
                DriverSecurityOperation::Assign {
                    is_container: word(0) == 3,
                    inheritance: if word(10) & ASSIGN_EXTENDED != 0 {
                        SecurityAssignmentInheritance::Extended { flags: word(11) }
                    } else {
                        SecurityAssignmentInheritance::Legacy
                    },
                    object_type: (word(10) & ASSIGN_OBJECT_TYPE != 0)
                        .then(|| header[48..64].try_into().unwrap()),
                }
            }
            4 | 5 if !object.is_empty() => {
                DriverSecurityOperation::AuditOpen { granted: word(0) == 5 }
            }
            6 if !creator.is_empty() => DriverSecurityOperation::SetDevice,
            _ => return None,
        };
        Some(Self {
            operation,
            mode: match word(1) {
                0 => ProcessorMode::KernelMode,
                1 => ProcessorMode::UserMode,
                _ => return None,
            },
            desired_access: word(2),
            previously_granted: word(3),
            mapping: GenericMapping {
                generic_read: word(4),
                generic_write: word(5),
                generic_execute: word(6),
                generic_all: word(7),
            },
            subject: header[SUBJECT_AT..].try_into().unwrap(),
            object: present(object),
            creator: present(creator),
        })
    }
}

/// The native `PRIVILEGE_SET` a granted check returns, or `None` when it used no privilege.
pub fn used_privilege_set(result: &AccessCheckResult) -> Result<Option<Vec<u8>>, u32> {
    const PRIVILEGE_SET_ALL_NECESSARY: u32 = 1;
    const SE_PRIVILEGE_USED_FOR_ACCESS: u32 = 0x8000_0000;
    if result.privileges_used.is_empty() {
        return Ok(None);
    }
    let count = result.privileges_used.len();
    let mut set = Vec::new();
    set.try_reserve_exact(8 + count * 12).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    set.extend((count as u32).to_le_bytes());
    set.extend(PRIVILEGE_SET_ALL_NECESSARY.to_le_bytes());
    for name in &result.privileges_used {
        let luid = luid_for_privilege_name(name).expect("a check uses only well-known privileges");
        set.extend(luid.low.to_le_bytes());
        set.extend(luid.high.to_le_bytes());
        set.extend(SE_PRIVILEGE_USED_FOR_ACCESS.to_le_bytes());
    }
    Ok(Some(set))
}

#[cfg(test)]
#[path = "driver_security_request_tests.rs"]
mod tests;
