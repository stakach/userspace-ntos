//! Admission and matching for one keyed-event rendezvous.
//!
//! The native boundary resolves a process-local handle to a live object before calling this
//! contract. A parked Reply retains the admitted value, so a matching operation must name the
//! same object generation, process incarnation and key, from the opposite side.

use crate::process_identity::ProcessIdentity;

pub const KEYEDEVENT_WAIT: u32 = 0x1;
pub const KEYEDEVENT_WAKE: u32 = 0x2;
pub const DEFAULT_KEYED_EVENT_PATH: &[u8] = b"\\KernelObjects\\CritSecOutOfMemoryEvent";
pub const DEFAULT_KEYED_EVENT_LEAF: &[u8] = b"CritSecOutOfMemoryEvent";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyedEventSide {
    Wait,
    Release,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyedEventAdmissionError {
    InvalidKey,
    InvalidObject,
    InvalidProcess,
    AccessDenied,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyedEventRendezvous {
    object_identity: u64,
    process: ProcessIdentity,
    key: u64,
    side: KeyedEventSide,
}

impl KeyedEventRendezvous {
    /// `granted_access` comes from the captured process handle, not the requested mask.
    pub fn admit(
        object_identity: u64,
        process: ProcessIdentity,
        key: u64,
        granted_access: u32,
        side: KeyedEventSide,
    ) -> Result<Self, KeyedEventAdmissionError> {
        if key & 1 != 0 {
            return Err(KeyedEventAdmissionError::InvalidKey);
        }
        if object_identity == 0 {
            return Err(KeyedEventAdmissionError::InvalidObject);
        }
        if !process.is_valid() {
            return Err(KeyedEventAdmissionError::InvalidProcess);
        }
        let required = match side {
            KeyedEventSide::Wait => KEYEDEVENT_WAIT,
            KeyedEventSide::Release => KEYEDEVENT_WAKE,
        };
        if granted_access & required != required {
            return Err(KeyedEventAdmissionError::AccessDenied);
        }
        Ok(Self {
            object_identity,
            process,
            key,
            side,
        })
    }

    pub const fn object_identity(self) -> u64 {
        self.object_identity
    }

    pub const fn process(self) -> ProcessIdentity {
        self.process
    }

    pub const fn key(self) -> u64 {
        self.key
    }

    pub const fn side(self) -> KeyedEventSide {
        self.side
    }

    pub fn pairs_with(self, other: Self) -> bool {
        self.object_identity == other.object_identity
            && self.process == other.process
            && self.key == other.key
            && self.side != other.side
    }
}

/// The named-create decision uses a resolved ObjectNamespace entry; it owns no second catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamedKeyedEventAdmission {
    Create,
    Open(u64),
}

pub fn admit_named_create(
    existing: Option<(u8, u64)>, keyed_kind: u8, attributes: u32,
) -> Result<NamedKeyedEventAdmission, u32> {
    let Some((kind, identity)) = existing else { return Ok(NamedKeyedEventAdmission::Create); };
    if kind != keyed_kind { return Err(0xC000_0024); } // STATUS_OBJECT_TYPE_MISMATCH
    if attributes & 0x80 == 0 { return Err(0xC000_0035); } // STATUS_OBJECT_NAME_COLLISION
    if identity == 0 { return Err(0xC000_0008); }
    Ok(NamedKeyedEventAdmission::Open(identity))
}

pub fn admit_named_open(existing: Option<(u8, u64)>, keyed_kind: u8) -> Result<u64, u32> {
    let (kind, identity) = existing.ok_or(0xC000_0034u32)?; // STATUS_OBJECT_NAME_NOT_FOUND
    if kind != keyed_kind { return Err(0xC000_0024); }
    if identity == 0 { return Err(0xC000_0008); }
    Ok(identity)
}

pub fn admit_default_object(
    existing: Option<(u8, u64, bool)>, keyed_kind: u8,
) -> Result<u64, u32> {
    let (kind, identity, permanent) = existing.ok_or(0xC000_0008u32)?;
    if kind != keyed_kind || identity == 0 || !permanent { return Err(0xC000_0008); }
    Ok(identity)
}
