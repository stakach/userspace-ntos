//! Handle attributes requested through `OBJECT_ATTRIBUTES` when a handle is created.
//!
//! NT gives a new handle the `OBJ_INHERIT` attribute of the request that created it
//! (`ObpCreateHandle`), so `GetHandleInformation` reports `HANDLE_FLAG_INHERIT` and
//! `ObInitProcess` copies it into a child created with inheritance.

use crate::{Handle, HandleFlags, HandleObject, HandleReservation, ProcessId, ProcessManager};

const OBJ_PROTECT_CLOSE: u32 = 0x1;
const OBJ_INHERIT: u32 = 0x2;

impl HandleFlags {
    /// The attributes of a handle among `OBJ_*` ones. The others describe an open or an object.
    pub fn from_object_attributes(attributes: u32) -> Self {
        Self {
            inherit: attributes & OBJ_INHERIT != 0,
            protect_from_close: attributes & OBJ_PROTECT_CLOSE != 0,
        }
    }

    /// The `OBJ_*` attributes of the handle.
    pub fn object_attributes(self) -> u32 {
        let protect = if self.protect_from_close { OBJ_PROTECT_CLOSE } else { 0 };
        let inherit = if self.inherit { OBJ_INHERIT } else { 0 };
        protect | inherit
    }
}

fn handle_flags(attributes: u32) -> HandleFlags {
    HandleFlags { inherit: attributes & OBJ_INHERIT != 0, protect_from_close: false }
}

impl ProcessManager {
    /// Reserve a handle slot for an object opened with `attributes`
    /// (`OBJECT_ATTRIBUTES.Attributes`). The handle bound into the reservation carries the
    /// attributes' handle flags.
    pub fn try_reserve_handle_slot_for_attributes(
        &mut self,
        pid: ProcessId,
        attributes: u32,
    ) -> Result<HandleReservation, u32> {
        self.try_reserve_handle_slot_with_flags(pid, handle_flags(attributes))
    }

    /// Insert a handle to `object` for a request with `attributes`.
    pub fn insert_handle_for_attributes(
        &mut self,
        pid: ProcessId,
        object: HandleObject,
        granted_access: u32,
        attributes: u32,
    ) -> Result<Handle, u32> {
        let handle = self.insert_handle(pid, object, granted_access)?;
        self.set_requested_handle_attributes(pid, handle, attributes)?;
        Ok(handle)
    }

    /// Give a handle that is not yet known to its process the attributes of the request it
    /// answers.
    pub fn set_requested_handle_attributes(
        &mut self,
        pid: ProcessId,
        handle: Handle,
        attributes: u32,
    ) -> Result<(), u32> {
        self.set_handle_flags(pid, handle, handle_flags(attributes))
    }
}
