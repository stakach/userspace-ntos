//! Value-only identity for a pinned LiberNT USER cursor object.
//!
//! A resource ID describes the queue's registered cursor. It does not identify the
//! physical pointer: win32k may substitute APPSTARTING for ARROW while its timer runs.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CursorResourceSnapshot {
    pub queue_cursor: u64,
    pub entry_index: u64,
    pub entry_object: u64,
    pub entry_type: u8,
    pub entry_flags: u8,
    pub entry_generation: u16,
    pub object_handle: u64,
    /// UNICODE_STRING.Buffer, read as a scalar. Named resources are not dereferenced.
    pub resource_name: u64,
    pub resource_type: u16,
    pub resource_flags: u32,
    pub module_atom: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorResourceName {
    Arrow,
    Wait,
    AppStarting,
    Other(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CursorResourceIdentity {
    pub handle: u64,
    pub resource_id: u16,
    pub name: CursorResourceName,
    pub module_atom: u16,
    pub flags: u32,
}

/// Requires an exact, live TYPE_CURSOR handle entry and numeric RT_CURSOR resource.
/// The caller must pin the queue, object, table and entry, and revalidate mutable fields.
pub fn classify_cursor_resource(
    snapshot: CursorResourceSnapshot,
) -> Option<CursorResourceIdentity> {
    // Pinned LiberNT ntuser.h/object.c and winuser.h (AMD64 USER handle ABI).
    const FIRST_USER_HANDLE: u64 = 0x20;
    const LAST_USER_HANDLE: u64 = 0xffef;
    const TYPE_CURSOR: u8 = 3;
    const HANDLEENTRY_INDESTROY: u8 = 2;
    const RT_CURSOR: u16 = 1;
    const CURSORF_FROMRESOURCE: u32 = 1;

    let Some(low) = snapshot
        .entry_index
        .checked_mul(2)
        .and_then(|offset| FIRST_USER_HANDLE.checked_add(offset))
    else {
        return None;
    };
    if low > LAST_USER_HANDLE
        || snapshot.queue_cursor == 0
        || snapshot.entry_object != snapshot.queue_cursor
        || snapshot.entry_type != TYPE_CURSOR
        || snapshot.entry_flags & HANDLEENTRY_INDESTROY != 0
        || snapshot.entry_generation == 0
        || snapshot.entry_generation >= 0x8000
        || snapshot.object_handle != (low | ((snapshot.entry_generation as u64) << 16))
        || snapshot.resource_name == 0
        || snapshot.resource_name > u16::MAX as u64
        || snapshot.resource_type != RT_CURSOR
        || snapshot.resource_flags & CURSORF_FROMRESOURCE == 0
    {
        return None;
    }
    let resource_id = snapshot.resource_name as u16;
    let name = match resource_id {
        32512 => CursorResourceName::Arrow,
        32514 => CursorResourceName::Wait,
        32650 => CursorResourceName::AppStarting,
        other => CursorResourceName::Other(other),
    };
    Some(CursorResourceIdentity {
        handle: snapshot.object_handle,
        resource_id,
        name,
        module_atom: snapshot.module_atom,
        flags: snapshot.resource_flags,
    })
}
