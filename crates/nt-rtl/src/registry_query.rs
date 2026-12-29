//! `RtlQueryRegistryValues`: the walk over the caller's table. Opening keys and reading values is
//! left to a [`RegistrySource`].

use alloc::vec::Vec;
use core::ptr::{copy_nonoverlapping, read_unaligned, write_unaligned};

const SUBKEY: u32 = 0x001;
const TOPKEY: u32 = 0x002;
const REQUIRED: u32 = 0x004;
const NOVALUE: u32 = 0x008;
const NOEXPAND: u32 = 0x010;
const DIRECT: u32 = 0x020;
const DELETE: u32 = 0x040;
const NOSTRING: u32 = 0x080;
const TYPECHECK: u32 = 0x100;
/// With `TYPECHECK` the top byte of `DefaultType` is the type the caller expects.
const TYPECHECK_SHIFT: u32 = 24;

const REG_NONE: u32 = 0;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_MULTI_SZ: u32 = 7;

const STATUS_SUCCESS: i32 = 0;
const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001A_u32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xC000_000D_u32 as i32;
const STATUS_NO_MEMORY: i32 = 0xC000_0017_u32 as i32;
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32 as i32;
const STATUS_OBJECT_TYPE_MISMATCH: i32 = 0xC000_0024_u32 as i32;
const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;

/// `RTL_QUERY_REGISTRY_TABLE` of 64-bit Windows.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct QueryTableEntry {
    pub query_routine: u64,
    pub flags: u32,
    pub name: u64,
    pub entry_context: u64,
    pub default_type: u32,
    pub default_data: u64,
    pub default_length: u32,
}

pub struct RegistryValue {
    /// Without a terminator. Only an enumeration has to fill it in.
    pub name: Vec<u16>,
    pub value_type: u32,
    pub data: Vec<u8>,
}

/// The arguments of an `RTL_QUERY_REGISTRY_ROUTINE`, in its order.
pub struct QueryCallback {
    pub name: u64,
    pub value_type: u32,
    pub data: u64,
    pub length: u32,
    pub context: u64,
    pub entry_context: u64,
}

/// The registry as the caller sees it, and what else depends on whose address space this is.
/// Names are the caller's NUL-terminated strings.
pub trait RegistrySource {
    /// Open the key `name` below `parent`.
    fn open(&mut self, parent: u64, name: u64) -> Result<u64, i32>;
    fn close(&mut self, key: u64);
    fn query(&mut self, key: u64, name: u64) -> Result<RegistryValue, i32>;
    /// `STATUS_NO_MORE_ENTRIES` behind the last one.
    fn enumerate(&mut self, key: u64, index: u32) -> Result<RegistryValue, i32>;
    fn delete(&mut self, key: u64, name: u64) -> i32;
    /// Replace the `%variables%` in `text`, which has no terminator.
    fn expand(&mut self, text: &[u16]) -> Result<Vec<u16>, i32>;
    /// Storage the caller frees with `RtlFreeUnicodeString`; 0 if there is none.
    fn allocate_string(&mut self, bytes: usize) -> u64;
    /// # Safety
    /// `routine` is a query routine of the caller.
    unsafe fn call(&mut self, routine: u64, arguments: &QueryCallback) -> i32;
}

/// Work through the table at `table` with `top` as the key it starts from. The caller closes `top`.
///
/// # Safety
/// `table` is an `RTL_QUERY_REGISTRY_TABLE` array as `RtlQueryRegistryValues` takes it.
pub unsafe fn query_registry_values(
    source: &mut impl RegistrySource,
    top: u64,
    table: *const QueryTableEntry,
    context: u64,
) -> i32 {
    let mut key = top;
    let mut status = STATUS_SUCCESS;
    let mut next = table;
    while status >= 0 {
        let entry = read_unaligned(next);
        next = next.add(1);
        if entry.query_routine == 0 && entry.flags & (SUBKEY | DIRECT) == 0 {
            break;
        }
        if entry.flags & DIRECT != 0
            && (entry.name == 0 || entry.flags & SUBKEY != 0 || entry.query_routine != 0)
        {
            status = STATUS_INVALID_PARAMETER;
            break;
        }
        if entry.flags & (TOPKEY | SUBKEY) != 0 && key != top {
            source.close(key);
            key = top;
        }
        status = if entry.flags & SUBKEY != 0 {
            if entry.name == 0 {
                STATUS_INVALID_PARAMETER
            } else {
                match source.open(top, entry.name) {
                    Ok(subkey) => {
                        key = subkey;
                        if entry.query_routine == 0 {
                            STATUS_SUCCESS
                        } else {
                            every_value(source, key, &entry, context)
                        }
                    }
                    Err(status) => status,
                }
            }
        } else if entry.name != 0 {
            one_value(source, key, &entry, context)
        } else if entry.flags & NOVALUE != 0 {
            let nothing = QueryCallback {
                name: 0,
                value_type: REG_NONE,
                data: 0,
                length: 0,
                context,
                entry_context: entry.entry_context,
            };
            source.call(entry.query_routine, &nothing)
        } else {
            every_value(source, key, &entry, context)
        };
    }
    if key != top {
        source.close(key);
    }
    status
}

unsafe fn one_value(
    source: &mut impl RegistrySource,
    key: u64,
    entry: &QueryTableEntry,
    context: u64,
) -> i32 {
    match source.query(key, entry.name) {
        Ok(value) => {
            let status = deliver(source, entry, entry.name, Some(&value), context);
            if status >= 0 && entry.flags & DELETE != 0 {
                source.delete(key, entry.name);
            }
            status
        }
        Err(STATUS_OBJECT_NAME_NOT_FOUND) => deliver(source, entry, entry.name, None, context),
        Err(status) => status,
    }
}

unsafe fn every_value(
    source: &mut impl RegistrySource,
    key: u64,
    entry: &QueryTableEntry,
    context: u64,
) -> i32 {
    let mut index = 0;
    let mut found = false;
    loop {
        let mut value = match source.enumerate(key, index) {
            Ok(value) => value,
            Err(STATUS_NO_MORE_ENTRIES) if !found && entry.flags & REQUIRED != 0 => {
                return STATUS_OBJECT_NAME_NOT_FOUND;
            }
            Err(STATUS_NO_MORE_ENTRIES) => return STATUS_SUCCESS,
            Err(status) => return status,
        };
        found = true;
        value.name.push(0);
        let name = value.name.as_ptr() as u64;
        let mut status = deliver(source, entry, name, Some(&value), context);
        // The values behind a deleted one move up.
        if status >= 0 && entry.flags & DELETE != 0 {
            status = source.delete(key, name);
        } else {
            index += 1;
        }
        if status < 0 {
            return status;
        }
    }
}

/// Give the value, or the default when there is none, to the entry's routine or its buffer.
unsafe fn deliver(
    source: &mut impl RegistrySource,
    entry: &QueryTableEntry,
    name: u64,
    value: Option<&RegistryValue>,
    context: u64,
) -> i32 {
    let checks_type = entry.flags & (DIRECT | TYPECHECK) == DIRECT | TYPECHECK;
    let default_type = if checks_type {
        entry.default_type & ((1 << TYPECHECK_SHIFT) - 1)
    } else {
        entry.default_type
    };
    let value = value.filter(|value| {
        value.value_type != REG_NONE && !(value.data.is_empty() && value.value_type == default_type)
    });
    let (value_type, data, length) = match value {
        Some(value) => (
            value.value_type,
            value.data.as_ptr() as u64,
            value.data.len(),
        ),
        None if default_type == REG_NONE => {
            return if entry.flags & REQUIRED != 0 {
                STATUS_OBJECT_NAME_NOT_FOUND
            } else {
                STATUS_SUCCESS
            };
        }
        None => (
            default_type,
            entry.default_data,
            default_length(default_type, entry),
        ),
    };
    let is_string = matches!(value_type, REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ);
    if checks_type && value_type != entry.default_type >> TYPECHECK_SHIFT
        || entry.flags & (DIRECT | NOSTRING) == DIRECT | NOSTRING && is_string
    {
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    if entry.flags & NOEXPAND == 0 {
        if value_type == REG_MULTI_SZ {
            return each_string(source, entry, name, data, length, context);
        }
        if value_type == REG_EXPAND_SZ && length >= 2 {
            let text: Vec<u16> = (0..length / 2 - 1)
                .map(|at| read_unaligned((data as *const u16).add(at)))
                .collect();
            if text.contains(&u16::from(b'%')) {
                let mut text = match source.expand(&text) {
                    Ok(text) => text,
                    Err(status) => return status,
                };
                text.push(0);
                return hand_over(
                    source,
                    entry,
                    entry.entry_context,
                    name,
                    REG_SZ,
                    text.as_ptr() as u64,
                    text.len() * 2,
                    context,
                );
            }
        }
    }
    hand_over(
        source,
        entry,
        entry.entry_context,
        name,
        value_type,
        data,
        length,
        context,
    )
}

/// A default string may come without its length.
unsafe fn default_length(default_type: u32, entry: &QueryTableEntry) -> usize {
    let text = entry.default_data as *const u16;
    if entry.default_length != 0 || text.is_null() {
        return entry.default_length as usize;
    }
    let string = |mut at: usize| {
        while read_unaligned(text.add(at)) != 0 {
            at += 1;
        }
        at + 1
    };
    match default_type {
        REG_SZ | REG_EXPAND_SZ => string(0) * 2,
        REG_MULTI_SZ => {
            let mut at = 0;
            while read_unaligned(text.add(at)) != 0 {
                at = string(at);
            }
            (at + 1) * 2
        }
        _ => 0,
    }
}

/// Each string of a `REG_MULTI_SZ` is delivered as a `REG_SZ`. Direct ones go to consecutive
/// `UNICODE_STRING`s; one that does not fit is passed over.
unsafe fn each_string(
    source: &mut impl RegistrySource,
    entry: &QueryTableEntry,
    name: u64,
    data: u64,
    length: usize,
    context: u64,
) -> i32 {
    let units = length / 2;
    let unit = |at: usize| read_unaligned((data as *const u16).add(at));
    let mut entry_context = entry.entry_context;
    let mut start = 0;
    while start < units && unit(start) != 0 {
        let mut string: Vec<u16> = (start..units)
            .map(unit)
            .take_while(|unit| *unit != 0)
            .collect();
        string.push(0);
        start += string.len();
        let status = hand_over(
            source,
            entry,
            entry_context,
            name,
            REG_SZ,
            string.as_ptr() as u64,
            string.len() * 2,
            context,
        );
        if status < 0 && status != STATUS_BUFFER_TOO_SMALL {
            return status;
        }
        if entry.flags & DIRECT != 0 {
            entry_context += 16;
        }
    }
    STATUS_SUCCESS
}

#[allow(clippy::too_many_arguments)]
unsafe fn hand_over(
    source: &mut impl RegistrySource,
    entry: &QueryTableEntry,
    entry_context: u64,
    name: u64,
    value_type: u32,
    data: u64,
    length: usize,
    context: u64,
) -> i32 {
    if entry.flags & DIRECT != 0 {
        return store(source, entry_context, value_type, data as *const u8, length);
    }
    let arguments = QueryCallback {
        name,
        value_type,
        data,
        length: length as u32,
        context,
        entry_context,
    };
    source.call(entry.query_routine, &arguments)
}

/// A direct query: a string into the `UNICODE_STRING` at `to`, up to four bytes as they are, and
/// anything longer into a buffer that says its own size first.
unsafe fn store(
    source: &mut impl RegistrySource,
    to: u64,
    value_type: u32,
    data: *const u8,
    length: usize,
) -> i32 {
    if matches!(value_type, REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ) {
        let length = length.min(usize::from(u16::MAX) & !1);
        let mut buffer = read_unaligned((to + 8) as *const u64);
        if buffer == 0 {
            buffer = source.allocate_string(length.max(2));
            if buffer == 0 {
                return STATUS_NO_MEMORY;
            }
            write_unaligned((to + 8) as *mut u64, buffer);
            write_unaligned((to + 2) as *mut u16, length as u16);
        } else if length > usize::from(read_unaligned((to + 2) as *const u16)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        copy_nonoverlapping(data, buffer as *mut u8, length);
        write_unaligned(to as *mut u16, length.saturating_sub(2) as u16);
        return STATUS_SUCCESS;
    }
    if length > 4 {
        let size = read_unaligned(to as *const i32);
        if size < 0 {
            if (size.unsigned_abs() as usize) < length {
                return STATUS_BUFFER_TOO_SMALL;
            }
        } else if value_type != REG_BINARY {
            if (size as usize) < length + 8 {
                return STATUS_BUFFER_TOO_SMALL;
            }
            write_unaligned(to as *mut u32, length as u32);
            write_unaligned((to + 4) as *mut u32, value_type);
            copy_nonoverlapping(data, (to + 8) as *mut u8, length);
            return STATUS_SUCCESS;
        }
    }
    if length != 0 && to != data as u64 {
        copy_nonoverlapping(data, to as *mut u8, length);
    }
    STATUS_SUCCESS
}

#[cfg(test)]
mod tests;
