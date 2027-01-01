//! # `nt-hive-regf` — read-only `regf` hive parser
//!
//! Parses the **real** Windows/ReactOS on-disk registry hive format so the NT registry subsystem
//! can be served from a live-CD `SYSTEM` hive (rather than a synthesized one). This is a
//! navigator over the raw bytes — no mutation, no transcode — so opening a key / reading a value
//! is just bounds-checked offset arithmetic.
//!
//! Format (all multi-byte little-endian):
//! * **Base block** (4096 B): `regf` signature @0, root-cell offset @0x24, hive-bins size @0x28.
//! * **Hive bins** (`hbin`): 4 KiB-aligned, starting at file offset 0x1000. Every *cell offset*
//!   is relative to that 0x1000 base.
//! * **Cell**: a signed `i32` size (negative = allocated/in-use) then the cell body; the body's
//!   first 2 bytes are the type signature (`nk`/`vk`/`lf`/`lh`/`li`/`ri`/`sk`).
//! * **`nk`** (key node): last-write time @0x04, subkey-list offset @0x1C, value-count @0x24, value-list offset @0x28,
//!   security-cell offset @0x2C, class-cell offset @0x30, name-length @0x48, class-length @0x4A,
//!   name @0x4C (ASCII if flags@0x02 & 0x20, else UTF-16LE).
//! * **`vk`** (value): name-length @0x02, data-length @0x04 (top bit set = ≤4 B data inlined in
//!   the data-offset field), data-offset @0x08, type @0x0C, flags @0x10 (bit0 = ASCII name).
//! * **`sk`** (security): descriptor-length @0x10, self-relative descriptor bytes @0x14. ReactOS
//!   `mkhive` also emits an explicit zero-length descriptor for hives created without root security.
//! * **subkey lists**: `lf`/`lh` = count then (offset,hint) pairs; `li` = count then offsets;
//!   `ri` = count then offsets to *other* subkey lists.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use nt_config_manager::RegistryValueType;
use nt_hive_core::{CellId, Hive, HiveKind};

mod saved_hive;
pub use saved_hive::{saved_hive_image, SavedHiveError};

const HBIN_BASE: usize = 0x1000;
const CONFIG_IMPORT_MAX_DEPTH: usize = 256;
const HCELL_NIL: u32 = u32::MAX;

/// A parsed, read-only `regf` hive borrowing its raw bytes (no copy — the hive image is large and
/// mapped once). Keys are referred to by their hbin-relative cell offset (`KeyRef`).
pub struct RegfHive<'a> {
    data: &'a [u8],
    root: u32,
}

enum ValueDataView<'a> {
    Inline { ty: u32, data: [u8; 4], len: usize },
    Borrowed { ty: u32, data: &'a [u8] },
}

impl<'a> ValueDataView<'a> {
    fn ty(&self) -> u32 {
        match self {
            ValueDataView::Inline { ty, .. } | ValueDataView::Borrowed { ty, .. } => *ty,
        }
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            ValueDataView::Inline { data, len, .. } => &data[..*len],
            ValueDataView::Borrowed { data, .. } => data,
        }
    }
}

/// A reference to a key node (its hbin-relative cell offset).
pub type KeyRef = u32;

/// Import accounting for copying a real `regf` hive into the mutable Hive Manager arena.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RegfHiveImportStats {
    pub keys: usize,
    pub values: usize,
    pub classes: usize,
    pub security_descriptors: usize,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RegfHiveImportError {
    InvalidSourceKey,
    InvalidKey,
    InvalidSubkeyList,
    InvalidValue,
    InvalidClass,
    InvalidSecurityDescriptor,
    UnsupportedValueType(u32),
    DepthLimitOrCycle,
    OutOfMemory,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RegfCurrentControlSetError {
    SelectKeyMissing,
    CurrentValueMissing,
    CurrentValueInvalid,
    TargetKeyMissing,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RegfHiveCellCounts {
    keys: usize,
    values: usize,
}

fn live_mutation_cell_headroom(kind: HiveKind, imported_cells: usize) -> usize {
    match kind {
        // services.exe performs real ControlSet construction by copying a large SYSTEM subtree
        // immediately after boot. Reserve enough metadata cells for that second live tree.
        HiveKind::System => imported_cells,
        // The install-time SOFTWARE writes we own here are class/profile metadata, not another full
        // hive copy. Fixed slack avoids a late Vec growth while keeping profile-load headroom.
        HiveKind::Software => 512,
        // SAM/SECURITY boot hives are tiny on the live CD but grow during first-boot database
        // creation; give them room for real account/policy keys without scaling by imported size.
        HiveKind::Sam | HiveKind::Security => 1024,
        // .Default and dynamically loaded user hives need Volatile Environment and profile deltas,
        // but not a full duplicate of the prototype hive.
        HiveKind::Default => 256,
    }
}

fn live_mutation_value_headroom(kind: HiveKind, imported_values: usize) -> usize {
    match kind {
        HiveKind::System => imported_values,
        HiveKind::Software => 256,
        HiveKind::Sam | HiveKind::Security => 512,
        HiveKind::Default => 128,
    }
}

fn u16le(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn u32le(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn i32le(b: &[u8], off: usize) -> Option<i32> {
    b.get(off..off + 4)
        .map(|s| i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

impl<'a> RegfHive<'a> {
    /// Validate the base block and locate the root key node. Returns `None` if the bytes aren't a
    /// well-formed `regf` hive whose root cell is an `nk`.
    pub fn new(data: &'a [u8]) -> Option<RegfHive<'a>> {
        if data.len() < HBIN_BASE + 0x20 || &data[0..4] != b"regf" {
            return None;
        }
        let root = u32le(data, 0x24)?;
        let hive = RegfHive { data, root };
        if hive.cell_body(root)?.get(0..2)? != b"nk" {
            return None;
        }
        Some(hive)
    }

    /// The root key node.
    pub fn root(&self) -> KeyRef {
        self.root
    }

    /// The raw `regf` image this read-only hive navigates.
    pub fn bytes(&self) -> &'a [u8] {
        self.data
    }

    /// Resolve `Select\Current` from this on-disk SYSTEM hive without a default.
    pub fn current_control_set_name(&self) -> Result<String, RegfCurrentControlSetError> {
        let select = self
            .open_key("Select")
            .ok_or(RegfCurrentControlSetError::SelectKeyMissing)?;
        let (value_type, data) = self
            .value(select, "Current")
            .ok_or(RegfCurrentControlSetError::CurrentValueMissing)?;
        if value_type != RegistryValueType::Dword as u32
            || data.len() != core::mem::size_of::<u32>()
        {
            return Err(RegfCurrentControlSetError::CurrentValueInvalid);
        }
        let number = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if number == 0 {
            return Err(RegfCurrentControlSetError::CurrentValueInvalid);
        }
        let name = alloc::format!("ControlSet{number:03}");
        if self.open_key(&name).is_none() {
            return Err(RegfCurrentControlSetError::TargetKeyMissing);
        }
        Ok(name)
    }

    /// The cell body (after the 4-byte signed size) at a hbin-relative `offset`, bounds-checked.
    fn cell_body(&self, offset: u32) -> Option<&[u8]> {
        let fo = HBIN_BASE.checked_add(offset as usize)?;
        let size = i32le(self.data, fo)?;
        let len = (size.unsigned_abs() as usize).max(4);
        self.data.get(fo + 4..fo + len)
    }

    fn allocated_cell_body(&self, offset: u32) -> Option<&[u8]> {
        let fo = HBIN_BASE.checked_add(offset as usize)?;
        let size = i32le(self.data, fo)?;
        if size >= 0 {
            return None;
        }
        let len = size.unsigned_abs() as usize;
        if len < 4 {
            return None;
        }
        let body_start = fo.checked_add(4)?;
        let cell_end = fo.checked_add(len)?;
        self.data.get(body_start..cell_end)
    }

    // A cell body given a *file* offset already past the size word is not needed — everything is
    // keyed by hbin-relative cell offset via `cell_body`.

    /// Exact NK object kind; a key named `Current` is not necessarily a registry link.
    pub fn key_kind(&self, nk: KeyRef) -> Result<nt_hive_core::KeyKind, RegfHiveImportError> {
        let body = self
            .allocated_cell_body(nk)
            .filter(|body| body.get(..2) == Some(&b"nk"[..]))
            .ok_or(RegfHiveImportError::InvalidKey)?;
        let flags = u16le(body, 2).ok_or(RegfHiveImportError::InvalidKey)?;
        Ok(if flags & 0x10 != 0 {
            nt_hive_core::KeyKind::SymbolicLink
        } else {
            nt_hive_core::KeyKind::Ordinary
        })
    }

    /// The name of a key node (ASCII or UTF-16LE per its flags), lowercased for case-insensitive
    /// comparison.
    fn key_name_folded(&self, nk: u32) -> Option<String> {
        let b = self.cell_body(nk)?;
        let flags = u16le(b, 0x02)?;
        let name_len = u16le(b, 0x48)? as usize;
        let raw = b.get(0x4c..0x4c + name_len)?;
        let mut s = String::new();
        if flags & 0x20 != 0 {
            // COMP_NAME: Latin-1 / ASCII, one byte per char.
            for &c in raw {
                s.push((c as char).to_ascii_lowercase());
            }
        } else {
            // UTF-16LE.
            for pair in raw.as_chunks::<2>().0 {
                let w = u16::from_le_bytes([pair[0], pair[1]]);
                if let Some(c) = char::from_u32(w as u32) {
                    for lc in c.to_lowercase() {
                        s.push(lc);
                    }
                }
            }
        }
        Some(s)
    }

    /// The original-case name of a key node.
    fn key_name_raw(&self, nk: KeyRef) -> Option<String> {
        let b = self.cell_body(nk)?;
        if b.get(0..2)? != b"nk" {
            return None;
        }
        let flags = u16le(b, 0x02)?;
        let name_len = u16le(b, 0x48)? as usize;
        let raw = b.get(0x4c..0x4c + name_len)?;
        let mut s = String::new();
        if flags & 0x20 != 0 {
            for &c in raw {
                s.push(c as char);
            }
        } else {
            for pair in raw.as_chunks::<2>().0 {
                let w = u16::from_le_bytes([pair[0], pair[1]]);
                s.push(char::from_u32(w as u32)?);
            }
        }
        Some(s)
    }

    fn key_name_utf16_len(&self, nk: KeyRef) -> Option<usize> {
        let b = self.cell_body(nk)?;
        if b.get(0..2)? != b"nk" {
            return None;
        }
        let flags = u16le(b, 0x02)?;
        let name_len = u16le(b, 0x48)? as usize;
        b.get(0x4c..0x4c + name_len)?;
        if flags & 0x20 != 0 {
            Some(name_len)
        } else {
            Some(name_len / 2)
        }
    }

    /// Return the key's UTF-16 class name, if the NK advertises one.
    pub fn key_class(&self, nk: KeyRef) -> Result<Option<String>, RegfHiveImportError> {
        let b = self
            .allocated_cell_body(nk)
            .filter(|body| body.get(0..2) == Some(&b"nk"[..]))
            .ok_or(RegfHiveImportError::InvalidKey)?;
        let class_cell = u32le(b, 0x30).ok_or(RegfHiveImportError::InvalidKey)?;
        let class_len = u16le(b, 0x4a).ok_or(RegfHiveImportError::InvalidKey)? as usize;
        if class_len == 0 {
            return Ok(None);
        }
        if class_cell == HCELL_NIL || !class_len.is_multiple_of(2) {
            return Err(RegfHiveImportError::InvalidClass);
        }
        let raw = self
            .allocated_cell_body(class_cell)
            .and_then(|body| body.get(..class_len))
            .ok_or(RegfHiveImportError::InvalidClass)?;
        let unit_count = class_len / 2;
        let mut class_name = String::new();
        class_name
            .try_reserve_exact(unit_count.saturating_mul(3))
            .map_err(|_| RegfHiveImportError::OutOfMemory)?;
        let units = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]));
        for character in core::char::decode_utf16(units) {
            class_name.push(character.map_err(|_| RegfHiveImportError::InvalidClass)?);
        }
        Ok(Some(class_name))
    }

    /// Return the exact self-relative descriptor referenced by the key's SK cell.
    pub fn key_security_descriptor(
        &self,
        nk: KeyRef,
    ) -> Result<Option<&[u8]>, RegfHiveImportError> {
        let b = self
            .allocated_cell_body(nk)
            .filter(|body| body.get(0..2) == Some(&b"nk"[..]))
            .ok_or(RegfHiveImportError::InvalidKey)?;
        let security_cell = u32le(b, 0x2c).ok_or(RegfHiveImportError::InvalidKey)?;
        if security_cell == HCELL_NIL {
            return Ok(None);
        }
        let security = self
            .allocated_cell_body(security_cell)
            .filter(|body| body.get(0..2) == Some(&b"sk"[..]))
            .ok_or(RegfHiveImportError::InvalidSecurityDescriptor)?;
        let descriptor_len =
            u32le(security, 0x10).ok_or(RegfHiveImportError::InvalidSecurityDescriptor)? as usize;
        // A non-empty self-relative security descriptor contains at least the 20-byte relative
        // header. A zero-length payload is also a valid on-disk state: ReactOS mkhive emits one
        // for the SECURITY hive whose root is created with a null descriptor.
        if descriptor_len != 0 && descriptor_len < 20 {
            return Err(RegfHiveImportError::InvalidSecurityDescriptor);
        }
        let descriptor = security
            .get(0x14..0x14usize.saturating_add(descriptor_len))
            .ok_or(RegfHiveImportError::InvalidSecurityDescriptor)?;
        Ok(Some(descriptor))
    }

    /// Reconstruct a key's `\`-separated path relative to the hive root.
    ///
    /// The root itself is `""`. Malformed parent links, cycles, and paths deeper than 256 keys are
    /// rejected. This is useful when a mutable overlay must shadow a value reached through an
    /// already-open read-only hive key.
    pub fn key_path(&self, nk: KeyRef) -> Option<String> {
        let mut components = Vec::new();
        let mut seen = Vec::new();
        let mut current = nk;
        for _ in 0..256 {
            if current == self.root {
                components.reverse();
                return Some(components.join("\\"));
            }
            if seen.contains(&current) {
                return None;
            }
            seen.push(current);
            let body = self.cell_body(current)?;
            if body.get(0..2)? != b"nk" {
                return None;
            }
            components.push(self.key_name_raw(current)?);
            let parent = u32le(body, 0x10)?;
            if parent == u32::MAX {
                return None;
            }
            current = parent;
        }
        None
    }

    /// Iterate the immediate subkeys of `nk` as `(folded_name, nk_offset)`.
    pub fn subkeys(&self, nk: KeyRef) -> Vec<(String, KeyRef)> {
        self.subkeys_named(nk, false)
    }

    /// Iterate the immediate subkeys of `nk` as `(original_case_name, nk_offset)`.
    pub fn subkeys_raw(&self, nk: KeyRef) -> Vec<(String, KeyRef)> {
        self.subkeys_named(nk, true)
    }

    fn subkeys_raw_checked(
        &self,
        nk: KeyRef,
    ) -> Result<Vec<(String, KeyRef)>, RegfHiveImportError> {
        let body = self
            .allocated_cell_body(nk)
            .filter(|body| body.get(0..2) == Some(&b"nk"[..]))
            .ok_or(RegfHiveImportError::InvalidKey)?;
        let count = u32le(body, 0x14).ok_or(RegfHiveImportError::InvalidKey)? as usize;
        if count == 0 {
            return Ok(Vec::new());
        }
        let list = u32le(body, 0x1c).ok_or(RegfHiveImportError::InvalidKey)?;
        if list == 0 || list == HCELL_NIL {
            return Err(RegfHiveImportError::InvalidSubkeyList);
        }
        let mut children = Vec::new();
        children
            .try_reserve_exact(count)
            .map_err(|_| RegfHiveImportError::OutOfMemory)?;
        for index in 0..count {
            let mut remaining = index;
            let (name, child) = self
                .subkey_by_index_in_list(list, &mut remaining, 0, true)
                .ok_or(RegfHiveImportError::InvalidSubkeyList)?;
            let child_body = self
                .allocated_cell_body(child)
                .filter(|body| body.get(0..2) == Some(&b"nk"[..]))
                .ok_or(RegfHiveImportError::InvalidKey)?;
            if u32le(child_body, 0x10) != Some(nk) {
                return Err(RegfHiveImportError::InvalidKey);
            }
            children.push((name, child));
        }
        let mut remaining = count;
        if self
            .subkey_by_index_in_list(list, &mut remaining, 0, true)
            .is_some()
        {
            return Err(RegfHiveImportError::InvalidSubkeyList);
        }
        Ok(children)
    }

    fn subkeys_named(&self, nk: KeyRef, raw_names: bool) -> Vec<(String, KeyRef)> {
        let mut out = Vec::new();
        let body = match self.cell_body(nk) {
            Some(b) => b,
            None => return out,
        };
        let list_off = match u32le(body, 0x1c) {
            Some(o) if o != 0 && o != u32::MAX => o,
            _ => return out,
        };
        self.collect_subkeys(list_off, &mut out, 0, raw_names);
        out
    }

    /// When `nk` was last written, in 100 ns units since 1601.
    pub fn last_write_time(&self, nk: KeyRef) -> Option<u64> {
        let body = self.cell_body(nk)?;
        Some(u64::from_le_bytes(body.get(4..12)?.try_into().ok()?))
    }

    /// Number of immediate subkeys recorded on `nk`.
    pub fn subkey_count(&self, nk: KeyRef) -> usize {
        self.cell_body(nk)
            .and_then(|body| u32le(body, 0x14))
            .unwrap_or(0) as usize
    }

    /// Enumerate one immediate subkey without materializing the complete child list.
    pub fn subkey_by_index(&self, nk: KeyRef, index: usize) -> Option<(String, KeyRef)> {
        let body = self.cell_body(nk)?;
        let list_off = match u32le(body, 0x1c) {
            Some(o) if o != 0 && o != u32::MAX => o,
            _ => return None,
        };
        let mut remaining = index;
        self.subkey_by_index_in_list(list_off, &mut remaining, 0, false)
    }

    /// UTF-16 code units in the original-case immediate subkey name at `index`.
    pub fn subkey_name_utf16_len_by_index(&self, nk: KeyRef, index: usize) -> Option<usize> {
        let (_, cell) = self.subkey_by_index(nk, index)?;
        self.key_name_utf16_len(cell)
    }

    /// Walk a subkey-list cell (lf/lh/li/ri), pushing `(name, nk_off)`. `ri` recurses into its
    /// sub-lists; `depth` guards against a malformed cyclic hive.
    fn collect_subkeys(
        &self,
        list_off: u32,
        out: &mut Vec<(String, KeyRef)>,
        depth: u32,
        raw_names: bool,
    ) {
        if depth > 8 {
            return;
        }
        let b = match self.cell_body(list_off) {
            Some(b) => b,
            None => return,
        };
        let sig = match b.get(0..2) {
            Some(s) => s,
            None => return,
        };
        let count = match u16le(b, 0x02) {
            Some(c) => c as usize,
            None => return,
        };
        match sig {
            b"lf" | b"lh" => {
                // count × (u32 nk_offset, u32 hint), starting @0x04.
                for i in 0..count {
                    if let Some(off) = u32le(b, 0x04 + i * 8) {
                        let name = if raw_names {
                            self.key_name_raw(off)
                        } else {
                            self.key_name_folded(off)
                        };
                        if let Some(name) = name {
                            out.push((name, off));
                        }
                    }
                }
            }
            b"li" => {
                // count × u32 nk_offset.
                for i in 0..count {
                    if let Some(off) = u32le(b, 0x04 + i * 4) {
                        let name = if raw_names {
                            self.key_name_raw(off)
                        } else {
                            self.key_name_folded(off)
                        };
                        if let Some(name) = name {
                            out.push((name, off));
                        }
                    }
                }
            }
            b"ri" => {
                // count × u32 offset-to-another-subkey-list.
                for i in 0..count {
                    if let Some(sub) = u32le(b, 0x04 + i * 4) {
                        self.collect_subkeys(sub, out, depth + 1, raw_names);
                    }
                }
            }
            _ => {}
        }
    }

    fn subkey_by_index_in_list(
        &self,
        list_off: u32,
        remaining: &mut usize,
        depth: u32,
        raw_names: bool,
    ) -> Option<(String, KeyRef)> {
        if depth > 8 {
            return None;
        }
        let b = self.allocated_cell_body(list_off)?;
        let sig = b.get(0..2)?;
        let count = u16le(b, 0x02)? as usize;
        match sig {
            b"lf" | b"lh" => {
                for i in 0..count {
                    let off = u32le(b, 0x04 + i * 8)?;
                    if *remaining == 0 {
                        let name = if raw_names {
                            self.key_name_raw(off)?
                        } else {
                            self.key_name_folded(off)?
                        };
                        return Some((name, off));
                    }
                    *remaining -= 1;
                }
            }
            b"li" => {
                for i in 0..count {
                    let off = u32le(b, 0x04 + i * 4)?;
                    if *remaining == 0 {
                        let name = if raw_names {
                            self.key_name_raw(off)?
                        } else {
                            self.key_name_folded(off)?
                        };
                        return Some((name, off));
                    }
                    *remaining -= 1;
                }
            }
            b"ri" => {
                for i in 0..count {
                    let sub = u32le(b, 0x04 + i * 4)?;
                    if let Some(found) =
                        self.subkey_by_index_in_list(sub, remaining, depth + 1, raw_names)
                    {
                        return Some(found);
                    }
                }
            }
            _ => {}
        }
        None
    }

    /// Open the immediate subkey named `name` (case-insensitive) under `nk`.
    pub fn open_subkey(&self, nk: KeyRef, name: &str) -> Option<KeyRef> {
        let want = fold(name);
        for index in 0.. {
            let Some((folded, cell)) = self.subkey_by_index(nk, index) else {
                break;
            };
            if folded == want {
                return Some(cell);
            }
        }
        None
    }

    /// Resolve a `\`-separated relative path from `from` (empty components ignored).
    pub fn open_key_from(&self, from: KeyRef, rel_path: &str) -> Option<KeyRef> {
        let mut cur = from;
        for comp in rel_path.split('\\').filter(|c| !c.is_empty()) {
            cur = self.open_subkey(cur, comp)?;
        }
        Some(cur)
    }

    /// Resolve a `\`-separated relative path from the hive root.
    pub fn open_key(&self, rel_path: &str) -> Option<KeyRef> {
        self.open_key_from(self.root, rel_path)
    }

    /// Iterate the values of `nk` as `(folded_name, vk_offset)`.
    pub fn values(&self, nk: KeyRef) -> Vec<(String, u32)> {
        let mut out = Vec::new();
        let body = match self.cell_body(nk) {
            Some(b) => b,
            None => return out,
        };
        let count = u32le(body, 0x24).unwrap_or(0) as usize;
        let list_off = match u32le(body, 0x28) {
            Some(o) if o != 0 && o != u32::MAX => o,
            _ => return out,
        };
        let list = match self.cell_body(list_off) {
            Some(l) => l,
            None => return out,
        };
        for i in 0..count {
            if let Some(vk) = u32le(list, i * 4) {
                if let Some(name) = self.value_name_folded(vk) {
                    out.push((name, vk));
                }
            }
        }
        out
    }

    /// Number of values recorded on `nk`.
    pub fn value_count(&self, nk: KeyRef) -> usize {
        self.cell_body(nk)
            .and_then(|body| u32le(body, 0x24))
            .unwrap_or(0) as usize
    }

    fn value_cell_by_index(&self, nk: KeyRef, index: usize) -> Option<u32> {
        let body = self.allocated_cell_body(nk)?;
        let count = u32le(body, 0x24)? as usize;
        if index >= count {
            return None;
        }
        let list_off = match u32le(body, 0x28) {
            Some(o) if o != 0 && o != u32::MAX => o,
            _ => return None,
        };
        let list = self.allocated_cell_body(list_off)?;
        u32le(list, index * 4)
    }

    fn value_cell_by_name(&self, nk: KeyRef, name: &str) -> Option<u32> {
        let want = fold(name);
        for index in 0..self.value_count(nk) {
            let Some(vk) = self.value_cell_by_index(nk, index) else {
                continue;
            };
            if self
                .value_name_folded(vk)
                .is_some_and(|folded| folded == want)
            {
                return Some(vk);
            }
        }
        None
    }

    fn value_name_folded(&self, vk: u32) -> Option<String> {
        let b = self.cell_body(vk)?;
        if b.get(0..2)? != b"vk" {
            return None;
        }
        let name_len = u16le(b, 0x02)? as usize;
        if name_len == 0 {
            return Some(String::new()); // the default (unnamed) value
        }
        let raw = b.get(0x14..0x14 + name_len)?;
        // vk names are ASCII when flags@0x10 bit0 is set; treat as Latin-1 either way.
        let mut s = String::new();
        for &c in raw {
            s.push((c as char).to_ascii_lowercase());
        }
        Some(s)
    }

    fn value_name_utf16_len(&self, vk: u32) -> Option<usize> {
        let b = self.cell_body(vk)?;
        if b.get(0..2)? != b"vk" {
            return None;
        }
        let name_len = u16le(b, 0x02)? as usize;
        b.get(0x14..0x14 + name_len)?;
        if name_len == 0 {
            return Some(0);
        }
        let flags = u16le(b, 0x10)?;
        if flags & 1 != 0 {
            Some(name_len)
        } else {
            Some(name_len / 2)
        }
    }

    /// Read a value by name (case-insensitive) under `nk`: returns `(reg_type, data_bytes)`.
    /// Handles small (≤4 B) inline data (data-length top bit set).
    pub fn value(&self, nk: KeyRef, name: &str) -> Option<(u32, Vec<u8>)> {
        self.value_with(nk, name, |ty, data| (ty, data.to_vec()))
    }

    /// Read a value by name and borrow its data for the duration of `visit`.
    pub fn value_with<R>(
        &self,
        nk: KeyRef,
        name: &str,
        visit: impl FnOnce(u32, &[u8]) -> R,
    ) -> Option<R> {
        let vk = self.value_cell_by_name(nk, name)?;
        let data = self.value_data_view(vk)?;
        Some(visit(data.ty(), data.as_slice()))
    }

    /// Whether a value exists by name without cloning the complete value list or data body.
    pub fn value_exists(&self, nk: KeyRef, name: &str) -> bool {
        self.value_cell_by_name(nk, name).is_some()
    }

    /// Compare a value by type and bytes without touching its data body when the lengths differ.
    pub fn value_matches(&self, nk: KeyRef, name: &str, ty: u32, data: &[u8]) -> Option<bool> {
        let vk = self.value_cell_by_name(nk, name)?;
        let (stored_ty, stored_len) = self.value_data_type_len(vk)?;
        if stored_ty != ty || stored_len != data.len() {
            return Some(false);
        }
        let stored = self.value_data_view(vk)?;
        Some(stored.ty() == ty && stored.as_slice() == data)
    }

    /// The original-case (unfolded) name of a value cell — for enumeration output.
    fn value_name_raw(&self, vk: u32) -> Option<String> {
        let b = self.allocated_cell_body(vk)?;
        if b.get(0..2)? != b"vk" {
            return None;
        }
        let name_len = u16le(b, 0x02)? as usize;
        if name_len == 0 {
            return Some(String::new());
        }
        let flags = u16le(b, 0x10)?;
        let raw = b.get(0x14..0x14 + name_len)?;
        let mut s = String::new();
        if flags & 1 != 0 {
            for &c in raw {
                s.push(c as char); // COMP_NAME: Latin-1
            }
        } else {
            for pair in raw.as_chunks::<2>().0 {
                if let Some(c) = char::from_u32(u16::from_le_bytes([pair[0], pair[1]]) as u32) {
                    s.push(c);
                }
            }
        }
        Some(s)
    }

    /// Enumerate the value at `index` under `nk`: `(name, reg_type, data_bytes)` in stored order.
    pub fn value_by_index(&self, nk: KeyRef, index: usize) -> Option<(String, u32, Vec<u8>)> {
        self.value_by_index_with(nk, index, |name, ty, data| {
            (String::from(name), ty, data.to_vec())
        })
    }

    /// Enumerate the value at `index` and borrow its data for the duration of `visit`.
    pub fn value_by_index_with<R>(
        &self,
        nk: KeyRef,
        index: usize,
        visit: impl FnOnce(&str, u32, &[u8]) -> R,
    ) -> Option<R> {
        let vk = self.value_cell_by_index(nk, index)?;
        let name = self.value_name_raw(vk)?;
        let data = self.value_data_view(vk)?;
        Some(visit(&name, data.ty(), data.as_slice()))
    }

    /// Original-case value name at `index` without cloning its data body.
    pub fn value_name_by_index(&self, nk: KeyRef, index: usize) -> Option<String> {
        let vk = self.value_cell_by_index(nk, index)?;
        self.value_name_raw(vk)
    }

    /// Lengths for the value at `index`: `(name_utf16_bytes, data_bytes)`.
    pub fn value_lengths_by_index(&self, nk: KeyRef, index: usize) -> Option<(usize, usize)> {
        let vk = self.value_cell_by_index(nk, index)?;
        let name_bytes = self.value_name_utf16_len(vk)?.checked_mul(2)?;
        let data_bytes = self.value_data_len(vk)?;
        Some((name_bytes, data_bytes))
    }

    fn value_data_view<'s>(&'s self, vk: u32) -> Option<ValueDataView<'s>> {
        let b = self.allocated_cell_body(vk)?;
        if b.get(0..2)? != b"vk" {
            return None;
        }
        let data_len_raw = u32le(b, 0x04)?;
        let data_off = u32le(b, 0x08)?;
        let reg_type = u32le(b, 0x0c)?;
        let inline = data_len_raw & 0x8000_0000 != 0;
        let len = (data_len_raw & 0x7fff_ffff) as usize;
        if inline {
            if len > 4 {
                return None;
            }
            // Data (≤4 bytes) stored directly in the data-offset field.
            Some(ValueDataView::Inline {
                ty: reg_type,
                data: data_off.to_le_bytes(),
                len,
            })
        } else {
            let db = self.allocated_cell_body(data_off)?;
            Some(ValueDataView::Borrowed {
                ty: reg_type,
                data: db.get(..len)?,
            })
        }
    }

    fn value_data_len(&self, vk: u32) -> Option<usize> {
        self.value_data_type_len(vk).map(|(_, len)| len)
    }

    fn value_data_type_len(&self, vk: u32) -> Option<(u32, usize)> {
        let b = self.allocated_cell_body(vk)?;
        if b.get(0..2)? != b"vk" {
            return None;
        }
        let data_len_raw = u32le(b, 0x04)?;
        let data_off = u32le(b, 0x08)?;
        let reg_type = u32le(b, 0x0c)?;
        let inline = data_len_raw & 0x8000_0000 != 0;
        let len = (data_len_raw & 0x7fff_ffff) as usize;
        let len = if inline {
            if len > 4 {
                return None;
            }
            len
        } else {
            let cell_len = self.allocated_cell_body(data_off)?.len();
            if len > cell_len {
                return None;
            }
            len
        };
        Some((reg_type, len))
    }
}

/// Copy a real read-only `regf` image into the mutable Hive Manager arena.
///
/// The returned hive is clean: import-time construction does not appear as dirty runtime state, and
/// the first later `HiveManager::mutate` call owns sequence number 1. Malformed cells reject the
/// complete import; no partial hive is published.
pub fn try_import_regf_into_hive(
    source: &RegfHive<'_>,
    kind: HiveKind,
) -> Result<(Hive, RegfHiveImportStats), RegfHiveImportError> {
    try_import_regf_key_into_hive(source, source.root(), kind, true)
}

/// Import a selected read-only `regf` key as the root of a mutable hive.
///
/// This is used by `NtSaveKey` when the caller asks to save a subtree from a borrowed boot hive:
/// the selected key's values and descendants become the new hive root, while ancestors and siblings
/// are intentionally excluded.
pub fn try_import_regf_subtree_into_hive(
    source: &RegfHive<'_>,
    source_key: KeyRef,
    kind: HiveKind,
) -> Result<(Hive, RegfHiveImportStats), RegfHiveImportError> {
    try_import_regf_key_into_hive(source, source_key, kind, false)
}

fn try_import_regf_key_into_hive(
    source: &RegfHive<'_>,
    source_key: KeyRef,
    kind: HiveKind,
    reserve_live_mutation_headroom: bool,
) -> Result<(Hive, RegfHiveImportStats), RegfHiveImportError> {
    if source
        .allocated_cell_body(source_key)
        .and_then(|b| b.get(0..2))
        != Some(&b"nk"[..])
    {
        return Err(RegfHiveImportError::InvalidSourceKey);
    }
    let mut target = Hive::new(kind);
    let counts = count_regf_key_cells(source, source_key, 0, &mut Vec::new())?;
    let imported_cells = counts.keys.saturating_add(counts.values);
    let live_cells = if reserve_live_mutation_headroom {
        imported_cells.saturating_add(live_mutation_cell_headroom(kind, imported_cells))
    } else {
        imported_cells
    };
    let live_value_blobs = if reserve_live_mutation_headroom {
        counts
            .values
            .saturating_add(live_mutation_value_headroom(kind, counts.values))
    } else {
        counts.values
    };

    // Full imported hives become live Configuration Manager authority immediately, so they keep
    // measured arena headroom for early boot mutations. Subtree imports are save/export inputs and
    // reserve only the exact cells and value blobs they need.
    if !target.reserve_cells(live_cells.saturating_sub(1)) {
        return Err(RegfHiveImportError::OutOfMemory);
    }
    if !target.reserve_value_blobs(live_value_blobs) {
        return Err(RegfHiveImportError::OutOfMemory);
    }
    let mut stats = RegfHiveImportStats {
        keys: 1,
        ..RegfHiveImportStats::default()
    };
    let root = target.root();
    import_regf_key_into_hive(
        source,
        source_key,
        &mut target,
        root,
        &mut stats,
        0,
        &mut Vec::new(),
    )?;
    target.finish_clean_import();
    Ok((target, stats))
}

pub fn import_regf_into_hive(source: &RegfHive<'_>, kind: HiveKind) -> (Hive, RegfHiveImportStats) {
    try_import_regf_into_hive(source, kind).expect("regf hive import failed")
}

fn count_regf_key_cells(
    source: &RegfHive<'_>,
    source_key: KeyRef,
    depth: usize,
    visited: &mut Vec<KeyRef>,
) -> Result<RegfHiveCellCounts, RegfHiveImportError> {
    if depth > CONFIG_IMPORT_MAX_DEPTH || visited.contains(&source_key) {
        return Err(RegfHiveImportError::DepthLimitOrCycle);
    }
    let body = source
        .allocated_cell_body(source_key)
        .filter(|body| body.get(0..2) == Some(&b"nk"[..]))
        .ok_or(RegfHiveImportError::InvalidKey)?;
    visited
        .try_reserve(1)
        .map_err(|_| RegfHiveImportError::OutOfMemory)?;
    visited.push(source_key);
    let mut counts = RegfHiveCellCounts {
        keys: 1,
        values: u32le(body, 0x24).ok_or(RegfHiveImportError::InvalidKey)? as usize,
    };
    for (_, source_child) in source.subkeys_raw_checked(source_key)? {
        let child = count_regf_key_cells(source, source_child, depth + 1, visited)?;
        counts.keys = counts.keys.saturating_add(child.keys);
        counts.values = counts.values.saturating_add(child.values);
    }
    Ok(counts)
}

fn import_regf_key_into_hive(
    source: &RegfHive<'_>,
    source_key: KeyRef,
    target: &mut Hive,
    target_key: CellId,
    stats: &mut RegfHiveImportStats,
    depth: usize,
    visited: &mut Vec<KeyRef>,
) -> Result<(), RegfHiveImportError> {
    if depth > CONFIG_IMPORT_MAX_DEPTH || visited.contains(&source_key) {
        return Err(RegfHiveImportError::DepthLimitOrCycle);
    }
    visited
        .try_reserve(1)
        .map_err(|_| RegfHiveImportError::OutOfMemory)?;
    visited.push(source_key);
    if !target.set_key_kind(target_key, source.key_kind(source_key)?) {
        return Err(RegfHiveImportError::InvalidKey);
    }
    if let Some(class_name) = source.key_class(source_key)? {
        if !target.set_key_class(target_key, Some(&class_name)) {
            return Err(RegfHiveImportError::InvalidKey);
        }
        stats.classes += 1;
    }
    if let Some(descriptor) = source.key_security_descriptor(source_key)? {
        if !target.set_key_security_descriptor(target_key, descriptor) {
            return Err(RegfHiveImportError::InvalidKey);
        }
        stats.security_descriptors += 1;
    }
    for index in 0..source.value_count(source_key) {
        let (name, raw_type, data) = source
            .value_by_index(source_key, index)
            .ok_or(RegfHiveImportError::InvalidValue)?;
        let value_type = RegistryValueType::from_u32(raw_type)
            .ok_or(RegfHiveImportError::UnsupportedValueType(raw_type))?;
        if target.set_value(target_key, &name, value_type, data) {
            stats.values += 1;
        } else {
            return Err(RegfHiveImportError::InvalidValue);
        }
    }
    for (child_name, source_child) in source.subkeys_raw_checked(source_key)? {
        let target_child = target.create_subkey(target_key, &child_name);
        stats.keys += 1;
        import_regf_key_into_hive(
            source,
            source_child,
            target,
            target_child,
            stats,
            depth + 1,
            visited,
        )?;
    }
    // Last: writing the contents above is the import, not a change to the key.
    let time = source
        .last_write_time(source_key)
        .ok_or(RegfHiveImportError::InvalidKey)?;
    if !target.set_last_write_time(target_key, time) {
        return Err(RegfHiveImportError::InvalidKey);
    }
    Ok(())
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BootSystemHiveOrigin {
    InstalledRegf,
    PersistedCore,
    PersistedRegf,
    PersistedJournalOnly,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BootSystemHiveComposeError {
    InstalledMissing,
    InstalledImport(RegfHiveImportError),
    PersistedFormat,
    PersistedCore(nt_hive_core::HiveDecodeError),
    PersistedRegfInvalid,
    PersistedRegfImport(RegfHiveImportError),
    PersistedLog(nt_hive_core::HiveLogReplayError),
    GeneratedOverlay(nt_hive_core::HiveDecodeError),
    Compose(nt_hive_core::HiveOverlayError),
}

pub struct ComposedBootSystemHive {
    pub hive: Hive,
    pub origin: BootSystemHiveOrigin,
    pub replayed_sequence: u64,
    /// The generated configuration was written in this boot; otherwise the hive already had it.
    pub configured: bool,
}

/// The value of a control set's own key that names the generated configuration the set has.
const CONFIGURATION_VALUE: &str = "SystemConfiguration";

/// Names a generated configuration by its content (FNV-1a).
fn configuration_identity(image: &[u8]) -> [u8; 8] {
    image
        .iter()
        .fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3)
        })
        .to_le_bytes()
}

fn has_configuration(hive: &Hive, identity: &[u8]) -> bool {
    hive.current_control_set()
        .ok()
        .and_then(|selected| hive.open_key(selected.as_str()))
        .and_then(|key| hive.query_value(key, CONFIGURATION_VALUE))
        .is_some_and(|(_, value)| value == identity)
}

/// Sequence proof for complete, individually checked WAL payloads appended to SYSTEM.LOG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootSystemWalSuffix {
    pub snapshot_log_len: usize,
    pub first_sequence: u64,
    pub last_sequence: u64,
}

/// Construct the one boot SYSTEM authority from persistence, installed media, and setup overlay.
///
/// The overlay is written once to a control set. Its identity is saved with it, and a set that has
/// it is left as it is: later changes to a configured value are the user's. A different overlay, which comes
/// with an updated system, is written again.
///
/// Installed REGF is the first-boot base and the baseline for a valid journal-only checkpoint. A
/// present primary is decoded according to its declared magic and never falls through to installed
/// media after corruption. A journal without a primary remains persisted state, not absence.
pub fn compose_boot_system_hive(
    installed: Option<&RegfHive<'_>>,
    persisted_primary: Option<&[u8]>,
    persisted_log: &[u8],
    generated_overlay_image: &[u8],
) -> Result<ComposedBootSystemHive, BootSystemHiveComposeError> {
    compose_boot_system_hive_inner(
        installed,
        persisted_primary,
        persisted_log,
        generated_overlay_image,
        None,
    )
}

/// Compose a recovered WAL suffix only if every acknowledged semantic sequence is applied.
/// Snapshot LOG retains its torn-tail recovery behavior; the separately committed WAL suffix
/// must be complete and advance the snapshot's replayed sequence.
pub fn compose_boot_system_hive_with_wal_suffix(
    installed: Option<&RegfHive<'_>>,
    persisted_primary: Option<&[u8]>,
    persisted_log: &[u8],
    generated_overlay_image: &[u8],
    suffix: BootSystemWalSuffix,
) -> Result<ComposedBootSystemHive, BootSystemHiveComposeError> {
    compose_boot_system_hive_inner(
        installed,
        persisted_primary,
        persisted_log,
        generated_overlay_image,
        Some(suffix),
    )
}

fn compose_boot_system_hive_inner(
    installed: Option<&RegfHive<'_>>,
    persisted_primary: Option<&[u8]>,
    persisted_log: &[u8],
    generated_overlay_image: &[u8],
    wal_suffix: Option<BootSystemWalSuffix>,
) -> Result<ComposedBootSystemHive, BootSystemHiveComposeError> {
    let (mut base, origin) = match persisted_primary {
        Some(bytes) if bytes.starts_with(&nt_hive_core::HIVE_IMAGE_MAGIC) => (
            nt_hive_core::decode_image(bytes).map_err(BootSystemHiveComposeError::PersistedCore)?,
            BootSystemHiveOrigin::PersistedCore,
        ),
        Some(bytes) if bytes.starts_with(b"regf") => {
            let persisted =
                RegfHive::new(bytes).ok_or(BootSystemHiveComposeError::PersistedRegfInvalid)?;
            let (hive, _) = try_import_regf_into_hive(&persisted, HiveKind::System)
                .map_err(BootSystemHiveComposeError::PersistedRegfImport)?;
            (hive, BootSystemHiveOrigin::PersistedRegf)
        }
        Some(_) => return Err(BootSystemHiveComposeError::PersistedFormat),
        None if !persisted_log.is_empty() => {
            let installed = installed.ok_or(BootSystemHiveComposeError::InstalledMissing)?;
            let (hive, _) = try_import_regf_into_hive(installed, HiveKind::System)
                .map_err(BootSystemHiveComposeError::InstalledImport)?;
            (hive, BootSystemHiveOrigin::PersistedJournalOnly)
        }
        None => {
            let installed = installed.ok_or(BootSystemHiveComposeError::InstalledMissing)?;
            let (hive, _) = try_import_regf_into_hive(installed, HiveKind::System)
                .map_err(BootSystemHiveComposeError::InstalledImport)?;
            (hive, BootSystemHiveOrigin::InstalledRegf)
        }
    };
    let base_sequence = base.sequence;
    let replayed_sequence = if let Some(suffix) = wal_suffix {
        let snapshot_log = persisted_log.get(..suffix.snapshot_log_len).ok_or(
            BootSystemHiveComposeError::PersistedLog(nt_hive_core::HiveLogReplayError::Truncated),
        )?;
        let wal_log = persisted_log.get(suffix.snapshot_log_len..).ok_or(
            BootSystemHiveComposeError::PersistedLog(nt_hive_core::HiveLogReplayError::Truncated),
        )?;
        let snapshot_sequence =
            nt_hive_core::try_replay_log(&mut base, snapshot_log, base_sequence)
                .map_err(BootSystemHiveComposeError::PersistedLog)?;
        if suffix.first_sequence <= snapshot_sequence {
            return Err(BootSystemHiveComposeError::PersistedLog(
                nt_hive_core::HiveLogReplayError::NonAdvancingSequence,
            ));
        }
        if snapshot_sequence.checked_add(1) != Some(suffix.first_sequence) {
            return Err(BootSystemHiveComposeError::PersistedLog(
                nt_hive_core::HiveLogReplayError::SequenceGap,
            ));
        }
        let last = nt_hive_core::try_replay_log_complete(&mut base, wal_log, snapshot_sequence)
            .map_err(BootSystemHiveComposeError::PersistedLog)?;
        if last != suffix.last_sequence {
            return Err(BootSystemHiveComposeError::PersistedLog(
                nt_hive_core::HiveLogReplayError::NonAdvancingSequence,
            ));
        }
        last
    } else {
        nt_hive_core::try_replay_log(&mut base, persisted_log, base_sequence)
            .map_err(BootSystemHiveComposeError::PersistedLog)?
    };
    let mut generated = nt_hive_core::decode_image(generated_overlay_image)
        .map_err(BootSystemHiveComposeError::GeneratedOverlay)?;
    let identity = configuration_identity(generated_overlay_image);
    let configured = !has_configuration(&base, &identity);
    let hive = if configured {
        let selected = generated.current_control_set().map_err(|_| {
            BootSystemHiveComposeError::Compose(
                nt_hive_core::HiveOverlayError::InvalidControlSetSelection,
            )
        })?;
        let key = generated.create_key(selected.as_str());
        generated.set_value(
            key,
            CONFIGURATION_VALUE,
            RegistryValueType::Qword,
            identity.to_vec(),
        );
        nt_hive_core::compose_system_hive_overlay_secured(&base, &generated)
            .map_err(BootSystemHiveComposeError::Compose)?
    } else {
        base.finish_clean_import_at_sequence(base.sequence);
        base
    };
    Ok(ComposedBootSystemHive {
        hive,
        origin,
        replayed_sequence,
        configured,
    })
}

/// Fold a path component for case-insensitive comparison.
fn fold(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        for lc in c.to_lowercase() {
            out.push(lc);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use nt_config_manager::ConfigManager;

    #[test]
    fn a_key_is_restored_from_a_regf_file_or_our_own_image() {
        let mut file = alloc::vec![0u8; HBIN_BASE + 0x400];
        file[..4].copy_from_slice(b"regf");
        write_u32(&mut file, 0x24, 0x20);
        write_nk(&mut file, 0x20, HCELL_NIL, b"ROOT");
        write_nk(&mut file, 0xa0, 0x20, b"Child");
        write_subkey_list(&mut file, 0x120, &[0xa0]);
        set_nk_subkeys(&mut file, 0x20, 0x120);
        let image = saved_hive_image(file.clone()).unwrap();
        let hive = nt_hive_core::decode_image(&image).unwrap();
        assert!(hive.open_key("Child").is_some());
        assert_eq!(saved_hive_image(image.clone()), Ok(image.clone()));

        write_u32(&mut file, 0x24, 0x120); // the root is a subkey list
        assert_eq!(saved_hive_image(file), Err(SavedHiveError::Corrupt));
        let mut damaged = image.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert_eq!(saved_hive_image(damaged), Err(SavedHiveError::Corrupt));
        assert_eq!(
            saved_hive_image(image[..20].to_vec()),
            Err(SavedHiveError::Corrupt)
        );
        assert_eq!(
            saved_hive_image(b"regf".to_vec()),
            Err(SavedHiveError::Corrupt)
        );
        for text in [&b""[..], b"re", b"[Version]\r\nSignature=\"$CHICAGO$\""] {
            assert_eq!(
                saved_hive_image(text.to_vec()),
                Err(SavedHiveError::NotRegistryFile)
            );
        }
    }

    fn write_u16(data: &mut [u8], offset: usize, value: u16) {
        data[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn write_u32(data: &mut [u8], offset: usize, value: u32) {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn write_nk(data: &mut [u8], cell: u32, parent: u32, name: &[u8]) {
        let offset = HBIN_BASE + cell as usize;
        data[offset..offset + 4].copy_from_slice(&(-0x80i32).to_le_bytes());
        let body = offset + 4;
        data[body..body + 2].copy_from_slice(b"nk");
        write_u16(data, body + 0x02, 0x20); // compressed (single-byte) name
        write_u32(data, body + 0x10, parent);
        write_u32(data, body + 0x2c, HCELL_NIL);
        write_u32(data, body + 0x30, HCELL_NIL);
        write_u16(data, body + 0x48, name.len() as u16);
        data[body + 0x4c..body + 0x4c + name.len()].copy_from_slice(name);
    }

    fn write_subkey_list(data: &mut [u8], cell: u32, children: &[u32]) {
        let offset = HBIN_BASE + cell as usize;
        data[offset..offset + 4].copy_from_slice(&(-0x40i32).to_le_bytes());
        let body = offset + 4;
        data[body..body + 2].copy_from_slice(b"lf");
        write_u16(data, body + 0x02, children.len() as u16);
        for (i, child) in children.iter().enumerate() {
            write_u32(data, body + 0x04 + i * 8, *child);
        }
    }

    fn set_nk_subkeys(data: &mut [u8], cell: u32, list: u32) {
        let body = HBIN_BASE + cell as usize + 4;
        let list_body = HBIN_BASE + list as usize + 4;
        let count = u16le(data, list_body + 0x02).unwrap_or(0) as u32;
        write_u32(data, body + 0x14, count);
        write_u32(data, body + 0x1c, list);
    }

    fn set_nk_values(data: &mut [u8], cell: u32, list: u32, count: usize) {
        let body = HBIN_BASE + cell as usize + 4;
        write_u32(data, body + 0x24, count as u32);
        write_u32(data, body + 0x28, list);
    }

    fn write_value_list(data: &mut [u8], cell: u32, values: &[u32]) {
        let offset = HBIN_BASE + cell as usize;
        data[offset..offset + 4].copy_from_slice(&(-0x40i32).to_le_bytes());
        let body = offset + 4;
        for (i, value) in values.iter().enumerate() {
            write_u32(data, body + i * 4, *value);
        }
    }

    fn write_data_cell(data: &mut [u8], cell: u32, bytes: &[u8]) {
        let offset = HBIN_BASE + cell as usize;
        data[offset..offset + 4].copy_from_slice(&(-0x80i32).to_le_bytes());
        data[offset + 4..offset + 4 + bytes.len()].copy_from_slice(bytes);
    }

    fn set_nk_class(data: &mut [u8], cell: u32, class_cell: u32, class_len: usize) {
        let body = HBIN_BASE + cell as usize + 4;
        write_u32(data, body + 0x30, class_cell);
        write_u16(data, body + 0x4a, class_len as u16);
    }

    fn set_nk_security(data: &mut [u8], cell: u32, security_cell: u32) {
        let body = HBIN_BASE + cell as usize + 4;
        write_u32(data, body + 0x2c, security_cell);
    }

    fn write_security_cell(data: &mut [u8], cell: u32, reference_count: u32, descriptor: &[u8]) {
        let offset = HBIN_BASE + cell as usize;
        data[offset..offset + 4].copy_from_slice(&(-0x80i32).to_le_bytes());
        let body = offset + 4;
        data[body..body + 2].copy_from_slice(b"sk");
        write_u32(data, body + 0x04, cell);
        write_u32(data, body + 0x08, cell);
        write_u32(data, body + 0x0c, reference_count);
        write_u32(data, body + 0x10, descriptor.len() as u32);
        data[body + 0x14..body + 0x14 + descriptor.len()].copy_from_slice(descriptor);
    }

    fn write_vk_data(data: &mut [u8], cell: u32, name: &[u8], value_type: u32, data_cell: u32) {
        let offset = HBIN_BASE + cell as usize;
        data[offset..offset + 4].copy_from_slice(&(-0x80i32).to_le_bytes());
        let body = offset + 4;
        data[body..body + 2].copy_from_slice(b"vk");
        write_u16(data, body + 0x02, name.len() as u16);
        data[body + 0x14..body + 0x14 + name.len()].copy_from_slice(name);
        write_u32(data, body + 0x08, data_cell);
        write_u32(data, body + 0x0c, value_type);
        write_u16(data, body + 0x10, 1); // compressed ASCII value name
    }

    fn write_vk_inline(data: &mut [u8], cell: u32, name: &[u8], value_type: u32, value: u32) {
        let offset = HBIN_BASE + cell as usize;
        data[offset..offset + 4].copy_from_slice(&(-0x80i32).to_le_bytes());
        let body = offset + 4;
        data[body..body + 2].copy_from_slice(b"vk");
        write_u16(data, body + 0x02, name.len() as u16);
        write_u32(data, body + 0x04, 0x8000_0004);
        write_u32(data, body + 0x08, value);
        write_u32(data, body + 0x0c, value_type);
        write_u16(data, body + 0x10, 1); // compressed ASCII value name
        data[body + 0x14..body + 0x14 + name.len()].copy_from_slice(name);
    }

    fn write_vk_inline_dword(data: &mut [u8], cell: u32, name: &[u8], value: u32) {
        write_vk_inline(data, cell, name, RegistryValueType::Dword as u32, value);
    }

    fn utf16le(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for unit in s.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    fn utf16le_sz(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for unit in s.encode_utf16().chain(core::iter::once(0)) {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    #[test]
    fn imported_nk_link_kind_survives_image_and_subtree_export() {
        let (mut bytes, _) = metadata_test_hive();
        let child_body = HBIN_BASE + 0xa0 + 4;
        write_u16(&mut bytes, child_body + 2, 0x20 | 0x10);
        bytes[child_body + 4..child_body + 12]
            .copy_from_slice(&0x01DC_0000_1234_5678u64.to_le_bytes());
        let source = RegfHive::new(&bytes).unwrap();
        assert_eq!(source.last_write_time(0xa0), Some(0x01DC_0000_1234_5678));
        assert_eq!(
            source.key_kind(source.root()),
            Ok(nt_hive_core::KeyKind::Ordinary)
        );
        assert_eq!(
            source.key_kind(0xa0),
            Ok(nt_hive_core::KeyKind::SymbolicLink)
        );
        let (hive, _) = try_import_regf_into_hive(&source, HiveKind::System).unwrap();
        let child = hive.open_key("Child").unwrap();
        assert_eq!(
            hive.key_kind(child),
            Some(nt_hive_core::KeyKind::SymbolicLink)
        );
        assert_eq!(hive.last_write_time(child), Some(0x01DC_0000_1234_5678));
        assert_eq!(
            hive.last_write_time(hive.root()),
            source.last_write_time(source.root())
        );
        let restored = nt_hive_core::decode_image(&nt_hive_core::encode_image(&hive)).unwrap();
        assert_eq!(
            restored.key_kind(restored.open_key("Child").unwrap()),
            Some(nt_hive_core::KeyKind::SymbolicLink)
        );
        let subtree = nt_hive_core::decode_image(
            &nt_hive_core::try_encode_subtree_image(&hive, child).unwrap(),
        )
        .unwrap();
        assert_eq!(
            subtree.key_kind(subtree.root()),
            Some(nt_hive_core::KeyKind::SymbolicLink)
        );
    }

    fn metadata_test_hive() -> (Vec<u8>, Vec<u8>) {
        const ROOT: u32 = 0x20;
        const CHILD: u32 = 0xa0;
        const ROOT_LIST: u32 = 0x120;
        const ROOT_CLASS: u32 = 0x180;
        const CHILD_CLASS: u32 = 0x200;
        const SHARED_SECURITY: u32 = 0x280;

        let mut data = vec![0u8; 0x2000];
        data[..4].copy_from_slice(b"regf");
        write_u32(&mut data, 0x24, ROOT);
        write_nk(&mut data, ROOT, HCELL_NIL, b"SYSTEM");
        write_nk(&mut data, CHILD, ROOT, b"Child");
        write_subkey_list(&mut data, ROOT_LIST, &[CHILD]);
        set_nk_subkeys(&mut data, ROOT, ROOT_LIST);

        let root_class = utf16le("RootClass");
        let child_class = utf16le("ChildClass");
        write_data_cell(&mut data, ROOT_CLASS, &root_class);
        write_data_cell(&mut data, CHILD_CLASS, &child_class);
        set_nk_class(&mut data, ROOT, ROOT_CLASS, root_class.len());
        set_nk_class(&mut data, CHILD, CHILD_CLASS, child_class.len());

        let descriptor = vec![
            1, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        write_security_cell(&mut data, SHARED_SECURITY, 2, &descriptor);
        set_nk_security(&mut data, ROOT, SHARED_SECURITY);
        set_nk_security(&mut data, CHILD, SHARED_SECURITY);
        (data, descriptor)
    }

    fn path_test_hive() -> Vec<u8> {
        const ROOT: u32 = 0x20;
        const CHILD: u32 = 0xa0;
        const GRANDCHILD: u32 = 0x120;
        let mut data = vec![0u8; 0x2000];
        data[..4].copy_from_slice(b"regf");
        write_u32(&mut data, 0x24, ROOT);
        write_nk(&mut data, ROOT, u32::MAX, b"SYSTEM");
        write_nk(&mut data, CHILD, ROOT, b"ControlSet001");
        write_nk(&mut data, GRANDCHILD, CHILD, b"Control");
        data
    }

    fn services_test_hive() -> Vec<u8> {
        const ROOT: u32 = 0x20;
        const CONTROL_SET: u32 = 0x100;
        const SERVICES: u32 = 0x180;
        const NPFS: u32 = 0x240;
        const PARAMETERS: u32 = 0x300;
        const CONTROL: u32 = 0x880;
        const SERVICE_GROUP_ORDER: u32 = 0x900;
        const ENUM: u32 = 0xb00;
        const ENUM_PCI: u32 = 0xb80;
        const ENUM_DEVICE: u32 = 0xc00;
        const ENUM_INSTANCE: u32 = 0xc80;
        const SELECT: u32 = 0x1100;

        const ROOT_LIST: u32 = 0x380;
        const CS_LIST: u32 = 0x3c0;
        const SERVICES_LIST: u32 = 0x400;
        const NPFS_LIST: u32 = 0x440;
        const CONTROL_LIST: u32 = 0x980;
        const ENUM_LIST: u32 = 0xd00;
        const ENUM_PCI_LIST: u32 = 0xd40;
        const ENUM_DEVICE_LIST: u32 = 0xd80;
        const SELECT_VALUE_LIST: u32 = 0x1180;

        const NPFS_VALUE_LIST: u32 = 0x480;
        const VK_IMAGE: u32 = 0x500;
        const VK_TYPE: u32 = 0x580;
        const VK_START: u32 = 0x600;
        const VK_ERROR: u32 = 0x680;
        const IMAGE_DATA: u32 = 0x700;

        const PARAM_VALUE_LIST: u32 = 0x780;
        const VK_ANSWER: u32 = 0x800;
        const SGO_VALUE_LIST: u32 = 0x9c0;
        const VK_SGO_LIST: u32 = 0xa00;
        const SGO_LIST_DATA: u32 = 0xa80;
        const ENUM_INSTANCE_VALUE_LIST: u32 = 0xdc0;
        const VK_ENUM_SERVICE: u32 = 0xe00;
        const VK_ENUM_PDO: u32 = 0xe80;
        const VK_ENUM_HWID: u32 = 0xf00;
        const ENUM_SERVICE_DATA: u32 = 0xf80;
        const ENUM_PDO_DATA: u32 = 0x1000;
        const ENUM_HWID_DATA: u32 = 0x1080;
        const VK_CURRENT: u32 = 0x1200;

        let mut data = vec![0u8; 0x3000];
        data[..4].copy_from_slice(b"regf");
        write_u32(&mut data, 0x24, ROOT);

        write_nk(&mut data, ROOT, u32::MAX, b"SYSTEM");
        write_nk(&mut data, CONTROL_SET, ROOT, b"ControlSet001");
        write_nk(&mut data, SELECT, ROOT, b"Select");
        write_nk(&mut data, SERVICES, CONTROL_SET, b"Services");
        write_nk(&mut data, NPFS, SERVICES, b"Npfs");
        write_nk(&mut data, PARAMETERS, NPFS, b"Parameters");
        write_nk(&mut data, CONTROL, CONTROL_SET, b"Control");
        write_nk(
            &mut data,
            SERVICE_GROUP_ORDER,
            CONTROL,
            b"ServiceGroupOrder",
        );
        write_nk(&mut data, ENUM, CONTROL_SET, b"Enum");
        write_nk(&mut data, ENUM_PCI, ENUM, b"PCI");
        write_nk(&mut data, ENUM_DEVICE, ENUM_PCI, b"VEN_8086&DEV_100E");
        write_nk(&mut data, ENUM_INSTANCE, ENUM_DEVICE, b"3&11583659&0&18");

        write_subkey_list(&mut data, ROOT_LIST, &[CONTROL_SET, SELECT]);
        write_subkey_list(&mut data, CS_LIST, &[SERVICES, CONTROL, ENUM]);
        write_subkey_list(&mut data, SERVICES_LIST, &[NPFS]);
        write_subkey_list(&mut data, NPFS_LIST, &[PARAMETERS]);
        write_subkey_list(&mut data, CONTROL_LIST, &[SERVICE_GROUP_ORDER]);
        write_subkey_list(&mut data, ENUM_LIST, &[ENUM_PCI]);
        write_subkey_list(&mut data, ENUM_PCI_LIST, &[ENUM_DEVICE]);
        write_subkey_list(&mut data, ENUM_DEVICE_LIST, &[ENUM_INSTANCE]);
        set_nk_subkeys(&mut data, ROOT, ROOT_LIST);
        set_nk_subkeys(&mut data, CONTROL_SET, CS_LIST);
        set_nk_subkeys(&mut data, SERVICES, SERVICES_LIST);
        set_nk_subkeys(&mut data, NPFS, NPFS_LIST);
        set_nk_subkeys(&mut data, CONTROL, CONTROL_LIST);
        set_nk_subkeys(&mut data, ENUM, ENUM_LIST);
        set_nk_subkeys(&mut data, ENUM_PCI, ENUM_PCI_LIST);
        set_nk_subkeys(&mut data, ENUM_DEVICE, ENUM_DEVICE_LIST);

        write_value_list(&mut data, SELECT_VALUE_LIST, &[VK_CURRENT]);
        set_nk_values(&mut data, SELECT, SELECT_VALUE_LIST, 1);
        write_vk_inline_dword(&mut data, VK_CURRENT, b"Current", 1);

        write_value_list(
            &mut data,
            NPFS_VALUE_LIST,
            &[VK_IMAGE, VK_TYPE, VK_START, VK_ERROR],
        );
        set_nk_values(&mut data, NPFS, NPFS_VALUE_LIST, 4);
        let image = utf16le_sz(r"system32\drivers\npfs.sys");
        write_data_cell(&mut data, IMAGE_DATA, &image);
        write_vk_data(
            &mut data,
            VK_IMAGE,
            b"ImagePath",
            RegistryValueType::ExpandSz as u32,
            IMAGE_DATA,
        );
        write_u32(
            &mut data,
            HBIN_BASE + VK_IMAGE as usize + 4 + 0x04,
            image.len() as u32,
        );
        write_vk_inline_dword(
            &mut data,
            VK_TYPE,
            b"Type",
            nt_config_manager::SERVICE_FILE_SYSTEM_DRIVER,
        );
        write_vk_inline_dword(
            &mut data,
            VK_START,
            b"Start",
            nt_config_manager::SERVICE_SYSTEM_START,
        );
        write_vk_inline_dword(&mut data, VK_ERROR, b"ErrorControl", 1);

        write_value_list(&mut data, PARAM_VALUE_LIST, &[VK_ANSWER]);
        set_nk_values(&mut data, PARAMETERS, PARAM_VALUE_LIST, 1);
        write_vk_inline_dword(&mut data, VK_ANSWER, b"Answer", 42);

        write_value_list(&mut data, SGO_VALUE_LIST, &[VK_SGO_LIST]);
        set_nk_values(&mut data, SERVICE_GROUP_ORDER, SGO_VALUE_LIST, 1);
        let group_order =
            nt_config_manager::encode_multi_sz(&["FSFilter Infrastructure", "File System"]);
        write_data_cell(&mut data, SGO_LIST_DATA, &group_order);
        write_vk_data(
            &mut data,
            VK_SGO_LIST,
            b"List",
            RegistryValueType::MultiSz as u32,
            SGO_LIST_DATA,
        );
        write_u32(
            &mut data,
            HBIN_BASE + VK_SGO_LIST as usize + 4 + 0x04,
            group_order.len() as u32,
        );

        write_value_list(
            &mut data,
            ENUM_INSTANCE_VALUE_LIST,
            &[VK_ENUM_SERVICE, VK_ENUM_PDO, VK_ENUM_HWID],
        );
        set_nk_values(&mut data, ENUM_INSTANCE, ENUM_INSTANCE_VALUE_LIST, 3);
        let enum_service = utf16le_sz("E1000");
        write_data_cell(&mut data, ENUM_SERVICE_DATA, &enum_service);
        write_vk_data(
            &mut data,
            VK_ENUM_SERVICE,
            b"Service",
            RegistryValueType::Sz as u32,
            ENUM_SERVICE_DATA,
        );
        write_u32(
            &mut data,
            HBIN_BASE + VK_ENUM_SERVICE as usize + 4 + 0x04,
            enum_service.len() as u32,
        );
        let pdo_name = utf16le_sz(r"\Device\NTPNP_PCI0001");
        write_data_cell(&mut data, ENUM_PDO_DATA, &pdo_name);
        write_vk_data(
            &mut data,
            VK_ENUM_PDO,
            b"PdoName",
            RegistryValueType::Sz as u32,
            ENUM_PDO_DATA,
        );
        write_u32(
            &mut data,
            HBIN_BASE + VK_ENUM_PDO as usize + 4 + 0x04,
            pdo_name.len() as u32,
        );
        let hardware_ids =
            nt_config_manager::encode_multi_sz(&[r"PCI\VEN_8086&DEV_100E", r"PCI\VEN_8086"]);
        write_data_cell(&mut data, ENUM_HWID_DATA, &hardware_ids);
        write_vk_data(
            &mut data,
            VK_ENUM_HWID,
            b"HardwareID",
            RegistryValueType::MultiSz as u32,
            ENUM_HWID_DATA,
        );
        write_u32(
            &mut data,
            HBIN_BASE + VK_ENUM_HWID as usize + 4 + 0x04,
            hardware_ids.len() as u32,
        );

        data
    }

    #[test]
    fn reconstructs_key_path_relative_to_root() {
        let data = path_test_hive();
        let hive = RegfHive::new(&data).expect("valid test hive");
        assert_eq!(hive.key_path(hive.root()).as_deref(), Some(""));
        assert_eq!(hive.key_path(0xa0).as_deref(), Some("ControlSet001"));
        assert_eq!(
            hive.key_path(0x120).as_deref(),
            Some("ControlSet001\\Control")
        );
    }

    #[test]
    fn rejects_cyclic_key_parents() {
        let mut data = path_test_hive();
        write_u32(&mut data, HBIN_BASE + 0xa0 + 4 + 0x10, 0x120);
        let hive = RegfHive::new(&data).expect("valid test hive");
        assert_eq!(hive.key_path(0x120), None);
    }

    #[test]
    fn imports_services_into_config_manager() {
        let data = services_test_hive();
        let hive = RegfHive::new(&data).expect("valid test hive");
        let services = hive
            .open_key(r"ControlSet001\Services")
            .expect("services key");
        assert_eq!(
            hive.subkeys(services)
                .first()
                .map(|(name, _)| name.as_str()),
            Some("npfs")
        );
        assert_eq!(
            hive.subkeys_raw(services)
                .first()
                .map(|(name, _)| name.as_str()),
            Some("Npfs")
        );
        assert_eq!(
            hive.subkey_by_index(services, 0)
                .map(|(name, _)| name)
                .as_deref(),
            Some("npfs")
        );
        assert_eq!(hive.subkey_name_utf16_len_by_index(services, 0), Some(4));
        assert!(hive.subkey_by_index(services, 1).is_none());
        let npfs = hive.open_key(r"ControlSet001\Services\Npfs").unwrap();
        assert_eq!(hive.value_count(npfs), 4);
        assert!(hive.value_exists(npfs, "ImagePath"));
        assert!(!hive.value_exists(npfs, "Missing"));
        assert_eq!(
            hive.value_matches(
                npfs,
                "ImagePath",
                RegistryValueType::ExpandSz as u32,
                utf16le_sz(r"system32\drivers\npfs.sys").as_slice(),
            ),
            Some(true)
        );
        assert_eq!(
            hive.value_matches(
                npfs,
                "ImagePath",
                RegistryValueType::ExpandSz as u32,
                b"small"
            ),
            Some(false)
        );
        let (name, ty, data) = hive.value_by_index(npfs, 0).unwrap();
        assert_eq!(name, "ImagePath");
        assert_eq!(ty, RegistryValueType::ExpandSz as u32);
        assert_eq!(data, utf16le_sz(r"system32\drivers\npfs.sys"));
        assert_eq!(
            hive.value_lengths_by_index(npfs, 0),
            Some((
                "ImagePath".len() * 2,
                utf16le_sz(r"system32\drivers\npfs.sys").len()
            ))
        );
    }

    #[test]
    fn lossless_import_rejects_malformed_subkey_graphs() {
        let mut data = services_test_hive();
        write_subkey_list(&mut data, 0x440, &[0x300, 0x240]);
        let hive = RegfHive::new(&data).expect("valid test hive");
        assert_eq!(
            try_import_regf_into_hive(&hive, HiveKind::System).err(),
            Some(RegfHiveImportError::InvalidSubkeyList)
        );
    }

    #[test]
    fn imports_regf_into_mutable_hive_authority() {
        let data = services_test_hive();
        let source = RegfHive::new(&data).expect("valid test hive");
        let counts = count_regf_key_cells(&source, source.root(), 0, &mut Vec::new())
            .expect("count valid REGF cells");
        let (mut hive, stats) = import_regf_into_hive(&source, HiveKind::System);

        assert_eq!(
            stats,
            RegfHiveImportStats {
                keys: 12,
                values: 10,
                classes: 0,
                security_descriptors: 0,
            }
        );
        assert_eq!(counts.keys, stats.keys);
        assert_eq!(counts.values, stats.values);
        assert_eq!(hive.dirty_count(), 0);
        assert_eq!(hive.sequence, 0);
        assert_eq!(hive.generation, 0);

        let npfs = hive.open_key(r"ControlSet001\Services\Npfs").expect("Npfs");
        assert_eq!(
            hive.query_dword(npfs, "Type"),
            Some(nt_config_manager::SERVICE_FILE_SYSTEM_DRIVER)
        );
        assert_eq!(
            hive.query_dword(npfs, "Start"),
            Some(nt_config_manager::SERVICE_SYSTEM_START)
        );
        let (image_ty, image_data) = hive.query_value(npfs, "ImagePath").unwrap();
        assert_eq!(image_ty, RegistryValueType::ExpandSz);
        assert_eq!(
            image_data,
            utf16le_sz(r"system32\drivers\npfs.sys").as_slice()
        );

        let answer = hive
            .open_key(r"ControlSet001\Services\Npfs\Parameters")
            .and_then(|key| hive.query_dword(key, "Answer"));
        assert_eq!(answer, Some(42));
        let enum_instance = hive
            .open_key(r"ControlSet001\Enum\PCI\VEN_8086&DEV_100E\3&11583659&0&18")
            .expect("PCI instance");
        let (service_ty, service_data) = hive.query_value(enum_instance, "Service").unwrap();
        assert_eq!(service_ty, RegistryValueType::Sz);
        assert_eq!(service_data, utf16le_sz("E1000").as_slice());

        let mut manager = nt_hive_core::HiveManager::new(nt_hive_core::MemoryHiveIoProvider::new());
        manager.flush(&mut hive).expect("checkpoint imported hive");
        let provider = manager.into_provider();
        let mut reboot_manager = nt_hive_core::HiveManager::new(provider);
        let rebooted = reboot_manager.boot(HiveKind::System).expect("reboot hive");
        let reboot_npfs = rebooted
            .open_key(r"ControlSet001\Services\Npfs")
            .expect("rebooted Npfs");
        assert_eq!(rebooted.query_dword(reboot_npfs, "ErrorControl"), Some(1));
        let (reboot_image_ty, reboot_image_data) =
            rebooted.query_value(reboot_npfs, "ImagePath").unwrap();
        assert_eq!(reboot_image_ty, RegistryValueType::ExpandSz);
        assert_eq!(
            reboot_image_data,
            utf16le_sz(r"system32\drivers\npfs.sys").as_slice()
        );
        assert_eq!(rebooted.dirty_count(), 0);
    }

    #[test]
    fn regf_class_and_shared_security_metadata_survive_full_and_subtree_import() {
        let (data, descriptor) = metadata_test_hive();
        let source = RegfHive::new(&data).expect("metadata hive");
        let child = source.open_key("Child").expect("child key");
        assert_eq!(
            source.key_class(source.root()),
            Ok(Some("RootClass".into()))
        );
        assert_eq!(source.key_class(child), Ok(Some("ChildClass".into())));
        assert_eq!(
            source.key_security_descriptor(source.root()),
            Ok(Some(descriptor.as_slice()))
        );
        assert_eq!(
            source.key_security_descriptor(child),
            Ok(Some(descriptor.as_slice()))
        );

        let (hive, stats) =
            try_import_regf_into_hive(&source, HiveKind::System).expect("full metadata import");
        assert_eq!(stats.keys, 2);
        assert_eq!(stats.classes, 2);
        assert_eq!(stats.security_descriptors, 2);
        assert_eq!(hive.key_class(hive.root()), Some("RootClass"));
        assert_eq!(
            hive.key_security_descriptor(hive.root()),
            Some(descriptor.as_slice())
        );
        let imported_child = hive.open_key("Child").expect("imported child");
        assert_eq!(hive.key_class(imported_child), Some("ChildClass"));
        assert_eq!(
            hive.key_security_descriptor(imported_child),
            Some(descriptor.as_slice())
        );
        assert_eq!(hive.sequence, 0);
        assert_eq!(hive.generation, 0);
        assert_eq!(hive.dirty_count(), 0);

        let (subtree, subtree_stats) =
            try_import_regf_subtree_into_hive(&source, child, HiveKind::System)
                .expect("subtree metadata import");
        assert_eq!(subtree_stats.classes, 1);
        assert_eq!(subtree_stats.security_descriptors, 1);
        assert_eq!(subtree.key_class(subtree.root()), Some("ChildClass"));
        assert_eq!(
            subtree.key_security_descriptor(subtree.root()),
            Some(descriptor.as_slice())
        );

        let encoded = nt_hive_core::encode_image(&hive);
        let decoded = nt_hive_core::decode_image(&encoded).expect("decode metadata hive");
        let decoded_child = decoded.open_key("Child").expect("decoded child");
        assert_eq!(decoded.key_class(decoded.root()), Some("RootClass"));
        assert_eq!(decoded.key_class(decoded_child), Some("ChildClass"));
        assert_eq!(
            decoded.key_security_descriptor(decoded_child),
            Some(descriptor.as_slice())
        );
    }

    #[test]
    fn regf_metadata_import_rejects_advertised_malformed_cells() {
        const ROOT: u32 = 0x20;
        const ROOT_CLASS: u32 = 0x180;
        const SHARED_SECURITY: u32 = 0x280;

        let (mut absent_class, _) = metadata_test_hive();
        let root_body = HBIN_BASE + ROOT as usize + 4;
        write_u16(&mut absent_class, root_body + 0x4a, 0);
        write_u32(&mut absent_class, root_body + 0x30, 0xdead_beef);
        let source = RegfHive::new(&absent_class).unwrap();
        assert_eq!(source.key_class(ROOT), Ok(None));

        let (mut nil_class, _) = metadata_test_hive();
        write_u32(&mut nil_class, root_body + 0x30, HCELL_NIL);
        let source = RegfHive::new(&nil_class).unwrap();
        assert_eq!(
            try_import_regf_into_hive(&source, HiveKind::System).err(),
            Some(RegfHiveImportError::InvalidClass)
        );

        let (mut odd_class, _) = metadata_test_hive();
        write_u16(&mut odd_class, root_body + 0x4a, 3);
        let source = RegfHive::new(&odd_class).unwrap();
        assert_eq!(
            try_import_regf_into_hive(&source, HiveKind::System).err(),
            Some(RegfHiveImportError::InvalidClass)
        );

        let (mut free_class, _) = metadata_test_hive();
        let class_offset = HBIN_BASE + ROOT_CLASS as usize;
        free_class[class_offset..class_offset + 4].copy_from_slice(&0x80i32.to_le_bytes());
        let source = RegfHive::new(&free_class).unwrap();
        assert_eq!(
            try_import_regf_into_hive(&source, HiveKind::System).err(),
            Some(RegfHiveImportError::InvalidClass)
        );

        let (mut invalid_utf16, _) = metadata_test_hive();
        write_u16(&mut invalid_utf16, root_body + 0x4a, 2);
        write_u16(
            &mut invalid_utf16,
            HBIN_BASE + ROOT_CLASS as usize + 4,
            0xd800,
        );
        let source = RegfHive::new(&invalid_utf16).unwrap();
        assert_eq!(
            try_import_regf_into_hive(&source, HiveKind::System).err(),
            Some(RegfHiveImportError::InvalidClass)
        );

        let (mut bad_security_signature, _) = metadata_test_hive();
        let security_body = HBIN_BASE + SHARED_SECURITY as usize + 4;
        bad_security_signature[security_body..security_body + 2].copy_from_slice(b"xx");
        let source = RegfHive::new(&bad_security_signature).unwrap();
        assert_eq!(
            try_import_regf_into_hive(&source, HiveKind::System).err(),
            Some(RegfHiveImportError::InvalidSecurityDescriptor)
        );

        let (mut empty_security, _) = metadata_test_hive();
        write_u32(&mut empty_security, security_body + 0x10, 0);
        let source = RegfHive::new(&empty_security).unwrap();
        assert_eq!(source.key_security_descriptor(ROOT), Ok(Some(&[][..])));
        let (hive, stats) = try_import_regf_into_hive(&source, HiveKind::Security)
            .expect("ReactOS mkhive zero-length root descriptor");
        assert_eq!(stats.security_descriptors, 2);
        assert_eq!(hive.key_security_descriptor(hive.root()), Some(&[][..]));

        let (mut short_security, _) = metadata_test_hive();
        write_u32(&mut short_security, security_body + 0x10, 19);
        let source = RegfHive::new(&short_security).unwrap();
        assert_eq!(
            try_import_regf_into_hive(&source, HiveKind::System).err(),
            Some(RegfHiveImportError::InvalidSecurityDescriptor)
        );

        let (mut overflowing_security, _) = metadata_test_hive();
        write_u32(&mut overflowing_security, security_body + 0x10, 0x1000);
        let source = RegfHive::new(&overflowing_security).unwrap();
        assert_eq!(
            try_import_regf_into_hive(&source, HiveKind::System).err(),
            Some(RegfHiveImportError::InvalidSecurityDescriptor)
        );

        let (mut mismatched_subkey_count, _) = metadata_test_hive();
        write_u32(&mut mismatched_subkey_count, root_body + 0x14, 2);
        let source = RegfHive::new(&mismatched_subkey_count).unwrap();
        assert_eq!(
            try_import_regf_into_hive(&source, HiveKind::System).err(),
            Some(RegfHiveImportError::InvalidSubkeyList)
        );
    }

    #[test]
    fn regf_import_preserves_every_supported_value_type_and_rejects_unknown_types() {
        const ROOT: u32 = 0x20;
        const VALUE_LIST: u32 = 0xa0;
        const FIRST_VALUE: u32 = 0x100;
        let mut data = vec![0u8; 0x3000];
        data[..4].copy_from_slice(b"regf");
        write_u32(&mut data, 0x24, ROOT);
        write_nk(&mut data, ROOT, HCELL_NIL, b"SYSTEM");
        let values: Vec<u32> = (0..12).map(|index| FIRST_VALUE + index * 0x80).collect();
        write_value_list(&mut data, VALUE_LIST, &values);
        set_nk_values(&mut data, ROOT, VALUE_LIST, values.len());
        for (raw_type, cell) in values.iter().copied().enumerate() {
            let name = alloc::format!("Type{raw_type}");
            write_vk_inline(
                &mut data,
                cell,
                name.as_bytes(),
                raw_type as u32,
                raw_type as u32,
            );
        }
        let source = RegfHive::new(&data).unwrap();
        let (hive, stats) = try_import_regf_into_hive(&source, HiveKind::System).unwrap();
        assert_eq!(stats.values, 12);
        for raw_type in 0..12u32 {
            let name = alloc::format!("Type{raw_type}");
            assert_eq!(
                hive.query_value(hive.root(), &name)
                    .map(|(value_type, data)| (value_type, data.to_vec())),
                Some((
                    RegistryValueType::from_u32(raw_type).unwrap(),
                    raw_type.to_le_bytes().to_vec()
                ))
            );
        }

        let first_value_body = HBIN_BASE + FIRST_VALUE as usize + 4;
        write_u32(&mut data, first_value_body + 0x0c, 12);
        let source = RegfHive::new(&data).unwrap();
        assert_eq!(
            try_import_regf_into_hive(&source, HiveKind::System).err(),
            Some(RegfHiveImportError::UnsupportedValueType(12))
        );

        write_u32(&mut data, first_value_body + 0x0c, 0);
        write_u32(&mut data, first_value_body + 0x04, 0x8000_0005);
        let source = RegfHive::new(&data).unwrap();
        assert_eq!(
            try_import_regf_into_hive(&source, HiveKind::System).err(),
            Some(RegfHiveImportError::InvalidValue)
        );
    }

    #[test]
    fn imported_regf_hive_replays_sidecar_journal_from_clean_baseline() {
        let data = services_test_hive();
        let source = RegfHive::new(&data).expect("valid test hive");
        let (mut hive, _) = import_regf_into_hive(&source, HiveKind::System);
        assert_eq!(hive.sequence, 0);
        assert_eq!(hive.dirty_count(), 0);

        let record = nt_hive_core::encode_log_record(
            &nt_hive_core::HiveLogOp::SetValue {
                path: r"ControlSet001\Services\Npfs\Parameters",
                name: "Journaled",
                value_type: nt_hive_core::RegistryValueType::Dword,
                data: &7u32.to_le_bytes(),
            },
            1,
        );
        let base_sequence = hive.sequence;
        let last_sequence = nt_hive_core::replay_log(&mut hive, &record, base_sequence);
        let params = hive
            .open_key(r"ControlSet001\Services\Npfs\Parameters")
            .expect("parameters key");
        assert_eq!(last_sequence, 1);
        assert_eq!(hive.query_dword(params, "Answer"), Some(42));
        assert_eq!(hive.query_dword(params, "Journaled"), Some(7));
    }

    #[test]
    fn imports_selected_regf_subtree_as_hive_root() {
        let data = services_test_hive();
        let source = RegfHive::new(&data).expect("valid test hive");
        let services = source
            .open_key(r"ControlSet001\Services")
            .expect("services key");
        let (hive, stats) = try_import_regf_subtree_into_hive(&source, services, HiveKind::System)
            .expect("subtree import");

        assert_eq!(
            stats,
            RegfHiveImportStats {
                keys: 3,
                values: 5,
                classes: 0,
                security_descriptors: 0,
            }
        );
        assert!(
            hive.open_key(r"ControlSet001").is_none(),
            "ancestors outside the selected subtree must not be imported"
        );
        let npfs = hive.open_key(r"Npfs").expect("Npfs child");
        assert_eq!(
            hive.query_dword(npfs, "Type"),
            Some(nt_config_manager::SERVICE_FILE_SYSTEM_DRIVER)
        );
        let parameters = hive.open_key(r"Npfs\Parameters").expect("Parameters");
        assert_eq!(hive.query_dword(parameters, "Answer"), Some(42));

        let image = nt_hive_core::try_encode_image(&hive).expect("encode imported subtree");
        let decoded = nt_hive_core::decode_image(&image).expect("decode imported subtree");
        assert!(decoded.open_key(r"ControlSet001").is_none());
        let decoded_parameters = decoded
            .open_key(r"Npfs\Parameters")
            .expect("decoded Parameters");
        assert_eq!(decoded.query_dword(decoded_parameters, "Answer"), Some(42));

        assert_eq!(
            try_import_regf_subtree_into_hive(&source, 0xDEAD_BEEF, HiveKind::System).err(),
            Some(RegfHiveImportError::InvalidSourceKey)
        );
    }

    #[test]
    fn imports_boot_config_into_config_manager() {
        let data = services_test_hive();
        let source = RegfHive::new(&data).expect("valid test hive");
        let (hive, _) =
            try_import_regf_into_hive(&source, HiveKind::System).expect("lossless import");
        let selected = hive.current_control_set().expect("selected control set");
        let mut cm = ConfigManager::new();
        assert_eq!(
            nt_hive_core::import_control_set_services_into_config_manager(
                &hive,
                &mut cm,
                selected.as_str(),
            ),
            1
        );
        assert_eq!(
            nt_hive_core::import_control_set_enum_into_config_manager(
                &hive,
                &mut cm,
                selected.as_str(),
            ),
            1
        );
        assert_eq!(
            nt_hive_core::import_control_set_service_group_order_into_config_manager(
                &hive,
                &mut cm,
                selected.as_str(),
            ),
            1
        );
        assert_eq!(
            cm.service_group_order(),
            vec![
                String::from("FSFilter Infrastructure"),
                String::from("File System"),
            ]
        );
        assert_eq!(cm.boot_system_driver_candidates()[0].name, "Npfs");
        let devnode = cm
            .devnode(r"PCI\VEN_8086&DEV_100E\3&11583659&0&18")
            .unwrap();
        assert_eq!(devnode.service.as_deref(), Some("E1000"));
        assert_eq!(devnode.pdo_name.as_deref(), Some(r"\Device\NTPNP_PCI0001"));
        assert_eq!(
            devnode.hardware_ids,
            vec![
                String::from(r"PCI\VEN_8086&DEV_100E"),
                String::from(r"PCI\VEN_8086"),
            ]
        );
    }

    #[test]
    fn reactos_system_hive_session_manager() {
        let bytes = match std::fs::read("/tmp/ros-system.hiv") {
            Ok(b) => b,
            Err(_) => {
                eprintln!("skip: /tmp/ros-system.hiv not present");
                return;
            }
        };
        let hive = RegfHive::new(&bytes).expect("valid regf hive");
        // The exact key smss's SmpInit reads (sminit.c:2328), after the CurrentControlSet alias.
        let sm = hive
            .open_key("ControlSet001\\Control\\Session Manager")
            .expect("Session Manager key must resolve in the real ReactOS SYSTEM hive");
        // It has subkeys (Environment, DOS Devices, KnownDLLs, SubSystems, Memory Management, …).
        let subs = hive.subkeys(sm);
        assert!(!subs.is_empty(), "Session Manager should have subkeys");
        let names: Vec<&str> = subs.iter().map(|(n, _)| n.as_str()).collect();
        assert!(
            names.iter().any(|n| n.contains("environment")),
            "expected an Environment subkey, got {names:?}"
        );
        // A well-known value under Session Manager.
        if let Some(sub) = hive.open_key("ControlSet001\\Control\\Session Manager\\SubSystems") {
            let vals = hive.values(sub);
            assert!(
                !vals.is_empty(),
                "SubSystems should have values (Required/Windows/…)"
            );
        }
    }

    #[test]
    fn reactos_system_hive_import_preserves_known_dll_directory() {
        let bytes =
            match std::fs::read("../../rust-micro/.tmp/reactos/reactos/system32/config/system")
                .or_else(|_| std::fs::read("/tmp/ros-system.hiv"))
            {
                Ok(bytes) => bytes,
                Err(_) => {
                    eprintln!("skip: staged ReactOS SYSTEM hive not present");
                    return;
                }
            };
        let source = RegfHive::new(&bytes).expect("valid regf hive");
        let (hive, stats) = import_regf_into_hive(&source, HiveKind::System);
        assert!(
            stats.values > 0,
            "expected imported values from the ReactOS SYSTEM hive"
        );

        let known_dlls = hive
            .open_key(r"ControlSet001\Control\Session Manager\KnownDlls")
            .expect("SMSS KnownDlls key must survive mutable-hive import");
        let (ty, data) = hive
            .query_value(known_dlls, "DllDirectory")
            .expect("SMSS KnownDlls\\DllDirectory value must survive mutable-hive import");
        assert_eq!(ty, RegistryValueType::ExpandSz);
        assert_eq!(data, utf16le_sz(r"%SystemRoot%\system32").as_slice());
        assert!(
            hive.value_count(known_dlls) > 1,
            "KnownDlls should carry DLL entries as well as DllDirectory"
        );

        let mut hives = nt_hive_core::MutableHiveSet::new();
        hives
            .mount(r"\Registry\Machine\System", 0, hive)
            .expect("mount selected SYSTEM hive");
        let known_dlls = hives
            .resolve_key(
                r"\registry\machine\system\currentcontrolset\control\session manager\KnownDlls",
            )
            .expect("SMSS KnownDlls key must resolve through mutable hive mount");
        let (ty, data) = hives
            .query_value(known_dlls, "DllDirectory")
            .expect("SMSS KnownDlls\\DllDirectory value must resolve through mutable hive mount");
        assert_eq!(ty, RegistryValueType::ExpandSz);
        assert_eq!(data, utf16le_sz(r"%SystemRoot%\system32").as_slice());
    }

    #[test]
    fn reactos_system_hive_import_preserves_nls_language_default() {
        let bytes =
            match std::fs::read("../../rust-micro/.tmp/reactos/reactos/system32/config/system")
                .or_else(|_| std::fs::read("/tmp/ros-system.hiv"))
            {
                Ok(bytes) => bytes,
                Err(_) => {
                    eprintln!("skip: staged ReactOS SYSTEM hive not present");
                    return;
                }
            };
        let source = RegfHive::new(&bytes).expect("valid regf hive");
        let (hive, stats) = import_regf_into_hive(&source, HiveKind::System);
        assert!(stats.values > 0, "expected imported SYSTEM hive values");

        let mut hives = nt_hive_core::MutableHiveSet::new();
        hives
            .mount(r"\Registry\Machine\System", 0, hive)
            .expect("mount selected SYSTEM hive");
        let nls_language = hives
            .resolve_key(r"\Registry\Machine\System\CurrentControlSet\Control\Nls\Language")
            .expect("Nls\\Language key must resolve through the mutable SYSTEM hive mount");
        let (ty, data) = hives
            .query_value(nls_language, "Default")
            .expect("Nls\\Language\\Default must survive mutable-hive import");
        assert_eq!(ty, RegistryValueType::Sz);
        assert_eq!(data, utf16le_sz("0409").as_slice());
    }

    #[test]
    fn windows_hiv_fixture_parses() {
        // A tiny real Windows hive shipped in references/ — validates base block + root nk.
        let path = "../../references/windows-kits/10/Assessment and Deployment Kit/Deployment Tools/amd64/DISM/WofAdk.hiv";
        match std::fs::read(path) {
            Ok(bytes) => {
                let hive = RegfHive::new(&bytes).expect("valid regf hive");
                // Root must be an nk; enumerating subkeys must stay in-bounds / not panic.
                let _ = hive.subkeys(hive.root());
            }
            Err(_) => eprintln!("skip: WofAdk.hiv fixture not present"),
        }
    }

    /// The genuine ReactOS `\reactos\system32\config\default` hive — the `HKEY_USERS\.DEFAULT`
    /// prototype that setup copies to become a new user's `ntuser.dat`, and therefore the hive the
    /// executive mounts through `NtLoadKey`. This asserts the two structures that flow depends on:
    /// the `Shell Folders` key `userenv!UpdateUsersShellFolderSettings` writes into, and the
    /// `Environment` values `RegCopyTreeW` carries across.
    #[test]
    fn reactos_default_user_hive_has_the_profile_keys() {
        let path = "../../rust-micro/.tmp/reactos/reactos/system32/config/default";
        let Ok(bytes) = std::fs::read(path) else {
            eprintln!("skip: staged `config\\default` not present");
            return;
        };
        let hive = RegfHive::new(&bytes).expect("the staged `config\\default` must be a regf hive");
        let roots: Vec<String> = hive
            .subkeys(hive.root())
            .into_iter()
            .map(|(n, _)| n)
            .collect();
        for expected in ["environment", "control panel", "software"] {
            assert!(
                roots.iter().any(|n| n == expected),
                "missing {expected} in {roots:?}"
            );
        }
        hive.open_key(r"software\microsoft\windows\currentversion\explorer\shell folders")
            .expect("UpdateUsersShellFolderSettings needs `Shell Folders`");
        let env = hive.open_key("environment").expect("Environment");
        let names: Vec<String> = hive.values(env).into_iter().map(|(n, _)| n).collect();
        assert!(
            names.iter().any(|n| n == "temp"),
            "expected TEMP, got {names:?}"
        );
    }

    #[test]
    fn local_reactos_system_hive_boot_driver_metadata() {
        let path = "../../rust-micro/.tmp/reactos/reactos/system32/config/system";
        let Ok(bytes) = std::fs::read(path) else {
            eprintln!("skip: staged `config\\system` not present");
            return;
        };
        let hive = RegfHive::new(&bytes).expect("the staged `config\\system` must be a regf hive");
        let selected = hive
            .current_control_set_name()
            .expect("staged SYSTEM hive must select an existing control set");
        assert_eq!(selected, "ControlSet001");
        let (hive, _) =
            try_import_regf_into_hive(&hive, HiveKind::System).expect("lossless SYSTEM import");
        let mut cm = ConfigManager::new();
        let services = nt_hive_core::import_control_set_services_into_config_manager(
            &hive, &mut cm, &selected,
        );
        let enum_devnodes =
            nt_hive_core::import_control_set_enum_into_config_manager(&hive, &mut cm, &selected);
        let service_group_order_values =
            nt_hive_core::import_control_set_service_group_order_into_config_manager(
                &hive, &mut cm, &selected,
            );
        assert!(services > 0, "expected imported service keys");
        eprintln!("imported Enum devnodes: {enum_devnodes}");
        assert!(
            service_group_order_values > 0,
            "expected ServiceGroupOrder values"
        );
        assert!(
            !cm.service_group_order().is_empty(),
            "expected a non-empty ServiceGroupOrder list"
        );
        let drivers = cm.boot_system_driver_candidates();
        eprintln!(
            "boot/system driver prefix: {:?}",
            drivers
                .iter()
                .take(12)
                .map(|service| (
                    service.name.as_str(),
                    service.start_type,
                    service.load_order_group.as_deref(),
                    service.tag,
                    service.image_path.as_deref(),
                ))
                .collect::<Vec<_>>()
        );
        let npfs_rank = drivers
            .iter()
            .position(|service| service.name.eq_ignore_ascii_case("Npfs"));
        eprintln!("Npfs rank in boot/system driver candidates: {npfs_rank:?}");
        if let Some(rank) = npfs_rank {
            let start = rank.saturating_sub(4);
            let end = (rank + 5).min(drivers.len());
            eprintln!(
                "Npfs boot/system neighborhood: {:?}",
                drivers[start..end]
                    .iter()
                    .map(|service| (
                        service.name.as_str(),
                        service.start_type,
                        service.load_order_group.as_deref(),
                        service.tag,
                        service.image_path.as_deref(),
                    ))
                    .collect::<Vec<_>>()
            );
        }
        assert!(
            npfs_rank.is_some(),
            "expected Npfs in boot/system driver candidates"
        );
        let auto_win32 = cm.auto_start_win32_service_launch_specs();
        eprintln!(
            "auto-start Win32 service prefix: {:?}",
            auto_win32
                .iter()
                .take(8)
                .map(|service| (
                    service.service_name.as_str(),
                    service.process_kind,
                    service.image_path.as_str(),
                ))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            auto_win32
                .first()
                .map(|service| service.service_name.as_str()),
            Some("EventLog"),
            "expected ServiceGroupOrder to put EventLog before shared svchost groups"
        );
        assert_eq!(
            auto_win32.first().map(|service| service.process_kind),
            Some(nt_config_manager::Win32ServiceProcessKind::Own)
        );
    }

    fn system_fixture_security() -> Vec<u8> {
        let system = nt_security::AccessToken::system();
        nt_security::assign_registry_root_security(
            &nt_security::CapturedSubjectTokens {
                primary: &system,
                client: None,
                process_audit_id: 0,
            },
            &mut nt_security::SecurityAssignmentAudit::default(),
        )
        .expect("System fixture security")
    }

    fn secured_services_test_hive() -> (Vec<u8>, Vec<u8>) {
        const SECURITY: u32 = 0x1280;
        const KEYS: &[u32] = &[
            0x20, 0x100, 0x180, 0x240, 0x300, 0x880, 0x900, 0xb00, 0xb80, 0xc00, 0xc80, 0x1100,
        ];
        let mut data = services_test_hive();
        let descriptor = system_fixture_security();
        write_security_cell(&mut data, SECURITY, KEYS.len() as u32, &descriptor);
        let cell_size = (0x18 + descriptor.len() + 7) & !7;
        let offset = HBIN_BASE + SECURITY as usize;
        data[offset..offset + 4].copy_from_slice(&(-(cell_size as i32)).to_le_bytes());
        for &key in KEYS {
            set_nk_security(&mut data, key, SECURITY);
        }
        (data, descriptor)
    }

    fn generated_overlay_image() -> Vec<u8> {
        let mut generated = Hive::new(HiveKind::System);
        let select = generated.create_key("Select");
        generated.set_dword(select, "Current", 1);
        generated.create_key("ControlSet001");
        let service = generated.create_key(r"ControlSet001\Services\GeneratedDriver");
        generated.set_dword(service, "Start", nt_config_manager::SERVICE_SYSTEM_START);
        nt_hive_core::encode_image(&generated)
    }

    #[test]
    fn boot_system_composition_replays_persistence_and_rebases_the_generated_overlay() {
        let installed_bytes = services_test_hive();
        let installed = RegfHive::new(&installed_bytes).expect("installed REGF");

        let mut persisted = Hive::new(HiveKind::System);
        let select = persisted.create_key("Select");
        persisted.set_dword(select, "Current", 2);
        let inactive = persisted.create_key(r"ControlSet001\Services\Inactive");
        persisted.set_dword(inactive, "Sentinel", 1);
        let active = persisted.create_key(r"ControlSet002\Services\Persistent");
        persisted.set_dword(active, "Primary", 2);
        let parent_security = system_fixture_security();
        for path in [
            "",
            "Select",
            "ControlSet001",
            r"ControlSet001\Services",
            r"ControlSet001\Services\Inactive",
            "ControlSet002",
            r"ControlSet002\Services",
            r"ControlSet002\Services\Persistent",
        ] {
            let key = if path.is_empty() {
                persisted.root()
            } else {
                persisted.open_key(path).unwrap()
            };
            assert!(persisted.set_key_security_descriptor(key, &parent_security));
        }
        let base_sequence = persisted.sequence;
        let primary = nt_hive_core::encode_image(&persisted);
        let log = nt_hive_core::encode_log_record(
            &nt_hive_core::HiveLogOp::SetValue {
                path: r"ControlSet002\Services\Persistent",
                name: "Journal",
                value_type: RegistryValueType::Dword,
                data: &3u32.to_le_bytes(),
            },
            base_sequence + 1,
        );

        let composed = compose_boot_system_hive(
            Some(&installed),
            Some(&primary),
            &log,
            &generated_overlay_image(),
        )
        .expect("compose persisted SYSTEM");
        assert_eq!(composed.origin, BootSystemHiveOrigin::PersistedCore);
        assert_eq!(composed.replayed_sequence, base_sequence + 1);
        assert_eq!(
            composed.hive.current_control_set().unwrap().as_str(),
            "ControlSet002"
        );
        let active = composed
            .hive
            .open_key(r"ControlSet002\Services\Persistent")
            .unwrap();
        assert_eq!(composed.hive.query_dword(active, "Primary"), Some(2));
        assert_eq!(composed.hive.query_dword(active, "Journal"), Some(3));
        assert!(composed
            .hive
            .open_key(r"ControlSet002\Services\GeneratedDriver")
            .is_some());
        let services = composed.hive.open_key(r"ControlSet002\Services").unwrap();
        assert_eq!(
            composed.hive.key_security_descriptor(services),
            Some(parent_security.as_slice())
        );
        let generated = composed
            .hive
            .open_key(r"ControlSet002\Services\GeneratedDriver")
            .unwrap();
        let inherited =
            nt_config_manager::inherit_generated_key_security(&parent_security).unwrap();
        assert_eq!(
            composed.hive.key_security_descriptor(generated),
            Some(inherited.as_slice())
        );
        let inactive = composed
            .hive
            .open_key(r"ControlSet001\Services\Inactive")
            .unwrap();
        assert_eq!(composed.hive.query_dword(inactive, "Sentinel"), Some(1));
        assert!(composed
            .hive
            .open_key(r"ControlSet001\Services\GeneratedDriver")
            .is_none());
        assert_eq!(composed.hive.dirty_count(), 0);
    }

    /// Setup writes its configuration once. Repeating it at every boot would undo what the user
    /// changed since, and a new system brings its own.
    #[test]
    fn a_configuration_the_hive_already_has_leaves_later_changes_alone() {
        const SERVICE: &str = r"ControlSet001\Services\GeneratedDriver";
        let (installed_bytes, _) = secured_services_test_hive();
        let installed = RegfHive::new(&installed_bytes).expect("installed REGF");
        let first = generated_overlay_image();
        let boot = |primary: Option<&[u8]>, log: &[u8], overlay: &[u8]| {
            compose_boot_system_hive(Some(&installed), primary, log, overlay).unwrap()
        };
        let start = |boot: &ComposedBootSystemHive| {
            let key = boot.hive.open_key(SERVICE).unwrap();
            boot.hive.query_dword(key, "Start")
        };
        let disabled = 4u32;

        let installation = boot(None, &[], &first);
        assert_eq!(start(&installation), Some(1));
        let saved = nt_hive_core::encode_image(&installation.hive);
        let change = nt_hive_core::encode_log_record(
            &nt_hive_core::HiveLogOp::SetValue {
                path: SERVICE,
                name: "Start",
                value_type: RegistryValueType::Dword,
                data: &disabled.to_le_bytes(),
            },
            1,
        );

        let second = boot(Some(&saved), &change, &first);
        assert_eq!(start(&second), Some(disabled));
        assert_eq!((second.hive.sequence, second.hive.dirty_count()), (1, 0));

        let saved = nt_hive_core::encode_image(&second.hive);
        assert_eq!(start(&boot(Some(&saved), &[], &first)), Some(disabled));

        let mut update = nt_hive_core::decode_image(&first).unwrap();
        let key = update.open_key(SERVICE).unwrap();
        update.set_dword(key, "Start", 2);
        let update = nt_hive_core::encode_image(&update);
        let updated = boot(Some(&saved), &[], &update);
        assert_eq!(start(&updated), Some(2));

        // The configuration is part of one control set. Another set does not have it yet.
        let mut other = nt_hive_core::decode_image(&saved).unwrap();
        let select = other.open_key("Select").unwrap();
        other.set_dword(select, "Current", 2);
        let set = other.create_key("ControlSet002");
        let security = other
            .key_security_descriptor(other.root())
            .unwrap()
            .to_vec();
        assert!(other.set_key_security_descriptor(set, &security));
        let other = boot(Some(&nt_hive_core::encode_image(&other)), &[], &first);
        let key = other
            .hive
            .open_key(r"ControlSet002\Services\GeneratedDriver")
            .unwrap();
        assert_eq!(other.hive.query_dword(key, "Start"), Some(1));
        assert_eq!(start(&other), Some(disabled));
    }

    #[test]
    fn boot_system_wal_suffix_requires_complete_advancing_semantic_replay() {
        let (installed_bytes, _) = secured_services_test_hive();
        let installed = RegfHive::new(&installed_bytes).expect("installed REGF");
        let record = nt_hive_core::encode_log_record(
            &nt_hive_core::HiveLogOp::SetValue {
                path: r"ControlSet001\Services\Npfs",
                name: "Recovered",
                value_type: RegistryValueType::Dword,
                data: &7u32.to_le_bytes(),
            },
            1,
        );
        let proof = BootSystemWalSuffix {
            snapshot_log_len: 0,
            first_sequence: 1,
            last_sequence: 1,
        };
        let generated = generated_overlay_image();
        assert!(matches!(
            compose_boot_system_hive_with_wal_suffix(
                Some(&installed),
                None,
                &record[..record.len() - 1],
                &generated,
                proof,
            ),
            Err(BootSystemHiveComposeError::PersistedLog(
                nt_hive_core::HiveLogReplayError::Truncated
            ))
        ));
        let composed = compose_boot_system_hive_with_wal_suffix(
            Some(&installed),
            None,
            &record,
            &generated,
            proof,
        )
        .expect("complete committed WAL mutation");
        assert_eq!(composed.replayed_sequence, 1);
        assert_eq!(
            composed.hive.sequence, 1,
            "the imported CM must append after the recovered WAL"
        );
        let key = composed
            .hive
            .open_key(r"ControlSet001\Services\Npfs")
            .unwrap();
        assert_eq!(composed.hive.query_dword(key, "Recovered"), Some(7));

        // A checkpoint of the composed image is the next boot's primary. Its sequence must
        // remain the recovered WAL head, so a new committed mutation can append at sequence 2.
        let checkpoint = nt_hive_core::encode_image(&composed.hive);
        let next_record = nt_hive_core::encode_log_record(
            &nt_hive_core::HiveLogOp::SetValue {
                path: r"ControlSet001\Services\Npfs",
                name: "AfterReboot",
                value_type: RegistryValueType::Dword,
                data: &8u32.to_le_bytes(),
            },
            2,
        );
        let rebooted = compose_boot_system_hive_with_wal_suffix(
            Some(&installed),
            Some(&checkpoint),
            &next_record,
            &generated,
            BootSystemWalSuffix {
                snapshot_log_len: 0,
                first_sequence: 2,
                last_sequence: 2,
            },
        )
        .expect("next boot must compose the advancing WAL suffix");
        assert_eq!(rebooted.replayed_sequence, 2);
        assert_eq!(rebooted.hive.sequence, 2);
        let key = rebooted
            .hive
            .open_key(r"ControlSet001\Services\Npfs")
            .unwrap();
        assert_eq!(rebooted.hive.query_dword(key, "AfterReboot"), Some(8));
        assert!(matches!(
            compose_boot_system_hive_with_wal_suffix(
                Some(&installed),
                None,
                &record,
                &generated,
                BootSystemWalSuffix {
                    first_sequence: 0,
                    ..proof
                },
            ),
            Err(BootSystemHiveComposeError::PersistedLog(
                nt_hive_core::HiveLogReplayError::NonAdvancingSequence
            ))
        ));
        let skipped = nt_hive_core::encode_log_record(
            &nt_hive_core::HiveLogOp::SetValue {
                path: r"ControlSet001\Services\Npfs",
                name: "Skipped",
                value_type: RegistryValueType::Dword,
                data: &9u32.to_le_bytes(),
            },
            2,
        );
        assert!(matches!(
            compose_boot_system_hive_with_wal_suffix(
                Some(&installed),
                None,
                &skipped,
                &generated,
                BootSystemWalSuffix {
                    first_sequence: 2,
                    last_sequence: 2,
                    ..proof
                },
            ),
            Err(BootSystemHiveComposeError::PersistedLog(
                nt_hive_core::HiveLogReplayError::SequenceGap
            ))
        ));
    }

    #[test]
    fn boot_system_composition_never_falls_back_after_persisted_corruption() {
        let installed_bytes = services_test_hive();
        let installed = RegfHive::new(&installed_bytes).expect("installed REGF");
        let mut persisted = Hive::new(HiveKind::System);
        let select = persisted.create_key("Select");
        persisted.set_dword(select, "Current", 1);
        persisted.create_key("ControlSet001");
        let mut primary = nt_hive_core::encode_image(&persisted);
        let last = primary.len() - 1;
        primary[last] ^= 0xff;

        assert!(matches!(
            compose_boot_system_hive(
                Some(&installed),
                Some(&primary),
                &[],
                &generated_overlay_image(),
            ),
            Err(BootSystemHiveComposeError::PersistedCore(
                nt_hive_core::HiveDecodeError::BadChecksum
            ))
        ));
    }

    #[test]
    fn boot_system_composition_uses_installed_regf_only_when_persistence_is_absent() {
        let (installed_bytes, parent_security) = secured_services_test_hive();
        let installed = RegfHive::new(&installed_bytes).expect("installed REGF");
        let composed =
            compose_boot_system_hive(Some(&installed), None, &[], &generated_overlay_image())
                .expect("first-boot composition");
        assert_eq!(composed.origin, BootSystemHiveOrigin::InstalledRegf);
        assert!(composed
            .hive
            .open_key(r"ControlSet001\Services\Npfs")
            .is_some());
        assert!(composed
            .hive
            .open_key(r"ControlSet001\Services\GeneratedDriver")
            .is_some());
        let services = composed.hive.open_key(r"ControlSet001\Services").unwrap();
        assert_eq!(
            composed.hive.key_security_descriptor(services),
            Some(parent_security.as_slice())
        );
        let generated = composed
            .hive
            .open_key(r"ControlSet001\Services\GeneratedDriver")
            .unwrap();
        let inherited =
            nt_config_manager::inherit_generated_key_security(&parent_security).unwrap();
        assert_eq!(
            composed.hive.key_security_descriptor(generated),
            Some(inherited.as_slice())
        );
    }

    #[test]
    fn local_reactos_system_services_preserve_eventlog_dcomlaunch_order() {
        let path = "../../rust-micro/.tmp/reactos/reactos/system32/config/system";
        let Ok(bytes) = std::fs::read(path) else {
            eprintln!("skip: staged `config\\system` not present");
            return;
        };
        let source =
            RegfHive::new(&bytes).expect("the staged `config\\system` must be a regf hive");
        let source_services = source
            .open_key(r"ControlSet001\Services")
            .expect("staged SYSTEM hive must contain Services");
        let source_names = source
            .subkeys_raw(source_services)
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>();
        let source_eventlog = source_names
            .iter()
            .position(|name| name.eq_ignore_ascii_case("EventLog"))
            .expect("staged SYSTEM hive must contain EventLog");
        let source_dcomlaunch = source_names
            .iter()
            .position(|name| name.eq_ignore_ascii_case("DcomLaunch"))
            .expect("staged SYSTEM hive must contain DcomLaunch");

        let (imported, _) = import_regf_into_hive(&source, HiveKind::System);
        let imported_services = imported
            .open_key(r"ControlSet001\Services")
            .expect("imported SYSTEM hive must contain Services");
        let imported_names = imported.enum_subkeys(imported_services);
        let imported_eventlog = imported_names
            .iter()
            .position(|name| name.eq_ignore_ascii_case("EventLog"))
            .expect("imported SYSTEM hive must contain EventLog");
        let imported_dcomlaunch = imported_names
            .iter()
            .position(|name| name.eq_ignore_ascii_case("DcomLaunch"))
            .expect("imported SYSTEM hive must contain DcomLaunch");

        eprintln!(
            "source EventLog/DcomLaunch ranks: {source_eventlog}/{source_dcomlaunch}; imported: {imported_eventlog}/{imported_dcomlaunch}"
        );
        assert_eq!(
            source_eventlog.cmp(&source_dcomlaunch),
            imported_eventlog.cmp(&imported_dcomlaunch),
            "mutable SYSTEM import should preserve on-disk service enumeration order"
        );
    }

    #[test]
    fn rejects_non_regf() {
        assert!(RegfHive::new(&[0u8; 0x2000]).is_none());
        assert!(RegfHive::new(b"not a hive").is_none());
    }

    #[test]
    fn exposes_the_borrowed_hive_image() {
        let data = path_test_hive();
        let hive = RegfHive::new(&data).expect("valid test hive");
        assert_eq!(hive.bytes(), data.as_slice());
    }
}
