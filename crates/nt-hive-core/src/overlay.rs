//! # `RegistryOverlay` — an in-memory, mutable write overlay over a read-only base hive
//!
//! The `nt-hive-regf` parser and the `Hive` cell arena are **read-only** navigators over an
//! on-disk `regf` image. The Configuration Manager, however, must service registry **writes**
//! (`NtCreateKey`/`NtSetValueKey`) — volatile keys the boot creates (e.g. the SCM's
//! `Control\ServiceCurrent`) never exist on disk. This overlay is the write plane: a small,
//! path-keyed set of *created keys* + *set values* that **shadows** the base hive.
//!
//! The reader checks the **overlay first, then the read-only base**: a created key / set value in
//! the overlay wins; anything absent falls through to the base hive. Writes land only here.
//!
//! Keys are addressed by a **canonical NT path** ([`canon_path`]): components split on `\`, empty
//! components dropped, each lowercased. A mounted SYSTEM hive resolves its generation-specific
//! `CurrentControlSet` identity before canonicalization, so alias and physical paths land on the
//! same overlay key.
//!
//! `no_std` + `alloc`. Pure model (no I/O, no pointers) → host-testable; the executive owns one
//! instance for the mounted hive's lifetime.

extern crate alloc;
/// Whether canonical `path` names a key below canonical `ancestor`.
fn is_below(path: &str, ancestor: &str) -> bool {
    path.strip_prefix(ancestor).is_some_and(|rest| rest.starts_with('\\'))
}

#[cfg(test)]
extern crate std;

use alloc::string::String;
use alloc::vec::Vec;

/// Lowercase a string (Unicode-aware, matching the hive parser's case folding).
fn fold(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        for lc in c.to_lowercase() {
            out.push(lc);
        }
    }
    out
}

/// Canonicalize an NT registry path for overlay comparison: split on `\`, drop empty components,
/// lowercase each, rejoin with a leading `\`. Mount-owned namespace aliases must be resolved before
/// this representation-only operation.
pub fn canon_path(path: &str) -> String {
    let mut out = String::new();
    for comp in path.split('\\').filter(|c| !c.is_empty()) {
        out.push('\\');
        out.push_str(&fold(comp));
    }
    if out.is_empty() {
        out.push('\\');
    }
    out
}

/// A value set in the overlay: its original-case name (for enumeration), folded name (for
/// comparison), REG_* type, and raw data bytes.
struct OverlayValue {
    name_raw: String,
    name_folded: String,
    ty: u32,
    data: Option<usize>,
    deleted: bool,
}

/// A key created in the overlay: its canonical path + the values written on it.
///
/// `detached` is the `NtUnloadKey` state: the key's *slot* stays in place (so an already-minted
/// `KeyRef` that encodes this index can never silently start naming a DIFFERENT key) but the key
/// is invisible to every lookup while the hive it shadows is unloaded. The values are retained so
/// a later `NtLoadKey` can model the prior `RegFlushKey`/unload by reattaching the write set.
struct OverlayKey {
    path: String,
    values: Vec<OverlayValue>,
    class_name: Option<String>,
    security_descriptor: Option<usize>,
    volatile: bool,
    /// REG_OPTION_CREATE_LINK: the key's target is its `SymbolicLinkValue`.
    symbolic_link: bool,
    detached: bool,
    /// `LastWriteTime`; 0 when the overlay has no clock.
    last_write_time: u64,
}

/// A mutable registry write overlay over a read-only base hive. See the module docs.
#[derive(Default)]
pub struct RegistryOverlay {
    keys: Vec<OverlayKey>,
    blobs: Vec<Vec<u8>>,
    /// Live symbolic link keys; zero keeps path resolution free of link checks.
    links: usize,
    clock: Option<crate::WriteClock>,
}

impl RegistryOverlay {
    /// An empty overlay.
    pub fn new() -> Self {
        Self {
            keys: Vec::new(),
            blobs: Vec::new(),
            links: 0,
            clock: None,
        }
    }

    /// An empty overlay whose key vector is pre-reserved for `n` keys (so the executive can pin
    /// the backing buffer below its per-syscall heap mark and avoid a reallocation).
    pub fn with_capacity(n: usize) -> Self {
        Self {
            keys: Vec::with_capacity(n),
            blobs: Vec::new(),
            links: 0,
            clock: None,
        }
    }

    /// Stamp every later write with the time `clock` reads.
    pub fn stamped_by(self, clock: crate::WriteClock) -> Self {
        Self { clock: Some(clock), ..self }
    }

    /// Record a change to the live key at `idx`, its values or its subkey list.
    fn touch(&mut self, idx: usize) {
        if let Some(clock) = self.clock {
            self.keys[idx].last_write_time = clock();
        }
    }

    /// Record a new or renamed key: its own change, and its parent's when the overlay has it.
    fn touch_with_parent(&mut self, idx: usize) {
        self.touch(idx);
        let parent = self.keys[idx].path.rsplit_once('\\').and_then(|(parent, _)| self.find(parent));
        if let Some(parent) = parent {
            self.touch(parent);
        }
    }

    /// When the live key at `idx` was last written; 0 when unknown.
    pub fn last_write_time(&self, idx: usize) -> Option<u64> {
        self.keys.get(idx).filter(|k| !k.detached).map(|k| k.last_write_time)
    }

    /// Give the live key at `idx` an explicit time, as `NtSetInformationKey` does.
    pub fn set_last_write_time(&mut self, idx: usize, time: u64) -> bool {
        let Some(key) = self.keys.get_mut(idx).filter(|k| !k.detached) else { return false };
        key.last_write_time = time;
        true
    }

    /// Number of unique value byte blobs retained by the overlay.
    pub fn unique_data_blobs(&self) -> usize {
        self.blobs.len()
    }

    /// Number of key SLOTS, including slots detached by [`Self::detach_subtree`]. This is the
    /// allocator's high-water mark (indices are never reused), which is what a capacity check
    /// must be compared against.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Number of keys that are actually visible (slots minus detached ones).
    pub fn live_len(&self) -> usize {
        self.keys.iter().filter(|k| !k.detached).count()
    }

    /// Whether the overlay has no created keys.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Find an existing overlay key by canonical path. A detached key is not found.
    pub fn find(&self, canon: &str) -> Option<usize> {
        self.keys
            .iter()
            .position(|k| k.path == canon && !k.detached)
    }

    /// Find a path-based overlay key only when it should remain authoritative over a live mounted
    /// mutable hive. Explicit volatile keys shadow mounted hives; nonvolatile shadows yield back to
    /// the mutable hive once that hive owns the path.
    pub fn find_for_path_authority(
        &self,
        canon: &str,
        mutable_hive_owns_path: bool,
    ) -> Option<usize> {
        let index = self.find(canon)?;
        if self.is_volatile(index).unwrap_or(false) || !mutable_hive_owns_path {
            Some(index)
        } else {
            None
        }
    }

    /// Whether the slot at `idx` has been detached by [`Self::detach_subtree`].
    pub fn is_detached(&self, idx: usize) -> bool {
        self.keys.get(idx).is_some_and(|k| k.detached)
    }

    /// Create-or-open a key at the canonical `canon` path. Returns `(index, created)` where
    /// `created` is `true` only if the key did not already exist in the overlay.
    ///
    /// A DETACHED slot with the same path is re-attached in place and emptied for an explicit new
    /// create. `NtLoadKey` remounts must reload the hive image from their backing file; detached
    /// overlay values are not persistent registry storage.
    pub fn create(&mut self, canon: &str) -> (usize, bool) {
        self.create_with_volatility(canon, true)
    }

    /// Create-or-open a key and record whether a newly-created slot is volatile.
    ///
    /// Existing keys keep their original volatility. NT's `REG_OPTION_VOLATILE` is a create-time
    /// property: reopening the same key with a different option must not rewrite key metadata.
    pub fn create_with_volatility(&mut self, canon: &str, volatile: bool) -> (usize, bool) {
        self.create_owned_with_volatility(String::from(canon), volatile)
    }

    /// Create-or-open a key, taking ownership of the caller's canonical path when a new overlay
    /// slot is needed. This lets the executive transfer durable registry paths into the write plane
    /// after dropping pre-mutation scratch allocations.
    pub fn create_owned(&mut self, canon: String) -> (usize, bool) {
        self.create_owned_with_volatility(canon, true)
    }

    /// Create-or-open a key, taking ownership of the caller's canonical path and recording whether
    /// a newly-created slot is volatile.
    pub fn create_owned_with_volatility(&mut self, canon: String, volatile: bool) -> (usize, bool) {
        if let Some(i) = self.find(&canon) {
            return (i, false);
        }
        if let Some(i) = self.keys.iter().position(|k| k.path == canon && k.detached) {
            self.keys[i].detached = false;
            self.keys[i].values.clear();
            self.keys[i].class_name = None;
            self.keys[i].security_descriptor = None;
            self.keys[i].volatile = volatile;
            if core::mem::replace(&mut self.keys[i].symbolic_link, false) {
                self.links -= 1;
            }
            self.touch_with_parent(i);
            return (i, true);
        }
        self.keys.push(OverlayKey {
            path: canon,
            values: Vec::new(),
            class_name: None,
            security_descriptor: None,
            volatile,
            symbolic_link: false,
            detached: false,
            last_write_time: 0,
        });
        let index = self.keys.len() - 1;
        self.touch_with_parent(index);
        (index, true)
    }

    /// Publish an absent key with already assigned security and class in one memory operation.
    /// Detached slots are never resurrected: retained KeyRefs must not name a replacement key.
    pub fn create_secured_owned(&mut self, canon: String, volatile: bool, class_name: Option<String>, descriptor: Vec<u8>) -> Result<usize, u32> {
        self.create_secured_owned_of_kind(canon, volatile, class_name, descriptor, false)
    }

    /// As [`Self::create_secured_owned`]; `symbolic_link` creates a REG_OPTION_CREATE_LINK key.
    pub fn create_secured_owned_of_kind(&mut self, canon: String, volatile: bool, class_name: Option<String>, descriptor: Vec<u8>, symbolic_link: bool) -> Result<usize, u32> {
        if descriptor.is_empty() { return Err(0xC000_0079); }
        if self.find(&canon).is_some() { return Err(0xC000_0035); }
        // CmpDoCreate: a link key has no children.
        if canon.rsplit_once('\\').and_then(|(parent, _)| self.find(parent)).is_some_and(|parent| self.keys[parent].symbolic_link) {
            return Err(0xC000_0022);
        }
        if !volatile && canon.rsplit_once('\\').and_then(|(parent, _)| self.find(parent)).is_some_and(|parent| self.is_volatile(parent) == Some(true)) {
            return Err(0xC000_0181);
        }
        self.keys.try_reserve(1).map_err(|_| 0xC000_009Au32)?;
        let existing = self.blobs.iter().position(|blob| *blob == descriptor);
        if existing.is_none() { self.blobs.try_reserve(1).map_err(|_| 0xC000_009Au32)?; }
        let security_descriptor = Some(match existing {
            Some(index) => index,
            None => { self.blobs.push(descriptor); self.blobs.len() - 1 },
        });
        let index = self.keys.len();
        self.keys.push(OverlayKey { path: canon, values: Vec::new(), class_name, security_descriptor, volatile, symbolic_link, detached: false, last_write_time: 0 });
        self.links += usize::from(symbolic_link);
        self.touch_with_parent(index);
        Ok(index)
    }

    /// Whether the live key at `idx` is a symbolic link key.
    pub fn is_symbolic_link(&self, idx: usize) -> bool {
        self.keys.get(idx).is_some_and(|k| !k.detached && k.symbolic_link)
    }

    /// CmpParseKey over overlay keys: the first link key canonical `canon` crosses, as its target
    /// plus the remaining components. A link as the last component is the key itself when
    /// `open_link` is set. `None` when the path crosses no overlay link.
    pub fn link_reparse(
        &self,
        canon: &str,
        open_link: bool,
    ) -> Option<Result<String, crate::SymbolicLinkError>> {
        if self.links == 0 {
            return None;
        }
        let mut end = 0;
        let components: Vec<&str> = canon.split('\\').filter(|part| !part.is_empty()).collect();
        for (index, part) in components.iter().enumerate() {
            end = canon[end..].find(part).map(|at| end + at + part.len())?;
            let last = index + 1 == components.len();
            if last && open_link {
                return None;
            }
            let Some(key) = self.find(&canon[..end]) else { continue };
            if !self.keys[key].symbolic_link {
                continue;
            }
            let target = match self.value(key, crate::SYMBOLIC_LINK_VALUE) {
                Some((value_type, bytes)) => crate::parse_symbolic_link_value(value_type, bytes),
                None => Err(crate::SymbolicLinkError::NoTarget),
            };
            return Some(target.and_then(|target| {
                crate::reparse_with_rest(
                    target, components[index + 1..].iter().copied())
            }));
        }
        None
    }

    /// The canonical path of an overlay key. `None` for a detached slot.
    pub fn path(&self, idx: usize) -> Option<&str> {
        self.keys
            .get(idx)
            .filter(|k| !k.detached)
            .map(|k| k.path.as_str())
    }

    /// Whether a live overlay key was created as volatile.
    pub fn is_volatile(&self, idx: usize) -> Option<bool> {
        self.keys
            .get(idx)
            .filter(|k| !k.detached)
            .map(|k| k.volatile)
    }

    /// Count visible overlay keys created with `REG_OPTION_VOLATILE`.
    pub fn volatile_len(&self) -> usize {
        self.keys
            .iter()
            .filter(|k| !k.detached && k.volatile)
            .count()
    }

    /// Count visible overlay keys that are runtime-only because they have no mounted hive backing,
    /// but were not explicitly created as volatile.
    pub fn nonvolatile_shadow_len(&self) -> usize {
        self.keys
            .iter()
            .filter(|k| !k.detached && !k.volatile)
            .count()
    }

    /// DETACH every key at or below `canon` — the write-plane half of `NtUnloadKey`. Without this
    /// an unload would leave volatile overlay keys made below the mounted hive still resolving at
    /// the same path, so the "unloaded" key would keep answering opens. Values are kept hidden until
    /// an explicit new create reuses the slot and starts empty.
    pub fn detach_subtree(&mut self, canon: &str) -> usize {
        self.detach(|path| path == canon || is_below(path, canon))
    }

    /// DETACH every key below `canon`, but not `canon` itself: what a restore of that key replaces.
    pub fn detach_below(&mut self, canon: &str) -> usize {
        self.detach(|path| is_below(path, canon))
    }

    fn detach(&mut self, goes: impl Fn(&str) -> bool) -> usize {
        let mut detached = 0;
        for key in self.keys.iter_mut().filter(|key| !key.detached && goes(&key.path)) {
            key.detached = true;
            detached += 1;
        }
        detached
    }

    /// The live keys below `canon`.
    pub fn keys_below<'a>(&'a self, canon: &'a str) -> impl Iterator<Item = usize> + 'a {
        self.keys.iter().enumerate()
            .filter(move |(_, key)| !key.detached && is_below(&key.path, canon))
            .map(|(index, _)| index)
    }

    /// Move every live key at or below canonical `old` to the same place below `new`, keeping its
    /// slot. All new paths are built first, so running out of memory moves nothing. Returns how
    /// many keys moved.
    pub fn rename_subtree(
        &mut self,
        old: &str,
        new: &str,
    ) -> Result<usize, alloc::collections::TryReserveError> {
        let mut moved: Vec<(usize, String)> = Vec::new();
        for (index, key) in self.keys.iter().enumerate().filter(|(_, key)| !key.detached) {
            let Some(path) = crate::renamed_path(&key.path, old, new)? else { continue };
            moved.try_reserve(1)?;
            moved.push((index, path));
        }
        let count = moved.len();
        for (index, path) in moved {
            self.keys[index].path = path;
        }
        // Only the key itself is renamed; the keys below it just have a new full path.
        if let Some(index) = self.find(new).filter(|_| count != 0) {
            self.touch_with_parent(index);
        }
        Ok(count)
    }

    /// Set (create-or-replace) a value on an overlay key. `name` may be `""` (the default value).
    /// Returns `false` if `idx` is out of range.
    pub fn set_value(&mut self, idx: usize, name: &str, ty: u32, data: &[u8]) -> bool {
        self.set_value_from_slice(idx, String::from(name), ty, data)
    }

    /// Set (create-or-replace) a value, taking ownership of the raw name and data bytes.
    pub fn set_value_owned(&mut self, idx: usize, name: String, ty: u32, data: Vec<u8>) -> bool {
        if !self.keys.get(idx).is_some_and(|k| !k.detached) {
            return false;
        }
        let data_index = self.intern_data_owned(data);
        self.set_value_with_blob(idx, name, ty, data_index)
    }

    /// Set (create-or-replace) a value, taking ownership of the raw name and borrowing data bytes.
    /// Equal data already held by the overlay is reused without allocating another byte blob.
    pub fn set_value_from_slice(&mut self, idx: usize, name: String, ty: u32, data: &[u8]) -> bool {
        if !self.keys.get(idx).is_some_and(|k| !k.detached) {
            return false;
        }
        let data_index = self.intern_data_slice(data);
        self.set_value_with_blob(idx, name, ty, data_index)
    }

    fn set_value_with_blob(
        &mut self,
        idx: usize,
        name: String,
        ty: u32,
        data_index: usize,
    ) -> bool {
        if !self.keys.get(idx).is_some_and(|k| !k.detached) {
            return false;
        }
        let folded = fold(&name);
        let Some(k) = self.keys.get_mut(idx).filter(|k| !k.detached) else {
            return false;
        };
        if let Some(v) = k.values.iter_mut().find(|v| v.name_folded == folded) {
            v.ty = ty;
            v.name_raw = name;
            v.name_folded = folded;
            v.data = Some(data_index);
            v.deleted = false;
        } else {
            k.values.push(OverlayValue {
                name_raw: name,
                name_folded: folded,
                ty,
                data: Some(data_index),
                deleted: false,
            });
        }
        self.touch(idx);
        true
    }

    fn intern_data_slice(&mut self, data: &[u8]) -> usize {
        if let Some(index) = self
            .blobs
            .iter()
            .position(|existing| existing.as_slice() == data)
        {
            return index;
        }
        self.blobs.push(data.to_vec());
        self.blobs.len() - 1
    }

    fn intern_data_owned(&mut self, data: Vec<u8>) -> usize {
        if let Some(index) = self
            .blobs
            .iter()
            .position(|existing| existing.as_slice() == data.as_slice())
        {
            return index;
        }
        self.blobs.push(data);
        self.blobs.len() - 1
    }

    pub fn set_key_security_descriptor(&mut self, idx: usize, descriptor: &[u8]) -> bool {
        if !self.keys.get(idx).is_some_and(|k| !k.detached) {
            return false;
        }
        let data_index = self.intern_data_slice(descriptor);
        let Some(k) = self.keys.get_mut(idx).filter(|k| !k.detached) else {
            return false;
        };
        k.security_descriptor = Some(data_index);
        self.touch(idx);
        true
    }

    pub fn key_security_descriptor(&self, idx: usize) -> Option<&[u8]> {
        let k = self.keys.get(idx).filter(|k| !k.detached)?;
        self.blobs.get(k.security_descriptor?).map(Vec::as_slice)
    }

    /// Set the key's create-time class metadata. `Some("")` is an explicit empty class;
    /// `None` clears the overlay override so a shadowing key can inherit its base class.
    pub fn set_key_class(&mut self, idx: usize, class_name: Option<&str>) -> bool {
        let Some(key) = self.keys.get_mut(idx).filter(|key| !key.detached) else {
            return false;
        };
        key.class_name = class_name.map(String::from);
        self.touch(idx);
        true
    }

    /// The class metadata explicitly owned by this overlay key, if any.
    pub fn key_class(&self, idx: usize) -> Option<&str> {
        self.keys
            .get(idx)
            .filter(|key| !key.detached)
            .and_then(|key| key.class_name.as_deref())
    }

    /// Hide a value in this overlay, including a value that exists only in the read-only base hive.
    /// The tombstone remains addressable so a later [`Self::set_value`] can replace it in place.
    /// Returns `false` if `idx` is out of range.
    pub fn delete_value(&mut self, idx: usize, name: &str) -> bool {
        let folded = fold(name);
        let Some(k) = self.keys.get_mut(idx).filter(|k| !k.detached) else {
            return false;
        };
        if let Some(v) = k.values.iter_mut().find(|v| v.name_folded == folded) {
            v.name_raw = String::from(name);
            v.data = None;
            v.deleted = true;
        } else {
            k.values.push(OverlayValue {
                name_raw: String::from(name),
                name_folded: folded,
                ty: 0,
                data: None,
                deleted: true,
            });
        }
        self.touch(idx);
        true
    }

    /// Whether this overlay explicitly hides `name` from the read-only base hive.
    pub fn value_is_deleted(&self, idx: usize, name: &str) -> bool {
        let folded = fold(name);
        self.keys
            .get(idx)
            .filter(|k| !k.detached)
            .and_then(|k| k.values.iter().find(|v| v.name_folded == folded))
            .is_some_and(|v| v.deleted)
    }

    /// Read a value by name (case-insensitive) on an overlay key: `(reg_type, data)`.
    pub fn value(&self, idx: usize, name: &str) -> Option<(u32, &[u8])> {
        let folded = fold(name);
        let k = self.keys.get(idx).filter(|k| !k.detached)?;
        k.values
            .iter()
            .find(|v| v.name_folded == folded && !v.deleted)
            .and_then(|v| Some((v.ty, self.blobs.get(v.data?)?.as_slice())))
    }

    /// Number of values set on an overlay key.
    pub fn values_len(&self, idx: usize) -> usize {
        self.keys
            .get(idx)
            .filter(|k| !k.detached)
            .map_or(0, |k| k.values.iter().filter(|v| !v.deleted).count())
    }

    /// Enumerate the value at `i` on an overlay key: `(original-case name, reg_type, data)`.
    pub fn value_by_index(&self, idx: usize, i: usize) -> Option<(&str, u32, &[u8])> {
        let k = self.keys.get(idx).filter(|k| !k.detached)?;
        k.values.iter().filter(|v| !v.deleted).nth(i).and_then(|v| {
            Some((
                v.name_raw.as_str(),
                v.ty,
                self.blobs.get(v.data?)?.as_slice(),
            ))
        })
    }

    /// Borrow the immediate live children of this exact overlay key, with their class metadata.
    /// Each direct child has one live canonical slot. No child name or path is reconstructed.
    pub fn direct_subkey_metadata(&self, index: usize)
        -> Option<impl Iterator<Item = (&str, Option<&str>)> + '_>
    {
        let parent = self.path(index)?;
        Some(self.keys.iter().filter(|key| !key.detached).filter_map(move |key| {
            let name = immediate_child(&key.path, parent)?;
            Some((name, key.class_name.as_deref()))
        }))
    }

    /// Borrow the original-case names and stored byte lengths of this exact live key's values.
    /// Deleted values are excluded; an inconsistent missing blob ends enumeration just as the
    /// indexed value reader does. No value bytes or security metadata are copied.
    pub fn value_metadata(&self, index: usize) -> Option<impl Iterator<Item = (&str, usize)> + '_> {
        let key = self.keys.get(index).filter(|key| !key.detached)?;
        Some(key.values.iter().filter(|value| !value.deleted).map_while(move |value| {
            Some((value.name_raw.as_str(), self.blobs.get(value.data?)?.len()))
        }))
    }

    /// The immediate child key-name components (already canonical/folded) of `parent_canon`.
    pub fn subkeys(&self, parent_canon: &str) -> Vec<&str> {
        self.keys.iter().filter(|key| !key.detached)
            .filter_map(|key| immediate_child(&key.path, parent_canon))
            .collect()
    }

    /// Number of unique immediate child key-name components under `parent_canon`.
    pub fn subkeys_len(&self, parent_canon: &str) -> usize {
        // Each direct leaf identifies one exact path under this parent. Both creation
        // paths enforce a single live slot per path, and detached slots are excluded.
        self.keys.iter().filter(|key| !key.detached)
            .filter_map(|key| immediate_child(&key.path, parent_canon))
            .count()
    }

    /// Borrow the `index`th unique immediate child key-name component under `parent_canon`.
    pub fn subkey_by_index(&self, parent_canon: &str, index: usize) -> Option<&str> {
        self.keys.iter().filter(|key| !key.detached)
            .filter_map(|key| immediate_child(&key.path, parent_canon))
            .nth(index)
    }
}

#[cfg(test)]
std::thread_local! {
    // Per-test-thread accounting keeps parallel tests independent and does not
    // allocate or measure host wall time.
    static IMMEDIATE_CHILD_PROBES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// If `path` is an immediate child of `parent` (both canonical), return the leaf component.
fn immediate_child<'a>(path: &'a str, parent: &str) -> Option<&'a str> {
    #[cfg(test)]
    IMMEDIATE_CHILD_PROBES.with(|probes| probes.set(probes.get() + 1));
    // Both start with '\'. A child of "\" is any single-component path; a child of "\a\b" is
    // "\a\b\c" with exactly one more component.
    let rest = if parent == "\\" {
        path.strip_prefix('\\')?
    } else {
        path.strip_prefix(parent)?.strip_prefix('\\')?
    };
    if rest.is_empty() || rest.contains('\\') {
        None
    } else {
        Some(rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secured_overlay_rejects_stable_child_of_volatile_parent() {
        let mut overlay = RegistryOverlay::new();
        overlay.create_secured_owned(r"\registry\transient".into(), true, None, b"sd".to_vec()).unwrap();
        let path = r"\registry\transient\child";
        assert_eq!(overlay.create_secured_owned(path.into(), false, None, b"sd".to_vec()), Err(0xC000_0181));
        assert!(overlay.find(path).is_none());
        let key = overlay.create_secured_owned(path.into(), true, None, b"sd".to_vec()).unwrap();
        assert_eq!(overlay.is_volatile(key), Some(true));
    }

    #[test]
    fn secured_create_has_metadata_at_publication_and_does_not_reuse_detached_identity() {
        let mut overlay = RegistryOverlay::new();
        let path = r"\registry\user\test";
        assert_eq!(overlay.create_secured_owned(path.into(), true, None, Vec::new()), Err(0xC000_0079));
        assert!(overlay.find(path).is_none());
        let first = overlay.create_secured_owned(path.into(), true, Some("class".into()), b"assigned".to_vec()).unwrap();
        assert_eq!(overlay.key_security_descriptor(first), Some(b"assigned".as_slice()));
        assert_eq!(overlay.key_class(first), Some("class"));
        assert_eq!(overlay.create_secured_owned(path.into(), false, None, b"different".to_vec()), Err(0xC000_0035));
        assert_eq!(overlay.key_security_descriptor(first), Some(b"assigned".as_slice()));
        overlay.detach_subtree(path);
        let second = overlay.create_secured_owned(path.into(), true, None, b"replacement".to_vec()).unwrap();
        assert_ne!(first, second);
        assert!(overlay.path(first).is_none());
    }

    #[test]
    fn a_restored_key_loses_only_what_is_below_it() {
        let mut overlay = RegistryOverlay::with_capacity(4);
        let (key, _) = overlay.create(r"\registry\user\s\app");
        let (child, _) = overlay.create(r"\registry\user\s\app\a");
        let (grandchild, _) = overlay.create(r"\registry\user\s\app\a\b");
        let (sibling, _) = overlay.create(r"\registry\user\s\apple");
        let below: Vec<_> = overlay.keys_below(r"\registry\user\s\app").collect();
        assert_eq!(below, [child, grandchild]);
        assert_eq!(overlay.detach_below(r"\registry\user\s\app"), 2);
        assert_eq!(overlay.keys_below(r"\registry\user\s\app").count(), 0);
        assert_eq!(overlay.find(r"\registry\user\s\app"), Some(key));
        assert_eq!(overlay.find(r"\registry\user\s\apple"), Some(sibling));
        assert_eq!(overlay.find(r"\registry\user\s\app\a"), None);
    }

    #[test]
    fn canon_is_case_insensitive_and_trims() {
        assert_eq!(
            canon_path(r"\Registry\Machine\SYSTEM"),
            r"\registry\machine\system"
        );
        assert_eq!(canon_path(r"Registry\\Machine\"), r"\registry\machine");
        assert_eq!(canon_path(""), "\\");
    }

    #[test]
    fn create_is_create_or_open() {
        let mut ov = RegistryOverlay::with_capacity(4);
        let (i0, created0) = ov.create(r"\registry\machine\system\x");
        assert!(created0);
        let (i1, created1) = ov.create(r"\registry\machine\system\x");
        assert!(!created1, "second create must OPEN the existing key");
        assert_eq!(i0, i1);
        assert_eq!(ov.len(), 1);
        assert_eq!(ov.find(r"\registry\machine\system\x"), Some(i0));
        assert_eq!(ov.find(r"\registry\machine\system\y"), None);
    }

    #[test]
    fn create_owned_has_the_same_create_or_open_semantics() {
        let mut ov = RegistryOverlay::new();
        let (i0, created0) = ov.create_owned(String::from(r"\registry\machine\software\classes"));
        assert!(created0);

        let (i1, created1) = ov.create_owned(String::from(r"\registry\machine\software\classes"));
        assert_eq!(i0, i1);
        assert!(!created1);
        assert_eq!(ov.path(i0), Some(r"\registry\machine\software\classes"));
    }

    #[test]
    fn create_records_volatility_only_for_new_slots() {
        let mut ov = RegistryOverlay::new();
        let (volatile, created) = ov.create_with_volatility(r"\runtime", true);
        assert!(created);
        assert_eq!(ov.is_volatile(volatile), Some(true));
        assert_eq!(ov.volatile_len(), 1);
        assert_eq!(ov.nonvolatile_shadow_len(), 0);

        let (again, created_again) = ov.create_with_volatility(r"\runtime", false);
        assert_eq!(again, volatile);
        assert!(!created_again);
        assert_eq!(
            ov.is_volatile(again),
            Some(true),
            "reopening a key with different CreateOptions must not mutate key metadata"
        );

        let (shadow, created_shadow) = ov.create_with_volatility(r"\shadow", false);
        assert!(created_shadow);
        assert_eq!(ov.is_volatile(shadow), Some(false));
        assert_eq!(ov.volatile_len(), 1);
        assert_eq!(ov.nonvolatile_shadow_len(), 1);
    }

    #[test]
    fn owned_shadow_paths_can_be_nonvolatile() {
        let mut ov = RegistryOverlay::new();
        let (shadow, created) = ov.create_owned_with_volatility(
            String::from(r"\registry\machine\software\shadow"),
            false,
        );
        assert!(created);
        assert_eq!(ov.is_volatile(shadow), Some(false));
        assert_eq!(ov.volatile_len(), 0);
        assert_eq!(ov.nonvolatile_shadow_len(), 1);

        let (again, created_again) =
            ov.create_with_volatility(r"\registry\machine\software\shadow", true);
        assert_eq!(again, shadow);
        assert!(!created_again);
        assert_eq!(
            ov.is_volatile(again),
            Some(false),
            "reopening an implicit shadow with REG_OPTION_VOLATILE must not reclassify it"
        );
    }

    #[test]
    fn nonvolatile_shadow_yields_to_mutable_path_authority() {
        let mut ov = RegistryOverlay::new();
        let (shadow, created) =
            ov.create_with_volatility(r"\registry\machine\software\microsoft\setupcopy", false);
        assert!(created);

        assert_eq!(
            ov.find_for_path_authority(r"\registry\machine\software\microsoft\setupcopy", false),
            Some(shadow),
            "without mounted mutable ownership the shadow remains the only writable authority"
        );
        assert_eq!(
            ov.find_for_path_authority(r"\registry\machine\software\microsoft\setupcopy", true),
            None,
            "mounted mutable hives must outrank old nonvolatile overlay shadows"
        );
    }

    #[test]
    fn volatile_overlay_stays_authoritative_over_mutable_path() {
        let mut ov = RegistryOverlay::new();
        let (volatile, created) =
            ov.create_with_volatility(r"\registry\user\s-1-5-21-1\volatile environment", true);
        assert!(created);

        assert_eq!(
            ov.find_for_path_authority(r"\registry\user\s-1-5-21-1\volatile environment", true),
            Some(volatile),
            "explicit volatile keys still shadow mounted mutable hives"
        );
    }

    #[test]
    fn reattached_overlay_slot_gets_new_volatility() {
        let mut ov = RegistryOverlay::new();
        let (idx, created) = ov.create_with_volatility(r"\registry\user\s-1-5-21-1", false);
        assert!(created);
        assert_eq!(ov.is_volatile(idx), Some(false));
        ov.set_value(idx, "Stale", 4, &7u32.to_le_bytes());
        assert_eq!(ov.detach_subtree(r"\registry\user\s-1-5-21-1"), 1);
        assert_eq!(ov.is_volatile(idx), None);

        let (again, created_again) = ov.create_with_volatility(r"\registry\user\s-1-5-21-1", true);
        assert_eq!(again, idx);
        assert!(created_again);
        assert_eq!(ov.is_volatile(idx), Some(true));
        assert_eq!(ov.values_len(idx), 0);
    }

    #[test]
    fn set_and_read_value_roundtrip() {
        let mut ov = RegistryOverlay::new();
        let (i, _) = ov.create(r"\control\servicecurrent");
        // default (unnamed) value: a REG_DWORD = 1
        assert!(ov.set_value(i, "", 4, &1u32.to_le_bytes()));
        assert_eq!(ov.value(i, ""), Some((4u32, &1u32.to_le_bytes()[..])));
        // named value, case-insensitive read
        assert!(ov.set_value(i, "Start", 4, &2u32.to_le_bytes()));
        assert_eq!(ov.value(i, "START"), Some((4u32, &2u32.to_le_bytes()[..])));
        assert_eq!(ov.values_len(i), 2);
    }

    #[test]
    fn set_value_replaces_in_place() {
        let mut ov = RegistryOverlay::new();
        let (i, _) = ov.create(r"\k");
        ov.set_value(i, "v", 4, &1u32.to_le_bytes());
        ov.set_value(i, "V", 1, b"hello"); // same folded name, new type + data
        assert_eq!(ov.values_len(i), 1);
        assert_eq!(ov.value(i, "v"), Some((1u32, &b"hello"[..])));
    }

    #[test]
    fn set_value_owned_replaces_in_place() {
        let mut ov = RegistryOverlay::new();
        let (i, _) = ov.create(r"\k");
        assert!(ov.set_value_owned(i, String::from("Value"), 4, Vec::from(&b"old"[..])));
        assert!(ov.set_value_owned(i, String::from("VALUE"), 1, Vec::from(&b"new"[..])));

        assert_eq!(ov.values_len(i), 1);
        assert_eq!(ov.value(i, "value"), Some((1, &b"new"[..])));
        assert_eq!(ov.value_by_index(i, 0).map(|v| v.0), Some("VALUE"));
    }

    #[test]
    fn set_value_owned_interns_equal_data_across_keys() {
        let mut ov = RegistryOverlay::new();
        let (a, _) = ov.create(r"\a");
        let (b, _) = ov.create(r"\b");
        let descriptor = Vec::from(&b"same-security-descriptor"[..]);

        assert!(ov.set_value_owned(a, String::from("Security"), 3, descriptor.clone()));
        assert!(ov.set_value_owned(b, String::from("Security"), 3, descriptor));

        assert_eq!(ov.unique_data_blobs(), 1);
        assert_eq!(
            ov.value(a, "security"),
            Some((3, &b"same-security-descriptor"[..]))
        );
        assert_eq!(
            ov.value(b, "security"),
            Some((3, &b"same-security-descriptor"[..]))
        );
    }

    #[test]
    fn set_value_from_slice_reuses_existing_blob_without_owned_data() {
        let mut ov = RegistryOverlay::new();
        let (a, _) = ov.create(r"\a");
        let (b, _) = ov.create(r"\b");

        assert!(ov.set_value_from_slice(a, String::from("Security"), 3, b"descriptor"));
        assert!(ov.set_value_from_slice(b, String::from("Security"), 3, b"descriptor"));

        assert_eq!(ov.unique_data_blobs(), 1);
        assert_eq!(ov.value(b, "security"), Some((3, &b"descriptor"[..])));
    }

    #[test]
    fn key_security_descriptors_are_key_metadata() {
        let mut ov = RegistryOverlay::new();
        let (a, _) = ov.create(r"\a");
        let (b, _) = ov.create(r"\b");
        let descriptor = b"\x01\x00\x00\x80";

        assert!(ov.set_key_security_descriptor(a, descriptor));
        assert!(ov.set_key_security_descriptor(b, descriptor));
        assert_eq!(ov.unique_data_blobs(), 1);
        assert_eq!(ov.key_security_descriptor(a), Some(&descriptor[..]));
        assert_eq!(ov.key_security_descriptor(b), Some(&descriptor[..]));
    }

    #[test]
    fn key_classes_are_create_time_metadata_and_reset_on_reattach() {
        let mut ov = RegistryOverlay::new();
        let (key, created) = ov.create_with_volatility(r"\registry\machine\system\volatile", true);
        assert!(created);
        assert!(ov.set_key_class(key, Some("DeviceClass")));
        assert_eq!(ov.key_class(key), Some("DeviceClass"));

        let (same, reopened) =
            ov.create_with_volatility(r"\registry\machine\system\volatile", false);
        assert_eq!(same, key);
        assert!(!reopened);
        assert_eq!(ov.key_class(key), Some("DeviceClass"));

        assert!(ov.set_key_class(key, Some("")));
        assert_eq!(ov.key_class(key), Some(""));
        assert_eq!(ov.detach_subtree(r"\registry\machine\system\volatile"), 1);
        let (reattached, created_again) =
            ov.create_with_volatility(r"\registry\machine\system\volatile", true);
        assert_eq!(reattached, key);
        assert!(created_again);
        assert_eq!(ov.key_class(reattached), None);
    }

    #[test]
    fn delete_value_tombstones_overlay_and_base_values() {
        let mut ov = RegistryOverlay::new();
        let (i, _) = ov.create(r"\k");
        ov.set_value(i, "Present", 4, &1u32.to_le_bytes());

        assert!(ov.delete_value(i, "present"));
        assert!(ov.value_is_deleted(i, "PRESENT"));
        assert_eq!(ov.value(i, "Present"), None);
        assert_eq!(ov.values_len(i), 0);
        assert!(ov.value_by_index(i, 0).is_none());

        assert!(ov.delete_value(i, "BaseOnly"));
        assert!(ov.value_is_deleted(i, "baseonly"));
        assert_eq!(ov.values_len(i), 0);
    }

    #[test]
    fn set_value_revives_a_tombstone_in_place() {
        let mut ov = RegistryOverlay::new();
        let (i, _) = ov.create(r"\k");
        ov.delete_value(i, "Value");
        ov.set_value(i, "VALUE", 1, b"new");

        assert!(!ov.value_is_deleted(i, "value"));
        assert_eq!(ov.value(i, "value"), Some((1, &b"new"[..])));
        assert_eq!(ov.values_len(i), 1);
        assert_eq!(ov.value_by_index(i, 0).map(|v| v.0), Some("VALUE"));
    }

    #[test]
    fn enumerate_values_preserves_case() {
        let mut ov = RegistryOverlay::new();
        let (i, _) = ov.create(r"\k");
        ov.set_value(i, "ErrorControl", 4, &1u32.to_le_bytes());
        let (name, ty, data) = ov.value_by_index(i, 0).unwrap();
        assert_eq!(name, "ErrorControl");
        assert_eq!(ty, 4);
        assert_eq!(data, &1u32.to_le_bytes());
        assert!(ov.value_by_index(i, 1).is_none());
    }

    // ── `NtUnloadKey`'s write-plane half ─────────────────────────────────────────────────────
    #[test]
    fn detach_subtree_hides_the_key_and_everything_under_it() {
        let mut ov = RegistryOverlay::new();
        let (root, _) = ov.create(r"\registry\user\s-1-5-21-1");
        let (child, _) = ov.create(r"\registry\user\s-1-5-21-1\environment");
        let (other, _) = ov.create(r"\registry\user\s-1-5-21-11"); // NOT a child (prefix only)
        let (keep, _) = ov.create(r"\registry\user\.default");
        ov.set_value(root, "Loaded", 4, &1u32.to_le_bytes());
        ov.set_value(child, "TEMP", 1, b"t");
        assert_eq!(ov.live_len(), 4);

        assert_eq!(ov.detach_subtree(r"\registry\user\s-1-5-21-1"), 2);

        // The unloaded subtree answers nothing…
        assert_eq!(ov.find(r"\registry\user\s-1-5-21-1"), None);
        assert_eq!(ov.find(r"\registry\user\s-1-5-21-1\environment"), None);
        assert!(ov.is_detached(root) && ov.is_detached(child));
        assert_eq!(ov.path(root), None);
        assert_eq!(ov.value(root, "Loaded"), None);
        assert_eq!(ov.values_len(root), 0);
        assert!(!ov.set_value(root, "Loaded", 4, &2u32.to_le_bytes()));
        assert!(ov.subkeys(r"\registry\user\s-1-5-21-1").is_empty());
        assert!(!ov.subkeys(r"\registry\user").contains(&"s-1-5-21-1"));
        // …and nothing else moved: the slots are still there, only 2 are live.
        assert_eq!(ov.len(), 4);
        assert_eq!(ov.live_len(), 2);
        assert_eq!(ov.find(r"\registry\user\s-1-5-21-11"), Some(other));
        assert_eq!(ov.find(r"\registry\user\.default"), Some(keep));

        let (again, created_again) = ov.create(r"\registry\user\s-1-5-21-1");
        assert_eq!(again, root);
        assert!(created_again);
        assert_eq!(ov.values_len(root), 0);
        assert!(ov.is_detached(child));
        assert_eq!(ov.live_len(), 3);
    }

    #[test]
    fn detach_refuses_a_path_that_was_never_mounted() {
        let mut ov = RegistryOverlay::new();
        ov.create(r"\registry\user\.default");
        assert_eq!(ov.detach_subtree(r"\registry\user\s-1-5-21-9"), 0);
        assert_eq!(ov.live_len(), 1);
    }

    #[test]
    fn re_creating_a_detached_path_reuses_the_slot_and_starts_empty() {
        let mut ov = RegistryOverlay::new();
        let (idx, created) = ov.create(r"\registry\user\s-1-5-21-1");
        assert!(created);
        ov.set_value(idx, "Stale", 4, &7u32.to_le_bytes());
        assert_eq!(ov.detach_subtree(r"\registry\user\s-1-5-21-1"), 1);

        let (again, created_again) = ov.create(r"\registry\user\s-1-5-21-1");
        assert_eq!(again, idx, "a re-mount must re-use the detached slot");
        assert!(
            created_again,
            "a re-mounted key is newly created, not opened"
        );
        assert!(!ov.is_detached(idx));
        assert_eq!(
            ov.values_len(idx),
            0,
            "the previous mount's writes must not survive"
        );
        assert_eq!(ov.len(), 1);
    }

    #[test]
    fn create_owned_reattaches_a_detached_slot() {
        let mut ov = RegistryOverlay::new();
        let (idx, _) = ov.create(r"\registry\user\s-1-5-21-1");
        ov.set_value(idx, "Stale", 4, &7u32.to_le_bytes());
        assert_eq!(ov.detach_subtree(r"\registry\user\s-1-5-21-1"), 1);

        let (again, created_again) = ov.create_owned(String::from(r"\registry\user\s-1-5-21-1"));
        assert_eq!(again, idx);
        assert!(created_again);
        assert_eq!(ov.values_len(idx), 0);
        assert_eq!(ov.path(idx), Some(r"\registry\user\s-1-5-21-1"));
    }

    const DENSE_PARENT: &str = r"\registry\machine\dense";
    const DENSE_CHILDREN: usize = 48;

    fn dense_overlay() -> RegistryOverlay {
        let mut overlay = RegistryOverlay::new();
        overlay.create(DENSE_PARENT);
        overlay.create(r"\registry\machine\other");
        for index in 0..DENSE_CHILDREN {
            overlay.create(&alloc::format!(r"{DENSE_PARENT}\child{index:02}"));
        }
        overlay.create(r"\registry\machine\dense\child00\grandchild");
        let hidden = r"\registry\machine\dense\detached";
        overlay.create(hidden);
        assert_eq!(overlay.detach_subtree(hidden), 1);
        overlay
    }

    fn child_probes<T>(operation: impl FnOnce() -> T) -> (T, usize) {
        IMMEDIATE_CHILD_PROBES.with(|probes| probes.set(0));
        let result = operation();
        (result, IMMEDIATE_CHILD_PROBES.with(core::cell::Cell::get))
    }

    #[test]
    fn direct_child_count_probes_each_live_slot_at_most_once() {
        let overlay = dense_overlay();
        let (count, probes) = child_probes(|| overlay.subkeys_len(DENSE_PARENT));
        assert_eq!(count, DENSE_CHILDREN);
        assert!(probes <= overlay.live_len(),
            "count made {probes} immediate-child tests for {} live slots", overlay.live_len());
    }

    #[test]
    fn indexed_direct_children_do_not_rescan_the_prefix() {
        let overlay = dense_overlay();
        let (last, last_probes) = child_probes(|| {
            overlay.subkey_by_index(DENSE_PARENT, DENSE_CHILDREN - 1)
        });
        let (missing, missing_probes) = child_probes(|| {
            overlay.subkey_by_index(DENSE_PARENT, DENSE_CHILDREN)
        });
        assert_eq!((last, missing), (Some("child47"), None));
        assert!(last_probes <= overlay.live_len() && missing_probes <= overlay.live_len(),
            "last/missing made {last_probes}/{missing_probes} immediate-child tests for {} live slots", overlay.live_len());
    }

    #[test]
    fn direct_child_enumeration_keeps_order_and_excludes_detached_generations() {
        let parent = r"\registry\machine\parent";
        let a = r"\registry\machine\parent\a";
        let b = r"\registry\machine\parent\b";
        let c = r"\registry\machine\parent\c";
        let mut overlay = RegistryOverlay::new();
        overlay.create(parent);
        let a_slot = overlay.create(a).0;
        let old_b = overlay.create_secured_owned(b.into(), true, Some("old".into()), b"sd".to_vec()).unwrap();
        let c_slot = overlay.create(c).0;
        overlay.create(r"\registry\machine\parent\a\grandchild");
        overlay.create(r"\registry\machine\parent-other\a");
        assert_eq!(overlay.create(a), (a_slot, false));
        assert_eq!(overlay.create_secured_owned(a.into(), true, None, b"sd".to_vec()), Err(0xC000_0035));
        assert_eq!(overlay.detach_subtree(b), 1);
        let new_b = overlay.create_secured_owned(b.into(), true, Some("new".into()), b"sd".to_vec()).unwrap();
        assert_ne!(old_b, new_b);
        assert_eq!(overlay.path(old_b), None);
        assert_eq!(overlay.key_class(new_b), Some("new"));
        assert_eq!(overlay.detach_subtree(c), 1);
        assert_eq!(overlay.create(c), (c_slot, true));
        assert_eq!(overlay.subkeys(parent), alloc::vec!["a", "c", "b"]);
        assert_eq!(overlay.subkeys_len(parent), 3);
        for (index, child) in ["a", "c", "b"].into_iter().enumerate() {
            assert_eq!(overlay.subkey_by_index(parent, index), Some(child));
        }
        assert_eq!(overlay.subkey_by_index(parent, 3), None);
    }

    #[test]
    fn subkeys_are_immediate_children_only() {
        let mut ov = RegistryOverlay::new();
        ov.create(r"\registry\machine\system\a");
        ov.create(r"\registry\machine\system\a\b"); // grandchild of \registry\machine\system
        ov.create(r"\registry\machine\system\c");
        let mut kids = ov.subkeys(r"\registry\machine\system");
        kids.sort();
        assert_eq!(kids, alloc::vec!["a", "c"]);
        assert_eq!(ov.subkeys_len(r"\registry\machine\system"), 2);
        assert_eq!(
            ov.subkey_by_index(r"\registry\machine\system", 0),
            Some("a")
        );
        assert_eq!(
            ov.subkey_by_index(r"\registry\machine\system", 1),
            Some("c")
        );
        assert_eq!(ov.subkey_by_index(r"\registry\machine\system", 2), None);
        assert_eq!(ov.subkeys(r"\registry\machine\system\a"), alloc::vec!["b"]);
    }
}
