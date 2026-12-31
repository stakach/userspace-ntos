//! The registry key/value tree — the Configuration Manager's core state (spec §8).
//!
//! A case-preserving, case-insensitive tree of keys, each holding named values of the v0.1
//! `REG_*` types (spec §8.3). Keys are addressed by NT path (`\Registry\Machine\…`) or by an
//! opaque [`RegistryKeyId`] handle. String data is stored as UTF-16LE bytes (the on-the-wire
//! registry encoding, spec §8.4); helpers convert to/from Rust `&str`.

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Deref;

/// An opaque registry key handle.
pub type RegistryKeyId = u64;

/// NT5 `REG_*` value type (spec §8.3).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum RegistryValueType {
    None = 0,
    Sz = 1,
    ExpandSz = 2,
    Binary = 3,
    Dword = 4,
    DwordBigEndian = 5,
    Link = 6,
    MultiSz = 7,
    ResourceList = 8,
    FullResourceDescriptor = 9,
    ResourceRequirementsList = 10,
    Qword = 11,
}

impl RegistryValueType {
    pub fn from_u32(v: u32) -> Option<Self> {
        Some(match v {
            0 => Self::None,
            1 => Self::Sz,
            2 => Self::ExpandSz,
            3 => Self::Binary,
            4 => Self::Dword,
            5 => Self::DwordBigEndian,
            6 => Self::Link,
            7 => Self::MultiSz,
            8 => Self::ResourceList,
            9 => Self::FullResourceDescriptor,
            10 => Self::ResourceRequirementsList,
            11 => Self::Qword,
            _ => return None,
        })
    }
}

/// A registry value: name + `REG_*` type + raw data (spec §8.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryValue {
    pub name: String,
    pub value_type: RegistryValueType,
    pub data: Vec<u8>,
}

impl RegistryValue {
    /// Interpret as a `REG_DWORD` (4-byte LE).
    pub fn as_dword(&self) -> Option<u32> {
        if self.value_type == RegistryValueType::Dword && self.data.len() == 4 {
            Some(u32::from_le_bytes([
                self.data[0],
                self.data[1],
                self.data[2],
                self.data[3],
            ]))
        } else {
            None
        }
    }
    /// Interpret as a `REG_QWORD` (8-byte LE).
    pub fn as_qword(&self) -> Option<u64> {
        if self.value_type == RegistryValueType::Qword && self.data.len() == 8 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&self.data);
            Some(u64::from_le_bytes(b))
        } else {
            None
        }
    }
    /// Interpret as a `REG_SZ`/`REG_EXPAND_SZ` (UTF-16LE), stripping a trailing NUL.
    pub fn as_string(&self) -> Option<String> {
        matches!(
            self.value_type,
            RegistryValueType::Sz | RegistryValueType::ExpandSz
        )
        .then(|| decode_utf16le(&self.data))
    }
    /// Interpret as a `REG_MULTI_SZ` (UTF-16LE string list), stripping the final empty string.
    pub fn as_multi_string(&self) -> Option<Vec<String>> {
        (self.value_type == RegistryValueType::MultiSz).then(|| decode_multi_utf16le(&self.data))
    }
}

/// Encode `s` as UTF-16LE + a NUL terminator (the registry `REG_SZ` on-disk form).
pub fn encode_sz(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2 + 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// Encode strings as UTF-16LE `REG_MULTI_SZ` data with a double-NUL terminator.
pub fn encode_multi_sz(strings: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in strings {
        for u in s.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&[0, 0]);
    }
    if strings.is_empty() {
        out.extend_from_slice(&[0, 0]);
    }
    out.extend_from_slice(&[0, 0]);
    out
}

pub(crate) fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect()
}

fn decode_multi_utf16le(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for u in bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
    {
        if u == 0 {
            if cur.is_empty() {
                break;
            }
            out.push(
                char::decode_utf16(cur.drain(..))
                    .map(|r| r.unwrap_or('\u{FFFD}'))
                    .collect(),
            );
        } else {
            cur.push(u);
        }
    }
    if !cur.is_empty() {
        out.push(
            char::decode_utf16(cur)
                .map(|r| r.unwrap_or('\u{FFFD}'))
                .collect(),
        );
    }
    out
}

/// Case-insensitive registry name key (ASCII fold — registry names are ASCII in practice).
fn fold(name: &str) -> String {
    name.to_ascii_lowercase()
}

fn generated_key_security(parent: Option<&[u8]>) -> Vec<u8> {
    use nt_security::*;
    // Generated CM namespace keys have a fixed System creator, not a request subject.
    let system = AccessToken::system();
    let mut audit = SecurityAssignmentAudit::default();
    match parent {
        None => assign_registry_root_security(
            &CapturedSubjectTokens {
                primary: &system,
                client: None,
                process_audit_id: 0,
            },
            &mut audit,
        ),
        Some(parent) => crate::inherit_generated_key_security(parent),
    }
    .expect("generated registry security assignment")
}

#[derive(Clone)]
struct KeyRecord {
    id: RegistryKeyId,
    parent: Option<RegistryKeyId>,
    name: String,
    subkeys: Vec<(String, RegistryKeyId)>, // (folded name, id)
    values: Vec<RegistryValue>,
    volatile: bool,
    generation: u32,
    security_descriptor: Option<Vec<u8>>,
    class_name: Option<String>,
    /// REG_OPTION_CREATE_LINK: the key's target is its `SymbolicLinkValue`.
    symbolic_link: bool,
}

/// What a link-aware walk of the runtime registry found (CmpParseKey).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryLinkWalk {
    Found(RegistryKeyId),
    /// A link key was crossed: open this absolute name instead.
    Reparse(String),
    /// A component is absent; `last` when it is the final one (NAME, not PATH, not found).
    NotFound {
        last: bool,
    },
}

/// The registry tree.
pub struct Registry {
    keys: Vec<KeyRecord>,
    next_id: RegistryKeyId,
    root: RegistryKeyId,
    next_gen: u32,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new()
    }
}

impl Registry {
    /// Build a registry with the required root keys created (spec §8.5).
    pub fn new() -> Self {
        let mut r = Registry {
            keys: Vec::new(),
            next_id: 1,
            root: 0,
            next_gen: 1,
        };
        // The anonymous namespace root (id 1); its children are named keys.
        r.root = r.alloc_key(None, "");
        for path in [
            r"\Registry",
            r"\Registry\Machine",
            r"\Registry\Machine\System",
            r"\Registry\Machine\System\CurrentControlSet",
            r"\Registry\Machine\System\CurrentControlSet\Services",
            r"\Registry\Machine\System\CurrentControlSet\Enum",
            r"\Registry\Machine\System\CurrentControlSet\Control",
            r"\Registry\Machine\System\CurrentControlSet\Control\DeviceClasses",
        ] {
            r.create_key(path);
        }
        r
    }

    /// Begin a bounded undo transaction over the registry tree.
    ///
    /// Only pre-existing records touched by a mutation are copied. New records are removed and
    /// the allocation counters are restored if the transaction is dropped without committing.
    pub fn begin_transaction(&mut self) -> RegistryTransaction<'_> {
        RegistryTransaction::new(self)
    }

    fn alloc_key(&mut self, parent: Option<RegistryKeyId>, name: &str) -> RegistryKeyId {
        let security_descriptor = match parent {
            None => Some(generated_key_security(None)),
            Some(id) => self
                .record(id)
                .expect("registry parent exists")
                .security_descriptor
                .as_deref()
                .map(|descriptor| generated_key_security(Some(descriptor))),
        };
        let id = self.next_id;
        self.next_id += 1;
        let generation = self.next_gen;
        self.next_gen += 1;
        self.keys.push(KeyRecord {
            id,
            parent,
            name: name.into(),
            subkeys: Vec::new(),
            values: Vec::new(),
            volatile: false,
            generation,
            security_descriptor,
            class_name: None,
            symbolic_link: false,
        });
        id
    }

    fn record(&self, id: RegistryKeyId) -> Option<&KeyRecord> {
        self.keys.iter().find(|k| k.id == id)
    }
    fn record_mut(&mut self, id: RegistryKeyId) -> Option<&mut KeyRecord> {
        self.keys.iter_mut().find(|k| k.id == id)
    }

    fn components(path: &str) -> impl Iterator<Item = &str> {
        path.split('\\').filter(|c| !c.is_empty())
    }

    /// `ZwOpenKey` — resolve an NT path to a key id (`None` if absent).
    pub fn open_key(&self, path: &str) -> Option<RegistryKeyId> {
        let mut cur = self.root;
        for comp in Self::components(path) {
            cur = self.open_subkey(cur, comp)?;
        }
        Some(cur)
    }

    /// Open an immediate subkey by (case-insensitive) name.
    pub fn open_subkey(&self, parent: RegistryKeyId, name: &str) -> Option<RegistryKeyId> {
        let folded = fold(name);
        self.record(parent)?
            .subkeys
            .iter()
            .find(|(n, _)| *n == folded)
            .map(|(_, id)| *id)
    }

    /// `ZwCreateKey` — open or create the key at `path`, creating intermediate keys.
    pub fn create_key(&mut self, path: &str) -> RegistryKeyId {
        let mut cur = self.root;
        for comp in Self::components(path) {
            cur = self.create_subkey(cur, comp);
        }
        cur
    }

    /// Open or create an immediate subkey.
    pub fn create_subkey(&mut self, parent: RegistryKeyId, name: &str) -> RegistryKeyId {
        if let Some(id) = self.open_subkey(parent, name) {
            return id;
        }
        let id = self.alloc_key(Some(parent), name);
        let folded = fold(name);
        self.record_mut(parent).unwrap().subkeys.push((folded, id));
        id
    }

    pub fn key_exists(&self, id: RegistryKeyId) -> bool {
        self.record(id).is_some()
    }

    pub fn key_security_descriptor(&self, id: RegistryKeyId) -> Option<&[u8]> {
        self.record(id)?.security_descriptor.as_deref()
    }

    /// Imported security is authoritative: absence or corruption must not retain generated ACLs.
    pub fn import_key_security_descriptor(
        &mut self,
        id: RegistryKeyId,
        descriptor: Option<&[u8]>,
    ) -> Result<(), u32> {
        let generation = self.next_gen;
        self.next_gen = self.next_gen.checked_add(1).ok_or(0xC000_009Au32)?;
        let key = self.record_mut(id).ok_or(0xC000_0034u32)?;
        key.security_descriptor = None;
        key.generation = generation;
        match descriptor {
            Some(descriptor) => self.set_key_security_descriptor(id, descriptor),
            None => Ok(()),
        }
    }

    /// Store a complete descriptor already assigned and authorized by the executive.
    pub fn set_key_security_descriptor(
        &mut self,
        id: RegistryKeyId,
        descriptor: &[u8],
    ) -> Result<(), u32> {
        nt_security::security_descriptor_bytes_for_access(descriptor)?;
        let mut assigned = Vec::new();
        assigned
            .try_reserve_exact(descriptor.len())
            .map_err(|_| 0xC000_009Au32)?;
        assigned.extend_from_slice(descriptor);
        let generation = self.next_gen;
        self.next_gen = self.next_gen.checked_add(1).ok_or(0xC000_009Au32)?;
        let key = self.record_mut(id).ok_or(0xC000_0034u32)?;
        key.security_descriptor = Some(assigned);
        key.generation = generation;
        Ok(())
    }

    /// Atomically create only the final child. Existing keys retain their original security.
    pub fn create_secured_key(
        &mut self,
        path: &str,
        descriptor: &[u8],
        volatile: bool,
    ) -> Result<(RegistryKeyId, bool), u32> {
        nt_security::security_descriptor_bytes_for_access(descriptor)?;
        if let Some(id) = self.open_key(path) {
            return Ok((id, false));
        }
        let trimmed = path.trim_end_matches('\\');
        let (parent_path, name) = trimmed.rsplit_once('\\').ok_or(0xC000_0033u32)?;
        if name.is_empty() {
            return Err(0xC000_0033);
        }
        let parent = self.open_key(parent_path).ok_or(0xC000_003Au32)?;
        if !volatile && self.is_volatile(parent) {
            return Err(0xC000_0181);
        }
        // CmpDoCreate: a link key has no children.
        if self.is_symbolic_link(parent) {
            return Err(0xC000_0022);
        }
        let mut assigned = Vec::new();
        assigned
            .try_reserve_exact(descriptor.len())
            .map_err(|_| 0xC000_009Au32)?;
        assigned.extend_from_slice(descriptor);
        let id = self.create_subkey(parent, name);
        let key = self.record_mut(id).expect("new registry key exists");
        key.security_descriptor = Some(assigned);
        key.volatile = volatile;
        Ok((id, true))
    }

    pub fn create_secured_key_checked(
        &mut self,
        path: &str,
        descriptor: &[u8],
        volatile: bool,
        expected_parent: RegistryKeyId,
        expected_generation: u32,
    ) -> Result<(RegistryKeyId, bool), u32> {
        self.create_secured_key_checked_with_class(
            path,
            descriptor,
            volatile,
            expected_parent,
            expected_generation,
            None,
        )
    }

    pub fn create_secured_key_checked_with_class(
        &mut self,
        path: &str,
        descriptor: &[u8],
        volatile: bool,
        expected_parent: RegistryKeyId,
        expected_generation: u32,
        class: Option<&str>,
    ) -> Result<(RegistryKeyId, bool), u32> {
        nt_security::security_descriptor_bytes_for_access(descriptor)?;
        if let Some(key) = self.open_key(path) {
            return Ok((key, false));
        }
        let parent_path = path
            .trim_end_matches('\\')
            .rsplit_once('\\')
            .ok_or(0xC000_0033u32)?
            .0;
        let parent = self.open_key(parent_path).ok_or(0xC000_003Au32)?;
        if parent != expected_parent || self.generation(parent) != Some(expected_generation) {
            return Err(0xC000_022D);
        }
        let class_name = class.map(String::from);
        let (key, created) = self.create_secured_key(path, descriptor, volatile)?;
        if created {
            self.record_mut(key).unwrap().class_name = class_name;
        }
        Ok((key, created))
    }

    /// REG_OPTION_CREATE_LINK under the exact expected parent. An existing key at `path` is
    /// STATUS_OBJECT_NAME_COLLISION: a link is created, never opened.
    pub fn create_secured_link_checked(
        &mut self,
        path: &str,
        descriptor: &[u8],
        volatile: bool,
        expected_parent: RegistryKeyId,
        expected_generation: u32,
        class: Option<&str>,
    ) -> Result<RegistryKeyId, u32> {
        if self.open_key(path).is_some() {
            return Err(0xC000_0035);
        }
        let (key, created) = self.create_secured_key_checked_with_class(
            path,
            descriptor,
            volatile,
            expected_parent,
            expected_generation,
            class,
        )?;
        if !created {
            return Err(0xC000_0035);
        }
        self.record_mut(key).unwrap().symbolic_link = true;
        Ok(key)
    }

    pub fn is_symbolic_link(&self, key: RegistryKeyId) -> bool {
        self.record(key).is_some_and(|record| record.symbolic_link)
    }

    /// CmSetValueKey: a link key holds only its REG_LINK `SymbolicLinkValue`.
    pub fn link_value_allowed(&self, key: RegistryKeyId, name: &str, value_type: u32) -> bool {
        !self.is_symbolic_link(key)
            || (value_type == RegistryValueType::Link as u32
                && name.eq_ignore_ascii_case(crate::symbolic_link::SYMBOLIC_LINK_VALUE))
    }

    /// Walk `relative` from `start`, stopping at the first link key to follow; a final link is the
    /// key itself with `open_link`. `start` itself is never followed.
    pub fn walk_following_links(
        &self,
        start: RegistryKeyId,
        relative: &str,
        open_link: bool,
    ) -> Result<RegistryLinkWalk, crate::symbolic_link::SymbolicLinkError> {
        let mut key = start;
        let mut components = relative
            .split('\\')
            .filter(|part| !part.is_empty())
            .peekable();
        while let Some(part) = components.next() {
            let last = components.peek().is_none();
            let Some(child) = self.open_subkey(key, part) else {
                return Ok(RegistryLinkWalk::NotFound { last });
            };
            if self.is_symbolic_link(child) && !(last && open_link) {
                let target =
                    match self.query_value(child, crate::symbolic_link::SYMBOLIC_LINK_VALUE) {
                        Some(value) => crate::symbolic_link::parse_symbolic_link_value(
                            value.value_type as u32,
                            &value.data,
                        )?,
                        None => return Err(crate::symbolic_link::SymbolicLinkError::NoTarget),
                    };
                return crate::symbolic_link::reparse_with_rest(target, components)
                    .map(RegistryLinkWalk::Reparse);
            }
            key = child;
        }
        Ok(RegistryLinkWalk::Found(key))
    }

    pub fn key_class(&self, key: RegistryKeyId) -> Option<&str> {
        self.record(key)?.class_name.as_deref()
    }

    pub fn set_key_class(&mut self, key: RegistryKeyId, class: Option<&str>) -> bool {
        let Some(record) = self.record_mut(key) else {
            return false;
        };
        record.class_name = class.map(String::from);
        true
    }

    /// The full NT path of a key (`\Registry\…`).
    pub fn key_path(&self, id: RegistryKeyId) -> Option<String> {
        let mut parts: Vec<&str> = Vec::new();
        let mut cur = self.record(id)?;
        loop {
            if cur.parent.is_none() {
                break;
            }
            parts.push(&cur.name);
            cur = self.record(cur.parent?)?;
        }
        let mut path = String::new();
        for p in parts.iter().rev() {
            path.push('\\');
            path.push_str(p);
        }
        Some(path)
    }

    pub fn set_volatile(&mut self, id: RegistryKeyId, volatile: bool) {
        if let Some(k) = self.record_mut(id) {
            k.volatile = volatile;
        }
    }
    pub fn is_volatile(&self, id: RegistryKeyId) -> bool {
        self.record(id).map(|k| k.volatile).unwrap_or(false)
    }
    pub fn root(&self) -> RegistryKeyId {
        self.root
    }

    pub fn generation(&self, id: RegistryKeyId) -> Option<u32> {
        self.record(id).map(|k| k.generation)
    }

    // --- values ---------------------------------------------------------------

    /// `ZwSetValueKey` — set (create or replace) a named value on a key.
    pub fn set_value(
        &mut self,
        key: RegistryKeyId,
        name: &str,
        value_type: RegistryValueType,
        data: Vec<u8>,
    ) -> bool {
        let folded = fold(name);
        let Some(k) = self.record_mut(key) else {
            return false;
        };
        if let Some(v) = k.values.iter_mut().find(|v| fold(&v.name) == folded) {
            v.value_type = value_type;
            v.data = data;
        } else {
            k.values.push(RegistryValue {
                name: name.into(),
                value_type,
                data,
            });
        }
        true
    }

    pub fn set_dword(&mut self, key: RegistryKeyId, name: &str, value: u32) -> bool {
        self.set_value(
            key,
            name,
            RegistryValueType::Dword,
            value.to_le_bytes().to_vec(),
        )
    }
    pub fn set_qword(&mut self, key: RegistryKeyId, name: &str, value: u64) -> bool {
        self.set_value(
            key,
            name,
            RegistryValueType::Qword,
            value.to_le_bytes().to_vec(),
        )
    }
    pub fn set_string(&mut self, key: RegistryKeyId, name: &str, value: &str) -> bool {
        self.set_value(key, name, RegistryValueType::Sz, encode_sz(value))
    }

    /// `ZwQueryValueKey` — read a named value.
    pub fn query_value(&self, key: RegistryKeyId, name: &str) -> Option<&RegistryValue> {
        let folded = fold(name);
        self.record(key)?
            .values
            .iter()
            .find(|v| fold(&v.name) == folded)
    }
    pub fn query_dword(&self, key: RegistryKeyId, name: &str) -> Option<u32> {
        self.query_value(key, name)?.as_dword()
    }
    pub fn query_qword(&self, key: RegistryKeyId, name: &str) -> Option<u64> {
        self.query_value(key, name)?.as_qword()
    }
    pub fn query_string(&self, key: RegistryKeyId, name: &str) -> Option<String> {
        self.query_value(key, name)?.as_string()
    }
    pub fn query_multi_string(&self, key: RegistryKeyId, name: &str) -> Option<Vec<String>> {
        self.query_value(key, name)?.as_multi_string()
    }

    /// `ZwDeleteValueKey`.
    pub fn delete_value(&mut self, key: RegistryKeyId, name: &str) -> bool {
        let folded = fold(name);
        let Some(k) = self.record_mut(key) else {
            return false;
        };
        let before = k.values.len();
        k.values.retain(|v| fold(&v.name) != folded);
        k.values.len() != before
    }

    /// `ZwEnumerateKey` — the immediate subkey names (case-preserved).
    pub fn enum_subkeys(&self, key: RegistryKeyId) -> Vec<String> {
        let Some(k) = self.record(key) else {
            return Vec::new();
        };
        k.subkeys
            .iter()
            .filter_map(|(_, id)| self.record(*id).map(|r| r.name.clone()))
            .collect()
    }
    /// `ZwEnumerateValueKey` — the value names (case-preserved).
    pub fn enum_values(&self, key: RegistryKeyId) -> Vec<String> {
        self.record(key)
            .map(|k| k.values.iter().map(|v| v.name.clone()).collect())
            .unwrap_or_default()
    }
    pub fn value_count(&self, key: RegistryKeyId) -> usize {
        self.record(key).map(|k| k.values.len()).unwrap_or(0)
    }

    /// All named values on a key (for persistence snapshots).
    pub fn values(&self, key: RegistryKeyId) -> &[RegistryValue] {
        self.record(key).map(|k| k.values.as_slice()).unwrap_or(&[])
    }

    /// Give `target` the name, values, attributes and order of subkeys of `source`, a key of
    /// `fresh` with the same subkeys.
    pub(crate) fn take_contents(
        &mut self,
        target: RegistryKeyId,
        fresh: &Registry,
        source: RegistryKeyId,
    ) {
        let source = fresh.record(source).expect("the source key exists");
        let target = self.record_mut(target).expect("the target key exists");
        let position = |folded: &str| {
            source
                .subkeys
                .iter()
                .position(|(name, _)| name.as_str() == folded)
        };
        target.subkeys.sort_by_key(|(name, _)| position(name));
        target.name.clone_from(&source.name);
        target.values.clone_from(&source.values);
        target.volatile = source.volatile;
        target
            .security_descriptor
            .clone_from(&source.security_descriptor);
        target.class_name.clone_from(&source.class_name);
        target.symbolic_link = source.symbolic_link;
    }

    /// Walk the whole tree (skipping the anonymous root) as `(path, volatile, values)` — the
    /// input to a persistence snapshot (spec §9.4). Ordered so parents precede children.
    pub fn snapshot_keys(&self) -> Vec<(String, bool, Vec<RegistryValue>)> {
        let mut out: Vec<(String, bool, Vec<RegistryValue>)> = self
            .keys
            .iter()
            .filter(|k| k.parent.is_some())
            .filter_map(|k| {
                self.key_path(k.id)
                    .map(|path| (path, k.volatile, k.values.clone()))
            })
            .collect();
        // Shorter paths (parents) first, so a restore creates parents before children.
        out.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then(a.0.cmp(&b.0)));
        out
    }

    /// `ZwDeleteKey` — delete a leaf key (removing it from its parent). Fails if it has
    /// subkeys (matching NT semantics) unless `recursive`.
    pub fn delete_key(&mut self, key: RegistryKeyId, recursive: bool) -> bool {
        let Some(k) = self.record(key) else {
            return false;
        };
        if !k.subkeys.is_empty() && !recursive {
            return false;
        }
        let parent = k.parent;
        let children: Vec<RegistryKeyId> = k.subkeys.iter().map(|(_, id)| *id).collect();
        for c in children {
            self.delete_key(c, true);
        }
        if let Some(p) = parent {
            if let Some(pr) = self.record_mut(p) {
                pr.subkeys.retain(|(_, id)| *id != key);
            }
        }
        self.keys.retain(|k| k.id != key);
        true
    }
}

impl Registry {
    /// `ZwRenameKey` — give `key` a new name under the same parent. Fails when the key has no
    /// parent or the parent already has a subkey of that name, the key itself included.
    pub fn rename_key(&mut self, key: RegistryKeyId, name: &str) -> bool {
        let Some(parent) = self.record(key).and_then(|record| record.parent) else {
            return false;
        };
        if self.open_subkey(parent, name).is_some() {
            return false;
        }
        let Some(entry) = self
            .record_mut(parent)
            .and_then(|parent| parent.subkeys.iter_mut().find(|(_, id)| *id == key))
        else {
            return false;
        };
        entry.0 = fold(name);
        self.record_mut(key).expect("the key was just read").name = String::from(name);
        true
    }
}

/// A bounded undo transaction over a [`Registry`].
///
/// Read-only registry methods are available through [`Deref`]. Mutations must use the methods on
/// this type so the original records can be restored if a later operation fails.
pub struct RegistryTransaction<'a> {
    registry: &'a mut Registry,
    original_next_id: RegistryKeyId,
    original_next_gen: u32,
    undo: Vec<KeyRecord>,
    committed: bool,
}

impl<'a> RegistryTransaction<'a> {
    fn new(registry: &'a mut Registry) -> Self {
        Self {
            original_next_id: registry.next_id,
            original_next_gen: registry.next_gen,
            registry,
            undo: Vec::new(),
            committed: false,
        }
    }

    fn snapshot_key(&mut self, id: RegistryKeyId) {
        if id >= self.original_next_id || self.undo.iter().any(|record| record.id == id) {
            return;
        }
        if let Some(record) = self.registry.record(id) {
            self.undo.push(record.clone());
        }
    }

    /// Commit all staged mutations.
    pub fn commit(mut self) {
        self.committed = true;
    }

    /// `ZwCreateKey` — open or create the key at `path`, creating intermediate keys.
    pub fn create_key(&mut self, path: &str) -> RegistryKeyId {
        let mut current = self.registry.root;
        for component in Registry::components(path) {
            current = self.create_subkey(current, component);
        }
        current
    }

    /// Open or create an immediate subkey.
    pub fn create_subkey(&mut self, parent: RegistryKeyId, name: &str) -> RegistryKeyId {
        if let Some(id) = self.registry.open_subkey(parent, name) {
            return id;
        }
        self.snapshot_key(parent);
        self.registry.create_subkey(parent, name)
    }

    pub fn set_volatile(&mut self, id: RegistryKeyId, volatile: bool) {
        if self.registry.key_exists(id) {
            self.snapshot_key(id);
            self.registry.set_volatile(id, volatile);
        }
    }

    pub fn set_key_security_descriptor(
        &mut self,
        id: RegistryKeyId,
        descriptor: &[u8],
    ) -> Result<(), u32> {
        nt_security::security_descriptor_bytes_for_access(descriptor)?;
        self.snapshot_key(id);
        self.registry.set_key_security_descriptor(id, descriptor)
    }

    pub fn import_key_security_descriptor(
        &mut self,
        id: RegistryKeyId,
        descriptor: Option<&[u8]>,
    ) -> Result<(), u32> {
        self.snapshot_key(id);
        self.registry.import_key_security_descriptor(id, descriptor)
    }

    pub fn set_key_class(&mut self, key: RegistryKeyId, class: Option<&str>) -> bool {
        self.snapshot_key(key);
        self.registry.set_key_class(key, class)
    }

    /// `ZwSetValueKey` — set (create or replace) a named value on a key.
    pub fn set_value(
        &mut self,
        key: RegistryKeyId,
        name: &str,
        value_type: RegistryValueType,
        data: Vec<u8>,
    ) -> bool {
        if !self.registry.key_exists(key) {
            return false;
        }
        self.snapshot_key(key);
        self.registry.set_value(key, name, value_type, data)
    }

    pub fn set_dword(&mut self, key: RegistryKeyId, name: &str, value: u32) -> bool {
        self.set_value(
            key,
            name,
            RegistryValueType::Dword,
            value.to_le_bytes().to_vec(),
        )
    }

    pub fn set_qword(&mut self, key: RegistryKeyId, name: &str, value: u64) -> bool {
        self.set_value(
            key,
            name,
            RegistryValueType::Qword,
            value.to_le_bytes().to_vec(),
        )
    }

    pub fn set_string(&mut self, key: RegistryKeyId, name: &str, value: &str) -> bool {
        self.set_value(key, name, RegistryValueType::Sz, encode_sz(value))
    }

    /// `ZwDeleteValueKey`.
    pub fn delete_value(&mut self, key: RegistryKeyId, name: &str) -> bool {
        if self.registry.query_value(key, name).is_none() {
            return false;
        }
        self.snapshot_key(key);
        self.registry.delete_value(key, name)
    }

    /// `ZwRenameKey` — see [`Registry::rename_key`].
    pub fn rename_key(&mut self, key: RegistryKeyId, name: &str) -> bool {
        if let Some(parent) = self.registry.record(key).and_then(|record| record.parent) {
            self.snapshot_key(parent);
        }
        self.snapshot_key(key);
        self.registry.rename_key(key, name)
    }

    /// `ZwDeleteKey` — delete a key, optionally including its descendants.
    pub fn delete_key(&mut self, key: RegistryKeyId, recursive: bool) -> bool {
        let Some(record) = self.registry.record(key) else {
            return false;
        };
        if !recursive && !record.subkeys.is_empty() {
            return false;
        }

        let parent = record.parent;
        let mut pending = alloc::vec![key];
        let mut affected = Vec::new();
        while let Some(id) = pending.pop() {
            let Some(record) = self.registry.record(id) else {
                continue;
            };
            pending.extend(record.subkeys.iter().map(|(_, child)| *child));
            affected.push(id);
        }
        if let Some(parent) = parent {
            self.snapshot_key(parent);
        }
        for id in affected {
            self.snapshot_key(id);
        }
        self.registry.delete_key(key, recursive)
    }
}

impl Deref for RegistryTransaction<'_> {
    type Target = Registry;

    fn deref(&self) -> &Self::Target {
        self.registry
    }
}

impl Drop for RegistryTransaction<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }

        self.registry
            .keys
            .retain(|record| record.id < self.original_next_id);
        self.undo.sort_by_key(|record| record.id);
        for original in self.undo.drain(..) {
            if let Some(current) = self.registry.record_mut(original.id) {
                *current = original;
            } else {
                let index = self
                    .registry
                    .keys
                    .iter()
                    .position(|record| record.id > original.id)
                    .unwrap_or(self.registry.keys.len());
                self.registry.keys.insert(index, original);
            }
        }
        self.registry.next_id = self.original_next_id;
        self.registry.next_gen = self.original_next_gen;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secured_runtime_children_obey_parent_storage_class() {
        let mut registry = Registry::new();
        let parent = registry.create_key(r"\Registry\Transient");
        registry.set_volatile(parent, true);
        let descriptor = registry.key_security_descriptor(parent).unwrap().to_vec();
        let generation = registry.generation(parent).unwrap();
        let path = r"\Registry\Transient\Child";
        assert_eq!(
            registry.create_secured_key_checked(path, &descriptor, false, parent, generation),
            Err(0xC000_0181)
        );
        assert!(registry.open_key(path).is_none());
        let (key, created) = registry
            .create_secured_key_checked(path, &descriptor, true, parent, generation)
            .unwrap();
        assert!(created && registry.is_volatile(key));
        assert_eq!(
            registry.create_secured_key_checked(path, &descriptor, false, parent, generation),
            Ok((key, false))
        );
    }

    #[test]
    fn generated_keys_have_assigned_inherited_security() {
        let mut registry = Registry::new();
        let parent = registry.open_key(r"\Registry\Machine").unwrap();
        let child = registry.create_subkey(parent, "Generated");
        for key in [parent, child] {
            let bytes = registry.key_security_descriptor(key).unwrap();
            let descriptor = nt_security::security_descriptor_bytes_for_access(bytes).unwrap();
            assert!(descriptor.owner.is_some());
            assert!(descriptor.dacl.is_some());
        }
    }

    #[test]
    fn imported_missing_or_malformed_security_never_keeps_generated_acl() {
        let mut registry = Registry::new();
        let key = registry.create_key(r"\Registry\Machine\Imported");
        assert!(registry.key_security_descriptor(key).is_some());
        registry.import_key_security_descriptor(key, None).unwrap();
        assert!(registry.key_security_descriptor(key).is_none());
        let child = registry.create_subkey(key, "Child");
        assert!(registry.key_security_descriptor(child).is_none());
        assert!(registry
            .import_key_security_descriptor(key, Some(b"malformed"))
            .is_err());
        assert!(registry.key_security_descriptor(key).is_none());
    }

    #[test]
    fn secured_create_is_leaf_only_and_does_not_replace_existing_security() {
        let mut registry = Registry::new();
        let parent = registry.open_key(r"\Registry\Machine").unwrap();
        let descriptor = registry.key_security_descriptor(parent).unwrap().to_vec();
        assert!(registry
            .create_secured_key(r"\Registry\Missing\Child", &descriptor, false)
            .is_err());
        assert!(registry.open_key(r"\Registry\Missing").is_none());
        assert!(registry
            .create_secured_key(r"\Registry\Machine\Bad", &[0; 20], false)
            .is_err());
        assert!(registry.open_key(r"\Registry\Machine\Bad").is_none());
        let (id, created) = registry
            .create_secured_key(r"\Registry\Machine\Child", &descriptor, true)
            .unwrap();
        assert!(created);
        assert!(registry.is_volatile(id));
        let mut other = descriptor.clone();
        other[2] |= 1; // SE_OWNER_DEFAULTED is valid, but must not replace an existing target.
        assert_eq!(
            registry.create_secured_key(r"\Registry\Machine\Child", &other, false),
            Ok((id, false))
        );
        assert_eq!(
            registry.key_security_descriptor(id),
            Some(descriptor.as_slice())
        );
        {
            let mut transaction = registry.begin_transaction();
            transaction.set_key_security_descriptor(id, &other).unwrap();
        }
        assert_eq!(
            registry.key_security_descriptor(id),
            Some(descriptor.as_slice())
        );
    }

    #[test]
    fn create_open_nested_and_case_insensitive() {
        let mut r = Registry::new();
        let k = r.create_key(r"\Registry\Machine\Software\Vendor\App");
        assert_eq!(
            r.open_key(r"\registry\MACHINE\software\vendor\app"),
            Some(k)
        );
        assert_eq!(
            r.key_path(k).as_deref(),
            Some(r"\Registry\Machine\Software\Vendor\App")
        );
        // Intermediate keys were created.
        assert!(r.open_key(r"\Registry\Machine\Software\Vendor").is_some());
    }

    #[test]
    fn value_types_roundtrip() {
        let mut r = Registry::new();
        let k = r.create_key(r"\Registry\Machine\Test");
        r.set_dword(k, "D", 0xDEAD_BEEF);
        r.set_qword(k, "Q", 0x1122_3344_5566_7788);
        r.set_string(k, "S", "hello");
        r.set_value(
            k,
            "M",
            RegistryValueType::MultiSz,
            encode_multi_sz(&["RpcSs", "EventLog"]),
        );
        assert_eq!(r.query_dword(k, "d"), Some(0xDEAD_BEEF)); // case-insensitive value name
        assert_eq!(r.query_qword(k, "Q"), Some(0x1122_3344_5566_7788));
        assert_eq!(r.query_string(k, "S").as_deref(), Some("hello"));
        assert_eq!(
            r.query_multi_string(k, "M"),
            Some(alloc::vec![String::from("RpcSs"), String::from("EventLog")])
        );
        assert_eq!(encode_multi_sz(&[]), [0, 0, 0, 0]);
        // Overwrite + delete.
        r.set_dword(k, "D", 1);
        assert_eq!(r.query_dword(k, "D"), Some(1));
        assert!(r.delete_value(k, "D"));
        assert_eq!(r.query_value(k, "D"), None);
    }

    #[test]
    fn nt5_value_type_numbers_roundtrip() {
        let known = [
            RegistryValueType::None,
            RegistryValueType::Sz,
            RegistryValueType::ExpandSz,
            RegistryValueType::Binary,
            RegistryValueType::Dword,
            RegistryValueType::DwordBigEndian,
            RegistryValueType::Link,
            RegistryValueType::MultiSz,
            RegistryValueType::ResourceList,
            RegistryValueType::FullResourceDescriptor,
            RegistryValueType::ResourceRequirementsList,
            RegistryValueType::Qword,
        ];
        for value_type in known {
            assert_eq!(
                RegistryValueType::from_u32(value_type as u32),
                Some(value_type)
            );
        }
        assert_eq!(RegistryValueType::from_u32(12), None);
    }

    #[test]
    fn enumerate_and_delete_key() {
        let mut r = Registry::new();
        let parent = r.create_key(r"\Registry\Machine\P");
        r.create_subkey(parent, "A");
        r.create_subkey(parent, "B");
        let mut subs = r.enum_subkeys(parent);
        subs.sort();
        assert_eq!(subs, alloc::vec![String::from("A"), String::from("B")]);
        // Non-recursive delete of a key with subkeys fails.
        assert!(!r.delete_key(parent, false));
        assert!(r.delete_key(parent, true));
        assert_eq!(r.open_key(r"\Registry\Machine\P"), None);
    }

    #[test]
    fn rename_key_moves_the_subtree_and_a_dropped_transaction_restores_it() {
        let mut r = Registry::new();
        let parent = r.create_key(r"\Registry\Machine\P");
        let old = r.create_subkey(parent, "Old");
        let leaf = r.create_subkey(old, "Leaf");
        r.create_subkey(parent, "Other");
        let before = r.snapshot_keys();
        let mut transaction = r.begin_transaction();
        assert!(transaction.rename_key(old, "New"));
        drop(transaction);
        assert_eq!(r.snapshot_keys(), before);

        assert!(!r.rename_key(old, "oTHER"));
        assert!(!r.rename_key(old, "Old"));
        assert!(r.rename_key(old, "New"));
        assert_eq!(r.open_key(r"\Registry\Machine\P\Old"), None);
        assert_eq!(r.open_key(r"\Registry\Machine\P\new\Leaf"), Some(leaf));
        assert_eq!(
            r.key_path(leaf).as_deref(),
            Some(r"\Registry\Machine\P\New\Leaf")
        );
        assert_eq!(
            r.enum_subkeys(parent),
            alloc::vec![String::from("New"), String::from("Other")]
        );
    }

    #[test]
    fn transaction_drop_restores_touched_records_and_allocators() {
        let mut registry = Registry::new();
        let parent = registry.create_key(r"\Registry\Machine\Txn");
        let leaf = registry.create_subkey(parent, "Leaf");
        registry.set_dword(parent, "Keep", 7);
        registry.set_string(leaf, "DeleteMe", "old");
        let before = registry.snapshot_keys();
        let next_id = registry.next_id;
        let next_gen = registry.next_gen;
        let parent_generation = registry.generation(parent);

        {
            let mut transaction = registry.begin_transaction();
            transaction.set_dword(parent, "Keep", 9);
            transaction.delete_value(leaf, "DeleteMe");
            transaction.set_volatile(leaf, true);
            transaction.delete_key(leaf, false);
            let replacement = transaction.create_subkey(parent, "Leaf");
            transaction.set_string(replacement, "New", "value");
            transaction.create_key(r"\Registry\Machine\Txn\Created\Nested");
        }

        assert_eq!(registry.snapshot_keys(), before);
        assert_eq!(registry.next_id, next_id);
        assert_eq!(registry.next_gen, next_gen);
        assert_eq!(registry.generation(parent), parent_generation);
        assert_eq!(registry.query_dword(parent, "Keep"), Some(7));
        let restored_leaf = registry.open_subkey(parent, "Leaf").unwrap();
        assert_eq!(
            registry.query_string(restored_leaf, "DeleteMe").as_deref(),
            Some("old")
        );
        assert!(!registry.is_volatile(restored_leaf));
    }

    #[test]
    fn transaction_commit_publishes_mutations() {
        let mut registry = Registry::new();
        let parent = registry.create_key(r"\Registry\Machine\TxnCommit");
        {
            let mut transaction = registry.begin_transaction();
            let child = transaction.create_subkey(parent, "Child");
            transaction.set_dword(child, "Value", 42);
            transaction.commit();
        }

        let child = registry.open_subkey(parent, "Child").unwrap();
        assert_eq!(registry.query_dword(child, "Value"), Some(42));
    }
}
