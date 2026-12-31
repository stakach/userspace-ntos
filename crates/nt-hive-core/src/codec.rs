//! Hive image + log codecs (spec §11-§12). Versioned, checksummed, explicit TLV (never Rust
//! struct layout), reusing the `nt-config-store` byte primitives + CRC-32C.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec::Vec;

use nt_config_store::codec::{crc32c, Reader};

#[path = "created_child_log.rs"]
mod created_child_log;

use crate::hive::{Cell, CellId, Hive, HiveKind, KeyCell, KeyKind, RegistryValueType, ValueCell, WriteStamp};

pub const HIVE_IMAGE_MAGIC: [u8; 8] = *b"UNTHIVE1";
const IMAGE_MAGIC: [u8; 8] = HIVE_IMAGE_MAGIC;
const IMAGE_HEADER_LEN: usize = 8 + 2 + 2 + 4 + 4 + 8 + 8 + 8 + 8 + 8 + 4 + 4; // 68
const MIN_SCHEMA_VERSION: u16 = 1;
const SCHEMA_VERSION: u16 = 4;
/// The first schema whose key records end with the last-write time.
const KEY_TIME_SCHEMA: u16 = 4;

fn key_flags(kind: KeyKind) -> u32 {
    u32::from(kind == KeyKind::SymbolicLink)
}

fn key_kind(schema: u16, flags: u32) -> Result<KeyKind, HiveDecodeError> {
    match (schema, flags) {
        (_, 0) => Ok(KeyKind::Ordinary),
        (3.., 1) => Ok(KeyKind::SymbolicLink),
        _ => Err(HiveDecodeError::UnsupportedSchema),
    }
}

/// The time at the end of a key record; 0, unknown, in an older image.
fn key_time(schema: u16, record: &mut Reader<'_>) -> Result<u64, HiveDecodeError> {
    if schema < KEY_TIME_SCHEMA {
        return Ok(0);
    }
    record.u64().ok_or(HiveDecodeError::Truncated)
}

const REC_KEY_CELL: u16 = 1;
const REC_VALUE_CELL: u16 = 2;

const LOG_MAGIC: [u8; 4] = *b"HLR1";
/// Magic, header length, operation, sequence, payload length, payload CRC, write time, header CRC.
const LOG_HEADER_LEN: usize = 4 + 2 + 2 + 8 + 4 + 4 + 8 + 4; // 36
/// A record from before records carried their write time.
const UNTIMED_LOG_HEADER_LEN: usize = LOG_HEADER_LEN - 8;
const OP_CREATE_KEY: u16 = 1;
const OP_SET_VALUE: u16 = 2;
const OP_DELETE_VALUE: u16 = 3;
const OP_DELETE_KEY: u16 = 4;
const OP_SET_KEY_CLASS: u16 = 5;
const OP_SET_KEY_SECURITY_DESCRIPTOR: u16 = 6;
const OP_CREATE_CHILD: u16 = 7;
/// [`OP_CREATE_CHILD`]'s payload for a symbolic link key (REG_OPTION_CREATE_LINK).
const OP_CREATE_LINK_CHILD: u16 = 8;
const OP_RENAME_KEY: u16 = 9;
const OP_SET_LAST_WRITE_TIME: u16 = 10;
const OP_COPY_KEY: u16 = 11;
const OP_DELETE_SUBTREE: u16 = 12;
const OP_RESTORE_SUBTREE: u16 = 13;

const fn is_create_child(op: u16) -> bool {
    op == OP_CREATE_CHILD || op == OP_CREATE_LINK_CHILD
}

const fn created_child_kind(op: u16) -> KeyKind {
    if op == OP_CREATE_LINK_CHILD { KeyKind::SymbolicLink } else { KeyKind::Ordinary }
}

/// Why decoding a hive image/log failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HiveDecodeError {
    BadMagic,
    BadChecksum,
    Truncated,
    UnsupportedSchema,
    UnsupportedValueType(u32),
}

/// Why strict replay of a persisted hive journal failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HiveLogReplayError {
    BadMagic,
    BadChecksum,
    Truncated,
    UnsupportedHeader,
    UnsupportedOperation(u16),
    UnsupportedValueType(u32),
    InvalidPayload,
    NonAdvancingSequence,
    SequenceGap,
    OutOfMemory,
    CreateChild(crate::CreateChildError),
}

/// Why encoding a hive image failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HiveEncodeError {
    SizeOverflow,
    OutOfMemory,
}

/// Why encoding a selected hive subtree failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HiveSubtreeEncodeError {
    InvalidRoot,
    Encode(HiveEncodeError),
}

impl From<HiveEncodeError> for HiveSubtreeEncodeError {
    fn from(value: HiveEncodeError) -> Self {
        Self::Encode(value)
    }
}

// --- image (spec §11) --------------------------------------------------------

/// Serialize a hive to a versioned, checksummed image (spec §11).
pub fn encode_image(hive: &Hive) -> Vec<u8> {
    try_encode_image(hive).expect("hive image encode failed")
}

/// Serialize a hive to a versioned, checksummed image without panicking on allocation failure.
pub fn try_encode_image(hive: &Hive) -> Result<Vec<u8>, HiveEncodeError> {
    let mut record_count = 0u64;
    let root = hive.root();
    let payload_len = image_payload_len(hive)?;
    let total_len = encoded_image_len(hive)?;
    let mut p = CheckedWriter::with_capacity(total_len)?;
    p.bytes(&[0u8; IMAGE_HEADER_LEN]);
    for k in hive.key_cells() {
        p.u16(REC_KEY_CELL);
        p.u64(k.id.0);
        p.u64(k.parent.unwrap_or(CellId(0)).0);
        p.str16(&k.name);
        p.u32(key_flags(k.kind));
        match &k.class_name {
            Some(c) => {
                p.u8(1);
                p.str16(c);
            }
            None => p.u8(0),
        }
        match &k.security_descriptor {
            Some(descriptor) => {
                p.u8(1);
                p.blob(descriptor);
            }
            None => p.u8(0),
        }
        p.u64(k.last_write_sequence);
        p.u64(k.last_write_time);
        record_count += 1;
    }
    for v in hive.value_cells() {
        p.u16(REC_VALUE_CELL);
        p.u64(v.id.0);
        p.u64(v.parent_key.0);
        p.str16(&v.name);
        p.u32(v.value_type as u32);
        p.blob(hive.value_data(v).unwrap_or(&[]));
        p.u64(v.last_write_sequence);
        record_count += 1;
    }
    debug_assert_eq!(p.buf.len(), total_len);
    let payload_crc = crc32c(&p.buf[IMAGE_HEADER_LEN..]);

    let mut header = [0u8; IMAGE_HEADER_LEN];
    header[..IMAGE_MAGIC.len()].copy_from_slice(&IMAGE_MAGIC);
    put_u16_at(&mut header[8..10], IMAGE_HEADER_LEN as u16);
    put_u16_at(&mut header[10..12], SCHEMA_VERSION);
    put_u32_at(&mut header[12..16], 0); // flags
    put_u32_at(&mut header[16..20], hive.kind as u32);
    put_u64_at(&mut header[20..28], hive.generation);
    put_u64_at(&mut header[28..36], hive.sequence);
    put_u64_at(&mut header[36..44], root.0);
    put_u64_at(&mut header[44..52], record_count);
    put_u64_at(&mut header[52..60], payload_len as u64);
    put_u32_at(&mut header[60..64], payload_crc);
    let header_crc = crc32c(&header[..IMAGE_HEADER_LEN - 4]);
    put_u32_at(&mut header[64..68], header_crc);
    p.buf[..IMAGE_HEADER_LEN].copy_from_slice(&header);
    Ok(p.buf)
}

/// Serialize `subtree_root` as a standalone hive image whose root is the selected key.
///
/// This is the Configuration Manager subtree-save path used by `NtSaveKey` on non-root keys: the
/// selected key's values and descendants are preserved, while ancestors outside the subtree are not
/// emitted into the image.
pub fn try_encode_subtree_image(
    hive: &Hive,
    subtree_root: CellId,
) -> Result<Vec<u8>, HiveSubtreeEncodeError> {
    if hive.key(subtree_root).is_none() || hive.is_volatile(subtree_root) {
        return Err(HiveSubtreeEncodeError::InvalidRoot);
    }
    let (payload_len, record_count) =
        subtree_payload_len(hive, subtree_root).map_err(HiveSubtreeEncodeError::Encode)?;
    let total_len =
        IMAGE_HEADER_LEN
            .checked_add(payload_len)
            .ok_or(HiveSubtreeEncodeError::Encode(
                HiveEncodeError::SizeOverflow,
            ))?;
    let mut p = CheckedWriter::with_capacity(total_len).map_err(HiveSubtreeEncodeError::Encode)?;
    p.bytes(&[0u8; IMAGE_HEADER_LEN]);
    write_subtree_records(hive, subtree_root, subtree_root, &mut p);
    debug_assert_eq!(p.buf.len(), total_len);
    let payload_crc = crc32c(&p.buf[IMAGE_HEADER_LEN..]);

    let mut header = [0u8; IMAGE_HEADER_LEN];
    header[..IMAGE_MAGIC.len()].copy_from_slice(&IMAGE_MAGIC);
    put_u16_at(&mut header[8..10], IMAGE_HEADER_LEN as u16);
    put_u16_at(&mut header[10..12], SCHEMA_VERSION);
    put_u32_at(&mut header[12..16], 0);
    put_u32_at(&mut header[16..20], hive.kind as u32);
    put_u64_at(&mut header[20..28], hive.generation);
    put_u64_at(&mut header[28..36], hive.sequence);
    put_u64_at(&mut header[36..44], subtree_root.0);
    put_u64_at(&mut header[44..52], record_count);
    put_u64_at(&mut header[52..60], payload_len as u64);
    put_u32_at(&mut header[60..64], payload_crc);
    let header_crc = crc32c(&header[..IMAGE_HEADER_LEN - 4]);
    put_u32_at(&mut header[64..68], header_crc);
    p.buf[..IMAGE_HEADER_LEN].copy_from_slice(&header);
    Ok(p.buf)
}

/// Exact byte length [`try_encode_image`] will allocate for a hive image, without materialising it.
pub fn encoded_image_len(hive: &Hive) -> Result<usize, HiveEncodeError> {
    IMAGE_HEADER_LEN
        .checked_add(image_payload_len(hive)?)
        .ok_or(HiveEncodeError::SizeOverflow)
}

struct CheckedWriter {
    buf: Vec<u8>,
}

impl CheckedWriter {
    fn with_capacity(capacity: usize) -> Result<Self, HiveEncodeError> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(capacity)
            .map_err(|_| HiveEncodeError::OutOfMemory)?;
        Ok(Self { buf })
    }

    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    fn blob(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.bytes(b);
    }

    fn str16(&mut self, s: &str) {
        let byte_len = s.encode_utf16().count() * 2;
        self.u32(byte_len as u32);
        for unit in s.encode_utf16() {
            self.u16(unit);
        }
    }
}

fn image_payload_len(hive: &Hive) -> Result<usize, HiveEncodeError> {
    let mut len = 0usize;
    for key in hive.key_cells() {
        len = checked_add(len, key_record_len(key)?)?;
    }
    for value in hive.value_cells() {
        len = checked_add(len, value_record_len(hive, value)?)?;
    }
    Ok(len)
}

fn subtree_payload_len(hive: &Hive, root: CellId) -> Result<(usize, u64), HiveEncodeError> {
    if hive.is_volatile(root) { return Ok((0, 0)); }
    let Some(key) = hive.key(root) else {
        return Ok((0, 0));
    };
    let mut len = key_record_len(key)?;
    let mut records = 1u64;
    for value in &key.values {
        if let Some(value) = hive.value(*value) {
            len = checked_add(len, value_record_len(hive, value)?)?;
            records += 1;
        }
    }
    for child in &key.subkeys {
        let (child_len, child_records) = subtree_payload_len(hive, *child)?;
        len = checked_add(len, child_len)?;
        records = records
            .checked_add(child_records)
            .ok_or(HiveEncodeError::SizeOverflow)?;
    }
    Ok((len, records))
}

fn write_key_record(p: &mut CheckedWriter, key: &KeyCell, encoded_parent: CellId) {
    p.u16(REC_KEY_CELL);
    p.u64(key.id.0);
    p.u64(encoded_parent.0);
    p.str16(&key.name);
    p.u32(key_flags(key.kind));
    match &key.class_name {
        Some(class_name) => {
            p.u8(1);
            p.str16(class_name);
        }
        None => p.u8(0),
    }
    match &key.security_descriptor {
        Some(descriptor) => {
            p.u8(1);
            p.blob(descriptor);
        }
        None => p.u8(0),
    }
    p.u64(key.last_write_sequence);
    p.u64(key.last_write_time);
}

fn write_value_record(p: &mut CheckedWriter, hive: &Hive, value: &ValueCell) {
    p.u16(REC_VALUE_CELL);
    p.u64(value.id.0);
    p.u64(value.parent_key.0);
    p.str16(&value.name);
    p.u32(value.value_type as u32);
    p.blob(hive.value_data(value).unwrap_or(&[]));
    p.u64(value.last_write_sequence);
}

fn write_subtree_records(hive: &Hive, root: CellId, subtree_root: CellId, p: &mut CheckedWriter) {
    if hive.is_volatile(root) { return; }
    let Some(key) = hive.key(root) else {
        return;
    };
    let encoded_parent = if root == subtree_root {
        CellId(0)
    } else {
        key.parent.unwrap_or(CellId(0))
    };
    write_key_record(p, key, encoded_parent);
    for value in &key.values {
        if let Some(value) = hive.value(*value) {
            write_value_record(p, hive, value);
        }
    }
    for child in &key.subkeys {
        write_subtree_records(hive, *child, subtree_root, p);
    }
}

pub(crate) fn key_record_len(key: &KeyCell) -> Result<usize, HiveEncodeError> {
    let mut len = 2usize + 8 + 8;
    len = checked_add(len, str16_record_len(&key.name)?)?;
    len = checked_add(len, 4 + 1)?;
    if let Some(class_name) = &key.class_name {
        len = checked_add(len, str16_record_len(class_name)?)?;
    }
    len = checked_add(len, 1)?;
    if let Some(descriptor) = &key.security_descriptor {
        len = checked_add(len, blob_record_len(descriptor.len())?)?;
    }
    checked_add(len, 8 + 8)
}

pub(crate) fn value_record_len(hive: &Hive, value: &ValueCell) -> Result<usize, HiveEncodeError> {
    let mut len = 2usize + 8 + 8;
    len = checked_add(len, str16_record_len(&value.name)?)?;
    len = checked_add(len, 4)?;
    len = checked_add(
        len,
        blob_record_len(hive.value_data(value).unwrap_or(&[]).len())?,
    )?;
    checked_add(len, 8)
}

fn str16_record_len(s: &str) -> Result<usize, HiveEncodeError> {
    let units = s.encode_utf16().count();
    let bytes = units.checked_mul(2).ok_or(HiveEncodeError::SizeOverflow)?;
    if bytes > u32::MAX as usize {
        return Err(HiveEncodeError::SizeOverflow);
    }
    checked_add(4, bytes)
}

fn blob_record_len(bytes: usize) -> Result<usize, HiveEncodeError> {
    if bytes > u32::MAX as usize {
        return Err(HiveEncodeError::SizeOverflow);
    }
    checked_add(4, bytes)
}

fn checked_add(a: usize, b: usize) -> Result<usize, HiveEncodeError> {
    a.checked_add(b).ok_or(HiveEncodeError::SizeOverflow)
}

fn put_u16_at(out: &mut [u8], v: u16) {
    out.copy_from_slice(&v.to_le_bytes());
}

fn put_u32_at(out: &mut [u8], v: u32) {
    out.copy_from_slice(&v.to_le_bytes());
}

fn put_u64_at(out: &mut [u8], v: u64) {
    out.copy_from_slice(&v.to_le_bytes());
}

fn compact_cell_id(map: &BTreeMap<CellId, CellId>, raw: CellId) -> Option<CellId> {
    map.get(&raw).copied()
}

fn intern_decoded_value_data(
    hive: &mut Hive,
    index: &mut BTreeMap<(usize, u32), Vec<usize>>,
    data: Vec<u8>,
) -> usize {
    let bucket = index.entry((data.len(), crc32c(&data))).or_default();
    if let Some(existing) = bucket
        .iter()
        .copied()
        .find(|&existing| hive.value_blobs[existing].as_slice() == data.as_slice())
    {
        return existing;
    }
    let blob = hive.value_blobs.len();
    hive.value_blobs.push(Rc::new(data));
    bucket.push(blob);
    blob
}

/// Decode a hive image into a fresh [`Hive`], validating both CRCs + the schema (spec §11).
pub fn decode_image(bytes: &[u8]) -> Result<Hive, HiveDecodeError> {
    let mut r = Reader::new(bytes);
    let magic = r.blob_fixed::<8>().ok_or(HiveDecodeError::Truncated)?;
    if magic != IMAGE_MAGIC {
        return Err(HiveDecodeError::BadMagic);
    }
    let _hsize = r.u16().ok_or(HiveDecodeError::Truncated)?;
    let schema = r.u16().ok_or(HiveDecodeError::Truncated)?;
    if !(MIN_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&schema) {
        return Err(HiveDecodeError::UnsupportedSchema);
    }
    let _flags = r.u32().ok_or(HiveDecodeError::Truncated)?;
    let kind = HiveKind::from_u32(r.u32().ok_or(HiveDecodeError::Truncated)?)
        .ok_or(HiveDecodeError::UnsupportedSchema)?;
    let generation = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let sequence = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let root_cell = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let _record_count = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let payload_len = r.u64().ok_or(HiveDecodeError::Truncated)? as usize;
    let payload_crc = r.u32().ok_or(HiveDecodeError::Truncated)?;
    let header_crc = r.u32().ok_or(HiveDecodeError::Truncated)?;
    if crc32c(&bytes[..IMAGE_HEADER_LEN - 4]) != header_crc {
        return Err(HiveDecodeError::BadChecksum);
    }
    let payload = bytes
        .get(IMAGE_HEADER_LEN..IMAGE_HEADER_LEN + payload_len)
        .ok_or(HiveDecodeError::Truncated)?;
    if crc32c(payload) != payload_crc {
        return Err(HiveDecodeError::BadChecksum);
    }

    // Rebuild the arena with compact CellIds. Older images can contain REGF cell offsets as
    // CellIds; preserving them would inflate the restored `Vec<Option<Cell>>` into a sparse arena.
    let mut hive = Hive::empty(kind, CellId(0), generation, sequence);
    let mut id_map: BTreeMap<CellId, CellId> = BTreeMap::new();
    let mut blob_index: BTreeMap<(usize, u32), Vec<usize>> = BTreeMap::new();
    let mut next_id = 0u64;
    map_decoded_cell_id(&mut id_map, CellId(root_cell), &mut next_id);
    let mut pr = Reader::new(payload);
    while !pr.is_empty() {
        match pr.u16().ok_or(HiveDecodeError::Truncated)? {
            REC_KEY_CELL => {
                let raw_id = CellId(pr.u64().ok_or(HiveDecodeError::Truncated)?);
                let parent_raw = pr.u64().ok_or(HiveDecodeError::Truncated)?;
                let name = pr.str16().ok_or(HiveDecodeError::Truncated)?;
                let kind = key_kind(schema, pr.u32().ok_or(HiveDecodeError::Truncated)?)?;
                let class_name = match pr.u8().ok_or(HiveDecodeError::Truncated)? {
                    0 => None,
                    _ => Some(pr.str16().ok_or(HiveDecodeError::Truncated)?),
                };
                let security_descriptor = if schema >= 2 {
                    match pr.u8().ok_or(HiveDecodeError::Truncated)? {
                        0 => None,
                        _ => Some(pr.blob().ok_or(HiveDecodeError::Truncated)?),
                    }
                } else {
                    None
                };
                let seq = pr.u64().ok_or(HiveDecodeError::Truncated)?;
                let last_write_time = key_time(schema, &mut pr)?;
                let id = map_decoded_cell_id(&mut id_map, raw_id, &mut next_id);
                // The root cell has no parent (encoded as 0); every other key links to its parent.
                let parent = (raw_id.0 != root_cell)
                    .then(|| map_decoded_cell_id(&mut id_map, CellId(parent_raw), &mut next_id));
                hive.insert_key(KeyCell {
                    kind,
                    volatile: false,
                    id,
                    parent,
                    name,
                    subkeys: Vec::new(),
                    values: Vec::new(),
                    class_name,
                    security_descriptor,
                    last_write_sequence: seq,
                    last_write_time,
                });
            }
            REC_VALUE_CELL => {
                let raw_id = CellId(pr.u64().ok_or(HiveDecodeError::Truncated)?);
                let raw_parent_key = CellId(pr.u64().ok_or(HiveDecodeError::Truncated)?);
                let name = pr.str16().ok_or(HiveDecodeError::Truncated)?;
                let ty = pr.u32().ok_or(HiveDecodeError::Truncated)?;
                let data = pr.blob().ok_or(HiveDecodeError::Truncated)?;
                let seq = pr.u64().ok_or(HiveDecodeError::Truncated)?;
                let Some(parent_key) = compact_cell_id(&id_map, raw_parent_key) else {
                    return Err(HiveDecodeError::Truncated);
                };
                let id = map_decoded_cell_id(&mut id_map, raw_id, &mut next_id);
                let data_blob = intern_decoded_value_data(&mut hive, &mut blob_index, data);
                hive.insert_value(ValueCell {
                    id,
                    parent_key,
                    name,
                    value_type: RegistryValueType::from_u32(ty)
                        .ok_or(HiveDecodeError::UnsupportedValueType(ty))?,
                    data_blob,
                    last_write_sequence: seq,
                });
            }
            _ => return Err(HiveDecodeError::Truncated),
        }
    }
    hive.relink_subkeys();
    Ok(hive)
}

/// Validate a hive image header and payload checksum without materialising a [`Hive`].
///
/// Storage and checkpoint scheduling sometimes only need to know whether a byte slice is a valid
/// mutable-hive checkpoint and how long it is. This follows the fixed-header, schema, kind,
/// header-CRC, payload-bounds, and payload-CRC checks used by [`decode_image`] without allocating
/// the registry cell arena.
pub fn image_len_if_valid(bytes: &[u8]) -> Result<usize, HiveDecodeError> {
    let mut r = Reader::new(bytes);
    let magic = r.blob_fixed::<8>().ok_or(HiveDecodeError::Truncated)?;
    if magic != IMAGE_MAGIC {
        return Err(HiveDecodeError::BadMagic);
    }
    let header_len = r.u16().ok_or(HiveDecodeError::Truncated)? as usize;
    if header_len != IMAGE_HEADER_LEN || bytes.len() < IMAGE_HEADER_LEN {
        return Err(HiveDecodeError::Truncated);
    }
    let schema = r.u16().ok_or(HiveDecodeError::Truncated)?;
    if !(MIN_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&schema) {
        return Err(HiveDecodeError::UnsupportedSchema);
    }
    let _flags = r.u32().ok_or(HiveDecodeError::Truncated)?;
    let _kind = HiveKind::from_u32(r.u32().ok_or(HiveDecodeError::Truncated)?)
        .ok_or(HiveDecodeError::UnsupportedSchema)?;
    let _generation = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let _sequence = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let _root_cell = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let _record_count = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let payload_len64 = r.u64().ok_or(HiveDecodeError::Truncated)?;
    if payload_len64 > usize::MAX as u64 {
        return Err(HiveDecodeError::Truncated);
    }
    let payload_len = payload_len64 as usize;
    let payload_crc = r.u32().ok_or(HiveDecodeError::Truncated)?;
    let header_crc = r.u32().ok_or(HiveDecodeError::Truncated)?;
    if crc32c(&bytes[..IMAGE_HEADER_LEN - 4]) != header_crc {
        return Err(HiveDecodeError::BadChecksum);
    }
    let image_len = IMAGE_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(HiveDecodeError::Truncated)?;
    let payload = bytes
        .get(IMAGE_HEADER_LEN..image_len)
        .ok_or(HiveDecodeError::Truncated)?;
    if crc32c(payload) != payload_crc {
        return Err(HiveDecodeError::BadChecksum);
    }
    Ok(bytes.len())
}

/// Count root-key children in a valid core hive image without materialising a [`Hive`].
///
/// This is the content proof used by boot-time profile publication: it validates the image header,
/// schema, payload bounds and CRCs, then scans the TLV payload in place. The scan is bounded by the
/// payload length and does not allocate the registry arena.
pub fn image_root_subkey_count_if_valid(bytes: &[u8]) -> Result<usize, HiveDecodeError> {
    let mut r = Reader::new(bytes);
    let magic = r.blob_fixed::<8>().ok_or(HiveDecodeError::Truncated)?;
    if magic != IMAGE_MAGIC {
        return Err(HiveDecodeError::BadMagic);
    }
    let header_len = r.u16().ok_or(HiveDecodeError::Truncated)? as usize;
    if header_len != IMAGE_HEADER_LEN || bytes.len() < IMAGE_HEADER_LEN {
        return Err(HiveDecodeError::Truncated);
    }
    let schema = r.u16().ok_or(HiveDecodeError::Truncated)?;
    if !(MIN_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&schema) {
        return Err(HiveDecodeError::UnsupportedSchema);
    }
    let _flags = r.u32().ok_or(HiveDecodeError::Truncated)?;
    let _kind = HiveKind::from_u32(r.u32().ok_or(HiveDecodeError::Truncated)?)
        .ok_or(HiveDecodeError::UnsupportedSchema)?;
    let _generation = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let _sequence = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let root_cell = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let _record_count = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let payload_len64 = r.u64().ok_or(HiveDecodeError::Truncated)?;
    if payload_len64 > usize::MAX as u64 {
        return Err(HiveDecodeError::Truncated);
    }
    let payload_len = payload_len64 as usize;
    let payload_crc = r.u32().ok_or(HiveDecodeError::Truncated)?;
    let header_crc = r.u32().ok_or(HiveDecodeError::Truncated)?;
    if crc32c(&bytes[..IMAGE_HEADER_LEN - 4]) != header_crc {
        return Err(HiveDecodeError::BadChecksum);
    }
    let image_len = IMAGE_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(HiveDecodeError::Truncated)?;
    let payload = bytes
        .get(IMAGE_HEADER_LEN..image_len)
        .ok_or(HiveDecodeError::Truncated)?;
    if crc32c(payload) != payload_crc {
        return Err(HiveDecodeError::BadChecksum);
    }

    let mut pr = Reader::new(payload);
    let mut saw_root = false;
    let mut root_subkeys = 0usize;
    while !pr.is_empty() {
        match pr.u16().ok_or(HiveDecodeError::Truncated)? {
            REC_KEY_CELL => {
                let raw_id = pr.u64().ok_or(HiveDecodeError::Truncated)?;
                let parent_raw = pr.u64().ok_or(HiveDecodeError::Truncated)?;
                let _name = take_len_prefixed_slice(&mut pr)?;
                let _ = key_kind(schema, pr.u32().ok_or(HiveDecodeError::Truncated)?)?;
                if pr.u8().ok_or(HiveDecodeError::Truncated)? != 0 {
                    let _class_name = take_len_prefixed_slice(&mut pr)?;
                }
                if schema >= 2 && pr.u8().ok_or(HiveDecodeError::Truncated)? != 0 {
                    let _security_descriptor = take_len_prefixed_slice(&mut pr)?;
                }
                let _last_write_sequence = pr.u64().ok_or(HiveDecodeError::Truncated)?;
                let _ = key_time(schema, &mut pr)?;
                if raw_id == root_cell {
                    saw_root = true;
                } else if parent_raw == root_cell {
                    root_subkeys = root_subkeys.saturating_add(1);
                }
            }
            REC_VALUE_CELL => {
                let _raw_id = pr.u64().ok_or(HiveDecodeError::Truncated)?;
                let _raw_parent_key = pr.u64().ok_or(HiveDecodeError::Truncated)?;
                let _name = take_len_prefixed_slice(&mut pr)?;
                let _ty = pr.u32().ok_or(HiveDecodeError::Truncated)?;
                let _data = take_len_prefixed_slice(&mut pr)?;
                let _last_write_sequence = pr.u64().ok_or(HiveDecodeError::Truncated)?;
            }
            _ => return Err(HiveDecodeError::Truncated),
        }
    }
    if !saw_root {
        return Err(HiveDecodeError::Truncated);
    }
    Ok(root_subkeys)
}

fn take_len_prefixed_slice<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], HiveDecodeError> {
    let len = r.u32().ok_or(HiveDecodeError::Truncated)? as usize;
    r.take_slice(len).ok_or(HiveDecodeError::Truncated)
}

fn utf16le_ascii_eq_ignore_case(encoded: &[u8], ascii: &str) -> bool {
    fn ascii_fold(byte: u8) -> u8 {
        match byte {
            b'A'..=b'Z' => byte + (b'a' - b'A'),
            _ => byte,
        }
    }

    if encoded.len() != ascii.len().saturating_mul(2) {
        return false;
    }
    encoded
        .chunks_exact(2)
        .zip(ascii.bytes())
        .all(|(unit, want)| unit[1] == 0 && ascii_fold(unit[0]) == ascii_fold(want))
}

fn path_component_count(path: &str) -> usize {
    path.split('\\')
        .filter(|component| !component.is_empty())
        .count()
}

fn path_component(path: &str, index: usize) -> Option<&str> {
    path.split('\\')
        .filter(|component| !component.is_empty())
        .nth(index)
}

/// Return a value's byte length from a valid core hive image without materialising the hive arena.
///
/// Gate/proof code often only needs a content witness late in boot, when the executive bump heap is
/// intentionally close to full. This follows the same image checksum validation as [`decode_image`]
/// and then walks the key/value records in place.
pub fn image_value_len_if_valid(
    bytes: &[u8],
    key_path: &str,
    value_name: &str,
) -> Result<usize, HiveDecodeError> {
    let mut r = Reader::new(bytes);
    let magic = r.blob_fixed::<8>().ok_or(HiveDecodeError::Truncated)?;
    if magic != IMAGE_MAGIC {
        return Err(HiveDecodeError::BadMagic);
    }
    let header_len = r.u16().ok_or(HiveDecodeError::Truncated)? as usize;
    if header_len != IMAGE_HEADER_LEN || bytes.len() < IMAGE_HEADER_LEN {
        return Err(HiveDecodeError::Truncated);
    }
    let schema = r.u16().ok_or(HiveDecodeError::Truncated)?;
    if !(MIN_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&schema) {
        return Err(HiveDecodeError::UnsupportedSchema);
    }
    let _flags = r.u32().ok_or(HiveDecodeError::Truncated)?;
    let _kind = HiveKind::from_u32(r.u32().ok_or(HiveDecodeError::Truncated)?)
        .ok_or(HiveDecodeError::UnsupportedSchema)?;
    let _generation = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let _sequence = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let root_cell = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let _record_count = r.u64().ok_or(HiveDecodeError::Truncated)?;
    let payload_len64 = r.u64().ok_or(HiveDecodeError::Truncated)?;
    if payload_len64 > usize::MAX as u64 {
        return Err(HiveDecodeError::Truncated);
    }
    let payload_len = payload_len64 as usize;
    let payload_crc = r.u32().ok_or(HiveDecodeError::Truncated)?;
    let header_crc = r.u32().ok_or(HiveDecodeError::Truncated)?;
    if crc32c(&bytes[..IMAGE_HEADER_LEN - 4]) != header_crc {
        return Err(HiveDecodeError::BadChecksum);
    }
    let image_len = IMAGE_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(HiveDecodeError::Truncated)?;
    let payload = bytes
        .get(IMAGE_HEADER_LEN..image_len)
        .ok_or(HiveDecodeError::Truncated)?;
    if crc32c(payload) != payload_crc {
        return Err(HiveDecodeError::BadChecksum);
    }

    const PREFIX_MATCH_CAP: usize = 64;
    let target_depth = path_component_count(key_path);
    let mut prefix_matches = [(0u64, 0usize); PREFIX_MATCH_CAP];
    let mut prefix_len = 1usize;
    prefix_matches[0] = (root_cell, 0);
    let mut target_key = if target_depth == 0 {
        Some(root_cell)
    } else {
        None
    };

    let mut pr = Reader::new(payload);
    while !pr.is_empty() {
        match pr.u16().ok_or(HiveDecodeError::Truncated)? {
            REC_KEY_CELL => {
                let raw_id = pr.u64().ok_or(HiveDecodeError::Truncated)?;
                let parent_raw = pr.u64().ok_or(HiveDecodeError::Truncated)?;
                let name = take_len_prefixed_slice(&mut pr)?;
                let _ = key_kind(schema, pr.u32().ok_or(HiveDecodeError::Truncated)?)?;
                match pr.u8().ok_or(HiveDecodeError::Truncated)? {
                    0 => {}
                    _ => {
                        let _ = take_len_prefixed_slice(&mut pr)?;
                    }
                }
                if schema >= 2 {
                    match pr.u8().ok_or(HiveDecodeError::Truncated)? {
                        0 => {}
                        _ => {
                            let _ = take_len_prefixed_slice(&mut pr)?;
                        }
                    }
                }
                let _seq = pr.u64().ok_or(HiveDecodeError::Truncated)?;
                let _ = key_time(schema, &mut pr)?;

                if raw_id == root_cell {
                    continue;
                }
                let parent_depth = prefix_matches[..prefix_len]
                    .iter()
                    .find(|(id, depth)| *id == parent_raw && *depth < target_depth)
                    .map(|(_, depth)| *depth);
                let Some(parent_depth) = parent_depth else {
                    continue;
                };
                let Some(component) = path_component(key_path, parent_depth) else {
                    continue;
                };
                if !utf16le_ascii_eq_ignore_case(name, component) {
                    continue;
                }
                let depth = parent_depth + 1;
                if depth == target_depth {
                    target_key = Some(raw_id);
                }
                if depth < target_depth && prefix_len < PREFIX_MATCH_CAP {
                    prefix_matches[prefix_len] = (raw_id, depth);
                    prefix_len += 1;
                }
            }
            REC_VALUE_CELL => {
                let _raw_id = pr.u64().ok_or(HiveDecodeError::Truncated)?;
                let raw_parent_key = pr.u64().ok_or(HiveDecodeError::Truncated)?;
                let name = take_len_prefixed_slice(&mut pr)?;
                let _ty = pr.u32().ok_or(HiveDecodeError::Truncated)?;
                let data = take_len_prefixed_slice(&mut pr)?;
                let _seq = pr.u64().ok_or(HiveDecodeError::Truncated)?;
                if target_key == Some(raw_parent_key)
                    && utf16le_ascii_eq_ignore_case(name, value_name)
                {
                    return Ok(data.len());
                }
            }
            _ => return Err(HiveDecodeError::Truncated),
        }
    }
    Ok(0)
}

fn map_decoded_cell_id(
    map: &mut BTreeMap<CellId, CellId>,
    raw: CellId,
    next: &mut u64,
) -> CellId {
    if let Some(mapped) = compact_cell_id(map, raw) {
        return mapped;
    }
    let mapped = CellId(*next);
    *next = next.saturating_add(1);
    map.insert(raw, mapped);
    mapped
}

// --- log (spec §12) ----------------------------------------------------------

/// A hive mutation to log (spec §12.4), path-addressed so it survives cell-ID rewrites.
pub enum HiveLogOp<'a> {
    /// One crash-atomic record for a child and its already assigned metadata. The parent must
    /// exist; this operation cannot manufacture ancestors or overwrite an existing key.
    CreateChild {
        parent: &'a str,
        name: &'a str,
        class_name: Option<&'a str>,
        descriptor: &'a [u8],
        /// A symbolic link child is logged under its own operation code.
        kind: KeyKind,
    },
    CreateKey {
        path: &'a str,
    },
    SetValue {
        path: &'a str,
        name: &'a str,
        value_type: RegistryValueType,
        data: &'a [u8],
    },
    DeleteValue {
        path: &'a str,
        name: &'a str,
    },
    DeleteKey {
        path: &'a str,
    },
    /// Give the key at `path` the new last component `name`.
    RenameKey {
        path: &'a str,
        name: &'a str,
    },
    /// Copy the key at `path` and everything durable below it to its new sibling `name`.
    CopyKey {
        path: &'a str,
        name: &'a str,
    },
    /// Delete the key at `path` and everything below it.
    DeleteSubtree {
        path: &'a str,
    },
    /// Replace the content of the key at `path` by the root of the hive in `image`
    /// ([`Hive::replace_subtree`]).
    RestoreSubtree {
        path: &'a str,
        image: &'a [u8],
    },
    SetKeyClass {
        path: &'a str,
        class_name: Option<&'a str>,
    },
    SetKeySecurityDescriptor {
        path: &'a str,
        descriptor: &'a [u8],
    },
    /// An explicit `LastWriteTime` (`KeyWriteTimeInformation`), whenever it is set.
    SetLastWriteTime {
        path: &'a str,
        time: u64,
    },
}

/// Encode one log record (spec §12.3): an `HLR1` header (op + sequence + CRCs) + payload.
pub fn encode_log_record(op: &HiveLogOp, stamp: impl Into<WriteStamp>) -> Vec<u8> {
    try_encode_log_record(op, stamp).expect("hive log encode failed")
}

/// Checked record encoding: reserve the complete header/payload before writing any bytes.
pub fn try_encode_log_record(
    op: &HiveLogOp,
    stamp: impl Into<WriteStamp>,
) -> Result<Vec<u8>, HiveEncodeError> {
    let stamp = stamp.into();
    let payload_len = log_payload_len(op)?;
    if payload_len > u32::MAX as usize {
        return Err(HiveEncodeError::SizeOverflow);
    }
    let mut p = CheckedWriter::with_capacity(checked_add(LOG_HEADER_LEN, payload_len)?)?;
    p.bytes(&[0u8; LOG_HEADER_LEN]);
    let code = match op {
        HiveLogOp::CreateChild {
            parent,
            name,
            class_name,
            descriptor,
            kind,
        } => {
            p.str16(parent);
            p.str16(name);
            p.u8(u8::from(class_name.is_some()));
            if let Some(class_name) = class_name {
                p.str16(class_name);
            }
            p.blob(descriptor);
            match kind {
                KeyKind::Ordinary => OP_CREATE_CHILD,
                KeyKind::SymbolicLink => OP_CREATE_LINK_CHILD,
            }
        }
        HiveLogOp::CreateKey { path } => {
            p.str16(path);
            OP_CREATE_KEY
        }
        HiveLogOp::SetValue {
            path,
            name,
            value_type,
            data,
        } => {
            p.str16(path);
            p.str16(name);
            p.u32(*value_type as u32);
            p.blob(data);
            OP_SET_VALUE
        }
        HiveLogOp::DeleteValue { path, name } => {
            p.str16(path);
            p.str16(name);
            OP_DELETE_VALUE
        }
        HiveLogOp::DeleteKey { path } => {
            p.str16(path);
            OP_DELETE_KEY
        }
        HiveLogOp::RenameKey { path, name } => {
            p.str16(path);
            p.str16(name);
            OP_RENAME_KEY
        }
        HiveLogOp::CopyKey { path, name } => {
            p.str16(path);
            p.str16(name);
            OP_COPY_KEY
        }
        HiveLogOp::DeleteSubtree { path } => {
            p.str16(path);
            OP_DELETE_SUBTREE
        }
        HiveLogOp::RestoreSubtree { path, image } => {
            p.str16(path);
            p.blob(image);
            OP_RESTORE_SUBTREE
        }
        HiveLogOp::SetKeyClass { path, class_name } => {
            p.str16(path);
            match class_name {
                Some(class_name) => {
                    p.u8(1);
                    p.str16(class_name);
                }
                None => p.u8(0),
            }
            OP_SET_KEY_CLASS
        }
        HiveLogOp::SetKeySecurityDescriptor { path, descriptor } => {
            p.str16(path);
            p.blob(descriptor);
            OP_SET_KEY_SECURITY_DESCRIPTOR
        }
        HiveLogOp::SetLastWriteTime { path, time } => {
            p.str16(path);
            p.u64(*time);
            OP_SET_LAST_WRITE_TIME
        }
    };
    let payload_crc = crc32c(&p.buf[LOG_HEADER_LEN..]);
    let header = &mut p.buf[..LOG_HEADER_LEN];
    header[..4].copy_from_slice(&LOG_MAGIC);
    header[4..6].copy_from_slice(&(LOG_HEADER_LEN as u16).to_le_bytes());
    header[6..8].copy_from_slice(&code.to_le_bytes());
    header[8..16].copy_from_slice(&stamp.sequence.to_le_bytes());
    header[16..20].copy_from_slice(&(payload_len as u32).to_le_bytes());
    header[20..24].copy_from_slice(&payload_crc.to_le_bytes());
    header[24..32].copy_from_slice(&stamp.time.to_le_bytes());
    let record_crc = crc32c(&header[..LOG_HEADER_LEN - 4]);
    header[LOG_HEADER_LEN - 4..].copy_from_slice(&record_crc.to_le_bytes());
    Ok(p.buf)
}

fn log_payload_len(op: &HiveLogOp<'_>) -> Result<usize, HiveEncodeError> {
    let class_len = |class: Option<&str>| -> Result<usize, HiveEncodeError> {
        checked_add(1, class.map(str16_record_len).transpose()?.unwrap_or(0))
    };
    match op {
        HiveLogOp::CreateChild {
            parent,
            name,
            class_name,
            descriptor,
            ..
        } => {
            let len = checked_add(str16_record_len(parent)?, str16_record_len(name)?)?;
            let len = checked_add(len, class_len(*class_name)?)?;
            checked_add(len, blob_record_len(descriptor.len())?)
        }
        HiveLogOp::CreateKey { path }
        | HiveLogOp::DeleteKey { path }
        | HiveLogOp::DeleteSubtree { path } => str16_record_len(path),
        HiveLogOp::DeleteValue { path, name }
        | HiveLogOp::RenameKey { path, name }
        | HiveLogOp::CopyKey { path, name } => {
            checked_add(str16_record_len(path)?, str16_record_len(name)?)
        }
        HiveLogOp::SetValue { path, name, data, .. } => {
            let len = checked_add(str16_record_len(path)?, str16_record_len(name)?)?;
            checked_add(checked_add(len, 4)?, blob_record_len(data.len())?)
        }
        HiveLogOp::SetKeyClass { path, class_name } => {
            checked_add(str16_record_len(path)?, class_len(*class_name)?)
        }
        HiveLogOp::SetKeySecurityDescriptor { path, descriptor } => {
            checked_add(str16_record_len(path)?, blob_record_len(descriptor.len())?)
        }
        HiveLogOp::RestoreSubtree { path, image } => {
            checked_add(str16_record_len(path)?, blob_record_len(image.len())?)
        }
        HiveLogOp::SetLastWriteTime { path, .. } => checked_add(str16_record_len(path)?, 8),
    }
}

/// Replay log bytes onto `hive`, applying records with sequence > `base` (spec §12.5). Stops
/// cleanly at a torn/invalid trailing record (spec §18.2). Returns the highest sequence applied.
pub fn replay_log(hive: &mut Hive, bytes: &[u8], base: u64) -> u64 {
    let mut r = Reader::new(bytes);
    let mut last = base;
    while let Ok(Some(record)) = next_verified_log_record(bytes, &mut r) {
        if record.sequence > last {
            if apply_log(hive, &record).is_err() {
                break;
            }
            hive.align_logged_sequence(record.sequence);
            last = record.sequence;
        }
    }
    last
}

struct VerifiedLogRecord<'a> {
    op: u16,
    sequence: u64,
    /// 0 in a record that does not carry its time.
    time: u64,
    payload: &'a [u8],
}

fn next_verified_log_record<'a>(
    bytes: &'a [u8],
    reader: &mut Reader<'a>,
) -> Result<Option<VerifiedLogRecord<'a>>, HiveLogReplayError> {
    if reader.remaining() < UNTIMED_LOG_HEADER_LEN {
        return Ok(None);
    }
    let start = bytes.len() - reader.remaining();
    let magic = reader.blob_fixed::<4>().ok_or(HiveLogReplayError::Truncated)?;
    if magic != LOG_MAGIC {
        return Err(HiveLogReplayError::BadMagic);
    }
    let header_len = usize::from(reader.u16().ok_or(HiveLogReplayError::Truncated)?);
    if header_len != LOG_HEADER_LEN && header_len != UNTIMED_LOG_HEADER_LEN {
        return Err(HiveLogReplayError::UnsupportedHeader);
    }
    let Some(header) = bytes.get(start..start + header_len) else {
        return Ok(None);
    };
    let op = reader.u16().ok_or(HiveLogReplayError::Truncated)?;
    let sequence = reader.u64().ok_or(HiveLogReplayError::Truncated)?;
    let payload_len = reader.u32().ok_or(HiveLogReplayError::Truncated)? as usize;
    let payload_crc = reader.u32().ok_or(HiveLogReplayError::Truncated)?;
    let time = if header_len == LOG_HEADER_LEN {
        reader.u64().ok_or(HiveLogReplayError::Truncated)?
    } else {
        0
    };
    let record_crc = reader.u32().ok_or(HiveLogReplayError::Truncated)?;
    if crc32c(&header[..header_len - 4]) != record_crc {
        return Err(HiveLogReplayError::BadChecksum);
    }
    let Some(payload) = reader.take_slice(payload_len) else {
        return Ok(None);
    };
    if crc32c(payload) != payload_crc {
        return Err(HiveLogReplayError::BadChecksum);
    }
    Ok(Some(VerifiedLogRecord { op, sequence, time, payload }))
}

fn try_replay_log_with_tail_policy(
    hive: &mut Hive,
    bytes: &[u8],
    base: u64,
    allow_torn_tail: bool,
) -> Result<u64, HiveLogReplayError> {
    let mut r = Reader::new(bytes);
    let mut last = base;
    while !r.is_empty() {
        let Some(record) = next_verified_log_record(bytes, &mut r)? else {
            if allow_torn_tail { break; }
            return Err(HiveLogReplayError::Truncated);
        };
        let VerifiedLogRecord { op, sequence, payload, .. } = record;
        if !allow_torn_tail {
            if sequence <= last {
                return Err(HiveLogReplayError::NonAdvancingSequence);
            }
            if last.checked_add(1) != Some(sequence) {
                return Err(HiveLogReplayError::SequenceGap);
            }
        }
        // Child application validates and owns all metadata before mutation. Avoid decoding it
        // twice, but still validate skipped records so strict replay rejects malformed history.
        if !is_create_child(op) || sequence <= last {
            validate_log_payload(op, payload)?;
        }
        if sequence > last {
            apply_log(hive, &record)?;
            hive.align_logged_sequence(sequence);
            last = sequence;
        }
    }
    Ok(last)
}

/// Replay a persisted journal, rejecting complete malformed records while accepting an incomplete
/// final record from a torn write. WAL payloads use [`try_replay_log_complete`] instead.
pub fn try_replay_log(hive: &mut Hive, bytes: &[u8], base: u64) -> Result<u64, HiveLogReplayError> {
    try_replay_log_with_tail_policy(hive, bytes, base, true)
}

/// Replay an acknowledged WAL payload. Every byte must belong to a complete semantic record,
/// and each sequence must be exactly one greater than the preceding sequence.
pub fn try_replay_log_complete(
    hive: &mut Hive,
    bytes: &[u8],
    base: u64,
) -> Result<u64, HiveLogReplayError> {
    if bytes.is_empty() {
        return Err(HiveLogReplayError::InvalidPayload);
    }
    try_replay_log_with_tail_policy(hive, bytes, base, false)
}

/// Validate one committed WAL payload before concatenating it with a snapshot journal. This
/// checks every record boundary, checksum, payload shape and contiguous sequence.
pub fn complete_log_sequence_span(bytes: &[u8]) -> Result<(u64, u64), HiveLogReplayError> {
    complete_log_sequence_span_inner(bytes, None)
}

/// Validate a committed payload against the final sequence of the previous WAL frame.
pub fn complete_log_sequence_span_from(
    bytes: &[u8],
    previous_sequence: u64,
) -> Result<(u64, u64), HiveLogReplayError> {
    complete_log_sequence_span_inner(bytes, Some(previous_sequence))
}

/// Admit the first typed WAL append after a primary image and its existing sidecar.
///
/// A primary checkpoint may have reached disk before the old sidecar was truncated. Complete
/// records already covered by that newer primary are harmless, as are complete duplicate records
/// left by the legacy writer. Every newly advancing record must bridge the primary sequence
/// exactly. A torn sidecar cannot become an interior tail once a durable WAL record follows it.
pub fn validate_first_hive_wal_append(
    primary_sequence: u64,
    sidecar: &[u8],
    candidate: &[u8],
) -> Result<u64, HiveLogReplayError> {
    let previous = complete_hive_log_end_sequence(primary_sequence, sidecar)?;
    complete_log_sequence_span_from(candidate, previous).map(|(_, last)| last)
}

/// Verify a complete sidecar against the primary image's sequence. Records already covered by
/// that image are harmless; every advancing record must be contiguous. Unlike boot replay, a
/// shutdown durability proof cannot silently discard a torn tail.
pub fn complete_hive_log_end_sequence(
    primary_sequence: u64,
    sidecar: &[u8],
) -> Result<u64, HiveLogReplayError> {
    let mut previous = primary_sequence;
    let mut reader = Reader::new(sidecar);
    while !reader.is_empty() {
        let Some(record) = next_verified_log_record(sidecar, &mut reader)? else {
            return Err(HiveLogReplayError::Truncated);
        };
        validate_log_payload(record.op, record.payload)?;
        if record.sequence > previous {
            if previous.checked_add(1) != Some(record.sequence) {
                return Err(HiveLogReplayError::SequenceGap);
            }
            previous = record.sequence;
        }
    }
    Ok(previous)
}

fn complete_log_sequence_span_inner(
    bytes: &[u8],
    previous_sequence: Option<u64>,
) -> Result<(u64, u64), HiveLogReplayError> {
    let mut reader = Reader::new(bytes);
    let mut first = None;
    let mut last = previous_sequence;
    while !reader.is_empty() {
        let Some(record) = next_verified_log_record(bytes, &mut reader)? else {
            return Err(HiveLogReplayError::Truncated);
        };
        validate_log_payload(record.op, record.payload)?;
        if let Some(previous) = last {
            if record.sequence <= previous {
                return Err(HiveLogReplayError::NonAdvancingSequence);
            }
            if previous.checked_add(1) != Some(record.sequence) {
                return Err(HiveLogReplayError::SequenceGap);
            }
        }
        first.get_or_insert(record.sequence);
        last = Some(record.sequence);
    }
    match (first, last) {
        (Some(first), Some(last)) => Ok((first, last)),
        _ => Err(HiveLogReplayError::InvalidPayload),
    }
}

fn validate_log_payload(op: u16, payload: &[u8]) -> Result<(), HiveLogReplayError> {
    if is_create_child(op) {
        return created_child_log::decode(payload).map(|_| ());
    }
    let mut r = Reader::new(payload);
    match op {
        OP_CREATE_KEY | OP_DELETE_KEY => {
            r.str16().ok_or(HiveLogReplayError::InvalidPayload)?;
        }
        OP_SET_VALUE => {
            r.str16().ok_or(HiveLogReplayError::InvalidPayload)?;
            r.str16().ok_or(HiveLogReplayError::InvalidPayload)?;
            let value_type = r.u32().ok_or(HiveLogReplayError::InvalidPayload)?;
            RegistryValueType::from_u32(value_type)
                .ok_or(HiveLogReplayError::UnsupportedValueType(value_type))?;
            r.blob().ok_or(HiveLogReplayError::InvalidPayload)?;
        }
        OP_DELETE_VALUE => {
            r.str16().ok_or(HiveLogReplayError::InvalidPayload)?;
            r.str16().ok_or(HiveLogReplayError::InvalidPayload)?;
        }
        OP_DELETE_SUBTREE => {
            r.str16().ok_or(HiveLogReplayError::InvalidPayload)?;
        }
        OP_RESTORE_SUBTREE => {
            r.str16().ok_or(HiveLogReplayError::InvalidPayload)?;
            let image = r.blob().ok_or(HiveLogReplayError::InvalidPayload)?;
            if image_len_if_valid(&image) != Ok(image.len()) {
                return Err(HiveLogReplayError::InvalidPayload);
            }
        }
        OP_RENAME_KEY | OP_COPY_KEY => {
            r.str16().ok_or(HiveLogReplayError::InvalidPayload)?;
            let name = r.str16().ok_or(HiveLogReplayError::InvalidPayload)?;
            if !crate::valid_key_name(&name) {
                return Err(HiveLogReplayError::InvalidPayload);
            }
        }
        OP_SET_KEY_CLASS => {
            r.str16().ok_or(HiveLogReplayError::InvalidPayload)?;
            match r.u8().ok_or(HiveLogReplayError::InvalidPayload)? {
                0 => {}
                1 => {
                    r.str16().ok_or(HiveLogReplayError::InvalidPayload)?;
                }
                _ => return Err(HiveLogReplayError::InvalidPayload),
            }
        }
        OP_SET_KEY_SECURITY_DESCRIPTOR => {
            r.str16().ok_or(HiveLogReplayError::InvalidPayload)?;
            r.blob().ok_or(HiveLogReplayError::InvalidPayload)?;
        }
        OP_SET_LAST_WRITE_TIME => {
            r.str16().ok_or(HiveLogReplayError::InvalidPayload)?;
            r.u64().ok_or(HiveLogReplayError::InvalidPayload)?;
        }
        _ => return Err(HiveLogReplayError::UnsupportedOperation(op)),
    }
    if !r.is_empty() {
        return Err(HiveLogReplayError::InvalidPayload);
    }
    Ok(())
}

/// Apply one record to `hive`, stamped with the time the record carries.
fn apply_log(hive: &mut Hive, record: &VerifiedLogRecord<'_>) -> Result<(), HiveLogReplayError> {
    let live_time = core::mem::replace(&mut hive.write_time, record.time);
    let applied = apply_log_operation(hive, record.op, record.payload);
    hive.write_time = live_time;
    applied
}

fn apply_log_operation(
    hive: &mut Hive,
    op: u16,
    payload: &[u8],
) -> Result<(), HiveLogReplayError> {
    if is_create_child(op) {
        return created_child_log::apply(hive, payload, created_child_kind(op));
    }
    let mut r = Reader::new(payload);
    match op {
        OP_CREATE_KEY => {
            if let Some(path) = r.str16() {
                hive.create_key(&path);
            }
        }
        OP_SET_VALUE => {
            if let (Some(path), Some(name), Some(ty), Some(data)) =
                (r.str16(), r.str16(), r.u32(), r.blob())
            {
                let key = hive.create_key(&path);
                if let Some(value_type) = RegistryValueType::from_u32(ty) {
                    hive.set_value(key, &name, value_type, data);
                }
            }
        }
        OP_DELETE_VALUE => {
            if let (Some(path), Some(name)) = (r.str16(), r.str16()) {
                if let Some(key) = hive.open_key(&path) {
                    hive.delete_value(key, &name);
                }
            }
        }
        OP_DELETE_KEY => {
            if let Some(path) = r.str16() {
                if let Some(key) = hive.open_key(&path) {
                    let _ = hive.delete_key(key);
                }
            }
        }
        OP_RENAME_KEY => {
            // Later records use the new path, so a rename that cannot apply ends the replay.
            let (Some(path), Some(name)) = (r.str16(), r.str16()) else {
                return Err(HiveLogReplayError::InvalidPayload);
            };
            let key = hive.open_key(&path).ok_or(HiveLogReplayError::InvalidPayload)?;
            hive.rename_key(key, &name).map_err(|_| HiveLogReplayError::InvalidPayload)?;
        }
        OP_COPY_KEY => {
            let (Some(path), Some(name)) = (r.str16(), r.str16()) else {
                return Err(HiveLogReplayError::InvalidPayload);
            };
            let key = hive.open_key(&path).ok_or(HiveLogReplayError::InvalidPayload)?;
            hive.copy_key(key, &name).map_err(|_| HiveLogReplayError::InvalidPayload)?;
        }
        OP_DELETE_SUBTREE => {
            let path = r.str16().ok_or(HiveLogReplayError::InvalidPayload)?;
            let key = hive.open_key(&path).ok_or(HiveLogReplayError::InvalidPayload)?;
            hive.delete_subtree(key).map_err(|_| HiveLogReplayError::InvalidPayload)?;
        }
        OP_RESTORE_SUBTREE => {
            let (Some(path), Some(image)) = (r.str16(), r.blob()) else {
                return Err(HiveLogReplayError::InvalidPayload);
            };
            let key = hive.open_key(&path).ok_or(HiveLogReplayError::InvalidPayload)?;
            let source = decode_image(&image).map_err(|_| HiveLogReplayError::InvalidPayload)?;
            hive.replace_subtree(key, &source).map_err(|_| HiveLogReplayError::InvalidPayload)?;
        }
        OP_SET_KEY_CLASS => {
            if let (Some(path), Some(has_class)) = (r.str16(), r.u8()) {
                let class_name = if has_class != 0 { r.str16() } else { None };
                if let Some(key) = hive.open_key(&path) {
                    hive.set_key_class(key, class_name.as_deref());
                }
            }
        }
        OP_SET_KEY_SECURITY_DESCRIPTOR => {
            if let (Some(path), Some(descriptor)) = (r.str16(), r.blob()) {
                if let Some(key) = hive.open_key(&path) {
                    hive.set_key_security_descriptor(key, &descriptor);
                }
            }
        }
        OP_SET_LAST_WRITE_TIME => {
            if let (Some(path), Some(time)) = (r.str16(), r.u64()) {
                if let Some(key) = hive.open_key(&path) {
                    hive.set_last_write_time(key, time);
                }
            }
        }
        _ => {}
    }
    Ok(())
}

// Reconstruction helpers used only by the decoder (kept here to touch pub(crate) internals).
impl Hive {
    fn empty(kind: HiveKind, root: CellId, generation: u64, sequence: u64) -> Hive {
        Hive {
            pending_value_journal: None,
            cells: nt_page_storage::PageSequence::new(),
            value_blobs: Vec::new(),
            root,
            next_id: 1,
            kind,
            generation,
            sequence,
            clean_sequence: sequence,
            write_time: 0,
        }
    }
    fn insert_key(&mut self, k: KeyCell) {
        let idx = k.id.0 as usize;
        if idx >= self.cells.len() {
            self.cells.resize_with(idx + 1, || None);
        }
        self.next_id = self.next_id.max(k.id.0 + 1);
        self.cells[idx] = Some(Cell::Key(k));
    }
    fn insert_value(&mut self, v: ValueCell) {
        let idx = v.id.0 as usize;
        let parent = v.parent_key;
        if idx >= self.cells.len() {
            self.cells.resize_with(idx + 1, || None);
        }
        self.next_id = self.next_id.max(v.id.0 + 1);
        self.cells[idx] = Some(Cell::Value(v));
        if let Some(Cell::Key(k)) = self
            .cells
            .get_mut(parent.0 as usize)
            .and_then(|c| c.as_mut())
        {
            k.values.push(CellId(idx as u64));
        }
    }
    /// Rebuild every key's subkey list from the parent links (spec §11.4).
    fn relink_subkeys(&mut self) {
        let links: Vec<(CellId, CellId)> = self
            .cells
            .iter()
            .filter_map(|c| match c {
                Some(Cell::Key(k)) => k.parent.map(|p| (p, k.id)),
                _ => None,
            })
            .collect();
        for (parent, id) in links {
            if let Some(Cell::Key(k)) = self
                .cells
                .get_mut(parent.0 as usize)
                .and_then(|c| c.as_mut())
            {
                k.subkeys.push(id);
            }
        }
    }
}
