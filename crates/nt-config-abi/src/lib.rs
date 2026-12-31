//! Fixed-layout SURT wire ABI for the NT Configuration Manager (registry) service.
//!
//! Every wire struct is `#[repr(C)]`, fixed-width, with UTF-16LE key/value names
//! appended after the fixed header at the given offsets — no raw pointers. Shared by
//! `nt-config-server` (decode/dispatch) + `nt-config-client` (encode). It carries path-addressed
//! operations, semantic devnode queries, and opaque leases for native handles into the mounted
//! SYSTEM hive.

#![no_std]

pub mod key_value_copy;
pub mod key_value_information;
pub mod license_policy;
pub mod multiple_values;
pub mod mutation_begin;

/// The Configuration Manager's SURT opcode range.
pub const CM_OPCODE_MIN: u16 = 0x2100;
pub const CM_OPCODE_MAX: u16 = 0x21ff;
pub const CM_ABI_VERSION: u16 = 4;
pub const CM_MAX_INSTANCE_UNITS: usize = 512;
/// Maximum property payload carried by one SURT completion frame.
pub const CM_DEVICE_PROPERTY_CHUNK_BYTES: usize = 4096;
/// Maximum service-name units accepted by one semantic driver-binding request.
pub const CM_MAX_SERVICE_UNITS: usize = 512;
/// Maximum payload carried by one driver-binding completion frame.
pub const CM_DRIVER_SERVICE_CHUNK_BYTES: usize = 4096;
pub const CM_DRIVER_SERVICE_SNAPSHOT_MAGIC: u32 = 0x4453_4D43; // `CMSD`
pub const CM_DRIVER_SERVICE_SNAPSHOT_VERSION: u16 = 2;
pub const CM_DRIVER_SERVICE_SNAPSHOT_HEADER_BYTES: usize = 16;
/// Maximum payload carried by one SYSTEM-hive import request frame.
pub const CM_HIVE_IMPORT_CHUNK_BYTES: usize = 4064;
/// Maximum journal payload carried by one mounted-hive mutation request frame.
pub const CM_HIVE_MUTATION_CHUNK_BYTES: usize =
    4096 - core::mem::size_of::<CmHiveMutationRequest>();
/// Maximum SYSTEM checkpoint bytes returned in one SURT completion frame.
pub const CM_HIVE_CHECKPOINT_CHUNK_BYTES: usize = 4096;
pub const CM_HIVE_CHECKPOINT_MAGIC: u32 = 0x4843_4D43; // `CMCH`
pub const CM_HIVE_CHECKPOINT_VERSION: u16 = 1;
pub const CM_HIVE_CHECKPOINT_HEADER_BYTES: usize = 40;
pub const CM_HIVE_MUTATION_RECORD_HEADER_BYTES: usize = 24;
pub const CM_MAX_HIVE_VALUE_NAME_UNITS: usize = 512;
/// Maximum payload carried by one mounted-hive key snapshot completion frame.
pub const CM_HIVE_KEY_CHUNK_BYTES: usize = 4096;
pub const CM_HIVE_KEY_SNAPSHOT_MAGIC: u32 = 0x4B48_4D43; // `CMHK`
pub const CM_HIVE_KEY_SNAPSHOT_VERSION: u16 = 1;
pub const CM_HIVE_KEY_SNAPSHOT_HEADER_BYTES: usize = 24;
pub const CM_HIVE_KEY_RECORD_MAGIC: u32 = 0x524B_4D43; // `CMKR`
pub const CM_HIVE_KEY_RECORD_VERSION: u16 = 3;
pub const CM_HIVE_KEY_RECORD_HEADER_BYTES: usize = 24;
pub const CM_HIVE_EXPORT_MAGIC: u32 = 0x5845_4D43; // `CMEX`
pub const CM_HIVE_EXPORT_VERSION: u16 = 1;
pub const CM_HIVE_EXPORT_HEADER_BYTES: usize = 24;
pub const CM_MAX_HIVE_PATH_UNITS: usize = 512;
pub const CM_HIVE_KEY_OPEN_REPLY_HEADER_BYTES: usize = 64;
pub const CM_HIVE_KEY_OPEN_REPLY_MAX_BYTES: usize =
    CM_HIVE_KEY_OPEN_REPLY_HEADER_BYTES + CM_MAX_HIVE_PATH_UNITS * 4;
/// Maximum payload carried by one immutable driver launch-plan completion frame.
pub const CM_LAUNCH_PLAN_CHUNK_BYTES: usize = 4096;
pub const CM_LAUNCH_PLAN_SNAPSHOT_MAGIC: u32 = 0x504C_4D43; // `CMLP`
pub const CM_LAUNCH_PLAN_SNAPSHOT_VERSION: u16 = 1;
pub const CM_LAUNCH_PLAN_SNAPSHOT_HEADER_BYTES: usize = 24;
pub const CM_WIN32_SERVICE_PLAN_SNAPSHOT_MAGIC: u32 = 0x5053_4D43; // `CMSP`
pub const CM_WIN32_SERVICE_PLAN_SNAPSHOT_VERSION: u16 = 1;
pub const CM_WIN32_SERVICE_PLAN_SNAPSHOT_HEADER_BYTES: usize = 24;
pub const CM_PNP_QUERY_SNAPSHOT_MAGIC: u32 = 0x5150_4D43; // `CMPQ`
pub const CM_PNP_QUERY_SNAPSHOT_VERSION: u16 = 1;
pub const CM_PNP_QUERY_SNAPSHOT_HEADER_BYTES: usize = 24;
pub const CM_MAX_PNP_AUX_BYTES: usize = 16;
/// Maximum payload carried by one device-action completion frame.
pub const CM_DEVICE_ACTION_CHUNK_BYTES: usize = 4096;
pub const CM_DEVICE_ACTION_SNAPSHOT_MAGIC: u32 = 0x4144_4D43; // `CMDA`
pub const CM_DEVICE_ACTION_SNAPSHOT_VERSION: u16 = 1;
pub const CM_DEVICE_ACTION_SNAPSHOT_HEADER_BYTES: usize = 32;
/// Maximum raw registry bytes carried by one request-frame upload append.
pub const CM_RAW_VALUE_CHUNK_BYTES: usize = 3072;
pub const CM_OPTIONAL_STRING_ABSENT: u32 = u32::MAX;
pub const CM_OPTIONAL_BLOB_ABSENT: u32 = u32::MAX;
pub const CM_OPTIONAL_U32_ABSENT: u32 = u32::MAX;

pub mod opcode {
    pub const CM_OP_PING: u16 = 0x2100;
    /// Create (or get) a key by full path. Reply `detail0` = key id.
    pub const CM_OP_CREATE_KEY: u16 = 0x2110;
    /// Open an existing key by full path. `status` = SUCCESS if found, else not-found.
    pub const CM_OP_OPEN_KEY: u16 = 0x2111;
    pub const CM_OP_QUERY_KEY_SECURITY: u16 = 0x2112;
    pub const CM_OP_RUNTIME_KEY: u16 = 0x2115;
    pub const CM_OP_RUNTIME_KEY_SNAPSHOT: u16 = 0x2116;
    pub const CM_OP_SET_KEY_SECURITY: u16 = 0x2113;
    pub const CM_OP_CREATE_SECURED_KEY: u16 = 0x2114;
    /// Set a DWORD value on a key (created if absent).
    pub const CM_OP_SET_DWORD: u16 = 0x2120;
    /// Query a DWORD value. Reply `detail0` = value; not-found status if absent.
    pub const CM_OP_QUERY_DWORD: u16 = 0x2121;
    /// Set a typed raw value on a key (created if absent).
    pub const CM_OP_SET_VALUE: u16 = 0x2122;
    /// Query a typed raw value. Reply `detail0` = REG_* type, `information` = data bytes.
    pub const CM_OP_QUERY_VALUE: u16 = 0x2123;
    /// Upload and atomically publish a typed raw value larger than one request frame.
    pub const CM_OP_SET_VALUE_TRANSFER: u16 = 0x2124;
    /// Query a typed raw value through an immutable, tokenized snapshot.
    pub const CM_OP_QUERY_VALUE_TRANSFER: u16 = 0x2125;
    pub const CM_OP_DELETE_VALUE: u16 = 0x2126;
    /// Enumerate an existing key's immediate subkey name by index. Reply `information` = name bytes.
    pub const CM_OP_ENUMERATE_KEY: u16 = 0x2130;
    /// Query one legacy device property by stable devnode instance path.
    pub const CM_OP_QUERY_DEVICE_PROPERTY: u16 = 0x2140;
    /// Publish one typed DEVPROPKEY value for an existing devnode instance.
    pub const CM_OP_SET_DEVICE_DEVPROP: u16 = 0x2142;
    /// Resolve one live driver service and all registry-bound devnodes.
    pub const CM_OP_QUERY_DRIVER_SERVICE: u16 = 0x2141;
    /// Atomically import and publish one mounted `nt-hive-core` SYSTEM image.
    pub const CM_OP_IMPORT_HIVE: u16 = 0x2150;
    /// Return one immutable, complete mounted-hive key snapshot.
    pub const CM_OP_QUERY_HIVE_KEY: u16 = 0x2151;
    /// Return one immutable, generation-bound ordered driver launch plan.
    pub const CM_OP_QUERY_LAUNCH_PLAN: u16 = 0x2152;
    /// Return one immutable, generation-bound ordered Win32 service launch plan.
    pub const CM_OP_QUERY_WIN32_SERVICE_PLAN: u16 = 0x2153;
    /// Return one immutable, generation-bound semantic PnP query snapshot.
    pub const CM_OP_QUERY_PNP: u16 = 0x2154;
    /// Apply one generation-checked atomic mutation journal to the mounted SYSTEM hive.
    pub const CM_OP_MUTATE_SYSTEM_HIVE: u16 = 0x2156;
    /// Resolve a mounted SYSTEM path without acquiring a key lease.
    pub const CM_OP_RESOLVE_SYSTEM_HIVE_PATH: u16 = 0x2157;
    /// Return an immutable snapshot of a key addressed by an owned SYSTEM key lease.
    pub const CM_OP_QUERY_LEASED_HIVE_KEY: u16 = 0x2158;
    /// Return one bounded immutable key/value record addressed by an owned SYSTEM key lease.
    pub const CM_OP_QUERY_LEASED_HIVE_RECORD: u16 = 0x2159;
    /// Export and acknowledge one generation-stamped SYSTEM checkpoint image.
    pub const CM_OP_CHECKPOINT_SYSTEM_HIVE: u16 = 0x215a;
    /// Export an immutable standalone hive image from an exact leased SYSTEM key.
    pub const CM_OP_EXPORT_LEASED_HIVE: u16 = 0x215b;
    /// Peek, stream, and exactly acknowledge the next live PnP device action.
    pub const CM_OP_DEVICE_ACTION: u16 = 0x215c;
    /// Release an exact SYSTEM key lease through a retained receipt, then acknowledge its receipt.
    pub const CM_OP_SYSTEM_HIVE_KEY_CLOSE: u16 = 0x215d;
    /// Query retained-OPEN authority, acquire/replay one exact open attempt, or acknowledge it.
    pub const CM_OP_SYSTEM_HIVE_KEY_OPEN: u16 = 0x215e;
    /// Retained mutation publication/prepared cleanup and explicit acknowledgement.
    pub const CM_OP_SYSTEM_HIVE_MUTATION_COMMIT: u16 = 0x215f;
    /// Register a requester bank, capture/replay a retained snapshot, read it, or acknowledge it.
    pub const CM_OP_RETAINED_SNAPSHOT: u16 = 0x2160;
    /// Register requester slots, acquire/replay a SYSTEM mutation upload, or acknowledge handoff.
    pub const CM_OP_SYSTEM_HIVE_MUTATION_BEGIN: u16 = 0x2161;
    /// Observe or revalidate the exact mounted SYSTEM incarnation at a semantic generation.
    pub const CM_OP_QUERY_SYSTEM_HIVE_MOUNT: u16 = 0x2162;
    /// Observe the HLR1 sequence at an exact mounted SYSTEM identity and generation.
    pub const CM_OP_QUERY_SYSTEM_HIVE_SEQUENCE: u16 = 0x2163;
}

pub mod hive_key_open_operation {
    pub const QUERY: u16 = 1;
    pub const BEGIN: u16 = 2;
    pub const ACKNOWLEDGE: u16 = 3;
}

/// [`CmHiveKeyOpenRequest::flags`], valid only on BEGIN.
pub mod hive_key_open_flags {
    /// OBJ_OPENLINK: a symbolic link key as the final component is opened itself, not followed.
    pub const OPEN_LINK: u32 = 1;
}

/// OUTCOME status for a path that crossed a symbolic link key: no lease is acquired and the path
/// payload is the absolute name to open instead (the link target plus the remaining components).
pub const CM_STATUS_REPARSE: i32 = 0x0000_0104;

pub mod hive_key_open_disposition {
    pub const AUTHORITY: u16 = 1;
    pub const OUTCOME: u16 = 2;
    pub const ACKNOWLEDGED: u16 = 3;
    pub const ALREADY_ACKNOWLEDGED: u16 = 4;
}

pub mod hive_key_close_operation {
    pub const PREPARE: u16 = 1;
    pub const ACKNOWLEDGE: u16 = 2;
}

pub mod hive_key_close_disposition {
    pub const RETAINED: u16 = 1;
    pub const ACKNOWLEDGED: u16 = 2;
    pub const ALREADY_ACKNOWLEDGED: u16 = 3;
}

pub mod raw_value_transfer {
    pub const BEGIN_ID: u16 = 5;
    pub const BEGIN: u16 = 1;
    pub const APPEND: u16 = 2;
    pub const COMMIT: u16 = 3;
    pub const ABORT: u16 = 4;
}

/// Operation carried by [`CmRawValueQueryRequest::operation`].
pub mod raw_value_query_transfer {
    pub const BEGIN: u16 = 1;
    pub const PULL: u16 = 2;
    pub const ABORT: u16 = 3;
}

/// Operation carried by [`CmDevicePropertyRequest::operation`]. Property values are immutable for
/// the lifetime of one begin/pull sequence; abort releases an incomplete snapshot.
pub mod device_property_transfer {
    pub const BEGIN: u16 = 1;
    pub const PULL: u16 = 2;
    pub const ABORT: u16 = 3;
}

/// Operation carried by [`CmDriverServiceRequest::operation`].
pub mod driver_service_transfer {
    pub const BEGIN: u16 = 1;
    pub const PULL: u16 = 2;
    pub const ABORT: u16 = 3;
}

/// Operation carried by [`CmHiveImportRequest::operation`].
pub mod hive_import_transfer {
    pub const BEGIN: u16 = 1;
    pub const PUSH: u16 = 2;
    pub const COMMIT: u16 = 3;
    pub const ABORT: u16 = 4;
}

/// Operation carried by [`CmHiveKeyRequest::operation`].
pub mod hive_key_transfer {
    pub const BEGIN: u16 = 1;
    pub const PULL: u16 = 2;
    pub const ABORT: u16 = 3;
}

/// Record selector carried by [`CmLeasedHiveRecordRequest::record_kind`].
pub mod leased_hive_record_kind {
    pub const KEY_INFORMATION: u16 = 1;
    pub const VALUE_BY_NAME: u16 = 2;
    pub const SUBKEY_BY_INDEX: u16 = 3;
    pub const VALUE_BY_INDEX: u16 = 4;
}

/// Operation carried by [`CmHiveMutationRequest::operation`].
pub mod hive_mutation_transfer {
    pub const BEGIN: u16 = 1;
    pub const APPEND: u16 = 2;
    /// Validate the complete semantic journal and retain its CM-owned replay records.
    pub const PREPARE: u16 = 3;
    /// Pull one chunk of the prepared replay records into the completion frame.
    pub const PULL: u16 = 4;
    /// Publish the prepared mutation after its replay records are durable.
    pub const COMMIT: u16 = 5;
    pub const ABORT: u16 = 6;
    /// Read-only exact prepared-owner validation before admitting storage effects.
    pub const VALIDATE_PREPARED: u16 = 7;

    /// Preserve the prepared journal length in the low word of `CmReply::detail0` while carrying
    /// the exact prospective SYSTEM checkpoint image length in the high word of every PULL reply.
    /// A checkpoint image is limited to `u32` by `CmHiveCheckpointHeader::image_len_bytes`.
    pub const fn pack_pull_detail(journal_len: u32, checkpoint_image_len: u32) -> Option<u64> {
        if journal_len == 0 || checkpoint_image_len == 0 {
            None
        } else {
            Some(((checkpoint_image_len as u64) << 32) | journal_len as u64)
        }
    }

    pub const fn unpack_pull_detail(detail: u64) -> Option<(u32, u32)> {
        let journal_len = detail as u32;
        let checkpoint_image_len = (detail >> 32) as u32;
        if journal_len == 0 || checkpoint_image_len == 0 {
            None
        } else {
            Some((journal_len, checkpoint_image_len))
        }
    }
}

/// Operation carried by [`CmHiveCheckpointRequest::operation`].
pub mod hive_checkpoint_transfer {
    pub const BEGIN: u16 = 1;
    pub const PULL: u16 = 2;
    /// Acknowledge that the complete image atomically replaced its durable primary and log.
    pub const ACK: u16 = 3;
    pub const ABORT: u16 = 4;
    /// The volume owner verified a restored SYSTEM WAL suffix and needs its exact composed CM
    /// image folded into both snapshot slots, even if CM has no new dirty sequence this boot.
    pub const BEGIN_RESTORED_WAL_FOLD: u16 = 5;
}

/// Operation encoded in one [`CmHiveMutationRecord`].
pub mod hive_mutation_kind {
    pub const CREATE_KEY: u16 = 1;
    pub const SET_VALUE: u16 = 2;
    pub const DELETE_VALUE: u16 = 3;
    pub const DELETE_KEY: u16 = 4;
    pub const SET_KEY_CLASS: u16 = 5;
    pub const SET_KEY_SECURITY: u16 = 6;
    /// Explicit bus/PnP publication intent. `path` carries the device instance and `value_type`
    /// carries one [`device_action_kind`] value; it does not directly mutate registry cells.
    pub const PUBLISH_DEVICE_ACTION: u16 = 7;
    /// Exact-parent child creation: path=parent, name=child, value_type=0. Data uses
    /// hive_create_child_metadata; valid flags are CLASS_PRESENT, VOLATILE and SYMBOLIC_LINK.
    pub const CREATE_CHILD: u16 = 8;
    /// Exact leased parent, empty path. Data begins with a nonzero u64 lease token,
    /// followed by the same metadata as CREATE_CHILD. Tokens never enter the disk journal.
    pub const CREATE_CHILD_LEASED: u16 = 9;
    /// Give the key at `path` the new last component `name`; no data.
    pub const RENAME_KEY: u16 = 10;
    /// The system time of the records that follow: no path or name, data is a nonzero u64.
    pub const WRITE_TIME: u16 = 11;
    /// Give the key at `path` the explicit last-write time in data, a u64.
    pub const SET_LAST_WRITE_TIME: u16 = 12;
    /// Copy the key at `path` and everything durable below it to its new sibling `name`; no data.
    pub const COPY_KEY: u16 = 13;
    /// Delete the key at `path` and everything below it; no name, no data.
    pub const DELETE_SUBTREE: u16 = 14;
    /// Replace the content of the key at `path` by the root of the hive image in data; no name.
    /// The only valid flag is FORCE.
    pub const RESTORE_SUBTREE: u16 = 15;
}

pub mod hive_create_child_metadata;

pub mod hive_mutation_flags {
    /// Distinguishes an explicitly present empty class from clearing the class metadata.
    pub const CLASS_PRESENT: u16 = 1 << 0;
    /// Create a memory-only child in the mounted hive. This is valid only for CREATE_CHILD and
    /// CREATE_CHILD_LEASED; the server owns durable filtering and sequence advancement.
    pub const VOLATILE: u16 = 1 << 1;
    /// Create the child as a symbolic link key (REG_OPTION_CREATE_LINK); a durable one is
    /// journaled with its kind.
    pub const SYMBOLIC_LINK: u16 = 1 << 2;
    /// Restore a key even though keys below it are open; those then name deleted keys.
    pub const FORCE: u16 = 1 << 3;
}

/// Operation carried by [`CmLaunchPlanRequest::operation`].
pub mod launch_plan_transfer {
    pub const BEGIN: u16 = 1;
    pub const PULL: u16 = 2;
    pub const ABORT: u16 = 3;
}

/// Ordered driver plan selected from the live SYSTEM generation.
pub mod launch_plan_kind {
    pub const BOOT_SYSTEM_DRIVERS: u16 = 1;
    pub const DEMAND_DRIVERS: u16 = 2;
}

/// Ordered Win32 service process plan selected from the live SYSTEM generation.
pub mod win32_service_plan_kind {
    pub const AUTO_START: u16 = 1;
    pub const DEMAND_START: u16 = 2;
}

pub mod win32_service_process_kind {
    pub const OWN: u16 = 1;
    pub const SHARED: u16 = 2;
}

pub mod pnp_query_transfer {
    pub const BEGIN: u16 = 1;
    pub const PULL: u16 = 2;
    pub const ABORT: u16 = 3;
}

pub mod pnp_query_kind {
    pub const DEVICE_EXISTS: u16 = 1;
    pub const ENUMERATE_DEVNODE: u16 = 2;
    pub const INTERFACE_LINKS: u16 = 3;
    /// `INTERFACE_LINKS` selector: include registered interfaces that are currently disabled.
    pub const INTERFACE_LINKS_INCLUDE_NONACTIVE: u32 = 1;
    pub const DYNAMIC_PROPERTY: u16 = 4;
    pub const RELATED_DEVICE: u16 = 5;
    pub const DEVICE_DEPTH: u16 = 6;
    pub const BUS_RELATIONS: u16 = 7;
    pub const CRITICAL_DEVICE_BINDING: u16 = 8;
}

/// Operation carried by [`CmDeviceActionRequest::operation`].
pub mod device_action_transfer {
    pub const BEGIN: u16 = 1;
    pub const PULL: u16 = 2;
    pub const ABORT: u16 = 3;
    pub const ACK: u16 = 4;
}

pub mod device_action_kind {
    pub const ARRIVAL: u16 = 1;
    pub const CHANGE: u16 = 2;
    pub const REMOVAL: u16 = 3;
    /// Input-only bus presence intent; never appears in a delivered event.
    pub const ENSURE_PRESENT: u16 = 4;
}

pub mod device_action_service {
    pub const ABSENT: u16 = 0;
    pub const PRESENT: u16 = 1;
}

/// Mount identifiers carried by mounted-hive operations.
pub mod hive_mount {
    pub const SYSTEM: u16 = 1;
}

/// Values encoded in the driver-binding snapshot header's `class` field.
pub mod driver_service_class {
    pub const DEVICE: u16 = 1;
    pub const FILE_SYSTEM: u16 = 2;
}

/// The reply every Configuration Manager op returns (field-for-field over `SurtCqe`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmReply {
    pub status: i32,
    pub information: u32,
    pub detail0: u64,
    pub detail1: u64,
}

pub mod key_flags {
    /// Create the leaf as a volatile key. Ignored when opening an existing key.
    pub const VOLATILE: u16 = 0x0001;
    /// CM_OP_OPEN_KEY: OBJ_OPENLINK, a final symbolic link key is opened itself.
    pub const OPEN_LINK: u16 = 0x0002;
    /// CM_OP_CREATE_SECURED_KEY: REG_OPTION_CREATE_LINK. An existing key is a collision.
    pub const SYMBOLIC_LINK: u16 = 0x0004;
}

/// `runtime_key_op::OPEN_RELATIVE` carries these in `CmRuntimeKeyRequest::index`.
pub mod runtime_open_flags {
    pub const OPEN_LINK: u32 = 1;
}

/// `create_key` / `open_key`: a single key path (UTF-16LE) at `[path_offset..]`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct CmKeyRequest {
    pub abi_size: u16,
    pub flags: u16,
    pub path_offset: u32,
    pub path_len_bytes: u32,
}

/// Bounded runtime-key descriptor operations. Security bytes are complete self-relative SDs;
/// authorization and assignment belong to the executive, never the CM transport service.
pub const CM_KEY_SECURITY_FRAME_BYTES: usize = 4096;
pub const CM_RUNTIME_FRAME_BYTES: usize = 4096;
pub mod runtime_key_op {
    pub const SECURITY: u16 = 1;
    pub const SET_SECURITY: u16 = 2;
    pub const VALUE: u16 = 3;
    pub const SET_VALUE: u16 = 4;
    pub const DELETE_VALUE: u16 = 5;
    pub const ENUM_VALUE: u16 = 6;
    pub const ENUM_KEY: u16 = 7;
    pub const INFO: u16 = 8;
    pub const CLASS: u16 = 9;
    /// Open `name` beneath `key`. A crossed symbolic link answers CM_STATUS_REPARSE with the
    /// absolute target (UTF-16LE) as the payload; `index` holds `runtime_open_flags`.
    pub const OPEN_RELATIVE: u16 = 10;
}
/// Payload is exactly `name_len` UTF-16 bytes followed by `data_len` bytes.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct CmRuntimeKeyRequest {
    pub abi_size: u16,
    pub operation: u16,
    pub index: u32,
    pub key: u64,
    pub name_len: u32,
    pub data_len: u32,
    pub value_type: u32,
    pub reserved: u32,
}
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct CmRuntimeKeyInfo {
    pub subkeys: u32,
    pub max_subkey_name: u32,
    pub values: u32,
    pub max_value_name: u32,
    pub max_value_data: u32,
    pub generation: u32,
    pub max_subkey_class: u32,
}
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct CmKeySecurityRequest {
    pub abi_size: u16,
    pub flags: u16,
    pub path_offset: u32,
    pub path_len_bytes: u32,
    pub descriptor_offset: u32,
    pub descriptor_len: u32,
    pub reserved: u32,
    pub class_len: u32,
    pub class_reserved: u32,
    pub expected_parent: u64,
    pub expected_parent_generation: u64,
}

/// `enumerate_key`: a key path plus zero-based subkey index. The returned payload is the selected
/// subkey name as UTF-16LE bytes without a terminating NUL.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct CmEnumerateKeyRequest {
    pub abi_size: u16,
    pub _pad: u16,
    pub index: u32,
    pub path_offset: u32,
    pub path_len_bytes: u32,
}

/// `set_dword` / `query_dword`: a key path + a value name (both UTF-16LE), and the
/// DWORD (used by set; ignored by query).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct CmValueRequest {
    pub abi_size: u16,
    pub _pad: u16,
    pub dword: u32,
    pub key_offset: u32,
    pub key_len_bytes: u32,
    pub name_offset: u32,
    pub name_len_bytes: u32,
}

/// `set_value` / `query_value`: a key path + value name, plus optional raw value bytes. `value_type`
/// is used by set and ignored by query; query returns the type in [`CmReply::detail0`].
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct CmRawValueRequest {
    pub abi_size: u16,
    pub _pad: u16,
    pub value_type: u32,
    pub key_offset: u32,
    pub key_len_bytes: u32,
    pub name_offset: u32,
    pub name_len_bytes: u32,
    pub data_offset: u32,
    pub data_len_bytes: u32,
}

/// Tokenized raw-value upload. BEGIN carries the key path, name, type, and total length. APPEND
/// carries the next exact chunk at `value_offset`. COMMIT publishes only a complete value; ABORT
/// releases all staged bytes.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmRawValueTransferRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub _reserved: u16,
    pub value_type: u32,
    pub value_offset: u32,
    pub chunk_offset: u32,
    pub chunk_len_bytes: u32,
    pub total_len_bytes: u32,
    pub key_offset: u32,
    pub key_len_bytes: u32,
    pub name_offset: u32,
    pub name_len_bytes: u32,
    pub transfer_token: u64,
}

/// Tokenized immutable raw-value query. BEGIN carries a key path and value name; PULL advances
/// exactly from `value_offset`; ABORT releases an incomplete snapshot.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmRawValueQueryRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub _reserved: u16,
    pub value_offset: u32,
    pub chunk_capacity: u32,
    pub key_offset: u32,
    pub key_len_bytes: u32,
    pub name_offset: u32,
    pub name_len_bytes: u32,
    pub transfer_token: u64,
}

/// `query_device_property`: a stable devnode instance path plus one bank of the caller's logical
/// output. The logical capacity is separate from the chunk capacity because an isolated server
/// sees one shared reply frame rather than the caller's final buffer.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmDevicePropertyRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub _reserved: u16,
    pub property: u32,
    pub output_capacity: u32,
    pub value_offset: u32,
    pub chunk_capacity: u32,
    pub instance_offset: u32,
    pub instance_len_bytes: u32,
    pub transfer_token: u64,
}

/// One bounded typed property write. The instance UTF-16 bytes precede the value bytes.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmDevpropSetRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub property_type: u32,
    pub fmtid: [u8; 16],
    pub pid: u32,
    pub instance_offset: u32,
    pub instance_len_bytes: u32,
    pub data_offset: u32,
    pub data_len: u32,
}

/// `query_driver_service`: one service name plus an immutable snapshot-bank cursor.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmDriverServiceRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub _reserved: u16,
    pub value_offset: u32,
    pub chunk_capacity: u32,
    pub service_offset: u32,
    pub service_len_bytes: u32,
    pub transfer_token: u64,
}

pub const CM_ACTIVE_DRIVER_SERVICE_SNAPSHOT_MAGIC: u32 = 0x5044_4d43;
pub const CM_ACTIVE_DRIVER_SERVICE_SNAPSHOT_VERSION: u16 = 1;
pub const CM_ACTIVE_DRIVER_SERVICE_SNAPSHOT_HEADER_BYTES: usize = 32;

pub const CM_RETAINED_SNAPSHOT_REPLY_HEADER_BYTES: usize = 64;
pub const CM_RETAINED_SNAPSHOT_CHUNK_BYTES: usize = 4096 - CM_RETAINED_SNAPSHOT_REPLY_HEADER_BYTES;
pub const CM_RETAINED_SNAPSHOT_MAX_SLOTS: usize = 256;
pub const CM_RETAINED_SNAPSHOT_MAX_BYTES: usize = 8 * 1024 * 1024;

pub mod retained_snapshot_operation {
    pub const QUERY: u16 = 1;
    pub const BEGIN: u16 = 2;
    pub const PULL: u16 = 3;
    pub const ACKNOWLEDGE: u16 = 4;
}

pub mod retained_snapshot_kind {
    pub const ACTIVE_DRIVER_SERVICE: u16 = 1;
}

pub mod retained_snapshot_disposition {
    pub const AUTHORITY: u16 = 1;
    pub const OUTCOME: u16 = 2;
    pub const CHUNK: u16 = 3;
    pub const ACKNOWLEDGED: u16 = 4;
    pub const ALREADY_ACKNOWLEDGED: u16 = 5;
}

/// QUERY registers a persistent requester bank: requester_nonce is nonzero and chunk_capacity
/// requests its dense slot count. All other fields besides ABI and operation are zero.
/// BEGIN carries an exact request identity and immutable query payload; offset/capacity are zero.
/// ACTIVE_DRIVER_SERVICE carries a UTF-16 registry path after this header.
/// PULL carries the identity, kind, offset and capacity only. It is random-access and idempotent.
/// ACKNOWLEDGE carries the identity and kind only. It also fences a BEGIN not yet executed.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmRetainedSnapshotRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub query_kind: u16,
    pub server_nonce: u64,
    pub requester_nonce: u64,
    pub request_slot: u64,
    pub request_generation: u64,
    pub value_offset: u32,
    pub chunk_capacity: u32,
    pub request_offset: u32,
    pub request_len_bytes: u32,
}

/// Protocol SUCCESS delivers this envelope. OUTCOME carries the actual query status, not an
/// unconditional successful query. CHUNK appends chunk_bytes immutable bytes. AUTHORITY uses
/// total_bytes for the granted dense slot count and echoes the requester nonce. ACK replies have
/// zero outcome/length/offset fields and preserve the exact fenced identity.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmRetainedSnapshotReply {
    pub abi_size: u16,
    pub abi_version: u16,
    pub disposition: u16,
    pub query_kind: u16,
    pub server_nonce: u64,
    pub requester_nonce: u64,
    pub request_slot: u64,
    pub request_generation: u64,
    pub outcome_status: i32,
    pub total_bytes: u32,
    pub value_offset: u32,
    pub chunk_bytes: u32,
    pub _reserved: u64,
}

/// `import_hive`: a tokenized upload. BEGIN reserves `total_len_bytes`; PUSH carries one chunk at
/// `chunk_offset` and appends it at `value_offset`; COMMIT atomically validates and publishes the
/// complete image; ABORT releases the staged bytes.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmHiveImportRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub mount: u16,
    pub value_offset: u32,
    pub chunk_offset: u32,
    pub chunk_len_bytes: u32,
    pub total_len_bytes: u32,
    pub transfer_token: u64,
}

/// Read-only SYSTEM mount observation. Zero `expected_identity` discovers the current identity;
/// a nonzero value requires that exact mount. `expected_generation` must always be nonzero.
/// Success has no payload: information is zero, detail0 echoes the generation, and detail1 is the
/// nonzero mount identity. Observation does not pin the mount or authorize a later mutation.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmSystemHiveMountRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub mount: u16,
    pub _reserved: u16,
    pub expected_generation: u64,
    pub expected_identity: u64,
}

/// `query_hive_key`: a full NT key path plus an immutable snapshot-bank cursor.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmHiveKeyRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub mount: u16,
    pub value_offset: u32,
    pub chunk_capacity: u32,
    pub path_offset: u32,
    pub path_len_bytes: u32,
    pub transfer_token: u64,
}

/// Resolve a full SYSTEM namespace path without acquiring it. The path need not exist.
/// Reply `detail0` is the mount generation, `detail1` is zero, and the payload is its UTF-8 path.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmHivePathRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub mount: u16,
    pub _reserved: u16,
    pub path_offset: u32,
    pub path_len_bytes: u32,
}

/// PREPARE carries only `lease_token`; ACKNOWLEDGE carries only the exact receipt identity.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmHiveKeyCloseRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub mount: u16,
    pub lease_token: u64,
    pub receipt_bank: u64,
    pub receipt_slot: u64,
    pub receipt_generation: u64,
}

/// RETAINED echoes the lease token; acknowledgement replies have a zero lease token. All replies
/// identify the exact receipt. Acknowledged generations remain provable after receipt-slot reuse.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmHiveKeyCloseReply {
    pub abi_size: u16,
    pub abi_version: u16,
    pub disposition: u16,
    pub reserved: u16,
    pub lease_token: u64,
    pub receipt_bank: u64,
    pub receipt_slot: u64,
    pub receipt_generation: u64,
}

/// QUERY has no identity or path. BEGIN carries an immutable UTF-16LE path after this header.
/// ACKNOWLEDGE identifies only the already-held outcome. Request generations advance sequentially
/// within each requester slot, and only after acknowledgement.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmHiveKeyOpenRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub mount: u16,
    pub server_nonce: u64,
    pub requester_nonce: u64,
    pub request_slot: u64,
    pub request_generation: u64,
    pub path_offset: u32,
    pub path_len_bytes: u32,
    /// Zero for an absolute path; otherwise BEGIN resolves from this exact live lease.
    pub root_lease_token: u64,
    /// [`hive_key_open_flags`]; zero except on BEGIN.
    pub flags: u32,
    pub reserved: u32,
}

/// Protocol SUCCESS delivers this envelope, not necessarily a successful OPEN. OUTCOME contains
/// the actual `outcome_status` and, only on success, the acquired lease and appended UTF-8 physical
/// path. QUERY and ACK replies have no outcome payload. Every reply echoes its exact identity.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmHiveKeyOpenReply {
    pub abi_size: u16,
    pub abi_version: u16,
    pub disposition: u16,
    pub reserved: u16,
    pub server_nonce: u64,
    pub requester_nonce: u64,
    pub request_slot: u64,
    pub request_generation: u64,
    pub outcome_status: i32,
    pub path_len_bytes: u32,
    pub lease_token: u64,
    pub opened_generation: u64,
}

/// `query_leased_hive_key`: an immutable snapshot-bank cursor addressed by a previously acquired
/// key lease. The key lease and snapshot-transfer token have independent lifetimes.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmLeasedHiveKeyRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub mount: u16,
    pub value_offset: u32,
    pub chunk_capacity: u32,
    pub key_lease_token: u64,
    pub transfer_token: u64,
}

/// Fixed prefix on a lease-bound standalone hive export. The remaining bytes are exactly one
/// `nt-hive-core` image rooted at the leased key.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmHiveExportHeader {
    pub magic: u32,
    pub version: u16,
    pub header_size: u16,
    pub mount_generation: u64,
    pub image_len_bytes: u32,
    pub _reserved: u32,
}

/// `query_leased_hive_record`: a narrow immutable record addressed by a key lease. BEGIN carries
/// the record selector and optional UTF-16 value name; PULL/ABORT use only the two opaque tokens.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmLeasedHiveRecordRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub mount: u16,
    pub key_lease_token: u64,
    pub transfer_token: u64,
    pub value_offset: u32,
    pub chunk_capacity: u32,
    pub index: u32,
    pub name_offset: u32,
    pub name_len_bytes: u32,
    pub record_kind: u16,
    pub _reserved: u16,
}

/// `mutate_system_hive`: a generation-checked journal upload and durability handshake. BEGIN
/// acquires the sole writer lease and reserves `journal_len_bytes`; APPEND carries the next ordered
/// semantic chunk; PREPARE validates it and materialises CM-owned replay records; PULL streams those
/// records to the storage transport; COMMIT publishes one new generation only after storage has
/// acknowledged durability; ABORT releases either an upload or a prepared mutation.
/// APPEND may replay a fully accepted byte-identical range, but cannot extend an overlapping range.
/// PREPARE retains the upload on failure and replays a matching prepared result without revalidation.
/// BEGIN still requires separate requester identity before a lost acquisition reply can be retried.
/// VALIDATE_PREPARED is read-only: exact mount/token/generation/semantic length are required,
/// `journal_offset` carries expected durable length, and both chunk fields are zero. It cannot
/// prepare an upload, publish, abort or allocate a receipt. Success has no payload/information;
/// detail0 is next generation and detail1 is the prepared token. It is not a storage binding.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmHiveMutationRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub mount: u16,
    pub journal_offset: u32,
    pub chunk_offset: u32,
    pub chunk_len_bytes: u32,
    pub journal_len_bytes: u32,
    pub expected_generation: u64,
    pub lease_token: u64,
    /// Exact mount for BEGIN or VALIDATE_PREPARED; zero for other token-owned operations.
    pub expected_mount: u64,
}

pub mod hive_mutation_commit_operation {
    pub const COMMIT: u16 = 1;
    pub const ACKNOWLEDGE: u16 = 2;
    pub const ABORT: u16 = 3;
    /// Retire an exact upload or preparation when PREPARE completion is uncertain.
    pub const ABORT_UNPUBLISHED: u16 = 4;
}

pub mod hive_mutation_commit_disposition {
    pub const RETAINED: u16 = 1;
    pub const ACKNOWLEDGED: u16 = 2;
    pub const ALREADY_ACKNOWLEDGED: u16 = 3;
    pub const ABORTED: u16 = 4;
    pub const UNPUBLISHED_ABORTED: u16 = 5;
}

/// COMMIT/ABORT repeat the exact prepared identity after an uncertain reply. ABORT_UNPUBLISHED
/// accepts an exact upload or prepared identity, but never an absent or committed mutation.
/// ACK carries only the receipt bank/generation and remains valid independently of the current
/// mount generation.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmHiveMutationCommitRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub mount: u16,
    pub mutation_token: u64,
    pub expected_generation: u64,
    pub semantic_journal_len: u32,
    pub reserved: u32,
    pub receipt_bank: u64,
    pub receipt_generation: u64,
}

/// A retained success contains the original outcome, not a projection of later device-action
/// state. ABORTED echoes the prepared identity with zero next-generation and device-action fields.
/// UNPUBLISHED_ABORTED echoes the exact upload or prepared identity with the same zero fields;
/// it never acknowledges an absent or already committed mutation.
/// ACK replies zero all mutation/outcome fields and explicitly acknowledge one receipt.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmHiveMutationCommitReply {
    pub abi_size: u16,
    pub abi_version: u16,
    pub disposition: u16,
    pub reserved: u16,
    pub mutation_token: u64,
    pub expected_generation: u64,
    pub next_generation: u64,
    pub semantic_journal_len: u32,
    pub has_pending_device_action: u32,
    pub receipt_bank: u64,
    pub receipt_generation: u64,
}

/// `checkpoint_system_hive`: a single-flight, generation-checked checkpoint export. BEGIN returns
/// the first bytes of [`CmHiveCheckpointHeader`] followed by the encoded hive image; PULL continues
/// at the exact byte offset; ACK marks the exported sequence clean only after storage made the image
/// and empty replay log durable; ABORT leaves the mounted hive dirty.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmHiveCheckpointRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub mount: u16,
    pub value_offset: u32,
    pub chunk_capacity: u32,
    pub expected_generation: u64,
    pub transfer_token: u64,
}

/// Fixed prefix on every complete SYSTEM checkpoint transfer. The bytes following this header are
/// exactly `image_len_bytes` of `nt-hive-core` image data and are the only bytes written to the
/// durable SYSTEM primary.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmHiveCheckpointHeader {
    pub magic: u32,
    pub version: u16,
    pub header_size: u16,
    pub mount_generation: u64,
    pub hive_sequence: u64,
    pub image_generation: u64,
    pub image_len_bytes: u32,
    pub _reserved: u32,
}

/// Header for one path-addressed operation in a SYSTEM mutation journal. Payload order is UTF-16LE
/// path, UTF-16LE value/class name, then raw data. Lengths exclude terminators.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmHiveMutationRecord {
    pub kind: u16,
    pub flags: u16,
    pub value_type: u32,
    pub path_len_bytes: u32,
    pub name_len_bytes: u32,
    pub data_len_bytes: u32,
    pub _reserved: u32,
}

/// `query_launch_plan`: a plan kind plus an immutable snapshot-bank cursor.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmLaunchPlanRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub plan_kind: u16,
    pub value_offset: u32,
    pub chunk_capacity: u32,
    pub transfer_token: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmPnpQueryRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub query_kind: u16,
    pub value_offset: u32,
    pub chunk_capacity: u32,
    pub selector: u32,
    pub instance_offset: u32,
    pub instance_len_bytes: u32,
    pub auxiliary_offset: u32,
    pub auxiliary_len_bytes: u32,
    pub _reserved: u32,
    pub transfer_token: u64,
}

/// `device_action`: one generation/sequence-bound immutable journal entry. BEGIN peeks the current
/// head, PULL continues its snapshot, ABORT releases only the transfer, and ACK retires only the
/// exact head identity after the kernel PnP action has reached a terminal state.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct CmDeviceActionRequest {
    pub abi_size: u16,
    pub abi_version: u16,
    pub operation: u16,
    pub _reserved: u16,
    pub value_offset: u32,
    pub chunk_capacity: u32,
    pub mount_generation: u64,
    pub event_sequence: u64,
    pub transfer_token: u64,
}

macro_rules! wire {
    ($t:ty) => {
        impl $t {
            /// The fixed header as bytes (for prepending before the string payload).
            pub fn as_bytes(&self) -> &[u8] {
                // SAFETY: `#[repr(C)]` POD; no padding beyond declared fields; read-only.
                unsafe {
                    core::slice::from_raw_parts(
                        self as *const _ as *const u8,
                        core::mem::size_of::<$t>(),
                    )
                }
            }
            /// Parse the fixed header from the front of `buf` (unaligned).
            pub fn from_bytes(buf: &[u8]) -> Option<$t> {
                if buf.len() < core::mem::size_of::<$t>() {
                    return None;
                }
                // SAFETY: length checked; unaligned read of a POD `#[repr(C)]` struct.
                Some(unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const $t) })
            }
        }
    };
}
wire!(CmKeyRequest);
wire!(CmKeySecurityRequest);
wire!(CmRuntimeKeyRequest);
wire!(CmRuntimeKeyInfo);
wire!(CmEnumerateKeyRequest);
wire!(CmValueRequest);
wire!(CmRawValueRequest);
wire!(CmRawValueTransferRequest);
wire!(CmRawValueQueryRequest);
wire!(CmDevicePropertyRequest);
wire!(CmDevpropSetRequest);
wire!(CmDriverServiceRequest);
wire!(CmRetainedSnapshotRequest);
wire!(CmRetainedSnapshotReply);
wire!(CmHiveImportRequest);
wire!(CmSystemHiveMountRequest);
wire!(CmHiveKeyRequest);
wire!(CmHivePathRequest);
wire!(CmHiveKeyCloseRequest);
wire!(CmHiveKeyCloseReply);
wire!(CmHiveKeyOpenRequest);
wire!(CmHiveKeyOpenReply);
wire!(CmLeasedHiveKeyRequest);
wire!(CmHiveExportHeader);
wire!(CmLeasedHiveRecordRequest);
wire!(CmHiveMutationRequest);
wire!(CmHiveMutationCommitRequest);
wire!(CmHiveMutationCommitReply);
wire!(mutation_begin::Request);
wire!(mutation_begin::Reply);
wire!(CmHiveCheckpointRequest);
wire!(CmHiveCheckpointHeader);
wire!(CmHiveMutationRecord);
wire!(CmLaunchPlanRequest);
wire!(CmPnpQueryRequest);
wire!(CmDeviceActionRequest);

/// Decode a UTF-16LE slice of `buf` (at `offset`, `len_bytes` long) into a `str`
/// via the caller's scratch — returns the u16 units. Used by the server.
pub fn read_utf16(buf: &[u8], offset: u32, len_bytes: u32, out: &mut [u16]) -> Option<usize> {
    let (o, l) = (offset as usize, len_bytes as usize);
    if l % 2 != 0 || o.checked_add(l)? > buf.len() || l / 2 > out.len() {
        return None;
    }
    for (i, slot) in out.iter_mut().enumerate().take(l / 2) {
        *slot = u16::from_le_bytes([buf[o + i * 2], buf[o + i * 2 + 1]]);
    }
    Some(l / 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_mount_query_wire_has_exact_identity_and_generation_offsets() {
        assert_eq!(opcode::CM_OP_QUERY_SYSTEM_HIVE_MOUNT, 0x2162);
        assert_eq!(opcode::CM_OP_QUERY_SYSTEM_HIVE_SEQUENCE, 0x2163);
        assert_eq!(core::mem::size_of::<CmSystemHiveMountRequest>(), 24);
        let request = CmSystemHiveMountRequest {
            abi_size: 24,
            abi_version: CM_ABI_VERSION,
            mount: hive_mount::SYSTEM,
            _reserved: 0,
            expected_generation: 0x0102_0304_0506_0708,
            expected_identity: 0x1112_1314_1516_1718,
        };
        let bytes = request.as_bytes();
        assert_eq!(&bytes[0..2], &24u16.to_le_bytes());
        assert_eq!(&bytes[2..4], &CM_ABI_VERSION.to_le_bytes());
        assert_eq!(&bytes[4..6], &hive_mount::SYSTEM.to_le_bytes());
        assert_eq!(&bytes[6..8], &[0, 0]);
        assert_eq!(&bytes[8..16], &request.expected_generation.to_le_bytes());
        assert_eq!(&bytes[16..24], &request.expected_identity.to_le_bytes());
        assert_eq!(CmSystemHiveMountRequest::from_bytes(bytes), Some(request));
        assert_eq!(CmSystemHiveMountRequest::from_bytes(&bytes[..23]), None);
    }

    #[test]
    fn prepared_abort_uses_exact_identity_and_no_publication_outcome() {
        assert_eq!(hive_mutation_commit_operation::ABORT, 3);
        assert_eq!(hive_mutation_commit_disposition::ABORTED, 4);
        assert_eq!(hive_mutation_commit_operation::ABORT_UNPUBLISHED, 4);
        assert_eq!(hive_mutation_commit_disposition::UNPUBLISHED_ABORTED, 5);
        let request = CmHiveMutationCommitRequest {
            abi_size: 48,
            abi_version: CM_ABI_VERSION,
            operation: hive_mutation_commit_operation::ABORT,
            mount: hive_mount::SYSTEM,
            mutation_token: 9,
            expected_generation: 3,
            semantic_journal_len: 17,
            ..CmHiveMutationCommitRequest::default()
        };
        assert_eq!(&request.as_bytes()[4..6], &3u16.to_le_bytes());
        assert_eq!(
            CmHiveMutationCommitRequest::from_bytes(request.as_bytes()),
            Some(request)
        );
        let reply = CmHiveMutationCommitReply {
            abi_size: 56,
            abi_version: CM_ABI_VERSION,
            disposition: hive_mutation_commit_disposition::ABORTED,
            mutation_token: 9,
            expected_generation: 3,
            semantic_journal_len: 17,
            receipt_bank: 23,
            receipt_generation: 7,
            ..CmHiveMutationCommitReply::default()
        };
        assert_eq!(&reply.as_bytes()[24..32], &[0; 8]);
        assert_eq!(&reply.as_bytes()[36..40], &[0; 4]);
        assert_eq!(
            CmHiveMutationCommitReply::from_bytes(reply.as_bytes()),
            Some(reply)
        );
    }

    #[test]
    fn mutation_commit_wire_layout_has_no_padding_and_stable_identity_offsets() {
        assert_eq!(opcode::CM_OP_SYSTEM_HIVE_MUTATION_COMMIT, 0x215f);
        assert_eq!(core::mem::size_of::<CmHiveMutationCommitRequest>(), 48);
        assert_eq!(core::mem::size_of::<CmHiveMutationCommitReply>(), 56);
        let request = CmHiveMutationCommitRequest {
            abi_size: 48,
            abi_version: CM_ABI_VERSION,
            operation: hive_mutation_commit_operation::COMMIT,
            mount: hive_mount::SYSTEM,
            mutation_token: 0x1122_3344_5566_7788,
            expected_generation: 3,
            semantic_journal_len: 17,
            reserved: 0,
            receipt_bank: 0,
            receipt_generation: 0,
        };
        let mut bytes = [0; 48];
        bytes[..2].copy_from_slice(&48u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&CM_ABI_VERSION.to_le_bytes());
        bytes[4..6].copy_from_slice(&hive_mutation_commit_operation::COMMIT.to_le_bytes());
        bytes[6..8].copy_from_slice(&hive_mount::SYSTEM.to_le_bytes());
        bytes[8..16].copy_from_slice(&request.mutation_token.to_le_bytes());
        bytes[16..24].copy_from_slice(&3u64.to_le_bytes());
        bytes[24..28].copy_from_slice(&17u32.to_le_bytes());
        assert_eq!(request.as_bytes(), bytes);
        assert_eq!(
            CmHiveMutationCommitRequest::from_bytes(&bytes),
            Some(request)
        );
        assert!(CmHiveMutationCommitRequest::from_bytes(&bytes[..47]).is_none());
        let reply = CmHiveMutationCommitReply {
            abi_size: 56,
            abi_version: CM_ABI_VERSION,
            disposition: hive_mutation_commit_disposition::RETAINED,
            mutation_token: request.mutation_token,
            expected_generation: 3,
            next_generation: 4,
            semantic_journal_len: 17,
            has_pending_device_action: 1,
            receipt_bank: 29,
            receipt_generation: 5,
            reserved: 0,
        };
        assert_eq!(&reply.as_bytes()[24..32], &4u64.to_le_bytes());
        assert_eq!(&reply.as_bytes()[40..48], &29u64.to_le_bytes());
        assert_eq!(&reply.as_bytes()[48..56], &5u64.to_le_bytes());
        assert_eq!(
            CmHiveMutationCommitReply::from_bytes(reply.as_bytes()),
            Some(reply)
        );
    }

    #[test]
    fn device_property_request_has_stable_wire_layout() {
        assert_eq!(opcode::CM_OP_QUERY_DEVICE_PROPERTY, 0x2140);
        assert!((CM_OPCODE_MIN..=CM_OPCODE_MAX).contains(&opcode::CM_OP_QUERY_DEVICE_PROPERTY));
        assert_eq!(core::mem::size_of::<CmDevicePropertyRequest>(), 40);

        let request = CmDevicePropertyRequest {
            abi_size: 40,
            abi_version: CM_ABI_VERSION,
            operation: device_property_transfer::PULL,
            _reserved: 0,
            property: 0x1122_3344,
            output_capacity: 0x5566_7788,
            value_offset: 0x99aa_bbcc,
            chunk_capacity: 0xddee_ff00,
            instance_offset: 40,
            instance_len_bytes: 0x99aa_bbcc,
            transfer_token: 0x1122_3344_5566_7788,
        };
        assert_eq!(
            request.as_bytes(),
            &[
                40, 0, 4, 0, 2, 0, 0, 0, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, 0xcc,
                0xbb, 0xaa, 0x99, 0x00, 0xff, 0xee, 0xdd, 40, 0, 0, 0, 0xcc, 0xbb, 0xaa, 0x99,
                0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
            ]
        );
        assert_eq!(
            CmDevicePropertyRequest::from_bytes(request.as_bytes()),
            Some(request)
        );
    }

    #[test]
    fn driver_service_request_has_stable_wire_layout() {
        assert_eq!(opcode::CM_OP_QUERY_DRIVER_SERVICE, 0x2141);
        assert!((CM_OPCODE_MIN..=CM_OPCODE_MAX).contains(&opcode::CM_OP_QUERY_DRIVER_SERVICE));
        assert_eq!(core::mem::size_of::<CmDriverServiceRequest>(), 32);

        let request = CmDriverServiceRequest {
            abi_size: 32,
            abi_version: CM_ABI_VERSION,
            operation: driver_service_transfer::PULL,
            _reserved: 0,
            value_offset: 0x1122_3344,
            chunk_capacity: 0x5566_7788,
            service_offset: 32,
            service_len_bytes: 0x99aa_bbcc,
            transfer_token: 0x1122_3344_5566_7788,
        };
        assert_eq!(
            request.as_bytes(),
            &[
                32, 0, 4, 0, 2, 0, 0, 0, 0x44, 0x33, 0x22, 0x11, 0x88, 0x77, 0x66, 0x55, 32, 0, 0,
                0, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11,
            ]
        );
        assert_eq!(
            CmDriverServiceRequest::from_bytes(request.as_bytes()),
            Some(request)
        );
    }

    #[test]
    fn mounted_hive_requests_have_stable_wire_layout() {
        assert_eq!(opcode::CM_OP_IMPORT_HIVE, 0x2150);
        assert_eq!(opcode::CM_OP_QUERY_HIVE_KEY, 0x2151);
        assert_eq!(opcode::CM_OP_QUERY_LAUNCH_PLAN, 0x2152);
        assert_eq!(opcode::CM_OP_QUERY_WIN32_SERVICE_PLAN, 0x2153);
        assert_eq!(opcode::CM_OP_QUERY_PNP, 0x2154);
        assert_eq!(opcode::CM_OP_RESOLVE_SYSTEM_HIVE_PATH, 0x2157);
        assert_eq!(opcode::CM_OP_QUERY_LEASED_HIVE_KEY, 0x2158);
        assert_eq!(opcode::CM_OP_QUERY_LEASED_HIVE_RECORD, 0x2159);
        assert_eq!(opcode::CM_OP_CHECKPOINT_SYSTEM_HIVE, 0x215a);
        assert_eq!(opcode::CM_OP_DEVICE_ACTION, 0x215c);
        assert_eq!(CM_HIVE_KEY_RECORD_VERSION, 3);
        assert_eq!(core::mem::size_of::<CmHiveImportRequest>(), 32);
        assert_eq!(core::mem::size_of::<CmHiveKeyRequest>(), 32);
        assert_eq!(core::mem::size_of::<CmHivePathRequest>(), 16);
        assert_eq!(core::mem::size_of::<CmHiveKeyCloseRequest>(), 40);
        assert_eq!(core::mem::size_of::<CmHiveKeyCloseReply>(), 40);
        assert_eq!(core::mem::size_of::<CmHiveKeyOpenRequest>(), 64);
        assert_eq!(
            core::mem::size_of::<CmHiveKeyOpenReply>(),
            CM_HIVE_KEY_OPEN_REPLY_HEADER_BYTES
        );
        assert_eq!(core::mem::size_of::<CmLeasedHiveKeyRequest>(), 32);
        assert_eq!(core::mem::size_of::<CmLeasedHiveRecordRequest>(), 48);
        assert_eq!(core::mem::size_of::<CmHiveCheckpointRequest>(), 32);
        assert_eq!(core::mem::size_of::<CmHiveCheckpointHeader>(), 40);
        assert_eq!(core::mem::size_of::<CmDeviceActionRequest>(), 40);
        assert_eq!(CM_HIVE_CHECKPOINT_HEADER_BYTES, 40);

        let import = CmHiveImportRequest {
            abi_size: 32,
            abi_version: CM_ABI_VERSION,
            operation: hive_import_transfer::PUSH,
            mount: hive_mount::SYSTEM,
            value_offset: 0x1122_3344,
            chunk_offset: 32,
            chunk_len_bytes: 0x5566_7788,
            total_len_bytes: 0x99aa_bbcc,
            transfer_token: 0x1122_3344_5566_7788,
        };
        assert_eq!(
            CmHiveImportRequest::from_bytes(import.as_bytes()),
            Some(import)
        );

        let query = CmHiveKeyRequest {
            abi_size: 32,
            abi_version: CM_ABI_VERSION,
            operation: hive_key_transfer::PULL,
            mount: hive_mount::SYSTEM,
            value_offset: 0x1122_3344,
            chunk_capacity: 0x5566_7788,
            path_offset: 32,
            path_len_bytes: 0x99aa_bbcc,
            transfer_token: 0x1122_3344_5566_7788,
        };
        assert_eq!(CmHiveKeyRequest::from_bytes(query.as_bytes()), Some(query));

        let path = CmHivePathRequest {
            abi_size: 16,
            abi_version: CM_ABI_VERSION,
            mount: hive_mount::SYSTEM,
            _reserved: 0,
            path_offset: 16,
            path_len_bytes: 0x1122_3344,
        };
        assert_eq!(CmHivePathRequest::from_bytes(path.as_bytes()), Some(path));

        let leased_query = CmLeasedHiveKeyRequest {
            abi_size: 32,
            abi_version: CM_ABI_VERSION,
            operation: hive_key_transfer::PULL,
            mount: hive_mount::SYSTEM,
            value_offset: 0x1122_3344,
            chunk_capacity: 0x5566_7788,
            key_lease_token: 0x0102_0304_0506_0708,
            transfer_token: 0x1112_1314_1516_1718,
        };
        assert_eq!(
            CmLeasedHiveKeyRequest::from_bytes(leased_query.as_bytes()),
            Some(leased_query)
        );

        let plan = CmLaunchPlanRequest {
            abi_size: 24,
            abi_version: CM_ABI_VERSION,
            operation: launch_plan_transfer::PULL,
            plan_kind: launch_plan_kind::BOOT_SYSTEM_DRIVERS,
            value_offset: 0x1122_3344,
            chunk_capacity: 0x5566_7788,
            transfer_token: 0x1122_3344_5566_7788,
        };
        assert_eq!(core::mem::size_of::<CmLaunchPlanRequest>(), 24);
        assert_eq!(CmLaunchPlanRequest::from_bytes(plan.as_bytes()), Some(plan));

        let pnp = CmPnpQueryRequest {
            abi_size: 48,
            abi_version: CM_ABI_VERSION,
            operation: pnp_query_transfer::BEGIN,
            query_kind: pnp_query_kind::DEVICE_DEPTH,
            value_offset: 0,
            chunk_capacity: 4096,
            selector: 0,
            instance_offset: 48,
            instance_len_bytes: 8,
            auxiliary_offset: 56,
            auxiliary_len_bytes: 16,
            _reserved: 0,
            transfer_token: 0,
        };
        assert_eq!(core::mem::size_of::<CmPnpQueryRequest>(), 48);
        assert_eq!(CmPnpQueryRequest::from_bytes(pnp.as_bytes()), Some(pnp));

        let checkpoint = CmHiveCheckpointRequest {
            abi_size: 32,
            abi_version: CM_ABI_VERSION,
            operation: hive_checkpoint_transfer::PULL,
            mount: hive_mount::SYSTEM,
            value_offset: 0x1122_3344,
            chunk_capacity: 0x5566_7788,
            expected_generation: 0x0102_0304_0506_0708,
            transfer_token: 0x1112_1314_1516_1718,
        };
        assert_eq!(
            CmHiveCheckpointRequest::from_bytes(checkpoint.as_bytes()),
            Some(checkpoint)
        );
    }

    #[test]
    fn mounted_hive_mutation_has_stable_wire_layout() {
        assert_eq!(hive_mutation_transfer::VALIDATE_PREPARED, 7);
        let detail = hive_mutation_transfer::pack_pull_detail(0x1122_3344, 0x5566_7788)
            .expect("nonempty prepared journal and image");
        assert_eq!(detail, 0x5566_7788_1122_3344);
        assert_eq!(
            hive_mutation_transfer::unpack_pull_detail(detail),
            Some((0x1122_3344, 0x5566_7788))
        );
        assert_eq!(hive_mutation_transfer::pack_pull_detail(0, 1), None);
        assert_eq!(hive_mutation_transfer::pack_pull_detail(1, 0), None);
        assert_eq!(hive_mutation_transfer::unpack_pull_detail(1), None);
        assert_eq!(hive_mutation_transfer::unpack_pull_detail(1u64 << 32), None);
        assert_eq!(opcode::CM_OP_MUTATE_SYSTEM_HIVE, 0x2156);
        assert_eq!(opcode::CM_OP_EXPORT_LEASED_HIVE, 0x215b);
        assert_eq!(core::mem::size_of::<CmHiveExportHeader>(), 24);
        assert_eq!(CM_HIVE_EXPORT_HEADER_BYTES, 24);
        assert_eq!(core::mem::size_of::<CmHiveMutationRequest>(), 48);
        assert_eq!(
            CM_HIVE_MUTATION_CHUNK_BYTES + core::mem::size_of::<CmHiveMutationRequest>(),
            4096
        );
        assert_eq!(
            core::mem::offset_of!(CmHiveMutationRequest, expected_mount),
            40
        );
        assert_eq!(core::mem::size_of::<CmHiveMutationRecord>(), 24);
        assert_eq!(CM_HIVE_MUTATION_RECORD_HEADER_BYTES, 24);

        let request = CmHiveMutationRequest {
            abi_size: 48,
            abi_version: CM_ABI_VERSION,
            operation: hive_mutation_transfer::APPEND,
            mount: hive_mount::SYSTEM,
            journal_offset: 0x1122_3344,
            chunk_offset: 48,
            chunk_len_bytes: 0x5566_7788,
            journal_len_bytes: 0x99aa_bbcc,
            expected_generation: 0x0102_0304_0506_0708,
            lease_token: 0x1112_1314_1516_1718,
            expected_mount: 0,
        };
        assert_eq!(
            CmHiveMutationRequest::from_bytes(request.as_bytes()),
            Some(request)
        );
        assert_eq!(
            request.as_bytes(),
            &[
                48, 0, 4, 0, 2, 0, 1, 0, 0x44, 0x33, 0x22, 0x11, 48, 0, 0, 0, 0x88, 0x77, 0x66,
                0x55, 0xcc, 0xbb, 0xaa, 0x99, 8, 7, 6, 5, 4, 3, 2, 1, 0x18, 0x17, 0x16, 0x15, 0x14,
                0x13, 0x12, 0x11, 0, 0, 0, 0, 0, 0, 0, 0,
            ]
        );
    }

    #[test]
    fn retained_snapshot_has_stable_wire_layout() {
        assert_eq!(opcode::CM_OP_RETAINED_SNAPSHOT, 0x2160);
        assert_eq!(core::mem::size_of::<CmRetainedSnapshotRequest>(), 56);
        assert_eq!(core::mem::size_of::<CmRetainedSnapshotReply>(), 64);
        assert_eq!(CM_ACTIVE_DRIVER_SERVICE_SNAPSHOT_HEADER_BYTES, 32);
        let request = CmRetainedSnapshotRequest {
            abi_size: 56,
            abi_version: CM_ABI_VERSION,
            operation: retained_snapshot_operation::PULL,
            query_kind: retained_snapshot_kind::ACTIVE_DRIVER_SERVICE,
            server_nonce: 0x1234_5678_9abc_def0,
            requester_nonce: 42,
            request_slot: 3,
            request_generation: 6,
            value_offset: 512,
            chunk_capacity: CM_RETAINED_SNAPSHOT_CHUNK_BYTES as u32,
            ..CmRetainedSnapshotRequest::default()
        };
        assert_eq!(
            CmRetainedSnapshotRequest::from_bytes(request.as_bytes()),
            Some(request)
        );
        let response = CmRetainedSnapshotReply {
            abi_size: 64,
            server_nonce: request.server_nonce,
            ..CmRetainedSnapshotReply::default()
        };
        assert_eq!(
            CmRetainedSnapshotReply::from_bytes(response.as_bytes()),
            Some(response)
        );
    }
}
