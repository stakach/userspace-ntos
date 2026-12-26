//! Fixed-layout request/reply payloads (spec §16.4, §17.2–17.5).
//!
//! Every struct is `#[repr(C)]` + `bytemuck::Pod` (safe byte<->struct with no
//! `unsafe` in our code). `Pod` forbids implicit padding, so fields are ordered
//! (and explicit `_reserved` added) to be gap-free; this is our own client/server
//! wire, not a Windows binary layout, so the field order may differ from the
//! spec's illustrative structs. All variable payloads (paths, buffers) live in
//! separate SURT registered buffers, referenced by id + offset + len — never
//! inline pointers. Path payloads are UTF-16LE code units.

use bytemuck::{Pod, Zeroable};

/// `IO_OP_OPEN` — open/create a device path (spec §17.2). The UTF-16 path is at
/// `path_offset`/`path_len_bytes` in the request buffer.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct IoOpenRequest {
    pub abi_size: u16,
    pub flags: u16,
    pub desired_access: u32,
    pub share_access: u32,
    pub create_disposition: u32,
    pub create_options: u32,
    pub path_offset: u32,
    pub path_len_bytes: u32,
}

/// `IO_OP_READ` / `IO_OP_WRITE` — transfer to/from a registered buffer (§17.3).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct IoReadWriteRequest {
    pub abi_size: u16,
    pub flags: u16,
    pub len: u32,
    pub file_handle: u64,
    pub buffer_id: u64,
    pub offset: u64,
    pub key: u32,
    pub _reserved: u32,
}

/// `IO_OP_DEVICE_CONTROL` / `IO_OP_INTERNAL_CONTROL` — buffered IOCTL (§17.4).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct IoDeviceControlRequest {
    pub abi_size: u16,
    pub flags: u16,
    pub ioctl_code: u32,
    pub file_handle: u64,
    pub input_buffer_id: u64,
    pub input_offset: u64,
    pub output_buffer_id: u64,
    pub output_offset: u64,
    pub input_len: u32,
    pub output_len: u32,
}

/// `IO_OP_CLEANUP` / `IO_OP_CLOSE` / `IO_OP_FLUSH` — operate on a file handle.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct IoFileRequest {
    pub abi_size: u16,
    pub flags: u16,
    pub _reserved: u32,
    pub file_handle: u64,
}

/// `IO_OP_CANCEL` — cancel an in-flight request by its id (§17.5).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct IoCancelRequest {
    pub abi_size: u16,
    pub flags: u16,
    pub _reserved: u32,
    pub request_id: u64,
}

/// `NAMED_PIPE_CREATE_PARAMETERS` or `MAILSLOT_CREATE_PARAMETERS`, in the WDK's x64 layout and
/// padded with zeros. The CREATE major says which one.
#[repr(transparent)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct CreateEndpointBlock(pub [u64; 5]);

/// Size of the parameters a CREATE major takes, if it takes any.
pub const fn create_endpoint_size(major: u8) -> Option<usize> {
    match major {
        crate::major::IRP_MJ_CREATE_NAMED_PIPE => Some(0x28),
        crate::major::IRP_MJ_CREATE_MAILSLOT => Some(0x18),
        _ => None,
    }
}

/// `IODRV_OP_DISPATCH_IRP` payload — an IRP projection for a driver peer (§16.4).
/// Variable parameters live after this header in the registered payload buffer.
/// `buffer_*` names the `AssociatedIrp.SystemBuffer` segment. The direct,
/// Type3, and user segments are optional transfer-method-specific buffers for
/// IOCTLs; offset zero with length zero means absent. `flags` packs the current
/// `IO_STACK_LOCATION.Flags` in bits 0..7 and `Control` in bits 8..15.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct IrpDispatchRequest {
    pub abi_version: u16,
    pub abi_size: u16,
    pub major: u8,
    pub minor: u8,
    /// Root-authenticated dispatch kind; see `IRP_DISPATCH_SUBSIDIARY_FILE_LIFECYCLE`.
    pub _reserved0: u16,
    pub flags: u32,
    /// Raw `Parameters.SetFile` control union. For rename/link this is the
    /// replace Boolean; for move-cluster it is the cluster count. Zero for
    /// every other major function.
    pub set_information_control: u32,
    pub target_domain_id: u64,
    pub target_domain_cookie: u64,
    pub provider_domain_id: u64,
    pub provider_cookie: u64,
    pub irp_id: u64,
    pub driver_id: u64,
    pub device_id: u64,
    pub file_id: u64,
    /// Canonical parent File for a handle-relative CREATE, or zero.
    pub related_file_id: u64,
    /// Canonical target-directory File for rename/link/move-cluster
    /// SET_INFORMATION, or zero.
    pub target_file_id: u64,
    pub buffer_id: u64,
    pub buffer_offset: u64,
    pub buffer_len: u32,
    pub direct_buffer_offset: u32,
    pub direct_buffer_len: u32,
    pub type3_input_offset: u32,
    pub type3_input_len: u32,
    pub user_buffer_offset: u32,
    pub user_buffer_len: u32,
    pub input_len: u32,
    pub output_len: u32,
    pub ioctl_code: u32,
    pub create_desired_access: u32,
    pub create_share_access: u32,
    pub create_disposition: u32,
    /// Current CREATE stack options, which a forwarding driver may change.
    pub create_options: u32,
    pub create_file_attributes: u32,
    pub create_ea_length: u32,
    /// Bytes occupied by the captured `FILE_GET_QUOTA_INFORMATION` chain.
    pub quota_sid_list_length: u32,
    /// Bytes occupied by the separately captured optional start SID.
    pub quota_start_sid_length: u32,
    /// Bytes occupied by a captured `FILE_GET_EA_INFORMATION` name list.
    pub ea_list_length: u32,
    /// Captured optional EA enumeration index. Presence is carried by `flags`.
    pub ea_index: u32,
    pub parameter_offset: u32,
    pub parameter_len: u32,
    pub stack_location: u32,
    pub stack_count: u32,
    /// Typed `Parameters.LockControl` values. Length is a value on this pointer-free wire; the
    /// Driver Host allocates the WDM `PLARGE_INTEGER` and publishes it as IRP auxiliary storage.
    pub lock_byte_offset: u64,
    pub lock_length: u64,
    pub lock_key: u32,
    /// Original canonical File CREATE options, independent of a forwarding driver's mutable
    /// stack `create_options`. Low 24 bits only; zero for non-CREATE majors.
    pub file_create_options: u32,
    /// Typed `Parameters.Read/Write` values. Length remains the direction-specific transfer extent.
    pub read_write_byte_offset: u64,
    pub read_write_key: u32,
    /// Captured CREATE case sensitivity as a Boolean, including named pipes and
    /// mailslots where `SL_CASE_SENSITIVE` is not projected. Zero for other majors.
    pub create_case_sensitive: u32,
    /// Initial scalar File-query byte count, bounded by `output_len`.
    /// PnP pointer-valued information stays in its separate typed transport.
    pub initial_information: u64,
    /// Typed POWER union scalars. Zero for every other major function.
    pub power_state_type: u32,
    pub power_state: u32,
    /// Raw `Parameters.Power.SystemContext`; zero for PoRequestPowerIrp.
    pub power_system_context: u32,
    /// Raw `Parameters.Power.ShutdownType`; zero for PoRequestPowerIrp.
    pub power_shutdown_type: u32,
    /// Exact accepted PDO relation generation for `_reserved0 == IRP_DISPATCH_SCSI_SRB`.
    /// Zero for every other dispatch kind.
    pub scsi_relation_generation: u64,
    /// Request-wide `IRP.Flags` chosen by the originator (paging, no-cache, synchronous API,
    /// mount completion). Buffer-method bits are derived by the Driver Host, never carried.
    pub irp_flags: u32,
    /// Bytes of the creator's self-relative security descriptor at the tail of a CREATE's input,
    /// after the name and the EAs. Zero when the creator named none, and for other majors.
    pub create_security_length: u32,
    /// Parameters of a named-pipe or mailslot CREATE. Zero for every other major function.
    pub create_endpoint: CreateEndpointBlock,
    /// The client security quality of service a CREATE's caller named, as one
    /// `nt_security::client_qos_word`. Zero when it named none, and for other majors.
    pub create_client_qos: u32,
    /// The status a PnP IRP carries when its driver gets it, as raw `NTSTATUS` bits. A driver
    /// that does not handle the minor code completes the IRP without changing it. Zero for
    /// other majors; see [`crate::valid_pnp_initial_status`].
    pub pnp_initial_status: u32,
    /// The client's own output address for a buffered control, which NT leaves in
    /// `Irp->UserBuffer`; see [`crate::valid_client_output_address`]. It names no memory in the
    /// driver's address space.
    pub client_output_address: u64,
}

impl IrpDispatchRequest {
    /// Structural validation only. The receiving kernel service must additionally compare these
    /// identities with the server-owned transport channel and its live domain registry.
    pub const fn has_well_formed_domain_route(&self) -> bool {
        self.target_domain_id != 0
            && self.target_domain_cookie != 0
            && ((self.provider_domain_id == 0) == (self.provider_cookie == 0))
    }
}

/// A generic I/O completion (spec §19). Mirrors the SURT CQE fields: `status` is
/// an `NTSTATUS` as `i32`, `information` is `IoStatus.Information` (bytes / result
/// value), `detail0`/`detail1` carry a handle or id per opcode.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Pod, Zeroable)]
pub struct IoReply {
    pub status: i32,
    pub flags: u32,
    pub information: u64,
    pub detail0: u64,
    pub detail1: u64,
}

// ---------------------------------------------------------------------------
// Compile-time layout guarantees (gap-free, so Pod holds).
// ---------------------------------------------------------------------------
const _: () = {
    use core::mem::{align_of, size_of};
    assert!(size_of::<IoOpenRequest>() == 28);
    assert!(size_of::<IoReadWriteRequest>() == 40);
    assert!(size_of::<IoDeviceControlRequest>() == 56);
    assert!(size_of::<IoFileRequest>() == 16);
    assert!(size_of::<IoCancelRequest>() == 16);
    assert!(size_of::<IrpDispatchRequest>() == 344);
    assert!(core::mem::offset_of!(IrpDispatchRequest, create_client_qos) == 328);
    assert!(core::mem::offset_of!(IrpDispatchRequest, irp_flags) == 280);
    assert!(core::mem::offset_of!(IrpDispatchRequest, create_endpoint) == 288);
    assert!(core::mem::offset_of!(IrpDispatchRequest, file_create_options) == 228);
    assert!(core::mem::offset_of!(IrpDispatchRequest, create_case_sensitive) == 244);
    assert!(core::mem::offset_of!(IrpDispatchRequest, initial_information) == 248);
    assert!(core::mem::offset_of!(IrpDispatchRequest, power_state_type) == 256);
    assert!(core::mem::offset_of!(IrpDispatchRequest, power_state) == 260);
    assert!(core::mem::offset_of!(IrpDispatchRequest, power_system_context) == 264);
    assert!(core::mem::offset_of!(IrpDispatchRequest, power_shutdown_type) == 268);
    assert!(size_of::<IoReply>() == 32);
    assert!(align_of::<IoReadWriteRequest>() == 8);
    assert!(align_of::<IrpDispatchRequest>() == 8);
};
