//! # `nt-io-abi` — the NT I/O Manager wire ABI
//!
//! Fixed-layout, `no_std`, allocation-free definitions shared across the I/O
//! Manager's client-facing service and its driver-peer dispatch: SURT opcodes,
//! request/reply payload structs, IRP major-function codes, IOCTL `CTL_CODE`
//! helpers, and the generation-protected I/O id types. No pointers, no `usize`,
//! no seL4 or Object Manager dependency — just the bytes on the wire. Path
//! payloads are UTF-16LE code units by definition.

#![no_std]

pub mod device_mutation;
pub mod device_pointer;
pub mod file_system_minor;
pub mod ioctl;
pub mod major;
pub mod mouse_input;
pub mod name_chunk;
pub mod opcodes;
pub mod power_dispatch;
pub mod power_report;
pub mod projection;
pub mod scsi_dma_authority;
pub mod wire;

pub use device_pointer::{DevicePointerOperation, DevicePointerReply, MalformedDevicePointerReply};

pub use projection::{
    DeviceObjectProjection, DriverObjectProjection, FileObjectProjection, IoStackLocationProjection,
};
pub use scsi_dma_authority::{
    select_scsi_coherent_controller, validate_scsi_coherent_authority, ScsiCoherentAlias,
    ScsiCoherentAuthority, ScsiCoherentProjection, ScsiControllerAuthority,
    ScsiControllerCandidate, SCSI_COHERENT_RECORD_KIND, SCSI_DMA_AUTHORITY_ALIASES,
    SCSI_DMA_AUTHORITY_BYTES, SCSI_DMA_AUTHORITY_SLOTS,
};
pub use wire::{
    create_endpoint_size, CreateEndpointBlock, IoCancelRequest, IoDeviceControlRequest,
    IoFileRequest, IoOpenRequest, IoReadWriteRequest, IoReply, IrpDispatchRequest,
};

/// ABI version of this wire contract; bumped on any incompatible change.
pub const IO_ABI_VERSION: u32 = 24;

/// Root-authenticated `IrpDispatchRequest._reserved0` value for a canonical subsidiary File
/// lifecycle IRP. Native retains an inline terminal until physical completion ACK.
pub const IRP_DISPATCH_SUBSIDIARY_FILE_LIFECYCLE: u16 = 1;
/// Root-authenticated, File-less `IRP_MJ_SCSI` payload. Its SRB is pointer-free on the wire.
pub const IRP_DISPATCH_SCSI_SRB: u16 = 2;
/// Root-authenticated METHOD_BUFFERED device control whose complete declared output buffer is
/// captured even if the provider reports zero IoStatus.Information.
pub const IRP_DISPATCH_BUFFERED_OUTPUT_CAPACITY: u16 = 3;

/// Root-authenticated METHOD_NEITHER device control whose caller reads the input buffer back
/// after the provider changed it. The provider keeps a snapshot of the input until the root has
/// copied and acknowledged it, so no other dispatch may ask for one.
pub const IRP_DISPATCH_MUTABLE_INPUT_RETURN: u16 = 4;
/// The retained Type3InputBuffer return occupies one preallocated page in the provider.
pub const MAX_MUTABLE_METHOD_NEITHER_INPUT: u32 = 4096;

/// Root-authenticated TDI request on a File. Its input and output are one block, which the
/// provider binds to its own addresses and uses in place.
pub const IRP_DISPATCH_TDI: u16 = 5;

pub const fn valid_tdi_dispatch(request: &IrpDispatchRequest) -> bool {
    request._reserved0 == IRP_DISPATCH_TDI
        && request.major == major::IRP_MJ_INTERNAL_DEVICE_CONTROL
        && request.minor != 0
        && request.file_id != 0
        && request.ioctl_code == 0
        && request.scsi_relation_generation == 0
        && request.input_len != 0
        && request.input_len == request.output_len
        && request.input_len == request.buffer_len
}

pub const fn valid_mutable_input_dispatch(request: &IrpDispatchRequest) -> bool {
    request._reserved0 == IRP_DISPATCH_MUTABLE_INPUT_RETURN
        && matches!(
            request.major,
            major::IRP_MJ_DEVICE_CONTROL | major::IRP_MJ_INTERNAL_DEVICE_CONTROL
        )
        && request.file_id == 0
        && request.scsi_relation_generation == 0
        && ioctl::method(request.ioctl_code) == ioctl::METHOD_NEITHER
        && request.output_len == 0
        && request.input_len != 0
        && request.input_len <= MAX_MUTABLE_METHOD_NEITHER_INPUT
}

pub const fn valid_buffered_output_capacity_dispatch(request: &IrpDispatchRequest) -> bool {
    request._reserved0 == IRP_DISPATCH_BUFFERED_OUTPUT_CAPACITY
        && matches!(
            request.major,
            major::IRP_MJ_DEVICE_CONTROL | major::IRP_MJ_INTERNAL_DEVICE_CONTROL
        )
        && request.scsi_relation_generation == 0
        && ioctl::method(request.ioctl_code) == ioctl::METHOD_BUFFERED
        && request.output_len != 0
        && request.buffer_len >= request.input_len
        && request.buffer_len >= request.output_len
}

/// Only a buffered control with an output buffer leaves the client's address in the IRP: the other
/// methods describe that buffer with an MDL, or with captured storage in `UserBuffer`.
pub const fn valid_client_output_address(request: &IrpDispatchRequest) -> bool {
    request.client_output_address == 0
        || (matches!(
            request.major,
            major::IRP_MJ_DEVICE_CONTROL
                | major::IRP_MJ_INTERNAL_DEVICE_CONTROL
                | major::IRP_MJ_FILE_SYSTEM_CONTROL
        ) && request._reserved0 == 0
            && ioctl::method(request.ioctl_code) == ioctl::METHOD_BUFFERED
            && request.output_len != 0)
}

#[cfg(test)]
mod mutable_input_tests {
    use super::*;

    fn request() -> IrpDispatchRequest {
        IrpDispatchRequest {
            _reserved0: IRP_DISPATCH_MUTABLE_INPUT_RETURN,
            major: major::IRP_MJ_INTERNAL_DEVICE_CONTROL,
            ioctl_code: ioctl::ctl_code(0x0f, 0x80, ioctl::METHOD_NEITHER, ioctl::FILE_ANY_ACCESS),
            input_len: 16,
            ..IrpDispatchRequest::default()
        }
    }

    #[test]
    fn only_a_fileless_neither_control_without_output_returns_its_input() {
        assert!(valid_mutable_input_dispatch(&request()));
        for change in [
            (|r| r.file_id = 1) as fn(&mut IrpDispatchRequest),
            |r| r.output_len = 1,
            |r| r.input_len = 0,
            |r| r.input_len = MAX_MUTABLE_METHOD_NEITHER_INPUT + 1,
            |r| r.ioctl_code &= !ioctl::METHOD_NEITHER,
            |r| r.major = major::IRP_MJ_READ,
        ] {
            let mut request = request();
            change(&mut request);
            assert!(!valid_mutable_input_dispatch(&request));
        }
    }

    /// iphlpapi's TCP entity query has the same shape. Nobody reads its input back, so it must
    /// not claim one of the provider's snapshots (#1141).
    #[test]
    fn an_ordinary_query_of_the_same_shape_returns_no_input() {
        let mut request = request();
        request._reserved0 = 0;
        assert!(!valid_mutable_input_dispatch(&request));
    }
}

#[cfg(test)]
mod client_output_address_tests {
    use super::*;

    #[test]
    fn only_a_buffered_control_with_output_names_the_clients_buffer() {
        let request = IrpDispatchRequest {
            major: major::IRP_MJ_DEVICE_CONTROL,
            ioctl_code: ioctl::ctl_code(0x12, 0, ioctl::METHOD_BUFFERED, ioctl::FILE_ANY_ACCESS),
            output_len: 40,
            client_output_address: 0x7fff_0000,
            ..IrpDispatchRequest::default()
        };
        assert!(valid_client_output_address(&request));
        for change in [
            (|r| r.major = major::IRP_MJ_READ) as fn(&mut IrpDispatchRequest),
            |r| r.output_len = 0,
            |r| r.ioctl_code |= ioctl::METHOD_NEITHER,
            |r| r.ioctl_code |= ioctl::METHOD_OUT_DIRECT,
            |r| r._reserved0 = IRP_DISPATCH_BUFFERED_OUTPUT_CAPACITY,
        ] {
            let mut refused = request;
            change(&mut refused);
            assert!(!valid_client_output_address(&refused));
            refused.client_output_address = 0;
            assert!(valid_client_output_address(&refused));
        }
    }
}

#[cfg(test)]
mod buffered_capture_tests {
    use super::*;

    #[test]
    fn capacity_capture_requires_buffered_device_control() {
        let mut request = IrpDispatchRequest {
            _reserved0: IRP_DISPATCH_BUFFERED_OUTPUT_CAPACITY,
            major: major::IRP_MJ_DEVICE_CONTROL,
            ioctl_code: ioctl::ctl_code(
                0x22,
                0x800,
                ioctl::METHOD_BUFFERED,
                ioctl::FILE_ANY_ACCESS,
            ),
            input_len: 12,
            output_len: 8,
            buffer_len: 12,
            ..IrpDispatchRequest::default()
        };
        assert!(valid_buffered_output_capacity_dispatch(&request));
        // A driver may name the File it opened, as the mount manager does (#1169).
        request.file_id = 1;
        assert!(valid_buffered_output_capacity_dispatch(&request));
        request.ioctl_code |= ioctl::METHOD_NEITHER;
        assert!(!valid_buffered_output_capacity_dispatch(&request));
        request.ioctl_code &= !ioctl::METHOD_NEITHER;
        request.major = major::IRP_MJ_READ;
        assert!(!valid_buffered_output_capacity_dispatch(&request));
    }
}

/// Validate original canonical File CREATE options separately from mutable stack options.
/// CREATE, named-pipe CREATE, and mailslot CREATE carry only the low 24 option bits and cannot
/// select both synchronous modes. This checks wire provenance, not full CREATE admission.
/// Other major functions must not carry initial File options.
pub const fn valid_file_create_options(major: u8, options: u32) -> bool {
    if major::is_create_major(major) {
        options & 0xff00_0000 == 0 && options & 0x30 != 0x30
    } else {
        options == 0
    }
}

/// Validate captured CREATE case provenance independently of mutable stack flags.
/// A forwarding driver may change its next stack's `SL_CASE_SENSITIVE` without
/// changing the File's original opened-case policy.
pub const fn valid_create_case_sensitive(major: u8, value: u32) -> bool {
    value <= 1 && (major::is_create_major(major) || value == 0)
}

/// Scalar initial `IoStatus.Information` is a bounded File-query byte count,
/// never a transported PnP pointer.
pub const fn valid_initial_information(
    major: u8,
    initial_information: u64,
    input_len: u32,
    output_len: u32,
) -> bool {
    if major == major::IRP_MJ_QUERY_INFORMATION {
        input_len == 0 && initial_information <= output_len as u64
    } else {
        initial_information == 0
    }
}

/// Only a PnP IRP names the status it starts with, and an IRP on its way to a driver is never
/// `STATUS_PENDING`.
pub const fn valid_pnp_initial_status(major: u8, initial_status: u32) -> bool {
    const STATUS_PENDING: u32 = 0x103;
    initial_status == 0 || major == major::IRP_MJ_PNP && initial_status != STATUS_PENDING
}

/// Whether native admission must seed the caller's output allocation. Nonbuffered device
/// controls retain untouched caller bytes even when Information describes only partial output.
/// Buffered controls keep their input staging buffer rather than overwriting it.
pub const fn initial_output_required(major: u8, control_code: u32, output_len: u32) -> bool {
    output_len != 0
        && (major == major::IRP_MJ_QUERY_INFORMATION
            || (matches!(
                major,
                major::IRP_MJ_DEVICE_CONTROL | major::IRP_MJ_INTERNAL_DEVICE_CONTROL
            ) && ioctl::method(control_code) != ioctl::METHOD_BUFFERED)
            || (major == major::IRP_MJ_FILE_SYSTEM_CONTROL
                && ioctl::method(control_code) == ioctl::METHOD_IN_DIRECT))
}

/// Validate the shape of a directory query or notification IRP. `code` is the query's information
/// class, which its file system judges, or the notification's completion filter. A query's input
/// is its pattern: nothing, or a `UNICODE_STRING` with its characters behind it.
pub const fn valid_directory_parameters(
    major_function: u8,
    minor_function: u8,
    stack_flags: u8,
    code: u32,
    input_length: u32,
) -> bool {
    const UNICODE_STRING_SIZE: u32 = 16;
    if major_function != major::IRP_MJ_DIRECTORY_CONTROL {
        return true;
    }
    match minor_function {
        0x01 => {
            stack_flags & !0x03 == 0
                && (input_length == 0
                    || input_length >= UNICODE_STRING_SIZE && input_length % 2 == 0)
        }
        0x02 => stack_flags & !0x01 == 0 && code != 0 && code & !0x0fff == 0 && input_length == 0,
        _ => false,
    }
}

/// Validate native byte-range lock parameters. Other major functions must not carry lock state.
pub const fn valid_lock_control_parameters(
    major_function: u8,
    minor_function: u8,
    stack_flags: u8,
    byte_offset: u64,
    length: u64,
    key: u32,
) -> bool {
    if major_function != major::IRP_MJ_LOCK_CONTROL {
        return byte_offset == 0 && length == 0 && key == 0;
    }
    match minor_function {
        1 => stack_flags & !0x03 == 0,
        2 => stack_flags == 0,
        _ => false,
    }
}

pub const fn valid_read_write_parameters(major_function: u8, byte_offset: u64, key: u32) -> bool {
    matches!(major_function, major::IRP_MJ_READ | major::IRP_MJ_WRITE)
        || (byte_offset == 0 && key == 0)
}

/// Validate the raw `IO_STACK_LOCATION.Parameters.SetFile` control union.
/// `information_class` is the class carried in `IrpDispatchRequest::ioctl_code`.
pub const fn valid_set_information_control(
    major_function: u8,
    information_class: u32,
    value: u32,
) -> bool {
    if major_function != major::IRP_MJ_SET_INFORMATION {
        return value == 0;
    }
    match information_class {
        10 | 11 => value <= 1,
        31 => true,
        _ => value == 0,
    }
}

/// Validate quota-specific IRP stack parameters against the major function and
/// the canonical combined auxiliary-buffer extent.
pub const fn valid_quota_parameters(
    major_function: u8,
    sid_list_length: u32,
    start_sid_length: u32,
    input_length: u32,
) -> bool {
    if major_function == major::IRP_MJ_QUERY_QUOTA {
        let start_offset = match sid_list_length.checked_add(3) {
            Some(length) => length & !3,
            None => return false,
        };
        match start_offset.checked_add(start_sid_length) {
            Some(length) => length == input_length,
            None => false,
        }
    } else {
        sid_list_length == 0 && start_sid_length == 0
    }
}

/// Validate query-EA-specific parameters against the canonical auxiliary
/// buffer extent. Other major functions must not carry EA query state.
pub const fn valid_ea_parameters(
    major_function: u8,
    ea_list_length: u32,
    ea_index: u32,
    input_length: u32,
) -> bool {
    if major_function == major::IRP_MJ_QUERY_EA {
        ea_list_length == input_length
    } else {
        ea_list_length == 0 && ea_index == 0
    }
}

/// Validate the class and buffer direction carried by native volume-information IRPs.
pub const fn valid_volume_information_parameters(
    major_function: u8,
    information_class: u32,
    input_length: u32,
    output_length: u32,
) -> bool {
    match major_function {
        major::IRP_MJ_QUERY_VOLUME_INFORMATION => {
            if input_length != 0 {
                return false;
            }
            let minimum = match information_class {
                1 => 24,
                3 => 24,
                4 => 8,
                5 => 16,
                6 => 48,
                7 => 32,
                8 => 64,
                9 => 12,
                _ => return false,
            };
            output_length >= minimum
        }
        major::IRP_MJ_SET_VOLUME_INFORMATION => {
            if output_length != 0 {
                return false;
            }
            let minimum = match information_class {
                2 => 8,
                6 => 48,
                8 => 64,
                _ => return false,
            };
            input_length >= minimum
        }
        _ => true,
    }
}

/// Generation bits in an I/O id (spec §9: high 24 gen / low 40 slot).
pub const IO_ID_GEN_BITS: u32 = 24;
/// Slot-index bits in an I/O id.
pub const IO_ID_SLOT_BITS: u32 = 40;

const GEN_MASK: u64 = (1u64 << IO_ID_GEN_BITS) - 1;
const SLOT_MASK: u64 = (1u64 << IO_ID_SLOT_BITS) - 1;

/// Declare a generation-protected `(generation, slot)` u64 id newtype.
macro_rules! io_id {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[repr(transparent)]
        #[derive(Copy, Clone, PartialEq, Eq, Hash, Default)]
        pub struct $name(pub u64);

        impl $name {
            /// The reserved null value.
            pub const NULL: $name = $name(0);

            /// Pack a `generation` (low [`IO_ID_GEN_BITS`]) and `slot` (low
            /// [`IO_ID_SLOT_BITS`]).
            #[inline]
            pub const fn new(generation: u32, slot: u64) -> $name {
                $name((((generation as u64) & GEN_MASK) << IO_ID_SLOT_BITS) | (slot & SLOT_MASK))
            }

            /// The generation field.
            #[inline]
            pub const fn generation(self) -> u32 {
                ((self.0 >> IO_ID_SLOT_BITS) & GEN_MASK) as u32
            }

            /// The slot-index field.
            #[inline]
            pub const fn slot(self) -> u64 {
                self.0 & SLOT_MASK
            }

            /// The raw packed value (as carried on the wire).
            #[inline]
            pub const fn raw(self) -> u64 {
                self.0
            }

            /// True if this is the reserved null value.
            #[inline]
            pub const fn is_null(self) -> bool {
                self.0 == 0
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(
                    f,
                    concat!(stringify!($name), "(gen={}, slot={})"),
                    self.generation(),
                    self.slot()
                )
            }
        }
    };
}

io_id! {
    /// Canonical I/O Manager driver-record id.
    DriverId
}
io_id! {
    /// Canonical I/O Manager device-record id.
    DeviceId
}
io_id! {
    /// Canonical I/O Manager file-record id.
    FileId
}
io_id! {
    /// Canonical I/O Manager IRP-record id.
    IrpId
}
io_id! {
    /// Generation-protected identity for one isolated hosted-driver address domain.
    HostedDomainId
}
io_id! {
    /// A client-facing I/O request id (correlates a submission + completion).
    IoRequestId
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    #[test]
    fn id_pack_roundtrip() {
        let id = IrpId::new(0x00AB_CDEF & (u32::MAX >> 8), 0x00FF_1234_5678 & SLOT_MASK);
        assert_eq!(id.generation(), 0x00AB_CDEF & (u32::MAX >> 8));
        assert_eq!(id.slot(), 0x00FF_1234_5678 & SLOT_MASK);
        assert!(!id.is_null());
        assert!(DeviceId::NULL.is_null());
        assert!(HostedDomainId::NULL.is_null());
        // Distinct newtypes with the same bit pattern are not interchangeable.
        assert_eq!(DriverId::new(3, 7).raw(), FileId::new(3, 7).raw());
    }

    #[test]
    fn opcode_ranges() {
        assert!(opcodes::is_client_opcode(opcodes::client::IO_OP_OPEN));
        assert!(!opcodes::is_client_opcode(
            opcodes::driver::IODRV_OP_DISPATCH_IRP
        ));
        assert!(opcodes::is_driver_opcode(
            opcodes::driver::IODRV_OP_DISPATCH_IRP
        ));
        assert!(opcodes::is_driver_opcode(
            opcodes::peer::IODRV_OP_COMPLETE_IRP
        ));
        assert!(!opcodes::is_driver_opcode(opcodes::client::IO_OP_PING));
    }

    #[test]
    fn ctl_code_pack_unpack() {
        // FILE_DEVICE_UNKNOWN=0x22, function 0x800, buffered, any access.
        let code = ioctl::ctl_code(0x22, 0x800, ioctl::METHOD_BUFFERED, ioctl::FILE_ANY_ACCESS);
        assert_eq!(ioctl::device_type(code), 0x22);
        assert_eq!(ioctl::function(code), 0x800);
        assert_eq!(ioctl::method(code), ioctl::METHOD_BUFFERED);
        assert_eq!(ioctl::access(code), ioctl::FILE_ANY_ACCESS);
    }

    #[test]
    fn major_codes() {
        assert_eq!(major::IRP_MJ_CREATE, 0);
        assert_eq!(major::IRP_MJ_DEVICE_CONTROL, 0x0e);
        assert_eq!(major::IRP_MJ_PNP, 0x1b);
        assert!(major::is_valid_major(major::IRP_MJ_PNP));
        assert!(!major::is_valid_major(major::IO_MAJOR_FUNCTION_COUNT as u8));
    }

    #[test]
    fn volume_information_parameters_match_native_classes_and_directions() {
        assert!(valid_volume_information_parameters(
            major::IRP_MJ_QUERY_VOLUME_INFORMATION,
            4,
            0,
            8,
        ));
        assert!(!valid_volume_information_parameters(
            major::IRP_MJ_QUERY_VOLUME_INFORMATION,
            2,
            0,
            8,
        ));
        assert!(valid_volume_information_parameters(
            major::IRP_MJ_SET_VOLUME_INFORMATION,
            2,
            8,
            0,
        ));
        assert!(!valid_volume_information_parameters(
            major::IRP_MJ_SET_VOLUME_INFORMATION,
            2,
            8,
            1,
        ));
        assert!(valid_volume_information_parameters(
            major::IRP_MJ_QUERY_INFORMATION,
            0,
            0,
            0,
        ));
    }

    #[test]
    fn set_information_control_union_is_class_specific() {
        assert!(valid_set_information_control(
            major::IRP_MJ_SET_INFORMATION,
            10,
            1
        ));
        assert!(!valid_set_information_control(
            major::IRP_MJ_SET_INFORMATION,
            10,
            2
        ));
        assert!(valid_set_information_control(
            major::IRP_MJ_SET_INFORMATION,
            31,
            u32::MAX
        ));
        assert!(!valid_set_information_control(
            major::IRP_MJ_SET_INFORMATION,
            32,
            1
        ));
        assert!(!valid_set_information_control(major::IRP_MJ_READ, 31, 1));
    }

    #[test]
    fn lock_control_parameters_are_minor_and_major_specific() {
        assert!(valid_lock_control_parameters(
            major::IRP_MJ_LOCK_CONTROL,
            1,
            0x03,
            0x1234,
            0x5678,
            9,
        ));
        assert!(valid_lock_control_parameters(
            major::IRP_MJ_LOCK_CONTROL,
            2,
            0,
            0x1234,
            0x5678,
            9,
        ));
        assert!(!valid_lock_control_parameters(
            major::IRP_MJ_LOCK_CONTROL,
            2,
            1,
            0,
            0,
            0,
        ));
        assert!(!valid_lock_control_parameters(
            major::IRP_MJ_READ,
            0,
            0,
            1,
            0,
            0,
        ));
    }

    #[test]
    fn read_write_parameters_are_major_specific() {
        assert!(valid_read_write_parameters(
            major::IRP_MJ_READ,
            0x1234_5678_9abc_def0,
            7,
        ));
        assert!(valid_read_write_parameters(
            major::IRP_MJ_WRITE,
            u64::MAX,
            u32::MAX,
        ));
        assert!(valid_read_write_parameters(major::IRP_MJ_CLOSE, 0, 0));
        assert!(!valid_read_write_parameters(
            major::IRP_MJ_LOCK_CONTROL,
            1,
            0,
        ));
    }

    #[test]
    fn directory_query_parameters_are_minor_flag_and_pattern_specific() {
        let valid = |minor, flags, class, input| {
            valid_directory_parameters(major::IRP_MJ_DIRECTORY_CONTROL, minor, flags, class, input)
        };
        assert!(valid(0x01, 0x03, 3, 0), "a query without a pattern");
        assert!(
            valid(0x01, 0x00, 37, 16),
            "an empty pattern is still a UNICODE_STRING"
        );
        assert!(valid(0x01, 0x01, 3, 18));
        assert!(!valid(0x01, 0x00, 3, 2), "less than a UNICODE_STRING");
        assert!(!valid(0x01, 0x00, 3, 19), "half a character");
        assert!(!valid(0x01, 0x04, 3, 0), "a start index has no wire field");
        assert!(!valid(0x03, 0x00, 3, 0));
    }

    #[test]
    fn directory_notify_parameters_are_minor_filter_and_flag_specific() {
        assert!(valid_directory_parameters(
            major::IRP_MJ_DIRECTORY_CONTROL,
            0x02,
            0x01,
            0x53,
            0,
        ));
        assert!(!valid_directory_parameters(
            major::IRP_MJ_DIRECTORY_CONTROL,
            0x02,
            0x02,
            1,
            0,
        ));
        assert!(!valid_directory_parameters(
            major::IRP_MJ_DIRECTORY_CONTROL,
            0x02,
            0,
            0,
            0,
        ));
        assert!(valid_directory_parameters(
            major::IRP_MJ_QUERY_INFORMATION,
            0,
            0,
            5,
            0,
        ));
    }

    #[test]
    fn wire_roundtrips_through_bytes() {
        let req = IoOpenRequest {
            abi_size: core::mem::size_of::<IoOpenRequest>() as u16,
            desired_access: 0x8000_0000,
            path_offset: 28,
            path_len_bytes: 24,
            ..Default::default()
        };
        let bytes = bytemuck::bytes_of(&req);
        let back: IoOpenRequest = bytemuck::pod_read_unaligned(bytes);
        assert_eq!(req, back);

        let irp = IrpDispatchRequest {
            abi_version: IO_ABI_VERSION as u16,
            abi_size: core::mem::size_of::<IrpDispatchRequest>() as u16,
            major: major::IRP_MJ_PNP,
            minor: 7,
            flags: 0x82_01,
            target_domain_id: HostedDomainId::new(2, 4).raw(),
            target_domain_cookie: 0x44,
            provider_domain_id: HostedDomainId::new(3, 5).raw(),
            provider_cookie: 0x55,
            irp_id: 0x100,
            driver_id: 0x200,
            device_id: 0x300,
            file_id: 0x400,
            related_file_id: 0x500,
            target_file_id: 0x600,
            set_information_control: 0x1234,
            quota_sid_list_length: 24,
            quota_start_sid_length: 12,
            ea_list_length: 16,
            ea_index: 7,
            stack_location: 1,
            stack_count: 3,
            ..Default::default()
        };
        let bytes = bytemuck::bytes_of(&irp);
        let back: IrpDispatchRequest = bytemuck::pod_read_unaligned(bytes);
        assert_eq!(irp, back);
    }

    #[test]
    fn initial_information_wire_appends_scalar_without_moving_existing_fields() {
        assert_eq!(IO_ABI_VERSION, 24);
        assert_eq!(core::mem::size_of::<IrpDispatchRequest>(), 344);
        assert_eq!(
            core::mem::offset_of!(IrpDispatchRequest, target_domain_id),
            16
        );
        assert_eq!(
            core::mem::offset_of!(IrpDispatchRequest, read_write_byte_offset),
            232
        );
        assert_eq!(
            core::mem::offset_of!(IrpDispatchRequest, initial_information),
            248
        );
        let request = IrpDispatchRequest {
            initial_information: 0x1234_5678_9abc_def0,
            ..Default::default()
        };
        let bytes = bytemuck::bytes_of(&request);
        assert_eq!(&bytes[248..256], &request.initial_information.to_le_bytes());
        assert_eq!(
            bytemuck::pod_read_unaligned::<IrpDispatchRequest>(bytes),
            request
        );
        assert!(bytemuck::try_pod_read_unaligned::<IrpDispatchRequest>(&bytes[..248]).is_err());
    }

    #[test]
    fn request_wide_irp_flags_append_without_moving_existing_fields() {
        assert_eq!(
            core::mem::offset_of!(IrpDispatchRequest, scsi_relation_generation),
            272
        );
        assert_eq!(core::mem::offset_of!(IrpDispatchRequest, irp_flags), 280);
        let request = IrpDispatchRequest {
            major: major::IRP_MJ_READ,
            irp_flags: 0x43,
            ..Default::default()
        };
        let bytes = bytemuck::bytes_of(&request);
        assert_eq!(&bytes[280..284], &0x43u32.to_le_bytes());
        assert_eq!(
            bytemuck::pod_read_unaligned::<IrpDispatchRequest>(bytes),
            request
        );
        assert!(bytemuck::try_pod_read_unaligned::<IrpDispatchRequest>(&bytes[..280]).is_err());
    }

    #[test]
    fn create_case_provenance_reuses_reserved_word_without_moving_query_information() {
        assert_eq!(core::mem::size_of::<IrpDispatchRequest>(), 344);
        assert_eq!(
            core::mem::offset_of!(IrpDispatchRequest, create_case_sensitive),
            244
        );
        assert_eq!(
            core::mem::offset_of!(IrpDispatchRequest, initial_information),
            248
        );
        let request = IrpDispatchRequest {
            abi_version: IO_ABI_VERSION as u16,
            abi_size: core::mem::size_of::<IrpDispatchRequest>() as u16,
            major: major::IRP_MJ_CREATE,
            flags: 0x80,
            create_case_sensitive: 1,
            ..Default::default()
        };
        let bytes = bytemuck::bytes_of(&request);
        assert_eq!(&bytes[244..248], &1u32.to_le_bytes());
        assert_eq!(&bytes[..2], &(IO_ABI_VERSION as u16).to_le_bytes());
        assert_eq!(
            bytemuck::pod_read_unaligned::<IrpDispatchRequest>(bytes),
            request
        );
        // ABI 13 cannot identify explicit case provenance.
        let old_request = IrpDispatchRequest {
            abi_version: 13,
            ..request
        };
        assert_ne!(old_request.abi_version, IO_ABI_VERSION as u16);
    }

    #[test]
    fn file_create_options_reuses_reserved_word_without_moving_other_fields() {
        assert_eq!(core::mem::size_of::<IrpDispatchRequest>(), 344);
        assert_eq!(
            core::mem::offset_of!(IrpDispatchRequest, file_create_options),
            228
        );
        assert_eq!(core::mem::offset_of!(IrpDispatchRequest, lock_key), 224);
        assert_eq!(
            core::mem::offset_of!(IrpDispatchRequest, read_write_byte_offset),
            232
        );
        assert_eq!(
            core::mem::offset_of!(IrpDispatchRequest, create_case_sensitive),
            244
        );
        assert_eq!(
            core::mem::offset_of!(IrpDispatchRequest, initial_information),
            248
        );
        let request = IrpDispatchRequest {
            abi_version: IO_ABI_VERSION as u16,
            abi_size: core::mem::size_of::<IrpDispatchRequest>() as u16,
            major: major::IRP_MJ_CREATE,
            create_options: 0x40,
            file_create_options: 0x0020_0026,
            ..Default::default()
        };
        assert!(valid_file_create_options(
            request.major,
            request.file_create_options
        ));
        let bytes = bytemuck::bytes_of(&request);
        assert_eq!(&bytes[228..232], &request.file_create_options.to_le_bytes());
        assert_eq!(&bytes[..2], &(IO_ABI_VERSION as u16).to_le_bytes());
        let decoded: IrpDispatchRequest = bytemuck::pod_read_unaligned(bytes);
        assert_eq!(decoded, request);
        assert_ne!(decoded.create_options, decoded.file_create_options);

        // ABI 14 cannot attest original File options.
        let old_request = IrpDispatchRequest {
            abi_version: 14,
            ..request
        };
        let old_decoded: IrpDispatchRequest =
            bytemuck::pod_read_unaligned(bytemuck::bytes_of(&old_request));
        assert_eq!(old_decoded.abi_size, request.abi_size);
        assert_ne!(old_decoded.abi_version, IO_ABI_VERSION as u16);
    }

    #[test]
    fn file_create_options_validates_every_bit_and_major_independently_of_stack_options() {
        for major in 0..=u8::MAX {
            let is_create = matches!(
                major,
                major::IRP_MJ_CREATE
                    | major::IRP_MJ_CREATE_NAMED_PIPE
                    | major::IRP_MJ_CREATE_MAILSLOT
            );
            assert!(valid_file_create_options(major, 0));
            for bit in 0..32 {
                for sync in [0, 0x10, 0x20, 0x30] {
                    let options = (1u32 << bit) | sync;
                    let expected = is_create && bit < 24 && options & 0x30 != 0x30;
                    assert_eq!(
                        valid_file_create_options(major, options),
                        expected,
                        "major={major:#x} options={options:#x}"
                    );
                }
            }
            for options in [0x00ff_ffcf, 0x00ff_ffdf, 0x00ff_ffef] {
                assert_eq!(valid_file_create_options(major, options), is_create);
            }
            assert!(!valid_file_create_options(major, 0x00ff_ffff));
            assert!(!valid_file_create_options(major, u32::MAX));
        }
    }

    #[test]
    fn create_case_provenance_validates_every_major_independently_of_stack_flags() {
        for major in 0..=u8::MAX {
            for value in [0, 1, 2, u32::MAX] {
                let expected = value <= 1
                    && match major {
                        major::IRP_MJ_CREATE
                        | major::IRP_MJ_CREATE_NAMED_PIPE
                        | major::IRP_MJ_CREATE_MAILSLOT => true,
                        _ => value == 0,
                    };
                assert_eq!(
                    valid_create_case_sensitive(major, value),
                    expected,
                    "major={major:#x} value={value:#x}"
                );
            }
        }
    }

    #[test]
    fn only_a_pnp_irp_starts_with_a_status() {
        assert!(valid_pnp_initial_status(major::IRP_MJ_PNP, 0));
        assert!(valid_pnp_initial_status(major::IRP_MJ_PNP, 0xc000_00bb));
        assert!(!valid_pnp_initial_status(major::IRP_MJ_PNP, 0x103));
        assert!(valid_pnp_initial_status(major::IRP_MJ_POWER, 0));
        assert!(!valid_pnp_initial_status(major::IRP_MJ_POWER, 0xc000_00bb));
    }

    #[test]
    fn initial_information_only_accepts_bounded_query_byte_counts() {
        assert!(valid_initial_information(
            major::IRP_MJ_QUERY_INFORMATION,
            0,
            0,
            0
        ));
        assert!(valid_initial_information(
            major::IRP_MJ_QUERY_INFORMATION,
            88,
            0,
            104
        ));
        assert!(valid_initial_information(
            major::IRP_MJ_QUERY_INFORMATION,
            u32::MAX as u64,
            0,
            u32::MAX
        ));
        assert!(!valid_initial_information(
            major::IRP_MJ_QUERY_INFORMATION,
            105,
            0,
            104
        ));
        assert!(!valid_initial_information(
            major::IRP_MJ_QUERY_INFORMATION,
            u64::MAX,
            0,
            u32::MAX
        ));
        assert!(!valid_initial_information(
            major::IRP_MJ_QUERY_INFORMATION,
            0,
            1,
            104
        ));
        for major in [
            major::IRP_MJ_PNP,
            major::IRP_MJ_READ,
            major::IRP_MJ_SET_INFORMATION,
        ] {
            assert!(valid_initial_information(major, 0, 0, 104));
            assert!(!valid_initial_information(major, 1, 0, 104));
        }
    }

    #[test]
    fn initial_output_required_preserves_buffered_control_input() {
        for control in 0..4 {
            assert!(initial_output_required(
                major::IRP_MJ_QUERY_INFORMATION,
                control,
                104
            ));
            assert!(!initial_output_required(
                major::IRP_MJ_QUERY_INFORMATION,
                control,
                0
            ));
            for major in [
                major::IRP_MJ_DEVICE_CONTROL,
                major::IRP_MJ_INTERNAL_DEVICE_CONTROL,
                major::IRP_MJ_FILE_SYSTEM_CONTROL,
            ] {
                assert_eq!(
                    initial_output_required(major, control, 16),
                    if major == major::IRP_MJ_FILE_SYSTEM_CONTROL {
                        control == ioctl::METHOD_IN_DIRECT
                    } else {
                        control != ioctl::METHOD_BUFFERED
                    }
                );
                assert!(!initial_output_required(major, control, 0));
            }
        }
        for major in [
            major::IRP_MJ_READ,
            major::IRP_MJ_WRITE,
            major::IRP_MJ_QUERY_VOLUME_INFORMATION,
            major::IRP_MJ_PNP,
        ] {
            assert!(!initial_output_required(
                major,
                ioctl::METHOD_IN_DIRECT,
                104
            ));
        }
    }

    #[test]
    fn quota_parameters_are_major_specific_and_overflow_checked() {
        assert!(valid_quota_parameters(
            major::IRP_MJ_QUERY_QUOTA,
            21,
            12,
            36
        ));
        assert!(!valid_quota_parameters(
            major::IRP_MJ_QUERY_QUOTA,
            21,
            12,
            33
        ));
        assert!(!valid_quota_parameters(
            major::IRP_MJ_QUERY_QUOTA,
            u32::MAX,
            1,
            0
        ));
        assert!(valid_quota_parameters(major::IRP_MJ_SET_QUOTA, 0, 0, 56));
        assert!(!valid_quota_parameters(major::IRP_MJ_SET_QUOTA, 8, 0, 56));
    }

    #[test]
    fn ea_parameters_are_query_major_specific() {
        assert!(valid_ea_parameters(major::IRP_MJ_QUERY_EA, 16, 7, 16));
        assert!(!valid_ea_parameters(major::IRP_MJ_QUERY_EA, 16, 7, 12));
        assert!(valid_ea_parameters(major::IRP_MJ_SET_EA, 0, 0, 32));
        assert!(!valid_ea_parameters(major::IRP_MJ_SET_EA, 16, 0, 32));
    }
}
