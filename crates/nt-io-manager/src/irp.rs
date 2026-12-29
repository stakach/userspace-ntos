//! IRP records, the IRP state machine, and I/O stack locations (spec §13).

use alloc::vec::Vec;

use nt_io_abi::{DeviceId, DriverId, FileId, IrpId};
use nt_status::NtStatus;
use nt_types::{AccessMask, ClientId};

use crate::create_endpoint::CreateEndpoint;
use crate::directory_control::DirectoryNotifyParameters;
use crate::ea::{QueryEaParameters, SetEaParameters};
use crate::file::{CreateOptions, ShareAccess};
use crate::lock_control::LockControlParameters;
use crate::quota::{QueryQuotaParameters, SetQuotaParameters};
use crate::file_security::{QuerySecurityParameters, SetSecurityParameters};
use crate::volume_information::{QueryVolumeInformationParameters, SetVolumeInformationParameters};

/// How a driver peer may touch a registered buffer.
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub enum BufferAccess {
    #[default]
    Read,
    Write,
    ReadWrite,
}

/// A reference to a SURT registered buffer (spec §14.1). Never a raw pointer —
/// validated (id/generation/bounds/rights) before dispatch.
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub struct IoBufferRef {
    pub buffer_id: u64,
    pub offset: u64,
    pub len: u32,
    pub input_len: u32,
    pub output_len: u32,
    pub access: BufferAccess,
}

/// Cancellation state of an IRP (spec §13.1, §18).
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub enum CancelState {
    #[default]
    NotCancelled,
    CancelRequested,
    Cancelled,
}

/// `IRP_MJ_CREATE` parameters.
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub struct CreateParameters {
    /// Captured Object Attributes case policy; independent of the CREATE major's stack flags.
    pub opened_case_sensitive: bool,
    pub desired_access: AccessMask,
    pub share_access: ShareAccess,
    pub create_options: CreateOptions,
    pub create_disposition: u32,
    pub file_attributes: u32,
    /// Bytes of `FILE_FULL_EA_INFORMATION` at the tail of the CREATE input buffer. Any preceding
    /// input bytes are the canonical FILE_OBJECT name used by an isolated WDM provider.
    pub ea_length: u32,
    /// Bytes of the creator's self-relative security descriptor, after the EAs.
    pub security_length: u32,
    /// The client security quality of service the creator named, as one
    /// `nt_security::client_qos_word`; zero when it named none.
    pub client_qos: u32,
    /// Canonical directory File retained by this File for a handle-relative CREATE.
    pub related_file: Option<FileId>,
    /// A pipe or mailslot server end with its parameters, or an ordinary file.
    pub endpoint: CreateEndpoint,
}

impl CreateParameters {
    /// The access a driver finds in its create request: the opener's, with every generic right
    /// replaced by the rights it stands for on a file.
    pub fn driver_desired_access(&self) -> u32 {
        nt_security::FILE_GENERIC_MAPPING.map(self.desired_access.bits())
    }

    /// The pipe or mailslot parameters for a CREATE of this major, which must agree with them.
    pub fn endpoint_block(&self, major: u8) -> Result<nt_io_abi::CreateEndpointBlock, NtStatus> {
        if self.endpoint.major() != major {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(self.endpoint.block())
    }

    /// NT only sets SL_CASE_SENSITIVE for ordinary CREATE, not pipe or mailslot CREATE.
    pub fn case_sensitive_stack_flags(&self, major: u8) -> StackFlags {
        if major == nt_io_abi::major::IRP_MJ_CREATE && self.opened_case_sensitive {
            StackFlags::CASE_SENSITIVE
        } else {
            StackFlags::empty()
        }
    }
}

/// `IRP_MJ_READ` / `IRP_MJ_WRITE` parameters.
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub struct ReadWriteParameters {
    pub length: u32,
    pub key: u32,
    pub offset: u64,
}

/// `IRP_MJ_DEVICE_CONTROL` / `IRP_MJ_INTERNAL_DEVICE_CONTROL` parameters.
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub struct DeviceControlParameters {
    pub ioctl_code: u32,
    pub input_len: u32,
    pub output_len: u32,
    /// The caller's own output address, or zero when no client supplied one. A driver sees it in
    /// `Irp->UserBuffer` of a buffered control and may compute with it. It is never memory here.
    pub output_address: u64,
}

impl DeviceControlParameters {
    /// The address NT leaves in `Irp->UserBuffer`: a buffered control's output buffer. The other
    /// methods hand the driver that buffer itself, captured.
    pub const fn client_output_address(&self) -> u64 {
        if self.output_len != 0
            && nt_io_abi::ioctl::method(self.ioctl_code) == nt_io_abi::ioctl::METHOD_BUFFERED
        {
            self.output_address
        } else {
            0
        }
    }
}

/// `IRP_MJ_QUERY_INFORMATION` parameters.
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub struct InformationParameters {
    pub info_class: u32,
    pub length: u32,
}

/// `IRP_MJ_SET_INFORMATION` parameters.
///
/// Rename, link, and move-cluster requests may retain a second canonical File
/// representing the target directory. This is the I/O Manager identity behind
/// the WDM `Parameters.SetFile.FileObject`; it is never a caller handle or
/// pointer.
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub enum SetInformationControl {
    #[default]
    None,
    ReplaceIfExists(bool),
    ClusterCount(u32),
}

impl SetInformationControl {
    pub const fn valid_for_class(self, info_class: u32) -> bool {
        match (info_class, self) {
            (10 | 11, Self::ReplaceIfExists(_)) | (31, Self::ClusterCount(_)) => true,
            (10 | 11 | 31, _) => false,
            (_, Self::None) => true,
            _ => false,
        }
    }

    pub const fn wire_value(self) -> u32 {
        match self {
            Self::None => 0,
            Self::ReplaceIfExists(value) => value as u32,
            Self::ClusterCount(value) => value,
        }
    }

    pub const fn replace_if_exists(self) -> bool {
        matches!(self, Self::ReplaceIfExists(true))
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub struct SetInformationParameters {
    pub info_class: u32,
    pub length: u32,
    pub target_file: Option<FileId>,
    pub control: SetInformationControl,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct PnpStartParameters {
    pub raw_resource_list_len: u32,
    pub translated_resource_list_len: u32,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct PnpParameters {
    pub minor: u8,
    kind: PnpParameterKind,
    initial_status: NtStatus,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
enum PnpParameterKind {
    Lifecycle,
    Start(PnpStartParameters),
    QueryDeviceRelations { relation_type: u32 },
    QueryId { id_type: u32 },
    QueryDeviceText { text_type: u32, locale_id: u32 },
    QueryInformation,
    QueryCapabilities,
    FilterResourceRequirements { input_len: u32 },
}

impl PnpParameters {
    pub fn lifecycle(minor: u8) -> Result<Self, NtStatus> {
        if minor == nt_pnp_abi::IRP_MN_START_DEVICE || !Self::is_lifecycle_minor(minor) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(Self {
            initial_status: NtStatus::NOT_SUPPORTED,
            minor,
            kind: PnpParameterKind::Lifecycle,
        })
    }

    pub fn start(
        raw_resource_list_len: u32,
        translated_resource_list_len: u32,
    ) -> Result<Self, NtStatus> {
        if (raw_resource_list_len == 0) != (translated_resource_list_len == 0)
            || raw_resource_list_len
                .checked_add(translated_resource_list_len)
                .is_none()
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(Self {
            initial_status: NtStatus::NOT_SUPPORTED,
            minor: nt_pnp_abi::IRP_MN_START_DEVICE,
            kind: PnpParameterKind::Start(PnpStartParameters {
                raw_resource_list_len,
                translated_resource_list_len,
            }),
        })
    }

    pub const fn query_device_relations(relation_type: u32) -> Self {
        Self {
            initial_status: NtStatus::NOT_SUPPORTED,
            minor: nt_pnp_abi::IRP_MN_QUERY_DEVICE_RELATIONS,
            kind: PnpParameterKind::QueryDeviceRelations { relation_type },
        }
    }

    pub const fn query_id(id_type: u32) -> Self {
        Self {
            initial_status: NtStatus::NOT_SUPPORTED,
            minor: nt_pnp_abi::IRP_MN_QUERY_ID,
            kind: PnpParameterKind::QueryId { id_type },
        }
    }

    pub const fn query_device_text(text_type: u32, locale_id: u32) -> Self {
        Self {
            initial_status: NtStatus::NOT_SUPPORTED,
            minor: nt_pnp_abi::IRP_MN_QUERY_DEVICE_TEXT,
            kind: PnpParameterKind::QueryDeviceText {
                text_type,
                locale_id,
            },
        }
    }

    /// Construct a PnP query whose result is returned through `IoStatus.Information` and whose
    /// stack-location parameter union is empty.
    pub fn query_information(minor: u8) -> Result<Self, NtStatus> {
        if !matches!(
            minor,
            nt_pnp_abi::IRP_MN_QUERY_RESOURCES
                | nt_pnp_abi::IRP_MN_QUERY_RESOURCE_REQUIREMENTS
                | nt_pnp_abi::IRP_MN_QUERY_PNP_DEVICE_STATE
                | nt_pnp_abi::IRP_MN_QUERY_BUS_INFORMATION
        ) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(Self {
            initial_status: NtStatus::NOT_SUPPORTED,
            minor,
            kind: PnpParameterKind::QueryInformation,
        })
    }

    /// Construct `IRP_MN_QUERY_CAPABILITIES`, whose stack parameter points to an initialized
    /// request-owned `DEVICE_CAPABILITIES` buffer that the driver mutates in place.
    pub const fn query_capabilities() -> Self {
        Self {
            initial_status: NtStatus::NOT_SUPPORTED,
            minor: nt_pnp_abi::IRP_MN_QUERY_CAPABILITIES,
            kind: PnpParameterKind::QueryCapabilities,
        }
    }

    /// Construct `IRP_MN_FILTER_RESOURCE_REQUIREMENTS`. The input extent is the complete native
    /// requirements list referenced by both the stack location and the initial IoStatus pointer.
    pub fn filter_resource_requirements(input_len: u32) -> Result<Self, NtStatus> {
        if input_len == 0 {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(Self {
            initial_status: NtStatus::NOT_SUPPORTED,
            minor: nt_pnp_abi::IRP_MN_FILTER_RESOURCE_REQUIREMENTS,
            kind: PnpParameterKind::FilterResourceRequirements { input_len },
        })
    }

    /// The status the IRP carries when it reaches its driver. The PnP manager starts every
    /// request at `STATUS_NOT_SUPPORTED`; a request passed down keeps what the upper driver set.
    pub const fn with_initial_status(self, initial_status: NtStatus) -> Self {
        Self { initial_status, ..self }
    }

    pub const fn initial_status(self) -> NtStatus {
        self.initial_status
    }

    pub const fn start_parameters(self) -> Option<PnpStartParameters> {
        match self.kind {
            PnpParameterKind::Start(start) => Some(start),
            _ => None,
        }
    }

    pub(crate) fn has_status_only_result(self) -> bool {
        match self.kind {
            PnpParameterKind::Start(_) => self.minor == nt_pnp_abi::IRP_MN_START_DEVICE,
            PnpParameterKind::Lifecycle => Self::is_lifecycle_minor(self.minor),
            PnpParameterKind::QueryInformation =>
                self.minor == nt_pnp_abi::IRP_MN_QUERY_PNP_DEVICE_STATE,
            _ => false,
        }
    }

    pub const fn relation_type(self) -> Option<u32> {
        match self.kind {
            PnpParameterKind::QueryDeviceRelations { relation_type } => Some(relation_type),
            _ => None,
        }
    }

    pub const fn id_type(self) -> Option<u32> {
        match self.kind {
            PnpParameterKind::QueryId { id_type } => Some(id_type),
            _ => None,
        }
    }

    pub const fn device_text(self) -> Option<(u32, u32)> {
        match self.kind {
            PnpParameterKind::QueryDeviceText {
                text_type,
                locale_id,
            } => Some((text_type, locale_id)),
            _ => None,
        }
    }

    /// Minor-specific words carried separately from the buffered payload.
    pub const fn wire_parameter_words(self) -> (u32, u32) {
        match self.kind {
            PnpParameterKind::Start(start) => (
                start.raw_resource_list_len,
                start.translated_resource_list_len,
            ),
            PnpParameterKind::QueryDeviceText {
                text_type,
                locale_id,
            } => (text_type, locale_id),
            _ => (0, 0),
        }
    }

    pub const fn filter_resource_requirements_len(self) -> Option<u32> {
        match self.kind {
            PnpParameterKind::FilterResourceRequirements { input_len } => Some(input_len),
            _ => None,
        }
    }

    pub const fn wire_argument(self) -> Option<u32> {
        match self.kind {
            PnpParameterKind::QueryDeviceRelations { relation_type } => Some(relation_type),
            PnpParameterKind::QueryId { id_type } => Some(id_type),
            _ => None,
        }
    }

    pub fn input_len(self) -> u32 {
        match self.kind {
            PnpParameterKind::Start(start) => start
                .raw_resource_list_len
                .checked_add(start.translated_resource_list_len)
                .expect("validated PnP START extents overflowed"),
            PnpParameterKind::QueryCapabilities => nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE as u32,
            PnpParameterKind::FilterResourceRequirements { input_len } => input_len,
            _ => 0,
        }
    }

    pub fn output_len(self) -> u32 {
        match self.kind {
            PnpParameterKind::QueryCapabilities => nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE as u32,
            _ => 0,
        }
    }

    pub fn payload_len(self) -> u32 {
        self.input_len().max(self.output_len())
    }

    fn is_lifecycle_minor(minor: u8) -> bool {
        matches!(
            minor,
            nt_pnp_abi::IRP_MN_QUERY_REMOVE_DEVICE
                | nt_pnp_abi::IRP_MN_REMOVE_DEVICE
                | nt_pnp_abi::IRP_MN_CANCEL_REMOVE_DEVICE
                | nt_pnp_abi::IRP_MN_STOP_DEVICE
                | nt_pnp_abi::IRP_MN_QUERY_STOP_DEVICE
                | nt_pnp_abi::IRP_MN_CANCEL_STOP_DEVICE
                | nt_pnp_abi::IRP_MN_SURPRISE_REMOVAL
        )
    }
}

/// The per-major parameter payload of an I/O stack location (spec §13.3). Only
/// the v0.1 variants are functional; the rest route to `STATUS_NOT_SUPPORTED`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub enum IoParameters {
    Create(CreateParameters),
    Cleanup,
    Close,
    Read(ReadWriteParameters),
    Write(ReadWriteParameters),
    DeviceControl(DeviceControlParameters),
    InternalDeviceControl(DeviceControlParameters),
    Scsi(crate::scsi_srb_transport::ScsiParameters),
    Tdi(TdiParameters),
    FlushBuffers,
    Shutdown,
    QueryInformation(InformationParameters),
    SetInformation(SetInformationParameters),
    QueryEa(QueryEaParameters),
    SetEa(SetEaParameters),
    QueryQuota(QueryQuotaParameters),
    SetQuota(SetQuotaParameters),
    QueryVolumeInformation(QueryVolumeInformationParameters),
    SetVolumeInformation(SetVolumeInformationParameters),
    QuerySecurity(QuerySecurityParameters),
    SetSecurity(SetSecurityParameters),
    QueryDirectory(crate::DirectoryQueryParameters),
    NotifyDirectory(DirectoryNotifyParameters),
    LockControl(LockControlParameters),
    Pnp(PnpParameters),
    Power(crate::power_irp_request::PowerParameters),
    #[default]
    Unsupported,
}

/// A TDI request in the form of [`crate::tdi_image`]. The block is both input and output.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TdiParameters {
    pub minor: u8,
    pub image_len: u32,
}

impl IoParameters {
    /// The minor code of the request's stack location.
    pub fn minor(&self) -> u8 {
        match self {
            IoParameters::Pnp(p) => p.minor,
            IoParameters::Power(p) => p.minor(),
            IoParameters::LockControl(p) => p.minor,
            IoParameters::NotifyDirectory(_) => crate::IRP_MN_NOTIFY_CHANGE_DIRECTORY,
            IoParameters::QueryDirectory(_) => crate::IRP_MN_QUERY_DIRECTORY,
            IoParameters::Tdi(p) => p.minor,
            _ => 0,
        }
    }

    /// The input/output extents represented inside a buffered SystemBuffer for
    /// normal I/O Manager request builders.
    pub fn buffered_lengths(&self, system_buffer_len: usize) -> (u32, u32) {
        let cap = system_buffer_len.min(u32::MAX as usize) as u32;
        match self {
            IoParameters::Read(p) => (0, p.length.min(cap)),
            IoParameters::Write(p) => (p.length.min(cap), 0),
            IoParameters::DeviceControl(p) | IoParameters::InternalDeviceControl(p) => {
                (p.input_len.min(cap), p.output_len.min(cap))
            }
            IoParameters::Scsi(p) => {
                let transfer = p.data_length.saturating_add(u32::from(p.sense_length));
                (transfer.min(cap), transfer.saturating_add(64 + 0x58).min(cap))
            }
            IoParameters::Tdi(p) => (p.image_len.min(cap), p.image_len.min(cap)),
            IoParameters::QueryInformation(p) => (0, p.length.min(cap)),
            IoParameters::SetInformation(p) => (p.length.min(cap), 0),
            IoParameters::QueryEa(p) => (p.ea_list_length.min(cap), p.length.min(cap)),
            IoParameters::SetEa(p) => (p.length.min(cap), 0),
            IoParameters::QueryQuota(p) => (
                p.input_length().unwrap_or(u32::MAX).min(cap),
                p.length.min(cap),
            ),
            IoParameters::SetQuota(p) => (p.length.min(cap), 0),
            IoParameters::QueryVolumeInformation(p) => (0, p.length.min(cap)),
            IoParameters::SetVolumeInformation(p) => (p.length.min(cap), 0),
            IoParameters::QuerySecurity(p) => (0, p.length.min(cap)),
            IoParameters::SetSecurity(p) => (p.length.min(cap), 0),
            IoParameters::QueryDirectory(p) => (0, p.length.min(cap)),
            IoParameters::NotifyDirectory(p) => (0, p.length.min(cap)),
            IoParameters::LockControl(_) => (0, 0),
            IoParameters::Pnp(p) => (p.input_len().min(cap), p.output_len().min(cap)),
            _ => (0, 0),
        }
    }
}

bitflags::bitflags! {
    /// `SL_*` stack-location flags.
    #[repr(transparent)]
    #[derive(Copy, Clone, PartialEq, Eq, Hash, Debug, Default)]
    pub struct StackFlags: u8 {
        const FORCE_ACCESS_CHECK = 0x01;
        const OPEN_PAGING_FILE = 0x02;
        const OPEN_TARGET_DIRECTORY = 0x04;
        const STOP_ON_SYMLINK = 0x08;
        const CASE_SENSITIVE = 0x80;
        // Query-directory/query-EA/query-quota interpretations of the same
        // per-major IO_STACK_LOCATION flag byte.
        const RESTART_SCAN = 0x01;
        const RETURN_SINGLE_ENTRY = 0x02;
        const INDEX_SPECIFIED = 0x04;
        const RETURN_ON_DISK_ENTRIES_ONLY = 0x08;
        const NO_CURSOR_UPDATE = 0x10;
        const WATCH_TREE = 0x01;
    }
}

bitflags::bitflags! {
    /// `SL_*` stack-location control (completion routing).
    #[repr(transparent)]
    #[derive(Copy, Clone, PartialEq, Eq, Hash, Debug, Default)]
    pub struct StackControl: u8 {
        const INVOKE_ON_SUCCESS = 0x40;
        const INVOKE_ON_ERROR = 0x80;
        const INVOKE_ON_CANCEL = 0x20;
        const PENDING_RETURNED = 0x01;
        const ERROR_RETURNED = 0x02;
    }
}

/// One I/O stack location (spec §13.3) — the per-driver view of an IRP.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IoStackLocation {
    pub driver_id: DriverId,
    pub major: u8,
    pub minor: u8,
    pub flags: StackFlags,
    pub control: StackControl,
    pub device_id: DeviceId,
    pub file_id: Option<FileId>,
    pub parameters: IoParameters,
}

impl IoStackLocation {
    /// A stack location for `major` targeting `device_id`.
    pub fn new(
        driver_id: DriverId,
        major: u8,
        device_id: DeviceId,
        file_id: Option<FileId>,
    ) -> Self {
        Self {
            driver_id,
            major,
            minor: 0,
            flags: StackFlags::empty(),
            control: StackControl::empty(),
            device_id,
            file_id,
            parameters: IoParameters::Unsupported,
        }
    }
}

/// IRP lifecycle state (spec §13.2). Allowed transitions are explicit + tested.
#[derive(Copy, Clone, PartialEq, Eq, Debug, Default)]
pub enum IrpState {
    #[default]
    Allocated,
    Initialized,
    Queued,
    Dispatched,
    Pending,
    /// Backend entry occurred, but the I/O manager could not observe a trustworthy outer return.
    /// The canonical identity remains live as a teardown barrier and accepts no later completion.
    Indeterminate,
    CancelRequested,
    Completing,
    Completed,
    Cancelled,
    Failed,
    Freed,
}

impl IrpState {
    /// Whether `self -> next` is an allowed transition (spec §13.2).
    pub fn can_transition_to(self, next: IrpState) -> bool {
        use IrpState::*;
        matches!(
            (self, next),
            (Allocated, Initialized)
                | (Initialized, Queued | Dispatched | Completing | Cancelled | Failed)
                | (Queued, Dispatched | Cancelled | Failed)
                | (
                    Dispatched,
                    Pending | Indeterminate | Completing | Cancelled | Failed
                )
                | (
                    Pending,
                    CancelRequested | Completing | Completed | Cancelled | Failed
                )
                | (CancelRequested, Completing | Cancelled | Completed | Failed)
                | (Completing, Completed | Failed)
                | (Completed | Cancelled | Failed, Freed)
        )
    }

    /// A terminal state (no further transitions except to `Freed`).
    pub fn is_final(self) -> bool {
        matches!(
            self,
            IrpState::Completed | IrpState::Cancelled | IrpState::Failed | IrpState::Freed
        )
    }
}

/// Provenance of an asynchronous terminal result retained by the I/O manager.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum IrpCompletionOrigin {
    /// The owning driver backend published a genuine terminal completion.
    Driver,
    /// The I/O manager synthesized failure after losing the driver transport.
    TransportFault,
    /// The detached owner proved the backend was never entered and completed with a failure.
    NoBackendEntry,
}

/// Immutable identity of the request bytes copied into an IRP's system buffer before dispatch.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct RequestInputFingerprint {
    pub len: u32,
    pub digest: u64,
}

pub fn request_input_fingerprint(input: &[u8]) -> RequestInputFingerprint {
    RequestInputFingerprint {
        len: input.len().min(u32::MAX as usize) as u32,
        digest: input.iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
        }),
    }
}

/// Canonical I/O Manager IRP record (spec §13.1). Lives only in the I/O Manager;
/// driver peers receive a projection, never this.
pub struct IrpRecord {
    pub id: IrpId,
    pub client_id: ClientId,
    /// Immutable driver identity at the request origin. For device requests this is the driver
    /// that owns `origin_device_id`; driver-directed requests use their explicit target.
    pub origin_driver_id: DriverId,
    pub file_id: Option<FileId>,
    /// Immutable device identity at the request origin. The current target lives in the active
    /// stack location and may differ when an attached filter is above this device.
    pub origin_device_id: DeviceId,
    pub origin_major: u8,
    pub origin_minor: u8,
    /// Immutable relation type for an externally owned QUERY_DEVICE_RELATIONS IRP.
    pub(crate) origin_pnp_relation_type: Option<u32>,
    /// Original CREATE File-body provenance, committed only by canonical IRP admission.
    pub(crate) create_case_sensitive: bool,
    /// Original canonical File options, independent of a filter's current CREATE stack.
    pub(crate) file_create_options: u32,
    /// Transfer method captured at admission, independent of a lower driver's stack parameters.
    pub(crate) device_control_method: Option<u32>,
    pub state: IrpState,
    pub status: NtStatus,
    pub information: u64,
    /// Driver-owned context captured by the terminal CREATE result.
    pub completion_file_context: Option<u64>,
    pub completion_origin: Option<IrpCompletionOrigin>,
    /// The output of a later synchronous return the I/O Manager published as this IRP's
    /// completion (#420). The manager, not a backend, holds it until acknowledgement.
    pub(crate) returned_output: Option<Vec<u8>>,
    /// One-shot authority consumed when an external PnP owner claims the terminal stack receipt.
    pub(crate) external_pnp_terminal_receipt_claimed: bool,
    /// A detached dispatch owns retirement; ordinary free/ACK cannot consume it across IPC.
    pub(crate) detached_file_owner: bool,
    /// Lower File lifecycle IRP owned by an entered outer IRP; never mutates the File state.
    pub(crate) subsidiary_file_lifecycle: Option<IrpId>,
    pub(crate) completion_ack_reservation: Option<crate::completion_ack::CompletionAckReservation>,
    pub(crate) detached_file_intent: crate::detached_file_irp::ExternalFileIrpIntent,
    pub stack: Vec<IoStackLocation>,
    pub current_location: u8,
    pub buffer: Option<IoBufferRef>,
    request_input_fingerprint: Option<RequestInputFingerprint>,
    pub cancel: CancelState,
    pub user_data: u64,
    /// Requesting thread identity used by NT's thread-scoped cancellation contract.
    pub requestor_tid: u64,
    /// Request-wide `IRP.Flags`, fixed by the originator at admission.
    pub(crate) request_flags: crate::irp_request_flags::IrpRequestFlags,
}

impl IrpRecord {
    /// A freshly-allocated IRP for `major` on `device_id` (id filled in by the
    /// store's caller). Starts `Allocated`, status `STATUS_PENDING`.
    pub fn new(
        client_id: ClientId,
        device_id: DeviceId,
        file_id: Option<FileId>,
        major: u8,
    ) -> Self {
        Self {
            id: IrpId::NULL,
            client_id,
            origin_driver_id: DriverId::NULL,
            file_id,
            origin_device_id: device_id,
            origin_major: major,
            origin_minor: 0,
            origin_pnp_relation_type: None,
            create_case_sensitive: false,
            file_create_options: 0,
            device_control_method: None,
            state: IrpState::Allocated,
            status: NtStatus::PENDING,
            information: 0,
            completion_file_context: None,
            completion_origin: None,
            returned_output: None,
            external_pnp_terminal_receipt_claimed: false,
            detached_file_owner: false,
            subsidiary_file_lifecycle: None,
            completion_ack_reservation: None,
            detached_file_intent: crate::detached_file_irp::ExternalFileIrpIntent::default(),
            stack: Vec::new(),
            current_location: 0,
            buffer: None,
            request_input_fingerprint: None,
            cancel: CancelState::NotCancelled,
            user_data: 0,
            requestor_tid: 0,
            request_flags: crate::irp_request_flags::IrpRequestFlags::NONE,
        }
    }

    /// The request-wide `IRP.Flags` every driver in the stack observes.
    pub fn request_flags(&self) -> crate::irp_request_flags::IrpRequestFlags {
        self.request_flags
    }

    /// File-body case policy committed by initial admission, not the driver's current stack flag.
    pub(crate) fn create_case_sensitive(&self) -> bool {
        self.create_case_sensitive
    }

    pub(crate) fn file_create_options(&self) -> u32 {
        self.file_create_options
    }

    /// Return the identity captured before the request was visible to a driver.
    pub fn request_input_fingerprint(&self) -> Option<RequestInputFingerprint> {
        self.request_input_fingerprint
    }

    pub(crate) fn set_request_input_fingerprint(&mut self, input: &[u8]) {
        self.request_input_fingerprint = Some(request_input_fingerprint(input));
    }

    /// Advance the IRP state if the transition is allowed. Returns whether it
    /// was applied.
    pub fn transition(&mut self, next: IrpState) -> bool {
        if self.state.can_transition_to(next) {
            self.state = next;
            true
        } else {
            false
        }
    }

    /// Undo dispatch admission only when the PnP backend certified that it did not enter.
    /// The ordinary state machine deliberately has no Dispatched -> Initialized edge: an
    /// entered or uncertain IRP may never regain dispatch authority.
    pub(crate) fn restore_prepared_pnp_after_no_entry(&mut self, location: u8) -> bool {
        if self.origin_major != nt_io_abi::major::IRP_MJ_PNP
            || self.file_id.is_some()
            || self.state != IrpState::Dispatched
            || self.current_location != location
            || self.completion_origin.is_some()
            || self.returned_output.is_some()
            || self.external_pnp_terminal_receipt_claimed
            || self.cancel != CancelState::NotCancelled
        {
            return false;
        }
        self.state = IrpState::Initialized;
        true
    }

    /// The current (top-of-stack) I/O stack location, if any.
    pub fn current_stack(&self) -> Option<&IoStackLocation> {
        self.stack.get(self.current_location as usize)
    }

    pub(crate) fn has_external_retirement_owner(&self) -> bool {
        self.detached_file_owner || self.completion_ack_reservation.is_some()
    }

    /// Publish the next lower stack location and advance ownership. The caller must own the current
    /// frame, while the supplied frame must preserve the precomputed lower driver/device/File
    /// identity. Stale, skipped, or cross-stack forwarding is rejected without changing the cursor.
    pub fn handoff_to_next_stack(
        &mut self,
        caller: DriverId,
        next_stack: IoStackLocation,
    ) -> Result<&IoStackLocation, NtStatus> {
        if self.has_external_retirement_owner() {
            return Err(NtStatus::INVALID_DEVICE_REQUEST);
        }
        let current = self.current_stack().ok_or(NtStatus::INVALID_PARAMETER)?;
        if current.driver_id != caller {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let next = self
            .current_location
            .checked_add(1)
            .ok_or(NtStatus::INVALID_PARAMETER)?;
        let expected = self
            .stack
            .get(next as usize)
            .ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
        if next_stack.driver_id != expected.driver_id
            || next_stack.device_id != expected.device_id
            || next_stack.file_id != expected.file_id
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        self.stack[next as usize] = next_stack;
        self.current_location = next;
        self.current_stack().ok_or(NtStatus::INVALID_PARAMETER)
    }
}
