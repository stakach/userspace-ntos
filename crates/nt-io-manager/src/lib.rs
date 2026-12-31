//! # `nt-io-manager` — the NT I/O Manager core
//!
//! Host-testable, `no_std` + `alloc` implementation of the I/O Manager's canonical
//! state: driver / device / file / IRP records held in generation-protected
//! [`GenStore`]s, with the file + IRP lifecycle state machines. The Object Manager
//! integration (a trait), the dispatch backend, and the open/read/write/IOCTL
//! request paths are layered on in later milestones. Single-threaded (`&mut
//! self`); no `unsafe`.

#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use nt_status::NtStatus;
use nt_types::{ClientId, NtPath, ObjectId};

mod banked_transfer;
pub mod bus_interface;
pub mod wddm_bridge_interface;
mod bounded_file_read;
mod buffered_set_information;
mod cancel;
mod cancel_wait;
mod cleanup_wait;
mod close;
mod complete;
mod completion_boost;
pub use completion_boost::CompletionBoosts;
mod completion_unwind;
mod device;
pub mod create_remount;
pub mod user_transfer_buffer;
pub mod direct_device_open;
pub mod file_position;
pub mod dos_drive;
pub mod device_queue;
pub mod start_io;
pub mod start_io_current;
pub mod start_io_native_owner;
pub mod start_io_queued;
pub mod start_io_selection;
pub mod start_io_native_transaction;
pub mod device_power;
pub mod power_irp_request;
pub mod directory_listing;
pub mod link_changes;
pub mod lower_control_cancel;
pub mod lower_control_turn;
pub mod lower_control_request;
mod device_file_name;
mod device_reference;
mod device_control;
mod device_property_query;
mod device_property_transfer;
pub mod device_registry;
mod directory_control;
mod dispatch;
mod driver;
pub mod driver_reinitialization;
pub mod remove_lock;
mod driver_host;
mod driver_peer;
mod ea;
mod external_dispatch;
pub mod fast_io;
mod detached_external_control;
pub mod detached_file_irp;
mod fault;
mod file;
mod file_mode;
mod file_reference;
pub mod file_io_capture;
pub mod file_object_name;
mod file_security;
mod file_information;
mod hosted_domain;
pub mod hosted_interface_registry;
mod hosted_transport;
pub use hosted_transport::HostedTransportIdentity;
mod hosted_file;
#[cfg(test)]
mod hosted_file_lifetime_tests;
mod hosted_device_pointer;
pub mod hosted_provider_child_route;
mod completion_ack;
mod completion_retirement;
mod returned_completion;
mod retired_backend;
mod hosted_library_driver;
mod paging_read_timing;
mod projection_allocation;
mod hosted_attached_device_reference;
pub use hosted_attached_device_reference::HostedStackPosition;
mod hosted_safe_attach;
mod hosted_filter_type;
mod hosted_bus_pdo_publication;
mod hosted_file_system_notification;
pub use hosted_file_system_notification::FileSystemNotification;
mod hosted_file_system_registry;
use hosted_file_system_registry::FileSystemClass;
pub mod mount_points;
pub mod volume_mount;
mod volume_names;
pub mod volume_mount_search;
pub mod shutdown_notification;
pub mod hosted_pool_arena;
pub mod hosted_pool_history;
pub mod hosted_pool_range;
pub mod hosted_dma_alias;
pub mod video_monitor_array_projection;
pub mod hosted_kernel_read_delivery;
pub mod inline_file_retirement;
mod create_endpoint;
pub use create_endpoint::{CreateEndpoint, MailslotParameters, NamedPipeParameters};
mod irp;
pub mod io_paging_priority;
pub mod irp_request_flags;
pub mod internal_block_io;
pub mod scsi_srb_transport;
pub mod scsi_block_command;
pub mod storage_adapter_limit;
pub mod scsi_srb_wire;
pub mod scsi_source_retention;
pub mod kernel_irp_builder;
pub mod io_create_file;
pub mod io_create_file_capture;
pub mod io_create_file_reply;
pub mod gdi_image_reply;
pub mod provider_create_delivery;
pub mod consumer_file_projection;
pub mod consumer_device_projection;
pub mod forward_projection;
pub mod hosted_forward_target;
pub mod redir_query_path;
pub mod retained_query_path_forward;
pub mod retained_write_forward;
pub mod retained_read_forward;
pub mod internal_device_control_forward;
pub mod tdi_image;
pub mod tdi_request;
pub mod retained_connect_forward;
pub mod retained_file_lifecycle_forward;
pub mod class_service_callback;
pub mod reverse_class_alias_projection;
pub mod source_irp_ledger;
pub mod source_irp_lifecycle_operation;
pub mod source_irp_requestor_bindings;
pub mod source_irp_caller_ack;
pub mod hard_error_verify_device;
pub mod verify_device_retirement;
pub mod source_irp_auxiliary;
pub mod source_irp_auxiliary_buffer;
pub mod source_device_transfer;
pub mod provider_source_irp;
pub mod query_path_wire;
pub mod io_create_file_wire;
pub mod file_read_query_wire;
pub mod retained_file_query_progress;
pub mod retained_file_close_progress;
pub mod retained_source_progress;
pub mod hosted_forward_progress;
pub mod held_pnp_completion;
pub mod held_scsi_completion;
pub mod win32k_async_read_wire;
pub mod win32k_section_create_wire;
pub mod win32k_mm_section_wire;
pub mod win32k_section_map_wire;
pub mod win32k_virtual_memory_wire;
pub mod win32k_buffered_ioctl_wire;
pub mod win32k_source_irp_ioctl_wire;
pub mod win32k_source_pnp_wire;
pub mod win32k_source_fsd_wire;
pub mod source_terminal;
pub mod source_completion_preparation;
pub mod hook_canonical_irp;
pub mod source_pending_armed;
pub mod file_directory_query_wire;
mod lock_control;
mod set_information_completion;
pub mod share_access;
mod mock_driver;
mod object_port;
mod open;
mod owned_file_metadata;
pub mod owned_file_lifecycle;
mod pending_basic_prepared;
mod pending_io;
pub mod pending_irp_graph;
pub mod pending_irp_graph_retirement;
mod pending_set_file_name;
mod pipe;
mod projection;
mod quota;
mod read_write;
mod retained_completion;
mod store;
mod synchronous_io;
mod volume_information;
mod wdm_x64;
mod wdm_security_x64;

pub use banked_transfer::{BankedTransferCursor, BankedTransferError};
pub use bounded_file_read::{BoundedFileReadCompletion, BoundedFileReadPlan};
pub use owned_file_metadata::OwnedFileMetadata;
pub use buffered_set_information::{
    capture_buffered_set_information, BufferedSetInformationError, BufferedSetInformationKind,
};
pub use cancel::FileThreadIrpDrainState;
pub use cancel_wait::{
    PendingFileIrpDrain, PendingFileIrpDrainReservation, PendingFileIrpDrainTable,
    FILE_IRP_DRAIN_IOSB_PUBLISHED, FILE_IRP_DRAIN_REPLY_CLAIMED, FILE_IRP_DRAIN_REPLY_PUBLISHED,
};
pub use cleanup_wait::{
    PendingFileCleanupWait, PendingFileCleanupWaitReservation, PendingFileCleanupWaitTable,
};
pub use complete::{CompletedIrp, IoPumpReport};
pub use paging_read_timing::PagingReadCompletionTiming;
pub use returned_completion::{ReturnedIrp, ReturnedIrpRejection};
pub use completion_unwind::{
    CompletionClaimRelease, CompletionOwnerClaim, CompletionOwnerPhase,
    CompletionRoutineDisposition, CompletionUnwindCursor, CompletionUnwindError,
    CompletionUnwindFrame,
};
pub use device::{DeviceCharacteristics, DeviceFlags, DeviceRecord, DeviceType};
pub use device_reference::DeviceReference;
pub use file_reference::FileReference;
pub use hosted_device_pointer::{HostedDevicePointerReference, HostedDevicePointerRegistration,
    HostedDeviceProjectionReference};
pub use projection_allocation::{ProjectionAllocationLedger, ProjectionAllocationOwner};
pub use device_property_query::{
    query_device_property, PropertyQueryReply, PropertyQueryRequest, PropertyQueryResult,
    PropertyQueryTransport, PROPERTY_QUERY_CHUNK_BYTES,
};
pub use device_property_transfer::{
    HostedDevicePropertyOwner, HostedDevicePropertyPull, HostedDevicePropertyTransferError,
    HostedDevicePropertyTransferTable,
};
pub use directory_control::{
    bind_query_pattern, directory_notify_access_granted, directory_query_flags, valid_directory_notify_parameters,
    valid_directory_query_parameters, DirectoryNotifyParameters, DirectoryQueryParameters,
    DirectoryQueryRequest,
    IRP_MN_NOTIFY_CHANGE_DIRECTORY, IRP_MN_QUERY_DIRECTORY, SL_WATCH_TREE,
};
pub use dispatch::{
    DispatchContext, DispatchOutcome, DriverCompletion, DriverDispatchBackend, IrpProjection,
    PnpBackendDispatch,
};
pub use driver::{
    DeviceList, DispatchTarget, DriverBackendId, DriverFlags, DriverPeerId, DriverRecord,
    DriverUnloadState, MajorFunctionTable, MockDispatchId,
};
pub use driver_host::{DriverHostRoutine, MvpStatus};
pub use driver_peer::{
    DriverPeerBackend, DriverPeerTransport, MockDriverPeer, MockPeerControl, PeerTransferBuffers,
};
pub use ea::{
    query_ea_access_granted, set_ea_access_granted, validate_ea_buffer, validate_get_ea_buffer,
    EaValidationError, QueryEaParameters, SetEaParameters,
};
pub use external_dispatch::{
    ExternalDispatchResult, ExternalPnpDispatchResult, ExternalPnpTerminalReceipt,
    ExternalPnpFinishRejection, ExternalPnpFinishResult, ExternalPnpInvocation, ExternalPnpReturn,
    RetainedExternalPnp,
    ExternalPnpCompletionInvocation, ExternalPnpCompletionReturn, ExternalPnpCompletionRejection,
    ExternalPnpCompletionPrepareRefusalReason,
    ExternalPnpFilterCompletionInvocation, ExternalPnpFilterCompletionReturn,
    ExternalPnpFilterOutput,
    PreparedExternalPnpIrp, PreparedExternalPnpRejection,
};
pub use completion_ack::CompletionAcknowledgement;
pub use detached_external_control::{PreparedExternalControlIrp, ExternalControlRejection,
    ExternalControlInvocation, ExternalControlReturn, RetainedExternalControl,
    ExternalControlFinishResult, ExternalControlCompletionInvocation,
    ExternalControlCompletionReturn, ExternalControlTerminalReceipt};
pub use file::{CreateOptions, FileRecord, FileState, ShareAccess};
pub use open::{InternalOpenProgress, RetainedInternalOpen};
pub use file_mode::FileModeState;
pub use file_information::{
    query_information_contract, set_information_access_granted, set_information_contract,
    set_information_is_provider_only,
    FileInformationContract,
};
pub use hosted_domain::{HostedDomainIdentity, HostedDomainRecord, HostedProviderIdentity};
pub use hosted_file::{
    HostedFileIdentity, HostedFilePublicationLease, HostedFileUnbindOutcome,
    HostedFileWaitLeaseLedger,
};
pub use irp::{
    request_input_fingerprint, BufferAccess, CancelState, CreateParameters,
    DeviceControlParameters, InformationParameters, IoBufferRef, IoParameters, IoStackLocation,
    IrpCompletionOrigin, IrpRecord, IrpState, PnpParameters, PnpStartParameters,
    ReadWriteParameters, RequestInputFingerprint, SetInformationControl, SetInformationParameters,
    StackControl, StackFlags, TdiParameters,
};
pub use lock_control::{
    lock_control_access_granted, LockControlParameters, IRP_MN_LOCK, IRP_MN_UNLOCK_SINGLE,
    SL_EXCLUSIVE_LOCK, SL_FAIL_IMMEDIATELY,
};
pub use set_information_completion::{
    capture_set_information_payload, publish_immediate_set_iosb, validate_set_information_value,
    SetInformationCompletionPolicy,
};
pub use mock_driver::{IoctlBehavior, MockDriverBackend};
pub use object_port::{MockObjectPort, ObjectManagerPort};
pub use pending_basic_prepared::{
    PendingBasicPreparedAdmissionError, PendingBasicPreparedClaim,
    PendingBasicPreparedOwner, PendingBasicPreparedReservation, PendingBasicPreparedTable,
};
pub use pending_io::{
    PendingFileApcAttempt, PendingFileApcDeliveryLease, PendingFileApcDisposition,
    PendingFileApcEffect, PendingFileApcError, PendingFileApcOutcome, PendingFileApcPhase,
    PendingFileApcReceipt, PendingFileApcView,
    FileCompletionPacketRequest, LocalFileObject, PendingFileRoute,
    FileIoBusyOwner, PendingFileBusy, PendingFileBusyError, PendingFileBusyPhase,
    PendingFileBusyReleaseAttempt, PendingFileBusyWakeAttempt,
    CompletionEvent, PendingFileCreate, PendingFileIo, PendingFileIoOperation, PendingFileIoParkError,
    CreateOutputSettlement, PendingCreateOutput, PendingCreateOutputAction, PendingCreateOutputObservation,
    LocalFlushMode, PendingBasicPrimaryReservation,
    PendingFileIoIdentity,
    PendingFileIoReservation, PendingFileIoTable, PendingLocalBuffered,
    PendingLocalByteLock, PendingLocalDirectoryNotify, PendingLocalFlush, PendingOwnedInline,
    PendingOwnedModeInputCapture, PendingOwnedModePrecommit,
    PendingBasicBaselineTicket, PendingOwnedBasicPreflight,
    PendingSetFileNameOperation, PendingFileAttributeQuery, PendingObjectNameQuery, PendingShimCacheQuery, PendingSecurityRequest,
    IO_DELIVERY_APC_PUBLISHED, IO_DELIVERY_BACKEND_ACKED, IO_DELIVERY_BUFFER_PUBLISHED,
    IO_DELIVERY_CREATE_COMMITTED,
    IO_DELIVERY_EVENT_PUBLISHED, IO_DELIVERY_FILE_LOCK_RELEASED, IO_DELIVERY_FILE_PUBLISHED,
    IO_DELIVERY_HANDLE_PUBLISHED, IO_DELIVERY_IOCP_PUBLISHED, IO_DELIVERY_IOSB_FAULTED,
    IO_DELIVERY_IOSB_PUBLISHED, IO_DELIVERY_OWNED_REFERENCE_RELEASED, IO_DELIVERY_OUTPUT_FAULTED,
    IO_DELIVERY_REPLY_CLAIMED, IO_DELIVERY_REPLY_PUBLISHED, IO_DELIVERY_USER_APC_STAGED,
};
pub use pending_set_file_name::{
    PendingSetFileName, PendingSetFileNameId, PendingSetFileNamePhase,
    PendingSetFileNameReservation, PendingSetFileNameTable,
};
pub use pipe::{
    pipe_endpoint_end, pipe_endpoint_file_id, pipe_endpoint_primary_context, pipe_name_hash,
    pipe_server_file_id_for_endpoint, PipeConnection, PipeEnd, PipeFcb, PipeFidName,
    PipeFidNameTable, PipeHandle, PipeInformation, PipeParams, PipePreconnectedServerTable,
    PipeRegistry, PipeState, FILE_PIPE_BYTE_STREAM_MODE, FILE_PIPE_BYTE_STREAM_TYPE,
    FILE_PIPE_CLIENT_END, FILE_PIPE_COMPLETE_OPERATION, FILE_PIPE_FULL_DUPLEX, FILE_PIPE_INBOUND,
    FILE_PIPE_MESSAGE_MODE, FILE_PIPE_MESSAGE_TYPE, FILE_PIPE_OUTBOUND, FILE_PIPE_QUEUE_OPERATION,
    FILE_PIPE_SERVER_END, STATUS_INSTANCE_NOT_AVAILABLE, STATUS_INVALID_PIPE_STATE,
    STATUS_PIPE_BUSY, STATUS_PIPE_CONNECTED, STATUS_PIPE_DISCONNECTED, STATUS_PIPE_LISTENING,
    STATUS_PIPE_NOT_AVAILABLE,
};
pub use quota::{
    set_quota_access_granted, sid_length, validate_get_quota_buffer, validate_set_quota_buffer,
    QueryQuotaParameters, QuotaValidationError, SetQuotaParameters,
};
pub use read_write::{
    paging_write_length, resolve_file_object_byte_offset, resolve_regular_file_read_offset,
    resolve_regular_file_write_offset, transfer_irp_byte_offset, transfer_moves_file_position,
    ResolvedFileOffset,
    FILE_USE_FILE_POINTER_POSITION, FILE_WRITE_TO_END_OF_FILE,
};
pub use retained_completion::{
    caller_output_transfer_len, completion_output_transfer_len, irp_output_transfer_len,
    retained_control_output_transfer_len, RetainedCompletion,
    RetainedCompletionError, RetainedIrpCompletion,
};
pub use store::{GenStore, IoId};
pub use synchronous_io::{
    FileIoWaitKey, FileIoWaitRoute, SynchronousFileAdoptedOwner, SynchronousFileAdoptionAttempt,
    SynchronousFileCancelAttempt, SynchronousFileCancelDisposition, SynchronousFileCancelEffect,
    SynchronousFileCancelError, SynchronousFileCancelIdentity, SynchronousFileCancelOutcome,
    SynchronousFileCancelOwnership, SynchronousFileCancelPhase, SynchronousFileCancelReceipt,
    SynchronousFileCancelView, SynchronousFileIngress, SynchronousFileIngressError,
    SynchronousFileIngressPhase, SynchronousFileRetryAttempt, SynchronousFileRetryError,
    SynchronousFileRetryIdentity, SynchronousFileRetryOutcome, SynchronousFileRetryPhase,
    SynchronousFileRetryStats,
    SynchronousFileRetryView, SynchronousFileWaitIdentity, SynchronousFileWaitReservation,
    SynchronousFileWaitState, SynchronousFileWaitTable, SynchronousFileWaiter,
    FileTransferParameters, FileTransferEvent,
};
pub use file_security::{QuerySecurityParameters, SetSecurityParameters};
pub use volume_information::{
    query_volume_information_contract, set_volume_information_contract,
    validate_set_volume_information, volume_driver_path_name, QueryVolumeInformationParameters,
    SetVolumeInformationParameters, VolumeInformationContract,
};
pub use wdm_x64::{
    device_type_needs_vpb, write_wdm_vpb, WDM_X64_IO_TYPE_VPB, WDM_X64_VPB_SIZE,
    decode_wdm_kernel_built_io_stack, decode_wdm_kernel_built_scsi_stack,
    initialize_wdm_irp_thread_list,
    initialize_wdm_irp_packet, reuse_wdm_irp_packet,
    read_wdm_irp_requestor,
    write_wdm_irp_requestor,
    write_wdm_device_object, write_wdm_driver_object, DispatchStack,
    write_wdm_file_object, write_wdm_io_stack_location, write_wdm_irp,
    write_wdm_irp_completion_targets, write_wdm_irp_own_status_block,
    write_wdm_open_device_projection, wdm_file_object_transfer_offset,
    WdmDeviceObjectInit, WdmDeviceObjectAllocationLayout, WDM_X64_DEVICE_OBJECT_EXTENSION_SIZE,
    WdmDriverObjectInit, WdmFileObjectInit, WdmIoStackLocationInit,
    WdmIoStackParameters, WdmIrpInit, WdmLayoutError, WdmOpenDeviceProjectionInit,
    WDM_X64_DEVICE_OBJECT_SIZE, WDM_X64_DRIVER_EXTENSION_OFFSET, WDM_X64_DRIVER_EXTENSION_SIZE,
    WDM_X64_DRIVER_MAJOR_FUNCTION_OFFSET, WDM_X64_DRIVER_OBJECT_SIZE, WDM_X64_DRIVER_UNLOAD_OFFSET,
    WDM_X64_FILE_OBJECT_EVENT_OFFSET, WDM_X64_FILE_OBJECT_EVENT_SIGNAL_STATE_OFFSET,
    WDM_X64_FILE_OBJECT_SIZE, WDM_X64_IRP_IO_STATUS_OFFSET, WDM_X64_IO_STACK_LOCATION_SIZE, WDM_X64_IO_TYPE_DEVICE,
    WDM_X64_IO_TYPE_DRIVER, WDM_X64_IO_TYPE_FILE, WDM_X64_IRP_SIZE,
    WDM_X64_IRP_APC_ENVIRONMENT_OFFSET, WDM_X64_IRP_THREAD_OFFSET, WDM_X64_IRP_REQUESTOR_MODE_OFFSET,
};
pub use wdm_security_x64::{
    write_wdm_access_state, write_wdm_create_security_graph,
    write_wdm_io_security_context, write_wdm_security_subject_context,
    WdmAccessStateInit, WdmIoSecurityContextInit, WdmSecuritySubjectContext,
    WDM_X64_ACCESS_STATE_SIZE, WDM_X64_IO_SECURITY_CONTEXT_SIZE,
    WDM_X64_SECURITY_SUBJECT_CONTEXT_SIZE,
};

#[cfg(feature = "object-manager")]
pub use object_port::ObjectManagerLibraryPort;

// Re-export the canonical id types + Driver Host projections from one place.
pub use nt_io_abi::{
    DeviceId, DeviceObjectProjection, DriverId, DriverObjectProjection, FileId,
    FileObjectProjection, HostedDomainId, IoRequestId, IrpId,
};

pub(crate) use nt_io_abi::major::is_create_major;

/// The canonical I/O Manager (spec §6): owns the driver / device / file / IRP
/// stores, the registered dispatch backends, and the port to the Object Manager
/// (`P`). Single-threaded (`&mut self`).
#[derive(Default)]
pub struct IoManager<P> {
    drivers: GenStore<DriverId, DriverRecord>,
    devices: GenStore<DeviceId, DeviceRecord>,
    device_references: device_reference::DeviceReferenceStore,
    file_references: file_reference::FileReferenceStore,
    hosted_device_pointers: hosted_device_pointer::HostedDevicePointerStore,
    hosted_file_systems: hosted_file_system_registry::HostedFileSystemRegistry,
    hosted_file_system_notifications:
        hosted_file_system_notification::HostedFileSystemNotifications,
    shutdown_notifications: shutdown_notification::ShutdownNotifications,
    files: GenStore<FileId, FileRecord>,
    irps: GenStore<IrpId, IrpRecord>,
    hosted_domains: GenStore<HostedDomainId, HostedDomainRecord>,
    completed_irps: VecDeque<IrpId>,
    paging_read_watches: paging_read_timing::PagingReadWatches,
    /// IRPs published as completed, ever. Waiters compare it to an earlier snapshot.
    completion_sequence: u64,
    /// Those of them that no thread asked for.
    unattended_completion_sequence: u64,
    manager_owned_irps: Vec<IrpId>,
    cancel_dispatch_retries: Vec<IrpId>,
    rejected_completion_acks: Vec<(usize, IrpId)>,
    deferred_file_close_cursor: u64,
    deferred_file_close_queued: usize,
    /// How many Files have been removed since the start.
    file_removals: u64,
    /// Census: File-table scans made looking for a queued peer CLEANUP/CLOSE.
    peer_file_lifecycle_scans: u64,
    owned_peer_file_lifecycle: bool,
    disconnected_client_retries: Vec<ClientId>,
    /// Driver-made link changes that the user-mode name table has not applied yet.
    link_changes: Vec<link_changes::LinkChange>,
    volume_names: volume_names::VolumeNames,
    port: P,
    backends: Vec<Box<dyn DriverDispatchBackend>>,
    #[cfg(test)]
    test_reentrant_create_status: Option<nt_status::NtStatus>,
}

impl<P> IoManager<P> {
    /// A fresh I/O Manager over Object Manager port `port`.
    pub fn new(port: P) -> Self {
        Self {
            drivers: GenStore::new(),
            devices: GenStore::new(),
            device_references: device_reference::DeviceReferenceStore::default(),
            file_references: file_reference::FileReferenceStore::default(),
            hosted_device_pointers: hosted_device_pointer::HostedDevicePointerStore::default(),
            hosted_file_systems: hosted_file_system_registry::HostedFileSystemRegistry::default(),
            hosted_file_system_notifications: Default::default(),
            shutdown_notifications: shutdown_notification::ShutdownNotifications::default(),
            files: GenStore::new(),
            irps: GenStore::new(),
            hosted_domains: GenStore::new(),
            completed_irps: VecDeque::new(),
            paging_read_watches: paging_read_timing::PagingReadWatches::default(),
            completion_sequence: 0,
            unattended_completion_sequence: 0,
            manager_owned_irps: Vec::new(),
            cancel_dispatch_retries: Vec::new(),
            rejected_completion_acks: Vec::new(),
            deferred_file_close_cursor: 0,
            deferred_file_close_queued: 0,
            file_removals: 0,
            peer_file_lifecycle_scans: 0,
            owned_peer_file_lifecycle: false,
            disconnected_client_retries: Vec::new(),
            link_changes: Vec::new(),
            volume_names: volume_names::VolumeNames::default(),
            port,
            backends: Vec::new(),
            #[cfg(test)]
            test_reentrant_create_status: None,
        }
    }

    /// Borrow the Object Manager port.
    pub fn port(&self) -> &P {
        &self.port
    }
    /// Mutably borrow the Object Manager port.
    pub fn port_mut(&mut self) -> &mut P {
        &mut self.port
    }

    /// Route DriverPeer CLEANUP/CLOSE through owned preparations so an external
    /// host can execute them after its mutable manager borrow ends.
    pub fn enable_owned_peer_file_lifecycle(&mut self) -> Result<(), NtStatus> {
        if self.files.iter().next().is_some() || self.irps.iter().next().is_some() {
            return Err(NtStatus::DELETE_PENDING);
        }
        self.owned_peer_file_lifecycle = true;
        Ok(())
    }

    /// Register a dispatch backend, returning its registry index.
    pub fn register_backend(&mut self, backend: Box<dyn DriverDispatchBackend>) -> usize {
        self.backends.push(backend);
        self.backends.len() - 1
    }

    // --- Drivers -----------------------------------------------------------

    /// Register a driver record, assigning + returning its id.
    pub fn register_driver(&mut self, record: DriverRecord) -> DriverId {
        let id = self.drivers.insert(record);
        self.drivers.get_mut(id).expect("just inserted").id = id;
        id
    }

    pub fn driver(&self, id: DriverId) -> Option<&DriverRecord> {
        self.drivers.get(id)
    }
    pub fn driver_mut(&mut self, id: DriverId) -> Option<&mut DriverRecord> {
        if self.detached_irp_uses_driver(id) { return None; }
        self.drivers.get_mut(id)
    }
    pub fn remove_driver(&mut self, id: DriverId) -> Option<DriverRecord> {
        if self.driver_has_device_references(id) || self.detached_irp_uses_driver(id) {
            return None;
        }
        let record = self.drivers.remove(id)?;
        self.retire_backend(record.backend);
        Some(record)
    }
    pub fn driver_count(&self) -> usize {
        self.drivers.len()
    }

    fn detached_irp_uses_driver(&self, driver: DriverId) -> bool {
        self.irps.iter().any(|(_, irp)| irp.detached_file_owner
            && (irp.origin_driver_id == driver || irp.stack.iter().any(|stack| stack.driver_id == driver)))
    }

    /// Resolve a driver by its Object Manager `Driver` object id.
    pub fn driver_id_by_object_id(&self, object_id: ObjectId) -> Option<DriverId> {
        self.drivers
            .iter()
            .find(|(_, d)| d.object_id == object_id)
            .map(|(id, _)| id)
    }

    /// Resolve a driver by its canonical NT object path.
    pub fn driver_id_by_name(&self, name: &NtPath) -> Option<DriverId> {
        self.drivers
            .iter()
            .find(|(_, d)| &d.name == name)
            .map(|(id, _)| id)
    }

    fn driver_has_live_irp(&self, driver: DriverId) -> bool {
        self.irps.iter().any(|(_, irp)| {
            irp.origin_driver_id == driver
                || irp
                    .stack
                    .iter()
                    .any(|location| location.driver_id == driver)
        })
    }

    /// Validate the stable preconditions for calling a real `DriverUnload` routine. Unattached
    /// control devices may remain because the callback owns their deletion. PnP/filter attachments,
    /// open files, and IRPs captured through this driver are authoritative rundown barriers.
    pub fn can_begin_driver_unload(&self, driver: DriverId) -> Result<(), NtStatus> {
        let record = self.driver(driver).ok_or(NtStatus::INVALID_PARAMETER)?;
        if record.unload_state != DriverUnloadState::Loaded {
            return Err(NtStatus::INVALID_DEVICE_REQUEST);
        }
        if self.driver_has_live_irp(driver) {
            return Err(NtStatus::DEVICE_BUSY);
        }
        if self.driver_has_unload_blocking_device_references(driver) {
            return Err(NtStatus::DELETE_PENDING);
        }
        if self.devices_of(driver).iter().any(|device_id| {
            self.device(*device_id).is_some_and(|device| {
                device.attached_to.is_some()
                    || self.has_upper_attachment(*device_id)
                    || self.device_has_live_files(*device_id)
            })
        }) {
            return Err(NtStatus::DELETE_PENDING);
        }
        Ok(())
    }

    /// Mark a driver unload requested and mark its remaining unattached control devices
    /// delete-pending. Re-entry is idempotent so an executive can resume a retained rundown without
    /// making the canonical record look newly loaded.
    pub fn request_driver_unload_records(&mut self, driver: DriverId) -> Result<(), NtStatus> {
        let state = self
            .driver(driver)
            .map(|record| record.unload_state)
            .ok_or(NtStatus::INVALID_PARAMETER)?;
        match state {
            DriverUnloadState::Loaded => self.can_begin_driver_unload(driver)?,
            DriverUnloadState::UnloadRequested | DriverUnloadState::UnloadCallbackReturned => {
                return Ok(())
            }
            DriverUnloadState::Unloaded => return Err(NtStatus::INVALID_PARAMETER),
        }
        self.driver_mut(driver)
            .expect("validated driver disappeared before unload request")
            .unload_state = DriverUnloadState::UnloadRequested;
        let devices: Vec<DeviceId> = self.devices_of(driver).to_vec();
        for device in devices {
            if let Some(record) = self.device_mut(device) {
                record.delete_pending = true;
            }
        }
        Ok(())
    }

    /// Return whether a driver can be removed without changing I/O Manager state.
    pub fn can_destroy_driver(&self, driver: DriverId) -> Result<(), NtStatus> {
        if self.driver(driver).is_none() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if self.driver_has_live_irp(driver) {
            return Err(NtStatus::DEVICE_BUSY);
        }
        if self.driver_has_device_references(driver) {
            return Err(NtStatus::DELETE_PENDING);
        }
        if self.devices_of(driver).iter().any(|device_id| {
            self.device(*device_id).is_some_and(|device| {
                device.attached_to.is_some()
                    || self.device_has_live_files(*device_id)
                    || self.has_upper_attachment(*device_id)
            })
        }) {
            return Err(NtStatus::DELETE_PENDING);
        }
        Ok(())
    }

    /// Publish that the one real `DriverUnload` invocation returned. The callback is a void routine;
    /// success here records transport ownership, not completion of device or provider teardown.
    pub fn complete_driver_unload_callback(&mut self, driver: DriverId) -> Result<(), NtStatus> {
        let record = self.driver_mut(driver).ok_or(NtStatus::INVALID_PARAMETER)?;
        match record.unload_state {
            DriverUnloadState::UnloadRequested => {
                record.unload_state = DriverUnloadState::UnloadCallbackReturned;
                Ok(())
            }
            DriverUnloadState::UnloadCallbackReturned => Ok(()),
            DriverUnloadState::Loaded | DriverUnloadState::Unloaded => {
                Err(NtStatus::INVALID_DEVICE_REQUEST)
            }
        }
    }

    /// Validate final canonical rundown after `DriverUnload` returned. The driver must have deleted
    /// every owned device and all captured IRPs must be gone; this boundary never force-deletes them.
    pub fn can_finish_driver_unload(&self, driver: DriverId) -> Result<(), NtStatus> {
        let record = self.driver(driver).ok_or(NtStatus::INVALID_PARAMETER)?;
        if record.unload_state != DriverUnloadState::UnloadCallbackReturned {
            return Err(NtStatus::INVALID_DEVICE_REQUEST);
        }
        if self.driver_has_live_irp(driver) {
            return Err(NtStatus::DEVICE_BUSY);
        }
        if !self.devices_of(driver).is_empty() || self.driver_has_device_references(driver) {
            return Err(NtStatus::DELETE_PENDING);
        }
        Ok(())
    }

    /// Remove only the driver record after its callback and all driver-owned device/IRP teardown.
    /// Device deletion is deliberately not synthesized here.
    pub fn remove_driver_records_after_unload(
        &mut self,
        driver: DriverId,
    ) -> Result<DriverRecord, NtStatus> {
        self.can_finish_driver_unload(driver)?;
        let mut record = self
            .remove_driver(driver)
            .ok_or(NtStatus::INVALID_PARAMETER)?;
        record.unload_state = DriverUnloadState::Unloaded;
        Ok(record)
    }

    // --- Devices -----------------------------------------------------------

    /// Add a device record, assigning its id + `top_of_stack` (v0.1: itself) and
    /// linking it into the owning driver's device list.
    pub fn add_device(&mut self, record: DeviceRecord) -> DeviceId {
        let driver_id = record.driver_id;
        let id = self.devices.insert(record);
        if let Some(d) = self.devices.get_mut(id) {
            d.id = id;
            d.top_of_stack = id;
        }
        if let Some(drv) = self.drivers.get_mut(driver_id) {
            drv.devices.push(id);
        }
        id
    }

    pub fn device(&self, id: DeviceId) -> Option<&DeviceRecord> {
        self.devices.get(id)
    }
    pub fn device_mut(&mut self, id: DeviceId) -> Option<&mut DeviceRecord> {
        self.devices.get_mut(id)
    }
    pub(crate) fn remove_device(&mut self, id: DeviceId) -> Option<DeviceRecord> {
        if self.device_reference_count(id) != 0 {
            return None;
        }
        let record = self.devices.remove(id)?;
        if let Some(driver) = self.drivers.get_mut(record.driver_id) {
            driver.devices.retain(|device| *device != id);
        }
        self.clear_attachment_edges(id);
        self.recompute_device_stacks();
        Some(record)
    }
    pub fn device_count(&self) -> usize {
        self.devices.len()
    }

    /// Resolve a device by its Object Manager `Device` object id.
    pub fn device_id_by_object_id(&self, object_id: ObjectId) -> Option<DeviceId> {
        self.devices
            .iter()
            .find(|(_, d)| d.object_id == object_id)
            .map(|(id, _)| id)
    }

    /// Resolve a named device by its canonical NT path.
    pub fn device_id_by_name(&self, name: &NtPath) -> Option<DeviceId> {
        self.devices
            .iter()
            .find(|(_, d)| d.name.as_ref() == Some(name))
            .map(|(id, _)| id)
    }

    /// Resolve the current top attached device for one canonical device identity.
    pub fn top_of_device_stack(&self, device: DeviceId) -> Result<DeviceId, NtStatus> {
        let top = self
            .device(device)
            .ok_or(NtStatus::INVALID_PARAMETER)?
            .top_of_stack;
        let top_record = self.device(top).ok_or(NtStatus::INVALID_PARAMETER)?;
        if top_record.delete_pending {
            return Err(NtStatus::DELETE_PENDING);
        }
        Ok(top)
    }

    /// NT `IoGetRelatedDeviceObject`: resolve a File to its canonical device and then to the live
    /// top of that attachment stack.
    pub fn related_device_for_file(&self, file: FileId) -> Result<DeviceId, NtStatus> {
        let device = self.file(file).ok_or(NtStatus::INVALID_HANDLE)?.device_id;
        self.top_of_device_stack(device)
    }

    /// Resolve both stable identities for the device currently related to `file`.
    ///
    /// Component projection layers use the Object Manager identity to prove that a cached WDM
    /// address still represents the canonical device selected by the live attachment topology.
    pub fn related_device_identity_for_file(
        &self,
        file: FileId,
    ) -> Result<(DeviceId, ObjectId), NtStatus> {
        let device = self.related_device_for_file(file)?;
        let object = self
            .device(device)
            .ok_or(NtStatus::INVALID_PARAMETER)?
            .object_id;
        Ok((device, object))
    }

    /// The alignment requirement of the live device currently related to `file`. Attachment
    /// topology is resolved at query time, matching `IoGetRelatedDeviceObject(FileObject)`.
    pub fn file_alignment_requirement(&self, file: FileId) -> Result<u32, NtStatus> {
        let device = self.related_device_for_file(file)?;
        self.device(device)
            .map(|record| record.alignment_requirement)
            .ok_or(NtStatus::INVALID_PARAMETER)
    }

    /// NT5 `IopGetDriverPathInformation`: resolve a driver object name case-insensitively, then
    /// inspect the exact attached device stack associated with a canonical File.
    pub fn driver_in_file_path(
        &self,
        client: ClientId,
        file: FileId,
        driver_name: &[u16],
    ) -> Result<bool, NtStatus> {
        let file = self.file(file).ok_or(NtStatus::INVALID_HANDLE)?;
        if file.client_id != client || !file.state.is_open() {
            return Err(NtStatus::INVALID_HANDLE);
        }
        let equal_folded = |left: &[u16], right: &[u16]| {
            left.len() == right.len()
                && left.iter().zip(right).all(|(&left, &right)| {
                    let fold = |unit: u16| {
                        if (b'A' as u16..=b'Z' as u16).contains(&unit) {
                            unit + 32
                        } else {
                            unit
                        }
                    };
                    fold(left) == fold(right)
                })
        };
        let driver_id = self
            .drivers
            .iter()
            .find(|(_, driver)| {
                let name = driver.name.to_unicode_string();
                equal_folded(name.as_units(), driver_name)
            })
            .map(|(driver_id, _)| driver_id)
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;

        let mut current = self.top_of_device_stack(file.device_id)?;
        loop {
            let device = self.device(current).ok_or(NtStatus::INVALID_PARAMETER)?;
            if device.driver_id == driver_id {
                return Ok(true);
            }
            let Some(lower) = device.attached_to else {
                return Ok(false);
            };
            current = lower;
        }
    }

    /// Snapshot the live device stack from its current top down to the lowest attached device.
    /// Every location carries its own driver identity; later topology changes cannot retarget an
    /// already allocated IRP.
    fn snapshot_device_stack(
        &self,
        origin: DeviceId,
        file: Option<FileId>,
        major: u8,
        parameters: &IoParameters,
    ) -> Result<Vec<IoStackLocation>, NtStatus> {
        let top = self.top_of_device_stack(origin)?;
        let stack = self.snapshot_device_stack_from(top, file, major, parameters)?;
        if !stack.iter().any(|location| location.device_id == origin) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(stack)
    }

    /// Snapshot a device stack beginning at the exact object supplied to `IoCallDriver`.
    fn snapshot_device_stack_from(
        &self,
        entry: DeviceId,
        file: Option<FileId>,
        major: u8,
        parameters: &IoParameters,
    ) -> Result<Vec<IoStackLocation>, NtStatus> {
        let mut current = entry;
        let mut stack = Vec::new();
        let stack_size = self
            .device(current)
            .ok_or(NtStatus::INVALID_PARAMETER)?
            .stack_size as usize;
        stack
            .try_reserve(stack_size)
            .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        loop {
            if stack.len() >= u8::MAX as usize {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let device = self.device(current).ok_or(NtStatus::INVALID_PARAMETER)?;
            if device.delete_pending {
                return Err(NtStatus::DELETE_PENDING);
            }
            let mut location = IoStackLocation::new(device.driver_id, major, current, file);
            if stack.is_empty() {
                location.parameters = parameters.clone();
                match parameters {
                    IoParameters::Create(parameters) => {
                        location.flags = parameters.case_sensitive_stack_flags(major)
                    }
                    parameters => location.minor = parameters.minor(),
                }
            }
            stack.push(location);
            let Some(lower) = device.attached_to else {
                break;
            };
            if stack.iter().any(|location| location.device_id == lower) {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            current = lower;
        }
        Ok(stack)
    }

    /// Build one canonical IRP with immutable origin identity and a full current device-stack
    /// snapshot. `DeviceId::NULL` is reserved for explicit driver-directed requests.
    pub(crate) fn build_irp_record(
        &self,
        client: ClientId,
        driver: DriverId,
        device: DeviceId,
        file: Option<FileId>,
        major: u8,
        parameters: IoParameters,
    ) -> Result<IrpRecord, NtStatus> {
        if self.driver(driver).is_none() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let stack = if device == DeviceId::NULL {
            let mut location = IoStackLocation::new(driver, major, DeviceId::NULL, file);
            match &parameters {
                IoParameters::Create(parameters) => {
                    location.flags = parameters.case_sensitive_stack_flags(major)
                }
                parameters => location.minor = parameters.minor(),
            }
            location.parameters = parameters;
            let mut stack = Vec::new();
            stack
                .try_reserve(1)
                .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
            stack.push(location);
            stack
        } else {
            let origin_driver = self
                .device(device)
                .ok_or(NtStatus::INVALID_PARAMETER)?
                .driver_id;
            if origin_driver != driver {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            self.snapshot_device_stack(device, file, major, &parameters)?
        };
        if stack.is_empty() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let mut irp = IrpRecord::new(client, device, file, major);
        irp.origin_driver_id = driver;
        irp.origin_minor = stack[0].minor;
        if matches!(major, nt_io_abi::major::IRP_MJ_PNP | nt_io_abi::major::IRP_MJ_POWER) {
            irp.status = NtStatus::NOT_SUPPORTED;
        }
        irp.stack = stack;
        Ok(irp)
    }

    /// Build an IRP whose first stack location is the exact supplied device object.
    pub(crate) fn build_irp_record_at_device(
        &self,
        client: ClientId,
        device: DeviceId,
        file: Option<FileId>,
        major: u8,
        parameters: IoParameters,
    ) -> Result<IrpRecord, NtStatus> {
        let driver = self
            .device(device)
            .ok_or(NtStatus::INVALID_PARAMETER)?
            .driver_id;
        let stack = self.snapshot_device_stack_from(device, file, major, &parameters)?;
        let mut irp = IrpRecord::new(client, device, file, major);
        irp.origin_driver_id = driver;
        irp.origin_minor = stack[0].minor;
        if matches!(major, nt_io_abi::major::IRP_MJ_PNP | nt_io_abi::major::IRP_MJ_POWER) {
            irp.status = NtStatus::NOT_SUPPORTED;
        }
        irp.stack = stack;
        Ok(irp)
    }

    /// Publish an authenticated next lower stack frame and transfer current ownership to it.
    pub fn handoff_irp_to_next_stack(
        &mut self,
        irp: IrpId,
        caller: DriverId,
        next_stack: IoStackLocation,
    ) -> Result<(DriverId, DeviceId), NtStatus> {
        let irp = self.irp_mut(irp).ok_or(NtStatus::INVALID_PARAMETER)?;
        let next = irp.handoff_to_next_stack(caller, next_stack)?;
        Ok((next.driver_id, next.device_id))
    }

    /// The devices owned by a driver (empty for an unknown driver).
    pub fn devices_of(&self, driver: DriverId) -> &[DeviceId] {
        self.drivers
            .get(driver)
            .map(|d| d.devices.as_slice())
            .unwrap_or(&[])
    }

    /// Identify the exact current top eligible for a new attachment before entering a native
    /// AddDevice call. Existing IRPs retain their captured stack when a new top is attached.
    pub fn can_attach_new_device_above(&self, target: DeviceId) -> Result<DeviceId, NtStatus> {
        let lower = match self.device(target) {
            Some(device) if !device.delete_pending => self
                .device(device.top_of_stack)
                .map(|_| device.top_of_stack)
                .ok_or(NtStatus::INVALID_PARAMETER)?,
            Some(_) => return Err(NtStatus::DELETE_PENDING),
            None => return Err(NtStatus::INVALID_PARAMETER),
        };
        if self.device(lower).is_some_and(|device| device.delete_pending) {
            return Err(NtStatus::DELETE_PENDING);
        }
        Ok(lower)
    }

    /// Attach `source` above the current top of `target`'s device stack, returning the lower device
    /// that `source` attached to. This is the canonical record-level half of
    /// `IoAttachDeviceToDeviceStack`; guest-visible WDM pointers are translated by the driver host.
    pub fn attach_device_to_stack(
        &mut self,
        source: DeviceId,
        target: DeviceId,
    ) -> Result<DeviceId, NtStatus> {
        if source == target {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let (source_delete_pending, source_attached) = match self.device(source) {
            Some(device) => (device.delete_pending, device.attached_to.is_some()),
            None => return Err(NtStatus::INVALID_PARAMETER),
        };
        let lower = self.can_attach_new_device_above(target)?;
        if source_delete_pending {
            return Err(NtStatus::DELETE_PENDING);
        }
        if self.device_has_live_irps(source) {
            return Err(NtStatus::DEVICE_BUSY);
        }
        if source_attached || self.has_upper_attachment(source) || lower == source {
            return Err(NtStatus::INVALID_PARAMETER);
        }

        let device = self.device_mut(source).expect("validated source");
        device.attached_to = Some(lower);
        device.detached_from = None;
        self.recompute_device_stacks();
        Ok(lower)
    }

    /// Detach `source` from the lower device it is attached to, returning that lower device.
    /// Requests do not hold it up: each keeps the stack it was sent on, and its devices live on.
    pub fn detach_device_from_stack(&mut self, source: DeviceId) -> Result<DeviceId, NtStatus> {
        let lower = match self.device(source) {
            Some(device) => device.attached_to.ok_or(NtStatus::INVALID_PARAMETER)?,
            None => return Err(NtStatus::INVALID_PARAMETER),
        };
        let device = self.device_mut(source).expect("validated source");
        device.attached_to = None;
        device.detached_from = Some(lower);
        self.recompute_device_stacks();
        Ok(lower)
    }

    /// Delete a device record when no open file references or upper attachments remain. If the
    /// device is still referenced, mark it delete-pending and leave the record live.
    pub fn delete_device(&mut self, id: DeviceId) -> Result<DeviceRecord, NtStatus> {
        if let Err(status) = self.can_delete_device(id) {
            if status == NtStatus::DELETE_PENDING {
                if let Some(device) = self.device_mut(id) {
                    device.delete_pending = true;
                }
            }
            return Err(status);
        }
        if self
            .device(id)
            .and_then(|device| device.attached_to)
            .is_some()
        {
            let _ = self.detach_device_from_stack(id);
        }
        self.remove_device(id).ok_or(NtStatus::INVALID_PARAMETER)
    }

    /// Return whether a device can be removed without changing I/O Manager state.
    pub fn can_delete_device(&self, id: DeviceId) -> Result<(), NtStatus> {
        if self.device(id).is_none() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if self.device_has_live_files(id)
            || self.device_has_live_irps(id)
            || self.has_upper_attachment(id)
            || self.device_reference_count(id) != 0
        {
            return Err(NtStatus::DELETE_PENDING);
        }
        Ok(())
    }

    /// Mark a device delete-pending if open file references or upper attachments still block removal.
    pub fn mark_device_delete_pending(&mut self, id: DeviceId) -> Result<(), NtStatus> {
        match self.can_delete_device(id) {
            Ok(()) => Ok(()),
            Err(NtStatus::DELETE_PENDING) => {
                if let Some(device) = self.device_mut(id) {
                    device.delete_pending = true;
                }
                Err(NtStatus::DELETE_PENDING)
            }
            Err(status) => Err(status),
        }
    }

    fn clear_attachment_edges(&mut self, removed: DeviceId) {
        let ids = self.devices.ids();
        for id in ids {
            if let Some(device) = self.devices.get_mut(id) {
                if device.attached_to == Some(removed) {
                    device.attached_to = None;
                    device.detached_from = None;
                    device.stack_size = 1;
                    device.top_of_stack = id;
                }
            }
        }
    }

    fn has_upper_attachment(&self, lower: DeviceId) -> bool {
        self.devices
            .iter()
            .any(|(_, device)| device.attached_to == Some(lower))
    }

    fn device_has_live_files(&self, id: DeviceId) -> bool {
        self.files
            .iter()
            .any(|(_, file)| file.device_id == id && !file.state.is_closed())
    }

    fn device_has_live_irps(&self, id: DeviceId) -> bool {
        self.irps
            .iter()
            .any(|(_, irp)| irp.stack.iter().any(|location| location.device_id == id))
    }

    /// Diagnostic witness for a live IRP retaining this device in its captured stack.
    pub fn attachment_live_irp_witness(&self, id: DeviceId) -> Option<IrpId> {
        self.irps.iter().find_map(|(irp_id, irp)| {
            irp.stack
                .iter()
                .any(|location| location.device_id == id)
                .then_some(irp_id)
        })
    }

    fn recompute_device_stacks(&mut self) {
        let ids = self.devices.ids();
        let mut updates = Vec::new();
        for id in ids.iter().copied() {
            updates.push((
                id,
                self.device_stack_size(id),
                self.device_top_of_stack(id, &ids),
            ));
        }
        for (id, stack_size, top_of_stack) in updates {
            if let Some(device) = self.devices.get_mut(id) {
                device.stack_size = stack_size;
                device.top_of_stack = top_of_stack;
            }
        }
    }

    fn device_stack_size(&self, id: DeviceId) -> u8 {
        let mut size = 1u8;
        let mut current = id;
        let mut guard = 0usize;
        while guard < self.device_count() {
            let Some(lower) = self.device(current).and_then(|device| device.attached_to) else {
                break;
            };
            if self.device(lower).is_none() || lower == current {
                break;
            }
            size = size.saturating_add(1);
            current = lower;
            guard += 1;
        }
        size
    }

    fn device_top_of_stack(&self, id: DeviceId, ids: &[DeviceId]) -> DeviceId {
        let mut top = id;
        let mut guard = 0usize;
        while guard < ids.len() {
            let Some(upper) = ids.iter().copied().find(|candidate| {
                self.device(*candidate)
                    .and_then(|device| device.attached_to)
                    == Some(top)
            }) else {
                break;
            };
            if upper == top {
                break;
            }
            top = upper;
            guard += 1;
        }
        top
    }

    // --- Files -------------------------------------------------------------

    /// Add a file record, assigning + returning its id.
    pub fn add_file(&mut self, record: FileRecord) -> FileId {
        let id = self.files.insert(record);
        self.files.get_mut(id).expect("just inserted").id = id;
        id
    }

    pub fn file(&self, id: FileId) -> Option<&FileRecord> {
        self.files.get(id)
    }
    pub fn file_mut(&mut self, id: FileId) -> Option<&mut FileRecord> {
        self.files.get_mut(id)
    }
    pub(crate) fn remove_file(&mut self, id: FileId) -> Option<FileRecord> {
        if self.file_reference_count(id) != 0 || self.has_hosted_file_bindings(id) {
            return None;
        }
        if self
            .files
            .get(id)
            .map(|file| file.outstanding_irp_refs != 0)
            .unwrap_or(false)
        {
            return None;
        }
        if self.file(id).is_some_and(|file| file.close_retry_queued) {
            self.take_deferred_file_close(id);
        }
        let record = self.files.remove(id)?;
        self.file_removals += 1;
        self.file_references.remove_empty(id);
        Some(record)
    }
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    /// A stamp of the Files, unless one waits in the queue to be closed. As long as this gives
    /// the same stamp, no File has gone away and none has begun to wait: whoever found nothing
    /// to do for its Files need not look at them again.
    pub fn settled_files_stamp(&self) -> Option<u64> {
        (self.deferred_file_close_queued == 0).then_some(self.file_removals)
    }

    // --- IRPs --------------------------------------------------------------

    /// Allocate an IRP record, assigning + returning its id.
    pub fn allocate_irp(&mut self, mut record: IrpRecord) -> Result<IrpId, NtStatus> {
        if record.completion_ack_reservation.is_some() {
            return Err(NtStatus::DELETE_PENDING);
        }
        if is_create_major(record.origin_major) && record.file_id.is_some()
            && record.subsidiary_file_lifecycle.is_none()
            && self.irps.iter().any(|(_, existing)| existing.file_id == record.file_id
                && is_create_major(existing.origin_major)) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if record.origin_driver_id == DriverId::NULL {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if record.origin_device_id != DeviceId::NULL {
            let origin_driver = self
                .devices
                .get(record.origin_device_id)
                .ok_or(NtStatus::INVALID_PARAMETER)?
                .driver_id;
            if record.origin_driver_id != origin_driver {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if record.current_location != 0 {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let stack_entry = record
                .stack
                .first()
                .map(|location| location.device_id)
                .ok_or(NtStatus::INVALID_PARAMETER)?;
            let mut expected = if stack_entry == record.origin_device_id {
                record.origin_device_id
            } else {
                self.top_of_device_stack(record.origin_device_id)?
            };
            let mut contains_origin = false;
            for (index, location) in record.stack.iter().enumerate() {
                let device = self.device(expected).ok_or(NtStatus::INVALID_PARAMETER)?;
                if location.driver_id != device.driver_id
                    || location.device_id != expected
                    || location.file_id != record.file_id
                {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
                contains_origin |= expected == record.origin_device_id;
                match device.attached_to {
                    Some(lower) => expected = lower,
                    None if index + 1 == record.stack.len() => break,
                    None => return Err(NtStatus::INVALID_PARAMETER),
                }
            }
            if record.stack.is_empty()
                || !contains_origin
                || record.stack.last().map(|location| location.device_id) != Some(expected)
                || record.stack[0].major != record.origin_major
                || record.stack[0].minor != record.origin_minor
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        } else if record.origin_driver_id != DriverId::NULL
            && self.driver(record.origin_driver_id).is_none()
        {
            return Err(NtStatus::INVALID_PARAMETER);
        } else if record.origin_driver_id != DriverId::NULL
            && (record.current_location != 0
                || record.stack.len() != 1
                || record.stack[0].driver_id != record.origin_driver_id
                || record.stack[0].device_id != DeviceId::NULL
                || record.stack[0].file_id != record.file_id
                || record.stack[0].major != record.origin_major
                || record.stack[0].minor != record.origin_minor)
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if let Some(current) = record.current_stack() {
            if let IoParameters::Create(parameters) = &current.parameters {
                if !is_create_major(record.origin_major)
                    || current.flags.intersection(StackFlags::CASE_SENSITIVE)
                        != parameters.case_sensitive_stack_flags(record.origin_major)
                {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
            }
            if current.file_id != record.file_id {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if record.file_id.is_none()
                && match &current.parameters {
                    IoParameters::Create(parameters) => parameters.related_file.is_some(),
                    IoParameters::SetInformation(parameters) => parameters.target_file.is_some(),
                    _ => false,
                }
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }
        if let Some(file_id) = record.file_id {
            let file = self.files.get(file_id).ok_or(NtStatus::INVALID_HANDLE)?;
            let file_driver = self
                .devices
                .get(file.device_id)
                .ok_or(NtStatus::INVALID_PARAMETER)?
                .driver_id;
            let valid_state = match record.origin_major {
                _ if record.subsidiary_file_lifecycle.is_some() => match record.origin_major {
                    nt_io_abi::major::IRP_MJ_CREATE => file.state == FileState::CreateIrpDispatched,
                    nt_io_abi::major::IRP_MJ_CLEANUP => file.state == FileState::CleanupPending,
                    nt_io_abi::major::IRP_MJ_CLOSE => file.state == FileState::ClosePending,
                    _ => false,
                },
                major if is_create_major(major) => file.state == FileState::Allocated,
                nt_io_abi::major::IRP_MJ_CLEANUP => file.state == FileState::CleanupPending,
                nt_io_abi::major::IRP_MJ_CLOSE => file.state == FileState::ClosePending,
                // A pointer-owned operation may continue after last-handle CLEANUP, but cannot
                // resurrect an unowned body or enter after CLOSE. Fresh handles validate Open.
                _ => !file.close_dispatched
                    && (file.state == FileState::Open
                        || (self.file_reference_count(file_id) != 0
                            && matches!(
                                file.state,
                                FileState::CleanupPending
                                    | FileState::CleanupComplete
                                    | FileState::ClosePending
                            ))),
            };
            if file.client_id != record.client_id
                || (record.subsidiary_file_lifecycle.is_none() && file_driver != record.origin_driver_id)
                || (record.origin_device_id != DeviceId::NULL
                    && record.subsidiary_file_lifecycle.is_none()
                    && file.device_id != record.origin_device_id)
                || !valid_state
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if is_create_major(record.origin_major) {
                let options = file.create_options.bits();
                if !nt_io_abi::valid_file_create_options(record.origin_major, options) {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
                record.file_create_options = options;
            }
            if let Some(IoParameters::SetInformation(parameters)) =
                record.current_stack().map(|stack| &stack.parameters)
            {
                if !parameters.control.valid_for_class(parameters.info_class)
                    || (parameters.target_file.is_some()
                        && !matches!(parameters.info_class, 10 | 11 | 31))
                {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
                if !set_information_access_granted(file.desired_access, parameters.info_class) {
                    return Err(NtStatus::ACCESS_DENIED);
                }
            }
            let (related_file, target_file) = match record
                .current_stack()
                .map(|stack| &stack.parameters)
            {
                Some(IoParameters::Create(parameters)) if is_create_major(record.origin_major) => {
                    (parameters.related_file, None)
                }
                Some(IoParameters::SetInformation(parameters))
                    if record.origin_major == nt_io_abi::major::IRP_MJ_SET_INFORMATION =>
                {
                    (None, parameters.target_file)
                }
                Some(IoParameters::Create(_)) | Some(IoParameters::SetInformation(_)) => {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
                _ => (None, None),
            };
            if let Some(related_file) = related_file {
                let parent = self
                    .files
                    .get(related_file)
                    .ok_or(NtStatus::INVALID_HANDLE)?;
                let valid_parent_state = !parent.close_dispatched
                    && (parent.state == FileState::Open
                        || (self.file_reference_count(related_file) != 0
                            && matches!(
                                parent.state,
                                FileState::CleanupPending
                                    | FileState::CleanupComplete
                                    | FileState::ClosePending
                            )));
                if related_file == file_id
                    || parent.client_id != record.client_id
                    || parent.device_id != file.device_id
                    || !valid_parent_state
                    || file.related_file != Some(related_file)
                {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
                parent
                    .outstanding_irp_refs
                    .checked_add(1)
                    .ok_or(NtStatus::INSUFFICIENT_RESOURCES)?;
            }
            if let Some(target_file) = target_file {
                let target = self
                    .files
                    .get(target_file)
                    .ok_or(NtStatus::INVALID_HANDLE)?;
                if target_file == file_id
                    || target.client_id != record.client_id
                    || !target.state.is_open()
                {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
                if self.related_device_for_file(target_file)?
                    != self.related_device_for_file(file_id)?
                {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
                target
                    .outstanding_irp_refs
                    .checked_add(1)
                    .ok_or(NtStatus::INSUFFICIENT_RESOURCES)?;
            }
            if !is_create_major(record.origin_major) {
                record.user_data = file.request_context();
            }
            file.outstanding_irp_refs
                .checked_add(1)
                .ok_or(NtStatus::INSUFFICIENT_RESOURCES)?;
            let file = self.files.get_mut(file_id).expect("validated file");
            if record.subsidiary_file_lifecycle.is_none() { if let Some(IoParameters::Create(parameters)) =
                record.current_stack().map(|stack| &stack.parameters)
            {
                file.opened_case_sensitive = parameters.opened_case_sensitive;
            } }
            file.outstanding_irp_refs += 1;
            if related_file.is_some() {
                file.related_file = None;
            }
            if let Some(related_file) = related_file {
                self.files
                    .get_mut(related_file)
                    .expect("validated related File")
                    .outstanding_irp_refs += 1;
            }
            if let Some(target_file) = target_file {
                self.files
                    .get_mut(target_file)
                    .expect("validated set-information target File")
                    .outstanding_irp_refs += 1;
            }
        }
        if let Some(IoParameters::Create(parameters)) =
            record.current_stack().map(|stack| &stack.parameters)
        {
            record.create_case_sensitive = parameters.opened_case_sensitive;
        }
        record.device_control_method = match record.current_stack().map(|stack| &stack.parameters) {
            Some(IoParameters::DeviceControl(parameters))
            | Some(IoParameters::InternalDeviceControl(parameters)) => {
                Some(nt_io_abi::ioctl::method(parameters.ioctl_code))
            }
            _ => None,
        };
        let id = self.irps.insert(record);
        self.irps.get_mut(id).expect("just inserted").id = id;
        Ok(id)
    }

    pub fn irp(&self, id: IrpId) -> Option<&IrpRecord> {
        self.irps.get(id)
    }
    pub fn irp_mut(&mut self, id: IrpId) -> Option<&mut IrpRecord> {
        if self.irp(id).is_some_and(|irp| irp.completion_ack_reservation.is_some()) {
            return None;
        }
        self.irps.get_mut(id)
    }
    pub fn free_irp(&mut self, id: IrpId) -> Option<IrpRecord> {
        if self.irp(id).is_some_and(|irp| irp.detached_file_owner || irp.completion_ack_reservation.is_some()) {
            return None;
        }
        let record = self.irps.remove(id)?;
        self.paging_read_watches.retire(id);
        self.completed_irps.retain(|queued| *queued != id);
        if let Some(file_id) = record.file_id {
            if let Some(file) = self.files.get_mut(file_id) {
                file.outstanding_irp_refs = file
                    .outstanding_irp_refs
                    .checked_sub(1)
                    .expect("canonical FILE_OBJECT IRP reference underflow");
            }
        }
        let related_file = match record.current_stack().map(|stack| &stack.parameters) {
            Some(IoParameters::Create(parameters)) => parameters.related_file,
            _ => None,
        };
        if let Some(related_file) = related_file {
            let close_deferred = {
                let parent = self
                    .files
                    .get_mut(related_file)
                    .expect("canonical related FILE_OBJECT disappeared before CREATE IRP");
                parent.outstanding_irp_refs = parent
                    .outstanding_irp_refs
                    .checked_sub(1)
                    .expect("canonical related FILE_OBJECT IRP reference underflow");
                parent.close_deferred
            };
            if close_deferred {
                self.queue_deferred_file_close(related_file);
            }
        }
        let target_file = match record.current_stack().map(|stack| &stack.parameters) {
            Some(IoParameters::SetInformation(parameters)) => parameters.target_file,
            _ => None,
        };
        if let Some(target_file) = target_file {
            let close_deferred = {
                let target = self
                    .files
                    .get_mut(target_file)
                    .expect("canonical target FILE_OBJECT disappeared before SET IRP");
                target.outstanding_irp_refs = target
                    .outstanding_irp_refs
                    .checked_sub(1)
                    .expect("canonical target FILE_OBJECT IRP reference underflow");
                target.close_deferred
            };
            if close_deferred {
                self.queue_deferred_file_close(target_file);
            }
        }
        Some(record)
    }

    pub(crate) fn queue_deferred_file_close(&mut self, file_id: FileId) {
        if self.file(file_id).is_some_and(|file| !file.close_retry_queued) {
            let count = self.deferred_file_close_queued
                .checked_add(1)
                .expect("queued File count cannot exceed live File storage");
            self.file_mut(file_id)
                .expect("validated File close latch")
                .close_retry_queued = true;
            self.deferred_file_close_queued = count;
        }
    }

    pub(crate) fn take_deferred_file_close(&mut self, file_id: FileId) -> bool {
        if !self.file(file_id).is_some_and(|file| file.close_retry_queued) {
            return false;
        }
        let count = self.deferred_file_close_queued
            .checked_sub(1)
            .expect("queued File latch must be included in summary count");
        self.file_mut(file_id)
            .expect("validated File close latch")
            .close_retry_queued = false;
        self.deferred_file_close_queued = count;
        true
    }
    pub fn irp_count(&self) -> usize {
        self.irps.len()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    mod exact_external_pnp;
    mod detached_external_pnp;
    mod detached_external_pnp_completion;
    mod detached_external_control_tests;
    mod paging_read_timing;
    mod returned_completion;

    use super::*;
    use nt_io_abi::{ioctl, major};
    use nt_status::NtStatus;
    use nt_types::{AccessMask, ClientId, HandleValue, NtPath, ObjectId};
    use proptest::prelude::*;

    fn path(s: &str) -> NtPath {
        NtPath::parse_str(s).unwrap()
    }

    fn io() -> IoManager<MockObjectPort> {
        IoManager::new(MockObjectPort::new())
    }

    fn peer_backend(
        om: &mut IoManager<MockObjectPort>,
        control: &MockPeerControl,
    ) -> (DriverPeerBackend<MockDriverPeer>, HostedDomainIdentity) {
        let identity = om.register_hosted_domain();
        (
            DriverPeerBackend::new(control.transport(), identity, None).unwrap(),
            identity,
        )
    }

    fn a_driver(om: &mut IoManager<MockObjectPort>) -> DriverId {
        om.register_driver(DriverRecord::new(
            ObjectId::NULL,
            path("\\Driver\\Test"),
            DriverBackendId(1),
            MajorFunctionTable::new(),
        ))
    }

    fn a_device(om: &mut IoManager<MockObjectPort>, driver: DriverId) -> DeviceId {
        om.add_device(DeviceRecord::new(
            ObjectId::NULL,
            driver,
            Some(path("\\Device\\Test0")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        ))
    }

    fn named_device(om: &mut IoManager<MockObjectPort>, driver: DriverId, name: &str) -> DeviceId {
        om.add_device(DeviceRecord::new(
            ObjectId::NULL,
            driver,
            Some(path(name)),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        ))
    }

    #[test]
    fn driver_device_registration() {
        let mut om = io();
        let drv = a_driver(&mut om);
        assert_eq!(om.driver(drv).unwrap().id, drv);
        assert_eq!(om.driver_count(), 1);

        let dev = a_device(&mut om, drv);
        let d = om.device(dev).unwrap();
        assert_eq!(d.id, dev);
        assert_eq!(d.driver_id, drv);
        assert_eq!(d.top_of_stack, dev);
        assert_eq!(om.devices_of(drv), &[dev]);
        assert!(d.is_buffered_io());
    }

    #[test]
    fn failed_driver_publication_rolls_back_record_and_backend() {
        let mut om = io();
        om.create_driver(
            &path("\\Driver\\Collision"),
            Box::new(MockDriverBackend::new()),
        )
        .unwrap();
        assert_eq!(om.driver_count(), 1);
        assert_eq!(om.backends.len(), 1);

        assert_eq!(
            om.create_driver_peer(
                &path("\\Driver\\Collision"),
                Box::new(MockDriverBackend::new()),
            ),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        assert_eq!(om.driver_count(), 1);
        assert_eq!(om.backends.len(), 1);

        assert_eq!(
            om.create_driver_peer_with_major_table(
                &path("\\Driver\\Collision"),
                Box::new(MockDriverBackend::new()),
                MajorFunctionTable::new(),
            ),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        assert_eq!(om.driver_count(), 1);
        assert_eq!(om.backends.len(), 1);

        let next = om
            .create_driver(
                &path("\\Driver\\AfterCollision"),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        assert_eq!(om.driver(next).unwrap().backend, DriverBackendId(1));
        assert_eq!(om.driver_count(), 2);
        assert_eq!(om.backends.len(), 2);
    }

    #[test]
    fn driver_device_records_resolve_by_object_id_and_name() {
        let mut om = io();
        let drv = a_driver(&mut om);
        let dev = a_device(&mut om, drv);
        let driver_obj = ObjectId(0x111);
        let device_obj = ObjectId(0x222);
        om.driver_mut(drv).unwrap().object_id = driver_obj;
        om.device_mut(dev).unwrap().object_id = device_obj;

        assert_eq!(om.driver_id_by_object_id(driver_obj), Some(drv));
        assert_eq!(om.driver_id_by_name(&path("\\Driver\\Test")), Some(drv));
        assert_eq!(om.device_id_by_object_id(device_obj), Some(dev));
        assert_eq!(om.device_id_by_name(&path("\\Device\\Test0")), Some(dev));
        assert_eq!(om.driver_id_by_name(&path("\\Driver\\Missing")), None);
        assert_eq!(om.device_id_by_name(&path("\\Device\\Missing")), None);
        assert_eq!(om.driver_id_by_object_id(ObjectId(0x333)), None);
        assert_eq!(om.device_id_by_object_id(ObjectId(0x333)), None);
    }

    #[test]
    fn stale_ids_are_rejected() {
        let mut om = io();
        let drv = a_driver(&mut om);
        let dev = a_device(&mut om, drv);

        assert!(om.remove_device(dev).is_some());
        assert!(om.device(dev).is_none()); // stale id no longer resolves
        assert!(om.remove_device(dev).is_none()); // double remove is a no-op
        assert!(om.devices_of(drv).is_empty());

        // Reusing the slot yields a fresh id; the old id stays stale.
        let dev2 = a_device(&mut om, drv);
        assert_ne!(dev2, dev);
        assert!(om.device(dev).is_none());
        assert!(om.device(dev2).is_some());
        assert_eq!(om.devices_of(drv), &[dev2]);
    }

    #[test]
    fn attach_and_detach_device_stack_updates_all_top_links() {
        let mut om = io();
        let drv = a_driver(&mut om);
        let lower = named_device(&mut om, drv, "\\Device\\Lower");
        let filter = named_device(&mut om, drv, "\\Device\\Filter");
        let upper = named_device(&mut om, drv, "\\Device\\Upper");

        assert_eq!(om.attach_device_to_stack(filter, lower), Ok(lower));
        assert_eq!(om.device(filter).unwrap().attached_to, Some(lower));
        assert_eq!(om.device(filter).unwrap().stack_size, 2);
        assert_eq!(om.device(lower).unwrap().top_of_stack, filter);
        assert_eq!(om.device(filter).unwrap().top_of_stack, filter);

        assert_eq!(om.attach_device_to_stack(upper, lower), Ok(filter));
        assert_eq!(om.device(upper).unwrap().attached_to, Some(filter));
        assert_eq!(om.device(upper).unwrap().stack_size, 3);
        assert_eq!(om.device(lower).unwrap().top_of_stack, upper);
        assert_eq!(om.device(filter).unwrap().top_of_stack, upper);
        assert_eq!(om.device(upper).unwrap().top_of_stack, upper);

        assert_eq!(om.detach_device_from_stack(upper), Ok(filter));
        assert_eq!(om.device(upper).unwrap().attached_to, None);
        assert_eq!(om.device(upper).unwrap().top_of_stack, upper);
        assert_eq!(om.device(upper).unwrap().stack_size, 1);
        assert_eq!(om.device(lower).unwrap().top_of_stack, filter);
        assert_eq!(om.device(filter).unwrap().top_of_stack, filter);
    }

    #[test]
    fn a_device_keeps_the_security_it_was_created_with() {
        let mut om = io();
        let driver = om
            .create_driver(&path("\\Driver\\Secured"), Box::new(MockDriverBackend::new()))
            .unwrap();
        let create = |om: &mut IoManager<_>, name: &str, sddl: Option<&str>| {
            let sddl = sddl.map(|sddl| {
                nt_security::device_security_descriptor_from_sddl(
                    &sddl.encode_utf16().collect::<Vec<_>>(),
                )
                .unwrap()
            });
            let (name, kind) = (path(name), DeviceType(0x07)); // FILE_DEVICE_DISK
            let (characteristics, flags) = (DeviceCharacteristics::empty(), DeviceFlags::empty());
            match sddl {
                Some(sddl) => om.create_device_secure(
                    driver, Some(&name), kind, characteristics, flags, 0, &sddl,
                ),
                None => om.create_device(driver, Some(&name), kind, characteristics, flags, 0),
            }
            .unwrap()
        };
        let disk = create(&mut om, "\\Device\\Disk0", None);
        let kernel_only = create(&mut om, "\\Device\\Disk1", Some("D:P"));
        let system = nt_security::AccessToken::system();
        let subject = nt_security::CapturedSubjectTokens {
            primary: &system,
            client: None,
            process_audit_id: 0,
        };
        let open = |om: &IoManager<_>, device| {
            let (descriptor, target) = om.device_open_security(device, true).unwrap();
            assert_eq!(target.device_type, 0x07);
            nt_security::authorize_device_open(
                &subject, descriptor, target, 0x8000_0000, nt_security::ProcessorMode::UserMode,
            )
        };
        assert_eq!(open(&om, disk), Ok(0x0012_0089));
        assert_eq!(open(&om, kernel_only), Err(0xC000_0022));
        assert_eq!(
            om.device_open_security(DeviceId::NULL, true).unwrap_err(),
            NtStatus::INVALID_PARAMETER
        );
    }

    #[test]
    fn a_security_change_reaches_the_whole_stack_only_over_a_physical_device() {
        let mut om = io();
        let driver = om
            .create_driver(&path("\\Driver\\Stacked"), Box::new(MockDriverBackend::new()))
            .unwrap();
        let [lower, middle, upper] = core::array::from_fn(|_| {
            om.create_device(
                driver, None, DeviceType::UNKNOWN, DeviceCharacteristics::empty(),
                DeviceFlags::empty(), 0,
            )
            .unwrap()
        });
        om.attach_device_to_stack(middle, lower).unwrap();
        om.attach_device_to_stack(upper, middle).unwrap();
        const DACL: u32 = nt_security::DACL_SECURITY_INFORMATION;
        let admins = nt_security::device_security_descriptor_from_sddl(
            &"D:P(A;;GA;;;BA)".encode_utf16().collect::<Vec<_>>(),
        )
        .unwrap();
        let dacl = |om: &IoManager<_>, device| {
            nt_security::query_object_security(Some(om.device_security(device).unwrap()), DACL)
                .unwrap()
        };
        let original = dacl(&om, lower);

        let client = om.register_client();
        for (name, itself) in [("", Some(lower)), ("\\", None), ("\\leaf", None)] {
            let file = om
                .allocate_external_file(
                    client, lower, AccessMask::GENERIC_READ, ShareAccess::empty(),
                    CreateOptions::empty(),
                    nt_types::UnicodeString::from_units(&name.encode_utf16().collect::<Vec<_>>()),
                )
                .unwrap();
            assert_eq!(om.device_opened_directly(file), Ok(itself), "{name:?}");
        }

        om.set_device_security(middle, |_| false, DACL, &admins).unwrap();
        let changed = dacl(&om, middle);
        assert_ne!(changed, original);
        assert_eq!([dacl(&om, lower), dacl(&om, upper)], [original.clone(), original.clone()]);

        om.set_device_security(middle, |device| device == lower, DACL, &admins).unwrap();
        assert_eq!([dacl(&om, lower), dacl(&om, upper)], [changed.clone(), changed.clone()]);
        assert!(om.set_device_security(middle, |_| false, DACL, &[0; 20]).is_err());
        assert_eq!(dacl(&om, middle), changed);
    }

    #[test]
    fn driver_path_information_resolves_names_across_the_live_attachment_stack() {
        let mut om = io();
        let client = om.register_client();
        let lower_driver = om
            .create_driver(
                &path("\\Driver\\VolumeBase"),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let filter_driver = om
            .create_driver(
                &path("\\Driver\\VolumeFilter"),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        om.create_driver(
            &path("\\Driver\\Unrelated"),
            Box::new(MockDriverBackend::new()),
        )
        .unwrap();
        let lower = om
            .create_device(
                lower_driver,
                Some(&path("\\Device\\Volume0")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let filter = om
            .create_device(
                filter_driver,
                Some(&path("\\Device\\VolumeFilter0")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        assert_eq!(om.attach_device_to_stack(filter, lower), Ok(lower));

        let handle = open_read(&mut om, client, "\\Device\\Volume0").unwrap();
        let (file, _, _) = om
            .reference_open_file_details(client, handle, AccessMask::GENERIC_READ)
            .unwrap();
        let utf16 = |name: &str| name.encode_utf16().collect::<Vec<_>>();

        assert_eq!(
            om.driver_in_file_path(client, file, &utf16("\\driver\\volumefilter")),
            Ok(true)
        );
        assert_eq!(
            om.driver_in_file_path(client, file, &utf16("\\DRIVER\\VOLUMEBASE")),
            Ok(true)
        );
        assert_eq!(
            om.driver_in_file_path(client, file, &utf16("\\Driver\\Unrelated")),
            Ok(false)
        );
        assert_eq!(
            om.driver_in_file_path(client, file, &utf16("\\Driver\\Missing")),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        assert_eq!(
            om.driver_in_file_path(ClientId(client.0 + 1), file, &utf16("\\Driver\\VolumeBase")),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn delete_device_marks_pending_until_references_detach() {
        let mut om = io();
        let drv = a_driver(&mut om);
        let lower = named_device(&mut om, drv, "\\Device\\Lower");
        let upper = named_device(&mut om, drv, "\\Device\\Upper");
        assert_eq!(om.attach_device_to_stack(upper, lower), Ok(lower));

        assert_eq!(
            om.delete_device(lower).err(),
            Some(NtStatus::DELETE_PENDING)
        );
        assert!(om.device(lower).unwrap().delete_pending);
        assert!(om.device(lower).is_some());

        assert_eq!(om.detach_device_from_stack(upper), Ok(lower));
        assert!(om.delete_device(upper).is_ok());
        assert!(om.device(upper).is_none());
        assert!(!om.devices_of(drv).contains(&upper));

        assert!(om.delete_device(lower).is_ok());
        assert!(om.device(lower).is_none());
        assert!(om.devices_of(drv).is_empty());
    }

    #[test]
    fn delete_device_waits_for_open_files() {
        let mut om = io();
        let client = om.register_client();
        let drv = om
            .create_driver(&path("\\Driver\\Refs"), Box::new(MockDriverBackend::new()))
            .unwrap();
        let dev = om
            .create_device(
                drv,
                Some(&path("\\Device\\Refs")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let _handle = om
            .open(
                client,
                &path("\\Device\\Refs"),
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::empty(),
                0,
            )
            .unwrap();

        assert_eq!(
            om.can_delete_device(dev).err(),
            Some(NtStatus::DELETE_PENDING)
        );
        assert_eq!(om.delete_device(dev).err(), Some(NtStatus::DELETE_PENDING));
        assert!(om.device(dev).unwrap().delete_pending);
    }

    #[test]
    fn destroy_device_removes_object_manager_route() {
        let mut om = io();
        let drv = om
            .create_driver(
                &path("\\Driver\\DeleteOne"),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let dev = om
            .create_device(
                drv,
                Some(&path("\\Device\\DeleteOne")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();

        assert!(om.destroy_device(dev).is_ok());
        assert!(om.device(dev).is_none());
        assert!(om.devices_of(drv).is_empty());
        assert_eq!(
            om.port_mut()
                .open_device_object(&path("\\Device\\DeleteOne")),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
    }

    #[test]
    fn destroy_driver_removes_devices_and_driver_record() {
        let mut om = io();
        let drv = om
            .create_driver(
                &path("\\Driver\\Unloadable"),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let dev0 = om
            .create_device(
                drv,
                Some(&path("\\Device\\Unload0")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let dev1 = om
            .create_device(
                drv,
                Some(&path("\\Device\\Unload1")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();

        let record = om.destroy_driver(drv).unwrap();
        assert_eq!(record.unload_state, DriverUnloadState::Unloaded);
        assert!(om.driver(drv).is_none());
        assert!(om.device(dev0).is_none());
        assert!(om.device(dev1).is_none());
        assert_eq!(
            om.port_mut().open_device_object(&path("\\Device\\Unload0")),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        assert_eq!(
            om.port_mut().open_device_object(&path("\\Device\\Unload1")),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
    }

    #[test]
    fn destroy_driver_waits_for_open_device_references() {
        let mut om = io();
        let client = om.register_client();
        let drv = om
            .create_driver(&path("\\Driver\\Busy"), Box::new(MockDriverBackend::new()))
            .unwrap();
        let dev = om
            .create_device(
                drv,
                Some(&path("\\Device\\Busy")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let _handle = om
            .open(
                client,
                &path("\\Device\\Busy"),
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::empty(),
                0,
            )
            .unwrap();

        assert_eq!(om.destroy_driver(drv).err(), Some(NtStatus::DELETE_PENDING));
        assert_eq!(
            om.driver(drv).unwrap().unload_state,
            DriverUnloadState::Loaded
        );
        assert!(!om.device(dev).unwrap().delete_pending);
        assert_eq!(
            om.port_mut().open_device_object(&path("\\Device\\Busy")),
            Ok(om.device(dev).unwrap().object_id)
        );
    }

    #[test]
    fn driver_unload_is_callback_fenced_and_never_force_deletes_devices() {
        let mut om = io();
        let driver = om
            .create_driver(
                &path("\\Driver\\RetainedUnload"),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let device = om
            .create_device(
                driver,
                Some(&path("\\Device\\RetainedUnload0")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();

        om.request_driver_unload_records(driver).unwrap();
        assert_eq!(
            om.driver(driver).unwrap().unload_state,
            DriverUnloadState::UnloadRequested
        );
        assert!(om.device(device).unwrap().delete_pending);
        assert_eq!(
            om.remove_driver_records_after_unload(driver).err(),
            Some(NtStatus::INVALID_DEVICE_REQUEST)
        );

        om.complete_driver_unload_callback(driver).unwrap();
        assert_eq!(
            om.remove_driver_records_after_unload(driver).err(),
            Some(NtStatus::DELETE_PENDING)
        );
        assert!(om.driver(driver).is_some());
        assert!(om.device(device).is_some());

        om.destroy_device(device).unwrap();
        let record = om.remove_driver_records_after_unload(driver).unwrap();
        assert_eq!(record.unload_state, DriverUnloadState::Unloaded);
        assert!(om.driver(driver).is_none());
    }

    #[test]
    fn driver_unload_refuses_live_irps_and_both_attachment_directions() {
        let mut pending = MockDriverBackend::new();
        pending.set_force_pending(true);
        let (om, _client, irp) = pending_read(pending);
        let driver = om.irp(irp).unwrap().origin_driver_id;
        assert_eq!(
            om.can_begin_driver_unload(driver),
            Err(NtStatus::DEVICE_BUSY)
        );
        assert_eq!(
            om.driver(driver).unwrap().unload_state,
            DriverUnloadState::Loaded
        );

        let mut attached = io();
        let lower_driver = a_driver(&mut attached);
        let lower = attached.add_device(DeviceRecord::new(
            ObjectId::NULL,
            lower_driver,
            None,
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::empty(),
            0,
        ));
        let upper_driver = a_driver(&mut attached);
        let upper = attached.add_device(DeviceRecord::new(
            ObjectId::NULL,
            upper_driver,
            None,
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::empty(),
            0,
        ));
        attached.attach_device_to_stack(upper, lower).unwrap();
        assert_eq!(
            attached.can_begin_driver_unload(lower_driver),
            Err(NtStatus::DELETE_PENDING)
        );
        assert_eq!(
            attached.can_begin_driver_unload(upper_driver),
            Err(NtStatus::DELETE_PENDING)
        );
    }

    #[test]
    fn null_and_cross_store_ids_never_resolve() {
        let mut om = io();
        assert!(om.driver(DriverId::NULL).is_none());
        assert!(om.device(DeviceId::NULL).is_none());
        assert!(om.file(FileId::NULL).is_none());
        assert!(om.irp(IrpId::NULL).is_none());

        let drv = a_driver(&mut om);
        // A device id with the driver's bit pattern must not resolve as a device.
        assert!(om.device(DeviceId(drv.raw())).is_none());
    }

    #[test]
    fn file_lifecycle_transitions() {
        let mut om = io();
        let drv = a_driver(&mut om);
        let dev = a_device(&mut om, drv);
        let fid = om.add_file(FileRecord::new(
            ObjectId::NULL,
            ClientId(1),
            dev,
            AccessMask::GENERIC_READ,
            ShareAccess::READ,
            CreateOptions::empty(),
            path("\\Device\\Test0").to_unicode_string(),
        ));

        let f = om.file_mut(fid).unwrap();
        assert_eq!(f.state, FileState::Allocated);
        assert!(f.transition(FileState::CreateIrpDispatched));
        assert!(f.transition(FileState::Open));
        assert!(f.state.is_open());
        assert!(!f.transition(FileState::Allocated)); // illegal
        assert!(f.transition(FileState::CleanupPending));
        assert!(f.transition(FileState::CleanupComplete));
        assert!(f.transition(FileState::ClosePending));
        assert!(f.transition(FileState::Closed));
        assert!(f.state.is_closed());
        assert!(!f.transition(FileState::Open)); // closed is terminal
    }

    #[test]
    fn irp_lifecycle_transitions() {
        let mut om = io();
        let drv = a_driver(&mut om);
        let dev = a_device(&mut om, drv);
        let record = om
            .build_irp_record(
                ClientId(1),
                drv,
                dev,
                None,
                major::IRP_MJ_CREATE,
                IoParameters::Unsupported,
            )
            .unwrap();
        let iid = om.allocate_irp(record).unwrap();

        let irp = om.irp_mut(iid).unwrap();
        assert_eq!(irp.state, IrpState::Allocated);
        assert_eq!(irp.status, NtStatus::PENDING);
        assert!(!irp.transition(IrpState::Completed)); // can't skip to completion
        assert!(irp.transition(IrpState::Initialized));
        assert!(irp.transition(IrpState::Dispatched));
        assert!(irp.transition(IrpState::Completing));
        assert!(irp.transition(IrpState::Completed));
        assert!(irp.state.is_final());
        assert!(!irp.transition(IrpState::Completed)); // no double-completion
        assert!(irp.transition(IrpState::Freed));
    }

    #[test]
    fn irp_pending_then_cancel_path() {
        let mut om = io();
        let drv = a_driver(&mut om);
        let dev = a_device(&mut om, drv);
        let record = om
            .build_irp_record(
                ClientId(1),
                drv,
                dev,
                None,
                major::IRP_MJ_READ,
                IoParameters::Unsupported,
            )
            .unwrap();
        let iid = om.allocate_irp(record).unwrap();
        let irp = om.irp_mut(iid).unwrap();
        assert!(irp.transition(IrpState::Initialized));
        assert!(irp.transition(IrpState::Dispatched));
        assert!(irp.transition(IrpState::Pending));
        assert!(irp.transition(IrpState::CancelRequested));
        assert!(irp.transition(IrpState::Cancelled));
        assert!(irp.transition(IrpState::Freed));
    }

    #[test]
    fn major_function_table() {
        let mut t = MajorFunctionTable::new();
        assert_eq!(t.get(major::IRP_MJ_CREATE), DispatchTarget::Unsupported);
        t.set(
            major::IRP_MJ_CREATE,
            DispatchTarget::Mock(MockDispatchId(7)),
        );
        assert_eq!(
            t.get(major::IRP_MJ_CREATE),
            DispatchTarget::Mock(MockDispatchId(7))
        );
        assert_eq!(t.get(0xff), DispatchTarget::Unsupported); // out of range
        t.set_all(DispatchTarget::DriverPeer(DriverPeerId(3)));
        assert_eq!(
            t.get(major::IRP_MJ_DEVICE_CONTROL),
            DispatchTarget::DriverPeer(DriverPeerId(3))
        );
        t.retarget(DispatchTarget::DriverPeer(DriverPeerId(9)));
        assert_eq!(
            t.get(major::IRP_MJ_DEVICE_CONTROL),
            DispatchTarget::DriverPeer(DriverPeerId(9))
        );
        t.retarget(DispatchTarget::Kernel(DriverBackendId(11)));
        assert_eq!(
            t.get(major::IRP_MJ_DEVICE_CONTROL),
            DispatchTarget::Kernel(DriverBackendId(11))
        );
    }

    #[test]
    fn driver_peer_create_uses_object_port_and_supplied_major_table() {
        let mut om = io();
        let mut dispatch = MajorFunctionTable::new();
        dispatch.set(
            major::IRP_MJ_DEVICE_CONTROL,
            DispatchTarget::DriverPeer(DriverPeerId(0)),
        );
        let driver = om
            .create_driver_peer_with_major_table(
                &path("\\Driver\\Peer"),
                Box::new(MockDriverBackend::new()),
                dispatch,
            )
            .unwrap();
        let record = om.driver(driver).unwrap();
        assert_ne!(record.object_id, ObjectId::NULL);
        assert_eq!(
            record.dispatch.get(major::IRP_MJ_DEVICE_CONTROL),
            DispatchTarget::DriverPeer(DriverPeerId(record.backend.0))
        );
        assert_eq!(
            record.dispatch.get(major::IRP_MJ_CREATE),
            DispatchTarget::Unsupported
        );
    }

    #[test]
    fn kernel_driver_create_uses_kernel_backend_target() {
        let mut om = io();
        let mut dispatch = MajorFunctionTable::new();
        dispatch.set(
            major::IRP_MJ_DEVICE_CONTROL,
            DispatchTarget::Kernel(DriverBackendId(0)),
        );
        let driver = om
            .create_kernel_driver_with_major_table(
                &path("\\Driver\\KernelVideo"),
                Box::new(MockDriverBackend::new()),
                dispatch,
            )
            .unwrap();
        let record = om.driver(driver).unwrap();
        assert_ne!(record.object_id, ObjectId::NULL);
        assert_eq!(
            record.dispatch.get(major::IRP_MJ_DEVICE_CONTROL),
            DispatchTarget::Kernel(record.backend)
        );
        assert_eq!(
            record.dispatch.get(major::IRP_MJ_CREATE),
            DispatchTarget::Unsupported
        );
    }

    proptest! {
        /// Random insert/remove sequences keep the store consistent: every live
        /// id resolves, every removed id stays stale, and the count matches.
        #[test]
        fn store_stays_consistent(ops in prop::collection::vec(any::<bool>(), 0..200)) {
            let mut store: GenStore<IrpId, u64> = GenStore::new();
            let mut live: std::vec::Vec<(IrpId, u64)> = std::vec::Vec::new();
            let mut stale: std::vec::Vec<IrpId> = std::vec::Vec::new();
            let mut counter = 0u64;

            for insert in ops {
                if insert || live.is_empty() {
                    let val = counter;
                    counter += 1;
                    let id = store.insert(val);
                    prop_assert_eq!(store.get(id), Some(&val));
                    live.push((id, val));
                } else {
                    let (id, val) = live.remove(live.len() / 2);
                    prop_assert_eq!(store.remove(id), Some(val));
                    stale.push(id);
                }
                // Invariants after every op.
                prop_assert_eq!(store.len(), live.len());
                for (id, val) in &live {
                    prop_assert_eq!(store.get(*id), Some(val));
                }
                for id in &stale {
                    prop_assert!(store.get(*id).is_none());
                }
            }
        }
    }

    // --- Object Manager port (Milestone 3) ---------------------------------

    #[test]
    fn mock_port_device_open_and_symlink() {
        let mut port = MockObjectPort::new();
        // Create a named device + a DOS-devices symlink to it.
        let dev = port
            .create_device_object(Some(&path("\\Device\\Test0")), 100)
            .unwrap();
        port.create_symbolic_link(&path("\\??\\Test0"), &path("\\Device\\Test0"))
            .unwrap();

        // Open by direct path and via the symlink both resolve to the device.
        assert_eq!(port.open_device_object(&path("\\Device\\Test0")), Ok(dev));
        assert_eq!(port.open_device_object(&path("\\??\\Test0")), Ok(dev));
        assert_eq!(
            port.open_device_object(&path("\\Device\\Missing")),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        assert!(port.reference_device(dev).is_ok());
    }

    #[test]
    fn mock_port_file_handle_lifecycle() {
        let mut port = MockObjectPort::new();
        let client = port.register_client();
        let dev = port
            .create_device_object(Some(&path("\\Device\\Test0")), 1)
            .unwrap();

        let (file, handle) = port
            .create_file_object_and_handle(client, dev, 7, AccessMask::GENERIC_READ)
            .unwrap();

        // Reference within granted access succeeds; beyond it is denied.
        assert_eq!(
            port.reference_file_by_handle(client, handle, AccessMask::GENERIC_READ),
            Ok(file)
        );
        assert_eq!(
            port.reference_file_by_handle(client, handle, AccessMask::GENERIC_WRITE),
            Err(NtStatus::ACCESS_DENIED)
        );
        // Another client cannot use this handle.
        let other = port.register_client();
        assert_eq!(
            port.reference_file_by_handle(other, handle, AccessMask::GENERIC_READ),
            Err(NtStatus::INVALID_HANDLE)
        );
        // Close makes it stale.
        assert!(port.close_handle(client, handle).is_ok());
        assert_eq!(
            port.reference_file_by_handle(client, handle, AccessMask::GENERIC_READ),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn mock_port_bad_device_and_symlink_errors() {
        let mut port = MockObjectPort::new();
        let client = port.register_client();
        // File-and-handle against an unknown device object fails.
        assert_eq!(
            port.create_file_object_and_handle(client, ObjectId(999), 1, AccessMask::empty()),
            Err(NtStatus::INVALID_PARAMETER)
        );
        // reference_device rejects a non-device id.
        assert_eq!(
            port.reference_device(ObjectId(999)),
            Err(NtStatus::OBJECT_TYPE_MISMATCH)
        );
        // Duplicate symlink + delete of a missing link.
        port.create_symbolic_link(&path("\\??\\A"), &path("\\Device\\A"))
            .unwrap();
        assert_eq!(
            port.create_symbolic_link(&path("\\??\\A"), &path("\\Device\\A")),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        assert!(port.delete_symbolic_link(&path("\\??\\A")).is_ok());
        assert_eq!(
            port.delete_symbolic_link(&path("\\??\\A")),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
    }

    // --- Mock driver backend (Milestone 4) ---------------------------------

    fn projection(major: u8, parameters: IoParameters) -> IrpProjection {
        IrpProjection {
            create_case_sensitive: false,
            file_name: None,
            file_create_options: 0,
            irp_id: IrpId::new(1, 1),
            driver_id: DriverId::new(1, 1),
            device_id: DeviceId::new(1, 1),
            file_id: None,
            stack_location: 0,
            stack_count: 1,
            major,
            minor: 0,
            flags: StackFlags::empty(),
            control: StackControl::empty(),
            status: NtStatus::PENDING,
            information: 0,
            parameters,
            buffer: None,
            user_data: 0,
            requestor_tid: 0,
            request_flags: Default::default(),
        }
    }

    fn ctx<'a>(buf: &'a mut [u8]) -> DispatchContext<'a> {
        DispatchContext::new(DriverId::NULL, ClientId(1), buf)
    }

    #[test]
    fn irp_projection_uses_only_the_current_stack_location() {
        let origin_driver = DriverId::new(1, 1);
        let current_driver = DriverId::new(2, 1);
        let origin_device = DeviceId::new(1, 1);
        let current_device = DeviceId::new(2, 1);
        let mut record = IrpRecord::new(ClientId(7), origin_device, None, major::IRP_MJ_READ);
        record.id = IrpId::new(3, 1);
        record.origin_driver_id = origin_driver;
        record.origin_minor = 0xee;
        record.status = NtStatus::NOT_SUPPORTED;
        record.information = 0x1234;
        let mut current =
            IoStackLocation::new(current_driver, major::IRP_MJ_WRITE, current_device, None);
        current.minor = 9;
        current.flags = StackFlags::CASE_SENSITIVE;
        current.control = StackControl::INVOKE_ON_ERROR;
        current.parameters = IoParameters::Write(ReadWriteParameters {
            length: 17,
            key: 4,
            offset: 0x1234,
        });
        record.stack.push(current.clone());

        let projection = IrpProjection::from_record(&record).unwrap();
        assert_eq!(projection.driver_id, current_driver);
        assert_eq!(projection.device_id, current_device);
        assert_eq!(projection.major, major::IRP_MJ_WRITE);
        assert_eq!(projection.minor, 9);
        assert_eq!(projection.flags, StackFlags::CASE_SENSITIVE);
        assert_eq!(projection.control, StackControl::INVOKE_ON_ERROR);
        assert_eq!(projection.status, NtStatus::NOT_SUPPORTED);
        assert_eq!(projection.information, 0x1234);
        assert_eq!(projection.parameters, current.parameters);
        assert_eq!((projection.stack_location, projection.stack_count), (0, 1));

        record.current_location = 1;
        assert_eq!(
            IrpProjection::from_record(&record),
            Err(NtStatus::INVALID_PARAMETER)
        );
    }

    #[test]
    fn mock_create_sync_and_failure() {
        let mut d = MockDriverBackend::new();
        let mut buf = [0u8; 0];
        let create = || {
            projection(
                major::IRP_MJ_CREATE,
                IoParameters::Create(Default::default()),
            )
        };
        assert_eq!(
            d.dispatch_irp(ctx(&mut buf), &create()).unwrap(),
            DispatchOutcome::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
            }
        );
        d.set_create_status(NtStatus::ACCESS_DENIED);
        assert_eq!(
            d.dispatch_irp(ctx(&mut buf), &create()).unwrap(),
            DispatchOutcome::Failed {
                status: NtStatus::ACCESS_DENIED
            }
        );
    }

    #[test]
    fn mock_read_returns_fixed_data() {
        let mut d = MockDriverBackend::new().with_read_data(b"hello");
        let mut buf = [0u8; 16];
        let out = d
            .dispatch_irp(
                ctx(&mut buf),
                &projection(
                    major::IRP_MJ_READ,
                    IoParameters::Read(ReadWriteParameters {
                        length: 5,
                        ..Default::default()
                    }),
                ),
            )
            .unwrap();
        assert_eq!(
            out,
            DispatchOutcome::Completed {
                status: NtStatus::SUCCESS,
                information: 5,
                file_context: None,
            }
        );
        assert_eq!(&buf[..5], b"hello");
    }

    #[test]
    fn mock_write_records_bytes() {
        let mut d = MockDriverBackend::new();
        let mut buf = *b"payload!";
        let out = d
            .dispatch_irp(
                ctx(&mut buf),
                &projection(
                    major::IRP_MJ_WRITE,
                    IoParameters::Write(ReadWriteParameters {
                        length: 8,
                        ..Default::default()
                    }),
                ),
            )
            .unwrap();
        assert_eq!(
            out,
            DispatchOutcome::Completed {
                status: NtStatus::SUCCESS,
                information: 8,
                file_context: None,
            }
        );
        assert_eq!(d.written(), b"payload!");
    }

    #[test]
    fn mock_ioctl_echo_and_status() {
        let mut d = MockDriverBackend::new();
        let dc = IoParameters::DeviceControl(DeviceControlParameters {
            ioctl_code: 0,
            input_len: 8,
            output_len: 8,
            output_address: 0,
        });
        let mut buf = *b"in-data-more";
        assert_eq!(
            d.dispatch_irp(
                ctx(&mut buf),
                &projection(major::IRP_MJ_DEVICE_CONTROL, dc.clone())
            )
            .unwrap(),
            DispatchOutcome::Completed {
                status: NtStatus::SUCCESS,
                information: 8,
                file_context: None,
            }
        );
        d.set_ioctl(IoctlBehavior::Status(NtStatus::NOT_SUPPORTED));
        let mut buf2 = [0u8; 4];
        assert_eq!(
            d.dispatch_irp(
                ctx(&mut buf2),
                &projection(major::IRP_MJ_DEVICE_CONTROL, dc)
            )
            .unwrap(),
            DispatchOutcome::Failed {
                status: NtStatus::NOT_SUPPORTED
            }
        );
    }

    #[test]
    fn mock_pending_then_complete() {
        let mut d = MockDriverBackend::new();
        d.set_force_pending(true);
        let mut buf = [0u8; 0];
        let irp = IrpId::new(1, 5);
        let mut p = projection(major::IRP_MJ_READ, IoParameters::Read(Default::default()));
        p.irp_id = irp;
        assert_eq!(
            d.dispatch_irp(ctx(&mut buf), &p).unwrap(),
            DispatchOutcome::Pending
        );
        assert!(d.is_pending(irp));
        assert_eq!(
            d.complete_pending(irp, NtStatus::SUCCESS, 42).unwrap(),
            DispatchOutcome::Completed {
                status: NtStatus::SUCCESS,
                information: 42,
                file_context: None,
            }
        );
        assert!(!d.is_pending(irp));
        assert!(d.complete_pending(irp, NtStatus::SUCCESS, 0).is_err());
    }

    #[test]
    fn mock_pending_then_cancel() {
        let mut d = MockDriverBackend::new();
        d.set_force_pending(true);
        let mut buf = [0u8; 0];
        let irp = IrpId::new(1, 6);
        let mut p = projection(major::IRP_MJ_WRITE, IoParameters::Write(Default::default()));
        p.irp_id = irp;
        d.dispatch_irp(ctx(&mut buf), &p).unwrap();
        assert!(d.cancel_irp(irp).is_ok());
        assert!(d.was_cancelled(irp));
        assert!(!d.is_pending(irp));
        assert!(d.cancel_irp(irp).is_err());
    }

    #[test]
    fn mock_error_injection_and_unsupported_major() {
        let mut d = MockDriverBackend::new();
        d.inject_error(Some(NtStatus::DEVICE_NOT_CONNECTED));
        let mut buf = [0u8; 0];
        assert_eq!(
            d.dispatch_irp(
                ctx(&mut buf),
                &projection(
                    major::IRP_MJ_CREATE,
                    IoParameters::Create(Default::default())
                )
            )
            .unwrap(),
            DispatchOutcome::Failed {
                status: NtStatus::DEVICE_NOT_CONNECTED
            }
        );
        d.inject_error(None);
        assert_eq!(
            d.dispatch_irp(
                ctx(&mut buf),
                &projection(
                    major::IRP_MJ_PNP,
                    IoParameters::Pnp(
                        PnpParameters::lifecycle(nt_pnp_abi::IRP_MN_QUERY_STOP_DEVICE).unwrap(),
                    ),
                )
            )
            .unwrap(),
            DispatchOutcome::Failed {
                status: NtStatus::INVALID_DEVICE_REQUEST
            }
        );
    }

    #[test]
    fn typed_pnp_parameters_validate_lifecycle_payloads() {
        assert_eq!(PnpParameters::start(0, 0).unwrap().input_len(), 0);
        assert_eq!(PnpParameters::start(24, 40).unwrap().input_len(), 64);
        assert_eq!(
            PnpParameters::start(24, 40).unwrap().start_parameters(),
            Some(PnpStartParameters {
                raw_resource_list_len: 24,
                translated_resource_list_len: 40,
            })
        );
        let relations = PnpParameters::query_device_relations(nt_pnp_abi::BUS_RELATIONS);
        assert_eq!(relations.minor, nt_pnp_abi::IRP_MN_QUERY_DEVICE_RELATIONS);
        assert_eq!(relations.relation_type(), Some(nt_pnp_abi::BUS_RELATIONS));
        assert_eq!(relations.id_type(), None);
        assert_eq!(relations.input_len(), 0);
        let id = PnpParameters::query_id(nt_pnp_abi::BUS_QUERY_INSTANCE_ID);
        assert_eq!(id.minor, nt_pnp_abi::IRP_MN_QUERY_ID);
        assert_eq!(id.id_type(), Some(nt_pnp_abi::BUS_QUERY_INSTANCE_ID));
        assert_eq!(id.relation_type(), None);
        assert_eq!(id.input_len(), 0);
        let text = PnpParameters::query_device_text(1, 0x0409);
        assert_eq!(text.minor, nt_pnp_abi::IRP_MN_QUERY_DEVICE_TEXT);
        assert_eq!(text.device_text(), Some((1, 0x0409)));
        assert_eq!(text.wire_parameter_words(), (1, 0x0409));
        assert_eq!(text.wire_argument(), None);
        assert_eq!(text.input_len(), 0);
        assert_eq!(text.output_len(), 0);
        assert_eq!(id.device_text(), None);
        for minor in [
            nt_pnp_abi::IRP_MN_QUERY_RESOURCES,
            nt_pnp_abi::IRP_MN_QUERY_RESOURCE_REQUIREMENTS,
            nt_pnp_abi::IRP_MN_QUERY_BUS_INFORMATION,
        ] {
            let query = PnpParameters::query_information(minor).unwrap();
            assert_eq!(query.minor, minor);
            assert_eq!(query.wire_argument(), None);
            assert_eq!(query.input_len(), 0);
        }
        assert_eq!(
            PnpParameters::query_information(nt_pnp_abi::IRP_MN_QUERY_CAPABILITIES),
            Err(NtStatus::INVALID_PARAMETER)
        );
        let capabilities = PnpParameters::query_capabilities();
        assert_eq!(capabilities.minor, nt_pnp_abi::IRP_MN_QUERY_CAPABILITIES);
        assert_eq!(capabilities.input_len(), 64);
        assert_eq!(capabilities.output_len(), 64);
        assert_eq!(capabilities.payload_len(), 64);
        let filter = PnpParameters::filter_resource_requirements(112).unwrap();
        assert_eq!(
            filter.minor,
            nt_pnp_abi::IRP_MN_FILTER_RESOURCE_REQUIREMENTS
        );
        assert_eq!(filter.input_len(), 112);
        assert_eq!(filter.output_len(), 0);
        assert_eq!(filter.filter_resource_requirements_len(), Some(112));
        assert_eq!(
            PnpParameters::filter_resource_requirements(0),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            PnpParameters::start(24, 0),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            PnpParameters::lifecycle(nt_pnp_abi::IRP_MN_START_DEVICE),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            PnpParameters::lifecycle(0xff),
            Err(NtStatus::INVALID_PARAMETER)
        );
    }

    #[test]
    fn canonical_pnp_irp_carries_minor_and_exact_start_extents() {
        let mut io = IoManager::new(MockObjectPort::new());
        let client = io.register_client();
        let root_driver = io
            .create_driver(&path("\\Driver\\Root"), Box::new(MockDriverBackend::new()))
            .unwrap();
        let root = io
            .create_device(
                root_driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::empty(),
                0,
            )
            .unwrap();
        let function_driver = io
            .create_driver(
                &path("\\Driver\\Function"),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let function = io
            .create_device(
                function_driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::empty(),
                0,
            )
            .unwrap();
        io.attach_device_to_stack(function, root).unwrap();
        let parameters = PnpParameters::start(24, 40).unwrap();
        let record = io
            .build_irp_record(
                client,
                function_driver,
                function,
                None,
                major::IRP_MJ_PNP,
                IoParameters::Pnp(parameters),
            )
            .unwrap();
        assert_eq!(record.origin_minor, nt_pnp_abi::IRP_MN_START_DEVICE);
        assert_eq!(record.status, NtStatus::NOT_SUPPORTED);
        assert_eq!(record.stack.len(), 2);
        assert_eq!(record.stack[0].minor, nt_pnp_abi::IRP_MN_START_DEVICE);
        assert_eq!(record.stack[0].parameters, IoParameters::Pnp(parameters));

        let mut valid_buffer = [0u8; 64];
        assert!(io
            .build_and_dispatch_external_to_device(
                client,
                function,
                None,
                0,
                0,
                major::IRP_MJ_PNP,
                IoParameters::Pnp(parameters),
                64,
                0,
                &mut valid_buffer,
            )
            .is_ok());
        assert_eq!(
            io.build_and_dispatch_external_to_device(
                client,
                function,
                None,
                0,
                0,
                major::IRP_MJ_PNP,
                IoParameters::Pnp(parameters),
                63,
                0,
                &mut valid_buffer,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
    }

    struct IndeterminatePnpBackend;

    impl DriverDispatchBackend for IndeterminatePnpBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            _irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            Err(NtStatus::DEVICE_NOT_CONNECTED)
        }

        fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
            Err(NtStatus::NOT_SUPPORTED)
        }
    }

    struct NotDispatchedPnpBackend;

    impl DriverDispatchBackend for NotDispatchedPnpBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            _irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            panic!("canonical PnP dispatch bypassed the specialized backend method")
        }

        fn dispatch_pnp_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            _irp: &IrpProjection,
        ) -> PnpBackendDispatch {
            PnpBackendDispatch::NotDispatched {
                status: NtStatus::DEVICE_NOT_CONNECTED,
            }
        }

        fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
            Err(NtStatus::NOT_SUPPORTED)
        }
    }

    struct PreservePnpIoStatusBackend;

    impl DriverDispatchBackend for PreservePnpIoStatusBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            _irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            panic!("canonical PnP dispatch bypassed the specialized backend method")
        }

        fn dispatch_pnp_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> PnpBackendDispatch {
            assert_eq!(irp.minor, nt_pnp_abi::IRP_MN_FILTER_RESOURCE_REQUIREMENTS);
            PnpBackendDispatch::Returned {
                status: irp.status,
                information: irp.information,
            }
        }

        fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
            Err(NtStatus::NOT_SUPPORTED)
        }
    }

    struct ReturnedFailurePnpBackend;

    impl DriverDispatchBackend for ReturnedFailurePnpBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            _irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            Ok(DispatchOutcome::Failed {
                status: NtStatus::ACCESS_DENIED,
            })
        }

        fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
            Err(NtStatus::NOT_SUPPORTED)
        }
    }

    struct PendingPnpBackend {
        ready: std::rc::Rc<std::cell::RefCell<std::vec::Vec<DriverCompletion>>>,
        release: std::rc::Rc<std::cell::Cell<bool>>,
    }

    impl DriverDispatchBackend for PendingPnpBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            self.ready.borrow_mut().push(DriverCompletion {
                irp_id: irp.irp_id,
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
            });
            Ok(DispatchOutcome::Pending)
        }

        fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
            Err(NtStatus::NOT_SUPPORTED)
        }

        fn poll_completion(&mut self) -> Option<DriverCompletion> {
            self.release
                .get()
                .then(|| self.ready.borrow_mut().pop())
                .flatten()
        }
    }

    fn pnp_test_stack(
        io: &mut IoManager<MockObjectPort>,
        function_backend: Box<dyn DriverDispatchBackend>,
    ) -> (ClientId, DeviceId, DriverId, DeviceId) {
        let client = io.register_client();
        let root_driver = io
            .create_driver(
                &path("\\Driver\\PnpRoot"),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let root = io
            .create_device(
                root_driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::empty(),
                0,
            )
            .unwrap();
        let backend = io.register_backend(function_backend);
        let mut dispatch = MajorFunctionTable::new();
        dispatch.set_all(DispatchTarget::DriverPeer(DriverPeerId(backend as u64)));
        let function_driver = io.register_driver(DriverRecord::new(
            ObjectId::NULL,
            path("\\Driver\\PnpFunction"),
            DriverBackendId(backend as u64),
            dispatch,
        ));
        let function = io
            .create_device(
                function_driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::empty(),
                0,
            )
            .unwrap();
        io.attach_device_to_stack(function, root).unwrap();
        (client, root, function_driver, function)
    }

    #[test]
    fn prepared_pnp_owns_payload_routes_from_pdo_and_discards_exactly() {
        let mut io = io();
        let (client, root, function_driver, function) =
            pnp_test_stack(&mut io, Box::new(MockDriverBackend::new()));
        let parameters = PnpParameters::start(2, 2).unwrap();
        let before = io.irp_count();
        assert!(matches!(
            io.prepare_external_pnp_to_device(client, root, 41, parameters, &[1, 2, 3]),
            Err(NtStatus::INVALID_PARAMETER)
        ));
        assert_eq!(io.irp_count(), before);

        let unsupported_driver = io
            .create_driver(
                &path("\\Driver\\UnsupportedPnp"),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let unsupported_device = io
            .create_device(
                unsupported_driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::empty(),
                0,
            )
            .unwrap();
        assert!(matches!(
            io.prepare_external_pnp_to_device(
                client,
                unsupported_device,
                0,
                parameters,
                &[1, 2, 3, 4]
            ),
            Err(NtStatus::INVALID_DEVICE_REQUEST)
        ));
        assert_eq!(io.irp_count(), before);

        let prepared = io
            .prepare_external_pnp_to_device(client, root, 41, parameters, &[1, 2, 3, 4])
            .unwrap();
        let irp_id = prepared.irp_id();
        let irp = io.irp(irp_id).unwrap();
        assert_eq!(irp.state, IrpState::Initialized);
        assert_eq!(irp.origin_device_id, root);
        assert_eq!(irp.current_stack().unwrap().device_id, function);
        assert_eq!(irp.current_stack().unwrap().driver_id, function_driver);
        assert_eq!(irp.origin_minor, nt_pnp_abi::IRP_MN_START_DEVICE);
        assert_eq!(irp.requestor_tid, 41);
        io.discard_prepared_external_pnp(prepared).unwrap();
        assert!(io.irp(irp_id).is_none());
        assert_eq!(io.irp_count(), before);
    }

    #[test]
    fn prepared_pnp_routes_a_direct_peer_owned_pdo() {
        let mut io = io();
        let client = io.register_client();
        let backend = RecordingBackend {
            seen: std::rc::Rc::new(std::cell::RefCell::new(std::vec::Vec::new())),
            status: NtStatus::SUCCESS,
            information: 0,
            file_context: None,
            output: std::vec::Vec::new(),
        };
        let mut dispatch = MajorFunctionTable::new();
        dispatch.set(
            major::IRP_MJ_PNP,
            DispatchTarget::DriverPeer(DriverPeerId(0)),
        );
        let driver = io
            .create_driver_peer_with_major_table(
                &path("\\Driver\\DirectPdo"),
                Box::new(backend),
                dispatch,
            )
            .unwrap();
        let pdo = io
            .create_device(
                driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::empty(),
                112,
            )
            .unwrap();

        let prepared = io
            .prepare_external_pnp_to_device(
                client,
                pdo,
                0,
                PnpParameters::query_id(nt_pnp_abi::BUS_QUERY_DEVICE_ID),
                &[],
            )
            .unwrap();
        let irp = io.irp(prepared.irp_id()).unwrap();
        assert_eq!(irp.origin_device_id, pdo);
        assert_eq!(irp.current_stack().unwrap().device_id, pdo);
        assert_eq!(irp.current_stack().unwrap().driver_id, driver);
        let receipt = match io.dispatch_prepared_external_pnp(prepared).unwrap() {
            ExternalPnpDispatchResult::Returned {
                status,
                information,
                receipt,
            } => {
                assert_eq!(status, NtStatus::SUCCESS);
                assert_eq!(information, 0);
                receipt
            }
            outcome => panic!("unexpected external PnP outcome: {outcome:?}"),
        };
        assert_eq!(receipt.origin_driver_id(), driver);
        assert_eq!(receipt.origin_device_id(), pdo);
        assert_eq!(receipt.completion_driver_id(), driver);
        assert_eq!(receipt.completion_device_id(), pdo);
        assert_eq!(receipt.minor(), nt_pnp_abi::IRP_MN_QUERY_ID);
        assert!(!receipt.driver_pending());
    }

    #[test]
    fn prepared_pnp_preserves_return_pending_and_indeterminate_outcomes() {
        let parameters = PnpParameters::lifecycle(nt_pnp_abi::IRP_MN_QUERY_STOP_DEVICE).unwrap();

        let mut returned_io = io();
        let warning = NtStatus(0x8000_0005u32 as i32);
        let seen = std::rc::Rc::new(std::cell::RefCell::new(std::vec::Vec::new()));
        let returned_backend = RecordingBackend {
            seen: seen.clone(),
            status: warning,
            information: 7,
            file_context: None,
            output: std::vec::Vec::new(),
        };
        let (client, root, _, function) =
            pnp_test_stack(&mut returned_io, Box::new(returned_backend));
        let prepared = returned_io
            .prepare_external_pnp_to_device(client, root, 0, parameters, &[])
            .unwrap();
        let returned_id = prepared.irp_id();
        let returned_receipt = match returned_io.dispatch_prepared_external_pnp(prepared).unwrap() {
            ExternalPnpDispatchResult::Returned {
                status,
                information,
                receipt,
            } => {
                assert_eq!(status, warning);
                assert_eq!(information, 7);
                receipt
            }
            outcome => panic!("unexpected external PnP outcome: {outcome:?}"),
        };
        assert_eq!(returned_receipt.irp_id(), returned_id);
        assert_eq!(returned_receipt.completion_device_id(), function);
        assert!(!returned_receipt.driver_pending());
        assert!(returned_io.irp(returned_id).is_none());
        assert_eq!(seen.borrow()[0].device_id, function);

        let mut failed_io = io();
        let (client, root, _, _) =
            pnp_test_stack(&mut failed_io, Box::new(ReturnedFailurePnpBackend));
        let prepared = failed_io
            .prepare_external_pnp_to_device(client, root, 0, parameters, &[])
            .unwrap();
        let failed_id = prepared.irp_id();
        match failed_io.dispatch_prepared_external_pnp(prepared).unwrap() {
            ExternalPnpDispatchResult::Returned {
                status,
                information,
                receipt,
            } => {
                assert_eq!(status, NtStatus::ACCESS_DENIED);
                assert_eq!(information, 0);
                assert_eq!(receipt.status(), status);
                assert!(!receipt.driver_pending());
            }
            outcome => panic!("unexpected external PnP outcome: {outcome:?}"),
        }
        assert!(failed_io.irp(failed_id).is_none());

        let mut pending_io = io();
        let pending_ready = std::rc::Rc::new(std::cell::RefCell::new(std::vec::Vec::new()));
        let pending_release = std::rc::Rc::new(std::cell::Cell::new(false));
        let (client, root, _, _) = pnp_test_stack(
            &mut pending_io,
            Box::new(PendingPnpBackend {
                ready: pending_ready,
                release: pending_release.clone(),
            }),
        );
        let prepared = pending_io
            .prepare_external_pnp_to_device(client, root, 0, parameters, &[])
            .unwrap();
        let pending_id = prepared.irp_id();
        assert_eq!(
            pending_io.dispatch_prepared_external_pnp(prepared).unwrap(),
            ExternalPnpDispatchResult::Pending { irp_id: pending_id }
        );
        assert_eq!(pending_io.irp(pending_id).unwrap().state, IrpState::Pending);
        assert_eq!(pending_io.pump(), 0, "completion is not ready before tick");
        assert_eq!(pending_io.irp(pending_id).unwrap().state, IrpState::Pending);
        pending_release.set(true);
        assert_eq!(pending_io.pump(), 1);
        let completion = pending_io.completed_irp(pending_id).unwrap();
        assert_eq!(completion.minor, nt_pnp_abi::IRP_MN_QUERY_STOP_DEVICE);
        assert_eq!(completion.completion_origin, IrpCompletionOrigin::Driver);
        let receipt = pending_io
            .take_completed_external_pnp_receipt(pending_id)
            .expect("pending PnP completion did not mint its terminal receipt");
        assert_eq!(receipt.irp_id(), pending_id);
        assert_eq!(receipt.origin_driver_id(), completion.driver_id);
        assert_eq!(receipt.origin_device_id(), completion.device_id);
        assert_eq!(
            receipt.completion_driver_id(),
            completion.completion_driver_id
        );
        assert_eq!(
            receipt.completion_device_id(),
            completion.completion_device_id
        );
        assert_eq!(receipt.status(), completion.status);
        assert!(receipt.driver_pending());
        assert!(pending_io
            .take_completed_external_pnp_receipt(pending_id)
            .is_none());
        pending_io.acknowledge_completed_irp(pending_id).unwrap();

        let mut indeterminate_io = io();
        let (client, root, function_driver, _) =
            pnp_test_stack(&mut indeterminate_io, Box::new(IndeterminatePnpBackend));
        let prepared = indeterminate_io
            .prepare_external_pnp_to_device(client, root, 0, parameters, &[])
            .unwrap();
        let indeterminate_id = prepared.irp_id();
        assert_eq!(
            indeterminate_io.dispatch_prepared_external_pnp(prepared).unwrap(),
            ExternalPnpDispatchResult::Indeterminate {
                irp_id: indeterminate_id,
                transport_status: NtStatus::DEVICE_NOT_CONNECTED,
            }
        );
        assert_eq!(
            indeterminate_io.irp(indeterminate_id).unwrap().state,
            IrpState::Indeterminate
        );
        assert_eq!(indeterminate_io.fault_driver(function_driver), 0);
        assert!(indeterminate_io.completed_irp(indeterminate_id).is_none());

        let mut not_dispatched_io = io();
        let (client, root, _, _) =
            pnp_test_stack(&mut not_dispatched_io, Box::new(NotDispatchedPnpBackend));
        let prepared = not_dispatched_io
            .prepare_external_pnp_to_device(client, root, 0, parameters, &[])
            .unwrap();
        let not_dispatched_id = prepared.irp_id();
        assert_eq!(
            not_dispatched_io.dispatch_prepared_external_pnp(prepared).unwrap(),
            ExternalPnpDispatchResult::Indeterminate {
                irp_id: not_dispatched_id,
                transport_status: NtStatus::DEVICE_NOT_CONNECTED,
            }
        );
        assert_eq!(
            not_dispatched_io.irp(not_dispatched_id).unwrap().state,
            IrpState::Indeterminate
        );
    }

    #[test]
    fn prepared_filter_can_return_the_preserved_pnp_io_status() {
        let mut io = io();
        let (client, root, _, _) = pnp_test_stack(&mut io, Box::new(PreservePnpIoStatusBackend));
        let parameters = PnpParameters::filter_resource_requirements(4).unwrap();
        let prepared = io
            .prepare_external_pnp_to_device(client, root, 0, parameters, &[1, 2, 3, 4])
            .unwrap();
        let irp_id = prepared.irp_id();

        match io.dispatch_prepared_external_pnp(prepared).unwrap() {
            ExternalPnpDispatchResult::Returned {
                status,
                information,
                receipt,
            } => {
                assert_eq!(status, NtStatus::NOT_SUPPORTED);
                assert_eq!(information, 0);
                assert_eq!(receipt.irp_id(), irp_id);
                assert_eq!(receipt.status(), status);
            }
            outcome => panic!("unexpected external PnP outcome: {outcome:?}"),
        }
        assert!(io.irp(irp_id).is_none());
    }

    #[test]
    fn prepared_query_capabilities_returns_exact_synchronous_payload() {
        let mut io = io();
        let returned = std::vec![0x5a; nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE];
        let seen = std::rc::Rc::new(std::cell::RefCell::new(std::vec::Vec::new()));
        let backend = RecordingBackend {
            seen: seen.clone(),
            status: NtStatus::SUCCESS,
            information: 0,
            file_context: None,
            output: returned.clone(),
        };
        let (client, root, _, _) = pnp_test_stack(&mut io, Box::new(backend));
        let initialized = std::vec![0xa5; nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE];
        let prepared = io
            .prepare_external_pnp_to_device(
                client,
                root,
                0,
                PnpParameters::query_capabilities(),
                &initialized,
            )
            .unwrap();
        match io.dispatch_prepared_external_pnp(prepared).unwrap() {
            ExternalPnpDispatchResult::ReturnedPayload {
                status,
                information,
                payload,
                receipt,
            } => {
                assert_eq!(status, NtStatus::SUCCESS);
                assert_eq!(information, 0);
                assert_eq!(payload, returned);
                assert_eq!(receipt.status(), status);
            }
            outcome => panic!("unexpected external PnP outcome: {outcome:?}"),
        }
        let recorded = &seen.borrow()[0];
        assert_eq!(recorded.input_len, 64);
        assert_eq!(recorded.output_len, 64);
        assert_eq!(recorded.buffer, initialized);
    }

    #[test]
    fn peer_pnp_wire_request_preserves_start_split() {
        let control = MockPeerControl::new();
        let mut io = io();
        let client = io.register_client();
        let (backend, _) = peer_backend(&mut io, &control);
        let mut dispatch = MajorFunctionTable::new();
        dispatch.set(
            major::IRP_MJ_PNP,
            DispatchTarget::DriverPeer(DriverPeerId(0)),
        );
        let driver = io
            .create_driver_peer_with_major_table(
                &path("\\Driver\\PnpPeer"),
                Box::new(backend),
                dispatch,
            )
            .unwrap();
        let device = io
            .create_device(
                driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let parameters = PnpParameters::start(24, 40).unwrap();
        let mut resources = [0u8; 64];
        let _ = io
            .build_and_dispatch_external_to_device(
                client,
                device,
                None,
                0,
                0,
                major::IRP_MJ_PNP,
                IoParameters::Pnp(parameters),
                64,
                0,
                &mut resources,
            )
            .unwrap();
        let request = control.last_request().unwrap();
        assert_eq!(request.major, major::IRP_MJ_PNP);
        assert_eq!(request.minor, nt_pnp_abi::IRP_MN_START_DEVICE);
        assert_eq!(request.input_len, 64);
        assert_eq!(request.output_len, 0);
        assert_eq!(request.parameter_offset, 24);
        assert_eq!(request.parameter_len, 40);

        let mut empty = [];
        let relations = PnpParameters::query_device_relations(nt_pnp_abi::BUS_RELATIONS);
        let _ = io
            .build_and_dispatch_external_to_device(
                client,
                device,
                None,
                0,
                0,
                major::IRP_MJ_PNP,
                IoParameters::Pnp(relations),
                0,
                0,
                &mut empty,
            )
            .unwrap();
        let request = control.last_request().unwrap();
        assert_eq!(request.minor, nt_pnp_abi::IRP_MN_QUERY_DEVICE_RELATIONS);
        assert_eq!(request.ioctl_code, nt_pnp_abi::BUS_RELATIONS);
        assert_eq!(request.parameter_offset, 0);
        assert_eq!(request.parameter_len, 0);

        let id = PnpParameters::query_id(nt_pnp_abi::BUS_QUERY_INSTANCE_ID);
        let _ = io
            .build_and_dispatch_external_to_device(
                client,
                device,
                None,
                0,
                0,
                major::IRP_MJ_PNP,
                IoParameters::Pnp(id),
                0,
                0,
                &mut empty,
            )
            .unwrap();
        let request = control.last_request().unwrap();
        assert_eq!(request.minor, nt_pnp_abi::IRP_MN_QUERY_ID);
        assert_eq!(request.ioctl_code, nt_pnp_abi::BUS_QUERY_INSTANCE_ID);

        let text = PnpParameters::query_device_text(1, 0x0409);
        let _ = io
            .build_and_dispatch_external_to_device(
                client,
                device,
                None,
                0,
                0,
                major::IRP_MJ_PNP,
                IoParameters::Pnp(text),
                0,
                0,
                &mut empty,
            )
            .unwrap();
        let request = control.last_request().unwrap();
        assert_eq!(request.minor, nt_pnp_abi::IRP_MN_QUERY_DEVICE_TEXT);
        assert_eq!(request.ioctl_code, 0);
        assert_eq!(request.input_len, 0);
        assert_eq!(request.output_len, 0);
        assert_eq!(request.parameter_offset, 1);
        assert_eq!(request.parameter_len, 0x0409);

        let capabilities = PnpParameters::query_capabilities();
        let mut capability_buffer = [0u8; nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE];
        let _ = io
            .build_and_dispatch_external_to_device(
                client,
                device,
                None,
                0,
                0,
                major::IRP_MJ_PNP,
                IoParameters::Pnp(capabilities),
                nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE as u32,
                nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE as u32,
                &mut capability_buffer,
            )
            .unwrap();
        let request = control.last_request().unwrap();
        assert_eq!(request.minor, nt_pnp_abi::IRP_MN_QUERY_CAPABILITIES);
        assert_eq!(request.input_len, 64);
        assert_eq!(request.output_len, 64);
        assert_eq!(request.ioctl_code, 0);

        let filter = PnpParameters::filter_resource_requirements(48).unwrap();
        let mut requirements = [0x33u8; 48];
        let _ = io
            .build_and_dispatch_external_to_device(
                client,
                device,
                None,
                0,
                0,
                major::IRP_MJ_PNP,
                IoParameters::Pnp(filter),
                48,
                0,
                &mut requirements,
            )
            .unwrap();
        let request = control.last_request().unwrap();
        assert_eq!(
            request.minor,
            nt_pnp_abi::IRP_MN_FILTER_RESOURCE_REQUIREMENTS
        );
        assert_eq!(request.input_len, 48);
        assert_eq!(request.output_len, 0);
        assert_eq!(request.ioctl_code, 0);
    }

    // --- Open / create path (Milestone 5) ----------------------------------

    fn setup_device(om: &mut IoManager<MockObjectPort>) -> ClientId {
        let client = om.register_client();
        let driver = om
            .create_driver(&path("\\Driver\\Test"), Box::new(MockDriverBackend::new()))
            .unwrap();
        om.create_device(
            driver,
            Some(&path("\\Device\\Test0")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        om.create_symbolic_link(&path("\\??\\Test0"), &path("\\Device\\Test0"))
            .unwrap();
        client
    }

    #[test]
    fn a_directory_lists_its_drivers_and_devices() {
        let mut om = IoManager::new(MockObjectPort::new());
        setup_device(&mut om);
        let driver = om
            .create_driver(&path("\\FileSystem\\Fs"), Box::new(MockDriverBackend::new()))
            .unwrap();
        // A device without a name, and one a level deeper.
        for name in [None, Some(path("\\Device\\Harddisk0\\DR0"))] {
            om.create_device(driver, name.as_ref(), DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(), DeviceFlags::BUFFERED_IO, 0).unwrap();
        }
        let list = |om: &IoManager<MockObjectPort>, directory: &str| -> Vec<(alloc::string::String, &'static str)> {
            om.directory_objects(&path(directory)).unwrap().into_iter()
                .map(|(name, kind)| (alloc::string::String::from_utf16(name.as_units()).unwrap(), kind)).collect()
        };
        assert_eq!(list(&om, "\\Driver"), [("Test".into(), "Driver")]);
        assert_eq!(list(&om, "\\FILESYSTEM"), [("Fs".into(), "Driver")]);
        assert_eq!(list(&om, "\\Device"), [("Test0".into(), "Device")]);
        assert_eq!(list(&om, "\\Device\\Harddisk0"), [("DR0".into(), "Device")]);
        assert_eq!(list(&om, "\\"), []);
    }

    #[test]
    fn io_manager_deletes_symbolic_link_through_port() {
        let mut om = IoManager::new(MockObjectPort::new());
        let _client = setup_device(&mut om);

        assert!(om
            .port_mut()
            .open_device_object(&path("\\??\\Test0"))
            .is_ok());
        assert!(om.delete_symbolic_link(&path("\\??\\Test0")).is_ok());
        assert_eq!(
            om.port_mut().open_device_object(&path("\\??\\Test0")),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        assert_eq!(
            om.delete_symbolic_link(&path("\\??\\Test0")),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
    }

    fn open_read(
        om: &mut IoManager<MockObjectPort>,
        client: ClientId,
        p: &str,
    ) -> Result<HandleValue, NtStatus> {
        om.open(
            client,
            &path(p),
            AccessMask::GENERIC_READ,
            ShareAccess::READ,
            CreateOptions::empty(),
            0,
        )
    }

    #[test]
    fn open_by_path_and_symlink() {
        let mut om = io();
        let client = setup_device(&mut om);
        let h1 = open_read(&mut om, client, "\\Device\\Test0").unwrap();
        assert_eq!(om.file_count(), 1);
        assert_eq!(om.irp_count(), 0); // create IRP freed on completion
        let h2 = open_read(&mut om, client, "\\??\\Test0").unwrap();
        assert_ne!(h1, h2);
        assert_eq!(om.file_count(), 2);
    }

    #[test]
    fn open_file_details_reference_canonical_file_and_device() {
        let mut om = io();
        let client = setup_device(&mut om);
        let handle = open_read(&mut om, client, "\\Device\\Test0").unwrap();
        let (file_id, device_id, file_object) = om
            .reference_open_file_details(client, handle, AccessMask::GENERIC_READ)
            .unwrap();

        let file = om.file(file_id).unwrap();
        assert_eq!(file.device_id, device_id);
        assert_eq!(file.object_id, file_object);
        assert_ne!(file_object, ObjectId::NULL);
        assert_eq!(
            om.reference_open_file_details(client, handle, AccessMask::GENERIC_WRITE),
            Err(NtStatus::ACCESS_DENIED)
        );
    }

    #[test]
    fn open_unknown_path_rejected() {
        let mut om = io();
        let client = setup_device(&mut om);
        assert_eq!(
            open_read(&mut om, client, "\\Device\\Missing"),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        assert_eq!(om.file_count(), 0);
    }

    #[test]
    fn open_create_failure_cleans_up() {
        let mut om = io();
        let client = om.register_client();
        let mut bad = MockDriverBackend::new();
        bad.set_create_status(NtStatus::ACCESS_DENIED);
        let driver = om
            .create_driver(&path("\\Driver\\Bad"), Box::new(bad))
            .unwrap();
        om.create_device(
            driver,
            Some(&path("\\Device\\Bad0")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        assert_eq!(
            open_read(&mut om, client, "\\Device\\Bad0"),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(om.file_count(), 0); // FileRecord removed
        assert_eq!(om.irp_count(), 0); // IRP freed
    }

    // --- Read / write / device-control (Milestone 6) -----------------------

    fn open_device_with_backend(
        backend: Box<dyn DriverDispatchBackend>,
        access: AccessMask,
    ) -> (IoManager<MockObjectPort>, ClientId, HandleValue) {
        let mut om = io();
        let client = om.register_client();
        let driver = om.create_driver(&path("\\Driver\\Test"), backend).unwrap();
        om.create_device(
            driver,
            Some(&path("\\Device\\Test0")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        let handle = om
            .open(
                client,
                &path("\\Device\\Test0"),
                access,
                ShareAccess::empty(),
                CreateOptions::empty(),
                0,
            )
            .unwrap();
        (om, client, handle)
    }

    fn open_device_with(
        mock: MockDriverBackend,
        access: AccessMask,
    ) -> (IoManager<MockObjectPort>, ClientId, HandleValue) {
        open_device_with_backend(Box::new(mock), access)
    }

    fn any_ioctl(function: u32, method: u32) -> u32 {
        ioctl::ctl_code(0x22, function, method, ioctl::FILE_ANY_ACCESS)
    }

    #[test]
    fn read_returns_driver_data() {
        let (mut om, client, handle) = open_device_with(
            MockDriverBackend::new().with_read_data(b"hello"),
            AccessMask::GENERIC_READ,
        );
        let mut out = [0u8; 16];
        let n = om.read(client, handle, 0, &mut out).unwrap();
        assert_eq!(n, 5);
        assert_eq!(&out[..5], b"hello");
        assert_eq!(om.irp_count(), 0); // request IRP freed
    }

    #[test]
    fn write_then_read_round_trips() {
        let (mut om, client, handle) = open_device_with(
            MockDriverBackend::new(),
            AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE,
        );
        assert_eq!(om.write(client, handle, 0, b"world").unwrap(), 5);
        let mut out = [0u8; 8];
        let n = om.read(client, handle, 0, &mut out).unwrap();
        assert_eq!(&out[..n as usize], b"world");
    }

    #[test]
    fn ioctl_echo_round_trips() {
        let (mut om, client, handle) =
            open_device_with(MockDriverBackend::new(), AccessMask::GENERIC_READ);
        let code = any_ioctl(0x800, ioctl::METHOD_BUFFERED);
        let mut out = [0u8; 8];
        let n = om
            .device_control(client, handle, code, b"ping", &mut out)
            .unwrap();
        assert_eq!(&out[..n as usize], b"ping");
    }

    #[test]
    fn every_ioctl_method_exceeds_the_old_sixty_four_kibibyte_policy_limit() {
        let (mut om, client, handle) = open_device_with(
            MockDriverBackend::new(),
            AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE,
        );
        let length = 0x1_2345;
        let input = std::vec![0x5a; length];
        for method in [
            ioctl::METHOD_BUFFERED,
            ioctl::METHOD_IN_DIRECT,
            ioctl::METHOD_OUT_DIRECT,
            ioctl::METHOD_NEITHER,
        ] {
            let mut output = std::vec![0; length];
            let code = any_ioctl(0x810 + method, method);
            let n = om
                .device_control(client, handle, code, &input, &mut output)
                .unwrap();
            assert_eq!(n, length as u64);
            assert_eq!(output, input);
        }
    }

    struct InDirectSeedBackend;

    impl DriverDispatchBackend for InDirectSeedBackend {
        fn dispatch_irp(
            &mut self,
            mut ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            if matches!(
                irp.major,
                major::IRP_MJ_CREATE | major::IRP_MJ_CLEANUP | major::IRP_MJ_CLOSE
            ) {
                return Ok(DispatchOutcome::Completed {
                    status: NtStatus::SUCCESS,
                    information: 0,
                    file_context: None,
                });
            }
            let method = match &irp.parameters {
                IoParameters::DeviceControl(parameters) => ioctl::method(parameters.ioctl_code),
                _ => {
                    return Ok(DispatchOutcome::Failed {
                        status: NtStatus::INVALID_DEVICE_REQUEST,
                    })
                }
            };
            let Some(direct) = ctx.direct_buffer.as_deref_mut() else {
                return Ok(DispatchOutcome::Failed {
                    status: NtStatus::INVALID_PARAMETER,
                });
            };
            if method != ioctl::METHOD_IN_DIRECT || direct != b"seed" {
                return Ok(DispatchOutcome::Failed {
                    status: NtStatus::INVALID_PARAMETER,
                });
            }
            direct.copy_from_slice(b"seen");
            Ok(DispatchOutcome::Completed {
                status: NtStatus::SUCCESS,
                information: direct.len() as u64,
                file_context: None,
            })
        }

        fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
            Err(NtStatus::INVALID_PARAMETER)
        }
    }

    #[test]
    fn method_in_direct_preserves_the_callers_second_buffer_for_driver_reads() {
        let (mut om, client, handle) =
            open_device_with_backend(Box::new(InDirectSeedBackend), AccessMask::GENERIC_READ);
        let code = any_ioctl(0x814, ioctl::METHOD_IN_DIRECT);
        let mut output = *b"seed";
        let n = om
            .device_control(client, handle, code, b"control", &mut output)
            .unwrap();
        assert_eq!(n, 4);
        assert_eq!(&output, b"seen");
    }

    #[test]
    fn ioctl_direct_and_neither_methods_round_trip() {
        let (mut om, client, handle) =
            open_device_with(MockDriverBackend::new(), AccessMask::GENERIC_READ);
        for method in [
            ioctl::METHOD_IN_DIRECT,
            ioctl::METHOD_OUT_DIRECT,
            ioctl::METHOD_NEITHER,
        ] {
            let code = any_ioctl(0x801 + method, method);
            let mut out = [0u8; 8];
            let n = om
                .device_control(client, handle, code, b"pong", &mut out)
                .unwrap();
            assert_eq!(n, 4);
            assert_eq!(&out[..n as usize], b"pong");
        }
    }

    #[test]
    fn ioctl_fixed_status() {
        let mut mock = MockDriverBackend::new();
        mock.set_ioctl(IoctlBehavior::Status(NtStatus::INVALID_DEVICE_REQUEST));
        let (mut om, client, handle) = open_device_with(mock, AccessMask::GENERIC_READ);
        let code = any_ioctl(0x802, ioctl::METHOD_BUFFERED);
        let mut out = [0u8; 8];
        assert_eq!(
            om.device_control(client, handle, code, b"x", &mut out),
            Err(NtStatus::INVALID_DEVICE_REQUEST)
        );
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct RecordedDispatch {
        driver_id: DriverId,
        projection_driver_id: DriverId,
        client_id: ClientId,
        device_id: DeviceId,
        file_id: Option<FileId>,
        file_name: Option<nt_types::UnicodeString>,
        stack_location: u8,
        stack_count: u8,
        major: u8,
        user_data: u64,
        requestor_tid: u64,
        parameters: IoParameters,
        input_len: u32,
        output_len: u32,
        buffer: std::vec::Vec<u8>,
    }

    struct RecordingBackend {
        seen: std::rc::Rc<std::cell::RefCell<std::vec::Vec<RecordedDispatch>>>,
        status: NtStatus,
        information: u64,
        file_context: Option<u64>,
        output: std::vec::Vec<u8>,
    }

    impl DriverDispatchBackend for RecordingBackend {
        fn dispatch_irp(
            &mut self,
            ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            self.seen.borrow_mut().push(RecordedDispatch {
                driver_id: ctx.driver_id,
                projection_driver_id: irp.driver_id,
                client_id: ctx.client_id,
                device_id: irp.device_id,
                file_id: irp.file_id,
                file_name: irp.file_name.clone(),
                stack_location: irp.stack_location,
                stack_count: irp.stack_count,
                major: irp.major,
                user_data: irp.user_data,
                requestor_tid: irp.requestor_tid,
                parameters: irp.parameters.clone(),
                input_len: irp.buffer.map(|b| b.input_len).unwrap_or(0),
                output_len: irp.buffer.map(|b| b.output_len).unwrap_or(0),
                buffer: ctx.system_buffer.to_vec(),
            });
            let n = self.output.len().min(ctx.system_buffer.len());
            ctx.system_buffer[..n].copy_from_slice(&self.output[..n]);
            Ok(DispatchOutcome::Completed {
                status: self.status,
                information: self.information,
                file_context: self.file_context,
            })
        }

        fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
            Err(NtStatus::INVALID_PARAMETER)
        }
    }

    fn external_recording_driver(
        om: &mut IoManager<MockObjectPort>,
        driver_path: &str,
        status: NtStatus,
        information: u64,
        output: &[u8],
    ) -> (
        DriverId,
        std::rc::Rc<std::cell::RefCell<std::vec::Vec<RecordedDispatch>>>,
    ) {
        let seen = std::rc::Rc::new(std::cell::RefCell::new(std::vec::Vec::new()));
        let idx = om.register_backend(Box::new(RecordingBackend {
            seen: seen.clone(),
            status,
            information,
            file_context: None,
            output: output.to_vec(),
        }));
        let target = DispatchTarget::DriverPeer(DriverPeerId(idx as u64));
        let mut dispatch = MajorFunctionTable::new();
        dispatch.set_all(target);
        let driver = om.register_driver(DriverRecord::new(
            ObjectId::NULL,
            path(driver_path),
            DriverBackendId(idx as u64),
            dispatch,
        ));
        (driver, seen)
    }

    #[test]
    fn device_object_ioctl_is_fileless_and_preserves_warning_information() {
        let mut om = io();
        let client = om.register_client();
        let warning = NtStatus(0x8000_0005u32 as i32); // STATUS_BUFFER_OVERFLOW.
        let (driver, seen) =
            external_recording_driver(&mut om, "\\Driver\\Acpi", warning, 48, b"hdr");
        let device = om.add_device(DeviceRecord::new(
            ObjectId::NULL,
            driver,
            Some(path("\\Device\\AcpiPdo0")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        ));
        let code = ioctl::ctl_code(
            0x32,
            1,
            ioctl::METHOD_BUFFERED,
            ioctl::FILE_READ_ACCESS | ioctl::FILE_WRITE_ACCESS,
        );

        let mut output = [0u8; 12];
        let result = om
            .device_control_device(client, device, code, b"BieA_PRT", &mut output)
            .unwrap();

        assert_eq!(
            result,
            ExternalDispatchResult::Completed {
                status: warning,
                information: 48,
                file_context: None,
                completion_driver_id: driver,
                completion_device_id: device,
            }
        );
        assert_eq!(&output[..3], b"hdr");
        assert_eq!(om.file_count(), 0);
        assert_eq!(om.irp_count(), 0);
        let seen = seen.borrow();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].client_id, client);
        assert_eq!(seen[0].device_id, device);
        assert_eq!(seen[0].file_id, None);
        assert_eq!(seen[0].major, major::IRP_MJ_DEVICE_CONTROL);
        assert_eq!(seen[0].input_len, 8);
        assert_eq!(seen[0].output_len, 12);
        assert_eq!(
            seen[0].parameters,
            IoParameters::DeviceControl(DeviceControlParameters {
                ioctl_code: code,
                input_len: 8,
                output_len: 12,
                output_address: 0,
            })
        );
    }

    #[test]
    fn buffered_device_object_ioctl_preserves_zero_information_overflow_header() {
        let mut om = io();
        let client = om.register_client();
        let warning = NtStatus(0x8000_0005u32 as i32); // STATUS_BUFFER_OVERFLOW.
        let header = b"AeiH\x40\x00\x00\x00";
        let (driver, _) = external_recording_driver(&mut om, "\\Driver\\Acpi", warning, 0, header);
        let device = om.add_device(DeviceRecord::new(
            ObjectId::NULL,
            driver,
            Some(path("\\Device\\AcpiPdo0")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        ));
        let code = ioctl::ctl_code(
            0x32,
            8,
            ioctl::METHOD_BUFFERED,
            ioctl::FILE_READ_ACCESS | ioctl::FILE_WRITE_ACCESS,
        );
        let mut output = [0u8; 8];
        assert_eq!(
            om.buffered_device_control_device_payload(
                client,
                device,
                code,
                b"AeiH\x01\x00\x00\x00\0\0\0\0\0\0\0\0",
                &mut output,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: warning,
                information: 0,
                file_context: None,
                completion_driver_id: driver,
                completion_device_id: device,
            })
        );
        assert_eq!(&output, header);

        let neither = any_ioctl(0x820, ioctl::METHOD_NEITHER);
        assert_eq!(
            om.buffered_device_control_device_payload(client, device, neither, &[], &mut output,),
            Err(NtStatus::INVALID_PARAMETER)
        );
    }

    #[test]
    fn exact_device_ioctl_bypasses_attached_devices_without_changing_normal_routing() {
        let mut om = io();
        let client = om.register_client();
        let (pdo_driver, pdo_seen) =
            external_recording_driver(&mut om, "\\Driver\\Acpi", NtStatus::SUCCESS, 0, &[]);
        let (function_driver, function_seen) =
            external_recording_driver(&mut om, "\\Driver\\Pci", NtStatus::SUCCESS, 0, &[]);
        let pdo = om.add_device(DeviceRecord::new(
            ObjectId::NULL,
            pdo_driver,
            None,
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        ));
        let function = om.add_device(DeviceRecord::new(
            ObjectId::NULL,
            function_driver,
            None,
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        ));
        assert_eq!(om.attach_device_to_stack(function, pdo), Ok(pdo));
        let code = any_ioctl(0x821, ioctl::METHOD_BUFFERED);
        let mut output = [];

        assert_eq!(
            om.buffered_device_control_exact_device_payload(
                client,
                pdo,
                code,
                b"request",
                &mut output,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                completion_driver_id: pdo_driver,
                completion_device_id: pdo,
            })
        );
        assert_eq!(pdo_seen.borrow().len(), 1);
        assert_eq!(pdo_seen.borrow()[0].device_id, pdo);
        assert_eq!(pdo_seen.borrow()[0].stack_count, 1);
        assert!(function_seen.borrow().is_empty());

        assert_eq!(
            om.buffered_device_control_device_payload(client, pdo, code, b"request", &mut output,),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                completion_driver_id: function_driver,
                completion_device_id: function,
            })
        );
        assert_eq!(pdo_seen.borrow().len(), 1);
        assert_eq!(function_seen.borrow().len(), 1);
        assert_eq!(function_seen.borrow()[0].device_id, function);
        assert_eq!(function_seen.borrow()[0].stack_count, 2);
    }

    #[test]
    fn device_object_internal_ioctl_selects_internal_major() {
        let mut om = io();
        let client = om.register_client();
        let (driver, seen) =
            external_recording_driver(&mut om, "\\Driver\\Bus", NtStatus::SUCCESS, 0, &[]);
        let device = om.add_device(DeviceRecord::new(
            ObjectId::NULL,
            driver,
            None,
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::empty(),
            0,
        ));
        let code = any_ioctl(0x820, ioctl::METHOD_NEITHER);
        let mut output = [];

        assert_eq!(
            om.internal_device_control_device(client, device, code, b"input", &mut output),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                completion_driver_id: driver,
                completion_device_id: device,
            })
        );
        let seen = seen.borrow();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].file_id, None);
        assert_eq!(seen[0].major, major::IRP_MJ_INTERNAL_DEVICE_CONTROL);
        assert_eq!(
            seen[0].parameters,
            IoParameters::InternalDeviceControl(DeviceControlParameters {
                ioctl_code: code,
                input_len: 5,
                output_len: 0,
                output_address: 0,
            })
        );
    }

    #[derive(Default)]
    struct PendingStackState {
        seen: std::vec::Vec<(DriverId, DeviceId, u8, u8, IrpId)>,
        cancelled: std::vec::Vec<IrpId>,
        acknowledged: std::vec::Vec<IrpId>,
        ready: std::vec::Vec<DriverCompletion>,
    }

    struct PendingStackBackend {
        state: std::rc::Rc<std::cell::RefCell<PendingStackState>>,
    }

    impl DriverDispatchBackend for PendingStackBackend {
        fn dispatch_irp(
            &mut self,
            ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            assert_eq!(ctx.driver_id, irp.driver_id);
            self.state.borrow_mut().seen.push((
                irp.driver_id,
                irp.device_id,
                irp.stack_location,
                irp.stack_count,
                irp.irp_id,
            ));
            Ok(DispatchOutcome::Pending)
        }

        fn cancel_irp(&mut self, irp_id: IrpId) -> Result<(), NtStatus> {
            let mut state = self.state.borrow_mut();
            state.cancelled.push(irp_id);
            state.ready.push(DriverCompletion {
                irp_id,
                status: NtStatus::CANCELLED,
                information: 0,
                file_context: None,
            });
            Ok(())
        }

        fn poll_completion(&mut self) -> Option<DriverCompletion> {
            self.state.borrow_mut().ready.pop()
        }

        fn acknowledge_completion(&mut self, irp_id: IrpId) -> Result<(), NtStatus> {
            self.state.borrow_mut().acknowledged.push(irp_id);
            Ok(())
        }
    }

    fn pending_stack_driver(
        om: &mut IoManager<MockObjectPort>,
        driver_path: &str,
    ) -> (DriverId, std::rc::Rc<std::cell::RefCell<PendingStackState>>) {
        let state = std::rc::Rc::new(std::cell::RefCell::new(PendingStackState::default()));
        let backend = om.register_backend(Box::new(PendingStackBackend {
            state: state.clone(),
        }));
        let target = DispatchTarget::DriverPeer(DriverPeerId(backend as u64));
        let mut dispatch = MajorFunctionTable::new();
        dispatch.set_all(target);
        let driver = om.register_driver(DriverRecord::new(
            ObjectId::NULL,
            path(driver_path),
            DriverBackendId(backend as u64),
            dispatch,
        ));
        (driver, state)
    }

    #[test]
    fn external_device_dispatch_preserves_raw_status_and_cookie() {
        let mut om = io();
        let warning = NtStatus(0x8000_0005u32 as i32); // STATUS_BUFFER_OVERFLOW.
        let (driver, seen) =
            external_recording_driver(&mut om, "\\Driver\\External", warning, 3, b"out");
        let device = om.add_device(DeviceRecord::new(
            ObjectId::NULL,
            driver,
            Some(path("\\Device\\External0")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        ));
        let mut buf = *b"input";
        let params = IoParameters::SetInformation(SetInformationParameters {
            info_class: 23,
            length: buf.len() as u32,
            ..Default::default()
        });

        let result = om
            .build_and_dispatch_external_to_device(
                ClientId(44),
                device,
                None,
                0xABCD,
                77,
                major::IRP_MJ_SET_INFORMATION,
                params.clone(),
                buf.len() as u32,
                0,
                &mut buf,
            )
            .unwrap();

        assert_eq!(
            result,
            ExternalDispatchResult::Completed {
                status: warning,
                information: 3,
                file_context: None,
                completion_driver_id: driver,
                completion_device_id: device,
            }
        );
        assert_eq!(&buf[..3], b"out");
        assert_eq!(om.irp_count(), 0);
        let seen = seen.borrow();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0],
            RecordedDispatch {
                driver_id: driver,
                projection_driver_id: driver,
                client_id: ClientId(44),
                device_id: device,
                file_id: None,
                file_name: None,
                stack_location: 0,
                stack_count: 1,
                major: major::IRP_MJ_SET_INFORMATION,
                user_data: 0xABCD,
                requestor_tid: 77,
                parameters: params,
                input_len: 5,
                output_len: 0,
                buffer: b"input".to_vec(),
            }
        );
    }

    #[test]
    fn attached_stack_routes_file_and_external_requests_to_the_live_top() {
        let mut om = io();
        let (lower_driver, lower_seen) =
            external_recording_driver(&mut om, "\\Driver\\StackLower", NtStatus::SUCCESS, 0, &[]);
        let (middle_driver, middle_seen) =
            external_recording_driver(&mut om, "\\Driver\\StackMiddle", NtStatus::SUCCESS, 0, &[]);
        let (top_driver, top_seen) =
            external_recording_driver(&mut om, "\\Driver\\StackTop", NtStatus::SUCCESS, 0, &[]);
        let lower = om
            .create_device(
                lower_driver,
                Some(&path("\\Device\\StackLower")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let middle = om
            .create_device(
                middle_driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let top = om
            .create_device(
                top_driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let client = om.register_client();
        let handle = om
            .open(
                client,
                &path("\\Device\\StackLower"),
                AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE,
                ShareAccess::READ | ShareAccess::WRITE,
                CreateOptions::empty(),
                0,
            )
            .unwrap();
        let file = om
            .reference_open_file(client, handle, AccessMask::empty())
            .unwrap()
            .0;
        om.device_mut(lower).unwrap().alignment_requirement = 0x1ff;
        assert_eq!(om.related_device_for_file(file), Ok(lower));
        assert_eq!(
            om.related_device_identity_for_file(file),
            Ok((lower, om.device(lower).unwrap().object_id))
        );
        assert_eq!(om.file_alignment_requirement(file), Ok(0x1ff));

        assert_eq!(om.attach_device_to_stack(middle, lower), Ok(lower));
        assert_eq!(om.attach_device_to_stack(top, lower), Ok(middle));
        om.device_mut(top).unwrap().alignment_requirement = 0xfff;
        assert_eq!(om.related_device_for_file(file), Ok(top));
        assert_eq!(
            om.related_device_identity_for_file(file),
            Ok((top, om.device(top).unwrap().object_id))
        );
        assert_eq!(om.file_alignment_requirement(file), Ok(0xfff));
        assert_eq!(om.top_of_device_stack(lower), Ok(top));

        let mut truncated = om
            .build_irp_record(
                client,
                lower_driver,
                lower,
                None,
                major::IRP_MJ_READ,
                IoParameters::Unsupported,
            )
            .unwrap();
        assert_eq!(truncated.stack.pop().unwrap().device_id, lower);
        assert_eq!(om.allocate_irp(truncated), Err(NtStatus::INVALID_PARAMETER));
        let mut mixed_origin = om
            .build_irp_record(
                client,
                lower_driver,
                lower,
                None,
                major::IRP_MJ_READ,
                IoParameters::Unsupported,
            )
            .unwrap();
        mixed_origin.stack[0].major = major::IRP_MJ_WRITE;
        assert_eq!(
            om.allocate_irp(mixed_origin),
            Err(NtStatus::INVALID_PARAMETER)
        );

        let mut read = [0u8; 4];
        assert_eq!(om.read(client, handle, 0, &mut read), Ok(0));
        assert_eq!(om.write(client, handle, 0, b"data"), Ok(0));
        assert_eq!(om.flush(client, handle), Ok(()));
        let mut external = [];
        assert_eq!(
            om.build_and_dispatch_external_to_device(
                client,
                lower,
                None,
                0,
                42,
                major::IRP_MJ_SET_INFORMATION,
                IoParameters::SetInformation(SetInformationParameters {
                    info_class: 4,
                    length: 0,
                    ..Default::default()
                }),
                0,
                0,
                &mut external,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                completion_driver_id: top_driver,
                completion_device_id: top,
            })
        );
        assert_eq!(om.close(client, handle), Ok(()));

        assert_eq!(lower_seen.borrow().len(), 1);
        assert_eq!(lower_seen.borrow()[0].major, major::IRP_MJ_CREATE);
        assert!(middle_seen.borrow().is_empty());
        let top_seen = top_seen.borrow();
        let majors: std::vec::Vec<u8> = top_seen.iter().map(|entry| entry.major).collect();
        assert_eq!(
            majors,
            [
                major::IRP_MJ_READ,
                major::IRP_MJ_WRITE,
                major::IRP_MJ_FLUSH_BUFFERS,
                major::IRP_MJ_SET_INFORMATION,
                major::IRP_MJ_CLEANUP,
                major::IRP_MJ_CLOSE,
            ]
        );
        assert!(top_seen.iter().all(|entry| {
            entry.driver_id == top_driver
                && entry.projection_driver_id == top_driver
                && entry.device_id == top
                && entry.stack_location == 0
                && entry.stack_count == 3
        }));
    }

    #[test]
    fn attaching_above_live_irp_preserves_old_route_and_uses_new_top() {
        let mut om = io();
        let (lower_driver, lower_state) = pending_stack_driver(&mut om, "\\Driver\\AsyncLower");
        let (middle_driver, middle_state) = pending_stack_driver(&mut om, "\\Driver\\AsyncMiddle");
        let (top_driver, top_state) = pending_stack_driver(&mut om, "\\Driver\\AsyncTop");
        let (filter_driver, filter_state) = pending_stack_driver(&mut om, "\\Driver\\AsyncFilter");
        let lower = om
            .create_device(
                lower_driver,
                Some(&path("\\Device\\AsyncLower")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let middle = om
            .create_device(
                middle_driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let top = om
            .create_device(
                top_driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let late_filter = om
            .create_device(
                filter_driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        assert_eq!(om.attach_device_to_stack(middle, lower), Ok(lower));
        assert_eq!(om.attach_device_to_stack(top, lower), Ok(middle));
        assert_eq!(om.can_attach_new_device_above(lower), Ok(top));
        let client = om.register_client();
        let mut buffer = [0u8; 4];
        let result = om
            .build_and_dispatch_external_to_device(
                client,
                lower,
                None,
                0,
                99,
                major::IRP_MJ_DEVICE_CONTROL,
                IoParameters::DeviceControl(DeviceControlParameters {
                    ioctl_code: 0x222000,
                    input_len: 4,
                    output_len: 4,
                    output_address: 0,
                }),
                4,
                4,
                &mut buffer,
            )
            .unwrap();
        let irp = match result {
            ExternalDispatchResult::Pending { irp_id } => irp_id,
            other => panic!("expected pending stack request, got {other:?}"),
        };
        assert_eq!(top_state.borrow().seen[0], (top_driver, top, 0, 3, irp));
        assert_eq!(om.can_attach_new_device_above(lower), Ok(top));
        assert_eq!(om.attach_device_to_stack(late_filter, lower), Ok(top));
        assert_eq!(
            om.irp(irp)
                .unwrap()
                .stack
                .iter()
                .map(|location| (location.driver_id, location.device_id))
                .collect::<std::vec::Vec<_>>(),
            [(top_driver, top), (middle_driver, middle), (lower_driver, lower)]
        );
        assert!(filter_state.borrow().seen.is_empty());
        assert_eq!(om.can_delete_device(lower), Err(NtStatus::DELETE_PENDING));

        let mut new_buffer = [0u8; 4];
        let new_irp = match om
            .build_and_dispatch_external_to_device(
                client,
                lower,
                None,
                0,
                100,
                major::IRP_MJ_DEVICE_CONTROL,
                IoParameters::DeviceControl(DeviceControlParameters {
                    ioctl_code: 0x222000,
                    input_len: 4,
                    output_len: 4,
                    output_address: 0,
                }),
                4,
                4,
                &mut new_buffer,
            )
            .unwrap()
        {
            ExternalDispatchResult::Pending { irp_id } => irp_id,
            other => panic!("expected pending new-top request, got {other:?}"),
        };
        assert_eq!(
            filter_state.borrow().seen.as_slice(),
            &[(filter_driver, late_filter, 0, 4, new_irp)]
        );
        assert_eq!(top_state.borrow().seen.as_slice(), &[(top_driver, top, 0, 3, irp)]);

        // IoDetachDevice never waits for requests: each keeps the route it was sent on.
        assert_eq!(om.detach_device_from_stack(top), Ok(middle));
        assert_eq!(om.top_of_device_stack(lower), Ok(middle));
        assert!(om.device(top).unwrap().sent_requests_to(middle));
        assert_eq!(om.attach_device_to_stack(top, lower), Err(NtStatus::DEVICE_BUSY));
        assert_eq!(om.can_delete_device(middle), Err(NtStatus::DELETE_PENDING));

        let middle_frame =
            IoStackLocation::new(middle_driver, major::IRP_MJ_DEVICE_CONTROL, middle, None);
        assert_eq!(
            om.handoff_irp_to_next_stack(irp, lower_driver, middle_frame.clone()),
            Err(NtStatus::INVALID_PARAMETER)
        );
        let skipped_frame =
            IoStackLocation::new(lower_driver, major::IRP_MJ_DEVICE_CONTROL, lower, None);
        assert_eq!(
            om.handoff_irp_to_next_stack(irp, top_driver, skipped_frame),
            Err(NtStatus::INVALID_PARAMETER)
        );
        let mismatched_frame =
            IoStackLocation::new(top_driver, major::IRP_MJ_DEVICE_CONTROL, middle, None);
        assert_eq!(
            om.handoff_irp_to_next_stack(irp, top_driver, mismatched_frame),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            om.handoff_irp_to_next_stack(irp, top_driver, middle_frame),
            Ok((middle_driver, middle))
        );
        let lower_frame =
            IoStackLocation::new(lower_driver, major::IRP_MJ_DEVICE_CONTROL, lower, None);
        assert_eq!(
            om.handoff_irp_to_next_stack(irp, middle_driver, lower_frame),
            Ok((lower_driver, lower))
        );
        assert_eq!(
            IrpProjection::from_record(om.irp(irp).unwrap())
                .map(|projection| (projection.stack_location, projection.stack_count)),
            Ok((2, 3))
        );
        assert_eq!(
            om.dispatch_to_driver(lower_driver, irp, &mut buffer),
            Ok(DispatchOutcome::Pending)
        );
        assert_eq!(
            lower_state.borrow().seen[0],
            (lower_driver, lower, 2, 3, irp)
        );

        om.cancel(client, irp).unwrap();
        assert_eq!(lower_state.borrow().cancelled, [irp]);
        assert!(middle_state.borrow().cancelled.is_empty());
        assert!(top_state.borrow().cancelled.is_empty());
        assert!(filter_state.borrow().cancelled.is_empty());
        assert_eq!(om.pump(), 1);
        let completed = om.completed_irp(irp).unwrap();
        assert_eq!(
            (completed.driver_id, completed.device_id),
            (lower_driver, lower)
        );
        assert_eq!(
            (
                completed.completion_driver_id,
                completed.completion_device_id
            ),
            (lower_driver, lower)
        );
        om.acknowledge_completed_irp(irp).unwrap();
        assert_eq!(lower_state.borrow().acknowledged, [irp]);
        assert!(middle_state.borrow().acknowledged.is_empty());
        assert!(top_state.borrow().acknowledged.is_empty());
        assert!(filter_state.borrow().acknowledged.is_empty());

        om.cancel(client, new_irp).unwrap();
        assert_eq!(filter_state.borrow().cancelled, [new_irp]);
        assert_eq!(om.pump(), 1);
        let completed = om.completed_irp(new_irp).unwrap();
        assert_eq!(
            (completed.completion_driver_id, completed.completion_device_id),
            (filter_driver, late_filter)
        );
        om.acknowledge_completed_irp(new_irp).unwrap();
        assert_eq!(filter_state.borrow().acknowledged, [new_irp]);
        assert_eq!(om.detach_device_from_stack(late_filter), Ok(top));
        assert_eq!(om.attach_device_to_stack(top, lower), Ok(middle));
        assert_eq!(om.detach_device_from_stack(top), Ok(middle));
        assert_eq!(om.attach_device_to_stack(top, late_filter), Ok(late_filter));
        assert!(!om.device(top).unwrap().sent_requests_to(middle));
    }

    #[test]
    fn external_driver_dispatch_supports_driver_without_device() {
        let mut om = io();
        let (driver, seen) =
            external_recording_driver(&mut om, "\\Driver\\NoDevice", NtStatus::SUCCESS, 4, b"pong");
        let params = IoParameters::DeviceControl(DeviceControlParameters {
            ioctl_code: 0x222000,
            input_len: 4,
            output_len: 4,
            output_address: 0,
        });
        let mut buf = *b"ping";

        let result = om
            .build_and_dispatch_external_to_driver(
                ClientId(55),
                driver,
                None,
                0x1234,
                88,
                major::IRP_MJ_DEVICE_CONTROL,
                params,
                4,
                4,
                &mut buf,
            )
            .unwrap();

        assert_eq!(
            result,
            ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 4,
                file_context: None,
                completion_driver_id: driver,
                completion_device_id: DeviceId::NULL,
            }
        );
        assert_eq!(&buf, b"pong");
        assert_eq!(om.irp_count(), 0);
        let seen = seen.borrow();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].device_id, DeviceId::NULL);
        assert_eq!(seen[0].driver_id, driver);
        assert_eq!(seen[0].user_data, 0x1234);
        assert_eq!(seen[0].requestor_tid, 88);
        assert_eq!((seen[0].input_len, seen[0].output_len), (4, 4));
    }

    #[test]
    fn external_file_keeps_one_canonical_identity_from_create_through_close() {
        let mut om = io();
        let client = ClientId(66);
        let seen = std::rc::Rc::new(std::cell::RefCell::new(std::vec::Vec::new()));
        let backend = RecordingBackend {
            seen: seen.clone(),
            status: NtStatus::SUCCESS,
            information: 0,
            file_context: Some(0xCCB0),
            output: std::vec::Vec::new(),
        };
        let driver = om
            .create_driver(&path("\\Driver\\ExternalFile"), Box::new(backend))
            .unwrap();
        let device = om
            .create_device(
                driver,
                Some(&path("\\Device\\ExternalFile0")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let file_id = om
            .allocate_external_file(
                client,
                device,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::empty(),
                nt_types::UnicodeString::from_str("\\Device\\ExternalFile0\\name"),
            )
            .unwrap();
        assert_eq!(om.file(file_id).unwrap().state, FileState::Allocated);

        let mut empty = [];
        let create = om
            .build_and_dispatch_external_to_device(
                client,
                device,
                Some(file_id),
                0xDEAD,
                77,
                major::IRP_MJ_CREATE,
                IoParameters::Create(CreateParameters::default()),
                0,
                0,
                &mut empty,
            )
            .unwrap();
        assert_eq!(
            create,
            ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: Some(0xCCB0),
                completion_driver_id: driver,
                completion_device_id: device,
            }
        );
        assert_eq!(om.external_file_context(client, file_id), Ok(Some(0xCCB0)));

        let mut data = [0u8; 1];
        om.build_and_dispatch_external_to_device(
            client,
            device,
            Some(file_id),
            0xBAD0,
            78,
            major::IRP_MJ_READ,
            IoParameters::Read(ReadWriteParameters {
                length: 1,
                key: 0,
                offset: 0,
            }),
            0,
            1,
            &mut data,
        )
        .unwrap();
        om.release_external_file(client, file_id).unwrap();
        assert!(om.file(file_id).is_none());

        let seen = seen.borrow();
        assert_eq!(
            seen.iter()
                .map(|entry| entry.major)
                .collect::<std::vec::Vec<_>>(),
            [
                major::IRP_MJ_CREATE,
                major::IRP_MJ_READ,
                major::IRP_MJ_CLEANUP,
                major::IRP_MJ_CLOSE,
            ]
        );
        assert!(seen.iter().all(|entry| entry.file_id == Some(file_id)));
        assert_eq!(
            seen[0].file_name,
            Some(nt_types::UnicodeString::from_str("\\Device\\ExternalFile0\\name"))
        );
        assert!(seen[1..].iter().all(|entry| entry.file_name.is_none()));
        assert_eq!(seen[0].user_data, 0);
        assert!(seen[1..].iter().all(|entry| entry.user_data == 0xCCB0));
    }

    #[test]
    fn external_create_projection_preserves_exact_utf16_and_empty_name() {
        for name in [
            nt_types::UnicodeString::new(),
            nt_types::UnicodeString::from_units(&[b'F' as u16, 0x00e9, 0xd83d, 0xde00]),
        ] {
            let mut om = io();
            let client = om.register_client();
            let seen = std::rc::Rc::new(std::cell::RefCell::new(std::vec::Vec::new()));
            let driver = om
                .create_driver(
                    &path("\\Driver\\ExactName"),
                    Box::new(RecordingBackend {
                        seen: seen.clone(),
                        status: NtStatus::SUCCESS,
                        information: 0,
                        file_context: None,
                        output: std::vec::Vec::new(),
                    }),
                )
                .unwrap();
            let device = om
                .create_device(
                    driver,
                    None,
                    DeviceType::UNKNOWN,
                    DeviceCharacteristics::empty(),
                    DeviceFlags::BUFFERED_IO,
                    0,
                )
                .unwrap();
            let file = om
                .allocate_external_file(
                    client,
                    device,
                    AccessMask::GENERIC_READ,
                    ShareAccess::READ,
                    CreateOptions::empty(),
                    name.clone(),
                )
                .unwrap();
            om.build_and_dispatch_external_to_device(
                client,
                device,
                Some(file),
                0,
                17,
                major::IRP_MJ_CREATE,
                IoParameters::Create(CreateParameters::default()),
                0,
                0,
                &mut [],
            )
            .unwrap();
            assert_eq!(seen.borrow()[0].file_name.as_ref(), Some(&name));
        }
    }

    #[test]
    fn external_relative_create_uses_parent_route_and_exact_file_name() {
        let mut om = io();
        let client = om.register_client();
        let other_client = om.register_client();
        let seen = std::rc::Rc::new(std::cell::RefCell::new(std::vec::Vec::new()));
        let driver = om
            .create_driver(
                &path("\\Driver\\RelativeFile"),
                Box::new(RecordingBackend {
                    seen: seen.clone(),
                    status: NtStatus::SUCCESS,
                    information: 0,
                    file_context: None,
                    output: std::vec::Vec::new(),
                }),
            )
            .unwrap();
        let device = om
            .create_device(
                driver,
                Some(&path("\\Device\\RelativeFile0")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let parent = om
            .allocate_external_file(
                client,
                device,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::DIRECTORY_FILE,
                nt_types::UnicodeString::from_str("\\Device\\RelativeFile0\\parent"),
            )
            .unwrap();
        let parent_record = om.file_mut(parent).unwrap();
        assert!(parent_record.transition(FileState::CreateIrpDispatched));
        assert!(parent_record.transition(FileState::Open));

        assert_eq!(
            om.allocate_external_relative_file(
                other_client,
                parent,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::empty(),
                nt_types::UnicodeString::from_str("child"),
            ),
            Err(NtStatus::INVALID_HANDLE)
        );
        let child = om
            .allocate_external_relative_file(
                client,
                parent,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::empty(),
                nt_types::UnicodeString::from_str("child"),
            )
            .unwrap();
        let child_record = om.file(child).unwrap();
        assert_eq!(child_record.device_id, device);
        assert_eq!(child_record.related_file, Some(parent));
        assert_eq!(
            child_record.file_name,
            nt_types::UnicodeString::from_str("child")
        );
        assert_eq!(
            child_record.opened_path().unwrap(),
            nt_types::UnicodeString::from_str("\\Device\\RelativeFile0\\parent\\child")
        );

        let result = om
            .build_and_dispatch_external_to_device(
                client,
                device,
                Some(child),
                0,
                91,
                major::IRP_MJ_CREATE,
                IoParameters::Create(CreateParameters::default()),
                0,
                0,
                &mut [],
            )
            .unwrap();
        assert!(matches!(
            result,
            ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                ..
            }
        ));
        assert_eq!(om.file(child).unwrap().related_file, None);
        assert_eq!(om.file(parent).unwrap().outstanding_irp_refs, 0);
        let seen = seen.borrow();
        let IoParameters::Create(parameters) = &seen[0].parameters else {
            panic!("expected CREATE parameters")
        };
        assert_eq!(parameters.related_file, Some(parent));
        assert_eq!(
            seen[0].file_name,
            Some(nt_types::UnicodeString::from_str("child"))
        );
    }

    #[test]
    fn pending_relative_create_retains_parent_only_until_irp_ack() {
        let mut om = io();
        let client = om.register_client();
        let driver = om
            .create_driver(
                &path("\\Driver\\PendingRelativeCreate"),
                Box::new(PendingCreateBackend::default()),
            )
            .unwrap();
        let device = om
            .create_device(
                driver,
                Some(&path("\\Device\\PendingRelativeCreate0")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let parent = om
            .allocate_external_file(
                client,
                device,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::DIRECTORY_FILE,
                nt_types::UnicodeString::new(),
            )
            .unwrap();
        let parent_record = om.file_mut(parent).unwrap();
        assert!(parent_record.transition(FileState::CreateIrpDispatched));
        assert!(parent_record.transition(FileState::Open));
        let child = om
            .allocate_external_relative_file(
                client,
                parent,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::empty(),
                nt_types::UnicodeString::from_str("child"),
            )
            .unwrap();
        let pending = om
            .build_and_dispatch_external_to_device(
                client,
                device,
                Some(child),
                0,
                92,
                major::IRP_MJ_CREATE,
                IoParameters::Create(CreateParameters::default()),
                0,
                0,
                &mut [],
            )
            .unwrap();
        let ExternalDispatchResult::Pending { irp_id } = pending else {
            panic!("expected pending relative CREATE")
        };
        assert_eq!(om.file(parent).unwrap().outstanding_irp_refs, 1);

        om.release_external_file(client, parent).unwrap();
        assert_eq!(om.file(parent).unwrap().state, FileState::ClosePending);
        assert!(om.publish_driver_completion(
            driver,
            DriverCompletion {
                irp_id,
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: Some(0x1234),
            }
        ));
        assert_eq!(om.file(parent).unwrap().outstanding_irp_refs, 1);
        om.acknowledge_completed_irp(irp_id).unwrap();
        assert_eq!(om.file(parent).unwrap().outstanding_irp_refs, 0);
        assert!(om.file(parent).unwrap().close_deferred);
        assert_eq!(om.pump(), 1);
        assert!(om.file(parent).is_none());
        assert_eq!(om.external_file_context(client, child), Ok(Some(0x1234)));
    }

    #[test]
    fn pending_set_information_retains_target_until_irp_ack() {
        let mut om = io();
        let client = om.register_client();
        let driver = om
            .create_kernel_driver_with_majors(
                &path("\\Driver\\PendingSetInformation"),
                Box::new(PendingSetInformationBackend::default()),
                &[
                    major::IRP_MJ_SET_INFORMATION,
                    major::IRP_MJ_CLEANUP,
                    major::IRP_MJ_CLOSE,
                ],
            )
            .unwrap();
        let device = om
            .create_device(
                driver,
                Some(&path("\\Device\\PendingSetInformation0")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let open_file = |om: &mut IoManager<MockObjectPort>, name: &str, options| {
            let file = om
                .allocate_external_file(
                    client,
                    device,
                    AccessMask::DELETE,
                    ShareAccess::READ,
                    options,
                    nt_types::UnicodeString::from_str(name),
                )
                .unwrap();
            let record = om.file_mut(file).unwrap();
            assert!(record.transition(FileState::CreateIrpDispatched));
            assert!(record.transition(FileState::Open));
            file
        };
        let source = open_file(&mut om, "source", CreateOptions::empty());
        let target = open_file(&mut om, "target", CreateOptions::DIRECTORY_FILE);
        let mut rename = [0u8; 24];
        let pending = om
            .build_and_dispatch_external_to_device(
                client,
                device,
                Some(source),
                0,
                93,
                major::IRP_MJ_SET_INFORMATION,
                IoParameters::SetInformation(SetInformationParameters {
                    info_class: 10,
                    length: rename.len() as u32,
                    target_file: Some(target),
                    control: SetInformationControl::ReplaceIfExists(true),
                }),
                rename.len() as u32,
                0,
                &mut rename,
            )
            .unwrap();
        let ExternalDispatchResult::Pending { irp_id } = pending else {
            panic!("expected pending SET_INFORMATION")
        };
        assert_eq!(om.file(source).unwrap().outstanding_irp_refs, 1);
        assert_eq!(om.file(target).unwrap().outstanding_irp_refs, 1);

        om.release_external_file(client, target).unwrap();
        assert!(om.file(target).unwrap().close_deferred);
        assert_eq!(om.file(target).unwrap().outstanding_irp_refs, 1);
        assert!(om.publish_driver_completion(
            driver,
            DriverCompletion {
                irp_id,
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
            }
        ));
        assert_eq!(om.file(target).unwrap().outstanding_irp_refs, 1);
        om.acknowledge_completed_irp(irp_id).unwrap();
        assert_eq!(om.file(source).unwrap().outstanding_irp_refs, 0);
        assert_eq!(om.file(target).unwrap().outstanding_irp_refs, 0);
        assert_eq!(om.pump(), 1);
        assert!(om.file(target).is_none());
    }

    #[derive(Default)]
    struct KernelFileRouteState {
        seen: std::vec::Vec<IrpProjection>,
        pending_read: Option<IrpId>,
        read_ready: bool,
        read_acknowledged: bool,
    }

    struct KernelFileRouteBackend {
        state: std::rc::Rc<std::cell::RefCell<KernelFileRouteState>>,
    }

    impl DriverDispatchBackend for KernelFileRouteBackend {
        fn immutable_file_extent(&self, _file_id: FileId, file_context: u64) -> Option<u64> {
            (file_context == 0xfeed).then_some(4)
        }

        fn dispatch_irp(
            &mut self,
            ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            let mut state = self.state.borrow_mut();
            state.seen.push(irp.clone());
            match irp.major {
                major::IRP_MJ_CREATE => Ok(DispatchOutcome::Completed {
                    status: NtStatus::SUCCESS,
                    information: 1,
                    file_context: Some(0xfeed),
                }),
                major::IRP_MJ_QUERY_INFORMATION => {
                    ctx.system_buffer[..4].copy_from_slice(b"meta");
                    Ok(DispatchOutcome::Completed {
                        status: NtStatus::SUCCESS,
                        information: 4,
                        file_context: None,
                    })
                }
                major::IRP_MJ_READ => {
                    state.pending_read = Some(irp.irp_id);
                    Ok(DispatchOutcome::Pending)
                }
                major::IRP_MJ_CLEANUP | major::IRP_MJ_CLOSE => Ok(DispatchOutcome::Completed {
                    status: NtStatus::SUCCESS,
                    information: 0,
                    file_context: None,
                }),
                _ => Err(NtStatus::INVALID_DEVICE_REQUEST),
            }
        }

        fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
            Err(NtStatus::NOT_SUPPORTED)
        }

        fn poll_completion(&mut self) -> Option<DriverCompletion> {
            let mut state = self.state.borrow_mut();
            if !state.read_ready {
                return None;
            }
            state.read_ready = false;
            Some(DriverCompletion {
                irp_id: state.pending_read?,
                status: NtStatus::SUCCESS,
                information: 4,
                file_context: None,
            })
        }

        fn copy_completion_output(
            &mut self,
            irp_id: IrpId,
            offset: u64,
            output: &mut [u8],
        ) -> Result<usize, NtStatus> {
            let state = self.state.borrow();
            if state.pending_read != Some(irp_id) || offset > 4 {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let start = offset as usize;
            let bytes = &b"font"[start..];
            let copied = bytes.len().min(output.len());
            output[..copied].copy_from_slice(&bytes[..copied]);
            Ok(copied)
        }

        fn acknowledge_completion(&mut self, irp_id: IrpId) -> Result<(), NtStatus> {
            let mut state = self.state.borrow_mut();
            if state.pending_read != Some(irp_id) {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            state.pending_read = None;
            state.read_acknowledged = true;
            Ok(())
        }
    }

    #[test]
    fn registered_kernel_file_route_retains_create_read_and_close_identity() {
        let state = std::rc::Rc::new(std::cell::RefCell::new(KernelFileRouteState::default()));
        let mut om = io();
        let client = om.register_client();
        let driver = om
            .create_kernel_driver_with_majors(
                &path("\\Driver\\MountedVolume"),
                Box::new(KernelFileRouteBackend { state: state.clone() }),
                &[
                    major::IRP_MJ_CREATE,
                    major::IRP_MJ_QUERY_INFORMATION,
                    major::IRP_MJ_READ,
                    major::IRP_MJ_CLEANUP,
                    major::IRP_MJ_CLOSE,
                ],
            )
            .unwrap();
        assert!(om
            .driver(driver)
            .unwrap()
            .dispatch
            .get(major::IRP_MJ_CREATE)
            .kernel_id()
            .is_some());
        let device = om
            .create_device(
                driver,
                Some(&path("\\Device\\MountedVolume0")),
                DeviceType::DISK_FILE_SYSTEM,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let name = nt_types::UnicodeString::from_str("reactos\\Fonts\\Arial.ttf");
        let file = om
            .allocate_external_file(
                client,
                device,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::empty(),
                name.clone(),
            )
            .unwrap();
        let create = om
            .build_and_dispatch_external_to_device(
                client,
                device,
                Some(file),
                0,
                71,
                major::IRP_MJ_CREATE,
                IoParameters::Create(CreateParameters::default()),
                0,
                0,
                &mut [],
            )
            .unwrap();
        assert!(matches!(
            create,
            ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                file_context: Some(0xfeed),
                ..
            }
        ));
        assert_eq!(om.file(file).unwrap().state, FileState::Open);
        assert_eq!(om.external_file_context(client, file), Ok(Some(0xfeed)));
        assert_eq!(om.immutable_file_extent(client, file, device, 0xfeed), Ok(Some(4)));
        assert_eq!(
            om.immutable_file_extent(client, file, device, 0xbeef),
            Err(NtStatus::INVALID_HANDLE)
        );
        assert_eq!(
            om.immutable_file_extent(client, file, DeviceId::NULL, 0xfeed),
            Err(NtStatus::INVALID_HANDLE)
        );
        // A driver that keeps FsContext in its own FILE_OBJECT returns none from CREATE.
        // Captures report that File's context as zero; it is a valid File without attestation.
        om.file_mut(file).unwrap().driver_context = None;
        assert_eq!(om.immutable_file_extent(client, file, device, 0), Ok(None));
        assert_eq!(
            om.immutable_file_extent(client, file, device, 0xfeed),
            Err(NtStatus::INVALID_HANDLE)
        );
        om.file_mut(file).unwrap().driver_context = Some(0xfeed);

        let mut metadata = [0; 4];
        assert!(matches!(
            om.build_and_dispatch_external_to_device(
                client,
                device,
                Some(file),
                0,
                71,
                major::IRP_MJ_QUERY_INFORMATION,
                IoParameters::QueryInformation(InformationParameters {
                    info_class: 4,
                    length: 4,
                }),
                0,
                4,
                &mut metadata,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 4,
                ..
            })
        ));
        assert_eq!(&metadata, b"meta");

        let pending = om
            .build_and_dispatch_external_to_device(
                client,
                device,
                Some(file),
                0,
                71,
                major::IRP_MJ_READ,
                IoParameters::Read(ReadWriteParameters {
                    length: 4,
                    key: 0,
                    offset: 0,
                }),
                0,
                4,
                &mut [0; 4],
            )
            .unwrap();
        let ExternalDispatchResult::Pending { irp_id } = pending else {
            panic!("registered kernel READ must retain its IRP")
        };
        assert_eq!(om.file(file).unwrap().outstanding_irp_refs, 1);
        om.release_external_file(client, file).unwrap();
        assert!(om.file(file).unwrap().close_deferred);
        assert_eq!(om.file(file).unwrap().outstanding_irp_refs, 1);
        state.borrow_mut().read_ready = true;
        assert_eq!(om.pump(), 1);
        let mut output = [0; 4];
        assert_eq!(om.copy_completed_irp_output(irp_id, 0, &mut output), Ok(4));
        assert_eq!(&output, b"font");
        assert_eq!(om.file(file).unwrap().outstanding_irp_refs, 1);
        om.acknowledge_completed_irp_strict(irp_id).unwrap();
        assert!(state.borrow().read_acknowledged);
        assert!(om.file(file).is_none());

        let seen = &state.borrow().seen;
        assert_eq!(
            seen.iter().map(|irp| irp.major).collect::<std::vec::Vec<_>>(),
            [
                major::IRP_MJ_CREATE,
                major::IRP_MJ_QUERY_INFORMATION,
                major::IRP_MJ_READ,
                major::IRP_MJ_CLEANUP,
                major::IRP_MJ_CLOSE,
            ]
        );
        assert!(seen
            .iter()
            .all(|irp| irp.device_id == device && irp.file_id == Some(file)));
        assert_eq!(seen[0].file_name, Some(name));
        assert!(seen[1..]
            .iter()
            .all(|irp| irp.file_name.is_none() && irp.user_data == 0xfeed));
    }

    #[test]
    fn queued_kernel_file_release_waits_for_pending_read_ack() {
        let state = std::rc::Rc::new(std::cell::RefCell::new(KernelFileRouteState::default()));
        let mut om = io();
        let client = om.register_client();
        let driver = om
            .create_kernel_driver_with_majors(
                &path("\\Driver\\QueuedMountedVolume"),
                Box::new(KernelFileRouteBackend { state: state.clone() }),
                &[
                    major::IRP_MJ_CREATE,
                    major::IRP_MJ_READ,
                    major::IRP_MJ_CLEANUP,
                    major::IRP_MJ_CLOSE,
                ],
            )
            .unwrap();
        let device = om
            .create_device(
                driver,
                Some(&path("\\Device\\QueuedMountedVolume")),
                DeviceType::DISK_FILE_SYSTEM,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let file = om
            .allocate_external_file(
                client,
                device,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::empty(),
                nt_types::UnicodeString::from_str("reactos\\Fonts\\Arial.ttf"),
            )
            .unwrap();
        assert!(matches!(
            om.build_and_dispatch_external_to_device(
                client,
                device,
                Some(file),
                0,
                71,
                major::IRP_MJ_CREATE,
                IoParameters::Create(CreateParameters::default()),
                0,
                0,
                &mut [],
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                ..
            })
        ));
        let pending = om
            .build_and_dispatch_external_to_device(
                client,
                device,
                Some(file),
                0,
                71,
                major::IRP_MJ_READ,
                IoParameters::Read(ReadWriteParameters {
                    length: 4,
                    key: 0,
                    offset: 0,
                }),
                0,
                4,
                &mut [0; 4],
            )
            .unwrap();
        let ExternalDispatchResult::Pending { irp_id } = pending else {
            panic!("Kernel READ must retain its IRP")
        };
        om.queue_external_file_release(client, file).unwrap();
        assert_eq!(om.pump(), 1);
        assert_eq!(om.file(file).unwrap().outstanding_irp_refs, 1);
        state.borrow_mut().read_ready = true;
        assert_eq!(om.pump(), 1);
        assert!(om.file(file).is_some());
        assert_eq!(
            state.borrow().seen.iter().map(|irp| irp.major).collect::<std::vec::Vec<_>>(),
            [major::IRP_MJ_CREATE, major::IRP_MJ_READ, major::IRP_MJ_CLEANUP]
        );
        om.acknowledge_completed_irp_strict(irp_id).unwrap();
        om.pump();
        assert!(om.file(file).is_none());
        assert_eq!(
            state.borrow().seen.iter().map(|irp| irp.major).collect::<std::vec::Vec<_>>(),
            [
                major::IRP_MJ_CREATE,
                major::IRP_MJ_READ,
                major::IRP_MJ_CLEANUP,
                major::IRP_MJ_CLOSE,
            ]
        );
    }

    #[test]
    fn set_information_target_rejects_stale_cross_client_and_cross_device_files() {
        let mut om = io();
        let client = ClientId(1);
        let driver = a_driver(&mut om);
        let device = a_device(&mut om, driver);
        let other_driver = om
            .create_driver(
                &path("\\Driver\\OtherSetTarget"),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let other_device = a_device(&mut om, other_driver);
        let add_open = |om: &mut IoManager<MockObjectPort>, owner, device, name| {
            let file = om.add_file(FileRecord::new(
                ObjectId::NULL,
                owner,
                device,
                AccessMask::DELETE,
                ShareAccess::READ,
                CreateOptions::empty(),
                path(name).to_unicode_string(),
            ));
            let record = om.file_mut(file).unwrap();
            assert!(record.transition(FileState::CreateIrpDispatched));
            assert!(record.transition(FileState::Open));
            file
        };
        let source = add_open(&mut om, client, device, "\\source");
        let valid_target = add_open(&mut om, client, device, "\\target");
        let foreign_target = add_open(&mut om, ClientId(2), device, "\\foreign");
        let other_device_target = add_open(&mut om, client, other_device, "\\other");
        let make_irp = |om: &IoManager<MockObjectPort>, target_file| {
            om.build_irp_record(
                client,
                driver,
                device,
                Some(source),
                major::IRP_MJ_SET_INFORMATION,
                IoParameters::SetInformation(SetInformationParameters {
                    info_class: 10,
                    length: 24,
                    target_file: Some(target_file),
                    control: SetInformationControl::ReplaceIfExists(false),
                }),
            )
            .unwrap()
        };

        assert_eq!(
            om.allocate_irp(make_irp(&om, FileId::NULL)),
            Err(NtStatus::INVALID_HANDLE)
        );
        assert_eq!(
            om.allocate_irp(make_irp(&om, foreign_target)),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            om.allocate_irp(make_irp(&om, other_device_target)),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(om.file(source).unwrap().outstanding_irp_refs, 0);
        assert_eq!(om.file(valid_target).unwrap().outstanding_irp_refs, 0);

        let irp = om.allocate_irp(make_irp(&om, valid_target)).unwrap();
        assert_eq!(om.file(source).unwrap().outstanding_irp_refs, 1);
        assert_eq!(om.file(valid_target).unwrap().outstanding_irp_refs, 1);
        om.free_irp(irp).unwrap();
        assert_eq!(om.file(source).unwrap().outstanding_irp_refs, 0);
        assert_eq!(om.file(valid_target).unwrap().outstanding_irp_refs, 0);
    }

    #[test]
    fn set_information_access_table_maps_file_and_generic_rights() {
        let write_data = AccessMask::from_bits_retain(0x0000_0002);
        let write_attributes = AccessMask::from_bits_retain(0x0000_0100);
        assert!(set_information_access_granted(write_attributes, 4));
        assert!(!set_information_access_granted(write_data, 4));
        assert!(set_information_access_granted(write_data, 20));
        assert!(set_information_access_granted(
            AccessMask::GENERIC_WRITE,
            20
        ));
        assert!(!set_information_access_granted(
            AccessMask::GENERIC_WRITE,
            10
        ));
        assert!(set_information_access_granted(AccessMask::DELETE, 10));
        assert!(set_information_access_granted(AccessMask::GENERIC_ALL, 64));
        assert!(set_information_access_granted(AccessMask::empty(), 11));
    }

    #[test]
    fn external_named_pipe_create_uses_the_canonical_file_lifecycle() {
        let mut om = io();
        let client = ClientId(67);
        let seen = std::rc::Rc::new(std::cell::RefCell::new(std::vec::Vec::new()));
        let driver = om
            .create_driver(
                &path("\\Driver\\ExternalNamedPipe"),
                Box::new(RecordingBackend {
                    seen: seen.clone(),
                    status: NtStatus::SUCCESS,
                    information: 0,
                    file_context: Some(0xCCB1),
                    output: std::vec::Vec::new(),
                }),
            )
            .unwrap();
        let device = om
            .create_device(
                driver,
                Some(&path("\\Device\\ExternalNamedPipe0")),
                DeviceType::NAMED_PIPE,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let file_id = om
            .allocate_external_file(
                client,
                device,
                AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE,
                ShareAccess::READ | ShareAccess::WRITE,
                CreateOptions::empty(),
                nt_types::UnicodeString::from_str("\\pipe\\svc"),
            )
            .unwrap();
        let mut empty = [];
        assert_eq!(
            om.build_and_dispatch_external_to_device(
                client,
                device,
                Some(file_id),
                0xDEAD,
                79,
                major::IRP_MJ_CREATE_NAMED_PIPE,
                IoParameters::Create(CreateParameters::default()),
                0,
                0,
                &mut empty,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: Some(0xCCB1),
                completion_driver_id: driver,
                completion_device_id: device,
            })
        );
        assert_eq!(om.external_file_context(client, file_id), Ok(Some(0xCCB1)));
        om.release_external_file(client, file_id).unwrap();
        assert!(om.file(file_id).is_none());
        let seen = seen.borrow();
        assert_eq!(
            seen.iter()
                .map(|entry| entry.major)
                .collect::<std::vec::Vec<_>>(),
            [
                major::IRP_MJ_CREATE_NAMED_PIPE,
                major::IRP_MJ_CLEANUP,
                major::IRP_MJ_CLOSE,
            ]
        );
        assert!(seen.iter().all(|entry| entry.file_id == Some(file_id)));
        assert_eq!(seen[0].user_data, 0);
        assert!(seen[1..].iter().all(|entry| entry.user_data == 0xCCB1));
    }

    #[test]
    fn io_on_bad_handle_rejected() {
        let (mut om, client, _handle) =
            open_device_with(MockDriverBackend::new(), AccessMask::GENERIC_READ);
        let mut out = [0u8; 4];
        assert_eq!(
            om.read(client, HandleValue(9999), 0, &mut out),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[test]
    fn write_on_read_only_handle_denied() {
        let (mut om, client, handle) =
            open_device_with(MockDriverBackend::new(), AccessMask::GENERIC_READ);
        assert_eq!(
            om.write(client, handle, 0, b"nope"),
            Err(NtStatus::ACCESS_DENIED)
        );
    }

    // --- Completion / cancellation engine + cleanup/close ------------------

    #[test]
    fn external_pending_dispatch_retains_canonical_irp() {
        let mut om = io();
        let client = om.register_client();
        let mut mock = MockDriverBackend::new();
        mock.set_force_pending(true);
        let driver = om
            .create_driver(&path("\\Driver\\ExternalPending"), Box::new(mock))
            .unwrap();
        let mut buffer = [0u8; 4];
        let result = om
            .build_and_dispatch_external_to_driver(
                client,
                driver,
                None,
                0xCAFE,
                99,
                major::IRP_MJ_DEVICE_CONTROL,
                IoParameters::DeviceControl(DeviceControlParameters {
                    ioctl_code: 0x222000,
                    input_len: 4,
                    output_len: 4,
                    output_address: 0,
                }),
                4,
                4,
                &mut buffer,
            )
            .unwrap();
        let irp_id = match result {
            ExternalDispatchResult::Pending { irp_id } => irp_id,
            other => panic!("expected pending external dispatch, got {other:?}"),
        };
        let irp = om.irp(irp_id).unwrap();
        assert_eq!(irp.state, IrpState::Pending);
        assert_eq!(irp.origin_driver_id, driver);
        assert_eq!((irp.user_data, irp.requestor_tid), (0xCAFE, 99));

        om.cancel(client, irp_id).unwrap();
        assert_eq!(om.irp(irp_id).unwrap().state, IrpState::CancelRequested);
        assert_eq!(om.pump(), 1);
        assert_eq!(om.next_completed_irp().unwrap().status, NtStatus::CANCELLED);
        om.acknowledge_completed_irp(irp_id).unwrap();
        assert!(om.irp(irp_id).is_none());
    }

    #[test]
    fn completion_publication_authenticates_driver_and_terminal_status() {
        let mut mock = MockDriverBackend::new();
        mock.set_force_pending(true);
        let (mut om, _client, irp) = pending_read(mock);
        let owner = om.irp(irp).unwrap().current_stack().unwrap().driver_id;
        let other = om
            .create_driver(
                &path("\\Driver\\OtherCompletionSource"),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let completion = DriverCompletion {
            irp_id: irp,
            status: NtStatus::SUCCESS,
            information: 1,
            file_context: None,
        };
        assert!(!om.publish_driver_completion(other, completion));
        assert!(!om.publish_driver_completion(
            owner,
            DriverCompletion {
                status: NtStatus::PENDING,
                ..completion
            }
        ));
        assert_eq!(om.irp(irp).unwrap().state, IrpState::Pending);
        assert!(om.publish_driver_completion(owner, completion));
        assert!(!om.publish_driver_completion(owner, completion));
        om.acknowledge_completed_irp(irp).unwrap();
    }

    #[test]
    fn external_dispatch_rejects_stale_file_identity() {
        let (mut om, client, handle) =
            open_device_with(MockDriverBackend::new(), AccessMask::GENERIC_READ);
        let (file_id, device_id) = om
            .reference_open_file(client, handle, AccessMask::GENERIC_READ)
            .unwrap();
        let driver_id = om.device(device_id).unwrap().driver_id;
        om.close(client, handle).unwrap();
        let mut buffer = [0u8; 1];
        assert_eq!(
            om.build_and_dispatch_external_to_driver(
                client,
                driver_id,
                Some(file_id),
                0,
                0,
                major::IRP_MJ_READ,
                IoParameters::Read(ReadWriteParameters {
                    length: 1,
                    key: 0,
                    offset: 0,
                }),
                0,
                1,
                &mut buffer,
            ),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    #[derive(Default)]
    struct PendingCreateBackend {
        ready: std::vec::Vec<DriverCompletion>,
    }

    #[derive(Default)]
    struct PendingSetInformationBackend {
        ready: std::vec::Vec<DriverCompletion>,
    }

    impl DriverDispatchBackend for PendingSetInformationBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            if irp.major == major::IRP_MJ_SET_INFORMATION {
                Ok(DispatchOutcome::Pending)
            } else {
                Ok(DispatchOutcome::Completed {
                    status: NtStatus::SUCCESS,
                    information: 0,
                    file_context: None,
                })
            }
        }

        fn cancel_irp(&mut self, irp_id: IrpId) -> Result<(), NtStatus> {
            self.ready.push(DriverCompletion {
                irp_id,
                status: NtStatus::CANCELLED,
                information: 0,
                file_context: None,
            });
            Ok(())
        }

        fn poll_completion(&mut self) -> Option<DriverCompletion> {
            self.ready.pop()
        }
    }

    impl DriverDispatchBackend for PendingCreateBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            if is_create_major(irp.major) {
                Ok(DispatchOutcome::Pending)
            } else {
                Ok(DispatchOutcome::Completed {
                    status: NtStatus::SUCCESS,
                    information: 0,
                    file_context: None,
                })
            }
        }

        fn cancel_irp(&mut self, irp_id: IrpId) -> Result<(), NtStatus> {
            self.ready.push(DriverCompletion {
                irp_id,
                status: NtStatus::CANCELLED,
                information: 0,
                file_context: None,
            });
            Ok(())
        }

        fn poll_completion(&mut self) -> Option<DriverCompletion> {
            self.ready.pop()
        }
    }

    struct CompletingCreateBackend;

    impl DriverDispatchBackend for CompletingCreateBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            if is_create_major(irp.major) {
                Ok(DispatchOutcome::Pending)
            } else {
                Ok(DispatchOutcome::Completed {
                    status: NtStatus::SUCCESS,
                    information: 0,
                    file_context: None,
                })
            }
        }

        fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
            Ok(())
        }
    }

    #[test]
    fn pending_create_is_cancelled_and_retained_until_ack() {
        let mut om = io();
        let client = om.register_client();
        om.create_driver(
            &path("\\Driver\\PendingCreate"),
            Box::new(PendingCreateBackend::default()),
        )
        .and_then(|driver| {
            om.create_device(
                driver,
                Some(&path("\\Device\\PendingCreate0")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
        })
        .unwrap();
        assert_eq!(
            open_read(&mut om, client, "\\Device\\PendingCreate0"),
            Err(NtStatus::PENDING)
        );
        let irp = om.pending_irps()[0];
        let file_id = om.irp(irp).unwrap().file_id.unwrap();
        assert_eq!(om.irp(irp).unwrap().state, IrpState::CancelRequested);
        assert_eq!(om.file(file_id).unwrap().state, FileState::ClosePending);
        assert_eq!(om.port().retained_reference_count(), 1);
        assert_eq!(om.pump(), 1);
        assert_eq!(om.next_completed_irp().unwrap().status, NtStatus::CANCELLED);
        om.acknowledge_completed_irp(irp).unwrap();
        assert!(om.file(file_id).is_none());
        assert_eq!(om.port().retained_reference_count(), 0);
    }

    fn pending_external_create() -> (IoManager<MockObjectPort>, ClientId, DriverId, FileId, IrpId) {
        let mut om = io();
        let client = om.register_client();
        let driver = om
            .create_driver(
                &path("\\Driver\\CompletingCreate"),
                Box::new(CompletingCreateBackend),
            )
            .unwrap();
        let device = om
            .create_device(
                driver,
                Some(&path("\\Device\\CompletingCreate0")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let file_id = om
            .allocate_external_file(
                client,
                device,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::empty(),
                nt_types::UnicodeString::new(),
            )
            .unwrap();
        let pending = om
            .build_and_dispatch_external_to_device(
                client,
                device,
                Some(file_id),
                0,
                81,
                major::IRP_MJ_CREATE,
                IoParameters::Create(CreateParameters::default()),
                0,
                0,
                &mut [],
            )
            .unwrap();
        let irp_id = match pending {
            ExternalDispatchResult::Pending { irp_id } => irp_id,
            other => panic!("expected pending create, got {other:?}"),
        };
        (om, client, driver, file_id, irp_id)
    }

    #[test]
    fn pending_create_publishes_open_file_and_context_before_ack() {
        let (mut om, _client, driver, file_id, irp_id) = pending_external_create();

        assert!(om.publish_driver_completion(
            driver,
            DriverCompletion {
                irp_id,
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: Some(0xCAFE),
            }
        ));
        let file = om.file(file_id).unwrap();
        assert_eq!(file.state, FileState::Open);
        assert_eq!(file.driver_context, Some(0xCAFE));
        assert_eq!(om.completed_irp(irp_id).unwrap().file_context, Some(0xCAFE));

        om.acknowledge_completed_irp(irp_id).unwrap();
        assert_eq!(om.file(file_id).unwrap().state, FileState::Open);
    }

    #[test]
    fn pending_failed_create_closes_before_ack_and_retires_on_release() {
        let (mut om, client, driver, file_id, irp_id) = pending_external_create();

        assert!(om.publish_driver_completion(
            driver,
            DriverCompletion {
                irp_id,
                status: NtStatus::ACCESS_DENIED,
                information: 0,
                file_context: None,
            }
        ));
        assert_eq!(om.file(file_id).unwrap().state, FileState::Closed);
        om.acknowledge_completed_irp(irp_id).unwrap();
        om.release_external_file(client, file_id).unwrap();
        assert!(om.file(file_id).is_none());
    }

    #[test]
    fn released_pending_create_that_completes_successfully_closes_with_context() {
        let (mut om, client, driver, file_id, irp_id) = pending_external_create();

        om.release_external_file(client, file_id).unwrap();
        assert_eq!(om.file(file_id).unwrap().state, FileState::ClosePending);
        assert!(om.publish_driver_completion(
            driver,
            DriverCompletion {
                irp_id,
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: Some(0xBEEF),
            }
        ));
        let file = om.file(file_id).unwrap();
        assert_eq!(file.state, FileState::ClosePending);
        assert_eq!(file.driver_context, Some(0xBEEF));

        om.acknowledge_completed_irp(irp_id).unwrap();
        assert!(om.file(file_id).is_none());
    }

    #[test]
    fn releasing_pending_external_named_pipe_create_cancels_and_retires_file() {
        let mut om = io();
        let client = om.register_client();
        let driver = om
            .create_driver(
                &path("\\Driver\\PendingExternalPipe"),
                Box::new(PendingCreateBackend::default()),
            )
            .unwrap();
        let device = om
            .create_device(
                driver,
                Some(&path("\\Device\\PendingExternalPipe0")),
                DeviceType::NAMED_PIPE,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let file_id = om
            .allocate_external_file(
                client,
                device,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::empty(),
                nt_types::UnicodeString::from_str("\\pipe\\pending"),
            )
            .unwrap();
        let mut empty = [];
        let pending = om
            .build_and_dispatch_external_to_device(
                client,
                device,
                Some(file_id),
                0,
                80,
                major::IRP_MJ_CREATE_NAMED_PIPE,
                IoParameters::Create(CreateParameters::default()),
                0,
                0,
                &mut empty,
            )
            .unwrap();
        let irp_id = match pending {
            ExternalDispatchResult::Pending { irp_id } => irp_id,
            other => panic!("expected pending named-pipe create, got {other:?}"),
        };
        om.release_external_file(client, file_id).unwrap();
        assert_eq!(om.file(file_id).unwrap().state, FileState::ClosePending);
        assert_eq!(om.irp(irp_id).unwrap().state, IrpState::CancelRequested);
        assert_eq!(om.pump(), 1);
        assert!(om.file(file_id).is_none());
        assert!(om.irp(irp_id).is_none());
        assert!(om.next_completed_irp().is_none());
    }

    fn pending_read(mock: MockDriverBackend) -> (IoManager<MockObjectPort>, ClientId, IrpId) {
        let (mut om, client, handle) = open_device_with(mock, AccessMask::GENERIC_READ);
        let mut out = [0u8; 8];
        assert_eq!(om.read(client, handle, 0, &mut out), Err(NtStatus::PENDING));
        let irp = om.pending_irps()[0];
        (om, client, irp)
    }

    #[test]
    fn pending_read_completes_via_pump() {
        let mut mock = MockDriverBackend::new();
        mock.set_force_pending(true);
        mock.set_pending_completion(NtStatus::SUCCESS, 4);
        let (mut om, _client, irp) = pending_read(mock);
        assert_eq!(om.pending_irps().len(), 1);
        assert_eq!(
            om.pump_with_report(),
            IoPumpReport {
                progress: 1,
                storage_grew: true,
            }
        ); // driver's completion is delivered and its retained queue grows
        assert_eq!(om.pump_with_report(), IoPumpReport::default());
        assert!(om.pending_irps().is_empty());
        assert_eq!(om.irp(irp).unwrap().state, IrpState::Completed);
        assert_eq!(
            om.next_completed_irp(),
            Some(CompletedIrp {
                id: irp,
                client_id: om.irp(irp).unwrap().client_id,
                driver_id: om.irp(irp).unwrap().origin_driver_id,
                file_id: om.irp(irp).unwrap().file_id,
                device_id: om.irp(irp).unwrap().origin_device_id,
                major: major::IRP_MJ_READ,
                minor: 0,
                completion_driver_id: om.irp(irp).unwrap().current_stack().unwrap().driver_id,
                completion_device_id: om.irp(irp).unwrap().current_stack().unwrap().device_id,
                user_data: 0,
                requestor_tid: 0,
                status: NtStatus::SUCCESS,
                information: 4,
                file_context: None,
                completion_origin: IrpCompletionOrigin::Driver,
            })
        );
        om.acknowledge_completed_irp(irp).unwrap();
        assert!(om.irp(irp).is_none());
    }

    #[test]
    fn cancel_pending_irp() {
        let mut mock = MockDriverBackend::new();
        mock.set_force_pending(true); // no completion queued
        let (mut om, client, irp) = pending_read(mock);
        om.cancel(client, irp).unwrap();
        assert_eq!(om.irp(irp).unwrap().state, IrpState::CancelRequested);
        assert_eq!(om.pump(), 1);
        assert!(om.pending_irps().is_empty());
        assert_eq!(om.next_completed_irp().unwrap().status, NtStatus::CANCELLED);
        om.acknowledge_completed_irp(irp).unwrap();
        assert!(om.irp(irp).is_none());
    }

    #[test]
    fn cancel_file_thread_io_targets_exact_thread_and_drains_after_ack() {
        let mut mock = MockDriverBackend::new();
        mock.set_force_pending(true);
        let (mut om, client, handle) = open_device_with(mock, AccessMask::GENERIC_READ);
        let mut out = [0u8; 1];
        assert_eq!(om.read(client, handle, 0, &mut out), Err(NtStatus::PENDING));
        assert_eq!(om.read(client, handle, 1, &mut out), Err(NtStatus::PENDING));
        assert_eq!(om.read(client, handle, 2, &mut out), Err(NtStatus::PENDING));
        let first_file = om
            .reference_open_file(client, handle, AccessMask::GENERIC_READ)
            .unwrap()
            .0;
        let first_device = om.file(first_file).unwrap().device_id;
        let driver = om.device(first_device).unwrap().driver_id;
        let _second_device = om
            .create_device(
                driver,
                Some(&path("\\Device\\Test1")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let second_handle = om
            .open(
                client,
                &path("\\Device\\Test1"),
                AccessMask::GENERIC_READ,
                ShareAccess::empty(),
                CreateOptions::empty(),
                0,
            )
            .unwrap();
        assert_eq!(
            om.read(client, second_handle, 0, &mut out),
            Err(NtStatus::PENDING)
        );
        let irps = om.pending_irps();
        let file_id = om.irp(irps[0]).unwrap().file_id.unwrap();
        assert_eq!(file_id, first_file);
        om.irp_mut(irps[0]).unwrap().requestor_tid = 100;
        om.irp_mut(irps[1]).unwrap().requestor_tid = 100;
        om.irp_mut(irps[2]).unwrap().requestor_tid = 200;
        om.irp_mut(irps[3]).unwrap().requestor_tid = 100;
        assert_ne!(om.irp(irps[3]).unwrap().file_id, Some(file_id));

        let state = om.cancel_file_thread_io(client, file_id, 100).unwrap();
        assert_eq!(state.total, 2);
        assert_eq!(state.cancel_requested, 2);
        assert_eq!(state.terminal_unacknowledged, 0);
        assert_eq!(om.irp(irps[0]).unwrap().state, IrpState::CancelRequested);
        assert_eq!(om.irp(irps[1]).unwrap().state, IrpState::CancelRequested);
        assert_eq!(om.irp(irps[2]).unwrap().state, IrpState::Pending);
        assert_eq!(om.irp(irps[3]).unwrap().state, IrpState::Pending);

        assert_eq!(om.pump(), 2);
        let state = om.file_thread_io_drain_state(client, file_id, 100);
        assert_eq!(state.total, 2);
        assert_eq!(state.cancel_requested, 0);
        assert_eq!(state.terminal_unacknowledged, 2);
        assert!([irps[0], irps[1]].contains(&om.next_completed_irp().unwrap().id));
        om.acknowledge_completed_irp(irps[0]).unwrap();
        assert!(!om
            .file_thread_io_drain_state(client, file_id, 100)
            .is_drained());
        om.acknowledge_completed_irp(irps[1]).unwrap();
        assert!(om
            .file_thread_io_drain_state(client, file_id, 100)
            .is_drained());
        assert_eq!(om.irp(irps[2]).unwrap().state, IrpState::Pending);
        assert_eq!(om.irp(irps[3]).unwrap().state, IrpState::Pending);
    }

    #[test]
    fn cancel_file_thread_io_waits_for_normal_completion_ack() {
        let mut mock = MockDriverBackend::new();
        mock.set_force_pending(true);
        mock.set_pending_completion(NtStatus::SUCCESS, 1);
        let (mut om, client, irp) = pending_read(mock);
        let file_id = om.irp(irp).unwrap().file_id.unwrap();
        om.irp_mut(irp).unwrap().requestor_tid = 100;
        assert_eq!(om.pump(), 1);
        assert_eq!(om.irp(irp).unwrap().state, IrpState::Completed);

        let state = om.cancel_file_thread_io(client, file_id, 100).unwrap();
        assert_eq!(state.total, 1);
        assert_eq!(state.cancel_requested, 0);
        assert_eq!(state.terminal_unacknowledged, 1);
        assert!(!state.is_drained());
        assert_eq!(om.irp(irp).unwrap().status, NtStatus::SUCCESS);
        om.acknowledge_completed_irp(irp).unwrap();
        assert!(om
            .file_thread_io_drain_state(client, file_id, 100)
            .is_drained());
    }

    #[test]
    fn cancel_file_thread_io_validates_identity_before_side_effects() {
        let mut mock = MockDriverBackend::new();
        mock.set_force_pending(true);
        let (mut om, client, irp) = pending_read(mock);
        let file_id = om.irp(irp).unwrap().file_id.unwrap();
        om.irp_mut(irp).unwrap().requestor_tid = 100;
        let other = om.register_client();

        assert_eq!(
            om.cancel_file_thread_io(client, file_id, 0),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            om.cancel_file_thread_io(other, file_id, 100),
            Err(NtStatus::INVALID_HANDLE)
        );
        assert_eq!(om.irp(irp).unwrap().state, IrpState::Pending);
        assert!(om
            .cancel_file_thread_io(client, file_id, 200)
            .unwrap()
            .is_drained());
        assert_eq!(om.irp(irp).unwrap().state, IrpState::Pending);
    }

    #[test]
    fn cancel_if_pending_targets_only_one_exact_irp() {
        let mut mock = MockDriverBackend::new();
        mock.set_force_pending(true);
        let (mut om, client, handle) = open_device_with(mock, AccessMask::GENERIC_READ);
        let mut output = [0u8; 8];
        assert_eq!(
            om.read(client, handle, 0, &mut output),
            Err(NtStatus::PENDING)
        );
        assert_eq!(
            om.read(client, handle, 1, &mut output),
            Err(NtStatus::PENDING)
        );
        let irps = om.pending_irps();
        assert_eq!(irps.len(), 2);

        assert!(om.cancel_if_pending(client, irps[0]).unwrap());
        assert_eq!(om.irp(irps[0]).unwrap().state, IrpState::CancelRequested);
        assert_eq!(om.irp(irps[1]).unwrap().state, IrpState::Pending);
        assert!(om.cancel_if_pending(client, irps[0]).unwrap());
        assert!(!om.cancel_if_pending(client, IrpId(u64::MAX)).unwrap());
        let other = om.register_client();
        assert_eq!(
            om.cancel_if_pending(other, irps[1]),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(om.irp(irps[1]).unwrap().state, IrpState::Pending);
    }

    #[test]
    fn cancel_if_pending_preserves_a_terminal_completion_that_won() {
        let mut mock = MockDriverBackend::new();
        mock.set_force_pending(true);
        mock.set_pending_completion(NtStatus::SUCCESS, 4);
        let (mut om, client, irp) = pending_read(mock);

        assert_eq!(om.pump(), 1);
        assert_eq!(om.completed_irp(irp).unwrap().status, NtStatus::SUCCESS);
        assert!(!om.cancel_if_pending(client, irp).unwrap());
        assert_eq!(om.completed_irp(irp).unwrap().status, NtStatus::SUCCESS);
        om.acknowledge_completed_irp(irp).unwrap();
    }

    #[test]
    fn abandoned_pending_irp_is_cancelled_and_reclaimed_without_delivery() {
        let mut mock = MockDriverBackend::new();
        mock.set_force_pending(true);
        let (mut om, client, irp) = pending_read(mock);
        om.abandon_irp_delivery(client, irp).unwrap();
        assert_eq!(om.irp(irp).unwrap().state, IrpState::CancelRequested);
        assert_eq!(om.pump(), 1);
        assert!(om.irp(irp).is_none());
        assert!(om.next_completed_irp().is_none());
    }

    #[test]
    fn cancel_other_client_denied() {
        let mut mock = MockDriverBackend::new();
        mock.set_force_pending(true);
        let (mut om, _client, irp) = pending_read(mock);
        let other = om.register_client();
        assert_eq!(om.cancel(other, irp), Err(NtStatus::ACCESS_DENIED));
        assert_eq!(om.pending_irps().len(), 1); // still pending
    }

    #[test]
    fn cancel_racing_completion_is_exactly_once() {
        // Order A: no completion was ready, so the driver's cancellation result wins.
        {
            let mut mock = MockDriverBackend::new();
            mock.set_force_pending(true);
            let (mut om, client, irp) = pending_read(mock);
            om.cancel(client, irp).unwrap();
            assert_eq!(om.pump(), 1);
            assert_eq!(om.next_completed_irp().unwrap().status, NtStatus::CANCELLED);
            om.acknowledge_completed_irp(irp).unwrap();
            assert!(om.irp(irp).is_none());
        }
        // Order B: a completion was already ready when cancel arrived, so it wins.
        {
            let mut mock = MockDriverBackend::new();
            mock.set_force_pending(true);
            mock.set_pending_completion(NtStatus::SUCCESS, 4);
            let (mut om, client, irp) = pending_read(mock);
            om.cancel(client, irp).unwrap();
            assert_eq!(om.pump(), 1);
            assert_eq!(om.next_completed_irp().unwrap().status, NtStatus::SUCCESS);
            om.cancel(client, irp).unwrap();
            om.acknowledge_completed_irp(irp).unwrap();
            assert!(om.irp(irp).is_none());
        }
    }

    #[test]
    fn close_waits_for_completed_irp_acknowledgement() {
        let mut mock = MockDriverBackend::new();
        mock.set_force_pending(true);
        mock.set_pending_completion(NtStatus::SUCCESS, 4);
        let (mut om, client, handle) = open_device_with(mock, AccessMask::GENERIC_READ);
        let (file_id, _) = om
            .reference_open_file(client, handle, AccessMask::GENERIC_READ)
            .unwrap();
        let mut out = [0u8; 8];
        assert_eq!(om.read(client, handle, 0, &mut out), Err(NtStatus::PENDING));
        let irp = om.pending_irps()[0];
        let object = om.file(file_id).unwrap().object_id;
        assert_eq!(om.file(file_id).unwrap().outstanding_irp_refs, 1);
        assert!(om.port().is_object_retained(object));

        om.close(client, handle).unwrap();
        let file = om.file(file_id).unwrap();
        assert_eq!(file.state, FileState::ClosePending);
        assert!(file.close_deferred);
        assert!(!file.close_dispatched);
        assert_eq!(file.outstanding_irp_refs, 1);
        assert_eq!(
            om.read(client, handle, 0, &mut out),
            Err(NtStatus::INVALID_HANDLE)
        );

        assert_eq!(om.pump(), 1);
        assert!(om.file(file_id).is_some());
        assert!(om.port().is_object_retained(object));
        assert_eq!(om.file(file_id).unwrap().outstanding_irp_refs, 1);
        om.acknowledge_completed_irp(irp).unwrap();
        assert!(om.file(file_id).is_none());
        assert!(!om.port().is_object_retained(object));
    }

    #[test]
    fn completion_acknowledgement_can_release_independent_file_refs() {
        let mut mock = MockDriverBackend::new();
        mock.set_force_pending(true);
        let (mut om, client, handle) = open_device_with(mock, AccessMask::GENERIC_READ);
        let (file_id, _) = om
            .reference_open_file(client, handle, AccessMask::GENERIC_READ)
            .unwrap();
        let mut out = [0u8; 1];
        assert_eq!(om.read(client, handle, 0, &mut out), Err(NtStatus::PENDING));
        assert_eq!(om.read(client, handle, 1, &mut out), Err(NtStatus::PENDING));
        let irps = om.pending_irps();
        assert_eq!(irps.len(), 2);
        assert_eq!(om.file(file_id).unwrap().outstanding_irp_refs, 2);
        om.close(client, handle).unwrap();

        om.cancel(client, irps[0]).unwrap();
        om.cancel(client, irps[1]).unwrap();
        assert_eq!(om.pump(), 2);
        let oldest = om.next_completed_irp().unwrap().id;
        let newer = if oldest == irps[0] { irps[1] } else { irps[0] };
        om.acknowledge_completed_irp(newer).unwrap();
        assert_eq!(om.file(file_id).unwrap().outstanding_irp_refs, 1);
        assert_eq!(om.next_completed_irp().unwrap().id, oldest);
        om.acknowledge_completed_irp(oldest).unwrap();
        assert!(om.file(file_id).is_none());
    }

    #[derive(Default)]
    struct RetainedOutputState {
        irp_id: Option<IrpId>,
        output: std::vec::Vec<u8>,
        completion_ready: bool,
        completion_status: NtStatus,
        completion_information: Option<u64>,
        fail_ack: bool,
        acknowledgements: usize,
        defer_completion_until_cancel: bool,
        cancel_failures_remaining: usize,
        cancel_attempts: usize,
    }

    struct RetainedOutputBackend {
        state: std::rc::Rc<std::cell::RefCell<RetainedOutputState>>,
    }

    impl DriverDispatchBackend for RetainedOutputBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            let mut state = self.state.borrow_mut();
            state.irp_id = Some(irp.irp_id);
            state.completion_ready = !state.defer_completion_until_cancel;
            Ok(DispatchOutcome::Pending)
        }

        fn cancel_irp(&mut self, irp_id: IrpId) -> Result<(), NtStatus> {
            let mut state = self.state.borrow_mut();
            if state.irp_id != Some(irp_id) {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            state.cancel_attempts += 1;
            if state.cancel_failures_remaining != 0 {
                state.cancel_failures_remaining -= 1;
                return Err(NtStatus::DEVICE_NOT_READY);
            }
            state.completion_status = NtStatus::CANCELLED;
            state.completion_ready = true;
            Ok(())
        }

        fn poll_completion(&mut self) -> Option<DriverCompletion> {
            let mut state = self.state.borrow_mut();
            if !state.completion_ready {
                return None;
            }
            state.completion_ready = false;
            Some(DriverCompletion {
                irp_id: state.irp_id?,
                status: state.completion_status,
                information: state
                    .completion_information
                    .unwrap_or(state.output.len() as u64),
                file_context: None,
            })
        }

        fn copy_completion_output(
            &mut self,
            irp_id: IrpId,
            offset: u64,
            output: &mut [u8],
        ) -> Result<usize, NtStatus> {
            let state = self.state.borrow();
            let offset = usize::try_from(offset).map_err(|_| NtStatus::INVALID_PARAMETER)?;
            if state.irp_id != Some(irp_id) || offset > state.output.len() {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            let copied = output.len().min(state.output.len() - offset);
            output[..copied].copy_from_slice(&state.output[offset..offset + copied]);
            Ok(copied)
        }

        fn acknowledge_completion(&mut self, irp_id: IrpId) -> Result<(), NtStatus> {
            let mut state = self.state.borrow_mut();
            if state.irp_id != Some(irp_id) {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if state.fail_ack {
                return Err(NtStatus::DEVICE_NOT_READY);
            }
            state.irp_id = None;
            state.output.clear();
            state.acknowledgements += 1;
            Ok(())
        }
    }

    #[test]
    fn retained_output_is_exact_and_ack_failure_is_retryable() {
        let state = std::rc::Rc::new(std::cell::RefCell::new(RetainedOutputState {
            output: b"done".to_vec(),
            completion_status: NtStatus::SUCCESS,
            ..RetainedOutputState::default()
        }));
        let mut om = io();
        let client = om.register_client();
        let driver = om
            .create_driver(
                &path("\\Driver\\RetainedOutput"),
                Box::new(RetainedOutputBackend {
                    state: state.clone(),
                }),
            )
            .unwrap();
        let mut dispatch_buffer = [0u8; 4];
        let result = om
            .build_and_dispatch_external_to_driver(
                client,
                driver,
                None,
                0,
                0,
                major::IRP_MJ_READ,
                IoParameters::Read(ReadWriteParameters {
                    length: 4,
                    key: 0,
                    offset: 0,
                }),
                0,
                4,
                &mut dispatch_buffer,
            )
            .unwrap();
        let irp_id = match result {
            ExternalDispatchResult::Pending { irp_id } => irp_id,
            other => panic!("expected retained pending output, got {other:?}"),
        };
        assert_eq!(om.pump(), 1);
        assert_eq!(om.completed_irp(irp_id).unwrap().information, 4);
        let mut output = [0u8; 4];
        assert_eq!(
            om.copy_completed_irp_output(irp_id, 0, &mut output[..2]),
            Ok(2)
        );
        assert_eq!(
            om.copy_completed_irp_output(irp_id, 2, &mut output[2..]),
            Ok(2)
        );
        assert_eq!(&output, b"done");
        let mut repeated = [0u8; 2];
        assert_eq!(
            om.copy_completed_irp_output(irp_id, 1, &mut repeated),
            Ok(2)
        );
        assert_eq!(&repeated, b"on");
        assert_eq!(
            om.copy_completed_irp_output(irp_id, 5, &mut output),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(om.copy_completed_irp_output(irp_id, 4, &mut output), Ok(0));

        state.borrow_mut().fail_ack = true;
        assert_eq!(
            om.acknowledge_completed_irp(irp_id),
            Err(NtStatus::DEVICE_NOT_READY)
        );
        assert_eq!(om.next_completed_irp().unwrap().id, irp_id);
        assert_eq!(om.copy_completed_irp_output(irp_id, 0, &mut output), Ok(4));

        state.borrow_mut().fail_ack = false;
        assert_eq!(om.acknowledge_completed_irp(irp_id).unwrap().id, irp_id);
        assert_eq!(state.borrow().acknowledgements, 1);
        assert!(om.completed_irp(irp_id).is_none());
        assert_eq!(
            om.copy_completed_irp_output(irp_id, 0, &mut output),
            Err(NtStatus::INVALID_PARAMETER)
        );
    }

    #[test]
    fn retained_output_preserves_required_length_larger_than_transfer_buffer() {
        let state = std::rc::Rc::new(std::cell::RefCell::new(RetainedOutputState {
            output: b"size".to_vec(),
            completion_status: NtStatus(0x8000_0005u32 as i32),
            completion_information: Some(4_748),
            ..RetainedOutputState::default()
        }));
        let mut om = io();
        let client = om.register_client();
        let driver = om
            .create_driver(
                &path("\\Driver\\SizingResponse"),
                Box::new(RetainedOutputBackend {
                    state: state.clone(),
                }),
            )
            .unwrap();
        let mut dispatch_output = [0u8; 4];
        let irp_id = match om
            .build_and_dispatch_external_to_driver(
                client,
                driver,
                None,
                0,
                0,
                major::IRP_MJ_READ,
                IoParameters::Read(ReadWriteParameters {
                    length: 4,
                    key: 0,
                    offset: 0,
                }),
                0,
                4,
                &mut dispatch_output,
            )
            .unwrap()
        {
            ExternalDispatchResult::Pending { irp_id } => irp_id,
            other => panic!("expected pending sizing response, got {other:?}"),
        };

        assert_eq!(om.pump(), 1);
        let completion = om.completed_irp(irp_id).unwrap();
        assert_eq!(completion.status, NtStatus(0x8000_0005u32 as i32));
        assert_eq!(completion.information, 4_748);
        let mut output = [0u8; 4];
        assert_eq!(om.copy_completed_irp_output(irp_id, 0, &mut output), Ok(4));
        assert_eq!(&output, b"size");
        assert_eq!(om.copy_completed_irp_output(irp_id, 4, &mut output), Ok(0));
        assert_eq!(
            om.copy_completed_irp_output(irp_id, 5, &mut output),
            Err(NtStatus::INVALID_PARAMETER)
        );
    }

    #[test]
    fn pending_query_capabilities_copies_payload_independently_of_information() {
        let returned = std::vec![0x7b; nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE];
        let state = std::rc::Rc::new(std::cell::RefCell::new(RetainedOutputState {
            output: returned.clone(),
            completion_status: NtStatus::SUCCESS,
            completion_information: Some(0),
            ..RetainedOutputState::default()
        }));
        let mut io = io();
        let (client, root, _, _) = pnp_test_stack(
            &mut io,
            Box::new(RetainedOutputBackend {
                state: state.clone(),
            }),
        );
        let initialized = [0xa5; nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE];
        let prepared = io
            .prepare_external_pnp_to_device(
                client,
                root,
                0,
                PnpParameters::query_capabilities(),
                &initialized,
            )
            .unwrap();
        let irp_id = prepared.irp_id();
        assert_eq!(
            io.dispatch_prepared_external_pnp(prepared).unwrap(),
            ExternalPnpDispatchResult::Pending { irp_id }
        );
        assert_eq!(io.pump(), 1);
        assert_eq!(io.completed_irp(irp_id).unwrap().information, 0);
        let mut copied = [0u8; nt_pnp_abi::DEVICE_CAPABILITIES_X64_SIZE];
        assert_eq!(
            io.copy_completed_pnp_payload(irp_id, 0, &mut copied[..17]),
            Ok(17)
        );
        assert_eq!(
            io.copy_completed_pnp_payload(irp_id, 17, &mut copied[17..]),
            Ok(47)
        );
        assert_eq!(copied.as_slice(), returned.as_slice());
        io.acknowledge_completed_irp_strict(irp_id).unwrap();
        assert_eq!(state.borrow().acknowledgements, 1);
    }

    #[test]
    fn pending_buffered_ioctl_copies_contract_payload_independently_of_information() {
        let returned = b"AeiH\x80\x00\x00\x00".to_vec();
        let state = std::rc::Rc::new(std::cell::RefCell::new(RetainedOutputState {
            output: returned.clone(),
            completion_status: NtStatus(0x8000_0005u32 as i32),
            completion_information: Some(0),
            ..RetainedOutputState::default()
        }));
        let mut io = io();
        let client = io.register_client();
        let driver = io
            .create_driver(
                &path("\\Driver\\PendingAcpi"),
                Box::new(RetainedOutputBackend {
                    state: state.clone(),
                }),
            )
            .unwrap();
        let device = io.add_device(DeviceRecord::new(
            ObjectId::NULL,
            driver,
            Some(path("\\Device\\PendingAcpiPdo")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        ));
        let code = ioctl::ctl_code(
            0x32,
            8,
            ioctl::METHOD_BUFFERED,
            ioctl::FILE_READ_ACCESS | ioctl::FILE_WRITE_ACCESS,
        );
        let request = b"AeiH\x01\x00\x00\x00\0\0\0\0\0\0\0\0";
        let mut dispatch_output = [0u8; 8];
        let irp_id = match io
            .buffered_device_control_device_payload(
                client,
                device,
                code,
                request,
                &mut dispatch_output,
            )
            .unwrap()
        {
            ExternalDispatchResult::Pending { irp_id } => irp_id,
            other => panic!("expected pending buffered IOCTL, got {other:?}"),
        };
        assert_eq!(
            io.irp(irp_id).unwrap().request_input_fingerprint(),
            Some(request_input_fingerprint(request))
        );
        assert_eq!(io.pump(), 1);
        assert_eq!(
            io.irp(irp_id).unwrap().request_input_fingerprint(),
            Some(request_input_fingerprint(request))
        );
        let completion = io.completed_irp(irp_id).unwrap();
        assert_eq!(completion.information, 0);
        assert_eq!(completion.file_id, None);
        assert_eq!(completion.device_id, device);
        assert_eq!(completion.major, major::IRP_MJ_DEVICE_CONTROL);
        let mut copied = [0u8; 8];
        assert_eq!(
            io.copy_completed_buffered_device_control_payload(irp_id, 0, &mut copied),
            Ok(8)
        );
        assert_eq!(copied.as_slice(), returned.as_slice());
        assert_eq!(io.copy_completed_irp_output(irp_id, 0, &mut copied), Ok(0));
        io.acknowledge_completed_irp_strict(irp_id).unwrap();
        assert_eq!(state.borrow().acknowledgements, 1);
        assert!(io.completed_irp(irp_id).is_none());
    }

    #[test]
    fn rejected_backend_completion_ack_is_retried() {
        let state = std::rc::Rc::new(std::cell::RefCell::new(RetainedOutputState {
            completion_status: NtStatus::PENDING,
            fail_ack: true,
            ..RetainedOutputState::default()
        }));
        let mut om = io();
        let client = om.register_client();
        let driver = om
            .create_driver(
                &path("\\Driver\\RejectedCompletion"),
                Box::new(RetainedOutputBackend {
                    state: state.clone(),
                }),
            )
            .unwrap();
        let mut buffer = [];
        let irp_id = match om
            .build_and_dispatch_external_to_driver(
                client,
                driver,
                None,
                0,
                0,
                major::IRP_MJ_READ,
                IoParameters::Read(ReadWriteParameters {
                    length: 0,
                    key: 0,
                    offset: 0,
                }),
                0,
                0,
                &mut buffer,
            )
            .unwrap()
        {
            ExternalDispatchResult::Pending { irp_id } => irp_id,
            other => panic!("expected pending request, got {other:?}"),
        };

        assert_eq!(om.pump(), 0);
        assert_eq!(state.borrow().irp_id, Some(irp_id));
        state.borrow_mut().fail_ack = false;
        assert_eq!(om.pump(), 1);
        assert_eq!(state.borrow().acknowledgements, 1);
        assert_eq!(state.borrow().irp_id, None);
    }

    #[test]
    fn failed_cancel_dispatch_is_retried_until_terminal_completion() {
        let state = std::rc::Rc::new(std::cell::RefCell::new(RetainedOutputState {
            defer_completion_until_cancel: true,
            cancel_failures_remaining: 1,
            ..RetainedOutputState::default()
        }));
        let mut om = io();
        let client = om.register_client();
        let driver = om
            .create_driver(
                &path("\\Driver\\CancelRetry"),
                Box::new(RetainedOutputBackend {
                    state: state.clone(),
                }),
            )
            .unwrap();
        let mut buffer = [];
        let irp_id = match om
            .build_and_dispatch_external_to_driver(
                client,
                driver,
                None,
                0,
                0,
                major::IRP_MJ_READ,
                IoParameters::Read(ReadWriteParameters {
                    length: 0,
                    key: 0,
                    offset: 0,
                }),
                0,
                0,
                &mut buffer,
            )
            .unwrap()
        {
            ExternalDispatchResult::Pending { irp_id } => irp_id,
            other => panic!("expected pending request, got {other:?}"),
        };

        om.cancel(client, irp_id).unwrap();
        assert_eq!(state.borrow().cancel_attempts, 1);
        assert_eq!(om.pump(), 2, "retry dispatch plus terminal publication");
        assert_eq!(state.borrow().cancel_attempts, 2);
        assert_eq!(
            om.completed_irp(irp_id).unwrap().status,
            NtStatus::CANCELLED
        );
        om.acknowledge_completed_irp(irp_id).unwrap();
    }

    #[derive(Default)]
    struct LifecycleDispatchState {
        majors: std::vec::Vec<u8>,
        reject_first_close: bool,
        close_attempts: usize,
        accepted_closes: usize,
        pending_lifecycle: bool,
        completion_ready: bool,
        pending_irps: std::collections::VecDeque<IrpId>,
        published_irp: Option<IrpId>,
        fail_acknowledgements: usize,
        acknowledgements: usize,
        cancel_attempts: usize,
    }

    struct LifecycleDispatchBackend {
        state: std::rc::Rc<std::cell::RefCell<LifecycleDispatchState>>,
    }

    impl DriverDispatchBackend for LifecycleDispatchBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            let mut state = self.state.borrow_mut();
            state.majors.push(irp.major);
            if irp.major == major::IRP_MJ_CLOSE {
                state.close_attempts += 1;
                if state.reject_first_close && state.close_attempts == 1 {
                    return Err(NtStatus::DEVICE_NOT_READY);
                }
                state.accepted_closes += 1;
            }
            if state.pending_lifecycle
                && matches!(irp.major, major::IRP_MJ_CLEANUP | major::IRP_MJ_CLOSE)
            {
                state.pending_irps.push_back(irp.irp_id);
                return Ok(DispatchOutcome::Pending);
            }
            Ok(DispatchOutcome::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
            })
        }

        fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
            self.state.borrow_mut().cancel_attempts += 1;
            Err(NtStatus::NOT_SUPPORTED)
        }

        fn poll_completion(&mut self) -> Option<DriverCompletion> {
            let mut state = self.state.borrow_mut();
            if !state.completion_ready || state.published_irp.is_some() {
                return None;
            }
            let irp_id = state.pending_irps.pop_front()?;
            state.completion_ready = false;
            state.published_irp = Some(irp_id);
            Some(DriverCompletion {
                irp_id,
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
            })
        }

        fn acknowledge_completion(&mut self, irp_id: IrpId) -> Result<(), NtStatus> {
            let mut state = self.state.borrow_mut();
            if state.published_irp != Some(irp_id) {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            if state.fail_acknowledgements != 0 {
                state.fail_acknowledgements -= 1;
                return Err(NtStatus::DEVICE_NOT_READY);
            }
            state.published_irp = None;
            state.acknowledgements += 1;
            Ok(())
        }
    }

    fn lifecycle_device(
        state: std::rc::Rc<std::cell::RefCell<LifecycleDispatchState>>,
    ) -> (IoManager<MockObjectPort>, ClientId, HandleValue, FileId) {
        let mut om = io();
        let client = om.register_client();
        let driver = om
            .create_driver(
                &path("\\Driver\\Lifecycle"),
                Box::new(LifecycleDispatchBackend { state }),
            )
            .unwrap();
        om.create_device(
            driver,
            Some(&path("\\Device\\Lifecycle")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        let handle = om
            .open(
                client,
                &path("\\Device\\Lifecycle"),
                AccessMask::GENERIC_READ,
                ShareAccess::empty(),
                CreateOptions::empty(),
                0,
            )
            .unwrap();
        let file_id = om
            .reference_open_file(client, handle, AccessMask::GENERIC_READ)
            .unwrap()
            .0;
        (om, client, handle, file_id)
    }

    #[test]
    fn rejected_close_dispatch_retries_before_releasing_file() {
        let state = std::rc::Rc::new(std::cell::RefCell::new(LifecycleDispatchState {
            reject_first_close: true,
            ..LifecycleDispatchState::default()
        }));
        let (mut om, client, handle, file_id) = lifecycle_device(state.clone());
        om.close(client, handle).unwrap();
        let file = om.file(file_id).expect("rejected close retains file");
        assert_eq!(file.state, FileState::ClosePending);
        assert!(!file.close_dispatched);
        assert_eq!(state.borrow().accepted_closes, 0);

        assert_eq!(om.pump(), 1);
        assert!(om.file(file_id).is_none());
        let state = state.borrow();
        assert_eq!(state.close_attempts, 2);
        assert_eq!(state.accepted_closes, 1);
    }

    #[test]
    fn pending_external_lifecycle_completes_without_cancellation() {
        let state = std::rc::Rc::new(std::cell::RefCell::new(LifecycleDispatchState {
            pending_lifecycle: true,
            ..LifecycleDispatchState::default()
        }));
        let (mut om, client, _handle, file_id) = lifecycle_device(state.clone());

        om.release_external_file(client, file_id).unwrap();
        assert_eq!(om.file(file_id).unwrap().state, FileState::CleanupPending);
        assert_eq!(om.pending_irps().len(), 1);
        assert_eq!(state.borrow().cancel_attempts, 0);

        state.borrow_mut().completion_ready = true;
        assert_eq!(om.pump(), 1);
        assert_eq!(om.file(file_id).unwrap().state, FileState::ClosePending);
        assert_eq!(om.pending_irps().len(), 1);
        assert!(om.next_completed_irp().is_none());
        assert_eq!(state.borrow().acknowledgements, 1);
        assert_eq!(state.borrow().cancel_attempts, 0);

        state.borrow_mut().completion_ready = true;
        assert_eq!(om.pump(), 1);
        assert!(om.file(file_id).is_none());
        assert_eq!(om.irp_count(), 0);
        assert!(om.next_completed_irp().is_none());
        let state = state.borrow();
        assert_eq!(state.acknowledgements, 2);
        assert_eq!(state.cancel_attempts, 0);
        assert_eq!(
            state.majors,
            std::vec![
                major::IRP_MJ_CREATE,
                major::IRP_MJ_CLEANUP,
                major::IRP_MJ_CLOSE
            ]
        );
    }

    #[test]
    fn pending_lifecycle_ack_failure_preserves_exact_owner_for_retry() {
        let state = std::rc::Rc::new(std::cell::RefCell::new(LifecycleDispatchState {
            pending_lifecycle: true,
            fail_acknowledgements: 1,
            ..LifecycleDispatchState::default()
        }));
        let (mut om, client, _handle, file_id) = lifecycle_device(state.clone());

        om.release_external_file(client, file_id).unwrap();
        let cleanup_irp = om.pending_irps()[0];
        state.borrow_mut().completion_ready = true;
        assert_eq!(om.pump(), 1);
        assert_eq!(
            om.completed_irp(cleanup_irp).unwrap().major,
            major::IRP_MJ_CLEANUP
        );
        assert_eq!(om.file(file_id).unwrap().state, FileState::CleanupPending);
        assert_eq!(state.borrow().acknowledgements, 0);
        assert_eq!(state.borrow().cancel_attempts, 0);

        assert_eq!(om.pump(), 0);
        assert!(om.irp(cleanup_irp).is_none());
        assert_eq!(om.file(file_id).unwrap().state, FileState::ClosePending);
        assert_eq!(state.borrow().acknowledgements, 1);
        assert_eq!(state.borrow().cancel_attempts, 0);

        state.borrow_mut().completion_ready = true;
        assert_eq!(om.pump(), 1);
        assert!(om.file(file_id).is_none());
        assert_eq!(state.borrow().acknowledgements, 2);
        assert_eq!(state.borrow().cancel_attempts, 0);
    }

    #[test]
    fn disconnect_dispatches_cleanup_then_close_before_retiring_client() {
        let state = std::rc::Rc::new(std::cell::RefCell::new(LifecycleDispatchState::default()));
        let (mut om, client, _handle, file_id) = lifecycle_device(state.clone());
        om.disconnect_client(client).unwrap();
        assert!(om.file(file_id).is_none());
        assert_eq!(
            state.borrow().majors,
            std::vec![
                major::IRP_MJ_CREATE,
                major::IRP_MJ_CLEANUP,
                major::IRP_MJ_CLOSE
            ]
        );
    }

    #[test]
    fn close_dispatches_cleanup_without_a_separate_public_cleanup_call() {
        let state = std::rc::Rc::new(std::cell::RefCell::new(LifecycleDispatchState::default()));
        let (mut om, client, handle, file_id) = lifecycle_device(state.clone());
        om.close(client, handle).unwrap();
        assert!(om.file(file_id).is_none());
        assert_eq!(
            state.borrow().majors,
            std::vec![
                major::IRP_MJ_CREATE,
                major::IRP_MJ_CLEANUP,
                major::IRP_MJ_CLOSE
            ]
        );
    }

    #[test]
    fn cleanup_close_lifecycle() {
        let (mut om, client, handle) = open_device_with(
            MockDriverBackend::new(),
            AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE,
        );
        let mut out = [0u8; 8];
        assert!(om.read(client, handle, 0, &mut out).is_ok());

        // Cleanup: the file is no longer usable for reads.
        om.cleanup(client, handle).unwrap();
        assert_eq!(
            om.read(client, handle, 0, &mut out),
            Err(NtStatus::FILE_CLOSED)
        );

        // Close: the record is dropped + the handle is invalidated.
        assert_eq!(om.file_count(), 1);
        om.close(client, handle).unwrap();
        assert_eq!(om.file_count(), 0);
        assert_eq!(
            om.read(client, handle, 0, &mut out),
            Err(NtStatus::INVALID_HANDLE)
        );
    }

    // --- Driver-peer backend (Milestone 8) ---------------------------------

    fn peer_device(
        control: &MockPeerControl,
        access: AccessMask,
    ) -> (
        IoManager<MockObjectPort>,
        ClientId,
        HandleValue,
        HostedDomainIdentity,
    ) {
        let mut om = io();
        let client = om.register_client();
        let (backend, identity) = peer_backend(&mut om, control);
        let driver = om
            .create_driver_peer(&path("\\Driver\\Peer"), Box::new(backend))
            .unwrap();
        om.create_device(
            driver,
            Some(&path("\\Device\\Peer0")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        let handle = om
            .open(
                client,
                &path("\\Device\\Peer0"),
                access,
                ShareAccess::empty(),
                CreateOptions::empty(),
                0,
            )
            .unwrap();
        (om, client, handle, identity)
    }

    #[test]
    fn peer_dispatch_route_is_complete_and_rejects_invalid_identities() {
        let control = MockPeerControl::new();
        assert!(matches!(
            DriverPeerBackend::new(
                control.transport(),
                HostedDomainIdentity {
                    domain_id: HostedDomainId::NULL,
                    cookie: 1,
                },
                None,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        ));
        assert!(matches!(
            DriverPeerBackend::new(
                control.transport(),
                HostedDomainIdentity {
                    domain_id: HostedDomainId::new(1, 1),
                    cookie: 1,
                },
                Some(HostedProviderIdentity {
                    domain_id: HostedDomainId::new(1, 2),
                    cookie: 0,
                }),
            ),
            Err(NtStatus::INVALID_PARAMETER)
        ));

        let mut om = io();
        let client = om.register_client();
        let target = om.register_hosted_domain();
        let provider = om.register_hosted_domain();
        om.set_hosted_domain_provider(target, provider).unwrap();
        let provider = om.hosted_provider_identity(target).unwrap();
        let backend = DriverPeerBackend::new(control.transport(), target, Some(provider)).unwrap();
        let driver = om
            .create_driver_peer(&path("\\Driver\\PeerRoute"), Box::new(backend))
            .unwrap();
        om.create_device(
            driver,
            Some(&path("\\Device\\PeerRoute")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        open_read(&mut om, client, "\\Device\\PeerRoute").unwrap();

        let request = control.last_request().unwrap();
        assert_eq!(request.target_domain_id, target.domain_id.raw());
        assert_eq!(request.target_domain_cookie, target.cookie);
        assert_eq!(request.provider_domain_id, provider.domain_id.raw());
        assert_eq!(request.provider_cookie, provider.cookie);
        // A driver is told the file's own rights, never a generic one.
        assert_eq!(request.create_desired_access, 0x0012_0089);
        assert_eq!(request.create_share_access, ShareAccess::READ.bits());
        assert_eq!(request.create_disposition, 0);
        assert_eq!(request.create_options, 0);
        assert_eq!(request.create_file_attributes, 0);
        assert_eq!(request.create_ea_length, 0);
        assert!(request.has_well_formed_domain_route());
    }

    #[test]
    fn peer_sync_read_write_ioctl() {
        let ctrl = MockPeerControl::new();
        let (mut om, client, handle, identity) =
            peer_device(&ctrl, AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE);

        // write -> read loopback through the peer protocol
        assert_eq!(om.write(client, handle, 0, b"peer!").unwrap(), 5);
        assert_eq!(ctrl.written(), b"peer!".to_vec());
        let mut out = [0u8; 8];
        let n = om.read(client, handle, 0, &mut out).unwrap();
        assert_eq!(&out[..n as usize], b"peer!");

        // echoing IOCTL (equal input/output lengths)
        let code = any_ioctl(0x800, ioctl::METHOD_BUFFERED);
        let mut io_out = [0u8; 4];
        let n = om
            .device_control(client, handle, code, b"ping", &mut io_out)
            .unwrap();
        assert_eq!(&io_out[..n as usize], b"ping");
        assert_eq!(om.irp_count(), 0);
        let request = ctrl.last_request().unwrap();
        assert_eq!(request.target_domain_id, identity.domain_id.raw());
        assert_eq!(request.target_domain_cookie, identity.cookie);
        assert_eq!(
            (request.provider_domain_id, request.provider_cookie),
            (0, 0)
        );
        assert!(request.has_well_formed_domain_route());
    }

    #[test]
    fn peer_set_information_wire_carries_canonical_target_and_control_union() {
        let control = MockPeerControl::new();
        let (mut om, client, handle, _) = peer_device(
            &control,
            AccessMask::GENERIC_READ
                | AccessMask::DELETE
                | AccessMask::from_bits_retain(0x0000_0002),
        );
        let (source, device, _) = om
            .reference_open_file_details(client, handle, AccessMask::GENERIC_READ)
            .unwrap();
        let target_access = AccessMask::from_bits_retain(0x0000_0002) | AccessMask::SYNCHRONIZE;
        let target = om
            .allocate_external_file(
                client,
                device,
                target_access,
                ShareAccess::READ | ShareAccess::WRITE,
                CreateOptions::OPEN_FOR_BACKUP_INTENT,
                nt_types::UnicodeString::from_str("target\\leaf"),
            )
            .unwrap();
        let mut target_name: Vec<u8> = "target\\leaf"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            om.build_and_dispatch_external_to_device_with_stack_flags(
                client,
                device,
                Some(target),
                0,
                17,
                major::IRP_MJ_CREATE,
                IoParameters::Create(CreateParameters {
                    opened_case_sensitive: false,
                    desired_access: target_access,
                    share_access: ShareAccess::READ | ShareAccess::WRITE,
                    create_options: CreateOptions::OPEN_FOR_BACKUP_INTENT,
                    create_disposition: 1,
                    file_attributes: 0,
                    ea_length: 0,
                    security_length: 0,
                    client_qos: 0,
                    related_file: None,
                    endpoint: Default::default(),
                }),
                StackFlags::OPEN_TARGET_DIRECTORY,
                target_name.len() as u32,
                0,
                &mut target_name,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                completion_driver_id: om.device(device).unwrap().driver_id,
                completion_device_id: device,
            })
        );
        assert!(om.file(target).unwrap().state.is_open());
        let create_request = control.last_request().unwrap();
        assert_eq!(create_request.major, major::IRP_MJ_CREATE);
        assert_eq!(
            create_request.flags as u8,
            StackFlags::OPEN_TARGET_DIRECTORY.bits()
        );
        assert_eq!(StackFlags::OPEN_TARGET_DIRECTORY.bits(), 0x04);
        assert_eq!(StackFlags::CASE_SENSITIVE.bits(), 0x80);
        let mut rename = [0u8; 24];

        assert_eq!(
            om.build_and_dispatch_external_to_device(
                client,
                device,
                Some(source),
                0,
                17,
                major::IRP_MJ_SET_INFORMATION,
                IoParameters::SetInformation(SetInformationParameters {
                    info_class: 10,
                    length: rename.len() as u32,
                    target_file: Some(target),
                    control: SetInformationControl::ReplaceIfExists(true),
                }),
                rename.len() as u32,
                0,
                &mut rename,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                completion_driver_id: om.device(device).unwrap().driver_id,
                completion_device_id: device,
            })
        );
        let request = control.last_request().unwrap();
        assert_eq!(request.major, major::IRP_MJ_SET_INFORMATION);
        assert_eq!(request.ioctl_code, 10);
        assert_eq!(request.input_len, rename.len() as u32);
        assert_eq!(request.output_len, 0);
        assert_eq!(request.target_file_id, target.raw());
        assert_eq!(request.set_information_control, 1);
        assert_eq!(om.file(source).unwrap().outstanding_irp_refs, 0);
        assert_eq!(om.file(target).unwrap().outstanding_irp_refs, 0);

        let mut move_cluster = [0u8; 24];
        assert_eq!(
            om.build_and_dispatch_external_to_device(
                client,
                device,
                Some(source),
                0,
                18,
                major::IRP_MJ_SET_INFORMATION,
                IoParameters::SetInformation(SetInformationParameters {
                    info_class: 31,
                    length: move_cluster.len() as u32,
                    target_file: Some(target),
                    control: SetInformationControl::ClusterCount(0x1234),
                }),
                move_cluster.len() as u32,
                0,
                &mut move_cluster,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                completion_driver_id: om.device(device).unwrap().driver_id,
                completion_device_id: device,
            })
        );
        let request = control.last_request().unwrap();
        assert_eq!(request.ioctl_code, 31);
        assert_eq!(request.target_file_id, target.raw());
        assert_eq!(request.set_information_control, 0x1234);
    }

    #[test]
    fn peer_quota_wire_preserves_auxiliary_extents_and_stack_flags() {
        let control = MockPeerControl::new();
        let mut om = io();
        let client = om.register_client();
        let (backend, _) = peer_backend(&mut om, &control);
        let mut dispatch = MajorFunctionTable::new();
        for major in [
            major::IRP_MJ_CREATE,
            major::IRP_MJ_CLEANUP,
            major::IRP_MJ_CLOSE,
            major::IRP_MJ_QUERY_QUOTA,
            major::IRP_MJ_SET_QUOTA,
        ] {
            dispatch.set(major, DispatchTarget::DriverPeer(DriverPeerId(0)));
        }
        let driver = om
            .create_driver_peer_with_major_table(
                &path("\\Driver\\QuotaPeer"),
                Box::new(backend),
                dispatch,
            )
            .unwrap();
        om.create_device(
            driver,
            Some(&path("\\Device\\QuotaPeer")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        let handle = om
            .open(
                client,
                &path("\\Device\\QuotaPeer"),
                AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE,
                ShareAccess::empty(),
                CreateOptions::empty(),
                0,
            )
            .unwrap();
        let (file, device, _) = om
            .reference_open_file_details(client, handle, AccessMask::GENERIC_READ)
            .unwrap();
        let parameters = QueryQuotaParameters {
            length: 64,
            sid_list_length: 20,
            start_sid_length: 12,
        };
        let flags = StackFlags::RESTART_SCAN
            | StackFlags::RETURN_SINGLE_ENTRY
            | StackFlags::INDEX_SPECIFIED;
        let mut query_buffer = [0u8; 96];
        assert_eq!(
            om.build_and_dispatch_external_to_device_with_stack_flags(
                client,
                device,
                Some(file),
                0,
                19,
                major::IRP_MJ_QUERY_QUOTA,
                IoParameters::QueryQuota(parameters),
                flags,
                32,
                64,
                &mut query_buffer,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                completion_driver_id: driver,
                completion_device_id: device,
            })
        );
        let request = control.last_request().unwrap();
        assert_eq!(request.major, major::IRP_MJ_QUERY_QUOTA);
        assert_eq!(request.flags as u8, 0x07);
        assert_eq!(request.input_len, 32);
        assert_eq!(request.output_len, 64);
        assert_eq!(request.buffer_len, 96);
        assert_eq!(request.quota_sid_list_length, 20);
        assert_eq!(request.quota_start_sid_length, 12);

        let mut set_buffer = [0u8; 48];
        assert_eq!(
            om.build_and_dispatch_external_to_device(
                client,
                device,
                Some(file),
                0,
                20,
                major::IRP_MJ_SET_QUOTA,
                IoParameters::SetQuota(SetQuotaParameters { length: 48 }),
                48,
                0,
                &mut set_buffer,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                completion_driver_id: driver,
                completion_device_id: device,
            })
        );
        let request = control.last_request().unwrap();
        assert_eq!(request.major, major::IRP_MJ_SET_QUOTA);
        assert_eq!(request.flags, 0);
        assert_eq!(request.input_len, 48);
        assert_eq!(request.output_len, 0);
        assert_eq!(request.quota_sid_list_length, 0);
        assert_eq!(request.quota_start_sid_length, 0);
    }

    #[test]
    fn peer_volume_information_wire_preserves_class_and_direction() {
        let control = MockPeerControl::new();
        let mut om = io();
        let client = om.register_client();
        let (backend, _) = peer_backend(&mut om, &control);
        let mut dispatch = MajorFunctionTable::new();
        for major in [
            major::IRP_MJ_CREATE,
            major::IRP_MJ_CLEANUP,
            major::IRP_MJ_CLOSE,
            major::IRP_MJ_QUERY_VOLUME_INFORMATION,
            major::IRP_MJ_SET_VOLUME_INFORMATION,
        ] {
            dispatch.set(major, DispatchTarget::DriverPeer(DriverPeerId(0)));
        }
        let driver = om
            .create_driver_peer_with_major_table(
                &path("\\Driver\\VolumePeer"),
                Box::new(backend),
                dispatch,
            )
            .unwrap();
        om.create_device(
            driver,
            Some(&path("\\Device\\VolumePeer")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        let handle = om
            .open(
                client,
                &path("\\Device\\VolumePeer"),
                AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE,
                ShareAccess::empty(),
                CreateOptions::empty(),
                0,
            )
            .unwrap();
        let (file, device, _) = om
            .reference_open_file_details(client, handle, AccessMask::GENERIC_READ)
            .unwrap();

        let mut query_buffer = [0u8; 16];
        assert_eq!(
            om.build_and_dispatch_external_to_device(
                client,
                device,
                Some(file),
                0,
                21,
                major::IRP_MJ_QUERY_VOLUME_INFORMATION,
                IoParameters::QueryVolumeInformation(QueryVolumeInformationParameters {
                    information_class: 5,
                    length: query_buffer.len() as u32,
                }),
                0,
                query_buffer.len() as u32,
                &mut query_buffer,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                completion_driver_id: driver,
                completion_device_id: device,
            })
        );
        let request = control.last_request().unwrap();
        assert_eq!(request.major, major::IRP_MJ_QUERY_VOLUME_INFORMATION);
        assert_eq!(request.ioctl_code, 5);
        assert_eq!(request.input_len, 0);
        assert_eq!(request.output_len, 16);
        assert_eq!(request.buffer_len, 16);

        let mut set_buffer = [0u8; 8];
        assert_eq!(
            om.build_and_dispatch_external_to_device(
                client,
                device,
                Some(file),
                0,
                22,
                major::IRP_MJ_SET_VOLUME_INFORMATION,
                IoParameters::SetVolumeInformation(SetVolumeInformationParameters {
                    information_class: 2,
                    length: set_buffer.len() as u32,
                }),
                set_buffer.len() as u32,
                0,
                &mut set_buffer,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                completion_driver_id: driver,
                completion_device_id: device,
            })
        );
        let request = control.last_request().unwrap();
        assert_eq!(request.major, major::IRP_MJ_SET_VOLUME_INFORMATION);
        assert_eq!(request.ioctl_code, 2);
        assert_eq!(request.input_len, 8);
        assert_eq!(request.output_len, 0);
        assert_eq!(request.buffer_len, 8);
    }

    #[test]
    fn peer_lock_control_wire_preserves_range_key_minor_and_flags() {
        let control = MockPeerControl::new();
        let mut om = io();
        let client = om.register_client();
        let (backend, _) = peer_backend(&mut om, &control);
        let mut dispatch = MajorFunctionTable::new();
        for major in [
            major::IRP_MJ_CREATE,
            major::IRP_MJ_CLEANUP,
            major::IRP_MJ_CLOSE,
            major::IRP_MJ_LOCK_CONTROL,
        ] {
            dispatch.set(major, DispatchTarget::DriverPeer(DriverPeerId(0)));
        }
        let driver = om
            .create_driver_peer_with_major_table(
                &path("\\Driver\\LockPeer"),
                Box::new(backend),
                dispatch,
            )
            .unwrap();
        let device = om
            .create_device(
                driver,
                Some(&path("\\Device\\LockPeer")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let handle = om
            .open(
                client,
                &path("\\Device\\LockPeer"),
                AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE,
                ShareAccess::empty(),
                CreateOptions::empty(),
                0,
            )
            .unwrap();
        let (file, _, _) = om
            .reference_open_file_details(client, handle, AccessMask::GENERIC_READ)
            .unwrap();
        let mut empty = [];
        assert_eq!(
            om.build_and_dispatch_external_to_device_with_stack_flags(
                client,
                device,
                Some(file),
                0,
                31,
                major::IRP_MJ_LOCK_CONTROL,
                IoParameters::LockControl(LockControlParameters {
                    minor: IRP_MN_LOCK,
                    byte_offset: 0x1234_5678_9abc_def0,
                    length: 0x1000_0000_0000_0001,
                    key: 0x7654_3210,
                }),
                StackFlags::from_bits_retain(SL_FAIL_IMMEDIATELY | SL_EXCLUSIVE_LOCK),
                0,
                0,
                &mut empty,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                completion_driver_id: driver,
                completion_device_id: device,
            })
        );
        let request = control.last_request().unwrap();
        assert_eq!(request.major, major::IRP_MJ_LOCK_CONTROL);
        assert_eq!(request.minor, IRP_MN_LOCK);
        assert_eq!(request.flags, 0x03);
        assert_eq!(request.lock_byte_offset, 0x1234_5678_9abc_def0);
        assert_eq!(request.lock_length, 0x1000_0000_0000_0001);
        assert_eq!(request.lock_key, 0x7654_3210);
        assert_eq!(
            (request.input_len, request.output_len, request.buffer_len),
            (0, 0, 0)
        );
    }

    #[test]
    fn peer_directory_notify_wire_preserves_filter_minor_and_watch_tree() {
        let control = MockPeerControl::new();
        let mut om = io();
        let client = om.register_client();
        let (backend, _) = peer_backend(&mut om, &control);
        let mut dispatch = MajorFunctionTable::new();
        for major in [
            major::IRP_MJ_CREATE,
            major::IRP_MJ_CLEANUP,
            major::IRP_MJ_CLOSE,
            major::IRP_MJ_DIRECTORY_CONTROL,
        ] {
            dispatch.set(major, DispatchTarget::DriverPeer(DriverPeerId(0)));
        }
        let driver = om
            .create_driver_peer_with_major_table(
                &path("\\Driver\\NotifyPeer"),
                Box::new(backend),
                dispatch,
            )
            .unwrap();
        let device = om
            .create_device(
                driver,
                Some(&path("\\Device\\NotifyPeer")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let handle = om
            .open(
                client,
                &path("\\Device\\NotifyPeer"),
                AccessMask::GENERIC_READ,
                ShareAccess::empty(),
                CreateOptions::empty(),
                0,
            )
            .unwrap();
        let (file, _, _) = om
            .reference_open_file_details(client, handle, AccessMask::GENERIC_READ)
            .unwrap();
        let mut output = [0u8; 96];
        assert!(matches!(
            om.build_and_dispatch_external_to_device_with_stack_flags(
                client,
                device,
                Some(file),
                0,
                41,
                major::IRP_MJ_DIRECTORY_CONTROL,
                IoParameters::NotifyDirectory(DirectoryNotifyParameters {
                    length: output.len() as u32,
                    completion_filter: 0x53,
                }),
                StackFlags::WATCH_TREE,
                0,
                output.len() as u32,
                &mut output,
            ),
            Ok(ExternalDispatchResult::Completed { .. })
        ));
        let request = control.last_request().unwrap();
        assert_eq!(request.major, major::IRP_MJ_DIRECTORY_CONTROL);
        assert_eq!(request.minor, IRP_MN_NOTIFY_CHANGE_DIRECTORY);
        assert_eq!(request.flags as u8, SL_WATCH_TREE);
        assert_eq!(request.ioctl_code, 0x53);
        assert_eq!((request.input_len, request.output_len), (0, 96));
    }

    #[test]
    fn query_directory_retains_minor_flags_pattern_and_index() {
        let mut om = io();
        let client = om.register_client();
        let driver = a_driver(&mut om);
        let device = a_device(&mut om, driver);
        let query = DirectoryQueryParameters {
            length: 128,
            information_class: nt_fs::FILE_BOTH_DIRECTORY_INFORMATION,
            file_index: 7,
            pattern: Some(nt_types::UnicodeString::from_str("*.dll")),
        };
        let record = om
            .build_irp_record(
                client,
                driver,
                device,
                Some(FileId(42)),
                major::IRP_MJ_DIRECTORY_CONTROL,
                IoParameters::QueryDirectory(query.clone()),
            )
            .unwrap();
        assert_eq!(record.origin_minor, IRP_MN_QUERY_DIRECTORY);
        let mut projection = IrpProjection::from_record(&record).unwrap();
        projection.flags = StackFlags::RESTART_SCAN | StackFlags::RETURN_SINGLE_ENTRY;
        assert_eq!(projection.minor, IRP_MN_QUERY_DIRECTORY);
        assert_eq!(projection.parameters, IoParameters::QueryDirectory(query.clone()));
        assert_eq!(projection.parameters.buffered_lengths(128), (0, 128));
        assert_eq!(
            crate::external_dispatch::validate_external_parameter_layout(
                projection.major,
                &projection.parameters,
                projection.flags,
                0,
                128,
                128,
            ),
            Ok(())
        );
        for (flags, input, output, capacity) in [
            (StackFlags::empty(), 2, 128, 128),
            (StackFlags::empty(), 0, 127, 128),
            (StackFlags::empty(), 0, 128, 127),
        ] {
            assert_eq!(
                crate::external_dispatch::validate_external_parameter_layout(
                    projection.major,
                    &projection.parameters,
                    flags,
                    input,
                    output,
                    capacity,
                ),
                Err(NtStatus::INVALID_PARAMETER)
            );
        }
        assert_eq!(
            crate::external_dispatch::validate_external_parameter_layout(
                projection.major,
                &projection.parameters,
                StackFlags::CASE_SENSITIVE,
                0,
                128,
                128,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            crate::external_dispatch::validate_external_parameter_layout(
                major::IRP_MJ_READ,
                &projection.parameters,
                StackFlags::empty(),
                0,
                128,
                128,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
    }

    #[test]
    fn peer_read_write_wire_preserves_offset_and_key() {
        let control = MockPeerControl::new();
        let (mut om, client, handle, _) = peer_device(
            &control,
            AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE,
        );
        let (file, device, _) = om
            .reference_open_file_details(client, handle, AccessMask::GENERIC_READ)
            .unwrap();
        let mut buffer = [0x5au8; 16];
        assert!(matches!(
            om.build_and_dispatch_external_to_device(
                client,
                device,
                Some(file),
                0,
                31,
                major::IRP_MJ_WRITE,
                IoParameters::Write(ReadWriteParameters {
                    length: 16,
                    key: 0x7654_3210,
                    offset: 0x1234_5678_9abc_def0,
                }),
                16,
                0,
                &mut buffer,
            ),
            Ok(ExternalDispatchResult::Completed { .. })
        ));
        let request = control.last_request().unwrap();
        assert_eq!(request.major, major::IRP_MJ_WRITE);
        assert_eq!(request.read_write_byte_offset, 0x1234_5678_9abc_def0);
        assert_eq!(request.read_write_key, 0x7654_3210);
        assert_eq!((request.input_len, request.output_len), (16, 0));
    }

    #[test]
    fn peer_ea_wire_preserves_name_list_index_and_stack_flags() {
        let control = MockPeerControl::new();
        let mut om = io();
        let client = om.register_client();
        let (backend, _) = peer_backend(&mut om, &control);
        let mut dispatch = MajorFunctionTable::new();
        for major in [
            major::IRP_MJ_CREATE,
            major::IRP_MJ_CLEANUP,
            major::IRP_MJ_CLOSE,
            major::IRP_MJ_QUERY_EA,
            major::IRP_MJ_SET_EA,
        ] {
            dispatch.set(major, DispatchTarget::DriverPeer(DriverPeerId(0)));
        }
        let driver = om
            .create_driver_peer_with_major_table(
                &path("\\Driver\\EaPeer"),
                Box::new(backend),
                dispatch,
            )
            .unwrap();
        om.create_device(
            driver,
            Some(&path("\\Device\\EaPeer")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        let handle = om
            .open(
                client,
                &path("\\Device\\EaPeer"),
                AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE,
                ShareAccess::empty(),
                CreateOptions::empty(),
                0,
            )
            .unwrap();
        let (file, device, _) = om
            .reference_open_file_details(client, handle, AccessMask::GENERIC_READ)
            .unwrap();
        let flags = StackFlags::RESTART_SCAN
            | StackFlags::RETURN_SINGLE_ENTRY
            | StackFlags::INDEX_SPECIFIED;
        let mut query_buffer = [0u8; 80];
        assert_eq!(
            om.build_and_dispatch_external_to_device_with_stack_flags(
                client,
                device,
                Some(file),
                0,
                21,
                major::IRP_MJ_QUERY_EA,
                IoParameters::QueryEa(QueryEaParameters {
                    length: 64,
                    ea_list_length: 16,
                    ea_index: 7,
                }),
                flags,
                16,
                64,
                &mut query_buffer,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                completion_driver_id: driver,
                completion_device_id: device,
            })
        );
        let request = control.last_request().unwrap();
        assert_eq!(request.major, major::IRP_MJ_QUERY_EA);
        assert_eq!(request.flags as u8, 0x07);
        assert_eq!(request.input_len, 16);
        assert_eq!(request.output_len, 64);
        assert_eq!(request.buffer_len, 80);
        assert_eq!(request.ea_list_length, 16);
        assert_eq!(request.ea_index, 7);

        let mut set_buffer = [0u8; 24];
        assert_eq!(
            om.build_and_dispatch_external_to_device(
                client,
                device,
                Some(file),
                0,
                22,
                major::IRP_MJ_SET_EA,
                IoParameters::SetEa(SetEaParameters { length: 24 }),
                24,
                0,
                &mut set_buffer,
            ),
            Ok(ExternalDispatchResult::Completed {
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                completion_driver_id: driver,
                completion_device_id: device,
            })
        );
        let request = control.last_request().unwrap();
        assert_eq!(request.major, major::IRP_MJ_SET_EA);
        assert_eq!(request.flags, 0);
        assert_eq!(request.input_len, 24);
        assert_eq!(request.output_len, 0);
        assert_eq!(request.ea_list_length, 0);
        assert_eq!(request.ea_index, 0);
    }

    #[test]
    fn peer_direct_and_neither_ioctls_round_trip_split_buffers() {
        let ctrl = MockPeerControl::new();
        let (mut om, client, handle, _identity) =
            peer_device(&ctrl, AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE);
        for method in [
            ioctl::METHOD_IN_DIRECT,
            ioctl::METHOD_OUT_DIRECT,
            ioctl::METHOD_NEITHER,
        ] {
            let code = any_ioctl(0x801 + method, method);
            let mut io_out = [0u8; 8];
            let n = om
                .device_control(client, handle, code, b"ping", &mut io_out)
                .unwrap();
            assert_eq!(n, 4);
            assert_eq!(&io_out[..n as usize], b"ping");
        }
    }

    #[test]
    fn peer_create_failure_cleans_up() {
        let ctrl = MockPeerControl::new();
        ctrl.set_create_status(NtStatus::ACCESS_DENIED);
        let mut om = io();
        let client = om.register_client();
        let (backend, _identity) = peer_backend(&mut om, &ctrl);
        let driver = om
            .create_driver_peer(&path("\\Driver\\Peer"), Box::new(backend))
            .unwrap();
        om.create_device(
            driver,
            Some(&path("\\Device\\Peer0")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        assert_eq!(
            open_read(&mut om, client, "\\Device\\Peer0"),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(om.file_count(), 0);
    }

    #[test]
    fn peer_pending_then_pump_and_cancel() {
        // Pending then pump completes.
        {
            let ctrl = MockPeerControl::new();
            ctrl.set_force_pending(true);
            ctrl.set_pending_completion(NtStatus::SUCCESS, 4);
            let (mut om, client, handle, _identity) = peer_device(&ctrl, AccessMask::GENERIC_READ);
            let mut out = [0u8; 8];
            assert_eq!(om.read(client, handle, 0, &mut out), Err(NtStatus::PENDING));
            let irp = om.pending_irps()[0];
            assert_eq!(om.pump(), 1);
            assert!(om.pending_irps().is_empty());
            assert_eq!(om.next_completed_irp().unwrap().status, NtStatus::SUCCESS);
            om.acknowledge_completed_irp(irp).unwrap();
        }
        // Pending then cancel.
        {
            let ctrl = MockPeerControl::new();
            ctrl.set_force_pending(true);
            let (mut om, client, handle, _identity) = peer_device(&ctrl, AccessMask::GENERIC_READ);
            let mut out = [0u8; 8];
            let _ = om.read(client, handle, 0, &mut out);
            let irp = om.pending_irps()[0];
            om.cancel(client, irp).unwrap();
            assert_eq!(om.pump(), 1);
            assert_eq!(om.next_completed_irp().unwrap().status, NtStatus::CANCELLED);
            om.acknowledge_completed_irp(irp).unwrap();
            assert!(om.irp(irp).is_none());
        }
    }

    #[test]
    fn peer_fault_fails_its_irps_only() {
        let peer = MockPeerControl::new();
        peer.set_force_pending(true);
        let mut om = io();
        let client = om.register_client();

        // A peer driver + device.
        let (backend, _identity) = peer_backend(&mut om, &peer);
        let pdrv = om
            .create_driver_peer(&path("\\Driver\\Peer"), Box::new(backend))
            .unwrap();
        let pdev = om
            .create_device(
                pdrv,
                Some(&path("\\Device\\Peer0")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        // An unrelated in-process mock driver + device.
        let mdrv = om
            .create_driver(&path("\\Driver\\Mock"), Box::new(MockDriverBackend::new()))
            .unwrap();
        let mdev = om
            .create_device(
                mdrv,
                Some(&path("\\Device\\Mock0")),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();

        let ph = om
            .open(
                client,
                &path("\\Device\\Peer0"),
                AccessMask::GENERIC_READ,
                ShareAccess::empty(),
                CreateOptions::empty(),
                0,
            )
            .unwrap();
        let mh = om
            .open(
                client,
                &path("\\Device\\Mock0"),
                AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE,
                ShareAccess::empty(),
                CreateOptions::empty(),
                0,
            )
            .unwrap();

        // A pending read on the peer device.
        let mut out = [0u8; 8];
        let _ = om.read(client, ph, 0, &mut out);
        let irp = om.pending_irps()[0];

        // The peer faults; pump detects it + fails the peer's in-flight IRPs.
        peer.set_faulted(true);
        assert_eq!(om.pump(), 1);
        assert_eq!(
            om.next_completed_irp().unwrap().status,
            NtStatus::DEVICE_NOT_CONNECTED
        );
        assert_eq!(
            om.next_completed_irp().unwrap().completion_origin,
            IrpCompletionOrigin::TransportFault
        );
        assert!(om.pending_irps().is_empty());
        assert!(om.device(pdev).unwrap().delete_pending);
        assert!(om
            .driver(pdrv)
            .unwrap()
            .flags
            .contains(DriverFlags::FAULTED));
        assert_eq!(
            om.acknowledge_completed_irp_strict(irp),
            Err(NtStatus::DEVICE_NOT_CONNECTED)
        );
        assert_eq!(om.completed_irp(irp).unwrap().id, irp);
        assert!(om.irp(irp).is_some());
        om.acknowledge_completed_irp(irp).unwrap();
        assert!(om.irp(irp).is_none());

        // The unrelated mock device is untouched + still usable.
        assert!(!om.device(mdev).unwrap().delete_pending);
        assert!(om.write(client, mh, 0, b"ok").is_ok());
    }

    // --- Driver Host readiness (Milestone 9) -------------------------------

    #[test]
    fn projections_reflect_the_records() {
        let mut om = io();
        let drv = a_driver(&mut om);
        let dev = a_device(&mut om, drv);

        let dp = om.project_driver(drv).unwrap();
        assert_eq!(dp.driver_id, drv.0);
        assert_eq!(dp.device_count, 1);

        let dvp = om.project_device(dev).unwrap();
        assert_eq!(dvp.device_id, dev.0);
        assert_eq!(dvp.driver_id, drv.0);
        assert_eq!(dvp.device_type, DeviceType::UNKNOWN.0);
        assert_eq!(dvp.flags, DeviceFlags::BUFFERED_IO.bits());
        assert_eq!(dvp.stack_size, 1);

        // Unknown ids project to None.
        assert!(om.project_device(DeviceId::NULL).is_none());
    }

    #[test]
    fn file_projection_targets_device() {
        let mut om = io();
        let drv = a_driver(&mut om);
        let dev = a_device(&mut om, drv);
        let fid = om.add_file(FileRecord::new(
            ObjectId::NULL,
            ClientId(1),
            dev,
            AccessMask::GENERIC_READ,
            ShareAccess::READ,
            CreateOptions::empty(),
            nt_types::UnicodeString::new(),
        ));
        let fp = om.project_file(fid).unwrap();
        assert_eq!(fp.file_id, fid.0);
        assert_eq!(fp.device_id, dev.0);
    }

    fn le_u16(bytes: &[u8], offset: usize) -> u16 {
        u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
    }

    fn le_u32(bytes: &[u8], offset: usize) -> u32 {
        u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ])
    }

    fn le_u64(bytes: &[u8], offset: usize) -> u64 {
        u64::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ])
    }

    #[test]
    fn wdm_x64_device_and_file_layouts_are_stable() {
        let mut driver = [0xCC; WDM_X64_DRIVER_OBJECT_SIZE + WDM_X64_DRIVER_EXTENSION_SIZE];
        write_wdm_driver_object(
            &mut driver,
            WdmDriverObjectInit {
                size_field: WDM_X64_DRIVER_OBJECT_SIZE as u16,
                device_object: 0x6666,
                driver_extension: 0x7777,
                driver_unload: 0x8888,
            },
        )
        .unwrap();
        assert_eq!(le_u16(&driver, 0x00), WDM_X64_IO_TYPE_DRIVER as u16);
        assert_eq!(le_u16(&driver, 0x02), WDM_X64_DRIVER_OBJECT_SIZE as u16);
        assert_eq!(le_u64(&driver, 0x08), 0x6666);
        assert_eq!(le_u64(&driver, WDM_X64_DRIVER_EXTENSION_OFFSET), 0x7777);
        assert_eq!(le_u64(&driver, WDM_X64_DRIVER_UNLOAD_OFFSET), 0x8888);

        let mut dev = [0xCC; WDM_X64_DEVICE_OBJECT_SIZE + 16 + WDM_X64_DEVICE_OBJECT_EXTENSION_SIZE];
        write_wdm_device_object(
            &mut dev,
            WdmDeviceObjectInit {
                device_object_address: 0x1000_0000,
                driver_extension_size: 16,
                driver_object: 0x1111,
                next_device: 0x2222,
                flags: 0x4455_6677,
                characteristics: 0x8899_aabb,
                device_type: 0x44,
                stack_size: 3,
            },
        )
        .unwrap();
        assert_eq!(le_u16(&dev, 0x00), WDM_X64_IO_TYPE_DEVICE as u16);
        assert_eq!(le_u16(&dev, 0x02), (WDM_X64_DEVICE_OBJECT_SIZE + 16) as u16);
        assert_eq!(le_u64(&dev, 0x08), 0x1111);
        assert_eq!(le_u64(&dev, 0x10), 0x2222);
        assert_eq!(le_u32(&dev, 0x30), 0x4455_6677);
        assert_eq!(le_u32(&dev, 0x34), 0x8899_aabb);
        assert_eq!(le_u64(&dev, 0x40), 0x1000_0000 + WDM_X64_DEVICE_OBJECT_SIZE as u64);
        assert_eq!(le_u32(&dev, 0x48), 0x44);
        assert_eq!(dev[0x4c], 3);
        let kernel_offset = WDM_X64_DEVICE_OBJECT_SIZE + 16;
        assert!(dev[WDM_X64_DEVICE_OBJECT_SIZE..kernel_offset].iter().all(|b| *b == 0));
        assert_eq!(le_u64(&dev, 0x138), 0x1000_0000 + kernel_offset as u64);
        assert_eq!(le_u16(&dev, kernel_offset), 13);
        assert_eq!(le_u64(&dev, kernel_offset + 8), 0x1000_0000);

        let mut file = [0xCC; WDM_X64_FILE_OBJECT_SIZE];
        write_wdm_file_object(
            &mut file,
            WdmFileObjectInit {
                file_object_address: 0x3000,
                opened_case_sensitive: false,
                direct_device_open: false,
                create_options: 0,
                device_object: 0x4444,
                fs_context: 0x5555,
                related_file_object: 0x5a5a,
                file_name_len: 12,
                file_name_max_len: 14,
                file_name_buffer: 0x6666,
            },
        )
        .unwrap();
        assert_eq!(le_u16(&file, 0x00), WDM_X64_IO_TYPE_FILE as u16);
        assert_eq!(le_u16(&file, 0x02), WDM_X64_FILE_OBJECT_SIZE as u16);
        assert_eq!(le_u64(&file, 0x08), 0x4444);
        assert_eq!(le_u64(&file, 0x18), 0x5555);
        assert_eq!(le_u64(&file, 0x40), 0x5a5a);
        assert_eq!(le_u16(&file, 0x58), 12);
        assert_eq!(le_u16(&file, 0x5a), 14);
        assert_eq!(le_u64(&file, 0x60), 0x6666);
    }

    #[test]
    fn wdm_x64_open_device_projection_wires_backlinks() {
        let mut driver = [0xCC; WDM_X64_DRIVER_OBJECT_SIZE + WDM_X64_DRIVER_EXTENSION_SIZE];
        let mut device = [0xCC; WDM_X64_DEVICE_OBJECT_SIZE + WDM_X64_DEVICE_OBJECT_EXTENSION_SIZE];
        let mut file = [0xCC; WDM_X64_FILE_OBJECT_SIZE];

        write_wdm_open_device_projection(
            &mut driver,
            &mut device,
            &mut file,
            WdmOpenDeviceProjectionInit {
                file_object_address: 0x3000,
                driver_object: 0x1000,
                driver_extension: 0x1150,
                device_object: 0x2000,
                file_object_context: 0x77,
                device_type: 0x23,
                device_stack_size: 1,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(le_u16(&driver, 0x00), WDM_X64_IO_TYPE_DRIVER as u16);
        assert_eq!(le_u16(&driver, 0x02), WDM_X64_DRIVER_OBJECT_SIZE as u16);
        assert_eq!(le_u64(&driver, 0x08), 0x2000);
        assert_eq!(le_u64(&driver, WDM_X64_DRIVER_EXTENSION_OFFSET), 0x1150);
        assert_eq!(le_u64(&driver, WDM_X64_DRIVER_UNLOAD_OFFSET), 0);

        assert_eq!(le_u16(&device, 0x00), WDM_X64_IO_TYPE_DEVICE as u16);
        assert_eq!(le_u64(&device, 0x08), 0x1000);
        assert_eq!(le_u64(&device, 0x10), 0);
        assert_eq!(le_u32(&device, 0x48), 0x23);
        assert_eq!(device[0x4c], 1);

        assert_eq!(le_u16(&file, 0x00), WDM_X64_IO_TYPE_FILE as u16);
        assert_eq!(le_u64(&file, 0x08), 0x2000);
        assert_eq!(le_u64(&file, 0x18), 0x77);
        assert_eq!(le_u16(&file, 0x58), 0);
        assert_eq!(le_u16(&file, 0x5a), 0);
    }

    #[test]
    fn wdm_x64_initial_information_preserves_full_width_without_changing_status() {
        for initial_information in [0, 88, u64::MAX] {
            let mut irp = [0xcc; WDM_X64_IRP_SIZE];
            write_wdm_irp(
                &mut irp,
                WdmIrpInit {
                    packet_size: (WDM_X64_IRP_SIZE + WDM_X64_IO_STACK_LOCATION_SIZE) as u16,
                    stack_count: 1,
                    current_location: 1,
                    initial_information,
                    ..Default::default()
                },
            ).unwrap();
            assert_eq!(le_u32(&irp, 0x30), 0);
            assert_eq!(le_u32(&irp, 0x34), 0);
            assert_eq!(le_u64(&irp, 0x38), initial_information);
            assert_eq!(irp[0x42], 1);
            assert_eq!(irp[0x43], 1);
        }
    }

    #[test]
    fn wdm_x64_irp_and_stack_layouts_are_stable() {
        let mut irp = [0xCC; WDM_X64_IRP_SIZE];
        write_wdm_irp(
            &mut irp,
            WdmIrpInit {
                packet_size: (WDM_X64_IRP_SIZE + WDM_X64_IO_STACK_LOCATION_SIZE) as u16,
                mdl_address: 0xAAAA,
                flags: 0x55AA,
                system_buffer: 0x1111,
                user_buffer: 0x2222,
                thread: 0x4444,
                auxiliary_buffer: 0x5555,
                initial_information: 0x1234_5678_9abc_def0,
                stack_count: 1,
                current_location: 1,
                current_stack_location: 0x3333,
            },
        )
        .unwrap();
        assert_eq!(le_u16(&irp, 0x00), 6);
        assert_eq!(
            le_u16(&irp, 0x02),
            (WDM_X64_IRP_SIZE + WDM_X64_IO_STACK_LOCATION_SIZE) as u16
        );
        assert_eq!(le_u64(&irp, 0x08), 0xAAAA);
        assert_eq!(le_u32(&irp, 0x10), 0x55AA);
        assert_eq!(le_u64(&irp, 0x18), 0x1111);
        assert_eq!(le_u32(&irp, 0x30), 0);
        assert_eq!(le_u64(&irp, 0x38), 0x1234_5678_9abc_def0);
        assert_eq!(irp[0x42], 1);
        assert_eq!(irp[0x43], 1);
        assert_eq!(le_u64(&irp, 0x70), 0x2222);
        assert_eq!(le_u64(&irp, 0x98), 0x4444);
        assert_eq!(le_u64(&irp, 0xa0), 0x5555);
        assert_eq!(le_u64(&irp, 0xa8), 0);
        assert_eq!(le_u64(&irp, 0xb8), 0x3333);

        assert_eq!(
            write_wdm_irp(
                &mut irp,
                WdmIrpInit {
                    packet_size: WDM_X64_IRP_SIZE as u16,
                    stack_count: 1,
                    current_location: 1,
                    ..WdmIrpInit::default()
                },
            ),
            Err(WdmLayoutError::InvalidField)
        );

        let mut stack = [0xCC; WDM_X64_IO_STACK_LOCATION_SIZE];
        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_DEVICE_CONTROL,
                minor: 2,
                flags: 0x81,
                control: 0x42,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::DeviceControl {
                    output_buffer_length: 0x10,
                    input_buffer_length: 0x20,
                    io_control_code: 0x333000,
                    type3_input_buffer: 0x6666,
                },
            },
        )
        .unwrap();
        assert_eq!(stack[0x00], major::IRP_MJ_DEVICE_CONTROL);
        assert_eq!(stack[0x01], 2);
        assert_eq!(stack[0x02], 0x81);
        assert_eq!(stack[0x03], 0x42);
        assert_eq!(le_u32(&stack, 0x08), 0x10);
        assert_eq!(le_u32(&stack, 0x10), 0x20);
        assert_eq!(le_u32(&stack, 0x18), 0x333000);
        assert_eq!(le_u64(&stack, 0x20), 0x6666);
        assert_eq!(le_u64(&stack, 0x28), 0x4444);
        assert_eq!(le_u64(&stack, 0x30), 0x5555);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_QUERY_EA,
                minor: 0,
                flags: 0x07,
                control: 0,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::QueryEa {
                    length: 0x100,
                    ea_list: 0x6666,
                    ea_list_length: 0x20,
                    ea_index: 7,
                },
            },
        )
        .unwrap();
        assert_eq!(stack[0x00], major::IRP_MJ_QUERY_EA);
        assert_eq!(stack[0x02], 0x07);
        assert_eq!(le_u32(&stack, 0x08), 0x100);
        assert_eq!(le_u64(&stack, 0x10), 0x6666);
        assert_eq!(le_u32(&stack, 0x18), 0x20);
        assert_eq!(le_u32(&stack, 0x1c), 7);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_SET_EA,
                minor: 0,
                flags: 0,
                control: 0,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::SetEa { length: 0x80 },
            },
        )
        .unwrap();
        assert_eq!(stack[0x00], major::IRP_MJ_SET_EA);
        assert_eq!(le_u32(&stack, 0x08), 0x80);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_QUERY_VOLUME_INFORMATION,
                minor: 0,
                flags: 0,
                control: 0,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::QueryVolumeInformation {
                    length: 0x48,
                    information_class: 8,
                },
            },
        )
        .unwrap();
        assert_eq!(stack[0x00], major::IRP_MJ_QUERY_VOLUME_INFORMATION);
        assert_eq!(le_u32(&stack, 0x08), 0x48);
        assert_eq!(le_u32(&stack, 0x10), 8);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_DIRECTORY_CONTROL,
                minor: IRP_MN_NOTIFY_CHANGE_DIRECTORY,
                flags: SL_WATCH_TREE,
                control: 0,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::NotifyDirectory {
                    length: 0x240,
                    completion_filter: 0x53,
                },
            },
        )
        .unwrap();
        assert_eq!(stack[0x00], major::IRP_MJ_DIRECTORY_CONTROL);
        assert_eq!(stack[0x01], IRP_MN_NOTIFY_CHANGE_DIRECTORY);
        assert_eq!(stack[0x02], SL_WATCH_TREE);
        assert_eq!(le_u32(&stack, 0x08), 0x240);
        assert_eq!(le_u32(&stack, 0x10), 0x53);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_DIRECTORY_CONTROL,
                minor: IRP_MN_QUERY_DIRECTORY,
                flags: StackFlags::RESTART_SCAN.bits(),
                control: 0,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::QueryDirectory {
                    length: 0x240,
                    file_name: 0x6666_7777_8888,
                    information_class: 3,
                },
            },
        )
        .unwrap();
        assert_eq!(stack[0x01], IRP_MN_QUERY_DIRECTORY);
        assert_eq!(le_u32(&stack, 0x08), 0x240);
        assert_eq!(u64::from_le_bytes(stack[0x10..0x18].try_into().unwrap()), 0x6666_7777_8888);
        assert_eq!(le_u32(&stack, 0x18), 3);
        assert_eq!(le_u32(&stack, 0x20), 0, "FileIndex");

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_LOCK_CONTROL,
                minor: IRP_MN_LOCK,
                flags: SL_FAIL_IMMEDIATELY | SL_EXCLUSIVE_LOCK,
                control: 0,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::LockControl {
                    length: 0x6666,
                    key: 0x1234_5678,
                    byte_offset: 0x1122_3344_5566_7788,
                },
            },
        )
        .unwrap();
        assert_eq!(stack[0x00], major::IRP_MJ_LOCK_CONTROL);
        assert_eq!(stack[0x01], IRP_MN_LOCK);
        assert_eq!(stack[0x02], 0x03);
        assert_eq!(le_u64(&stack, 0x08), 0x6666);
        assert_eq!(le_u32(&stack, 0x10), 0x1234_5678);
        assert_eq!(le_u64(&stack, 0x18), 0x1122_3344_5566_7788);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_READ,
                minor: 0,
                flags: 0,
                control: 0,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::Read {
                    length: 0x80,
                    key: 0x8765_4321,
                    byte_offset: 0x1020_3040_5060_7080,
                },
            },
        )
        .unwrap();
        assert_eq!(le_u32(&stack, 0x08), 0x80);
        assert_eq!(le_u32(&stack, 0x10), 0x8765_4321);
        assert_eq!(le_u64(&stack, 0x18), 0x1020_3040_5060_7080);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_SET_VOLUME_INFORMATION,
                minor: 0,
                flags: 0,
                control: 0,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::SetVolumeInformation {
                    length: 0x40,
                    information_class: 8,
                },
            },
        )
        .unwrap();
        assert_eq!(stack[0x00], major::IRP_MJ_SET_VOLUME_INFORMATION);
        assert_eq!(le_u32(&stack, 0x08), 0x40);
        assert_eq!(le_u32(&stack, 0x10), 8);

        for (major, parameters, second) in [
            (
                major::IRP_MJ_QUERY_SECURITY,
                WdmIoStackParameters::QuerySecurity { security_information: 5, length: 0x1234 },
                0x1234,
            ),
            (
                major::IRP_MJ_SET_SECURITY,
                WdmIoStackParameters::SetSecurity {
                    security_information: 5,
                    security_descriptor: 0x1122_3344_5566_7788,
                },
                0x1122_3344_5566_7788,
            ),
        ] {
            write_wdm_io_stack_location(
                &mut stack,
                WdmIoStackLocationInit {
                    major,
                    minor: 0,
                    flags: 0,
                    control: 0,
                    device_object: 0x4444,
                    file_object: 0x5555,
                    parameters,
                },
            )
            .unwrap();
            assert_eq!(stack[0x00], major);
            assert_eq!(le_u32(&stack, 0x08), 5);
            assert_eq!(le_u64(&stack, 0x10), second);
        }

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_QUERY_QUOTA,
                minor: 0,
                flags: 0x07,
                control: 0,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::QueryQuota {
                    length: 0x100,
                    sid_list: 0x6666,
                    sid_list_length: 0x20,
                    start_sid: 0x7777,
                },
            },
        )
        .unwrap();
        assert_eq!(stack[0x00], major::IRP_MJ_QUERY_QUOTA);
        assert_eq!(stack[0x02], 0x07);
        assert_eq!(le_u32(&stack, 0x08), 0x100);
        assert_eq!(le_u64(&stack, 0x10), 0x6666);
        assert_eq!(le_u32(&stack, 0x18), 0x20);
        assert_eq!(le_u64(&stack, 0x20), 0x7777);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_SET_QUOTA,
                minor: 0,
                flags: 0,
                control: 0,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::SetQuota { length: 0x80 },
            },
        )
        .unwrap();
        assert_eq!(stack[0x00], major::IRP_MJ_SET_QUOTA);
        assert_eq!(le_u32(&stack, 0x08), 0x80);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_SET_INFORMATION,
                minor: 0,
                flags: 0,
                control: 0,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::SetInformation {
                    length: 0x30,
                    information_class: 10,
                    target_file_object: 0x7777,
                    control: SetInformationControl::ReplaceIfExists(true),
                },
            },
        )
        .unwrap();
        assert_eq!(stack[0x00], major::IRP_MJ_SET_INFORMATION);
        assert_eq!(le_u32(&stack, 0x08), 0x30);
        assert_eq!(le_u32(&stack, 0x10), 10);
        assert_eq!(le_u64(&stack, 0x18), 0x7777);
        assert_eq!(stack[0x20], 1);
        assert_eq!(le_u64(&stack, 0x28), 0x4444);
        assert_eq!(le_u64(&stack, 0x30), 0x5555);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_SET_INFORMATION,
                minor: 0,
                flags: 0,
                control: 0,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::SetInformation {
                    length: 0x30,
                    information_class: 31,
                    target_file_object: 0x7777,
                    control: SetInformationControl::ClusterCount(0x1234_5678),
                },
            },
        )
        .unwrap();
        assert_eq!(le_u32(&stack, 0x20), 0x1234_5678);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_QUERY_INFORMATION,
                minor: 0,
                flags: 0,
                control: 0,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::QueryInformation {
                    length: 0x28,
                    information_class: 24,
                },
            },
        )
        .unwrap();
        assert_eq!(stack[0x00], major::IRP_MJ_QUERY_INFORMATION);
        assert_eq!(le_u32(&stack, 0x08), 0x28);
        assert_eq!(le_u32(&stack, 0x10), 24);
        assert_eq!(le_u64(&stack, 0x28), 0x4444);
        assert_eq!(le_u64(&stack, 0x30), 0x5555);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_CREATE_NAMED_PIPE,
                minor: 0,
                flags: 0,
                control: 0,
                device_object: 0x4444,
                file_object: 0x5555,
                parameters: WdmIoStackParameters::Create {
                    security_context: 0x7777,
                    options: 3 << 24,
                    file_attributes: 0x20,
                    share_access: 3,
                    ea_length: 0x18,
                    named_pipe_parameters: Some(0x8888),
                },
            },
        )
        .unwrap();
        assert_eq!(le_u64(&stack, 0x08), 0x7777);
        assert_eq!(le_u32(&stack, 0x10), 3 << 24);
        assert_eq!(le_u16(&stack, 0x18), 0x20);
        assert_eq!(le_u16(&stack, 0x1a), 3);
        assert_eq!(le_u32(&stack, 0x1c), 0x18);
        assert_eq!(le_u64(&stack, 0x20), 0x8888);
        assert_eq!(le_u64(&stack, 0x28), 0x4444);
        assert_eq!(le_u64(&stack, 0x30), 0x5555);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_PNP,
                minor: 0,
                flags: 0,
                control: 0,
                device_object: 0x4444,
                file_object: 0,
                parameters: WdmIoStackParameters::PnpStartDevice {
                    allocated_resources: 0xAAAA,
                    allocated_resources_translated: 0xBBBB,
                },
            },
        )
        .unwrap();
        assert_eq!(stack[0x00], major::IRP_MJ_PNP);
        assert_eq!(stack[0x01], 0);
        assert_eq!(le_u64(&stack, 0x08), 0xAAAA);
        assert_eq!(le_u64(&stack, 0x10), 0xBBBB);
        assert_eq!(le_u64(&stack, 0x28), 0x4444);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_PNP,
                minor: nt_pnp_abi::IRP_MN_QUERY_DEVICE_RELATIONS,
                device_object: 0x4444,
                parameters: WdmIoStackParameters::PnpQueryDeviceRelations {
                    relation_type: nt_pnp_abi::BUS_RELATIONS,
                },
                ..WdmIoStackLocationInit::default()
            },
        )
        .unwrap();
        assert_eq!(stack[0x01], nt_pnp_abi::IRP_MN_QUERY_DEVICE_RELATIONS);
        assert_eq!(le_u32(&stack, 0x08), nt_pnp_abi::BUS_RELATIONS);
        assert_eq!(le_u64(&stack, 0x28), 0x4444);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_PNP,
                minor: nt_pnp_abi::IRP_MN_QUERY_ID,
                device_object: 0x5555,
                parameters: WdmIoStackParameters::PnpQueryId {
                    id_type: nt_pnp_abi::BUS_QUERY_HARDWARE_IDS,
                },
                ..WdmIoStackLocationInit::default()
            },
        )
        .unwrap();
        assert_eq!(stack[0x01], nt_pnp_abi::IRP_MN_QUERY_ID);
        assert_eq!(le_u32(&stack, 0x08), nt_pnp_abi::BUS_QUERY_HARDWARE_IDS);
        assert_eq!(le_u64(&stack, 0x28), 0x5555);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_PNP,
                minor: nt_pnp_abi::IRP_MN_QUERY_DEVICE_TEXT,
                device_object: 0x5556,
                parameters: WdmIoStackParameters::PnpQueryDeviceText {
                    text_type: 1,
                    locale_id: 0x0409,
                },
                ..WdmIoStackLocationInit::default()
            },
        )
        .unwrap();
        assert_eq!(stack[0x01], nt_pnp_abi::IRP_MN_QUERY_DEVICE_TEXT);
        assert_eq!(le_u32(&stack, 0x08), 1);
        assert_eq!(le_u32(&stack, 0x0c), 0);
        assert_eq!(le_u32(&stack, 0x10), 0x0409);
        assert_eq!(le_u64(&stack, 0x28), 0x5556);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_PNP,
                minor: nt_pnp_abi::IRP_MN_QUERY_CAPABILITIES,
                device_object: 0x6666,
                parameters: WdmIoStackParameters::PnpQueryCapabilities {
                    capabilities: 0x7777,
                },
                ..WdmIoStackLocationInit::default()
            },
        )
        .unwrap();
        assert_eq!(stack[0x01], nt_pnp_abi::IRP_MN_QUERY_CAPABILITIES);
        assert_eq!(le_u64(&stack, 0x08), 0x7777);
        assert_eq!(le_u64(&stack, 0x28), 0x6666);

        write_wdm_io_stack_location(
            &mut stack,
            WdmIoStackLocationInit {
                major: major::IRP_MJ_PNP,
                minor: nt_pnp_abi::IRP_MN_FILTER_RESOURCE_REQUIREMENTS,
                device_object: 0x8888,
                parameters: WdmIoStackParameters::PnpFilterResourceRequirements {
                    requirements: 0x9999,
                },
                ..WdmIoStackLocationInit::default()
            },
        )
        .unwrap();
        assert_eq!(stack[0x01], nt_pnp_abi::IRP_MN_FILTER_RESOURCE_REQUIREMENTS);
        assert_eq!(le_u64(&stack, 0x08), 0x9999);
        assert_eq!(le_u64(&stack, 0x28), 0x8888);
    }

    #[test]
    fn support_routine_plan_is_complete() {
        use nt_io_abi::projection::cqe_flags;

        // Every routine has an export name matching its identifier.
        for r in DriverHostRoutine::ALL {
            assert!(!r.export_name().is_empty());
        }
        assert_eq!(
            DriverHostRoutine::IoCreateDevice.export_name(),
            "IoCreateDevice"
        );
        // The §20 status table.
        assert_eq!(
            DriverHostRoutine::IoCreateDevice.mvp_status(),
            MvpStatus::Canonical
        );
        assert_eq!(
            DriverHostRoutine::IoCompleteRequest.mvp_status(),
            MvpStatus::ProviderBoundary
        );
        assert_eq!(
            DriverHostRoutine::IoCallDriver.mvp_status(),
            MvpStatus::ProviderBoundary
        );
        assert_eq!(
            DriverHostRoutine::IoCancelIrp.mvp_status(),
            MvpStatus::Partial
        );

        // The completion flags are distinct bits.
        assert_ne!(
            cqe_flags::IODRV_CQE_FINAL,
            cqe_flags::IODRV_CQE_PENDING_ACCEPTED
        );
    }

    #[cfg(feature = "object-manager")]
    #[test]
    fn library_port_against_real_object_manager() {
        use nt_object_manager::ComponentId;

        let mut port = ObjectManagerLibraryPort::new(ComponentId(0x10)).unwrap();
        let client = port.register_client();

        // IoCreateDevice-style: \Driver\Test + \Device\Test0, then \??\Test0 link.
        port.create_driver_object(&path("\\Driver\\Test"), 1)
            .unwrap();
        let dev = port
            .create_device_object(Some(&path("\\Device\\Test0")), 100)
            .unwrap();
        port.create_symbolic_link(&path("\\??\\Test0"), &path("\\Device\\Test0"))
            .unwrap();

        // Open by direct path + via the symlink both resolve to the device.
        assert_eq!(port.open_device_object(&path("\\Device\\Test0")), Ok(dev));
        assert_eq!(port.open_device_object(&path("\\??\\Test0")), Ok(dev));

        // Brokered file+handle, then reference it back for the client.
        let (file, handle) = port
            .create_file_object_and_handle(client, dev, 7, AccessMask::GENERIC_READ)
            .unwrap();
        assert_eq!(
            port.reference_file_by_handle(client, handle, AccessMask::GENERIC_READ),
            Ok(file)
        );
        assert!(port.reference_device(dev).is_ok());
        assert!(port.close_handle(client, handle).is_ok());
    }

    #[cfg(feature = "object-manager")]
    #[test]
    fn open_against_real_object_manager() {
        use nt_object_manager::ComponentId;

        let mut om = IoManager::new(ObjectManagerLibraryPort::new(ComponentId(0x10)).unwrap());
        let client = om.register_client();
        let good = om
            .create_driver(&path("\\Driver\\Good"), Box::new(MockDriverBackend::new()))
            .unwrap();
        om.create_device(
            good,
            Some(&path("\\Device\\Test0")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        om.create_symbolic_link(&path("\\??\\Test0"), &path("\\Device\\Test0"))
            .unwrap();

        // Success: open by direct path + via the symlink through the real OM.
        let open = |om: &mut IoManager<ObjectManagerLibraryPort>, p: &str| {
            om.open(
                client,
                &path(p),
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::empty(),
                0,
            )
        };
        assert!(open(&mut om, "\\Device\\Test0").is_ok());
        assert!(open(&mut om, "\\??\\Test0").is_ok());

        // Failure cleanup leaks no Object Manager object.
        let mut bad = MockDriverBackend::new();
        bad.set_create_status(NtStatus::ACCESS_DENIED);
        let bd = om
            .create_driver(&path("\\Driver\\Bad"), Box::new(bad))
            .unwrap();
        om.create_device(
            bd,
            Some(&path("\\Device\\Bad0")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        let before = om.port_mut().object_manager().live_object_count();
        assert_eq!(
            open(&mut om, "\\Device\\Bad0"),
            Err(NtStatus::ACCESS_DENIED)
        );
        let after = om.port_mut().object_manager().live_object_count();
        assert_eq!(before, after);
    }

    #[cfg(feature = "object-manager")]
    #[test]
    fn read_write_ioctl_against_real_object_manager() {
        use nt_object_manager::ComponentId;

        let mut om = IoManager::new(ObjectManagerLibraryPort::new(ComponentId(0x10)).unwrap());
        let client = om.register_client();
        let driver = om
            .create_driver(&path("\\Driver\\Test"), Box::new(MockDriverBackend::new()))
            .unwrap();
        om.create_device(
            driver,
            Some(&path("\\Device\\Test0")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        let handle = om
            .open(
                client,
                &path("\\Device\\Test0"),
                AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE,
                ShareAccess::empty(),
                CreateOptions::empty(),
                0,
            )
            .unwrap();

        // Write then read loopback + an echoing IOCTL, all through the real OM
        // handle validation.
        assert_eq!(om.write(client, handle, 0, b"echo").unwrap(), 4);
        let mut out = [0u8; 8];
        let n = om.read(client, handle, 0, &mut out).unwrap();
        assert_eq!(&out[..n as usize], b"echo");

        let code = ioctl::ctl_code(0x22, 0x800, ioctl::METHOD_BUFFERED, ioctl::FILE_ANY_ACCESS);
        let mut io_out = [0u8; 8];
        let n = om
            .device_control(client, handle, code, b"ping", &mut io_out)
            .unwrap();
        assert_eq!(&io_out[..n as usize], b"ping");
    }

    #[cfg(feature = "object-manager")]
    #[test]
    fn close_balances_object_manager_refs() {
        use nt_object_manager::ComponentId;

        let mut om = IoManager::new(ObjectManagerLibraryPort::new(ComponentId(0x10)).unwrap());
        let client = om.register_client();
        let driver = om
            .create_driver(&path("\\Driver\\Test"), Box::new(MockDriverBackend::new()))
            .unwrap();
        om.create_device(
            driver,
            Some(&path("\\Device\\Test0")),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();

        let before = om.port_mut().object_manager().live_object_count();
        let handle = om
            .open(
                client,
                &path("\\Device\\Test0"),
                AccessMask::GENERIC_READ,
                ShareAccess::empty(),
                CreateOptions::empty(),
                0,
            )
            .unwrap();
        // The File object is alive while the handle is open.
        assert!(om.port_mut().object_manager().live_object_count() > before);
        // Close reaps it: the reference count returns to baseline.
        om.close(client, handle).unwrap();
        assert_eq!(om.port_mut().object_manager().live_object_count(), before);
    }
}
