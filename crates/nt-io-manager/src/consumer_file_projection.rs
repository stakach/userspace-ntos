//! A consumer driver's FILE_OBJECT pointer is independent of its opening handle.
//!
//! The owner supplies a component-local allocation and an exact hosted binding. This ledger
//! retains canonical File references for pointers handed to the consumer; it never treats a
//! handle value or a provider's pointer as an address in the consumer's VSpace.

use alloc::vec::Vec;
use nt_status::NtStatus;

use crate::{
    DeviceId, FileId, FileRecord, FileReference, FileState, HostedDevicePointerRegistration,
    HostedDomainIdentity, HostedFileIdentity, HostedFileUnbindOutcome, IoManager,
    WdmFileObjectInit, WDM_X64_FILE_OBJECT_SIZE,
};

/// Fields that can be copied into a consumer-domain FILE_OBJECT. FsContext and the related
/// File are provider-owned state and must be recovered through the canonical File identity.
pub struct ConsumerFileMetadata {
    pub file_name: Vec<u16>,
    pub create_options: u32,
    pub opened_case_sensitive: bool,
    pub mode: crate::FileModeState,
}

pub fn consumer_file_metadata<P>(
    io: &IoManager<P>,
    file_id: FileId,
    device_id: DeviceId,
) -> Result<ConsumerFileMetadata, NtStatus> {
    let file = io.file(file_id).ok_or(NtStatus::INVALID_HANDLE)?;
    if file.device_id != device_id || file.state != FileState::Open {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let units = file.file_name.as_units();
    let mut file_name = Vec::new();
    file_name
        .try_reserve_exact(units.len())
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    file_name.extend_from_slice(units);
    Ok(ConsumerFileMetadata {
        file_name,
        create_options: file.create_options.bits(),
        opened_case_sensitive: file.opened_case_sensitive(),
        mode: file.mode_state(),
    })
}

/// Initialize a File body in the consumer's address space from exact canonical bindings.
/// Provider FsContext is deliberately not projected into a different address space.
pub fn write_consumer_wdm_file_object<P>(
    io: &IoManager<P>,
    identity: HostedFileIdentity,
    device: HostedDevicePointerRegistration,
    bytes: &mut [u8],
) -> Result<(), NtStatus> {
    if identity.domain() != device.domain()
        || io.hosted_file_identity_at(identity.domain(), identity.file_id(), identity.address())?
            != Some(identity)
        || io.hosted_device_pointer_registration(device.domain(), device.address()) != Some(device)
    {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let file = io.file(identity.file_id()).ok_or(NtStatus::INVALID_HANDLE)?;
    if file.device_id != device.device_id() || file.state != FileState::Open {
        return Err(NtStatus::INVALID_HANDLE);
    }
    write_consumer_file_body(identity, device, file, bytes)
}

fn write_consumer_file_body(
    identity: HostedFileIdentity,
    device: HostedDevicePointerRegistration,
    file: &FileRecord,
    bytes: &mut [u8],
) -> Result<(), NtStatus> {
    if bytes.len() < WDM_X64_FILE_OBJECT_SIZE {
        return Err(NtStatus::BUFFER_TOO_SMALL);
    }
    let mode_flags = file.mode_state().wdm_mode_flags()?;
    crate::write_wdm_file_object(
        bytes,
        WdmFileObjectInit {
            file_object_address: identity.address(),
            opened_case_sensitive: file.opened_case_sensitive(),
            direct_device_open: file.direct_device_open(),
            create_options: file.create_options.bits(),
            device_object: device.address(),
            fs_context: 0,
            related_file_object: 0,
            file_name_len: 0,
            file_name_max_len: 0,
            file_name_buffer: 0,
        },
    )
    .map_err(|_| NtStatus::INVALID_PARAMETER)?;
    // A consumer may be published after a mode SET. CREATE admission remains immutable,
    // but every new projection must begin with the current canonical File mode.
    let flags = u32::from_le_bytes(bytes[0x50..0x54].try_into().unwrap());
    bytes[0x50..0x54].copy_from_slice(&((flags & !0x1003e) | mode_flags).to_le_bytes());
    // Normal CREATE has completed before a consumer receives this projection. The base
    // WDM writer also serves pre-CREATE objects, whose Event must remain unsignaled.
    bytes[0x9c..0xa0].copy_from_slice(&1u32.to_le_bytes());
    Ok(())
}

fn consumer_binding_matches<P>(
    io: &IoManager<P>,
    identity: HostedFileIdentity,
    device: HostedDevicePointerRegistration,
) -> Result<bool, NtStatus> {
    Ok(identity.file_id().raw() != 0
        && identity.address() != 0
        && identity.binding_generation() != 0
        && identity.domain() == device.domain()
        && io.hosted_file_identity_at(identity.domain(), identity.file_id(), identity.address())?
            == Some(identity)
        && io.hosted_device_pointer_registration(device.domain(), device.address()) == Some(device))
}

/// A reference acquired while the opening handle was live. It survives a root-side pool wait
/// and a concurrent handle close without reacquiring from that closed handle. An unsuccessful
/// adoption returns this exact owner for retry or checked release by its issuing manager.
#[must_use = "adopt or explicitly release the prepared File reference"]
pub struct PreparedConsumerFileReference {
    file: FileId,
    device: DeviceId,
    domain: HostedDomainIdentity,
    reference: FileReference,
}

impl PreparedConsumerFileReference {
    pub const fn file_id(&self) -> FileId {
        self.file
    }

    pub const fn device_id(&self) -> DeviceId {
        self.device
    }

    pub const fn domain(&self) -> HostedDomainIdentity {
        self.domain
    }

    /// Bind the consumer-local allocation after a pool wait, including when the opening handle
    /// closed meanwhile. The held exact File reference keeps CLOSE from dispatching. No File
    /// identity or Device pointer registration is needed when the receipt is prepared.
    pub fn bind_file_identity<P>(
        &self,
        io: &mut IoManager<P>,
        address: u64,
    ) -> Result<HostedFileIdentity, NtStatus> {
        io.validate_file_reference(&self.reference)?;
        let file = io.file(self.file).ok_or(NtStatus::INVALID_HANDLE)?;
        if file.device_id != self.device || file.close_dispatched || file.state == FileState::Closed
        {
            return Err(NtStatus::FILE_CLOSED);
        }
        io.bind_hosted_file_identity(self.domain, address, self.file)
    }

    /// A refusal leaves both the File owner and caller's output unchanged. Device pointer
    /// ownership begins only after all fallible metadata and layout work has succeeded.
    pub fn adopt<P>(
        self,
        io: &mut IoManager<P>,
        identity: HostedFileIdentity,
        device: HostedDevicePointerRegistration,
        bytes: &mut [u8],
    ) -> Result<ConsumerFileProjection, (NtStatus, Self)> {
        let preflight = (|| {
            io.validate_file_reference(&self.reference)?;
            if identity.file_id() != self.file
                || identity.domain() != self.domain
                || device.device_id() != self.device
                || device.domain() != self.domain
                || !consumer_binding_matches(io, identity, device)?
            {
                return Err(NtStatus::INVALID_HANDLE);
            }
            let file = io.file(self.file).ok_or(NtStatus::INVALID_HANDLE)?;
            if file.device_id != self.device
                || file.close_dispatched
                || !matches!(
                    file.state,
                    FileState::Open
                        | FileState::CleanupPending
                        | FileState::CleanupComplete
                        | FileState::ClosePending
                )
            {
                return Err(NtStatus::INVALID_HANDLE);
            }
            let mut body = [0u8; WDM_X64_FILE_OBJECT_SIZE];
            // The File reference is current at adoption, even after a pool wait or
            // handle close. An intervening mode SET need not have found this binding.
            write_consumer_file_body(identity, device, file, &mut body)?;
            let mut references = Vec::new();
            references
                .try_reserve(1)
                .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
            if bytes.len() < WDM_X64_FILE_OBJECT_SIZE {
                return Err(NtStatus::BUFFER_TOO_SMALL);
            }
            Ok((
                body,
                references,
                file.state == FileState::Open && !file.close_deferred,
            ))
        })();
        let (body, mut references, handle_open) = match preflight {
            Ok(prepared) => prepared,
            Err(status) => return Err((status, self)),
        };
        if let Err(status) = io.reference_hosted_device_pointer(device) {
            return Err((status, self));
        }
        bytes[..WDM_X64_FILE_OBJECT_SIZE].copy_from_slice(&body);
        references.push(self.reference);
        Ok(ConsumerFileProjection {
            identity,
            device,
            handle_open,
            references,
            file_bound: true,
            device_pointer_held: true,
        })
    }

    /// A second Call may have prepared its own File reference while the first Call was
    /// still building this FileObject. Adopt that already owned reference after the
    /// opening handle closes, without opening the handle again or creating another body.
    /// Refusal returns the exact receipt for checked release or retry.
    pub fn adopt_existing<P>(
        self,
        io: &mut IoManager<P>,
        projection: &mut ConsumerFileProjection,
    ) -> Result<u64, (NtStatus, Self)> {
        let preflight = (|| {
            io.validate_file_reference(&self.reference)?;
            if projection.identity.file_id() != self.file
                || projection.identity.domain() != self.domain
                || projection.device.device_id() != self.device
                || projection.device.domain() != self.domain
            {
                return Err(NtStatus::INVALID_HANDLE);
            }
            projection.validate_live(io)?;
            let file = io.file(self.file).ok_or(NtStatus::INVALID_HANDLE)?;
            if file.device_id != self.device || file.close_dispatched || file.state == FileState::Closed {
                return Err(NtStatus::FILE_CLOSED);
            }
            projection.references.try_reserve(1)
                .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
            Ok(())
        })();
        if let Err(status) = preflight {
            return Err((status, self));
        }
        projection.references.push(self.reference);
        Ok(projection.identity.address())
    }

    /// Release an unadopted pre-wait owner; failed checked release returns it for retry.
    pub fn release<P>(mut self, io: &mut IoManager<P>) -> Result<(), (NtStatus, Self)> {
        io.release_file_reference(&mut self.reference)
            .map_err(|status| (status, self))
    }
}

#[derive(Debug)]
#[must_use = "retain the projection until its handle and pointer references are released"]
pub struct ConsumerFileProjection {
    identity: HostedFileIdentity,
    device: HostedDevicePointerRegistration,
    handle_open: bool,
    references: Vec<FileReference>,
    file_bound: bool,
    device_pointer_held: bool,
}

impl ConsumerFileProjection {
    /// Both receipts identify allocations in the consumer's domain. The caller owns those
    /// allocations; this ledger pins the registered DeviceObject until FileObject retirement.
    pub fn new<P>(
        io: &mut IoManager<P>,
        identity: HostedFileIdentity,
        device: HostedDevicePointerRegistration,
    ) -> Result<Self, NtStatus> {
        if !consumer_binding_matches(io, identity, device)?
            || io.file(identity.file_id()).is_none_or(|file| {
                file.device_id != device.device_id() || file.state != FileState::Open
            })
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        io.reference_hosted_device_pointer(device)?;
        Ok(Self {
            identity,
            device,
            handle_open: true,
            references: Vec::new(),
            file_bound: true,
            device_pointer_held: true,
        })
    }

    /// Acquire the one canonical pointer reference before entering a potentially blocking
    /// consumer allocation. The caller must already have authenticated the typed handle.
    pub fn prepare_handle_reference<P>(
        io: &mut IoManager<P>,
        file: FileId,
        device: DeviceId,
        domain: HostedDomainIdentity,
    ) -> Result<PreparedConsumerFileReference, NtStatus> {
        // The domain must be registered to this manager, but File and Device projections may
        // not exist until after the consumer pool wait.
        io.owned_hosted_file_address(domain, file)?;
        if io.file(file).is_none_or(|record| {
            record.device_id != device || record.state != FileState::Open || record.close_deferred
        }) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let reference = io.retain_file_reference(file)?;
        Ok(PreparedConsumerFileReference {
            file,
            device,
            domain,
            reference,
        })
    }

    pub const fn identity(&self) -> HostedFileIdentity {
        self.identity
    }

    pub const fn device_registration(&self) -> HostedDevicePointerRegistration {
        self.device
    }

    /// Only the registered consumer-local address may appear in FileObject.DeviceObject.
    pub fn related_device_address<P>(&self, io: &IoManager<P>) -> Result<u64, NtStatus> {
        self.validate_live(io)?;
        Ok(self.device.address())
    }

    /// Resolve the current attachment-stack top, which may differ from the opening Device.
    /// The caller must supply a live Device pointer receipt in this File's consumer domain.
    pub fn related_top_device_address<P>(
        &self,
        io: &IoManager<P>,
        top: HostedDevicePointerRegistration,
    ) -> Result<u64, NtStatus> {
        self.validate_live(io)?;
        if top.domain() != self.identity.domain()
            || io.hosted_device_pointer_registration(top.domain(), top.address()) != Some(top)
        {
            return Err(NtStatus::INVALID_HANDLE);
        }
        if io.related_device_for_file(self.identity.file_id())? != top.device_id() {
            return Err(NtStatus::INVALID_DEVICE_REQUEST);
        }
        Ok(top.address())
    }

    pub fn pointer_reference_count(&self) -> usize {
        self.references.len()
    }

    pub fn opening_handle_is_open(&self) -> bool {
        self.handle_open
    }

    pub fn is_ready_to_retire(&self) -> bool {
        !self.handle_open && self.references.is_empty()
    }

    fn validate_live<P>(&self, io: &IoManager<P>) -> Result<(), NtStatus> {
        if !self.file_bound
            || !self.device_pointer_held
            || io.hosted_file_identity_at(
                self.identity.domain(),
                self.identity.file_id(),
                self.identity.address(),
            )? != Some(self.identity)
            || io.hosted_device_pointer_registration(self.device.domain(), self.device.address())
                != Some(self.device)
        {
            return Err(NtStatus::INVALID_HANDLE);
        }
        Ok(())
    }

    /// Called only after an authenticated, typed File-handle lookup. Retain the canonical File
    /// before returning a pointer; a failed acquisition never changes the local count.
    pub fn reference_by_handle<P>(
        &mut self,
        io: &mut IoManager<P>,
        identity: HostedFileIdentity,
    ) -> Result<u64, NtStatus> {
        if identity != self.identity || !self.handle_open {
            return Err(NtStatus::INVALID_HANDLE);
        }
        self.validate_live(io)?;
        self.retain(io)
    }

    /// `ObfReferenceObject` can duplicate a live pointer after the opening handle has closed.
    pub fn reference_by_pointer<P>(
        &mut self,
        io: &mut IoManager<P>,
        identity: HostedFileIdentity,
    ) -> Result<u64, NtStatus> {
        if identity != self.identity || self.references.is_empty() {
            return Err(NtStatus::INVALID_HANDLE);
        }
        self.validate_live(io)?;
        self.retain(io)
    }

    fn retain<P>(&mut self, io: &mut IoManager<P>) -> Result<u64, NtStatus> {
        self.references
            .try_reserve(1)
            .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        let owner = io.retain_file_reference(self.identity.file_id())?;
        self.references.push(owner);
        Ok(self.identity.address())
    }

    /// The caller closes the typed table handle first, then records that exact close here. This
    /// does not release pointer references or authorize freeing the consumer-local allocation.
    pub fn handle_closed(&mut self, identity: HostedFileIdentity) -> Result<(), NtStatus> {
        if identity != self.identity || !self.handle_open {
            return Err(NtStatus::INVALID_HANDLE);
        }
        self.handle_open = false;
        Ok(())
    }

    /// Release one pointer reference through its issuing manager. A failed checked release leaves
    /// the owner in the row, so neither the count nor the allocation can be retired prematurely.
    pub fn dereference<P>(
        &mut self,
        io: &mut IoManager<P>,
        identity: HostedFileIdentity,
    ) -> Result<(), NtStatus> {
        if identity != self.identity {
            return Err(NtStatus::INVALID_HANDLE);
        }
        let owner = self.references.last_mut().ok_or(NtStatus::INVALID_HANDLE)?;
        io.release_file_reference(owner)?;
        self.references.pop();
        Ok(())
    }

    /// Checked retirement is retryable: a publication lease may delay unbind, and a failed
    /// DeviceObject dereference retains its exact registration until it can be retried.
    pub fn retire<P>(&mut self, io: &mut IoManager<P>) -> Result<(), NtStatus> {
        if !self.is_ready_to_retire() || !self.device_pointer_held {
            return Err(NtStatus::DEVICE_BUSY);
        }
        if self.file_bound {
            if io.unbind_hosted_file_identity(self.identity)? != HostedFileUnbindOutcome::Removed {
                return Err(NtStatus::INVALID_HANDLE);
            }
            self.file_bound = false;
        }
        io.dereference_hosted_device_pointer(self.device)?;
        self.device_pointer_held = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        CreateOptions, DeviceCharacteristics, DeviceFlags, DeviceType, MockDriverBackend,
        MockObjectPort, ShareAccess,
    };
    use alloc::boxed::Box;
    use nt_types::{AccessMask, ClientId, HandleValue, NtPath};

    fn opened_canonical() -> (
        IoManager<MockObjectPort>,
        ClientId,
        HandleValue,
        FileId,
        DeviceId,
        crate::HostedDomainIdentity,
    ) {
        let mut io = IoManager::new(MockObjectPort::new());
        let client = io.register_client();
        let driver = io
            .create_driver(
                &NtPath::parse_str(r"\Driver\ConsumerProjection").unwrap(),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let path = NtPath::parse_str(r"\Device\ConsumerProjection").unwrap();
        let device = io
            .create_device(
                driver,
                Some(&path),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let handle = io
            .open(
                client,
                &path,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::empty(),
                0,
            )
            .unwrap();
        let file = io
            .reference_open_file(client, handle, AccessMask::empty())
            .unwrap()
            .0;
        let domain = io.register_hosted_domain();
        (io, client, handle, file, device, domain)
    }

    fn opened_with_handle() -> (
        IoManager<MockObjectPort>,
        ClientId,
        HandleValue,
        HostedFileIdentity,
        HostedDevicePointerRegistration,
    ) {
        let (mut io, client, handle, file, device, domain) = opened_canonical();
        let registration = io
            .bind_hosted_device_pointer(domain, 0x6000, device)
            .unwrap();
        let identity = io.bind_hosted_file_identity(domain, 0x5000, file).unwrap();
        (io, client, handle, identity, registration)
    }

    fn opened() -> (
        IoManager<MockObjectPort>,
        HostedFileIdentity,
        HostedDevicePointerRegistration,
    ) {
        let (io, _, _, identity, device) = opened_with_handle();
        (io, identity, device)
    }

    /// A root caller acquires exact File ownership before waiting for a consumer pool allocation.
    /// The prepared receipt must carry that one pointer reference across handle close, then
    /// publish it without making another reference from the closed handle.
    #[test]
    fn preacquired_file_reference_survives_close_before_consumer_projection() {
        let (mut io, client, handle, file, device, domain) = opened_canonical();
        let before = consumer_file_metadata(&io, file, device).unwrap();
        let prepared =
            ConsumerFileProjection::prepare_handle_reference(&mut io, file, device, domain)
                .expect("prepare must acquire the exact File before any pool wait");
        assert_eq!(io.file_reference_count(file), 1);

        io.close(client, handle).unwrap();
        assert_eq!(io.file(file).unwrap().state, FileState::ClosePending);
        assert_eq!(io.file_reference_count(file), 1);

        let device = io
            .bind_hosted_device_pointer(domain, 0x6000, device)
            .unwrap();
        let identity = prepared.bind_file_identity(&mut io, 0x5000).unwrap();

        let mut bytes = [0xa5; WDM_X64_FILE_OBJECT_SIZE];
        let mut projection = prepared
            .adopt(&mut io, identity, device, &mut bytes)
            .unwrap_or_else(|(status, _)| panic!("prepared File adoption failed: {status:?}"));
        assert_eq!(projection.pointer_reference_count(), 1);
        assert_eq!(io.file_reference_count(file), 1);
        assert!(!projection.is_ready_to_retire());
        assert_eq!(
            u64::from_le_bytes(bytes[0x08..0x10].try_into().unwrap()),
            device.address()
        );
        let flags = u32::from_le_bytes(bytes[0x50..0x54].try_into().unwrap());
        assert_eq!(flags & 0x1003e, before.mode.wdm_mode_flags().unwrap());

        projection.dereference(&mut io, identity).unwrap();
        projection.retire(&mut io).unwrap();
        io.pump();
        assert_eq!(io.file_reference_count(file), 0);
    }

    fn adopt_after_mode_change(close_before_adopt: bool) {
        let (mut io, client, handle, file, device, domain) = opened_canonical();
        let create_options = io.file(file).unwrap().create_options;
        let initial = io.set_owned_file_mode(client, file, device, nt_fs::FILE_WRITE_THROUGH)
            .unwrap();
        assert_eq!(initial.wdm_mode_flags(), Ok(0x10));
        let prepared = ConsumerFileProjection::prepare_handle_reference(
            &mut io, file, device, domain,
        ).unwrap();
        assert_eq!(io.file_reference_count(file), 1);
        assert!(io.hosted_file_identities(file).unwrap().is_empty());

        // A real SET16 can finish while this exact reference waits for its consumer pool.
        // There is no bound body for that publication to update yet. Both clearing the old
        // write-through flag and setting sequential mode must be visible after adoption.
        let latest = io.set_owned_file_mode(client, file, device, nt_fs::FILE_SEQUENTIAL_ONLY)
            .unwrap();
        assert_eq!(latest.wdm_mode_flags(), Ok(0x20));
        assert_eq!(io.file(file).unwrap().create_options, create_options);
        assert!(io.hosted_file_identities(file).unwrap().is_empty());
        if close_before_adopt {
            io.close(client, handle).unwrap();
            assert_eq!(io.file(file).unwrap().state, FileState::ClosePending);
            assert_eq!(io.file_reference_count(file), 1);
        }

        let registration = io.bind_hosted_device_pointer(domain, 0x6000, device).unwrap();
        let identity = prepared.bind_file_identity(&mut io, 0x5000).unwrap();
        let mut bytes = [0xa5; WDM_X64_FILE_OBJECT_SIZE];
        let mut projection = prepared.adopt(&mut io, identity, registration, &mut bytes)
            .unwrap_or_else(|(status, _)| panic!("prepared File adoption failed: {status:?}"));
        assert_eq!(projection.pointer_reference_count(), 1);
        assert_eq!(io.file_reference_count(file), 1);
        assert_eq!(projection.opening_handle_is_open(), !close_before_adopt);
        let flags = u32::from_le_bytes(bytes[0x50..0x54].try_into().unwrap());
        assert_eq!(flags & 0x1003e, latest.wdm_mode_flags().unwrap(),
            "new consumer FILE_OBJECT must publish the latest canonical mode");

        if !close_before_adopt {
            io.close(client, handle).unwrap();
            projection.handle_closed(identity).unwrap();
        }
        projection.dereference(&mut io, identity).unwrap();
        projection.retire(&mut io).unwrap();
        io.pump();
        assert_eq!(io.file_reference_count(file), 0);
    }

    #[test]
    fn prepared_consumer_adoption_uses_mode_set_before_binding() {
        adopt_after_mode_change(false);
    }

    #[test]
    fn prepared_consumer_adoption_preserves_latest_mode_after_last_handle_close() {
        adopt_after_mode_change(true);
    }

    #[test]
    fn immediate_prepared_and_direct_consumer_bodies_use_current_mode() {
        let (mut io, client, handle, file, device, domain) = opened_canonical();
        let current = io.set_owned_file_mode(client, file, device,
            nt_fs::FILE_WRITE_THROUGH | nt_fs::FILE_SEQUENTIAL_ONLY).unwrap();
        assert_eq!(current.wdm_mode_flags(), Ok(0x30));
        let prepared = ConsumerFileProjection::prepare_handle_reference(
            &mut io, file, device, domain,
        ).unwrap();
        let registration = io.bind_hosted_device_pointer(domain, 0x6000, device).unwrap();
        let identity = prepared.bind_file_identity(&mut io, 0x5000).unwrap();
        let mut direct = [0xa5; WDM_X64_FILE_OBJECT_SIZE];
        write_consumer_wdm_file_object(&io, identity, registration, &mut direct).unwrap();
        let mut adopted = [0xa5; WDM_X64_FILE_OBJECT_SIZE];
        let mut projection = prepared.adopt(&mut io, identity, registration, &mut adopted)
            .unwrap_or_else(|(status, _)| panic!("prepared File adoption failed: {status:?}"));
        for body in [&direct, &adopted] {
            let flags = u32::from_le_bytes(body[0x50..0x54].try_into().unwrap());
            assert_eq!(flags & 0x1003e, current.wdm_mode_flags().unwrap());
        }
        assert_eq!(io.file_reference_count(file), 1);
        io.close(client, handle).unwrap();
        projection.handle_closed(identity).unwrap();
        projection.dereference(&mut io, identity).unwrap();
        projection.retire(&mut io).unwrap();
        io.pump();
        assert_eq!(io.file_reference_count(file), 0);
    }

    #[test]
    fn second_prepared_reference_joins_one_projection_after_handle_close() {
        let (mut io, client, handle, file, device, domain) = opened_canonical();
        let first = ConsumerFileProjection::prepare_handle_reference(&mut io, file, device, domain).unwrap();
        let second = ConsumerFileProjection::prepare_handle_reference(&mut io, file, device, domain).unwrap();
        assert_eq!(io.file_reference_count(file), 2);
        io.close(client, handle).unwrap();
        let registration = io.bind_hosted_device_pointer(domain, 0x6000, device).unwrap();
        let identity = first.bind_file_identity(&mut io, 0x5000).unwrap();
        let mut bytes = [0xa5; WDM_X64_FILE_OBJECT_SIZE];
        let mut projection = first.adopt(&mut io, identity, registration, &mut bytes)
            .unwrap_or_else(|(status, _)| panic!("first adoption failed: {status:?}"));
        let pointer = second.adopt_existing(&mut io, &mut projection)
            .unwrap_or_else(|(status, _)| panic!("second adoption failed: {status:?}"));
        assert_eq!(pointer, 0x5000);
        assert_eq!(projection.pointer_reference_count(), 2);
        assert_eq!(io.file_reference_count(file), 2);
        assert!(!projection.is_ready_to_retire());
        projection.dereference(&mut io, identity).unwrap();
        projection.dereference(&mut io, identity).unwrap();
        projection.retire(&mut io).unwrap();
        io.pump();
        assert_eq!(io.file_reference_count(file), 0);
    }

    #[test]
    fn existing_projection_rejects_wrong_domain_and_manager_without_losing_owner() {
        let (mut io, client, handle, file, device, domain) = opened_canonical();
        let other_domain = io.register_hosted_domain();
        let first = ConsumerFileProjection::prepare_handle_reference(&mut io, file, device, domain).unwrap();
        let second = ConsumerFileProjection::prepare_handle_reference(&mut io, file, device, other_domain).unwrap();
        let registration = io.bind_hosted_device_pointer(domain, 0x6000, device).unwrap();
        let identity = first.bind_file_identity(&mut io, 0x5000).unwrap();
        let mut bytes = [0xa5; WDM_X64_FILE_OBJECT_SIZE];
        let mut projection = first.adopt(&mut io, identity, registration, &mut bytes)
            .unwrap_or_else(|(status, _)| panic!("first adoption failed: {status:?}"));
        let mut foreign_manager = IoManager::new(MockObjectPort::new());
        let (status, second) = second.adopt_existing(&mut foreign_manager, &mut projection).unwrap_err();
        assert_eq!(status, NtStatus::INVALID_PARAMETER);
        let (status, second) = second.adopt_existing(&mut io, &mut projection).unwrap_err();
        assert_eq!(status, NtStatus::INVALID_HANDLE);
        assert_eq!(io.file_reference_count(file), 2);
        assert_eq!(projection.pointer_reference_count(), 1);
        second.release(&mut io).unwrap_or_else(|(status, _)| panic!("release failed: {status:?}"));
        io.close(client, handle).unwrap();
        projection.handle_closed(identity).unwrap();
        projection.dereference(&mut io, identity).unwrap();
        projection.retire(&mut io).unwrap();
        io.pump();
        assert_eq!(io.file_reference_count(file), 0);
    }

    #[test]
    fn prepared_reference_preserves_owner_on_wrong_manager() {
        let (mut io, client, handle, file, device, domain) = opened_canonical();
        let mut bytes = [0xa5; WDM_X64_FILE_OBJECT_SIZE];
        let prepared =
            ConsumerFileProjection::prepare_handle_reference(&mut io, file, device, domain)
                .unwrap();
        let registration = io
            .bind_hosted_device_pointer(domain, 0x6000, device)
            .unwrap();
        let identity = prepared.bind_file_identity(&mut io, 0x5000).unwrap();
        let mut other = IoManager::new(MockObjectPort::new());
        let (status, prepared) =
            match prepared.adopt(&mut other, identity, registration, &mut bytes) {
                Err(failure) => failure,
                Ok(_) => panic!("foreign I/O Manager adopted another manager's File"),
            };
        assert_eq!(status, NtStatus::INVALID_PARAMETER);
        assert_eq!(io.file_reference_count(file), 1);
        assert!(bytes.iter().all(|byte| *byte == 0xa5));

        io.close(client, handle).unwrap();
        let mut projection = prepared
            .adopt(&mut io, identity, registration, &mut bytes)
            .unwrap_or_else(|(status, _)| panic!("original manager refused owner: {status:?}"));
        assert_eq!(io.file_reference_count(file), 1);
        projection.dereference(&mut io, identity).unwrap();
        projection.retire(&mut io).unwrap();
        io.pump();
        assert_eq!(io.file_reference_count(file), 0);
    }

    #[test]
    fn preparation_rejects_foreign_domain_and_wrong_device_without_a_pin() {
        let (mut io, _, _, identity, device) = opened_with_handle();
        let mut other = IoManager::new(MockObjectPort::new());
        let foreign_domain = other.register_hosted_domain();
        assert_ne!(foreign_domain, identity.domain());
        assert!(ConsumerFileProjection::prepare_handle_reference(
            &mut io,
            identity.file_id(),
            device.device_id(),
            foreign_domain,
        )
        .is_err());
        assert_eq!(io.file_reference_count(identity.file_id()), 0);

        let driver = io.device(device.device_id()).unwrap().driver_id;
        let wrong_device = io
            .create_device(
                driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        assert!(ConsumerFileProjection::prepare_handle_reference(
            &mut io,
            identity.file_id(),
            wrong_device,
            identity.domain(),
        )
        .is_err());
        assert_eq!(io.file_reference_count(identity.file_id()), 0);
    }

    #[test]
    fn prepared_adoption_rejects_mismatched_and_stale_bindings_without_losing_owner() {
        let (mut io, client, handle, file, device, domain) = opened_canonical();
        let prepared =
            ConsumerFileProjection::prepare_handle_reference(&mut io, file, device, domain)
                .unwrap();
        io.close(client, handle).unwrap();
        let identity = prepared.bind_file_identity(&mut io, 0x5000).unwrap();
        let registration = io
            .bind_hosted_device_pointer(domain, 0x6000, device)
            .unwrap();
        let foreign_domain = io.register_hosted_domain();
        let foreign = io
            .bind_hosted_device_pointer(foreign_domain, 0x7000, device)
            .unwrap();
        let driver = io.device(device).unwrap().driver_id;
        let wrong_device = io
            .create_device(
                driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let wrong = io
            .bind_hosted_device_pointer(domain, 0x8000, wrong_device)
            .unwrap();
        let mut bytes = [0xa5; WDM_X64_FILE_OBJECT_SIZE];
        let (status, prepared) = prepared
            .adopt(&mut io, identity, foreign, &mut bytes)
            .err()
            .unwrap();
        assert_eq!(status, NtStatus::INVALID_HANDLE);
        let (status, prepared) = prepared
            .adopt(&mut io, identity, wrong, &mut bytes)
            .err()
            .unwrap();
        assert_eq!(status, NtStatus::INVALID_HANDLE);
        assert_eq!(
            io.unbind_hosted_file_identity(identity),
            Ok(HostedFileUnbindOutcome::Removed)
        );
        let replacement = prepared.bind_file_identity(&mut io, 0x5000).unwrap();
        assert_ne!(identity, replacement);
        let (status, prepared) = prepared
            .adopt(&mut io, identity, registration, &mut bytes)
            .err()
            .unwrap();
        assert_eq!(status, NtStatus::INVALID_HANDLE);
        assert_eq!(io.file_reference_count(file), 1);
        assert!(bytes.iter().all(|byte| *byte == 0xa5));

        let mut projection = prepared
            .adopt(&mut io, replacement, registration, &mut bytes)
            .unwrap_or_else(|(status, _)| panic!("valid replacement refused: {status:?}"));
        assert_eq!(projection.pointer_reference_count(), 1);
        projection.dereference(&mut io, replacement).unwrap();
        projection.retire(&mut io).unwrap();
        io.pump();
        assert_eq!(io.file_reference_count(file), 0);
    }

    #[test]
    fn provider_context_is_opaque_to_consumer_file_metadata() {
        let (mut io, identity, device) = opened();
        io.file_mut(identity.file_id()).unwrap().driver_context = Some(0xdead_beef);
        let metadata = consumer_file_metadata(&io, identity.file_id(), device.device_id()).unwrap();
        assert!(!metadata.file_name.is_empty());
        assert_eq!(metadata.create_options, CreateOptions::empty().bits());
        assert_eq!(
            io.file(identity.file_id()).unwrap().driver_context,
            Some(0xdead_beef)
        );

        let mut projection = ConsumerFileProjection::new(&mut io, identity, device).unwrap();
        assert_eq!(
            projection.reference_by_handle(&mut io, identity),
            Ok(identity.address())
        );
        projection.handle_closed(identity).unwrap();
        assert!(!projection.is_ready_to_retire());
        projection.dereference(&mut io, identity).unwrap();
        projection.retire(&mut io).unwrap();
    }

    #[test]
    fn consumer_file_body_uses_local_device_and_never_provider_context() {
        let (mut io, identity, device) = opened();
        io.file_mut(identity.file_id()).unwrap().driver_context = Some(0xdead_beef);
        let mut bytes = [0xa5; WDM_X64_FILE_OBJECT_SIZE];
        write_consumer_wdm_file_object(&io, identity, device, &mut bytes).unwrap();
        let word = |offset| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        assert_eq!(word(0x08), device.address());
        assert_eq!(word(0x18), 0);
        assert_eq!(word(0x98 + 8), identity.address() + 0x98 + 8);
        assert_eq!(word(0x98 + 0x10), identity.address() + 0x98 + 8);
        assert_eq!(bytes[0x98], 0); // NotificationEvent
        assert_eq!(u32::from_le_bytes(bytes[0x9c..0xa0].try_into().unwrap()), 1);
        assert_eq!(u16::from_le_bytes(bytes[0..2].try_into().unwrap()), 5);
    }

    #[test]
    fn stale_file_binding_cannot_modify_consumer_file_body() {
        let (mut io, stale, device) = opened();
        assert_eq!(
            io.unbind_hosted_file_identity(stale),
            Ok(HostedFileUnbindOutcome::Removed)
        );
        let current = io
            .bind_hosted_file_identity(stale.domain(), stale.address(), stale.file_id())
            .unwrap();
        assert_ne!(stale, current);
        let mut bytes = [0xa5; WDM_X64_FILE_OBJECT_SIZE];
        assert_eq!(
            write_consumer_wdm_file_object(&io, stale, device, &mut bytes),
            Err(NtStatus::INVALID_HANDLE),
        );
        assert!(bytes.iter().all(|byte| *byte == 0xa5));
        write_consumer_wdm_file_object(&io, current, device, &mut bytes).unwrap();
        assert_eq!(
            u64::from_le_bytes(bytes[0x08..0x10].try_into().unwrap()),
            device.address()
        );
    }

    #[test]
    fn stale_file_binding_cannot_authorize_consumer_projection() {
        let (mut io, stale, device) = opened();
        assert_eq!(
            io.unbind_hosted_file_identity(stale),
            Ok(HostedFileUnbindOutcome::Removed),
        );
        let current = io
            .bind_hosted_file_identity(stale.domain(), stale.address(), stale.file_id())
            .unwrap();
        assert_ne!(stale, current);
        assert_eq!(
            ConsumerFileProjection::new(&mut io, stale, device).err(),
            Some(NtStatus::INVALID_PARAMETER),
        );
        assert_eq!(io.hosted_device_pointer_count(device), Ok(0));
        assert_eq!(
            consumer_file_metadata(&io, FileId::NULL, device.device_id()).err(),
            Some(NtStatus::INVALID_HANDLE),
        );
        assert_eq!(
            consumer_file_metadata(&io, current.file_id(), DeviceId::NULL).err(),
            Some(NtStatus::INVALID_HANDLE),
        );
    }

    #[test]
    fn handle_close_does_not_retire_referenced_projection() {
        let (mut io, identity, device) = opened();
        let mut projection = ConsumerFileProjection::new(&mut io, identity, device).unwrap();
        assert_eq!(projection.related_device_address(&io), Ok(0x6000));
        assert_eq!(io.hosted_device_pointer_count(device), Ok(1));
        assert_eq!(
            projection.reference_by_handle(&mut io, identity),
            Ok(0x5000)
        );
        assert_eq!(io.file_reference_count(identity.file_id()), 1);
        projection.handle_closed(identity).unwrap();
        assert!(!projection.is_ready_to_retire());
        assert_eq!(
            projection.reference_by_handle(&mut io, identity),
            Err(NtStatus::INVALID_HANDLE)
        );
        assert_eq!(
            projection.reference_by_pointer(&mut io, identity),
            Ok(0x5000)
        );
        assert_eq!(io.file_reference_count(identity.file_id()), 2);
        projection.dereference(&mut io, identity).unwrap();
        assert!(!projection.is_ready_to_retire());
        projection.dereference(&mut io, identity).unwrap();
        assert!(projection.is_ready_to_retire());
        assert_eq!(io.file_reference_count(identity.file_id()), 0);
        assert_eq!(
            projection.dereference(&mut io, identity),
            Err(NtStatus::INVALID_HANDLE)
        );
        projection.retire(&mut io).unwrap();
        assert_eq!(io.hosted_device_pointer_count(device), Ok(0));
        assert_eq!(
            io.hosted_file_by_identity(identity.domain(), identity.address()),
            None
        );
    }

    #[test]
    fn related_device_tracks_attachment_top_and_exact_consumer_receipt() {
        let (mut io, identity, opening_device) = opened();
        let base = opening_device.device_id();
        let driver = io.device(base).unwrap().driver_id;
        let top = io
            .create_device(
                driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let mut projection =
            ConsumerFileProjection::new(&mut io, identity, opening_device).unwrap();
        assert_eq!(
            projection.related_top_device_address(&io, opening_device),
            Ok(opening_device.address()),
        );
        io.attach_device_to_stack(top, base).unwrap();
        let top_pointer = io
            .bind_hosted_device_pointer(identity.domain(), 0x7000, top)
            .unwrap();
        assert_eq!(
            projection.related_top_device_address(&io, opening_device),
            Err(NtStatus::INVALID_DEVICE_REQUEST),
        );
        assert_eq!(
            projection.related_top_device_address(&io, top_pointer),
            Ok(0x7000)
        );
        let other_domain = io.register_hosted_domain();
        let foreign = io
            .bind_hosted_device_pointer(other_domain, 0x8000, top)
            .unwrap();
        assert_eq!(
            projection.related_top_device_address(&io, foreign),
            Err(NtStatus::INVALID_HANDLE),
        );
        io.unregister_hosted_device_pointer(top_pointer).unwrap();
        assert_eq!(
            projection.related_top_device_address(&io, top_pointer),
            Err(NtStatus::INVALID_HANDLE),
        );
        projection.handle_closed(identity).unwrap();
        projection.retire(&mut io).unwrap();
    }

    #[test]
    fn named_device_file_reference_survives_handle_close_and_resolves_current_top() {
        let (mut io, identity, opening_device) = opened();
        let base = opening_device.device_id();
        let driver = io.device(base).unwrap().driver_id;
        let top = io
            .create_device(
                driver,
                None,
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let mut file = ConsumerFileProjection::new(&mut io, identity, opening_device).unwrap();
        file.reference_by_handle(&mut io, identity).unwrap();
        file.handle_closed(identity).unwrap();
        assert!(!file.is_ready_to_retire());

        io.attach_device_to_stack(top, base).unwrap();
        let top_pointer = io
            .bind_hosted_device_pointer(identity.domain(), 0x7000, top)
            .unwrap();
        assert_eq!(
            file.related_top_device_address(&io, opening_device),
            Err(NtStatus::INVALID_DEVICE_REQUEST),
        );
        assert_eq!(
            file.related_top_device_address(&io, top_pointer),
            Ok(0x7000)
        );
        file.dereference(&mut io, identity).unwrap();
        assert!(file.is_ready_to_retire());
        file.retire(&mut io).unwrap();
    }

    #[test]
    fn stale_generation_cannot_mutate_replacement_projection() {
        let (mut io, first, device) = opened();
        let mut projection = ConsumerFileProjection::new(&mut io, first, device).unwrap();
        let second = {
            let domain = io.register_hosted_domain();
            io.bind_hosted_file_identity(domain, first.address(), first.file_id())
                .unwrap()
        };
        assert_ne!(first, second);
        assert_eq!(
            projection.reference_by_handle(&mut io, second),
            Err(NtStatus::INVALID_HANDLE)
        );
        assert_eq!(
            projection.handle_closed(second),
            Err(NtStatus::INVALID_HANDLE)
        );
        assert_eq!(
            projection.dereference(&mut io, second),
            Err(NtStatus::INVALID_HANDLE)
        );
        assert_eq!(projection.pointer_reference_count(), 0);
        assert!(!projection.is_ready_to_retire());
    }

    #[test]
    fn retained_owner_release_requires_exact_consumer_domain_after_handle_close() {
        let (mut io, identity, device) = opened();
        let mut projection = ConsumerFileProjection::new(&mut io, identity, device).unwrap();
        projection.reference_by_handle(&mut io, identity).unwrap();
        projection.handle_closed(identity).unwrap();

        let foreign_domain = io.register_hosted_domain();
        let foreign = io
            .bind_hosted_file_identity(foreign_domain, identity.address(), identity.file_id())
            .unwrap();
        let references = io.file_reference_count(identity.file_id());
        assert_eq!(
            projection.dereference(&mut io, foreign),
            Err(NtStatus::INVALID_HANDLE)
        );
        assert_eq!(projection.pointer_reference_count(), 1);
        assert_eq!(io.file_reference_count(identity.file_id()), references);
        assert_eq!(io.hosted_device_pointer_count(device), Ok(1));

        // Retirement is legitimately pending until this already-owned pointer is released.
        assert_eq!(projection.retire(&mut io), Err(NtStatus::DEVICE_BUSY));
        projection.dereference(&mut io, identity).unwrap();
        projection.retire(&mut io).unwrap();
        assert_eq!(projection.pointer_reference_count(), 0);
        assert_eq!(io.file_reference_count(identity.file_id()), references - 1);
        assert_eq!(io.hosted_device_pointer_count(device), Ok(0));
        assert_eq!(
            io.hosted_file_by_identity(identity.domain(), identity.address()),
            None
        );
        assert_eq!(
            io.hosted_file_by_identity(foreign_domain, identity.address()),
            Some(identity.file_id())
        );
    }

    #[test]
    fn device_projection_cannot_retire_while_file_projection_is_live() {
        let (mut io, identity, device) = opened();
        let mut projection = ConsumerFileProjection::new(&mut io, identity, device).unwrap();
        assert_eq!(
            io.unregister_hosted_device_pointer(device),
            Err(NtStatus::DEVICE_BUSY)
        );
        projection.handle_closed(identity).unwrap();
        projection.retire(&mut io).unwrap();
        io.unregister_hosted_device_pointer(device).unwrap();
    }

    #[test]
    fn file_publication_lease_delays_projection_retirement() {
        let (mut io, identity, device) = opened();
        let mut projection = ConsumerFileProjection::new(&mut io, identity, device).unwrap();
        let mut lease = io.lease_hosted_file_identity(identity).unwrap();
        projection.handle_closed(identity).unwrap();
        assert_eq!(projection.retire(&mut io), Err(NtStatus::DELETE_PENDING));
        assert_eq!(io.hosted_device_pointer_count(device), Ok(1));
        io.release_hosted_file_publication(&mut lease).unwrap();
        projection.retire(&mut io).unwrap();
    }

    #[test]
    fn mismatched_device_binding_cannot_authorize_file_pointer() {
        let (mut io, identity, device) = opened();
        let other_domain = io.register_hosted_domain();
        let foreign = io
            .bind_hosted_device_pointer(other_domain, 0x6000, device.device_id())
            .unwrap();
        assert_eq!(
            ConsumerFileProjection::new(&mut io, identity, foreign).err(),
            Some(NtStatus::INVALID_PARAMETER),
        );
        assert_eq!(io.hosted_device_pointer_count(foreign), Ok(0));
    }
}
