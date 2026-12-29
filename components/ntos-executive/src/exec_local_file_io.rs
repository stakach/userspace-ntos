//! Retained completion and FILE_OBJECT lifetime for local filesystem operations.

use super::*;

/// Pin the admitted local body across user-memory probes without borrowing the handler.
/// A later pending operation acquires its own reference before this temporary pin is released.
pub(super) struct LocalFileIoReference {
    handler: *mut ExecNtHandler,
    file_object: LocalFileObject,
}

impl Drop for LocalFileIoReference {
    fn drop(&mut self) {
        // The serialized handler outlives this syscall-local guard; no borrow crosses a callback.
        unsafe { (&mut *self.handler).release_local_file_io_reference(self.file_object) };
    }
}

impl ExecNtHandler {
    /// The handler must remain at this address until the syscall-local guard is dropped.
    pub(super) unsafe fn capture_local_file_io_reference(
        &mut self,
        file_object: LocalFileObject,
    ) -> Result<LocalFileIoReference, u32> {
        self.retain_local_file_io_reference(file_object)?;
        Ok(LocalFileIoReference { handler: self, file_object })
    }

    pub(super) unsafe fn reserved_local_file_io_id(&self) -> Result<u64, u32> {
        let pending = &*core::ptr::addr_of!(PENDING_FILE_IO);
        self.pending_file_io_reservation
            .and_then(|reservation| pending.local_operation_id(reservation))
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)
    }

    pub(super) unsafe fn reserve_local_file_io_delivery(&mut self) -> Result<u64, u32> {
        // Inline asynchronous operations also need a parked reply if delivery must retry.
        if REPLY_MAIN_SLOT.load(Ordering::Relaxed) == 0
            || !wait_reply_pool_has_free()
            || !self.reserve_pending_file_io_owner()
        {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        self.reserved_local_file_io_id()
    }

    /// Claim both the primary delivery row and Basic sidecar capacity before File retain/reset.
    pub(super) unsafe fn reserve_local_basic_file_io_delivery(&mut self) -> Result<u64, u32> {
        if REPLY_MAIN_SLOT.load(Ordering::Relaxed) == 0
            || !wait_reply_pool_has_free()
            || !self.reserve_basic_file_io_owner()
        {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let primary = self.pending_basic_primary_reservation.as_ref()
            .expect("accepted Basic SET lost its primary claim");
        (&*core::ptr::addr_of!(PENDING_FILE_IO))
            .basic_primary_local_operation_id(primary)
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)
    }

    pub(super) unsafe fn begin_retained_local_file_io(
        &mut self,
        file_object: LocalFileObject,
    ) -> Result<u64, u32> {
        let request_id = self.reserve_local_file_io_delivery()?;
        self.begin_local_file_io(file_object)?;
        Ok(request_id)
    }

    pub(super) unsafe fn begin_referenced_local_file_io(
        &mut self,
        reference: &LocalFileIoReference,
    ) -> Result<u64, u32> {
        self.validate_local_file_io_reference(reference)?;
        let request_id = self.reserve_local_file_io_delivery()?;
        self.begin_local_file_io_from_reference(reference)?;
        Ok(request_id)
    }

    fn validate_local_file_io_reference(
        &mut self,
        reference: &LocalFileIoReference,
    ) -> Result<(), u32> {
        if !core::ptr::eq(reference.handler, self as *mut Self) {
            return Err(nt_fs::STATUS_INVALID_HANDLE);
        }
        Ok(())
    }

    fn begin_local_file_io_from_reference(
        &mut self,
        reference: &LocalFileIoReference,
    ) -> Result<(), u32> {
        self.validate_local_file_io_reference(reference)?;
        match reference.file_object {
            LocalFileObject::Overlay(file_id) => unsafe {
                return crate::writable_fs::begin_referenced_file_io(file_id);
            },
            LocalFileObject::ReadonlyFile(object_id) => {
                self.readonly_file_opens.retain_referenced_io(object_id)?;
            }
        }
        if let Err(status) = self.set_local_file_object_signaled(reference.file_object, false) {
            self.release_local_file_io_reference(reference.file_object);
            return Err(status);
        }
        Ok(())
    }

    pub(super) unsafe fn reserve_local_file_io_output(
        &mut self,
        capacity: usize,
    ) -> Result<u64, u32> {
        let _durable = allocator::enter_durable();
        let request_id = self.reserve_local_file_io_delivery()?;
        (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO)).reserve_local_output(
            self.pending_file_io_reservation
                .expect("local output lost its reservation"),
            capacity,
        )?;
        Ok(request_id)
    }

    pub(super) unsafe fn begin_retained_local_buffered_io(
        &mut self,
        file_object: LocalFileObject,
        capacity: usize,
    ) -> Result<u64, u32> {
        let request_id = self.reserve_local_file_io_output(capacity)?;
        self.begin_local_file_io(file_object)?;
        Ok(request_id)
    }

    pub(super) unsafe fn begin_referenced_local_buffered_io(
        &mut self,
        reference: &LocalFileIoReference,
        capacity: usize,
    ) -> Result<u64, u32> {
        self.validate_local_file_io_reference(reference)?;
        let request_id = self.reserve_local_file_io_output(capacity)?;
        self.begin_local_file_io_from_reference(reference)?;
        Ok(request_id)
    }

    pub(super) unsafe fn read_retained_fat_file(
        &mut self,
        object_id: u32,
        first_cluster: u32,
        file_size: u32,
        synchronous: bool,
        plan: nt_io_manager::BoundedFileReadPlan,
    ) -> (u32, usize) {
        let read = if plan.transfer_len() == 0 {
            0
        } else {
            let Some(fs) = exec_fs() else {
                return (STATUS_DEVICE_NOT_READY, 0);
            };
            let output = (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                .reserved_local_output_mut(
                    self.pending_file_io_reservation
                        .expect("FAT read lost its output reservation"),
                )
                .expect("FAT read lost its reserved output");
            assert_eq!(output.len(), plan.transfer_len());
            // FAT reads poll the device and copy its DMA buffer without pumping other requests.
            fat_read_file_range(
                &fs,
                first_cluster,
                file_size,
                u32::try_from(plan.offset()).expect("nonempty FAT extent exceeds ULONG"),
                output,
            )
        };
        let completed = plan
            .complete(synchronous, read)
            .expect("FAT reader exceeded its admitted extent");
        if let Some(position) = completed.position {
            self.readonly_file_opens
                .get_mut(object_id)
                .expect("retained FAT File disappeared during read")
                .current_offset = position;
        }
        (completed.status, completed.information)
    }

    fn set_local_file_object_signaled(
        &mut self,
        file_object: LocalFileObject,
        signaled: bool,
    ) -> Result<(), u32> {
        match file_object {
            LocalFileObject::ReadonlyFile(object_id) => {
                self.readonly_file_opens.set_signaled(object_id, signaled)
            }
            LocalFileObject::Overlay(file_id) => unsafe {
                crate::writable_fs::set_file_signaled(file_id, signaled)
            },
        }
    }

    pub(super) fn begin_local_file_io(&mut self, file_object: LocalFileObject) -> Result<(), u32> {
        if let LocalFileObject::Overlay(file_id) = file_object {
            unsafe {
                return crate::writable_fs::begin_file_io(file_id);
            }
        }
        self.retain_local_file_io_reference(file_object)?;
        if let Err(status) = self.set_local_file_object_signaled(file_object, false) {
            self.release_local_file_io_reference(file_object);
            return Err(status);
        }
        Ok(())
    }

    /// Retain a File for a fast operation that must leave its event state untouched.
    pub(super) fn retain_local_file_io_reference(
        &mut self,
        file_object: LocalFileObject,
    ) -> Result<(), u32> {
        match file_object {
            LocalFileObject::ReadonlyFile(object_id) => {
                self.readonly_file_opens.retain_io(object_id)
            }
            LocalFileObject::Overlay(file_id) => unsafe {
                crate::writable_fs::retain_io_reference(file_id)
            },
        }
    }

    pub(crate) fn release_local_file_io_reference(&mut self, file_object: LocalFileObject) {
        self.try_release_local_file_io_reference(file_object)
            .expect("local pending I/O lost its FILE_OBJECT reference");
    }

    pub(crate) fn try_release_local_file_io_reference(
        &mut self,
        file_object: LocalFileObject,
    ) -> Result<(), u32> {
        match file_object {
            LocalFileObject::ReadonlyFile(object_id) => {
                self.readonly_file_opens.release_io(object_id)
            }
            LocalFileObject::Overlay(file_id) => unsafe {
                crate::writable_fs::release_io_reference(file_id)
            },
        }
    }

    pub(crate) fn signal_local_file_completion(&mut self, file_object: LocalFileObject) -> u32 {
        match self.set_local_file_object_signaled(file_object, true) {
            Ok(()) => {
                unsafe {
                    let _ = wait_wake_dispatcher_set(self);
                }
                nt_fs::STATUS_SUCCESS
            }
            Err(status) => status,
        }
    }

    pub(super) fn stage_terminal_local_file_io(
        &mut self,
        request_id: u64,
        major: u8,
        file_object: LocalFileObject,
        synchronous: bool,
        event_obj_idx: u64,
        tid: u64,
        apc_routine: u64,
        apc_context: u64,
        iosb: u64,
        status: u32,
        information: u64,
        completion_port_suppressed: bool,
    ) {
        // Delivery may wait, but its original inline completion policy must not change.
        let publish = nt_io_completion::file_io_status_publishes_completion(status, true);
        assert!(self.pending_file_io_transfer.is_none());
        assert!(self.pending_file_io_reservation.is_some());
        self.pending_file_io_transfer = Some(nt_io_manager::PendingFileIo {
            route: PendingFileRoute::Local(file_object),
            irp_id: request_id,
            major,
            operation: nt_io_manager::PendingFileIoOperation::OwnedInline(
                nt_io_manager::PendingOwnedInline {
                    status,
                    information,
                },
            ),
            pi: self.pi as u32,
            tid,
            badge: self.current_badge,
            iosb_va: if publish { iosb } else { 0 },
            apc_routine: if publish { apc_routine } else { 0 },
            apc_context,
            completion_port_suppressed,
            publish_iocp: publish && self.local_operation_publishes_iocp(file_object, apc_routine),
            signal_file: publish && (synchronous || event_obj_idx == u64::MAX),
            event_obj_idx: if publish { event_obj_idx } else { u64::MAX },
            ..nt_io_manager::PendingFileIo::default()
        });
        // Even an asynchronous FILE_OBJECT completed inline: return its real terminal status
        // through this request's parked reply, not a fabricated asynchronous operation result.
        self.pending_file_io_wait = true;
    }

    pub(super) fn stage_terminal_local_buffered_io(
        &mut self,
        request_id: u64,
        major: u8,
        file_object: LocalFileObject,
        synchronous: bool,
        event_obj_idx: u64,
        apc_routine: u64,
        apc_context: u64,
        iosb: u64,
        status: u32,
        information: u64,
        completion_port_suppressed: bool,
        output_va: u64,
        output_len: u32,
    ) {
        self.stage_terminal_local_file_io(
            request_id,
            major,
            file_object,
            synchronous,
            event_obj_idx,
            self.current_tid,
            apc_routine,
            apc_context,
            iosb,
            status,
            information,
            completion_port_suppressed,
        );
        let pending = self
            .pending_file_io_transfer
            .as_mut()
            .expect("local buffered result lost its delivery owner");
        pending.operation = nt_io_manager::PendingFileIoOperation::LocalBuffered(
            nt_io_manager::PendingLocalBuffered {
                status,
                information,
            },
        );
        pending.output_va = output_va;
        pending.output_len = output_len;
    }

    pub(super) fn complete_local_directory_query(
        &mut self,
        args: &[u64],
        request_id: u64,
        file_object: LocalFileObject,
        synchronous: bool,
        event_obj_idx: u64,
        result: nt_fs::DirectoryQueryResult,
    ) -> u32 {
        let output_len = nt_ulong_arg(args[6]);
        assert!(
            result.information <= output_len as usize,
            "directory output exceeds admitted buffer"
        );
        self.stage_terminal_local_buffered_io(
            request_id,
            major::IRP_MJ_DIRECTORY_CONTROL,
            file_object,
            synchronous,
            event_obj_idx,
            args[2],
            args[3],
            args[4],
            result.status,
            result.information as u64,
            nt_io_completion::io_event_suppresses_completion_port(args[1]),
            args[5],
            output_len,
        );
        STATUS_PENDING
    }

    /// No filesystem call or table borrow crosses user-memory admission. An accepted prefix is
    /// committed page by page, so a refused destination page cannot replay an earlier copy.
    pub(crate) unsafe fn deliver_local_buffered_output(
        &mut self,
        slot: usize,
        mut pending: nt_io_manager::PendingFileIo,
    ) -> Result<nt_io_manager::PendingFileIo, ()> {
        let settled =
            nt_io_manager::IO_DELIVERY_BUFFER_PUBLISHED | nt_io_manager::IO_DELIVERY_OUTPUT_FAULTED;
        if pending.consumer_abandoned || pending.delivery_state & settled != 0 {
            return Ok(pending);
        }
        let (status, information) = pending
            .owned_terminal_result()
            .expect("buffered local output has no terminal result");
        let length = if nt_io_completion::file_io_status_copies_output(status) {
            u32::try_from(information).expect("local buffered result exceeds ULONG")
        } else {
            0
        };
        let mut work = [0u8; 4096];
        while pending.output_offset < length {
            let (address, available) = segmented_transfer::pending_output_piece(
                &pending, pending.output_offset, (length - pending.output_offset) as usize,
            )
            .expect("admitted local buffer address overflow");
            let chunk = available.min(4096 - (address as usize & 4095));
            let copied = (&*core::ptr::addr_of!(PENDING_FILE_IO))
                .copy_local_output_bytes_exact(
                    slot,
                    pending.irp_id,
                    pending.output_offset as usize,
                    &mut work[..chunk],
                )
                .expect("local buffered output lost its exact bytes");
            assert_eq!(copied, chunk);
            match self.process_memory_write_checked(pending.pi as usize, address, &work[..chunk]) {
                Ok(()) => {
                    (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                        .advance_output_exact(slot, pending.irp_id, chunk as u32, length)
                        .expect("local buffered output lost its progress owner");
                }
                Err(nt_address_space::copy::MemoryCopyFailure::Retry(_)) => return Err(()),
                Err(nt_address_space::copy::MemoryCopyFailure::UserFault(status)) => {
                    (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                        .settle_local_output_fault_exact(
                            slot,
                            pending.irp_id,
                            pending.output_va,
                            status,
                        )
                        .expect("local buffered output lost its fault owner");
                    break;
                }
            }
            pending = (&*core::ptr::addr_of!(PENDING_FILE_IO))
                .get(slot)
                .expect("local buffered output owner disappeared");
        }
        if length == 0 {
            (&mut *core::ptr::addr_of_mut!(PENDING_FILE_IO))
                .advance_output_exact(slot, pending.irp_id, 0, 0)
                .expect("local empty output lost its settlement owner");
        }
        Ok((&*core::ptr::addr_of!(PENDING_FILE_IO))
            .get(slot)
            .expect("local buffered output owner disappeared"))
    }
}
