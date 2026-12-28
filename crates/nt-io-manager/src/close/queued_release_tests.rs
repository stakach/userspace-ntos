use super::*;
use alloc::{boxed::Box, rc::Rc, vec::Vec};
use core::cell::{Cell, RefCell};
use nt_types::{NtPath, UnicodeString};

use crate::{
    CreateOptions, CreateParameters, DeviceCharacteristics, DeviceFlags, DeviceType,
    DispatchContext, DispatchOutcome, DispatchTarget, DriverCompletion, DriverDispatchBackend,
    DriverPeerId, ExternalDispatchResult, IrpProjection, MajorFunctionTable, MockObjectPort,
    ShareAccess,
};
use crate::owned_file_lifecycle::FileLifecycleOutcome;

struct RecordingBackend {
    majors: Rc<RefCell<Vec<u8>>>,
    cancels: Rc<Cell<usize>>,
    pending_create: bool,
}

impl DriverDispatchBackend for RecordingBackend {
    fn dispatch_irp(
        &mut self,
        _context: DispatchContext<'_>,
        irp: &IrpProjection,
    ) -> Result<DispatchOutcome, NtStatus> {
        self.majors.borrow_mut().push(irp.major);
        if irp.major == major::IRP_MJ_CREATE && self.pending_create {
            return Ok(DispatchOutcome::Pending);
        }
        Ok(DispatchOutcome::Completed {
            status: NtStatus::SUCCESS,
            information: 0,
            file_context: (irp.major == major::IRP_MJ_CREATE).then_some(0x1234),
        })
    }

    fn cancel_irp(&mut self, _irp: IrpId) -> Result<(), NtStatus> {
        self.cancels.set(self.cancels.get() + 1);
        Ok(())
    }

    fn poll_completion(&mut self) -> Option<DriverCompletion> {
        None
    }

    fn acknowledge_completion(&mut self, _irp: IrpId) -> Result<(), NtStatus> {
        Ok(())
    }
}

fn external_file(
    pending_create: bool,
    peer: bool,
) -> (
    IoManager<MockObjectPort>,
    ClientId,
    FileId,
    Rc<RefCell<Vec<u8>>>,
    Rc<Cell<usize>>,
    ExternalDispatchResult,
) {
    let mut io = IoManager::new(MockObjectPort::new());
    let client = io.register_client();
    let majors = Rc::new(RefCell::new(Vec::new()));
    let cancels = Rc::new(Cell::new(0));
    let backend = Box::new(RecordingBackend {
        majors: majors.clone(),
        cancels: cancels.clone(),
        pending_create,
    });
    let name = NtPath::parse_str(r"\Driver\QueuedRelease").unwrap();
    let driver = if peer {
        io.enable_owned_peer_file_lifecycle().unwrap();
        let mut dispatch = MajorFunctionTable::new();
        dispatch.set_all(DispatchTarget::DriverPeer(DriverPeerId(0)));
        io.create_driver_peer_with_major_table(&name, backend, dispatch)
            .unwrap()
    } else {
        io.create_driver(&name, backend).unwrap()
    };
    let device = io
        .create_device(
            driver,
            Some(&NtPath::parse_str(r"\Device\QueuedRelease").unwrap()),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
    let file = io
        .allocate_external_file(
            client,
            device,
            AccessMask::GENERIC_READ,
            ShareAccess::READ,
            CreateOptions::empty(),
            UnicodeString::from_str("QueuedRelease"),
        )
        .unwrap();
    let create = io
        .build_and_dispatch_external_to_device(
            client,
            device,
            Some(file),
            0,
            42,
            major::IRP_MJ_CREATE,
            IoParameters::Create(CreateParameters {
                desired_access: AccessMask::GENERIC_READ,
                share_access: ShareAccess::READ,
                ..Default::default()
            }),
            0,
            0,
            &mut [],
        )
        .unwrap();
    (io, client, file, majors, cancels, create)
}

#[test]
fn final_external_file_release_queues_cleanup_without_backend_entry() {
    let (mut io, client, file, majors, cancels, create) = external_file(false, false);
    assert!(matches!(
        create,
        ExternalDispatchResult::Completed {
            status: NtStatus::SUCCESS,
            ..
        }
    ));
    assert_eq!(io.file(file).unwrap().state, FileState::Open);
    assert_eq!(&*majors.borrow(), &[major::IRP_MJ_CREATE]);

    io.queue_external_file_release(client, file).unwrap();
    let record = io.file(file).unwrap();
    assert_eq!(record.state, FileState::CleanupPending);
    assert!(record.close_deferred);
    assert!(record.close_retry_queued);
    assert!(!record.cleanup_dispatched);
    assert!(!record.close_dispatched);
    assert_eq!(io.irp_count(), 0);
    assert_eq!(&*majors.borrow(), &[major::IRP_MJ_CREATE]);
    assert_eq!(cancels.get(), 0);
    io.queue_external_file_release(client, file).unwrap();
    assert_eq!(&*majors.borrow(), &[major::IRP_MJ_CREATE]);
    assert_eq!(cancels.get(), 0);
    let prepared = io.prepare_file_lifecycle_owned(client, file, 0x42).unwrap();
    assert_eq!(prepared.projection().major, major::IRP_MJ_CLEANUP);
    io.discard_prepared_file_lifecycle(prepared).unwrap();
}

#[test]
fn pending_external_create_queues_abandonment_without_inline_cancel() {
    let (mut io, client, file, majors, cancels, create) = external_file(true, false);
    let irp_id = match create {
        ExternalDispatchResult::Pending { irp_id } => irp_id,
        other => panic!("expected pending CREATE, got {other:?}"),
    };
    assert_eq!(io.file(file).unwrap().state, FileState::CreateIrpDispatched);
    io.queue_external_file_release(client, file).unwrap();
    let record = io.file(file).unwrap();
    assert_eq!(record.state, FileState::ClosePending);
    assert!(record.close_deferred);
    assert!(record.close_retry_queued);
    assert_eq!(io.irp(irp_id).unwrap().state, IrpState::CancelRequested);
    assert!(io.manager_owned_irps.contains(&irp_id));
    assert!(io.cancel_dispatch_retries.contains(&irp_id));
    assert_eq!(&*majors.borrow(), &[major::IRP_MJ_CREATE]);
    assert_eq!(cancels.get(), 0);
    io.queue_external_file_release(client, file).unwrap();
    assert_eq!(io.cancel_dispatch_retries.iter().filter(|id| **id == irp_id).count(), 1);
    assert_eq!(cancels.get(), 0);
    assert_eq!(
        io.prepare_file_lifecycle_owned(client, file, 0x42).unwrap_err(),
        NtStatus::DELETE_PENDING
    );
}

#[test]
fn owned_lifecycle_mode_cannot_change_with_live_file() {
    let (mut io, _, file, _, _, _) = external_file(false, false);
    assert!(io.file(file).is_some());
    assert_eq!(io.enable_owned_peer_file_lifecycle(), Err(NtStatus::DELETE_PENDING));
}

#[test]
fn peer_lifecycle_pump_never_enters_backend_inline() {
    let (mut io, client, file, majors, _, create) = external_file(false, true);
    assert!(matches!(create, ExternalDispatchResult::Completed { status: NtStatus::SUCCESS, .. }));
    io.queue_external_file_release(client, file).unwrap();
    io.pump_with_report();
    assert_eq!(&*majors.borrow(), &[major::IRP_MJ_CREATE]);
    assert_eq!(io.file(file).unwrap().state, FileState::CleanupPending);
    assert!(io
        .prepare_next_queued_peer_file_lifecycle(|_| None)
        .unwrap()
        .is_none());
    assert!(io.file(file).unwrap().close_retry_queued);
    assert!(io.queued_peer_file_lifecycle_ready(file).unwrap());
    assert!(!io.queued_peer_file_lifecycle_ready(FileId(0)).unwrap());
    assert_eq!(io.prepare_queued_peer_file_lifecycle(file, 0).unwrap_err(),
        NtStatus::INVALID_PARAMETER);
    assert!(io.queued_peer_file_lifecycle_ready(file).unwrap());
    assert_eq!(
        io.prepare_file_lifecycle_owned(client, file, 0).unwrap_err(),
        NtStatus::INVALID_PARAMETER
    );
    let prepared = io
        .prepare_queued_peer_file_lifecycle(file, 0x42)
        .unwrap()
        .unwrap();
    assert_eq!(prepared.file_id(), file);
    assert!(!io.queued_peer_file_lifecycle_ready(file).unwrap());
    assert_eq!(prepared.projection().major, major::IRP_MJ_CLEANUP);
    assert_eq!(prepared.projection().requestor_tid, 0x42);
    assert!(io
        .prepare_next_queued_peer_file_lifecycle(|_| Some(0x42))
        .unwrap()
        .is_none());
    io.requeue_prepared_file_lifecycle(prepared).unwrap();
    assert!(io.queued_peer_file_lifecycle_ready(file).unwrap());
    let prepared = io
        .prepare_next_queued_peer_file_lifecycle(|id| (id == file).then_some(0x42))
        .unwrap()
        .unwrap();
    let invocation = io.begin_prepared_file_lifecycle(prepared).unwrap();
    io.finish_file_lifecycle(invocation.returned(FileLifecycleOutcome::Returned {
        status: NtStatus::SUCCESS,
        information: 0,
    })).unwrap();
    io.pump_with_report();
    let close = io
        .prepare_next_queued_peer_file_lifecycle(|id| (id == file).then_some(0x42))
        .unwrap()
        .unwrap();
    assert_eq!(close.projection().major, major::IRP_MJ_CLOSE);
    assert_eq!(close.projection().requestor_tid, 0x42);
    io.requeue_prepared_file_lifecycle(close).unwrap();
    assert_eq!(&*majors.borrow(), &[major::IRP_MJ_CREATE]);
}
#[test]
fn repeated_final_handle_release_does_not_requeue_owned_cleanup() {
    let (mut io, client, file, _, _, create) = external_file(false, true);
    assert!(matches!(
        create,
        ExternalDispatchResult::Completed {
            status: NtStatus::SUCCESS,
            ..
        }
    ));

    io.queue_external_file_release(client, file).unwrap();
    let prepared = io
        .prepare_queued_peer_file_lifecycle(file, 0x42)
        .unwrap()
        .unwrap();
    assert_eq!(prepared.projection().major, major::IRP_MJ_CLEANUP);
    assert!(!io.file(file).unwrap().close_retry_queued);

    // The executive may redrive an NtClose waiter while the exact lifecycle owner is
    // prepared but has not yet entered the driver. That waiter must not publish a
    // second retry for the same generation-bearing File.
    io.queue_external_file_release(client, file).unwrap();
    assert!(!io.file(file).unwrap().close_retry_queued);
    assert!(!io.queued_peer_file_lifecycle_ready(file).unwrap());

    let invocation = io.begin_prepared_file_lifecycle(prepared).unwrap();
    io.queue_external_file_release(client, file).unwrap();
    assert!(!io.file(file).unwrap().close_retry_queued);
    assert!(!io.queued_peer_file_lifecycle_ready(file).unwrap());

    io.finish_file_lifecycle(invocation.returned(FileLifecycleOutcome::Returned {
        status: NtStatus::SUCCESS,
        information: 0,
    }))
    .unwrap();
    assert_eq!(io.file(file).unwrap().state, FileState::CleanupComplete);
    assert!(io.file(file).unwrap().close_retry_queued);
}

#[test]
fn repeated_final_handle_release_restores_retry_after_prepared_cleanup_is_discarded() {
    let (mut io, client, file, _, _, create) = external_file(false, true);
    assert!(matches!(
        create,
        ExternalDispatchResult::Completed {
            status: NtStatus::SUCCESS,
            ..
        }
    ));

    io.queue_external_file_release(client, file).unwrap();
    let prepared = io
        .prepare_queued_peer_file_lifecycle(file, 0x42)
        .unwrap()
        .unwrap();
    assert!(!io.file(file).unwrap().close_retry_queued);
    io.discard_prepared_file_lifecycle(prepared).unwrap();
    assert_eq!(io.irp_count(), 0);
    assert!(!io.file(file).unwrap().cleanup_dispatched);

    // No driver effect occurred, and the exact prepared owner was discarded.
    // A repeated final-handle redrive must make this File runnable again.
    io.queue_external_file_release(client, file).unwrap();
    assert!(io.queued_peer_file_lifecycle_ready(file).unwrap());
    let retry = io
        .prepare_queued_peer_file_lifecycle(file, 0x42)
        .unwrap()
        .unwrap();
    assert_eq!(retry.projection().major, major::IRP_MJ_CLEANUP);
    io.discard_prepared_file_lifecycle(retry).unwrap();
}

#[test]
fn queued_peer_lifecycle_scan_runs_only_while_a_release_is_queued() {
    let (mut io, client, file, _, _, _) = external_file(false, true);
    // A live File with nothing queued: the close pump has no work and must not scan.
    assert!(io.prepare_next_queued_peer_file_lifecycle(|_| Some(0x42)).unwrap().is_none());
    assert_eq!(io.peer_file_lifecycle_scans(), 0);

    // The final release queues CLEANUP: the next pass scans and prepares it.
    io.queue_external_file_release(client, file).unwrap();
    let prepared = io
        .prepare_next_queued_peer_file_lifecycle(|id| (id == file).then_some(0x42))
        .unwrap()
        .expect("queued CLEANUP is driven");
    assert_eq!(prepared.projection().major, major::IRP_MJ_CLEANUP);
    assert_eq!(io.peer_file_lifecycle_scans(), 1);

    // Preparing took the queued work; a pass while it is in flight is skipped.
    assert!(io.prepare_next_queued_peer_file_lifecycle(|_| Some(0x42)).unwrap().is_none());
    assert_eq!(io.peer_file_lifecycle_scans(), 1);

    // Requeueing restores the readiness and the work is driven again.
    io.requeue_prepared_file_lifecycle(prepared).unwrap();
    assert!(io
        .prepare_next_queued_peer_file_lifecycle(|id| (id == file).then_some(0x42))
        .unwrap()
        .is_some());
    assert_eq!(io.peer_file_lifecycle_scans(), 2);
}

#[test]
fn the_stamp_of_settled_files_changes_when_one_waits_or_goes_away() {
    let (mut io, client, file, ..) = external_file(false, false);
    let stamp = io.settled_files_stamp().unwrap();
    assert_eq!(io.settled_files_stamp(), Some(stamp));
    io.queue_external_file_release(client, file).unwrap();
    assert_eq!(io.settled_files_stamp(), None);
    assert!(io.take_deferred_file_close(file));
    assert_eq!(io.settled_files_stamp(), Some(stamp));
    assert!(io.remove_file(file).is_some());
    assert!(io.settled_files_stamp().is_some_and(|now| now != stamp));
}
