//! The create/open path + driver/device creation (spec §10.3, §11.3, §12.3).
//!
//! `open` resolves a Device object through the Object Manager, brokers a File
//! object + handle for the client, allocates and dispatches an `IRP_MJ_CREATE` to
//! the device's driver backend, and returns the handle on success — cleaning up
//! the File object + IRP on failure so no reference or record leaks.

use alloc::boxed::Box;

use nt_io_abi::major;
use nt_status::NtStatus;
use nt_types::{AccessMask, ClientId, HandleValue, NtPath, ObjectId};

use crate::device::{DeviceCharacteristics, DeviceFlags, DeviceRecord, DeviceType};
use crate::dispatch::{DispatchOutcome, DriverDispatchBackend};
use crate::driver::{
    DispatchTarget, DriverBackendId, DriverPeerId, DriverRecord, MajorFunctionTable, MockDispatchId,
};
use crate::file::{CreateOptions, FileRecord, FileState, ShareAccess};
use crate::irp::{CreateParameters, IoParameters, IrpState};
use crate::object_port::ObjectManagerPort;
use crate::{DeviceId, DriverId, FileId, IoManager, IrpId};

/// The major functions a driver dispatches in v0.1 (spec §13.3).
const SUPPORTED_MAJORS: [u8; 12] = [
    major::IRP_MJ_CREATE,
    major::IRP_MJ_CREATE_NAMED_PIPE,
    major::IRP_MJ_CREATE_MAILSLOT,
    major::IRP_MJ_CLEANUP,
    major::IRP_MJ_CLOSE,
    major::IRP_MJ_READ,
    major::IRP_MJ_WRITE,
    major::IRP_MJ_DEVICE_CONTROL,
    major::IRP_MJ_INTERNAL_DEVICE_CONTROL,
    major::IRP_MJ_FLUSH_BUFFERS,
    major::IRP_MJ_QUERY_INFORMATION,
    major::IRP_MJ_SET_INFORMATION,
];

#[derive(Clone, Copy)]
enum DriverInstallKind {
    Mock,
    Kernel,
    Peer,
}

/// A CREATE whose exact File, handle, and IRP remain privately owned until its
/// terminal backend completion has been acknowledged. This ticket is move-only.
#[derive(Debug)]
#[must_use = "poll or retain this exact internal CREATE owner"]
pub struct RetainedInternalOpen {
    manager: u64,
    client: ClientId,
    handle: HandleValue,
    file_id: FileId,
    device_id: DeviceId,
    file_object_id: ObjectId,
    irp_id: IrpId,
    acknowledged_status: Option<NtStatus>,
    handle_closed: bool,
}

/// The handle becomes usable only in `Ready(Ok(..))`. Pending and fenced results
/// transfer the same owner back to the caller without replaying CREATE.
#[derive(Debug)]
#[must_use = "consume the published File or retain its pending owner"]
pub enum InternalOpenProgress {
    Ready(Result<(HandleValue, FileId, DeviceId, ObjectId), NtStatus>),
    Pending(RetainedInternalOpen),
    Fenced(RetainedInternalOpen, NtStatus),
}

#[cfg(test)]
mod open_with_details_tests {
    extern crate std;

    use super::*;
    use crate::dispatch::{DispatchContext, DriverCompletion, IrpProjection};
    use crate::{MockDriverBackend, MockObjectPort};
    use std::format;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::rc::Rc;
    use std::vec::Vec;

    struct QueuedCreateBackend {
        first: Option<IrpId>,
        ready: VecDeque<DriverCompletion>,
        acks: Rc<RefCell<Vec<IrpId>>>,
    }

    impl DriverDispatchBackend for QueuedCreateBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            if irp.major == major::IRP_MJ_CREATE {
                if let Some(first) = self.first {
                    for id in [first, irp.irp_id] {
                        self.ready.push_back(DriverCompletion {
                            irp_id: id,
                            status: NtStatus::SUCCESS,
                            information: 0,
                            file_context: Some(id.raw()),
                        });
                    }
                } else {
                    self.first = Some(irp.irp_id);
                }
                Ok(DispatchOutcome::Pending)
            } else {
                Ok(DispatchOutcome::Completed {
                    status: NtStatus::SUCCESS,
                    information: 0,
                    file_context: None,
                })
            }
        }

        fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> { Ok(()) }

        fn poll_completion(&mut self) -> Option<DriverCompletion> { self.ready.pop_front() }

        fn acknowledge_completion(&mut self, irp_id: IrpId) -> Result<(), NtStatus> {
            self.acks.borrow_mut().push(irp_id);
            Ok(())
        }
    }

    struct EndlessUnrelatedBackend {
        target: Rc<RefCell<Option<IrpId>>>,
        polls: Rc<Cell<usize>>,
        acks: Rc<RefCell<Vec<IrpId>>>,
    }

    impl DriverDispatchBackend for EndlessUnrelatedBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            if irp.major == major::IRP_MJ_CREATE {
                *self.target.borrow_mut() = Some(irp.irp_id);
                Ok(DispatchOutcome::Pending)
            } else {
                Ok(DispatchOutcome::Completed {
                    status: NtStatus::SUCCESS,
                    information: 0,
                    file_context: None,
                })
            }
        }

        fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> { Ok(()) }

        fn poll_completion(&mut self) -> Option<DriverCompletion> {
            let count = self.polls.get() + 1;
            assert!(count <= 64, "synchronous open must not poll an unbounded backend");
            self.polls.set(count);
            Some(DriverCompletion {
                irp_id: IrpId::new(999_999, 1),
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
            })
        }

        fn acknowledge_completion(&mut self, irp_id: IrpId) -> Result<(), NtStatus> {
            self.acks.borrow_mut().push(irp_id);
            Ok(())
        }
    }

    #[test]
    fn ready_create_drain_preserves_unrelated_completion_owner() {
        let mut io = IoManager::new(MockObjectPort::new());
        let client = io.register_client();
        let acks = Rc::new(RefCell::new(Vec::new()));
        let driver = io.create_driver(
            &path(r"\Driver\QueuedCreate"),
            Box::new(QueuedCreateBackend { first: None, ready: VecDeque::new(), acks: acks.clone() }),
        ).unwrap();
        let device_path = path(r"\Device\QueuedCreate");
        io.create_device(driver, Some(&device_path), DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(), DeviceFlags::BUFFERED_IO, 0).unwrap();
        assert_eq!(io.open(client, &device_path, AccessMask::GENERIC_READ,
            ShareAccess::READ, CreateOptions::NON_DIRECTORY_FILE, 1), Err(NtStatus::PENDING));
        let first = io.irps.iter().next().unwrap().0;
        let (handle, _file, _device, _object) = io.open_with_details(client, &device_path,
            AccessMask::GENERIC_READ, ShareAccess::READ, CreateOptions::NON_DIRECTORY_FILE, 1)
            .expect("target CREATE behind unrelated completion must become visible");
        assert!(io.completed_irp(first).is_some(), "unrelated completion remains published");
        assert_eq!(acks.borrow().len(), 1, "only target CREATE is acknowledged");
        assert_ne!(acks.borrow()[0], first);
        io.close(client, handle).unwrap();
    }

    #[test]
    fn endless_unrelated_ready_queue_returns_pending_without_target_ack() {
        let mut io = IoManager::new(MockObjectPort::new());
        let client = io.register_client();
        let target = Rc::new(RefCell::new(None));
        let polls = Rc::new(Cell::new(0));
        let acks = Rc::new(RefCell::new(Vec::new()));
        let driver = io.create_driver(
            &path(r"\Driver\EndlessCreate"),
            Box::new(EndlessUnrelatedBackend {
                target: target.clone(), polls: polls.clone(), acks: acks.clone(),
            }),
        ).unwrap();
        let device_path = path(r"\Device\EndlessCreate");
        io.create_device(driver, Some(&device_path), DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(), DeviceFlags::BUFFERED_IO, 0).unwrap();
        assert_eq!(io.open(client, &device_path, AccessMask::GENERIC_READ,
            ShareAccess::READ, CreateOptions::NON_DIRECTORY_FILE, 1), Err(NtStatus::PENDING));
        let target = target.borrow().expect("CREATE was dispatched");
        assert!(polls.get() > 0 && polls.get() <= 64);
        assert!(io.irp(target).is_some(), "pending CREATE keeps canonical IRP");
        assert!(!acks.borrow().contains(&target), "target completion was never polled or ACKed");
    }

    struct ReentrantCreateBackend {
        create_irp: Rc<RefCell<Option<IrpId>>>,
        acks: Rc<Cell<usize>>,
        reject_ack: bool,
        lifecycle_dispatches: Rc<Cell<usize>>,
    }

    impl DriverDispatchBackend for ReentrantCreateBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            if irp.major == major::IRP_MJ_CREATE {
                *self.create_irp.borrow_mut() = Some(irp.irp_id);
                Ok(DispatchOutcome::Pending)
            } else {
                if matches!(irp.major, major::IRP_MJ_CLEANUP | major::IRP_MJ_CLOSE) {
                    self.lifecycle_dispatches
                        .set(self.lifecycle_dispatches.get() + 1);
                }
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

        fn acknowledge_completion(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
            self.acks.set(self.acks.get() + 1);
            if self.reject_ack {
                Err(NtStatus::UNSUCCESSFUL)
            } else {
                Ok(())
            }
        }
    }

    struct ReadyAfterPendingCreateBackend {
        create_irp: Rc<RefCell<Option<IrpId>>>,
        acks: Rc<Cell<usize>>,
        ready: Option<DriverCompletion>,
    }

    impl DriverDispatchBackend for ReadyAfterPendingCreateBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            if irp.major == major::IRP_MJ_CREATE {
                *self.create_irp.borrow_mut() = Some(irp.irp_id);
                self.ready = Some(DriverCompletion {
                    irp_id: irp.irp_id,
                    status: NtStatus::SUCCESS,
                    information: 0,
                    file_context: Some(0x5669_6465_6f),
                });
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

        fn poll_completion(&mut self) -> Option<DriverCompletion> {
            self.ready.take()
        }

        fn acknowledge_completion(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
            self.acks.set(self.acks.get() + 1);
            Ok(())
        }
    }

    #[test]
    fn pending_return_with_ready_create_completion_opens_exact_file() {
        let mut io = IoManager::new(MockObjectPort::new());
        let client = io.register_client();
        let create_irp = Rc::new(RefCell::new(None));
        let acks = Rc::new(Cell::new(0));
        let driver = io
            .create_driver(
                &path(r"\Driver\ReadyPendingOpen"),
                Box::new(ReadyAfterPendingCreateBackend {
                    create_irp: create_irp.clone(),
                    acks: acks.clone(),
                    ready: None,
                }),
            )
            .unwrap();
        let device_path = path(r"\Device\ReadyPendingOpen");
        let device = io
            .create_device(
                driver,
                Some(&device_path),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let (handle, file, resolved_device, object) = io
            .open_with_details(
                client,
                &device_path,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::NON_DIRECTORY_FILE,
                1,
            )
            .expect("ready terminal CREATE must open the exact File");
        let irp = create_irp.borrow().expect("CREATE must reach the backend");
        assert_eq!(resolved_device, device);
        assert_eq!(io.file(file).unwrap().object_id, object);
        assert_eq!(io.file(file).unwrap().state, FileState::Open);
        assert_eq!(io.file(file).unwrap().driver_context, Some(0x5669_6465_6f));
        assert!(io.irp(irp).is_none());
        assert_eq!(acks.get(), 1);
        assert_eq!(io.port().live_handle_count(), 1);
        io.close(client, handle).unwrap();
    }

    #[test]
    fn reentrant_create_completion_returns_exact_open_file_and_acknowledges_irp() {
        let mut io = IoManager::new(MockObjectPort::new());
        let client = io.register_client();
        let create_irp = Rc::new(RefCell::new(None));
        let acks = Rc::new(Cell::new(0));
        let driver = io
            .create_driver(
                &path(r"\Driver\ReentrantOpen"),
                Box::new(ReentrantCreateBackend {
                    create_irp: create_irp.clone(),
                    acks: acks.clone(),
                    reject_ack: false,
                    lifecycle_dispatches: Rc::new(Cell::new(0)),
                }),
            )
            .unwrap();
        let device_path = path(r"\Device\ReentrantOpen");
        let device = io
            .create_device(
                driver,
                Some(&device_path),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        io.test_reentrant_create_status = Some(NtStatus::SUCCESS);
        let (handle, file, resolved_device, object) = io
            .open_with_details(
                client,
                &device_path,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::NON_DIRECTORY_FILE,
                1,
            )
            .unwrap();
        let irp = create_irp.borrow().expect("CREATE must reach the backend");
        assert_eq!(resolved_device, device);
        assert_eq!(io.file(file).unwrap().object_id, object);
        assert_eq!(io.file(file).unwrap().state, FileState::Open);
        assert!(io.irp(irp).is_none(), "ACK must retire the exact CREATE IRP");
        assert_eq!(acks.get(), 1);
        assert_eq!(io.port().live_handle_count(), 1);
        io.close(client, handle).unwrap();
        assert_eq!(io.port().live_handle_count(), 0);
    }

    #[test]
    fn genuinely_pending_create_does_not_publish_a_file_handle() {
        let mut io = IoManager::new(MockObjectPort::new());
        let client = io.register_client();
        let create_irp = Rc::new(RefCell::new(None));
        let acks = Rc::new(Cell::new(0));
        let driver = io
            .create_driver(
                &path(r"\Driver\PendingOpenDetails"),
                Box::new(ReentrantCreateBackend {
                    create_irp: create_irp.clone(),
                    acks: acks.clone(),
                    reject_ack: false,
                    lifecycle_dispatches: Rc::new(Cell::new(0)),
                }),
            )
            .unwrap();
        let device_path = path(r"\Device\PendingOpenDetails");
        io.create_device(
            driver,
            Some(&device_path),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        assert_eq!(
            io.open_with_details(
                client,
                &device_path,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::NON_DIRECTORY_FILE,
                1,
            ),
            Err(NtStatus::PENDING)
        );
        let irp = create_irp.borrow().expect("CREATE must reach the backend");
        assert!(io.irp(irp).is_some(), "pending CREATE retains its canonical IRP");
        assert_eq!(acks.get(), 0);
        assert_eq!(io.port().live_handle_count(), 0);
    }

    struct DelayedInternalOpenBackend {
        creates: Rc<Cell<usize>>,
        cancels: Rc<Cell<usize>>,
        acks: Rc<Cell<usize>>,
        reject_ack: Rc<Cell<bool>>,
        irps: Rc<RefCell<Vec<IrpId>>>,
    }

    impl DriverDispatchBackend for DelayedInternalOpenBackend {
        fn dispatch_irp(
            &mut self,
            _ctx: DispatchContext<'_>,
            irp: &IrpProjection,
        ) -> Result<DispatchOutcome, NtStatus> {
            if irp.major == major::IRP_MJ_CREATE {
                self.creates.set(self.creates.get() + 1);
                self.irps.borrow_mut().push(irp.irp_id);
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
            self.cancels.set(self.cancels.get() + 1);
            Ok(())
        }

        fn acknowledge_completion(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
            self.acks.set(self.acks.get() + 1);
            if self.reject_ack.get() {
                Err(NtStatus::UNSUCCESSFUL)
            } else {
                Ok(())
            }
        }
    }

    struct DelayedInternalOpenHarness {
        io: IoManager<MockObjectPort>,
        client: ClientId,
        driver: DriverId,
        device: DeviceId,
        path: NtPath,
        creates: Rc<Cell<usize>>,
        cancels: Rc<Cell<usize>>,
        acks: Rc<Cell<usize>>,
        reject_ack: Rc<Cell<bool>>,
        irps: Rc<RefCell<Vec<IrpId>>>,
    }

    impl DelayedInternalOpenHarness {
        fn new() -> Self {
            let mut io = IoManager::new(MockObjectPort::new());
            let client = io.register_client();
            let creates = Rc::new(Cell::new(0));
            let cancels = Rc::new(Cell::new(0));
            let acks = Rc::new(Cell::new(0));
            let reject_ack = Rc::new(Cell::new(false));
            let irps = Rc::new(RefCell::new(Vec::new()));
            let driver = io.create_driver(
                &path(r"\Driver\DelayedInternalOpen"),
                Box::new(DelayedInternalOpenBackend {
                    creates: creates.clone(), cancels: cancels.clone(), acks: acks.clone(),
                    reject_ack: reject_ack.clone(), irps: irps.clone(),
                }),
            ).unwrap();
            let path = path(r"\Device\DelayedInternalOpen");
            let device = io.create_device(
                driver, Some(&path), DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(), DeviceFlags::BUFFERED_IO, 0,
            ).unwrap();
            Self { io, client, driver, device, path, creates, cancels, acks, reject_ack, irps }
        }

        fn begin(&mut self) -> RetainedInternalOpen {
            match self.io.begin_retained_internal_open(
                self.client, &self.path, AccessMask::GENERIC_READ,
                ShareAccess::READ, CreateOptions::NON_DIRECTORY_FILE, 1,
            ) {
                Ok(InternalOpenProgress::Pending(owner)) => owner,
                other => panic!("unfinished CREATE must retain its exact owner: {other:?}"),
            }
        }

        fn complete(&mut self, irp_id: IrpId, status: NtStatus) {
            assert!(self.io.publish_driver_completion(
                self.driver,
                DriverCompletion { irp_id, status, information: 0, file_context: Some(0xC0DE) },
            ));
        }
    }

    #[test]
    fn retained_internal_open_waits_for_exact_create_and_ack_without_replay() {
        let mut h = DelayedInternalOpenHarness::new();
        let owner = h.begin();
        let irp = h.irps.borrow()[0];
        assert_eq!(h.creates.get(), 1);
        assert_eq!(h.cancels.get(), 0, "pending open must not cancel its own CREATE");
        assert_eq!(h.acks.get(), 0);
        let owner = match h.io.poll_retained_internal_open(owner) {
            InternalOpenProgress::Pending(owner) => owner,
            other => panic!("unfinished CREATE cannot publish a handle: {other:?}"),
        };
        h.complete(irp, NtStatus::SUCCESS);
        let (handle, file, device, object) = match h.io.poll_retained_internal_open(owner) {
            InternalOpenProgress::Ready(Ok(details)) => details,
            other => panic!("exact terminal CREATE and ACK must publish one handle: {other:?}"),
        };
        assert_eq!(device, h.device);
        assert_eq!(h.io.file(file).unwrap().object_id, object);
        assert_eq!(h.io.file(file).unwrap().state, FileState::Open);
        assert_eq!(h.io.file(file).unwrap().driver_context, Some(0xC0DE));
        assert!(h.io.irp(irp).is_none());
        assert_eq!((h.creates.get(), h.cancels.get(), h.acks.get()), (1, 0, 1));
        h.io.close(h.client, handle).unwrap();
    }

    #[test]
    fn retained_internal_open_terminal_failure_closes_exact_unpublished_handle() {
        let mut h = DelayedInternalOpenHarness::new();
        let owner = h.begin();
        let irp = h.irps.borrow()[0];
        h.complete(irp, NtStatus::ACCESS_DENIED);
        assert!(matches!(h.io.poll_retained_internal_open(owner),
            InternalOpenProgress::Ready(Err(NtStatus::ACCESS_DENIED))));
        assert_eq!((h.creates.get(), h.cancels.get(), h.acks.get()), (1, 0, 1));
        assert_eq!(h.io.port().live_handle_count(), 0);
        assert!(h.io.irp(irp).is_none());
    }

    #[test]
    fn retained_internal_open_ack_rejection_preserves_owner_and_handle() {
        let mut h = DelayedInternalOpenHarness::new();
        let owner = h.begin();
        let irp = h.irps.borrow()[0];
        h.complete(irp, NtStatus::SUCCESS);
        h.reject_ack.set(true);
        let owner = match h.io.poll_retained_internal_open(owner) {
            InternalOpenProgress::Fenced(owner, NtStatus::UNSUCCESSFUL) => owner,
            other => panic!("ACK uncertainty must retain the original open: {other:?}"),
        };
        assert!(h.io.completed_irp(irp).is_some());
        assert_eq!(h.io.port().live_handle_count(), 1);
        h.reject_ack.set(false);
        let (handle, _, _, _) = match h.io.poll_retained_internal_open(owner) {
            InternalOpenProgress::Ready(Ok(details)) => details,
            other => panic!("same owner must settle after exact ACK: {other:?}"),
        };
        assert_eq!((h.creates.get(), h.cancels.get(), h.acks.get()), (1, 0, 2));
        h.io.close(h.client, handle).unwrap();
    }

    #[test]
    fn retained_internal_open_ignores_foreign_ready_create() {
        let mut h = DelayedInternalOpenHarness::new();
        let target = h.begin();
        let other = h.begin();
        let irps = h.irps.borrow().clone();
        assert_eq!(irps.len(), 2);
        h.complete(irps[1], NtStatus::SUCCESS);
        let target = match h.io.poll_retained_internal_open(target) {
            InternalOpenProgress::Pending(owner) => owner,
            other => panic!("foreign completion cannot settle target: {other:?}"),
        };
        assert!(h.io.completed_irp(irps[1]).is_some());
        assert_eq!(h.acks.get(), 0);
        h.complete(irps[0], NtStatus::SUCCESS);
        let (target_handle, target_file, _, _) = match h.io.poll_retained_internal_open(target) {
            InternalOpenProgress::Ready(Ok(details)) => details,
            other => panic!("target must settle on its own completion: {other:?}"),
        };
        let (other_handle, other_file, _, _) = match h.io.poll_retained_internal_open(other) {
            InternalOpenProgress::Ready(Ok(details)) => details,
            other => panic!("foreign owner must retain its own completion: {other:?}"),
        };
        assert_ne!(target_file, other_file);
        assert_eq!((h.creates.get(), h.cancels.get(), h.acks.get()), (2, 0, 2));
        h.io.close(h.client, target_handle).unwrap();
        h.io.close(h.client, other_handle).unwrap();
    }

    #[test]
    fn retained_internal_open_rejects_foreign_manager_despite_numeric_collisions() {
        let mut original = DelayedInternalOpenHarness::new();
        let mut foreign = DelayedInternalOpenHarness::new();
        let owner = original.begin();
        let foreign_owner = foreign.begin();
        assert_eq!(owner.irp_id, foreign_owner.irp_id);
        assert_eq!(owner.file_id, foreign_owner.file_id);
        assert_eq!(owner.handle, foreign_owner.handle);
        assert_ne!(owner.manager, foreign_owner.manager);
        let owner = match foreign.io.poll_retained_internal_open(owner) {
            InternalOpenProgress::Fenced(owner, NtStatus::INVALID_HANDLE) => owner,
            other => panic!("foreign manager cannot collect an equal-numbered CREATE: {other:?}"),
        };
        assert_eq!((foreign.acks.get(), foreign.cancels.get()), (0, 0));
        let original_irp = original.irps.borrow()[0];
        original.complete(original_irp, NtStatus::SUCCESS);
        let (handle, _, _, _) = match original.io.poll_retained_internal_open(owner) {
            InternalOpenProgress::Ready(Ok(details)) => details,
            other => panic!("original manager must retain its exact CREATE: {other:?}"),
        };
        original.io.close(original.client, handle).unwrap();
        let foreign_irp = foreign.irps.borrow()[0];
        foreign.complete(foreign_irp, NtStatus::SUCCESS);
        let (handle, _, _, _) = match foreign.io.poll_retained_internal_open(foreign_owner) {
            InternalOpenProgress::Ready(Ok(details)) => details,
            other => panic!("foreign manager's own CREATE must remain live: {other:?}"),
        };
        foreign.io.close(foreign.client, handle).unwrap();
    }

    #[test]
    fn rejected_reentrant_create_ack_retains_irp_without_reentering_driver() {
        let mut io = IoManager::new(MockObjectPort::new());
        let client = io.register_client();
        let create_irp = Rc::new(RefCell::new(None));
        let acks = Rc::new(Cell::new(0));
        let lifecycle_dispatches = Rc::new(Cell::new(0));
        let driver = io
            .create_driver(
                &path(r"\Driver\RejectedCreateAck"),
                Box::new(ReentrantCreateBackend {
                    create_irp: create_irp.clone(),
                    acks: acks.clone(),
                    reject_ack: true,
                    lifecycle_dispatches: lifecycle_dispatches.clone(),
                }),
            )
            .unwrap();
        let device_path = path(r"\Device\RejectedCreateAck");
        io.create_device(
            driver,
            Some(&device_path),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        io.test_reentrant_create_status = Some(NtStatus::SUCCESS);
        assert_eq!(
            io.open_with_details(
                client,
                &device_path,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::NON_DIRECTORY_FILE,
                1,
            ),
            Err(NtStatus::UNSUCCESSFUL)
        );
        let irp = create_irp.borrow().expect("CREATE must reach the backend");
        let file = io.irp(irp).unwrap().file_id.unwrap();
        assert_eq!(io.irp(irp).unwrap().state, IrpState::Completed);
        assert!(io.completed_irp(irp).is_some());
        assert!(io.manager_owned_irps.contains(&irp));
        assert_eq!(io.file(file).unwrap().state, FileState::CleanupPending);
        assert_eq!(acks.get(), 1);
        assert_eq!(io.port().live_handle_count(), 0);
        assert_eq!(lifecycle_dispatches.get(), 0);
    }

    fn path(name: &str) -> NtPath {
        NtPath::parse_str(name).unwrap()
    }

    #[test]
    fn resolves_two_registered_devices_and_a_symbolic_link() {
        let mut io = IoManager::new(MockObjectPort::new());
        let client = io.register_client();
        let driver = io
            .create_driver(
                &path(r"\Driver\OpenDetails"),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let first_path = path(r"\Device\OpenDetailsA");
        let second_path = path(r"\Device\OpenDetailsB");
        let first = io
            .create_device(
                driver,
                Some(&first_path),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let second = io
            .create_device(
                driver,
                Some(&second_path),
                DeviceType::UNKNOWN,
                DeviceCharacteristics::empty(),
                DeviceFlags::BUFFERED_IO,
                0,
            )
            .unwrap();
        let link = path(r"\DosDevices\OpenDetailsB");
        io.create_symbolic_link(&link, &second_path).unwrap();

        let (first_handle, first_file, first_device, first_object) = io
            .open_with_details(
                client,
                &first_path,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::NON_DIRECTORY_FILE,
                1,
            )
            .unwrap();
        let (second_handle, second_file, second_device, second_object) = io
            .open_with_details(
                client,
                &link,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::NON_DIRECTORY_FILE,
                1,
            )
            .unwrap();
        assert_eq!((first_device, second_device), (first, second));
        assert_ne!(first_file, second_file);
        assert_ne!(first_object, second_object);
        io.close(client, first_handle).unwrap();
        io.close(client, second_handle).unwrap();
        assert_eq!(io.port().live_handle_count(), 0);
    }

    #[test]
    fn unnamed_pdo_interface_endpoint_preserves_device_identity_and_retires() {
        let mut io = IoManager::new(MockObjectPort::new());
        let client = io.register_client();
        let driver = io.create_driver(&path(r"\Driver\InterfacePdo"),
            Box::new(MockDriverBackend::new())).unwrap();
        let pdo = io.create_device(driver, None, DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
        assert!(io.device(pdo).unwrap().name.is_none());
        let endpoint = path(&format!(r"\Device\PnpInterface{:x}", pdo.raw()));
        let object = io.publish_device_interface_endpoint(pdo, &endpoint).unwrap();
        assert_ne!(object, ObjectId::NULL);
        assert_eq!(io.publish_device_interface_endpoint(pdo, &endpoint), Ok(object));
        assert_eq!(io.publish_device_interface_endpoint(pdo,
            &path(r"\Device\WrongEndpoint")), Err(NtStatus::OBJECT_NAME_COLLISION));
        assert!(io.device(pdo).unwrap().name.is_none());
        let link = path(r"\??\InterfacePdo");
        io.create_symbolic_link(&link, &endpoint).unwrap();
        assert_eq!(io.port_mut().open_device_object(&link), Ok(object));
        let (handle, _file, opened, file_object) = io.open_with_details(client, &link,
            AccessMask::GENERIC_READ, ShareAccess::READ,
            CreateOptions::NON_DIRECTORY_FILE, 1).unwrap();
        assert_eq!(opened, pdo);
        assert_ne!(file_object, object);
        io.close(client, handle).unwrap();
        io.delete_symbolic_link(&link).unwrap();
        io.destroy_device(pdo).unwrap();
        assert_eq!(io.port_mut().open_device_object(&endpoint),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND));
    }

    #[test]
    fn failed_interface_endpoint_retirement_keeps_device_for_exact_retry() {
        let mut io = IoManager::new(MockObjectPort::new());
        let driver = io.create_driver(&path(r"\Driver\RetirementPdo"),
            Box::new(MockDriverBackend::new())).unwrap();
        let pdo = io.create_device(driver, None, DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
        let endpoint = path(r"\Device\RetirementPdoEndpoint");
        let object = io.publish_device_interface_endpoint(pdo, &endpoint).unwrap();
        io.port_mut().fail_next_device_delete();
        assert_eq!(io.destroy_device(pdo).err(), Some(NtStatus::UNSUCCESSFUL));
        assert_eq!(io.device(pdo).map(|record| record.object_id), Some(object));
        assert_eq!(io.port_mut().open_device_object(&endpoint), Ok(object));
        io.destroy_device(pdo).unwrap();
        assert_eq!(io.port_mut().open_device_object(&endpoint),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND));
    }

    #[cfg(feature = "object-manager")]
    #[test]
    fn library_port_unnamed_pdo_publishes_and_retires_endpoint() {
        use crate::ObjectManagerLibraryPort;
        use nt_object_manager::ComponentId;

        let mut io = IoManager::new(ObjectManagerLibraryPort::new(ComponentId(0x10)).unwrap());
        let driver = io.create_driver(&path(r"\Driver\LibraryPdo"),
            Box::new(MockDriverBackend::new())).unwrap();
        let unpublished = io.create_device(driver, None, DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
        assert_eq!(io.device(unpublished).unwrap().object_id, ObjectId::NULL);
        io.destroy_device(unpublished).unwrap();
        let pdo = io.create_device(driver, None, DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
        let endpoint = path(r"\Device\LibraryPdoEndpoint");
        let object = io.publish_device_interface_endpoint(pdo, &endpoint).unwrap();
        assert_ne!(object, ObjectId::NULL);
        assert_eq!(io.port_mut().open_device_object(&endpoint), Ok(object));
        io.destroy_device(pdo).unwrap();
        assert_eq!(io.port_mut().open_device_object(&endpoint),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND));
    }

    #[test]
    fn failed_identity_lookup_closes_the_transient_handle() {
        let mut io = IoManager::new(MockObjectPort::new());
        let client = io.register_client();
        let driver = io
            .create_driver(
                &path(r"\Driver\OpenRollback"),
                Box::new(MockDriverBackend::new()),
            )
            .unwrap();
        let device_path = path(r"\Device\OpenRollback");
        io.create_device(
            driver,
            Some(&device_path),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
        io.port_mut().fail_next_file_reference();
        assert!(matches!(
            io.open_with_details(
                client,
                &device_path,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::NON_DIRECTORY_FILE,
                1,
            ),
            Err(NtStatus::INVALID_HANDLE)
        ));
        assert_eq!(io.port().live_handle_count(), 0);
        assert_eq!(io.port().retained_reference_count(), 0);
        io.pump();
        assert_eq!(io.file_count(), 0);
    }
}

fn security_status(status: u32) -> NtStatus {
    NtStatus(status as i32)
}

impl<P: ObjectManagerPort> IoManager<P> {
    /// Register an I/O client with the Object Manager (its handles live there).
    pub fn register_client(&mut self) -> ClientId {
        self.port.register_client()
    }

    /// Create a driver (spec §10.3): register its dispatch `backend` + a
    /// `\Driver\Name` object, with the v0.1 majors routed to that backend.
    pub fn create_driver(
        &mut self,
        name: &NtPath,
        backend: Box<dyn DriverDispatchBackend>,
    ) -> Result<DriverId, NtStatus> {
        self.install_driver(name, backend, false)
    }

    /// Create a driver whose backend is an isolated driver **peer** (spec §15.3).
    /// Functionally identical to [`create_driver`] but the dispatch table marks
    /// the target as a `DriverPeer` (informational; both route to the backend).
    pub fn create_driver_peer(
        &mut self,
        name: &NtPath,
        backend: Box<dyn DriverDispatchBackend>,
    ) -> Result<DriverId, NtStatus> {
        self.install_driver(name, backend, true)
    }

    fn install_driver(
        &mut self,
        name: &NtPath,
        backend: Box<dyn DriverDispatchBackend>,
        peer: bool,
    ) -> Result<DriverId, NtStatus> {
        let kind = if peer {
            DriverInstallKind::Peer
        } else {
            DriverInstallKind::Mock
        };
        self.install_driver_with_majors_kind(name, backend, kind, &SUPPORTED_MAJORS)
    }

    /// Create a kernel-owned in-process driver using an explicit major-function table.
    pub fn create_kernel_driver_with_major_table(
        &mut self,
        name: &NtPath,
        backend: Box<dyn DriverDispatchBackend>,
        table: MajorFunctionTable,
    ) -> Result<DriverId, NtStatus> {
        self.install_driver_with_table_kind(name, backend, DriverInstallKind::Kernel, table)
    }

    /// Create a kernel-owned in-process driver with only the listed major functions supported.
    pub fn create_kernel_driver_with_majors(
        &mut self,
        name: &NtPath,
        backend: Box<dyn DriverDispatchBackend>,
        majors: &[u8],
    ) -> Result<DriverId, NtStatus> {
        self.install_driver_with_majors_kind(name, backend, DriverInstallKind::Kernel, majors)
    }

    /// Create an isolated driver peer using an explicit major-function table.
    ///
    /// Hosted WDM components populate their own `MajorFunction[]` table at runtime, so their
    /// canonical I/O Manager record needs the same broad dispatch surface instead of the small
    /// built-in synchronous-driver default.
    pub fn create_driver_peer_with_major_table(
        &mut self,
        name: &NtPath,
        backend: Box<dyn DriverDispatchBackend>,
        table: MajorFunctionTable,
    ) -> Result<DriverId, NtStatus> {
        self.install_driver_with_table(name, backend, true, table)
    }

    fn install_driver_with_table(
        &mut self,
        name: &NtPath,
        backend: Box<dyn DriverDispatchBackend>,
        peer: bool,
        table: MajorFunctionTable,
    ) -> Result<DriverId, NtStatus> {
        let kind = if peer {
            DriverInstallKind::Peer
        } else {
            DriverInstallKind::Mock
        };
        self.install_driver_with_table_kind(name, backend, kind, table)
    }

    fn install_driver_with_table_kind(
        &mut self,
        name: &NtPath,
        backend: Box<dyn DriverDispatchBackend>,
        kind: DriverInstallKind,
        mut table: MajorFunctionTable,
    ) -> Result<DriverId, NtStatus> {
        let idx = self.backends.len();
        let target = match kind {
            DriverInstallKind::Mock => DispatchTarget::Mock(MockDispatchId(idx as u64)),
            DriverInstallKind::Kernel => DispatchTarget::Kernel(DriverBackendId(idx as u64)),
            DriverInstallKind::Peer => DispatchTarget::DriverPeer(DriverPeerId(idx as u64)),
        };
        table.retarget(target);
        let result = self.install_driver_record_with_dispatch(
            name,
            DriverBackendId(idx as u64),
            MajorFunctionTable::boxed_from(table),
        );
        if result.is_ok() {
            let registered = self.register_backend(backend);
            assert_eq!(
                registered, idx,
                "backend registry changed during publication"
            );
        }
        result
    }

    fn install_driver_with_majors_kind(
        &mut self,
        name: &NtPath,
        backend: Box<dyn DriverDispatchBackend>,
        kind: DriverInstallKind,
        majors: &[u8],
    ) -> Result<DriverId, NtStatus> {
        let idx = self.backends.len();
        let target = match kind {
            DriverInstallKind::Mock => DispatchTarget::Mock(MockDispatchId(idx as u64)),
            DriverInstallKind::Kernel => DispatchTarget::Kernel(DriverBackendId(idx as u64)),
            DriverInstallKind::Peer => DispatchTarget::DriverPeer(DriverPeerId(idx as u64)),
        };
        let table = MajorFunctionTable::boxed_with_majors(majors, target);
        let result =
            self.install_driver_record_with_dispatch(name, DriverBackendId(idx as u64), table);
        if result.is_ok() {
            let registered = self.register_backend(backend);
            assert_eq!(
                registered, idx,
                "backend registry changed during publication"
            );
        }
        result
    }

    fn install_driver_record_with_dispatch(
        &mut self,
        name: &NtPath,
        backend: DriverBackendId,
        dispatch: Box<MajorFunctionTable>,
    ) -> Result<DriverId, NtStatus> {
        let driver_id = self.register_driver(DriverRecord::new_boxed(
            ObjectId::NULL,
            name.clone(),
            backend,
            dispatch,
        ));
        match self.port.create_driver_object(name, driver_id.raw()) {
            Ok(obj) => {
                self.driver_mut(driver_id)
                    .expect("just registered")
                    .object_id = obj;
                Ok(driver_id)
            }
            Err(e) => {
                self.remove_driver(driver_id);
                Err(e)
            }
        }
    }

    /// Create a device (spec §11.3, `IoCreateDevice`): a `Device` object (named
    /// under `\Device`, or unnamed for tests) owned by `driver`.
    pub fn create_device(
        &mut self,
        driver: DriverId,
        name: Option<&NtPath>,
        device_type: DeviceType,
        characteristics: DeviceCharacteristics,
        flags: DeviceFlags,
        extension_size: u32,
    ) -> Result<DeviceId, NtStatus> {
        let security = nt_security::default_device_security_descriptor(
            device_type.0,
            characteristics.bits(),
            name.is_some(),
        )
        .map_err(security_status)?;
        self.create_device_secure(
            driver, name, device_type, characteristics, flags, extension_size, &security,
        )
    }

    /// `IoCreateDeviceSecure`: a device whose access is what `security` grants. The kernel makes
    /// the object, so its owner and group come from the System token.
    pub fn create_device_secure(
        &mut self,
        driver: DriverId,
        name: Option<&NtPath>,
        device_type: DeviceType,
        characteristics: DeviceCharacteristics,
        flags: DeviceFlags,
        extension_size: u32,
        security: &[u8],
    ) -> Result<DeviceId, NtStatus> {
        if self.driver(driver).is_none() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let system = nt_security::AccessToken::system();
        let subject = nt_security::CapturedSubjectTokens {
            primary: &system,
            client: None,
            process_audit_id: 0,
        };
        let mut record = DeviceRecord::new(
            ObjectId::NULL,
            driver,
            name.cloned(),
            device_type,
            characteristics,
            flags,
            extension_size,
        );
        record.security_descriptor =
            nt_security::assign_device_security(&subject, security, &mut Default::default())
                .map_err(security_status)?;
        let device_id = self.add_device(record);
        match self.port.create_device_object(name, device_id.raw()) {
            Ok(obj) => {
                self.device_mut(device_id).expect("just added").object_id = obj;
                Ok(device_id)
            }
            Err(e) => {
                self.remove_device(device_id);
                Err(e)
            }
        }
    }

    /// What an open of `device` is checked against. `device_itself` is true when the path has
    /// nothing after the device's own name.
    pub fn device_open_security(
        &self,
        device: DeviceId,
        device_itself: bool,
    ) -> Result<(&[u8], nt_security::DeviceOpenTarget), NtStatus> {
        let record = self.device(device).ok_or(NtStatus::INVALID_PARAMETER)?;
        if record.security_descriptor.is_empty() {
            return Err(NtStatus::ACCESS_DENIED);
        }
        Ok((
            &record.security_descriptor,
            nt_security::DeviceOpenTarget {
                device_type: record.device_type.0,
                characteristics: record.characteristics.bits(),
                device_itself,
            },
        ))
    }

    /// The device whose own security a security request on `file` reads or changes. `None` when
    /// the file names something below the device, whose security its driver answers for
    /// (`IopGetSetSecurityObject`).
    pub fn device_opened_directly(&self, file: FileId) -> Result<Option<DeviceId>, NtStatus> {
        let file = self.file(file).ok_or(NtStatus::INVALID_HANDLE)?;
        Ok(file.names_device_itself().then_some(file.device_id))
    }

    pub fn device_security(&self, device: DeviceId) -> Result<&[u8], NtStatus> {
        let record = self.device(device).ok_or(NtStatus::INVALID_PARAMETER)?;
        Ok(&record.security_descriptor)
    }

    /// `IopSetDeviceSecurityDescriptors`: change the security of `device`, and with it every
    /// device of a stack that stands on a physical device. The result is `device`'s own.
    pub fn set_device_security(
        &mut self,
        device: DeviceId,
        is_physical: impl Fn(DeviceId) -> bool,
        security_information: u32,
        modification: &[u8],
    ) -> Result<(), NtStatus> {
        let top = self.device(device).ok_or(NtStatus::INVALID_PARAMETER)?.top_of_stack;
        let mut stack = alloc::vec::Vec::new();
        let mut next = Some(top);
        while let Some(member) = next {
            stack.try_reserve(1).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
            stack.push(member);
            next = self.device(member).ok_or(NtStatus::INVALID_PARAMETER)?.attached_to;
        }
        if !stack.last().is_some_and(|&lowest| is_physical(lowest)) {
            stack.clear();
            stack.push(device);
        }
        let mut result = Ok(());
        for member in stack {
            let record = self.device_mut(member).ok_or(NtStatus::INVALID_PARAMETER)?;
            let changed = nt_security::set_object_security(
                Some(&record.security_descriptor),
                security_information,
                modification,
            );
            match changed {
                Ok(descriptor) => record.security_descriptor = descriptor,
                Err(status) if member == device => result = Err(security_status(status)),
                Err(_) => {}
            }
        }
        result
    }

    /// Give an unnamed PnP device an internal Object Manager endpoint for device-interface
    /// symbolic links. Its WDM name remains absent; the endpoint resolves to this exact DeviceId.
    pub fn publish_device_interface_endpoint(
        &mut self,
        device: DeviceId,
        endpoint: &NtPath,
    ) -> Result<ObjectId, NtStatus> {
        let record = self.device(device).ok_or(NtStatus::INVALID_PARAMETER)?;
        if record.delete_pending { return Err(NtStatus::DELETE_PENDING); }
        if record.name.is_some() { return Err(NtStatus::INVALID_PARAMETER); }
        if let Some(published) = &record.interface_endpoint {
            return if published == endpoint { Ok(record.object_id) }
                else { Err(NtStatus::OBJECT_NAME_COLLISION) };
        }
        let object = self.port.publish_device_endpoint(record.object_id, endpoint, device.raw())?;
        let record = self.device_mut(device).expect("validated device remains live");
        record.object_id = object;
        record.interface_endpoint = Some(endpoint.clone());
        Ok(object)
    }

    /// Destroy a device through the I/O Manager and Object Manager. If open files or upper
    /// attachments still reference it, the record is left live and marked delete-pending.
    pub fn destroy_device(&mut self, device: DeviceId) -> Result<DeviceRecord, NtStatus> {
        if let Err(status) = self.can_delete_device(device) {
            if status == NtStatus::DELETE_PENDING {
                self.device_mut(device).expect("validated device remains live").delete_pending = true;
            }
            return Err(status);
        }
        let (object_id, object_path) = {
            let record = self.device(device).expect("preflight validated device");
            (record.object_id, record.name.clone().or(record.interface_endpoint.clone()))
        };
        if object_id != ObjectId::NULL {
            self.port
                .delete_device_object(object_id, object_path.as_ref())?;
        }
        self.delete_device(device)
    }

    /// Mark a driver unload requested and mark its devices delete-pending.
    pub fn request_driver_unload(&mut self, driver: DriverId) -> Result<(), NtStatus> {
        self.request_driver_unload_records(driver)
    }

    /// Complete a driver unload when all owned devices are free of open files and upper attachments.
    /// This tears down Object Manager device/driver objects as well as I/O Manager records.
    pub fn destroy_driver(&mut self, driver: DriverId) -> Result<DriverRecord, NtStatus> {
        self.request_driver_unload(driver)?;
        self.can_destroy_driver(driver)?;

        let devices = self.devices_of(driver).to_vec();
        for device in devices {
            self.destroy_device(device)?;
        }
        self.complete_driver_unload_callback(driver)?;
        let record = self.remove_driver_records_after_unload(driver)?;
        if record.object_id != ObjectId::NULL {
            self.port
                .delete_driver_object(record.object_id, &record.name)?;
        }
        Ok(record)
    }

    /// Create a symbolic link through the Object Manager (spec §11.4).
    pub fn create_symbolic_link(&mut self, link: &NtPath, target: &NtPath) -> Result<(), NtStatus> {
        self.port.create_symbolic_link(link, target)
    }

    /// Delete a symbolic link through the Object Manager (spec §11.4).
    pub fn delete_symbolic_link(&mut self, link: &NtPath) -> Result<(), NtStatus> {
        self.port.delete_symbolic_link(link)
    }

    /// Begin an internal File open that can retain an unfinished CREATE for later settlement.
    /// A pending result must own the original IRP and unpublished handle; a caller must never
    /// issue another CREATE just to observe the first one's completion.
    pub fn begin_retained_internal_open(
        &mut self,
        client: ClientId,
        path: &NtPath,
        desired_access: AccessMask,
        share_access: ShareAccess,
        create_options: CreateOptions,
        create_disposition: u32,
    ) -> Result<InternalOpenProgress, NtStatus> {
        let manager = self.ensure_ownership_identity()?;
        self.open_inner(
            client, path, desired_access, share_access, create_options, create_disposition,
            Some(manager),
        )
    }

    /// Observe only the exact retained CREATE. Rejection keeps ownership for a later retry.
    pub fn poll_retained_internal_open(
        &mut self,
        mut owner: RetainedInternalOpen,
    ) -> InternalOpenProgress {
        if owner.manager == 0 || owner.manager != self.ownership_identity() {
            return InternalOpenProgress::Fenced(owner, NtStatus::INVALID_HANDLE);
        }
        if owner.acknowledged_status.is_none() {
            let Some(irp) = self.irp(owner.irp_id) else {
                return InternalOpenProgress::Fenced(owner, NtStatus::INVALID_HANDLE);
            };
            if irp.client_id != owner.client
                || irp.file_id != Some(owner.file_id)
                || irp.origin_device_id != owner.device_id
                || irp.origin_major != major::IRP_MJ_CREATE
                || self.file(owner.file_id).is_none_or(|file| {
                    file.client_id != owner.client
                        || file.device_id != owner.device_id
                        || file.object_id != owner.file_object_id
                })
            {
                return InternalOpenProgress::Fenced(owner, NtStatus::INVALID_HANDLE);
            }
            match self.port.reference_file_by_handle(
                owner.client, owner.handle, AccessMask::empty(),
            ) {
                Ok(object) if object == owner.file_object_id => {}
                Ok(_) => return InternalOpenProgress::Fenced(owner, NtStatus::INVALID_HANDLE),
                Err(status) => return InternalOpenProgress::Fenced(owner, status),
            }
            let Some(completed) = self.completed_irp(owner.irp_id) else {
                return InternalOpenProgress::Pending(owner);
            };
            if completed.id != owner.irp_id
                || completed.client_id != owner.client
                || completed.file_id != Some(owner.file_id)
                || completed.device_id != owner.device_id
                || completed.major != major::IRP_MJ_CREATE
            {
                return InternalOpenProgress::Fenced(owner, NtStatus::INVALID_HANDLE);
            }
            let opens = crate::file::create_terminal_opens_file(completed.status);
            let expected_state = if opens { FileState::Open } else { FileState::Closed };
            if self.file(owner.file_id).is_none_or(|file| file.state != expected_state) {
                return InternalOpenProgress::Fenced(owner, NtStatus::INVALID_HANDLE);
            }
            if let Err(status) = self.acknowledge_completed_irp_strict(owner.irp_id) {
                return InternalOpenProgress::Fenced(owner, status);
            }
            owner.acknowledged_status = Some(completed.status);
        }
        let status = owner.acknowledged_status.expect("retained CREATE must be acknowledged");
        if crate::file::create_terminal_opens_file(status) {
            match self.reference_open_file_details(owner.client, owner.handle, AccessMask::empty()) {
                Ok((file, device, object))
                    if (file, device, object)
                        == (owner.file_id, owner.device_id, owner.file_object_id) =>
                {
                    InternalOpenProgress::Ready(Ok((owner.handle, file, device, object)))
                }
                Ok(_) => InternalOpenProgress::Fenced(owner, NtStatus::INVALID_HANDLE),
                Err(status) => InternalOpenProgress::Fenced(owner, status),
            }
        } else {
            if !owner.handle_closed {
                if let Err(close_status) = self.port.close_handle(owner.client, owner.handle) {
                    return InternalOpenProgress::Fenced(owner, close_status);
                }
                owner.handle_closed = true;
            }
            match self.release_external_file(owner.client, owner.file_id) {
                Ok(()) => InternalOpenProgress::Ready(Err(status)),
                Err(release_status) => InternalOpenProgress::Fenced(owner, release_status),
            }
        }
    }

    /// Open a device File and resolve the exact File, Device and Object Manager identities.
    /// A failed post-open lookup closes the transient handle before reporting the failure.
    pub fn open_with_details(
        &mut self,
        client: ClientId,
        path: &NtPath,
        desired_access: AccessMask,
        share_access: ShareAccess,
        create_options: CreateOptions,
        create_disposition: u32,
    ) -> Result<(HandleValue, FileId, DeviceId, ObjectId), NtStatus> {
        let handle = self.open(
            client,
            path,
            desired_access,
            share_access,
            create_options,
            create_disposition,
        )?;
        match self.reference_open_file_details(client, handle, AccessMask::empty()) {
            Ok((file, device, object)) => Ok((handle, file, device, object)),
            Err(status) => {
                self.close(client, handle)
                    .expect("opened device File must remain closable after identity lookup failure");
                Err(status)
            }
        }
    }

    /// Open (create) a file on a device `path` (spec §12.3). Returns the Object
    /// Manager file handle on success; on any failure the File object + IRP are
    /// cleaned up. v0.1 completes creates synchronously.
    pub fn open(
        &mut self,
        client: ClientId,
        path: &NtPath,
        desired_access: AccessMask,
        share_access: ShareAccess,
        create_options: CreateOptions,
        create_disposition: u32,
    ) -> Result<HandleValue, NtStatus> {
        match self.open_inner(
            client, path, desired_access, share_access, create_options, create_disposition, None,
        )? {
            InternalOpenProgress::Ready(Ok((handle, _, _, _))) => Ok(handle),
            InternalOpenProgress::Ready(Err(status)) => Err(status),
            InternalOpenProgress::Pending(_) | InternalOpenProgress::Fenced(_, _) => {
                unreachable!("synchronous CREATE must never transfer a retained open")
            }
        }
    }

    fn open_inner(
        &mut self,
        client: ClientId,
        path: &NtPath,
        desired_access: AccessMask,
        share_access: ShareAccess,
        create_options: CreateOptions,
        create_disposition: u32,
        retained_manager: Option<u64>,
    ) -> Result<InternalOpenProgress, NtStatus> {
        // 1. Resolve the Device object (the OM follows symbolic links).
        let device_object = self.port.open_device_object(path)?;
        let device_id = self
            .find_device_by_object(device_object)
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        let origin_driver_id = self
            .device(device_id)
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?
            .driver_id;

        // 2. Allocate the FileRecord.
        let file_id = self.add_file(FileRecord::new(
            ObjectId::NULL,
            client,
            device_id,
            desired_access,
            share_access,
            create_options,
            path.to_unicode_string(),
        ));

        // 3. Broker the OM File object + a handle for the client (spec §8.4).
        let (file_object, handle) = match self.port.create_file_object_and_handle(
            client,
            device_object,
            file_id.raw(),
            desired_access,
        ) {
            Ok(x) => x,
            Err(e) => {
                self.release_file_record(file_id)?;
                return Err(e);
            }
        };
        let object_reference = match self.port.retain_file_object(client, handle) {
            Ok(reference) => reference,
            Err(status) => {
                let _ = self.port.close_handle(client, handle);
                self.release_file_record(file_id)?;
                return Err(status);
            }
        };
        {
            let file = self.file_mut(file_id).expect("just added");
            file.object_id = file_object;
            file.object_reference = object_reference;
        }

        // 4. Build + dispatch IRP_MJ_CREATE.
        let irp = match self.build_irp_record(
            client,
            origin_driver_id,
            device_id,
            Some(file_id),
            major::IRP_MJ_CREATE,
            IoParameters::Create(CreateParameters {
                opened_case_sensitive: false,
                desired_access,
                share_access,
                create_options,
                create_disposition,
                file_attributes: 0,
                ea_length: 0,
                security_length: 0,
                client_qos: 0,
                related_file: None,
                endpoint: Default::default(),
            }),
        ) {
            Ok(irp) => irp,
            Err(status) => {
                let _ = self.port.close_handle(client, handle);
                self.release_file_record(file_id)?;
                return Err(status);
            }
        };
        let irp_id = match self.allocate_irp(irp) {
            Ok(id) => id,
            Err(status) => {
                let _ = self.port.close_handle(client, handle);
                self.release_file_record(file_id)?;
                return Err(status);
            }
        };
        let retained_owner = || RetainedInternalOpen {
            manager: retained_manager.expect("only retained opens construct a ticket"),
            client,
            handle,
            file_id,
            device_id,
            file_object_id: file_object,
            irp_id,
            acknowledged_status: None,
            handle_closed: false,
        };
        // Reentrant IoCompleteRequest may finish CREATE inside dispatch. Reserve the fallback
        // retirement slot before that native effect so an ACK failure can never orphan its IRP.
        if let Err(status) = self.reserve_manager_owned_irp_slot() {
            self.cleanup_failed_open(client, file_id, handle, irp_id)?;
            return Err(status);
        }
        self.irp_mut(irp_id)
            .unwrap()
            .transition(IrpState::Initialized);
        self.file_mut(file_id)
            .unwrap()
            .transition(FileState::CreateIrpDispatched);
        self.irp_mut(irp_id)
            .unwrap()
            .transition(IrpState::Dispatched);

        let mut empty: [u8; 0] = [];
        let outcome = self.dispatch(irp_id, &mut empty);
        if matches!(outcome, Ok(DispatchOutcome::Pending))
            && self.irp(irp_id).is_some_and(|irp| irp.state == IrpState::Dispatched)
        {
            self.publish_ready_completion_for(irp_id);
        }

        // A reentrant IoCompleteRequest can publish terminal CREATE before dispatch returns.
        // Its canonical completion has already moved the File to Open or Closed. The original
        // handle is valid only after the exact backend acknowledges that completion.
        if self
            .irp(irp_id)
            .map(|irp| irp.state != IrpState::Dispatched)
            .unwrap_or(true)
        {
            if let Some(completed) = self.completed_irp(irp_id) {
                assert_eq!(completed.file_id, Some(file_id));
                assert_eq!(completed.client_id, client);
                assert_eq!(completed.major, major::IRP_MJ_CREATE);
                let status = completed.status;
                if retained_manager.is_some() {
                    return Ok(self.poll_retained_internal_open(retained_owner()));
                }
                if let Err(ack_status) = self.acknowledge_completed_irp_strict(irp_id) {
                    self.claim_manager_owned_irp(client, irp_id)
                        .expect("pre-reserved CREATE retirement owner disappeared");
                    if self.file(file_id).is_some_and(|file| file.state == FileState::Open) {
                        self.port.close_handle(client, handle)
                            .expect("unpublished CREATE handle could not close after ACK failure");
                        self.queue_external_file_release(client, file_id)
                            .expect("completed CREATE File could not queue release after ACK failure");
                    } else {
                        self.port.close_handle(client, handle)
                            .expect("unpublished CREATE handle could not close after ACK failure");
                        if let Some(file) = self.file_mut(file_id) {
                            file.close_deferred = true;
                        }
                        self.queue_deferred_file_close(file_id);
                    }
                    return Err(ack_status);
                }
                if crate::file::create_terminal_opens_file(status)
                    && self.file(file_id).is_some_and(|file| file.state == FileState::Open)
                {
                    return Ok(InternalOpenProgress::Ready(Ok((
                        handle, file_id, device_id, file_object,
                    ))));
                }
                self.port.close_handle(client, handle)
                    .expect("failed CREATE handle could not close after ACK");
                self.release_external_file(client, file_id)?;
                return Ok(InternalOpenProgress::Ready(Err(status)));
            }
            if retained_manager.is_some() {
                return Ok(InternalOpenProgress::Pending(retained_owner()));
            }
            if let Some(file) = self.file_mut(file_id) {
                file.transition(FileState::ClosePending);
                file.close_deferred = true;
            }
            let _ = self.port.close_handle(client, handle);
            return Err(NtStatus::PENDING);
        }

        // 5. Apply the outcome.
        match outcome {
            Ok(DispatchOutcome::Completed {
                status,
                information,
                file_context,
            }) if status.is_success() => {
                if let Some(irp) = self.irp_mut(irp_id) {
                    irp.transition(IrpState::Completing);
                    irp.transition(IrpState::Completed);
                    irp.status = status;
                    irp.information = information;
                }
                let file = self.file_mut(file_id).unwrap();
                file.driver_context = file_context;
                file.transition(FileState::Open);
                self.free_irp(irp_id);
                Ok(InternalOpenProgress::Ready(Ok((
                    handle, file_id, device_id, file_object,
                ))))
            }
            Ok(DispatchOutcome::Completed { status, .. }) => {
                self.cleanup_failed_open(client, file_id, handle, irp_id)?;
                Err(status)
            }
            Ok(DispatchOutcome::Failed { status }) => {
                self.cleanup_failed_open(client, file_id, handle, irp_id)?;
                Err(status)
            }
            Ok(DispatchOutcome::Pending) => {
                if let Some(irp) = self.irp_mut(irp_id) {
                    irp.transition(IrpState::Pending);
                }
                if retained_manager.is_some() {
                    return Ok(InternalOpenProgress::Pending(retained_owner()));
                }
                if let Some(file) = self.file_mut(file_id) {
                    file.transition(FileState::ClosePending);
                    file.close_deferred = true;
                }
                let _ = self.port.close_handle(client, handle);
                let _ = self.cancel(client, irp_id);
                Err(NtStatus::PENDING)
            }
            Err(status) => {
                self.cleanup_failed_open(client, file_id, handle, irp_id)?;
                Err(status)
            }
        }
    }

    // --- internals ---------------------------------------------------------

    fn find_device_by_object(&self, obj: ObjectId) -> Option<DeviceId> {
        self.devices
            .iter()
            .find(|(_, d)| d.object_id == obj)
            .map(|(id, _)| id)
    }

    /// Route an IRP to its device's driver backend + dispatch it.
    pub(crate) fn dispatch(
        &mut self,
        irp_id: IrpId,
        system_buffer: &mut [u8],
    ) -> Result<DispatchOutcome, NtStatus> {
        let driver_id = {
            let irp = self.irp(irp_id).ok_or(NtStatus::INVALID_PARAMETER)?;
            irp.current_stack()
                .ok_or(NtStatus::INVALID_PARAMETER)?
                .driver_id
        };
        let outcome = self.dispatch_to_driver(driver_id, irp_id, system_buffer);
        #[cfg(test)]
        if let Some(status) = self.test_reentrant_create_status.take() {
            assert!(self.publish_driver_completion(
                driver_id,
                crate::dispatch::DriverCompletion {
                    irp_id,
                    status,
                    information: 0,
                    file_context: Some(0x1234),
                }
            ));
        }
        outcome
    }

    fn cleanup_failed_open(
        &mut self,
        client: ClientId,
        file_id: FileId,
        handle: HandleValue,
        irp_id: IrpId,
    ) -> Result<(), NtStatus> {
        // The I/O Manager's retained ObjectRef keeps the File alive until the
        // IRP reference is gone and this teardown releases the record.
        let _ = self.port.close_handle(client, handle);
        let file = self.file_mut(file_id).ok_or(NtStatus::INVALID_HANDLE)?;
        file.transition(FileState::Closed);
        file.close_deferred = true;
        self.free_irp(irp_id);
        self.release_external_file(client, file_id)
    }
}
