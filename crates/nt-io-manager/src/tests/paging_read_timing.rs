use super::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

std::thread_local! {
    static CLOCK: Cell<Option<u64>> = const { Cell::new(None) };
    static READS: Cell<usize> = const { Cell::new(0) };
}

fn clock() -> Option<u64> {
    READS.set(READS.get() + 1);
    CLOCK.get()
}

#[derive(Default)]
struct BackendState {
    pending: Option<IrpId>,
    ready: Option<IrpId>,
    refuse_ack: bool,
    complete_inline: bool,
}

struct Backend(Rc<RefCell<BackendState>>);

impl DriverDispatchBackend for Backend {
    fn dispatch_irp(
        &mut self,
        _context: DispatchContext<'_>,
        irp: &IrpProjection,
    ) -> Result<DispatchOutcome, NtStatus> {
        let mut state = self.0.borrow_mut();
        if irp.major == major::IRP_MJ_READ && !state.complete_inline {
            state.pending = Some(irp.irp_id);
            return Ok(DispatchOutcome::Pending);
        }
        Ok(DispatchOutcome::Completed {
            status: NtStatus::SUCCESS,
            information: 0,
            file_context: None,
        })
    }

    fn cancel_irp(&mut self, _irp_id: IrpId) -> Result<(), NtStatus> {
        Err(NtStatus::NOT_SUPPORTED)
    }

    fn poll_completion(&mut self) -> Option<DriverCompletion> {
        let irp_id = self.0.borrow_mut().ready.take()?;
        Some(DriverCompletion {
            irp_id,
            status: NtStatus::SUCCESS,
            information: 0,
            file_context: None,
        })
    }

    fn acknowledge_completion(&mut self, irp_id: IrpId) -> Result<(), NtStatus> {
        let mut state = self.0.borrow_mut();
        assert_eq!(state.pending, Some(irp_id));
        if state.refuse_ack {
            return Err(NtStatus::DEVICE_NOT_READY);
        }
        state.pending = None;
        Ok(())
    }
}

fn setup() -> (
    IoManager<MockObjectPort>,
    ClientId,
    DeviceId,
    FileId,
    Rc<RefCell<BackendState>>,
) {
    let state = Rc::new(RefCell::new(BackendState::default()));
    let (mut manager, client, handle) =
        open_device_with_backend(Box::new(Backend(state.clone())), AccessMask::GENERIC_READ);
    let file = manager
        .reference_open_file(client, handle, AccessMask::GENERIC_READ)
        .unwrap()
        .0;
    let device = manager.file(file).unwrap().device_id;
    (manager, client, device, file, state)
}

fn pending_timed_read(
    manager: &mut IoManager<MockObjectPort>,
    client: ClientId,
    device: DeviceId,
    file: FileId,
) -> IrpId {
    let result = manager
        .build_and_dispatch_timed_paging_read(client, device, file, 7, 0, &mut [0; 16], clock)
        .unwrap();
    let ExternalDispatchResult::Pending { irp_id } = result else {
        panic!("the read must be pending");
    };
    irp_id
}

#[test]
fn exact_publication_and_positive_ack_have_their_own_stamps() {
    let (mut manager, client, device, file, state) = setup();
    CLOCK.set(Some(10));
    READS.set(0);
    let irp = pending_timed_read(&mut manager, client, device, file);
    assert_eq!(manager.paging_read_published_at(irp), None);
    assert_eq!(READS.get(), 0);

    CLOCK.set(Some(20));
    state.borrow_mut().ready = Some(irp);
    assert_eq!(manager.pump(), 1);
    CLOCK.set(Some(30));
    assert_eq!(manager.completed_irp(irp).unwrap().id, irp);
    assert_eq!(manager.paging_read_published_at(irp), Some(20));

    state.borrow_mut().refuse_ack = true;
    assert_eq!(
        manager.acknowledge_timed_paging_read_strict(irp),
        Err(NtStatus::DEVICE_NOT_READY)
    );
    assert_eq!(manager.paging_read_published_at(irp), Some(20));
    assert_eq!(READS.get(), 1);

    CLOCK.set(Some(40));
    state.borrow_mut().refuse_ack = false;
    let (completion, timing) = manager.acknowledge_timed_paging_read_strict(irp).unwrap();
    assert_eq!(completion.id, irp);
    assert_eq!(
        timing,
        Some(PagingReadCompletionTiming {
            published_at: Some(20),
            backend_acknowledged_at: Some(40),
        })
    );
    assert_eq!(manager.paging_read_published_at(irp), None);
    assert_eq!(READS.get(), 2);

    let new_irp = pending_timed_read(&mut manager, client, device, file);
    assert_eq!(new_irp.slot(), irp.slot());
    assert_ne!(new_irp.generation(), irp.generation());
    assert_eq!(
        manager.acknowledge_timed_paging_read_strict(irp),
        Err(NtStatus::INVALID_PARAMETER)
    );
    assert_eq!(manager.paging_read_published_at(new_irp), None);
    assert_eq!(READS.get(), 2);
}

#[test]
fn terminal_publication_while_dispatched_survives_the_pending_return() {
    let (mut manager, client, device, file, _) = setup();
    CLOCK.set(None);
    READS.set(0);
    let irp = pending_timed_read(&mut manager, client, device, file);
    let driver = manager.device(device).unwrap().driver_id;
    // Model the backend publishing while its original dispatch frame is still active.
    manager.irp_mut(irp).unwrap().state = IrpState::Dispatched;
    assert!(manager.publish_driver_completion(
        driver,
        DriverCompletion {
            irp_id: irp,
            status: NtStatus::SUCCESS,
            information: 0,
            file_context: None,
        }
    ));
    assert!(matches!(
        manager.complete_external_dispatch(irp, Ok(DispatchOutcome::Pending)),
        ExternalDispatchResult::Pending { irp_id } if irp_id == irp
    ));

    CLOCK.set(Some(40));
    let (_, timing) = manager.acknowledge_timed_paging_read_strict(irp).unwrap();
    assert_eq!(
        timing,
        Some(PagingReadCompletionTiming {
            published_at: None,
            backend_acknowledged_at: Some(40),
        })
    );
    assert_eq!(READS.get(), 2);
}

#[test]
fn inline_and_returned_reads_do_not_manufacture_ack_stamps() {
    let (mut manager, client, device, file, state) = setup();
    CLOCK.set(Some(10));
    READS.set(0);
    state.borrow_mut().complete_inline = true;
    for _ in 0..9 {
        assert!(matches!(
            manager
                .build_and_dispatch_timed_paging_read(
                    client,
                    device,
                    file,
                    7,
                    0,
                    &mut [0; 16],
                    clock
                )
                .unwrap(),
            ExternalDispatchResult::Completed { .. }
        ));
    }
    assert_eq!(READS.get(), 0);
    assert_eq!(manager.irp_count(), 0);

    state.borrow_mut().complete_inline = false;
    let irp = pending_timed_read(&mut manager, client, device, file);
    let driver = manager.device(device).unwrap().driver_id;
    manager
        .complete_returned_irp(
            driver,
            ReturnedIrp {
                irp_id: irp,
                status: NtStatus::SUCCESS,
                information: 0,
                file_context: None,
                output: Vec::new(),
            },
        )
        .unwrap();
    CLOCK.set(Some(20));
    let (_, timing) = manager.acknowledge_timed_paging_read_strict(irp).unwrap();
    assert_eq!(
        timing,
        Some(PagingReadCompletionTiming {
            published_at: Some(10),
            backend_acknowledged_at: None,
        })
    );
    assert_eq!(READS.get(), 1);
    assert_eq!(state.borrow().pending, Some(irp));
}

#[test]
fn exhausted_watch_slots_still_allow_completion() {
    let (mut manager, client, device, file, state) = setup();
    CLOCK.set(Some(10));
    READS.set(0);
    for _ in 0..8 {
        pending_timed_read(&mut manager, client, device, file);
    }
    let untracked = pending_timed_read(&mut manager, client, device, file);
    state.borrow_mut().ready = Some(untracked);
    assert_eq!(manager.pump(), 1);
    assert_eq!(manager.paging_read_published_at(untracked), None);
    assert_eq!(
        manager
            .acknowledge_timed_paging_read_strict(untracked)
            .unwrap()
            .1,
        None
    );
    assert_eq!(READS.get(), 0);
}

#[test]
fn a_synthetic_transport_failure_has_publication_without_backend_ack_timing() {
    let (mut manager, client, device, file, _) = setup();
    CLOCK.set(Some(10));
    READS.set(0);
    let irp = pending_timed_read(&mut manager, client, device, file);
    let driver = manager.device(device).unwrap().driver_id;
    assert!(manager.publish_transport_fault_completion(
        driver,
        DriverCompletion {
            irp_id: irp,
            status: NtStatus::DEVICE_NOT_CONNECTED,
            information: 0,
            file_context: None,
        }
    ));
    CLOCK.set(Some(20));
    let (completion, timing) = manager.acknowledge_timed_paging_read_strict(irp).unwrap();
    assert_eq!(
        completion.completion_origin,
        IrpCompletionOrigin::TransportFault
    );
    assert_eq!(
        timing,
        Some(PagingReadCompletionTiming {
            published_at: Some(10),
            backend_acknowledged_at: None,
        })
    );
    assert_eq!(READS.get(), 1);
}
