use crate::process_identity::{ProcessGeneration, ProcessIdentity};
use crate::processor_deferred_query::{
    DeferredProcessorError, DeferredProcessorQuery, PreparedProcessorQuery,
};
use crate::processor_route::{ProcessorReadRoute, ProcessorRouteError};
use crate::thread_binding::ThreadBinding;
use crate::thread_publication::ThreadPublicationSlot;
use crate::thread_slot::{ProcessorRuntimeIdentity, RuntimeIdentity, ThreadIngressError, ThreadRuntimeSlot};
use crate::thread_physical_placement::{
    PhysicalPlacementOwner, PlacementEffect, PlacementError, PlacementIdentity, PlacementReadOwner,
};
use core::cell::Cell;
use nt_component_suspension::executor_local::{
    PhysicalTcbClaim, PhysicalWorkerEndpointClaim, TcbIdentity,
};
use nt_component_suspension::RootReplySlotTable;
use nt_component_suspension::{
    ExactPassiveReceiveProof, ExecutorError, ExecutorFaultBinding, ExecutorResume, ExecutorRun,
    ExecutorState, ExecutorTable, HostedIngressClaim, LiveHostedReplySettlementObservation, LiveJobId,
    LiveNormalTerminal, RootReplyIdentity,
};

use nt_delay_execution::{due_time, Queue as DelayQueue, TimeSnapshot, WaitActivation, WaitOwner, Waiter};

fn binding() -> ThreadBinding<u8> {
    ThreadBinding {
        pi: 3,
        process: ProcessIdentity {
            pid: 42,
            generation: ProcessGeneration::Hosted(7),
        },
        tid: 512,
        badge: 0x44,
        role: 1,
        tcb: 0x100,
        reservations: None,
    }
}

fn placement() -> PlacementIdentity {
    let binding = binding();
    PlacementIdentity {
        process: binding.process,
        tid: binding.tid,
        tcb: binding.tcb,
        sched_context: 0x200,
    }
}

struct JobFixture {
    table: ExecutorTable,
    run: ExecutorRun,
    _tcb: PhysicalTcbClaim,
    endpoint: PhysicalWorkerEndpointClaim,
    _private_owner: RootReplySlotTable,
    _supervisor_owner: RootReplySlotTable,
    private_reply: RootReplyIdentity,
    hosted_owner: RootReplySlotTable,
    hosted_reply: RootReplyIdentity,
    job: LiveJobId,
}

fn job_with_identity(thread: ThreadBinding<u8>, sched_context: u64, entered: bool) -> JobFixture {
    let (mut table, token) = ExecutorTable::try_new(1).unwrap();
    // SAFETY: the fixture represents a bootstrapped worker at its private receive.
    let _executor = unsafe { table.register(&token).unwrap() };
    let run = table.resume(token, ExecutorResume::Unrouted).ok().unwrap();
    let tcb = unsafe { PhysicalTcbClaim::new(TcbIdentity::new(0x20, 7), 0x120).unwrap() };
    let mut private_owner = RootReplySlotTable::new(1).unwrap();
    let private_reply = private_owner.insert_used(0x130).unwrap();
    let mut supervisor_owner = RootReplySlotTable::new(1).unwrap();
    let supervisor_reply = supervisor_owner.insert_used(0x140).unwrap();
    let fault = unsafe {
        ExecutorFaultBinding::from_native(run.executor(), &tcb, private_reply, supervisor_reply)
            .unwrap()
    };
    table.bind_fault(&run, fault).unwrap();
    let endpoint = unsafe { PhysicalWorkerEndpointClaim::from_native(&tcb, 0x180, 1).unwrap() };
    let mut hosted_owner = RootReplySlotTable::new(1).unwrap();
    let hosted_reply = hosted_owner.insert_used(0x150).unwrap();
    // SAFETY: this fixture models an authenticated native receive whose exact hosted Reply
    // and published thread runtime are retained for the full live job.
    let ingress = unsafe {
        HostedIngressClaim::after_checked_native_ingress(
            thread.pi, thread.process, thread.tid, thread.badge, thread.tcb,
            sched_context, hosted_reply,
        ).unwrap()
    };
    let job = table
        .bind_live_job(&run, &hosted_owner, hosted_reply, &endpoint, ingress)
        .unwrap();
    if entered {
        table.mark_live_job_call_entered(
            &run, job, &hosted_owner, hosted_reply, &endpoint,
        ).unwrap();
    }
    JobFixture {
        table,
        run,
        _tcb: tcb,
        endpoint,
        _private_owner: private_owner,
        _supervisor_owner: supervisor_owner,
        private_reply,
        hosted_owner,
        hosted_reply,
        job,
    }
}

fn job() -> JobFixture {
    job_with_identity(binding(), placement().sched_context, true)
}

fn read_owner() -> PlacementReadOwner {
    PlacementReadOwner::try_new(PhysicalPlacementOwner::new(placement(), 2, 4).unwrap()).unwrap()
}

#[derive(Debug)]
struct PublishedProcessorRuntime {
    binding: ThreadBinding<u8>,
    placement: PlacementIdentity,
    publication: ThreadPublicationSlot,
    owner: PlacementReadOwner,
    other_busy: Cell<bool>,
}

impl RuntimeIdentity for PublishedProcessorRuntime {
    type Role = u8;

    fn binding(&self) -> ThreadBinding<u8> { self.binding }
    fn publication(&self) -> &ThreadPublicationSlot { &self.publication }
    fn control_busy(&self) -> bool { !self.owner.may_retire() }
}

impl ProcessorRuntimeIdentity for PublishedProcessorRuntime {
    fn processor_placement(&self) -> PlacementIdentity { self.placement }
    fn processor_loan_owner(&self) -> Option<&PlacementReadOwner> { Some(&self.owner) }
    fn processor_loan_owner_mut(&mut self) -> Option<&mut PlacementReadOwner> {
        Some(&mut self.owner)
    }
    fn other_processor_control_busy(&self) -> bool { self.other_busy.get() }
}

#[test]
fn retained_processor_loan_revalidates_owner_without_readmitting_external_ingress() {
    let mut fixture = job_with_identity(binding(), placement().sched_context, false);
    let mut slot = ThreadRuntimeSlot::empty();
    slot.insert(PublishedProcessorRuntime {
        binding: binding(),
        placement: placement(),
        publication: ThreadPublicationSlot::empty(),
        owner: read_owner(),
        other_busy: Cell::new(false),
    }).unwrap();
    let mut foreign = binding();
    foreign.process.generation = ProcessGeneration::Hosted(8);
    let mut foreign_placement = placement();
    foreign_placement.sched_context += 1;
    let route = unsafe {
        let runtime = slot.ordinary_mut().unwrap();
        ProcessorReadRoute::acquire(
            &mut runtime.owner, binding(), binding(), placement(), placement(), fixture.job,
        )
    }.unwrap();
    assert_eq!(slot.admit_ingress(binding().badge, Some(binding().process)).unwrap_err(),
        ThreadIngressError::Publishing);
    slot.owner().unwrap().other_busy.set(true);
    assert!(slot.retained_processor_owner(binding(), placement(), fixture.job, &route).is_none());
    assert!(slot.retained_processor_loan_mut(binding(), placement(), fixture.job, &route).is_none());
    slot.owner().unwrap().other_busy.set(false);
    assert!(slot.retained_processor_owner(foreign, placement(), fixture.job, &route).is_none());
    assert!(slot.retained_processor_owner(binding(), foreign_placement, fixture.job, &route).is_none());
    assert!(slot.retained_processor_loan_mut(foreign, placement(), fixture.job, &route).is_none());
    assert!(slot.retained_processor_loan_mut(binding(), foreign_placement, fixture.job, &route).is_none());
    assert!(slot.retained_processor_owner(binding(), placement(), fixture.job, &route).is_some(),
        "the exact retained owner must remain readable under its own processor loan");
    let mut other = job_with_identity(binding(), placement().sched_context, false);
    let mut foreign_owner = read_owner();
    let foreign_route = unsafe { ProcessorReadRoute::acquire(
        &mut foreign_owner, binding(), binding(), placement(), placement(), other.job,
    ) }.unwrap();
    assert!(slot.retained_processor_owner(binding(), placement(), other.job,
        &foreign_route).is_none());
    assert!(slot.retained_processor_owner(binding(), placement(), fixture.job,
        &foreign_route).is_none());
    assert!(slot.retained_processor_loan_mut(binding(), placement(), other.job,
        &foreign_route).is_none());
    let owner = slot.retained_processor_loan_mut(binding(), placement(), fixture.job, &route)
        .expect("the exact retained owner must be available to cancel its own processor loan");
    let (_other_token, foreign_no_effect) = unsafe {
        other.table.abort_live_job_before_native(
            other.run, other.job, &other.hosted_owner,
            other.hosted_reply, &other.endpoint,
        )
    }.unwrap();
    let (error, route, foreign_no_effect) = route
        .cancel_before_native(owner, foreign_no_effect).unwrap_err();
    assert_eq!(error, ProcessorRouteError::WrongJob);
    assert!(!owner.may_retire());
    let _foreign_no_effect = foreign_route.cancel_before_native(
        &mut foreign_owner, foreign_no_effect).unwrap();
    let (_token, no_effect) = unsafe {
        fixture.table.abort_live_job_before_native(
            fixture.run, fixture.job, &fixture.hosted_owner,
            fixture.hosted_reply, &fixture.endpoint,
        )
    }.unwrap();
    let _no_effect = route.cancel_before_native(owner, no_effect).unwrap();
    assert!(owner.may_retire());
    assert!(slot.admit_ingress(binding().badge, Some(binding().process)).is_ok());
}

#[test]
fn route_admission_requires_exact_binding_placement_and_job_nonce() {
    let fixture = job();
    assert_ne!(fixture.job.nonce(), 0);
    for wrong in 0..6 {
        let mut caller = binding();
        let mut claimed_placement = placement();
        match wrong {
            0 => caller.pi += 1,
            1 => caller.tid += 1,
            2 => caller.badge += 1,
            3 => caller.process.generation = ProcessGeneration::Hosted(8),
            4 => claimed_placement.tcb += 1,
            _ => claimed_placement.sched_context += 1,
        }
        let mut owner = read_owner();
        let result = unsafe {
            ProcessorReadRoute::acquire(
                &mut owner,
                caller,
                binding(),
                placement(),
                claimed_placement,
                fixture.job,
            )
        };
        assert!(matches!(result, Err(ProcessorRouteError::WrongIdentity)));
        assert!(owner.may_retire());
    }
    let mut owner = read_owner();
    let root_result = crate::thread_physical_placement::processor_query_result(
        owner.current_core(placement()),
    );
    let route = unsafe {
        ProcessorReadRoute::acquire(
            &mut owner,
            binding(),
            binding(),
            placement(),
            placement(),
            fixture.job,
        )
    }
    .unwrap();
    assert_eq!(route.result(), Ok(2));
    assert_eq!(route.result(), root_result);
    assert!(!owner.may_retire());
    route.retain_unresolved(&mut owner).unwrap();
    assert!(!owner.may_retire());
}

#[test]
fn pre_call_refusal_cancels_exact_placement_loan_without_retiring_hosted_reply() {
    let mut fixture = job_with_identity(binding(), placement().sched_context, false);
    let mut owner = read_owner();
    let ready = deferred(&fixture).redrive_once(binding(), placement(),
        &fixture.hosted_owner, fixture.hosted_reply, 41, 0, Some(fixture.job), Ok(2)).unwrap();
    let route = unsafe {
        ProcessorReadRoute::acquire(
            &mut owner, binding(), binding(), placement(), placement(), fixture.job,
        )
    }.unwrap();
    assert!(!owner.may_retire());
    let executor = fixture.run.executor();
    let (_token, no_effect) = unsafe {
        fixture.table.abort_live_job_before_native(
            fixture.run, fixture.job, &fixture.hosted_owner,
            fixture.hosted_reply, &fixture.endpoint,
        )
    }.unwrap();
    let no_effect = route.cancel_before_native(&mut owner, no_effect).unwrap();
    let deferred_again = ready.defer_no_effect(no_effect).unwrap();
    assert_eq!(deferred_again.reply(), fixture.hosted_reply);
    assert!(owner.may_retire());
    assert_eq!(fixture.table.live_job(executor), Ok(None));
    assert_eq!(
        fixture.hosted_owner.state(fixture.hosted_reply),
        Ok(nt_component_suspension::RootReplySlotState::Used)
    );
}

#[test]
fn a_valid_job_for_thread_b_cannot_borrow_thread_a_placement() {
    for mismatch in 0..6 {
        let mut thread_b = binding();
        let mut sc_b = placement().sched_context;
        match mismatch {
            0 => thread_b.pi += 1,
            1 => thread_b.process.generation = ProcessGeneration::Hosted(8),
            2 => thread_b.tid += 1,
            3 => thread_b.badge += 1,
            4 => thread_b.tcb += 1,
            _ => sc_b += 1,
        }
        let fixture = job_with_identity(thread_b, sc_b, true);
        let mut owner_a = read_owner();
        let result = unsafe {
            ProcessorReadRoute::acquire(
                &mut owner_a,
                binding(),
                binding(),
                placement(),
                placement(),
                fixture.job,
            )
        };
        assert!(
            matches!(result, Err(ProcessorRouteError::WrongIdentity)),
            "mismatch {mismatch}"
        );
        assert!(
            owner_a.may_retire(),
            "foreign job must not acquire A's placement loan"
        );
    }
}

#[test]
fn private_terminal_and_hosted_reply_both_precede_placement_loan_release() {
    let mut fixture = job();
    let mut owner = read_owner();
    let route = unsafe {
        ProcessorReadRoute::acquire(
            &mut owner,
            binding(),
            binding(),
            placement(),
            placement(),
            fixture.job,
        )
    }
    .unwrap();
    let executor = fixture.run.executor();
    let rearm = unsafe {
        ExactPassiveReceiveProof::after_checked_query(
            executor,
            &fixture.endpoint,
            fixture.private_reply,
        )
        .unwrap()
    };
    let terminal = unsafe {
        LiveNormalTerminal::acknowledged(fixture.job, route.result().unwrap(), fixture.private_reply, rearm)
            .unwrap()
    };
    let (token, result) = fixture
        .table
        .accept_live_terminal(fixture.run, terminal)
        .ok()
        .unwrap();
    assert_eq!(result, 2);
    assert_eq!(
        fixture.table.state(executor),
        Ok(ExecutorState::AwaitingHostedReply)
    );
    assert!(!owner.may_retire());
    let observed = unsafe {
        LiveHostedReplySettlementObservation::after_checked_native_completion(
            &fixture.hosted_owner,
            fixture.hosted_reply,
            nt_component_suspension::IngressReplyObservation::Acknowledged,
        )
        .unwrap()
    };
    let settled = fixture
        .table
        .observe_live_hosted_reply_settlement(&token, executor, fixture.job, observed)
        .unwrap();
    route.settle_checked_normal(&mut owner, settled).unwrap();
    assert!(owner.may_retire());
    assert_eq!(fixture.table.state(executor), Ok(ExecutorState::Idle));
}

#[test]
fn wrong_private_reply_or_endpoint_quarantines_without_releasing_placement() {
    for wrong_reply in [true, false] {
        let mut fixture = job();
        let mut owner = read_owner();
        let route = unsafe {
            ProcessorReadRoute::acquire(
                &mut owner,
                binding(),
                binding(),
                placement(),
                placement(),
                fixture.job,
            )
        }
        .unwrap();
        let executor = fixture.run.executor();
        let mut foreign_owner = RootReplySlotTable::new(1).unwrap();
        let foreign_reply = foreign_owner.insert_used(0x131).unwrap();
        let (reply, proof) = if wrong_reply {
            let proof = unsafe {
                ExactPassiveReceiveProof::after_checked_query(
                    executor,
                    &fixture.endpoint,
                    fixture.private_reply,
                )
                .unwrap()
            };
            (foreign_reply, proof)
        } else {
            // SAFETY: a distinct endpoint claim is submitted as an adversarial proof.
            let tcb = unsafe { PhysicalTcbClaim::new(TcbIdentity::new(0x20, 7), 0x120).unwrap() };
            let wrong =
                unsafe { PhysicalWorkerEndpointClaim::from_native(&tcb, 0x181, 2).unwrap() };
            let proof = unsafe {
                ExactPassiveReceiveProof::after_checked_query(
                    executor,
                    &wrong,
                    fixture.private_reply,
                )
                .unwrap()
            };
            (fixture.private_reply, proof)
        };
        let terminal = unsafe {
            LiveNormalTerminal::acknowledged(fixture.job, route.result().unwrap(), reply, proof).unwrap()
        };
        let (error, _, _) = fixture
            .table
            .accept_live_terminal(fixture.run, terminal)
            .err()
            .unwrap();
        assert_eq!(error, ExecutorError::LiveJobIdentityMismatch);
        assert_eq!(
            fixture.table.state(executor),
            Ok(ExecutorState::Quarantined)
        );
        assert_eq!(fixture.table.live_job(executor), Ok(Some(fixture.job)));
        route.retain_unresolved(&mut owner).unwrap();
        assert!(!owner.may_retire());
    }
}

#[test]
fn absent_post_replyrecv_proof_or_uncertain_call_retains_the_original_loan() {
    let mut fixture = job();
    let mut owner = read_owner();
    let route = unsafe {
        ProcessorReadRoute::acquire(
            &mut owner,
            binding(),
            binding(),
            placement(),
            placement(),
            fixture.job,
        )
    }
    .unwrap();
    // The native result or its post-ReplyRecv receive query is uncertain: no checked rearm
    // proof can be constructed, and neither the hosted Reply nor loan may be settled.
    let executor = fixture.run.executor();
    let terminal =
        unsafe { LiveNormalTerminal::uncertain(fixture.job, fixture.private_reply).unwrap() };
    let (error, _, _) = fixture
        .table
        .accept_live_terminal(fixture.run, terminal)
        .err()
        .unwrap();
    assert_eq!(error, ExecutorError::LiveTerminalUncertain);
    assert_eq!(fixture.table.live_job(executor), Ok(Some(fixture.job)));
    assert_eq!(
        fixture.hosted_owner.state(fixture.hosted_reply),
        Ok(nt_component_suspension::RootReplySlotState::Used)
    );
    route.retain_unresolved(&mut owner).unwrap();
    assert!(!owner.may_retire());
    assert!(matches!(unsafe { ProcessorReadRoute::acquire(
        &mut owner, binding(), binding(), placement(), placement(), fixture.job,
    ) }, Err(ProcessorRouteError::Placement(PlacementError::Busy))));
}

#[test]
fn a_different_jobs_settlement_cannot_release_this_placement_loan() {
    let first = job();
    let mut second = job();
    let mut owner = read_owner();
    let route = unsafe {
        ProcessorReadRoute::acquire(
            &mut owner,
            binding(),
            binding(),
            placement(),
            placement(),
            first.job,
        )
    }
    .unwrap();
    let executor = second.run.executor();
    let proof = unsafe {
        ExactPassiveReceiveProof::after_checked_query(
            executor,
            &second.endpoint,
            second.private_reply,
        )
        .unwrap()
    };
    let terminal = unsafe {
        LiveNormalTerminal::acknowledged(second.job, 2, second.private_reply, proof).unwrap()
    };
    let (token, _) = second
        .table
        .accept_live_terminal(second.run, terminal)
        .ok()
        .unwrap();
    let observed = unsafe {
        LiveHostedReplySettlementObservation::after_checked_native_completion(
            &second.hosted_owner,
            second.hosted_reply,
            nt_component_suspension::IngressReplyObservation::Acknowledged,
        )
        .unwrap()
    };
    let settlement = second
        .table
        .observe_live_hosted_reply_settlement(&token, executor, second.job, observed)
        .unwrap();
    let (error, route, _) = route
        .settle_checked_normal(&mut owner, settlement)
        .err()
        .unwrap();
    assert_eq!(error, ProcessorRouteError::WrongJob);
    assert!(!owner.may_retire());
    route.retain_unresolved(&mut owner).unwrap();
    assert!(!owner.may_retire());
    assert_eq!(
        first.table.live_job(first.run.executor()),
        Ok(Some(first.job))
    );
}

#[test]
fn unknown_placement_cannot_enter_a_processor_worker_call() {
    let fixture = job();
    let mut physical = PhysicalPlacementOwner::new(placement(), 2, 4).unwrap();
    let pending = physical.begin(placement(), 3, 4).unwrap();
    let mut owner = PlacementReadOwner::try_new(physical).unwrap();
    let result = unsafe {
        ProcessorReadRoute::acquire(
            &mut owner,
            binding(),
            binding(),
            placement(),
            placement(),
            fixture.job,
        )
    };
    assert!(matches!(result, Err(ProcessorRouteError::Placement(
        crate::thread_physical_placement::PlacementError::Busy
    ))));
    // Refusal did not acquire a read loan, so the pending physical transition can settle.
    owner.settle(pending, PlacementEffect::Applied).unwrap();
    assert_eq!(owner.current_core(placement()), Ok(3));
    assert!(owner.may_retire());
}

fn deferred(fixture: &JobFixture) -> DeferredProcessorQuery<u8> {
    // The fixture represents a CALLS row storing the prepared intent before native park.
    let prepared = unsafe { PreparedProcessorQuery::prepare_exact_hosted(
        binding(), binding(), placement(), &fixture.hosted_owner, fixture.hosted_reply, 41,
        fixture.hosted_reply.cap(),
    ) }.unwrap();
    prepared.after_checked_native_park(&fixture.hosted_owner, 0).unwrap()
}

#[test]
fn deferred_processor_query_keeps_exact_caller_and_reply_on_refusal() {
    let fixture = job_with_identity(binding(), placement().sched_context, false);
    let mut owner = deferred(&fixture);
    let mut foreign_caller = binding();
    foreign_caller.process.generation = ProcessGeneration::Hosted(8);
    let (error, retained) = owner.redrive_once(foreign_caller, placement(),
        &fixture.hosted_owner, fixture.hosted_reply, 41, 0, Some(fixture.job), Ok(2)).unwrap_err();
    assert_eq!(error, DeferredProcessorError::WrongIdentity);
    owner = retained;
    let mut foreign_replies = RootReplySlotTable::new(1).unwrap();
    let foreign_reply = foreign_replies.insert_used(0x151).unwrap();
    let (error, retained) = owner.redrive_once(binding(), placement(),
        &fixture.hosted_owner, foreign_reply, 41, 0, Some(fixture.job), Ok(2)).unwrap_err();
    assert_eq!(error, DeferredProcessorError::WrongReply);
    owner = retained;
    let mut foreign_thread = binding();
    foreign_thread.tid += 1;
    let foreign_job = job_with_identity(foreign_thread, placement().sched_context, false);
    let (error, retained) = owner.redrive_once(binding(), placement(),
        &fixture.hosted_owner, fixture.hosted_reply, 41, 0, Some(foreign_job.job), Ok(2)).unwrap_err();
    assert_eq!(error, DeferredProcessorError::WrongJob);
    owner = retained;
    let (error, retained) = owner.redrive_once(binding(), placement(),
        &fixture.hosted_owner, fixture.hosted_reply, 42, 0, Some(fixture.job), Ok(2)).unwrap_err();
    assert_eq!(error, DeferredProcessorError::WrongIngress);
    assert_eq!(retained.caller(), binding());
    assert_eq!(retained.reply(), fixture.hosted_reply);
    assert_eq!(retained.admission_sequence(), 41);
    assert_eq!(fixture.hosted_owner.state(fixture.hosted_reply),
        Ok(nt_component_suspension::RootReplySlotState::Used));
}

#[test]
fn deferred_processor_query_redrives_once_after_known_placement_and_worker_job() {
    let mut fixture = job_with_identity(binding(), placement().sched_context, false);
    let mut owner = deferred(&fixture);
    let (error, retained) = owner.redrive_once(binding(), placement(),
        &fixture.hosted_owner, fixture.hosted_reply, 41, 0, None, Ok(2)).unwrap_err();
    assert_eq!(error, DeferredProcessorError::WorkerUnavailable);
    owner = retained;
    let (error, retained) = owner.redrive_once(binding(), placement(),
        &fixture.hosted_owner, fixture.hosted_reply, 41, 0, Some(fixture.job),
        Err(crate::thread_physical_placement::PlacementError::Busy)).unwrap_err();
    assert_eq!(error, DeferredProcessorError::Placement(
        crate::thread_physical_placement::PlacementError::Busy));
    owner = retained;
    let ready = owner.redrive_once(binding(), placement(), &fixture.hosted_owner,
        fixture.hosted_reply, 41, 0, Some(fixture.job), Ok(2)).unwrap();
    assert_eq!(ready.core(), 2);
    assert_eq!(ready.job(), fixture.job);
    assert_eq!(ready.reply(), fixture.hosted_reply);
    let (_token, no_effect) = unsafe { fixture.table.abort_live_job_before_native(
        fixture.run, fixture.job, &fixture.hosted_owner, fixture.hosted_reply,
        &fixture.endpoint,
    ) }.unwrap();
    let deferred_again = ready.defer_no_effect(no_effect).unwrap();
    assert_eq!(deferred_again.reply(), fixture.hosted_reply);
    assert_eq!(fixture.hosted_owner.state(fixture.hosted_reply),
        Ok(nt_component_suspension::RootReplySlotState::Used));
}

#[test]
fn foreign_no_effect_receipt_cannot_rearm_a_deferred_processor_query() {
    let mut fixture = job_with_identity(binding(), placement().sched_context, false);
    let mut other = job_with_identity(binding(), placement().sched_context, false);
    let ready = deferred(&fixture).redrive_once(binding(), placement(),
        &fixture.hosted_owner, fixture.hosted_reply, 41, 0, Some(fixture.job), Ok(2)).unwrap();
    let (_other_token, foreign_no_effect) = unsafe { other.table.abort_live_job_before_native(
        other.run, other.job, &other.hosted_owner, other.hosted_reply, &other.endpoint,
    ) }.unwrap();
    let (error, ready, _) = ready.defer_no_effect(foreign_no_effect).unwrap_err();
    assert_eq!(error, DeferredProcessorError::WrongJob);
    let (_token, no_effect) = unsafe { fixture.table.abort_live_job_before_native(
        fixture.run, fixture.job, &fixture.hosted_owner, fixture.hosted_reply,
        &fixture.endpoint,
    ) }.unwrap();
    assert_eq!(ready.defer_no_effect(no_effect).unwrap().reply(), fixture.hosted_reply);
}

#[test]
fn processor_deferral_rejects_old_selector_but_accepts_new_call_selector() {
    let fixture = job_with_identity(binding(), placement().sched_context, false);
    let deferred = deferred(&fixture);
    // The exact CALLS row owns the old Reply. A later Call may now be selected, but
    // reselecting the old Reply would permit its request to be delivered twice.
    let (error, deferred) = deferred.redrive_once(binding(), placement(),
        &fixture.hosted_owner, fixture.hosted_reply, 41, fixture.hosted_reply.cap(),
        Some(fixture.job), Ok(2)).unwrap_err();
    assert_eq!(error, DeferredProcessorError::ReplyStillSelected);
    assert_eq!(fixture.hosted_owner.state(fixture.hosted_reply),
        Ok(nt_component_suspension::RootReplySlotState::Used));
    assert_eq!(deferred.redrive_once(binding(), placement(), &fixture.hosted_owner,
        fixture.hosted_reply, 41, fixture.hosted_reply.cap() + 1,
        Some(fixture.job), Ok(2)).unwrap().core(), 2);
}

#[test]
fn prepared_processor_deferral_survives_uncertain_park_and_cancels_only_no_effect() {
    let fixture = job_with_identity(binding(), placement().sched_context, false);
    let prepared = unsafe { PreparedProcessorQuery::prepare_exact_hosted(
        binding(), binding(), placement(), &fixture.hosted_owner, fixture.hosted_reply, 41,
        fixture.hosted_reply.cap(),
    ) }.unwrap();
    let (error, prepared) = prepared.after_checked_native_park(
        &fixture.hosted_owner, fixture.hosted_reply.cap()).unwrap_err();
    assert_eq!(error, DeferredProcessorError::ReplyStillSelected);
    let (error, prepared) = prepared.cancel_no_effect(&fixture.hosted_owner, 0).unwrap_err();
    assert_eq!(error, DeferredProcessorError::ReplyStillSelected);
    prepared.cancel_no_effect(&fixture.hosted_owner, fixture.hosted_reply.cap()).unwrap();
    assert_eq!(fixture.hosted_owner.state(fixture.hosted_reply),
        Ok(nt_component_suspension::RootReplySlotState::Used));
}

#[test]
fn parked_processor_cancellation_requires_exact_caller_and_positive_stop() {
    let fixture = job_with_identity(binding(), placement().sched_context, false);
    let mut foreign = binding();
    foreign.tcb += 1;
    let (error, owner) = deferred(&fixture).begin_cancel(foreign, placement(),
        &fixture.hosted_owner, fixture.hosted_reply, 41, 0).unwrap_err();
    assert_eq!(error, DeferredProcessorError::WrongIdentity);
    let cancelling = owner.begin_cancel(binding(), placement(), &fixture.hosted_owner,
        fixture.hosted_reply, 41, 0).unwrap();
    let (error, cancelling) = unsafe { cancelling.after_checked_native_cancel(false, false) }
        .unwrap_err();
    assert_eq!(error, DeferredProcessorError::CancelUncertain);
    assert_eq!(cancelling.reply(), fixture.hosted_reply);
    let (error, cancelling) = unsafe { cancelling.after_checked_native_cancel(true, false) }
        .unwrap_err();
    assert_eq!(error, DeferredProcessorError::CancelUncertain);
    assert!(unsafe { cancelling.after_checked_native_cancel(true, true) }.is_ok());
}

fn executor_timer_waiter(
    job: LiveJobId,
    thread: ThreadBinding<u8>,
    thread_generation: u64,
) -> Waiter<LiveJobId> {
    Waiter {
        deadline: due_time(-10, 100, 1_000),
        sequence: 0,
        owner: WaitOwner::Executor(job),
        thread_id: thread.tid,
        badge: thread.badge,
        activation: WaitActivation {
            process: thread.process,
            thread_generation,
        },
        observation: None,
    }
}

#[test]
fn executor_timer_ticket_requires_a_matching_live_queue_owner() {
    use core::num::NonZeroU64;

    let fixture = job();
    let mut queue = DelayQueue::<LiveJobId>::new();
    let sequence = queue
        .insert(executor_timer_waiter(fixture.job, binding(), 9))
        .unwrap();
    let checked =
        crate::delay_timer_ticket::checked_executor_timer_wait(&queue, sequence, fixture.job)
            .expect("the queue issued this job's exact timer entry");
    assert_eq!(checked.job(), fixture.job);
    assert_eq!(checked.queue_sequence(), sequence);
    assert_eq!(checked.thread_generation(), 9);
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_wait(&queue, sequence + 1, fixture.job,),
        None
    );

    let mut foreign_thread = binding();
    foreign_thread.tid += 1;
    let foreign = job_with_identity(foreign_thread, placement().sched_context, true);
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_wait(&queue, sequence, foreign.job,),
        None
    );

    // The adapter must read the retained queue row. Matching copied selectors
    // supplied by the caller are not proof of the row's actual owner or activation.
    for mismatch in 0..6 {
        let mut waiter = executor_timer_waiter(fixture.job, binding(), 9);
        match mismatch {
            0 => waiter.owner = WaitOwner::RootReply(NonZeroU64::new(300).unwrap()),
            1 => waiter.owner = WaitOwner::Executor(foreign.job),
            2 => waiter.activation.process.generation = ProcessGeneration::Hosted(8),
            3 => waiter.activation.thread_generation = 0,
            4 => waiter.thread_id += 1,
            _ => waiter.badge += 1,
        }
        let mut other_queue = DelayQueue::<LiveJobId>::new();
        let other_sequence = other_queue.insert(waiter).unwrap();
        assert_eq!(
            crate::delay_timer_ticket::checked_executor_timer_wait(
                &other_queue,
                other_sequence,
                fixture.job,
            ),
            None,
            "mismatch {mismatch} must not mint a timer ticket"
        );
    }
}

#[test]
fn reserved_executor_timer_ticket_is_exact_and_not_due_selectable() {
    let fixture = job();
    let mut queue = DelayQueue::<LiveJobId>::new();
    let reservation = queue
        .reserve_executor_wait(executor_timer_waiter(fixture.job, binding(), 9))
        .unwrap();
    let ticket = crate::delay_timer_ticket::checked_reserved_executor_timer_wait(
        &queue, &reservation, fixture.job,
    )
    .expect("exact reserved row mints a timer park ticket");
    assert_eq!(ticket.queue_identity(), reservation.queue_identity());
    assert_eq!(ticket.queue_sequence(), reservation.sequence());
    assert_eq!(ticket.thread_generation(), 9);
    assert_eq!(queue.waiting_by_sequence(reservation.sequence()), None);
    assert_eq!(queue.begin_due(TimeSnapshot {
        monotonic_100ns: 110,
        system_time_100ns: 1_000,
        clock_generation: 0,
    }), None);

    let foreign_thread = ThreadBinding { tid: binding().tid + 1, ..binding() };
    let foreign = job_with_identity(foreign_thread, placement().sched_context, true);
    assert_eq!(
        crate::delay_timer_ticket::checked_reserved_executor_timer_wait(
            &queue, &reservation, foreign.job,
        ),
        None
    );
    let other = DelayQueue::<LiveJobId>::new();
    assert_eq!(
        crate::delay_timer_ticket::checked_reserved_executor_timer_wait(
            &other, &reservation, fixture.job,
        ),
        None
    );
    let activated = unsafe {
        queue.activate_reserved_executor_after_park(
            reservation, fixture.job, WaitActivation {
                process: binding().process,
                thread_generation: 9,
            },
        )
    }
    .unwrap();
    assert_eq!(activated.sequence, ticket.queue_sequence());
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_wait(
            &queue, ticket.queue_sequence(), fixture.job,
        ),
        Some(ticket)
    );
}

#[test]
fn entered_or_reused_queue_slot_cannot_mint_a_new_executor_timer_ticket() {
    let fixture = job();
    let mut queue = DelayQueue::<LiveJobId>::new();
    let waiter = executor_timer_waiter(fixture.job, binding(), 9);
    let original_sequence = queue.insert(waiter).unwrap();
    let now = TimeSnapshot {
        monotonic_100ns: 110,
        system_time_100ns: 1_000,
        clock_generation: 0,
    };
    let due = queue.begin_due(now).unwrap();
    assert_eq!(due.waiter().sequence, original_sequence);
    assert_eq!(queue.finish_due_exact(due, false), None);
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_wait(
            &queue,
            original_sequence,
            fixture.job,
        ),
        None
    );
    let cancel = queue.begin_cancel_exact(due.waiter()).unwrap();
    assert_eq!(queue.finish_cancel_exact(cancel, false), None);
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_wait(
            &queue,
            original_sequence,
            fixture.job,
        ),
        None
    );
    assert_eq!(queue.finish_due_exact(due, true), None);
    assert_eq!(
        queue.finish_cancel_exact(cancel, true),
        Some(cancel.waiter())
    );

    // The same physical queue slot and live job can be reused, but the queue's
    // fresh sequence is authoritative; the old ticket cannot select this entry.
    let replacement_sequence = queue.insert(waiter).unwrap();
    assert_ne!(replacement_sequence, original_sequence);
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_wait(
            &queue,
            original_sequence,
            fixture.job,
        ),
        None
    );
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_wait(
            &queue,
            replacement_sequence,
            fixture.job,
        )
        .map(|ticket| ticket.queue_sequence()),
        Some(replacement_sequence)
    );
}

#[test]
fn entered_executor_due_requires_the_park_ticket_and_current_queue_phase() {
    use core::num::NonZeroU64;
    use nt_component_suspension::ExecutorTimerWait;

    let fixture = job();
    let waiter = executor_timer_waiter(fixture.job, binding(), 9);
    let now = TimeSnapshot {
        monotonic_100ns: 110,
        system_time_100ns: 1_000,
        clock_generation: 0,
    };
    let mut queue = DelayQueue::<LiveJobId>::new();
    let sequence = queue.insert(waiter).unwrap();
    let parked =
        crate::delay_timer_ticket::checked_executor_timer_wait(&queue, sequence, fixture.job)
            .unwrap();
    let due = queue.begin_due(now).unwrap();

    // Claiming due leaves the exact owner in the queue, but closes the Waiting
    // phase. The ticket issued at park is the only valid resume selector.
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_wait(&queue, sequence, fixture.job),
        None,
    );
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_due(&queue, due, parked),
        Some(due),
    );
    assert_eq!(queue.finish_due_exact(due, false), None);
    assert!(queue.has_thread_exact(due.waiter()));

    // A copied ticket with a different thread generation cannot resume this
    // parked job even though the job and queue sequence still match.
    let caller = binding();
    let wrong_generation = unsafe {
        ExecutorTimerWait::after_checked_queue_entry(
            fixture.job,
            queue.identity().unwrap().get(),
            sequence,
            caller.process,
            caller.tid,
            caller.badge,
            10,
        )
    }
    .unwrap();
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_due(&queue, due, wrong_generation),
        None,
    );

    let cancel = queue.begin_cancel_exact(due.waiter()).unwrap();
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_due(&queue, due, parked),
        None,
        "an entered cancellation supersedes this due claim",
    );
    assert_eq!(queue.finish_due_exact(due, true), None);
    assert_eq!(queue.finish_cancel_exact(cancel, false), None);
    assert!(queue.has_thread_exact(cancel.waiter()));
    assert_eq!(
        queue.finish_cancel_exact(cancel, true),
        Some(cancel.waiter())
    );

    // Reusing the physical queue slot cannot make its old ticket valid again.
    let replacement_sequence = queue.insert(waiter).unwrap();
    let replacement_ticket = crate::delay_timer_ticket::checked_executor_timer_wait(
        &queue,
        replacement_sequence,
        fixture.job,
    )
    .unwrap();
    let replacement_due = queue.begin_due(now).unwrap();
    assert_ne!(sequence, replacement_sequence);
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_due(&queue, replacement_due, parked),
        None,
    );
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_due(
            &queue,
            replacement_due,
            replacement_ticket,
        ),
        Some(replacement_due),
    );

    // Queue sequences start locally. An identical entry in another queue is
    // not the physical owner that minted this due claim.
    let mut foreign_queue = DelayQueue::<LiveJobId>::new();
    let foreign_sequence = foreign_queue.insert(waiter).unwrap();
    assert_eq!(foreign_sequence, sequence);
    let foreign_parked = crate::delay_timer_ticket::checked_executor_timer_wait(
        &foreign_queue,
        foreign_sequence,
        fixture.job,
    )
    .unwrap();
    let foreign_due = foreign_queue.begin_due(now).unwrap();
    assert_eq!(foreign_due.waiter(), due.waiter());
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_due(&foreign_queue, due, parked),
        None,
    );
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_due(
            &foreign_queue,
            foreign_due,
            parked,
        ),
        None,
        "a ticket from another queue must not authorize this queue's own current due claim",
    );
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_due(
            &foreign_queue,
            foreign_due,
            foreign_parked,
        ),
        Some(foreign_due),
    );

    // A root Reply entry must never be accepted as an executor timer wake,
    // even when its numeric sequence and activation match the parked ticket.
    let mut root_queue = DelayQueue::<LiveJobId>::new();
    let mut root_waiter = waiter;
    root_waiter.owner = WaitOwner::RootReply(NonZeroU64::new(300).unwrap());
    root_queue.insert(root_waiter).unwrap();
    let root_due = root_queue.begin_due(now).unwrap();
    assert_eq!(root_due.waiter().sequence, sequence);
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_due(&root_queue, root_due, parked),
        None,
    );
    assert!(root_queue.has_thread_exact(root_due.waiter()));
}

#[test]
fn entered_executor_cancel_requires_its_park_ticket_and_physical_queue() {
    let fixture = job();
    let waiter = executor_timer_waiter(fixture.job, binding(), 9);
    let now = TimeSnapshot {
        monotonic_100ns: 110,
        system_time_100ns: 1_000,
        clock_generation: 0,
    };
    let mut queue = DelayQueue::<LiveJobId>::new();
    let sequence = queue.insert(waiter).unwrap();
    let parked = crate::delay_timer_ticket::checked_executor_timer_wait(
        &queue,
        sequence,
        fixture.job,
    )
    .unwrap();
    let due = queue.begin_due(now).unwrap();
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_due(&queue, due, parked),
        Some(due),
    );

    let cancel = queue.begin_cancel_exact(due.waiter()).unwrap();
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_due(&queue, due, parked),
        None,
        "entered cancellation supersedes the due claim",
    );
    assert_eq!(queue.finish_due_exact(due, true), None);
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_cancel(&queue, cancel, parked),
        Some(cancel),
    );
    assert_eq!(queue.finish_cancel_exact(cancel, false), None);
    assert!(queue.has_thread_exact(cancel.waiter()));

    let mut foreign_queue = DelayQueue::<LiveJobId>::new();
    let foreign_sequence = foreign_queue.insert(waiter).unwrap();
    assert_eq!(foreign_sequence, sequence);
    let foreign_parked = crate::delay_timer_ticket::checked_executor_timer_wait(
        &foreign_queue,
        foreign_sequence,
        fixture.job,
    )
    .unwrap();
    let foreign_due = foreign_queue.begin_due(now).unwrap();
    let foreign_cancel = foreign_queue.begin_cancel_exact(foreign_due.waiter()).unwrap();
    assert_eq!(foreign_cancel.waiter(), cancel.waiter());
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_cancel(&foreign_queue, cancel, parked),
        None,
        "another queue cannot present this queue's cancellation claim",
    );
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_cancel(
            &foreign_queue,
            foreign_cancel,
            parked,
        ),
        None,
        "a park ticket from another queue cannot authorize its current cancellation",
    );
    assert_eq!(
        crate::delay_timer_ticket::checked_executor_timer_cancel(
            &foreign_queue,
            foreign_cancel,
            foreign_parked,
        ),
        Some(foreign_cancel),
    );
    assert!(foreign_queue.has_thread_exact(foreign_cancel.waiter()));
    assert_eq!(queue.finish_cancel_exact(cancel, true), Some(cancel.waiter()));
}
