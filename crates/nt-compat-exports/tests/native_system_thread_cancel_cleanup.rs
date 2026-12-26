//! Exercise the actual cancellation owner with the native table implementation.
//! PM, physical enrollment and transport retirement are controlled boundaries.
#![allow(static_mut_refs, clippy::undocumented_unsafe_blocks)]

use nt_kernel_exec::HostedDriverThreadTable;
#[path = "../../../components/ntos-executive/src/hosted_thread_unstarted.rs"]
mod unstarted;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PhysicalSourceKind { SystemThread { handle: u64 }, Ordinary }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PhysicalDomain { Hosted(u64) }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PhysicalSource { kind: PhysicalSourceKind, domain: PhysicalDomain, tcb: u64, pml4: u64 }
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HostedDriverThreadRuntime {
    construction: usize, instance: usize, handle: u64, domain: u64, cnode: u64,
    reply_cap: u64, ingress_route: Option<u64>, tcb: u64, pml4: u64,
}
const WORKER: HostedDriverThreadRuntime = HostedDriverThreadRuntime {
    construction: 0, instance: 0, handle: 7, domain: 4, cnode: 8,
    reply_cap: 44, ingress_route: Some(3), tcb: 9, pml4: 11,
};
const SOURCE: PhysicalSource = PhysicalSource { kind: PhysicalSourceKind::SystemThread { handle: 7 },
    domain: PhysicalDomain::Hosted(4), tcb: 9, pml4: 11 };

mod hosted_ingress_sources {
    use super::*;
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum EnrollmentPhase { Published }
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct Enrollment {
        pub phase: EnrollmentPhase, pub physical: PhysicalSource, pub cnode: u64,
        pub first_reply: u64, pub route: Option<u64>,
    }
    pub static mut ENROLLMENT: Enrollment = Enrollment { phase: EnrollmentPhase::Published,
        physical: SOURCE, cnode: 8, first_reply: 44, route: Some(3) };
    pub fn thread_enrollment(instance: usize, handle: u64) -> Option<Enrollment> {
        assert_eq!((instance, handle), (0, 7));
        Some(unsafe { ENROLLMENT })
    }
    pub unsafe fn verify(source: PhysicalSource) -> bool { ENROLLMENT.physical == source }
}
mod spawn_hosts { pub mod shared_ingress { pub mod owner { pub mod runtime {
    pub(crate) use crate::PhysicalDomain;
    use crate::{PhysicalSource, SOURCE};
    pub fn request_unstarted_cleanup() { unsafe { crate::WAKE += 1; } }
    pub unsafe fn physical_source(route: u64) -> Result<PhysicalSource, ()> {
        (route == 3).then_some(SOURCE).ok_or(())
    }
    pub unsafe fn unstarted_retirement_ready(route: u64, source: PhysicalSource) -> bool {
        route == 3 && source == SOURCE
    }
}}}}
use hosted_ingress_sources::{Enrollment, ENROLLMENT};
struct Pending { publication_attempted: bool }
struct Construction {
    instance: usize, handle: u64, thread: Option<()>, entered: bool, stopped: bool, finished: bool,
    shared_retired: bool, held_autonomous_retirement: Option<()>, autonomous_retirement: Option<Enrollment>,
    pending_publication: Option<Pending>, unstarted_cleanup: Option<unstarted::UnstartedCleanup>,
}
static mut OWNERS: Vec<Construction> = Vec::new();
static mut HOSTED_DRIVER_THREAD_RUNTIMES: Option<Vec<HostedDriverThreadRuntime>> = None;
static mut HOSTED_DRIVER_THREAD_TABLES: Option<Vec<HostedDriverThreadTable>> = None;
static mut WAKE: usize = 0;
static mut ABORTS: usize = 0;
static mut RETIREMENTS: usize = 0;
unsafe fn owner(id: usize) -> &'static mut Construction { &mut OWNERS[id] }
unsafe fn hosted_driver_thread_table_mut(instance: usize) -> Option<&'static mut HostedDriverThreadTable> {
    HOSTED_DRIVER_THREAD_TABLES.as_mut()?.get_mut(instance)
}
unsafe fn matches(id: usize, runtime: HostedDriverThreadRuntime) -> bool { id == runtime.construction }
fn autonomous_enrollment_matches(captured: Enrollment, enrollment: Enrollment,
    runtime: HostedDriverThreadRuntime, route: u64) -> bool {
    captured == enrollment && enrollment.route == Some(route) && runtime.ingress_route == Some(route)
}
unsafe fn abort_publication(row: &mut Construction) -> Result<(), ()> {
    assert!(row.pending_publication.as_ref().unwrap().publication_attempted);
    ABORTS += 1;
    if ABORTS == 1 { return Err(()); }
    row.pending_publication = None;
    Ok(())
}
unsafe fn retire_thread(instance: usize, handle: u64) -> bool {
    assert_eq!(hosted_driver_thread_table_mut(instance).unwrap().get(handle).unwrap().exit_status,
        Some(nt_status::NtStatus::CANCELLED.raw() as i32));
    RETIREMENTS += 1;
    RETIREMENTS == 2
}

#[test]
fn cancelled_worker_retries_only_its_exact_retained_generation() {
    use unstarted::*;
    unsafe {
        let mut table = HostedDriverThreadTable::with_first_handle(7);
        assert_eq!(table.create(1, 0).unwrap(), 7);
        table.attach_tcb(7, 9).unwrap();
        HOSTED_DRIVER_THREAD_TABLES = Some(vec![table]);
        HOSTED_DRIVER_THREAD_RUNTIMES = Some(vec![WORKER]);
        OWNERS.push(Construction { instance: 0, handle: 7, thread: Some(()),
            entered: false, stopped: false, finished: false, shared_retired: false,
            held_autonomous_retirement: None, autonomous_retirement: None,
            pending_publication: Some(Pending { publication_attempted: false }), unstarted_cleanup: None });
        assert_eq!(unstarted_runtime(0), Some(WORKER));
        ENROLLMENT.physical.kind = PhysicalSourceKind::Ordinary;
        assert_eq!(unstarted_runtime(0), None);
        ENROLLMENT.physical = SOURCE;
        ENROLLMENT.first_reply += 1;
        assert_eq!(unstarted_runtime(0), None);
        ENROLLMENT.first_reply -= 1;
        defer_unstarted_abort(owner(0));
        assert_eq!((WAKE, ABORTS, RETIREMENTS), (1, 0, 0));
        assert_eq!(unstarted_runtime(0), None);
        assert_eq!(retry_unstarted_system_threads(), (0, true));
        assert_eq!((ABORTS, RETIREMENTS), (1, 0));
        assert_eq!(retry_unstarted_system_threads(), (0, true));
        assert_eq!((ABORTS, RETIREMENTS), (2, 1));
        // Even matching substituted physical records cannot override the
        // captured enrollment after termination or replay an entered effect.
        ENROLLMENT.cnode += 1;
        HOSTED_DRIVER_THREAD_RUNTIMES.as_mut().unwrap()[0].cnode += 1;
        assert_eq!(retry_unstarted_system_threads(), (0, false));
        ENROLLMENT.cnode -= 1;
        HOSTED_DRIVER_THREAD_RUNTIMES.as_mut().unwrap()[0] = WORKER;
        owner(0).entered = true;
        assert_eq!(retry_unstarted_system_threads(), (0, false));
        owner(0).entered = false;
        assert_eq!((ABORTS, RETIREMENTS), (2, 1));
        assert_eq!(retry_unstarted_system_threads(), (1, false));
        assert_eq!(retry_unstarted_system_threads(), (0, false));
        assert_eq!((ABORTS, RETIREMENTS), (2, 2));
        let mut another = OWNERS.pop().unwrap();
        mark_unstarted_cancelled(&mut another);
        assert!(another.unstarted_cleanup == Some(UnstartedCleanup::Cancel));
        assert_eq!((WAKE, ABORTS, RETIREMENTS), (2, 2, 2));
    }
}
