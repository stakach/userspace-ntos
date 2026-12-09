//! #382 S4d: a hosted work-queue entry that cannot be admitted, entered or settled fails its
//! driver instance and nothing else. The root stops only for capacity. Another instance's queue
//! keeps draining, and the refused instance's queue row (claim, NDIS token, indeterminate
//! dispatch) is retained, not dropped.
//!
//! The fixture compiles the production passive-level drain and the refusal module. Instance 0
//! refuses with the exact constructor its production site uses.

use std::process::Command;

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const REFUSAL: &str =
    include_str!("../../../components/ntos-executive/src/hosted_work_queue_refusal.rs");
const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");

/// The entry refusals that did not fault their instance before S4d.
const GROUP3: [&str; 5] = [
    "exec-window", "abort-null-routine", "abort-unknown-kind", "acknowledge-return",
    "provider-wall",
];

fn item<'a>(source: &'a str, declaration: &str) -> &'a str {
    let at = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    let end = source[at..].find("\n}\n").expect("end of item") + at + 3;
    &source[at..end]
}

/// The refusal a production site of `stage` builds: `QueuedDrainRefusal::<ctor>(instance_index,
/// <status>, b"<stage>")`.
fn site_refusal(drain: &str, stage: &str) -> (String, String) {
    let tail = format!(", b\"{stage}\"))");
    let at = drain.find(&tail).unwrap_or_else(|| panic!("site `{stage}`"));
    assert_eq!(drain.matches(&tail).count(), 1, "`{stage}` names one site");
    let open = drain[..at].rfind("QueuedDrainRefusal::").expect("constructor");
    let call = &drain[open + "QueuedDrainRefusal::".len()..at];
    let (ctor, args) = call.split_once("(instance_index, ").expect("instance first");
    (ctor.to_string(), args.to_string())
}

#[test]
fn every_entry_refusal_faults_its_instance_and_only_capacity_does_not() {
    let drain = item(LAUNCH, "unsafe fn drain_hosted_work_queue_for_instance(");
    let refusals = drain.matches("QueuedDrainRefusal::").count();
    assert_eq!(refusals, 16, "every refusal is named");
    assert_eq!(drain.matches("QueuedDrainRefusal::capacity(").count(), 2);
    assert_eq!(
        drain.matches("QueuedDrainRefusal::fault_instance(").count(),
        14,
        "every non-capacity refusal faults its instance:\n{drain}"
    );
    assert!(
        !drain.contains("register_instance_ready(instance_index, false);\n")
            || drain.contains("b\"work-queue-drops\""),
        "the fault is the constructor's, not a per-site call"
    );
}

#[test]
fn the_root_contains_an_instance_fault_and_stops_only_for_capacity() {
    let at = MAINTENANCE.find("if let Err(refusal) = queued_admission {").expect("the root");
    let decision = &MAINTENANCE[at..at + 900];
    let capacity = decision
        .find("crate::driver_launch::QueuedDrainRefusalKind::Capacity")
        .expect("capacity is decided by kind");
    let stop = decision.find("b\"queued-callback-admission\"").expect("capacity stops");
    assert!(capacity < stop, "only the capacity arm stops:\n{decision}");
    assert!(
        decision.contains("refusal.trace_instance_faulted()"),
        "an instance fault is named and contained:\n{decision}"
    );
    let trace = item(REFUSAL, "pub(crate) fn trace_instance_faulted(");
    for field in ["instance=", "driver=", "stage=", "status=0x"] {
        assert!(trace.contains(field), "the receipt names {field}");
    }
    let fault = item(REFUSAL, "pub(crate) fn fault_instance(");
    assert!(
        fault.contains("super::register_instance_ready(instance, false);")
            && !fault.contains("hosted_work_queue_owner"),
        "the fault fails the instance and leaves its queue row untouched:\n{fault}"
    );
}

#[test]
fn another_instance_drains_after_an_entry_refusal_faults_the_first() {
    let drain = item(LAUNCH, "unsafe fn drain_hosted_work_queue_for_instance(");
    let passive = item(LAUNCH, "unsafe fn drain_hosted_work_queues_at_passive_level(");
    let mut refusals = String::new();
    for (index, stage) in GROUP3.iter().enumerate() {
        let (ctor, args) = site_refusal(drain, stage);
        refusals.push_str(&format!(
            "pub fn refuse_{index}() -> QueuedDrainRefusal {{ \
             QueuedDrainRefusal::{ctor}(0, {args}, b\"{stage}\") }}\n"
        ));
    }
    let module = REFUSAL.replace("//!", "//");
    let source = format!(
        "{SUPPORT}\nmod hosted_work_queue_refusal {{\n{module}\n}}\n\
         use hosted_work_queue_refusal::*;\n{refusals}\n{passive}\n{CASES}"
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-queued-drain-fault-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success(),
        "instance fault regression:\n{}{}",
        stdout,
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(stdout.contains("test result: ok. 1 passed"), "the case ran:\n{stdout}");
}

const SUPPORT: &str = r##"
#![allow(dead_code)]
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};

pub const STATUS_DEVICE_NOT_READY: i32 = 0xC000_00A3u32 as i32;
pub const STATUS_UNSUCCESSFUL: i32 = 0xC000_0001u32 as i32;
pub const SH_WORK_QUEUE_DROPS: u64 = 0;

pub fn print_str(bytes: &[u8]) {
    OUT.with(|out| out.borrow_mut().push_str(&String::from_utf8_lossy(bytes)));
}
pub fn print_u64(value: u64) { print_str(value.to_string().as_bytes()); }
pub fn print_hex_u64(value: u64) { print_str(format!("{value:x}").as_bytes()); }

#[derive(Clone, Copy)]
pub struct DriverInstance { pub ready: bool, pub exec_shared_va: u64 }

pub enum HostedWorkQueueDrainProgress { Drained(u64), Suspended }

thread_local! {
    pub static OUT: RefCell<String> = RefCell::new(String::new());
    pub static INSTANCES: RefCell<Vec<DriverInstance>> = RefCell::new(Vec::new());
    /// Published entries per instance.
    pub static PENDING: RefCell<Vec<u64>> = RefCell::new(Vec::new());
    pub static DRAINED: RefCell<Vec<u64>> = RefCell::new(Vec::new());
    /// Instance 0's queue row: claimed and entered, never released by a fault.
    pub static ROW_RETAINED: RefCell<bool> = RefCell::new(false);
    pub static REFUSE: RefCell<fn() -> QueuedDrainRefusal> = RefCell::new(refuse_0);
}

pub fn print_instance_driver_name(index: usize) {
    print_str(format!("\\Driver\\fixture{index}").as_bytes());
}

pub fn register_instance_ready(index: usize, ready: bool) {
    INSTANCES.with(|all| {
        let mut all = all.borrow_mut();
        all[index].ready = ready && all[index].ready;
    });
}

pub fn driver_instances() -> Option<&'static Vec<DriverInstance>> {
    Some(Box::leak(Box::new(INSTANCES.with(|all| all.borrow().clone()))))
}
pub fn instance(index: usize) -> Option<DriverInstance> { INSTANCES.with(|all| all.borrow().get(index).copied()) }
pub fn initial_system_driver_caller() -> u64 { 7 }

pub mod hosted_work_queue_owner {
    pub fn unsettled_queued_callback() -> bool { false }
}
pub mod component_scheduler {
    pub fn is_active() -> bool { false }
}
pub struct HostedWorkQueueDrainGuard;
impl HostedWorkQueueDrainGuard {
    pub fn enter() -> Option<Self> { Some(Self) }
}

pub struct Admission(usize);
pub fn hosted_work_queue_admission(shared: u64) -> Admission {
    Admission(INSTANCES.with(|all| all.borrow().iter().position(|i| i.exec_shared_va == shared).unwrap()))
}
impl Admission {
    pub fn peek_ready(&self) -> Option<u64> {
        PENDING.with(|pending| (pending.borrow()[self.0] > 0).then_some(1))
    }
}

pub unsafe fn drain_hosted_work_queue_for_instance(
    index: usize, _inst: DriverInstance, _caller: u64, _io_only: bool,
) -> Result<HostedWorkQueueDrainProgress, QueuedDrainRefusal> {
    if index == 0 {
        ROW_RETAINED.with(|row| *row.borrow_mut() = true);
        return Err(REFUSE.with(|refuse| (*refuse.borrow())()));
    }
    let count = PENDING.with(|pending| std::mem::take(&mut pending.borrow_mut()[index]));
    DRAINED.with(|drained| drained.borrow_mut()[index] += count);
    Ok(HostedWorkQueueDrainProgress::Drained(count))
}

"##;

const CASES: &str = r##"
mod cases {
    use super::*;

    fn setup(refuse: fn() -> QueuedDrainRefusal) {
        let drops: &'static [AtomicU64] = Box::leak(Box::new([AtomicU64::new(0), AtomicU64::new(0)]));
        INSTANCES.with(|all| *all.borrow_mut() = vec![
            DriverInstance { ready: true, exec_shared_va: &drops[0] as *const _ as u64 },
            DriverInstance { ready: true, exec_shared_va: &drops[1] as *const _ as u64 },
        ]);
        PENDING.with(|pending| *pending.borrow_mut() = vec![1, 3]);
        DRAINED.with(|drained| *drained.borrow_mut() = vec![0, 0]);
        ROW_RETAINED.with(|row| *row.borrow_mut() = false);
        OUT.with(|out| out.borrow_mut().clear());
        REFUSE.with(|slot| *slot.borrow_mut() = refuse);
    }

    #[test]
    fn each_group3_refusal_faults_instance_zero_and_instance_one_drains() {
        let refusals: [fn() -> QueuedDrainRefusal; 5] =
            [refuse_0, refuse_1, refuse_2, refuse_3, refuse_4];
        for refuse in refusals {
            setup(refuse);
            let first = unsafe { drain_hosted_work_queues_at_passive_level() };
            let refusal = match first {
                Err(refusal) => refusal,
                Ok(_) => panic!("instance 0 refuses"),
            };
            assert_eq!(refusal.instance, 0);
            assert_eq!(refusal.kind, QueuedDrainRefusalKind::InstanceFaulted,
                "{}", String::from_utf8_lossy(refusal.stage));
            // The root contains the fault and drains again on its next pass.
            refusal.trace_instance_faulted();
            let second = unsafe { drain_hosted_work_queues_at_passive_level() };
            assert!(matches!(second, Ok(HostedWorkQueueDrainProgress::Drained(3))),
                "instance 1 drains after instance 0 faulted ({})",
                String::from_utf8_lossy(refusal.stage));
            assert_eq!(DRAINED.with(|d| d.borrow().clone()), vec![0, 3]);
            assert!(!instance(0).unwrap().ready, "the fault is sticky");
            assert!(ROW_RETAINED.with(|row| *row.borrow()), "the row was not released");
            let out = OUT.with(|out| out.borrow().clone());
            assert!(out.contains(&format!(
                "[queued-callback-instance-faulted] instance=0 driver=\\Driver\\fixture0 stage={} status=0x",
                String::from_utf8_lossy(refusal.stage))), "{out}");
        }
    }
}
"##;
