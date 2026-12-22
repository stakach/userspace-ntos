//! A retained CREATE name terminal transfers exactly one due retry to the ordinary File delivery owner.
use std::process::Command;
const OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");

#[test]
fn retained_name_terminal_wake_delivery_once() {
    let body = OWNERS
        .split_once("pub(super) fn drain() -> usize {")
        .unwrap()
        .1
        .split_once("\n}\n")
        .unwrap()
        .0;
    let fixture = HARNESS.replace("/* drain */", &format!("fn drain() -> usize {{{body}\n}}"));
    let dir = std::env::temp_dir().join(format!("nt-create-name-retry-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let source = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&source, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let run = Command::new(binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(dir);
    assert!(
        run.status.success(),
        "{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
}

const HARNESS: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[derive(Clone, Copy, Eq, PartialEq)] enum Flight { Idle, Blocked }
#[derive(Clone, Copy)] enum Payload { Terminal(u64), Completion(u64), Copy(u64), Acknowledgement(u64), NoEntry(u64), Retained(u64) }
struct Row { id:u64, irp_id:Option<u64>, flight:Flight, payload:Option<Payload>, completion:Option<u64>, work_ready:bool, retry_after:u64 }
static mut ROWS: Vec<Row> = Vec::new();
static mut NEXT_DRAIN_ID:u64 = 0;
static RETRY_READY: AtomicU64 = AtomicU64::new(1);
fn rows() -> &'static mut Vec<Row> { unsafe { &mut *std::ptr::addr_of_mut!(ROWS) } }
fn row(id:u64) -> &'static mut Row { rows().iter_mut().find(|r| r.id==id).unwrap() }
fn monotonic_time_100ns() -> u64 { 20 }
mod allocator { pub fn enter_durable() {} }
mod service_sec_image { pub static FILE_IO_DELIVERY_RETRY_PENDING: super::AtomicBool = super::AtomicBool::new(false); }
mod nt_kernel_exec { pub struct Selection { pub count:usize, pub next_cursor:u64 }
    pub fn select_cyclic_ids(mut ids:impl Iterator<Item=u64>, _:u64, _: &mut [u64])->Selection {
        assert!(ids.next().is_none(), "delivery retry must not be selected as cancellation/drain work"); Selection{count:0,next_cursor:0}
    }
}
#[derive(PartialEq,Eq)] enum ExternalFileIrpCancelPhase { None, Queued }
struct Intent { cancel:ExternalFileIrpCancelPhase, abandoned:bool }
struct ClientId(u64); const IO_MANAGER_COMPONENT_ID:u64 = 1;
struct Io; fn io_manager_mut()->Io { Io }
impl Io { fn detached_file_irp_intent(&self,_:ClientId,_:u64)->Result<Intent,()> { Ok(Intent{cancel:ExternalFileIrpCancelPhase::None,abandoned:false}) }
    fn completed_irp(&self,_:u64)->Option<u64>{None} }
fn retry_no_entry(_:u64)->Result<(),()>{panic!("not a no-entry retry")}
fn acknowledge(_:u64)->Result<(),()>{panic!("not abandoned")}
fn cancel_queued(_:u64)->bool{panic!("not cancelled")}
/* drain */
fn init(payload:Payload, ready:bool, deadline:u64, flight:Flight) {
    *rows()=vec![Row{id:1,irp_id:Some(2),flight,payload:Some(payload),completion:ready.then_some(2),work_ready:false,retry_after:deadline}];
    service_sec_image::FILE_IO_DELIVERY_RETRY_PENDING.store(false,Ordering::Release);
}
fn transferred()->bool {service_sec_image::FILE_IO_DELIVERY_RETRY_PENDING.swap(false,Ordering::AcqRel)}
#[test] fn due_terminal_transfers_once() {
    init(Payload::Terminal(9),false,20,Flight::Idle);
    assert_eq!(drain(),0); assert!(transferred()); assert_eq!(row(1).retry_after,0);
    assert_eq!(drain(),0); assert!(!transferred());
}
#[test] fn due_hidden_completion_transfers_once() {
    init(Payload::Completion(9),false,1,Flight::Idle);
    assert_eq!(drain(),0); assert!(transferred()); assert_eq!(row(1).retry_after,0);
    assert_eq!(drain(),0); assert!(!transferred());
}
#[test] fn future_blocked_or_already_published_are_not_rearmed() {
    init(Payload::Terminal(9),false,21,Flight::Idle); drain(); assert!(!transferred()); assert_eq!(row(1).retry_after,21);
    init(Payload::Terminal(9),false,20,Flight::Blocked); drain(); assert!(!transferred());
    init(Payload::Completion(9),true,20,Flight::Idle); drain(); assert!(!transferred());
    init(Payload::Copy(9),true,20,Flight::Idle); drain(); assert!(transferred());
}
"#;
