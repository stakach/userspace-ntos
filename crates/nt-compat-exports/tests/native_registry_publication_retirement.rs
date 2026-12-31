//! A confirmed physical source retirement does not make a refused bound Key
//! publication abort successful. The real PM supplies the no-effect refusal;
//! the extracted native callback and abort owner run against explicit sinks.
use std::process::Command;
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_registry_handles.rs");

fn item<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).expect(marker);
    let end = start + source[start..].find("\n}").expect(marker) + 2;
    &source[start..end]
}

/// Real PM control, using valid separate manager objects and equal numeric
/// reservation values. This models an authority contradiction, not a live
/// manager replacement or ordinary terminated-owner failure.
fn real_pm_refusal_status() -> u32 {
    use nt_process::{HandleObject, ProcessManager, STATUS_INVALID_HANDLE};
    let mut owner = ProcessManager::new();
    let mut foreign = ProcessManager::new();
    let pid = owner.create_process("key-owner", None, None);
    let foreign_pid = foreign.create_process("foreign", None, None);
    assert_eq!(pid, foreign_pid);
    let mut pending = owner.reserve_registry_key_handle(pid).unwrap();
    let mut replacement = foreign.reserve_registry_key_handle(foreign_pid).unwrap();
    assert_eq!(pending.value(), replacement.value());
    pending.bind(&mut owner, 51, 1).unwrap();
    replacement.bind(&mut foreign, 52, 2).unwrap();
    let status = pending.abort(&mut foreign).unwrap_err();
    assert_eq!(status, STATUS_INVALID_HANDLE);
    assert_eq!(owner.handle_reservation_count(pid), 1);
    assert_eq!(foreign.handle_reservation_count(foreign_pid), 1);
    assert_eq!(owner.handle_object_reference_count(HandleObject::RegistryKey(51)), 1);
    assert_eq!(foreign.handle_object_reference_count(HandleObject::RegistryKey(52)), 1);
    // Ordinary process termination preserves the exact bound owner and still
    // allows its confirmed abort. Only the foreign manager is refused here.
    owner.terminate_process(pid, 0).unwrap();
    assert_eq!(pending.abort(&mut owner), Ok(Some(51)));
    assert_eq!(replacement.abort(&mut foreign), Ok(Some(52)));
    status
}

#[test]
fn confirmed_registry_retirement_retains_no_effect_refusals_without_panicking() {
    let status = real_pm_refusal_status();
    let mut fixture = format!("{SUPPORT}\nconst REAL_PM_REFUSAL:u32={status};\n#[derive(Clone,Copy,Debug,PartialEq,Eq)]\n");
    for marker in ["pub(crate) struct RegistryPublicationDispatch {",
        "fn same_job(", "struct Pending {", "unsafe fn pending_index(",
        "pub(crate) unsafe fn abort_driver_registry_publication(",
        "unsafe fn abort_pending_publication(",
        "pub(crate) unsafe fn retire_confirmed_dispatches("] {
        fixture.push_str(item(DRIVER, marker));
        fixture.push('\n');
    }
    fixture.push_str(CASES);
    let dir = std::env::temp_dir().join(format!("ntos-registry-retirement-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    let result = compiled.status.success().then(|| Command::new(&binary)
        .arg("--test-threads=1").output().unwrap());
    let _ = std::fs::remove_dir_all(dir);
    assert!(compiled.status.success(), "native Key retirement compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = result.unwrap();
    assert!(result.status.success(), "native Key retirement fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Route(u64);
impl Route { fn badge(self)->u64{self.0} }
const RETIRED:Route=Route(71);
const FOREIGN:Route=Route(72);
type NativeHandleCaller=u64;
mod nt_component_suspension {
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub struct LaneDispatchIdentity(pub u64);
    impl LaneDispatchIdentity { pub fn epoch(self)->u64{self.0} }
    pub mod peer_registry { pub type PeerRoute=crate::Route; }
}
const STATUS_INVALID_HANDLE:i32=0xc0000008u32 as i32;
mod nt_process { pub const STATUS_INVALID_HANDLE:u32=super::STATUS_INVALID_HANDLE as u32; }
mod serial_records {
    pub fn print_exact_line(args:core::fmt::Arguments<'_>){
        unsafe{crate::REFUSAL_RECEIPTS.push(args.to_string());}
    }
}

// Controlled canonical PM effect boundary. REAL_PM_REFUSAL is obtained from
// the separately exercised actual manager, including its unchanged ownership.
struct RegistryKeyHandlePublication {
    identity:u64,
    value:u64,
    target:Option<u32>,
    refuse:bool,
}
impl RegistryKeyHandlePublication {
    fn value(&self)->u64{self.value}
    fn abort(&mut self,_:&mut ())->Result<Option<u32>,u32>{
        unsafe{ATTEMPTS.push(self.identity);}
        if self.refuse { return Err(REAL_PM_REFUSAL); }
        Ok(self.target.take())
    }
}
static mut PENDING:Vec<Option<Pending>>=Vec::new();
static mut ATTEMPTS:Vec<u64>=Vec::new();
static mut RELEASED:Vec<u32>=Vec::new();
static mut REFUSAL_RECEIPTS:Vec<String>=Vec::new();
static mut REENTER_RELEASE:bool=false;
unsafe fn with_provider_process_manager<R>(f:impl FnOnce(&mut ())->Result<R,u32>)->Result<R,u32>{f(&mut ())}
unsafe fn release_target(target:u32){
    RELEASED.push(target);
    if REENTER_RELEASE {
        REENTER_RELEASE=false;
        assert!(PENDING[0].is_none(),"target release follows exact slot removal");
        PENDING[0]=pending(FOREIGN,201,21,101,0x88,151,false);
        PENDING.push(pending(FOREIGN,202,22,102,0x89,152,false));
    }
}
fn job(route:Route,dispatch:u64,system_thread:bool)->RegistryPublicationDispatch{
    RegistryPublicationDispatch{route,dispatch:nt_component_suspension::LaneDispatchIdentity(dispatch),system_thread}
}
fn pending(route:Route,dispatch:u64,caller:u64,id:u64,value:u64,target:u32,refuse:bool)->Option<Pending>{
    Some(Pending{dispatch:job(route,dispatch,false),caller,
        publication:RegistryKeyHandlePublication{identity:id,value,target:Some(target),refuse}})
}
unsafe fn reset(rows:Vec<Option<Pending>>){
    PENDING=rows;ATTEMPTS.clear();RELEASED.clear();REFUSAL_RECEIPTS.clear();REENTER_RELEASE=false;
}
unsafe fn remaining(index:usize)->Option<(u64,u32)>{
    PENDING[index].as_ref().and_then(|row|row.publication.target.map(|target|(row.publication.identity,target)))
}
"#;

const CASES: &str = r#"
/// Root ends the dispatch of a system thread with every reply (#1476), so the thread's next call,
/// which publishes the handle or gives it up, comes from another dispatch.
#[test]
fn a_system_threads_next_call_finds_its_handle(){unsafe{
    let mut row=pending(RETIRED,101,11,1,0x44,51,false);
    row.as_mut().unwrap().dispatch=job(RETIRED,101,true);
    reset(vec![row]);
    for (stranger,caller) in [(job(FOREIGN,102,true),11),(job(RETIRED,102,true),12)] {
        assert_eq!(pending_index(stranger,caller,0x44),Err(STATUS_INVALID_HANDLE));
    }
    assert_eq!(pending_index(job(RETIRED,102,true),11,0x48),Err(STATUS_INVALID_HANDLE));
    assert_eq!(abort_driver_registry_publication(job(RETIRED,102,true),11,0x44),Ok(()));
    assert_eq!(RELEASED.as_slice(),&[51]);
}}
#[test]
fn another_job_of_a_worker_lane_does_not_find_it(){unsafe{
    reset(vec![pending(RETIRED,101,11,1,0x44,51,false)]);
    assert_eq!(pending_index(job(RETIRED,102,false),11,0x44),Err(STATUS_INVALID_HANDLE));
    assert_eq!(pending_index(job(RETIRED,101,false),11,0x44),Ok(0));
}}
#[test]
fn refused_owner_does_not_panic_or_starve_another_exact_retired_row(){unsafe{
    reset(vec![
        pending(RETIRED,101,11,1,0x44,51,true),
        pending(FOREIGN,102,11,2,0x44,52,false),
        pending(RETIRED,103,12,3,0x48,53,false),
    ]);
    let stopped=std::panic::catch_unwind(||retire_confirmed_dispatches(RETIRED));
    assert!(stopped.is_ok(),"a certified no-effect exact PM refusal cannot end root");
    assert_eq!(ATTEMPTS.as_slice(),&[1,3]);
    assert_eq!(remaining(0),Some((1,51)));
    assert_eq!(remaining(1),Some((2,52)));
    assert_eq!(remaining(2),None);
    assert_eq!(RELEASED.as_slice(),&[53]);
    assert!(REFUSAL_RECEIPTS.iter().any(|line|line.contains("route=71 epoch=101 value=0x44 slot=0 status=")));
}}
#[test]
fn stale_numeric_selector_cannot_replace_the_exact_later_publication_row(){unsafe{
    reset(vec![
        pending(RETIRED,101,11,1,0x44,51,true),
        pending(RETIRED,101,11,2,0x44,52,false),
        pending(FOREIGN,101,11,3,0x44,53,false),
    ]);
    let stopped=std::panic::catch_unwind(||retire_confirmed_dispatches(RETIRED));
    assert!(stopped.is_ok(),"a refused older bound generation cannot hide the exact later owner");
    assert_eq!(ATTEMPTS.as_slice(),&[1,2]);
    assert_eq!(remaining(0),Some((1,51)));
    assert_eq!(remaining(1),None);
    assert_eq!(remaining(2),Some((3,53)));
    assert_eq!(RELEASED.as_slice(),&[52]);
}}
#[test]
fn all_refused_rows_are_visited_once_and_never_clear_their_targets(){unsafe{
    reset(vec![pending(RETIRED,101,11,1,0x44,51,true),pending(RETIRED,102,11,2,0x48,52,true)]);
    let stopped=std::panic::catch_unwind(||retire_confirmed_dispatches(RETIRED));
    assert!(stopped.is_ok());
    assert_eq!(ATTEMPTS.as_slice(),&[1,2]);
    assert!(RELEASED.is_empty());
    assert_eq!(remaining(0),Some((1,51)));
    assert_eq!(remaining(1),Some((2,52)));
}}
#[test]
fn successful_exact_rows_retire_and_foreign_route_remains_untouched(){unsafe{
    reset(vec![
        pending(RETIRED,101,11,1,0x44,51,false),
        pending(FOREIGN,101,11,2,0x44,52,false),
        pending(RETIRED,102,11,3,0x48,53,false),
    ]);
    retire_confirmed_dispatches(RETIRED);
    assert_eq!(ATTEMPTS.as_slice(),&[1,3]);
    assert_eq!(RELEASED.as_slice(),&[51,53]);
    assert_eq!(remaining(0),None);
    assert_eq!(remaining(1),Some((2,52)));
    assert_eq!(remaining(2),None);
    retire_confirmed_dispatches(RETIRED);
    assert_eq!(ATTEMPTS.as_slice(),&[1,3]);
}}
#[test]
fn canonical_abort_refusal_keeps_the_bound_owner_before_retirement_policy(){unsafe{
    reset(vec![pending(RETIRED,101,11,1,0x44,51,true)]);
    let dispatch=job(RETIRED,101,false);
    assert_eq!(abort_driver_registry_publication(dispatch,11,0x44),Err(REAL_PM_REFUSAL as i32));
    assert_eq!(ATTEMPTS.as_slice(),&[1]);
    assert_eq!(remaining(0),Some((1,51)));
    assert!(RELEASED.is_empty());
}}
#[test]
fn target_release_can_reenter_without_borrowing_or_adopting_foreign_slots(){unsafe{
    reset(vec![
        pending(RETIRED,101,11,1,0x44,51,false),
        pending(RETIRED,102,11,2,0x48,52,false),
    ]);
    REENTER_RELEASE=true;
    retire_confirmed_dispatches(RETIRED);
    assert_eq!(ATTEMPTS.as_slice(),&[1,2]);
    assert_eq!(RELEASED.as_slice(),&[51,52]);
    assert_eq!(remaining(0),Some((101,151)));
    assert_eq!(remaining(1),None);
    assert_eq!(remaining(2),Some((102,152)));
}}
"#;
