//! Exact Event arbitration should inspect only potentially consuming waits. The real
//! native selection and real exact waiter table run over explicit readiness sinks;
//! neither fixture takes a guest Reply or consumes dispatcher state.

use std::process::Command;
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const WAITS: &str = include_str!("../../../components/ntos-executive/src/object_wait.rs");
const TABLE: &str = include_str!("../../nt-user-host/src/object_wait.rs");
const APC: &str = include_str!("../../nt-user-host/src/object_wait/apc.rs");
const REPLY: &str = include_str!("../../nt-user-host/src/object_wait/reply.rs");
const DIAGNOSTIC: &str = include_str!("../../nt-user-host/src/object_wait/diagnostic.rs");

fn item(source: &str, signature: &str) -> String {
    let start = source.find(signature).unwrap_or_else(|| panic!("missing {signature}"));
    let stop = source[start..].find("\n}\n").unwrap_or_else(|| panic!("unclosed {signature}")) + start + 2;
    source[start..stop].replace("pub(super) ", "pub(crate) ")
}
fn model(source: &str) -> &str { source.split("\n#[cfg(test)]").next().unwrap() }

#[test]
fn native_event_consumer_checks_only_relevant_waits_in_order() {
    let table = model(TABLE)
        .replace("mod apc;", &format!("mod apc {{ {} }}", model(APC)))
        .replace("mod reply;", &format!("mod reply {{ {} }}", model(REPLY)))
        .replace("pub mod diagnostic;", &format!("pub mod diagnostic {{ {} }}", model(DIAGNOSTIC)));
    let mut fixture = format!("extern crate alloc;\nmod object_wait {{ {table} }}\n{SUPPORT}\n");
    fixture.push_str("#[derive(Copy, Clone, Eq, PartialEq)] pub(crate) struct WaitObject(u64);\n");
    fixture.push_str(&item(MAIN, "impl WaitObject {"));
    fixture.push('\n');
    for (source, signature) in [
        (WAITS, "pub(super) fn object_waiter_len("),
        (WAITS, "pub(super) fn object_waiter_record("),
        (WAITS, "pub(super) fn object_waiter_is_claimed("),
        (WAITS, "pub(super) fn object_waiter_next_after_sequence("),
        (MAIN, "fn object_waiter_ready_selection("),
        (MAIN, "fn object_waiter_oldest_event_consumer_sequence("),
        (MAIN, "unsafe fn wait_select_object_ready("),
    ] {
        fixture.push_str(&item(source, signature));
        fixture.push('\n');
    }
    // The optimized owner selector only filters/chooses a copied record. Actual
    // readiness still runs outside the live table borrow and in admission order.
    for signature in [
        "fn object_waiter_next_after_sequence_matching(",
        "pub(super) fn object_waiter_next_naming_after_sequence(",
    ] {
        if WAITS.contains(signature) {
            fixture.push_str(&item(WAITS, signature));
            fixture.push('\n');
        }
    }
    fixture.push_str(CASES);
    let directory = std::env::temp_dir().join(format!("ntos-event-consumer-scan-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary).output().unwrap();
    let result = if compiled.status.success() {
        Some(Command::new(&binary).arg("--test-threads=1").output().unwrap())
    } else { None };
    let _ = std::fs::remove_dir_all(&directory);
    assert!(compiled.status.success(), "actual Event consumer fixture compile:\n{}", String::from_utf8_lossy(&compiled.stderr));
    let result = result.unwrap();
    assert!(result.status.success(), "actual Event consumer fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use object_wait::{ObjectWaiterTable,ObjectWaiterIdentity};
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64,Ordering};
mod nt_process{#[derive(Clone,Copy)]pub enum WakeBoost{Increment(u8)}pub type ProcessId=u32;pub type ThreadId=u64;pub mod job{pub type JobId=u64;}}
const WAITER_MAX_EVENTS:usize=64;
#[derive(Clone,Copy)]
struct ObjectWaiterRecord { sequence:u64, objects:[WaitObject;WAITER_MAX_EVENTS],
    result_indices:[u8;WAITER_MAX_EVENTS], count:u8, wait_all:bool, tid:u64 }
impl ObjectWaiterRecord {
    fn new(sequence:u64,objects:&[WaitObject],wait_all:bool)->Self{
        let mut record=Self{sequence,objects:[WaitObject::FREE;WAITER_MAX_EVENTS],result_indices:[0;WAITER_MAX_EVENTS],
            count:objects.len() as u8,wait_all,tid:sequence};
        record.objects[..objects.len()].copy_from_slice(objects);
        for i in 0..objects.len(){record.result_indices[i]=i as u8;}
        record
    }
}
// Count actual entries traversed by the source selector while using real table
// generations, exact claimed-state, slot reuse and retirement. No modeled eligibility.
static VISITS:AtomicU64=AtomicU64::new(0);
struct CountedTable{table:ObjectWaiterTable<ObjectWaiterRecord>}
impl CountedTable{
    const fn new()->Self{Self{table:ObjectWaiterTable::new()}}
    fn iter(&self)->impl Iterator<Item=(ObjectWaiterIdentity,&ObjectWaiterRecord)>{
        self.table.iter().inspect(|_|{VISITS.fetch_add(1,Ordering::Relaxed);})
    }
    fn slot_len(&self)->usize{self.table.slot_len()}
    fn get(&self,slot:usize)->Option<(ObjectWaiterIdentity,&ObjectWaiterRecord)>{
        VISITS.fetch_add(1,Ordering::Relaxed); self.table.get(slot)
    }
    fn is_claimed(&self,id:ObjectWaiterIdentity)->bool{self.table.is_claimed(id)}
}
static mut OBJECT_WAITERS:CountedTable=CountedTable::new();
struct ExecNtHandler{ready:Vec<u64>,probes:RefCell<Vec<(u64,u64)>>,selected:Vec<u64>}
impl ExecNtHandler{
    fn new(ready:Vec<u64>)->Self{Self{ready,probes:RefCell::new(Vec::new()),selected:Vec::new()}}
    fn wait_object_ready_for(&self,object:WaitObject,tid:u64)->bool{
        self.probes.borrow_mut().push((object.raw(),tid));self.ready.contains(&object.raw())
    }
}
fn event(index:usize)->WaitObject{WaitObject::dispatcher(index)}
unsafe fn reset(){OBJECT_WAITERS=CountedTable::new();VISITS.store(0,Ordering::Relaxed);}
unsafe fn park(sequence:u64,objects:&[WaitObject],all:bool)->ObjectWaiterIdentity{
    (&mut *core::ptr::addr_of_mut!(OBJECT_WAITERS)).table.insert(ObjectWaiterRecord::new(sequence,objects,all))
        .ok().expect("real waiter table admitted fixture row")
}
// The arbiter itself: a selected wait is claimed and leaves every later pass.
unsafe fn object_waiter_select_ready(handler:&mut ExecNtHandler,id:ObjectWaiterIdentity,
    record:ObjectWaiterRecord,_:&'static [u8],_:Option<nt_process::WakeBoost>)->bool{
    if object_waiter_ready_selection(handler,record).is_none(){return false;}
    claim(id);handler.selected.push(record.sequence);true
}
unsafe fn claim(id:ObjectWaiterIdentity){
    (&mut *core::ptr::addr_of_mut!(OBJECT_WAITERS)).table.claim_reply(id,1,0).unwrap();
}
"#;

const CASES: &str = r#"
#[test]
fn a_signaled_file_probes_only_the_waits_that_name_it(){unsafe{
    reset();let file=WaitObject::file(17);let blocked=event(300);
    let mut ready=vec![file.raw()];
    for n in 1..=48 {let object=event(n);park(n as u64,&[object],false);ready.push(object.raw());}
    let mut handler=ExecNtHandler::new(ready);
    VISITS.store(0,Ordering::Relaxed);
    wait_select_object_ready(&mut handler,file);
    assert!(handler.probes.borrow().is_empty()&&handler.selected.is_empty());
    assert!(VISITS.load(Ordering::Relaxed)<=48,"a File nobody waits on costs one table scan");
    // Every wait on a File sees its level signal, oldest first; a wait for all of its
    // objects still needs the others.
    park(60,&[file],false);park(52,&[file],false);park(55,&[blocked,file],true);
    wait_select_object_ready(&mut handler,file);
    assert_eq!(handler.selected,[52,60]);
    assert!(handler.probes.borrow().iter().all(|(_,tid)|*tid>=52));
}}
#[test]
fn unrelated_waits_are_not_readiness_probed(){unsafe{
    reset();let target=event(100);
    let mut ready=vec![target.raw()];
    for n in 1..=48 { let object=event(n); park(n as u64,&[object],false);ready.push(object.raw()); }
    let claimed=park(49,&[target],false);claim(claimed);park(50,&[target],false);
    let handler=ExecNtHandler::new(ready);
    assert_eq!(object_waiter_oldest_event_consumer_sequence(&handler,100),Some(50));
    let probes=handler.probes.borrow();
    assert_eq!(&*probes,&[(target.raw(),50)],"unrelated and already-claimed rows cannot consume this signal");
}}
#[test]
fn one_matching_row_needs_only_one_table_scan(){unsafe{
    reset();let target=event(100);
    for n in 1..=48 {park(n as u64,&[event(n)],false);}
    park(49,&[target],false);
    let handler=ExecNtHandler::new(vec![target.raw()]);
    assert_eq!(object_waiter_oldest_event_consumer_sequence(&handler,100),Some(49));
    let visits=VISITS.load(Ordering::Relaxed);
    assert!(visits<=49,"one matching row requires one table scan, observed {visits} row visits");
}}
#[test]
fn exact_oldest_target_consumer_preserves_wait_any_all_and_claimed_order(){unsafe{
    reset();let target=event(100);let other=event(200);let blocked=event(300);
    // Deliberately store the younger matching row first.
    park(9,&[target],false);park(5,&[target],false);
    park(2,&[other,target],false);park(3,&[target,blocked],true);
    let claimed=park(1,&[target],false);claim(claimed);
    let mut handler=ExecNtHandler::new(vec![target.raw(),other.raw()]);
    assert_eq!(object_waiter_oldest_event_consumer_sequence(&handler,100),Some(5));
    handler.ready.push(blocked.raw());
    assert_eq!(object_waiter_oldest_event_consumer_sequence(&handler,100),Some(3));
    handler.ready.retain(|raw|*raw!=other.raw());
    assert_eq!(object_waiter_oldest_event_consumer_sequence(&handler,100),Some(2));
    // Selection is observation only. Claim and global recomputation remain with the real arbiter.
    assert_eq!(object_waiter_oldest_event_consumer_sequence(&handler,100),Some(2));
}}
#[test]
fn mixed_overlay_candidates_probe_in_admission_order_only(){unsafe{
    reset();let target=event(100);
    let unrelated=WaitObject::overlay_file(17);
    let older=WaitObject::overlay_file(18);
    let younger=WaitObject::overlay_file(19);
    // The older candidate is WaitAny and its overlay wins over the target. The
    // younger candidate is WaitAll and both exact objects are ready. Neither
    // readiness nor a copied candidate should select/consume an unrelated wait.
    park(4,&[target,younger],true);
    park(1,&[unrelated],false);
    park(2,&[older,target],false);
    let handler=ExecNtHandler::new(vec![target.raw(),unrelated.raw(),older.raw(),younger.raw()]);
    assert_eq!(object_waiter_oldest_event_consumer_sequence(&handler,100),Some(4));
    assert_eq!(&*handler.probes.borrow(),&[
        (older.raw(),2),(target.raw(),4),(younger.raw(),4)
    ]);
}}
#[test]
fn reused_slot_cannot_reinstate_retired_wait_and_absent_target_selects_nothing(){unsafe{
    reset();let target=event(100);let stale=park(1,&[target],false);park(3,&[target],false);
    (&mut *core::ptr::addr_of_mut!(OBJECT_WAITERS)).table.take(stale).unwrap();
    let replacement=park(5,&[target],false);
    assert_eq!(stale.slot(),replacement.slot());assert_ne!(stale,replacement);
    assert!((&mut *core::ptr::addr_of_mut!(OBJECT_WAITERS)).table.claim_reply(stale,1,0).is_err());
    let handler=ExecNtHandler::new(vec![target.raw()]);
    assert_eq!(object_waiter_oldest_event_consumer_sequence(&handler,100),Some(3));
    assert_eq!(object_waiter_oldest_event_consumer_sequence(&handler,400),None);
}}
"#;
