//! Exercise the native memory-only heap retirement boundary and the actual worker ledger.
//! The fixture does not model native mapping effects or a naturally transient ledger absence.
use std::process::Command;

const HEAP: &str = include_str!("../../../components/ntos-executive/src/component_heap.rs");
const LEDGER: &str = include_str!("../../nt-memory-manager/src/component_heap.rs");

#[test]
fn actual_heap_retirement_is_exact_and_no_effect_refusal_retains_the_worker() {
    let begin = HEAP.find("#[derive(Clone, Copy, Debug, PartialEq, Eq)]\nenum SourceHeapRetirement").unwrap();
    let retire = HEAP.find("pub(crate) unsafe fn retire_source(").unwrap();
    let end = retire + HEAP[retire..].find("\n}\n").unwrap() + 2;
    let release = HEAP.find("pub(crate) unsafe fn release_bank(").unwrap();
    let release_end = release + HEAP[release..].find("\n}\n").unwrap() + 2;
    let ledger = LEDGER.split("\n#[cfg(test)]").next().unwrap();
    let fixture = format!("extern crate alloc;\nmod ledger {{ {ledger} }}\n{SUPPORT}\n{}\n{}\n{CASES}",
        &HEAP[begin..end], &HEAP[release..release_end]);
    let dir = std::env::temp_dir().join(format!("ntos-heap-retirement-{}", std::process::id()));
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
    assert!(compiled.status.success(), "native heap retirement fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = result.unwrap();
    assert!(result.status.success(), "native heap retirement fixture:\n{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use ledger::{HeapOwnerLedger, HeapPageState, HeapWorkerRetirement};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PhysicalSource { domain: u64, pml4: u64, tcb: u64, generation: u64 }
const EXACT: PhysicalSource = PhysicalSource { domain: 7, pml4: 90, tcb: 30, generation: 3 };
const SIBLING: PhysicalSource = PhysicalSource { tcb: 31, generation: 4, ..EXACT };
const FOREIGN: PhysicalSource = PhysicalSource { domain: 8, pml4: 91, tcb: 30, generation: 5 };
struct Worker { source: PhysicalSource }
struct Page { state:HeapPageState }
struct Heap { pml4:u64, bank:u16, retiring:bool, pages:Vec<Page>, ledger: Option<HeapOwnerLedger<u64, PhysicalSource>>, workers: Vec<Worker> }
static mut HEAPS: Vec<Box<Heap>> = Vec::new();
fn heap(domain: u64, vspace: u64, sources: &[PhysicalSource]) -> Box<Heap> {
    let mut ledger = HeapOwnerLedger::new(domain, vspace);
    for source in sources { ledger.bind_worker(domain, *source, vspace).unwrap(); }
    Box::new(Heap { pml4:vspace, bank:vspace as u16, retiring:false, pages:Vec::new(), ledger: Some(ledger), workers: sources.iter().copied().map(|source| Worker { source }).collect() })
}
unsafe fn live(source: PhysicalSource) -> bool {
    (&*core::ptr::addr_of!(HEAPS)).iter().any(|heap| heap.ledger.as_ref().is_some_and(|ledger|
        ledger.authorize(source.domain, source, source.pml4)))
}
unsafe fn worker(source: PhysicalSource) -> bool {
    (&*core::ptr::addr_of!(HEAPS)).iter().any(|heap| heap.workers.iter().any(|worker| worker.source == source))
}
unsafe fn reset() {
    HEAPS = vec![heap(EXACT.domain, EXACT.pml4, &[EXACT,SIBLING]), heap(FOREIGN.domain, FOREIGN.pml4, &[FOREIGN])];
}
"#;

const CASES: &str = r#"
#[test]
fn exact_retirement_preserves_siblings_and_duplicate_is_no_effect() { unsafe {
    reset();
    assert_eq!(retire_source(EXACT), Ok(()));
    assert!(!live(EXACT) && !worker(EXACT));
    assert!(live(SIBLING) && worker(SIBLING));
    assert!(live(FOREIGN) && worker(FOREIGN));
    assert_eq!(retire_source(EXACT), Ok(()));
    assert!(live(SIBLING) && live(FOREIGN));
}}
#[test]
fn a_refused_ledger_keeps_the_physical_worker_and_does_not_affect_siblings() { unsafe {
    reset();
    // Controlled storage-owner fault injection. The actual native path must preserve
    // the worker row while the ledger cannot certify its retirement.
    let exact_ledger = HEAPS[0].ledger.take();
    assert_eq!(retire_source(EXACT), Err(()));
    assert!(worker(EXACT) && worker(SIBLING));
    assert!(live(FOREIGN));
    // Restore the same actual ledger (no worker was retired during the refusal).
    HEAPS[0].ledger = exact_ledger;
    assert!(live(EXACT) && live(SIBLING));
    assert_eq!(retire_source(EXACT), Ok(()));
    assert!(!live(EXACT) && !worker(EXACT));
    assert!(live(SIBLING) && live(FOREIGN));
}}
#[test]
fn wrong_owner_and_stale_generation_cannot_retire_another_worker() { unsafe {
    reset();
    let exact_ledger = HEAPS[0].ledger.take();
    let mut wrong = HeapOwnerLedger::new(FOREIGN.domain, EXACT.pml4);
    wrong.bind_worker(FOREIGN.domain, EXACT, EXACT.pml4).unwrap();
    HEAPS[0].ledger = Some(wrong);
    assert_eq!(retire_source(EXACT), Err(()));
    assert!(worker(EXACT));
    assert!(HEAPS[0].ledger.as_ref().unwrap().authorize(FOREIGN.domain, EXACT, EXACT.pml4));
    HEAPS[0].ledger = exact_ledger;
    assert_eq!(retire_source(PhysicalSource { generation: 99, ..EXACT }), Err(()));
    assert!(live(EXACT) && live(SIBLING) && live(FOREIGN));
}}
#[test]
fn already_retired_exact_ledger_tombstone_reconciles_the_adapter_row() { unsafe {
    reset();
    assert!(HEAPS[0].ledger.as_mut().unwrap().retire_worker(EXACT.domain, EXACT));
    assert!(!live(EXACT) && worker(EXACT));
    assert_eq!(retire_source(EXACT), Ok(()));
    assert!(!worker(EXACT) && !live(EXACT));
    assert_eq!(retire_source(EXACT), Ok(()));
    assert!(live(SIBLING) && live(FOREIGN));
}}
#[test]
fn ledger_live_without_adapter_and_untracked_heap_are_different() { unsafe {
    reset();
    HEAPS[0].workers.retain(|worker|worker.source!=EXACT);
    assert!(live(EXACT));
    assert_eq!(retire_source(EXACT), Err(()));
    assert!(live(EXACT) && live(SIBLING) && live(FOREIGN));
    let untracked=PhysicalSource{pml4:999,tcb:100,domain:99,generation:1};
    assert_eq!(retire_source(untracked), Ok(()));
    assert!(live(EXACT) && live(SIBLING) && live(FOREIGN));
}}
#[test]
fn duplicates_and_wrong_heap_members_refuse_before_any_ledger_effect() { unsafe {
    reset();
    HEAPS[0].workers.push(Worker{source:EXACT});
    assert_eq!(retire_source(EXACT), Err(()));
    assert!(live(EXACT) && worker(EXACT));
    reset();
    HEAPS[1].workers.push(Worker{source:EXACT});
    assert_eq!(retire_source(EXACT), Err(()));
    assert!(live(EXACT) && worker(EXACT));
    reset();
    HEAPS[1].ledger.as_mut().unwrap().bind_worker(FOREIGN.domain,EXACT,FOREIGN.pml4).unwrap();
    assert_eq!(retire_source(EXACT), Err(()));
    assert!(live(EXACT) && worker(EXACT));
    reset();
    HEAPS.push(heap(EXACT.domain,EXACT.pml4,&[]));
    assert_eq!(retire_source(EXACT), Err(()));
    assert!(live(EXACT) && worker(EXACT));
}}
#[test]
fn retired_owner_with_live_worker_is_contradictory_and_not_reconciled() { unsafe {
    reset();
    HEAPS[0].ledger.as_mut().unwrap().retire_owner();
    HEAPS[0].retiring=true;
    assert_eq!(retire_source(EXACT), Err(()));
    assert!(HEAPS[0].ledger.as_ref().unwrap().has_workers());
    assert!(worker(EXACT) && worker(SIBLING));
    assert!(live(FOREIGN));
}}
#[test]
fn bank_release_cannot_erase_a_worker_with_missing_ledger_proof() { unsafe {
    reset();
    let missing=HEAPS[0].ledger.take();
    assert!(!release_bank(EXACT.pml4 as u16));
    assert!(!HEAPS[0].retiring && worker(EXACT));
    HEAPS[0].ledger=missing;
    assert!(live(EXACT) && live(SIBLING));
}}
#[test]
fn expected_heap_retirement_evidence_cannot_disappear_into_untracked() { unsafe {
    reset();
    assert!(source_retirement_expects_heap(EXACT));
    assert!(source_retirement_ready(EXACT,true));
    let lost=HEAPS.remove(0);
    assert!(!source_retirement_ready(EXACT,true));
    assert!(source_retirement_ready(EXACT,false));
    HEAPS.push(lost);
    assert!(source_retirement_ready(EXACT,true));
    assert!(!source_retirement_ready(EXACT,false));
}}
"#;
