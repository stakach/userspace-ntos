//! #1464: root recognises a pinned source IRP while a stopped thread of its driver holds the pool
//! lock. A refusal there looked like a request that is gone: root panicked at the terminal of a
//! forwarded request, and a driver that acknowledged one got a bug check.

#[path = "compiled_module/mod.rs"]
mod compiled_module;

const LEDGER: &str =
    include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");

#[test]
fn a_pinned_request_is_recognised_while_the_pool_is_held() {
    let from = |marker: &str| {
        let start = LEDGER.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
        &LEDGER[start..start + LEDGER[start..].find("\n}\n").unwrap() + 3]
    };
    let module = format!("use super::*;\n{}\n{}",
        from("pub(super) fn matches("), from("unsafe fn known_unlocked("));
    compiled_module::run("source-match-pool-held", &[], SUPPORT, &module, CASES);
}

/// Writing the result into the driver's memory does need the lock. The rows that cannot refuse
/// to publish wait for it first, in the same method and after the provider's last answer.
#[test]
fn a_result_waits_until_the_pool_is_free() {
    const FREE: &str = "hosted_instance_pool_quiescent(self.source_instance.exec_pool_va)";
    for (name, sites) in [("file_forward", 2), ("lower_file", 2), ("write", 1), ("query_path", 1),
        ("lower_pnp", 1)]
    {
        let path = format!("{}/../../components/ntos-executive/src/hosted_{name}_work.rs",
            env!("CARGO_MANIFEST_DIR"));
        let source = std::fs::read_to_string(path).unwrap();
        let mut found = 0;
        for (at, _) in source.match_indices("self.publish_source();") {
            let method = source[..at].rfind("    unsafe fn ").unwrap();
            let before = &source[method..at];
            let answer = before.rfind("self.poll_provider()").unwrap_or(0);
            assert!(before.rfind(FREE).is_some_and(|free| free > answer), "{name} at {at}");
            found += 1;
        }
        assert_eq!(found, sites, "{name}");
    }
}

const SUPPORT: &str = r#"
use std::cell::Cell;
thread_local! {
    static HELD: Cell<bool> = const { Cell::new(false) };
    static KNOWN: Cell<[Option<u64>; 3]> = const { Cell::new([Some(7), Some(8), Some(9)]) };
    static CHILDREN: Cell<bool> = const { Cell::new(false) };
    static PACKET: Cell<bool> = const { Cell::new(true) };
}
#[derive(Clone, Copy, PartialEq)] pub enum SourceIrpOwner { HostedDriver(usize), HostedCaller(usize), Win32k }
#[derive(Clone, Copy, PartialEq)] pub struct SourceIrpAllocation {
    pub owner: SourceIrpOwner, pub component_address: u64, pub bytes: u64, pub stack_count: u8,
    pub pool_generation: u64 }
#[derive(Clone, Copy)] pub struct SourceIrpTicket;
#[derive(Clone, Copy)] pub struct DriverInstance { pub exec_pool_va: u64 }
pub fn lock() {}
pub struct Ledger;
impl Ledger {
    pub fn matches(&self, _: SourceIrpOwner, _: SourceIrpAllocation, _: SourceIrpTicket) -> bool { true }
    pub fn admits_forward(&self, _: SourceIrpTicket, _: SourceIrpAllocation) -> bool { true }
}
pub fn ledger() -> Ledger { Ledger }
pub fn instance(index: usize) -> Option<DriverInstance> { (index == 3).then_some(DriverInstance { exec_pool_va: 1 }) }
pub unsafe fn hosted_instance_pool_lock(_: u64) -> Option<()> { (!HELD.get()).then_some(()) }
pub struct Arena;
impl Arena { pub fn known_generation(&self, address: u64) -> Option<u64> { KNOWN.get()[address as usize - 1] } }
pub unsafe fn hosted_pool_arena(_: u64) -> Arena { Arena }
pub fn allocation_unlocked(index: usize, _: DriverInstance, component_address: u64, bytes: u64,
    stack_count: u8) -> Option<SourceIrpAllocation> {
    PACKET.get().then_some(SourceIrpAllocation { owner: SourceIrpOwner::HostedDriver(index),
        component_address, bytes, stack_count, pool_generation: 7 })
}
#[derive(Clone, Copy)] pub struct Child { pub component_address: u64, pub pool_generation: u64 }
#[derive(Clone, Copy)] pub struct Auxiliary;
impl Auxiliary { pub fn pool_blocks(self, _: ()) -> impl Iterator<Item = Child> {
    [Child { component_address: 2, pool_generation: 8 }, Child { component_address: 3, pool_generation: 9 }]
        .into_iter() } }
pub enum SourceIrpAuxiliaryError { NotFound, WrongIdentity }
impl Auxiliary { pub fn snapshot(&self, _: SourceIrpTicket, _: SourceIrpAllocation)
    -> Result<(Auxiliary, ()), SourceIrpAuxiliaryError> {
    CHILDREN.get().then_some((Auxiliary, ())).ok_or(SourceIrpAuxiliaryError::NotFound) } }
pub fn auxiliary() -> Auxiliary { Auxiliary }
pub unsafe fn auxiliary_matches_unlocked(_: usize, _: DriverInstance, _: Auxiliary, _: ()) -> bool { true }
"#;

const CASES: &str = r#"
const REQUEST: SourceIrpAllocation = SourceIrpAllocation { owner: SourceIrpOwner::HostedDriver(3),
    component_address: 1, bytes: 0x118, stack_count: 1, pool_generation: 7 };
fn matches() -> bool { module::matches(3, REQUEST, SourceIrpTicket) }

#[test]
fn holding_the_pool_changes_no_answer() {
    for held in [false, true] {
        HELD.set(held);
        for children in [false, true] {
            CHILDREN.set(children);
            assert!(matches(), "held {held} children {children}");
        }
    }
}

#[test]
fn a_block_that_is_gone_or_another_is_refused() {
    HELD.set(true);
    CHILDREN.set(true);
    for block in 0..3 {
        for generation in [None, Some(77)] {
            let mut known = [Some(7), Some(8), Some(9)];
            known[block] = generation;
            KNOWN.set(known);
            assert!(!matches(), "block {block}");
        }
    }
    KNOWN.set([Some(7), Some(8), Some(9)]);
    PACKET.set(false);
    assert!(!matches(), "the packet was rewritten");
}
"#;
