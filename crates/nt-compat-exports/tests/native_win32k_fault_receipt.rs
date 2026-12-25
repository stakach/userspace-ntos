//! The SEH probe's receipt follows one win32k fault to the restore that ends it (#606).

use std::cell::{Cell, RefCell};

#[path = "../../../components/ntos-executive/src/win32k_fault_receipt.rs"]
mod receipt;
use receipt::Win32kFaultReceipt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lane { index: usize, generation: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Peer { domain: u64, domain_generation: u64, lane: Lane }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerRoute(Peer);
impl PeerRoute { fn identity(self) -> Peer { self.0 } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaneDispatchIdentity(u64);
impl LaneDispatchIdentity { fn epoch(self) -> u64 { self.0 } }
pub struct PumpChannel { tcb: u64 }
mod stack {
    #[allow(dead_code)]
    pub enum FaultSourceIdentity {
        Driver,
        Win32k { route: super::PeerRoute, dispatch: super::LaneDispatchIdentity, tcb: u64 },
    }
}

const ROUTE: PeerRoute =
    PeerRoute(Peer { domain: 42, domain_generation: 43, lane: Lane { index: 48, generation: 1 } });
const PROBE: std::ops::Range<u64> = 0x1000..0x1100;
const FAULT_REPLY: u64 = 83379;
const NEXT_REPLY: u64 = 83380;

thread_local! {
    /// The Reply the lane's running dispatch waits on, as the ingress owner records it.
    static CURRENT: Cell<(u64, u64)> = const { Cell::new((FAULT_REPLY, 7)) };
    static TRACE: RefCell<String> = const { RefCell::new(String::new()) };
}

fn physical_key(_: &PumpChannel, reply: u64) -> Option<(PeerRoute, LaneDispatchIdentity)> {
    let (current, epoch) = CURRENT.get();
    (current == reply).then_some((ROUTE, LaneDispatchIdentity(epoch)))
}
fn put(text: String) { TRACE.with_borrow_mut(|trace| trace.push_str(&text)); }
fn print_str(text: &[u8]) { put(String::from_utf8(text.to_vec()).unwrap()); }
fn print_u64(value: u64) { put(value.to_string()); }
fn print_hex(value: u32) { put(format!("0x{value:08x}")); }
fn print_hex_u64(value: u64) { put(format!("0x{value:016x}")); }

fn fault(rip: u64, address: u64, code: u32) -> Option<Win32kFaultReceipt> {
    let source =
        stack::FaultSourceIdentity::Win32k { route: ROUTE, dispatch: LaneDispatchIdentity(7), tcb: 9 };
    Win32kFaultReceipt::select(source, PROBE, FAULT_REPLY, 5, rip, address, code)
}

fn accepted() -> Win32kFaultReceipt { fault(0x1010, 8, 0xc000_0005).unwrap() }

/// Every receive binds another Reply, so the handler's calls never arrive on the fault's own.
#[test]
fn a_restore_on_a_later_reply_of_the_same_dispatch_belongs_to_the_fault() {
    let receipt = accepted();
    CURRENT.set((NEXT_REPLY, 7));
    assert!(receipt.exact(&PumpChannel { tcb: 9 }, NEXT_REPLY, 5));
    assert!(!receipt.exact(&PumpChannel { tcb: 9 }, FAULT_REPLY, 5), "that Reply is consumed");
}

#[test]
fn another_thread_sender_or_dispatch_does_not_restore_the_fault() {
    let receipt = accepted();
    assert!(!receipt.exact(&PumpChannel { tcb: 10 }, FAULT_REPLY, 5));
    assert!(!receipt.exact(&PumpChannel { tcb: 9 }, FAULT_REPLY, 6));
    CURRENT.set((FAULT_REPLY, 8));
    assert!(!receipt.exact(&PumpChannel { tcb: 9 }, FAULT_REPLY, 5));
}

#[test]
fn only_the_fixtures_probe_fault_is_selected() {
    assert!(fault(PROBE.end, 8, 0xc000_0005).is_none());
    assert!(fault(PROBE.start - 1, 8, 0xc000_0005).is_none());
    assert!(fault(0x1010, 0x10, 0xc000_0005).is_none());
    assert!(fault(0x1010, 8, 0xc000_0006).is_none());
    let driver = stack::FaultSourceIdentity::Driver;
    assert!(Win32kFaultReceipt::select(driver, PROBE, 1, 5, 0x1010, 8, 0xc000_0005).is_none());
}

/// `verify_log.py` pairs the two lines by these fields.
#[test]
fn both_phases_name_the_same_fault() {
    let receipt = accepted();
    receipt.trace(b"accepted-cpu-fault", 1, None);
    receipt.trace(b"handled-restore-intent", 1, Some(0x20));
    let identity = "token=1 domain/gen=42/43 lane/gen=48/1 dispatch=7 tcb=9 reply=83379 badge=5 \
                    rip=0x0000000000001010 address=0x0000000000000008 code=0xc0000005";
    TRACE.with_borrow(|trace| assert_eq!(*trace, format!(
        "[win32k-seh-probe] phase=accepted-cpu-fault {identity}\n\
         [win32k-seh-probe] phase=handled-restore-intent {identity} context=0x0000000000000020\n")));
}
