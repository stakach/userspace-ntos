//! #620: at the end of every request a driver asked root whether something still holds the
//! packet. Root now counts, in the driver's data page, each time it takes such a hold. A dispatch
//! that sees the same count before it registers its packet and at its end has nothing to ask.

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const LEDGER: &str =
    include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");

use nt_io_manager::source_irp_ledger::SourceIrpOwner;
use std::sync::atomic::{AtomicU64, Ordering};

static DATA: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static FSD_DATA_CALLER_PINS_OFF: u64 = 0;

struct ExecVaWindow {
    data_va: u64,
}

impl ExecVaWindow {
    fn try_for_instance(instance: usize) -> Option<Self> {
        DATA.get(instance).map(|word| Self { data_va: word.as_ptr() as u64 })
    }
}

#[path = "../../../components/ntos-executive/src/hosted_caller_pins.rs"]
mod hosted_caller_pins;

#[test]
fn a_hold_on_a_callers_packet_changes_the_count_of_its_driver_only() {
    let count = |instance: usize| unsafe {
        hosted_caller_pins::count(DATA[instance].as_ptr() as u64)
    };
    let before = [count(0), count(1)];
    unsafe {
        hosted_caller_pins::note(SourceIrpOwner::HostedDriver(1));
        assert_eq!([count(0), count(1)], before, "a driver's own packet is not a caller's");
        hosted_caller_pins::note(SourceIrpOwner::HostedCaller(1));
    }
    assert_eq!(count(0), before[0]);
    assert_ne!(count(1), before[1]);
    DATA[1].store(u64::MAX, Ordering::Relaxed);
    let last = count(1);
    unsafe { hosted_caller_pins::note(SourceIrpOwner::HostedCaller(1)) };
    assert_ne!(count(1), last, "the count wraps");
}

fn function<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source.find(&format!("fn {name}(")).unwrap_or_else(|| panic!("missing {name}"));
    &source[start..start + source[start..].find("\n}\n").unwrap()]
}

#[test]
fn every_hold_on_a_packet_is_counted() {
    let takes = [
        ("pin", ".pin_hosted_forward("),
        ("pin_admitted_forward", "HostedForwardSourcePin::acquire_admitted("),
        ("admit_projected_start_io_packet", "StartIoAdmission::acquire_projected("),
    ];
    for (name, take) in takes {
        let body = function(LEDGER, name);
        let taken = body.find(take).unwrap_or_else(|| panic!("{name}"));
        assert!(body[taken..].contains("hosted_caller_pins::note("), "{name}");
        assert_eq!(LEDGER.matches(take).count(), 1, "another function takes one: {take}");
    }
    // Every other hold is on a packet that the driver allocated itself.
    assert!(!LEDGER.contains("ledger().pin("));
    assert!(function(LEDGER, "pin_scsi").contains("SourceIrpOwner::HostedDriver("));
}

#[test]
fn the_dispatch_asks_only_when_the_count_changed() {
    let before = DRIVER.find("let caller_pins = hosted_caller_pins::count(FSD_DATA_VADDR);").unwrap();
    let bound = DRIVER.find("transport.bind_packet(owner_node, canonical_irp_id, irp)").unwrap();
    let after = DRIVER.find("hosted_caller_pins::count(FSD_DATA_VADDR) != caller_pins").unwrap();
    assert!(before < bound && bound < after);
    let ask = DRIVER[after..].find("retained_caller_source_pin(owner_node").unwrap();
    assert!(DRIVER[after..after + ask].contains("&&"));
}
