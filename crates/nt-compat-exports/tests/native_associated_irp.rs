//! #1381: a file system splits a request with `IoMakeAssociatedIrp`. Runs the production module:
//! every part is freed as it ends, and the last one completes the request.

mod compiled_module;

const MODULE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_associated_irp.rs");

#[test]
fn a_request_ends_with_its_last_part() {
    compiled_module::run("associated-irp", &[], SUPPORT, MODULE, CASES);
}

const SUPPORT: &str = r##"
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

mod nt_io_manager {
    pub mod irp_request_flags {
        pub const IRP_ASSOCIATED_IRP: u32 = 8;
    }
}
mod nt_mdl {
    pub const MDL_OFF_NEXT: u64 = 0;
}

thread_local! {
    static LIVE: RefCell<HashMap<u64, &'static str>> = RefCell::default();
    static COMPLETED: RefCell<Vec<(u64, u64)>> = const { RefCell::new(Vec::new()) };
    static FULL: Cell<bool> = const { Cell::new(false) };
}

fn block(kind: &'static str) -> u64 {
    let address = Box::leak(vec![0u64; 0x120 / 8].into_boxed_slice()).as_mut_ptr() as u64;
    LIVE.with_borrow_mut(|live| live.insert(address, kind));
    address
}
fn s_io_allocate_irp(stack_size: u8, _: u8) -> u64 {
    assert_eq!(stack_size, 3);
    if FULL.get() { 0 } else { block("irp") }
}
fn released(address: u64, kind: &str) {
    assert_eq!(LIVE.with_borrow_mut(|live| live.remove(&address)), Some(kind));
}
fn s_io_free_irp(irp: u64) { released(irp, "irp") }
fn s_io_free_mdl(mdl: u64) { released(mdl, "mdl") }
fn s_io_complete_request(irp: u64, boost: u64) {
    COMPLETED.with_borrow_mut(|completed| completed.push((irp, boost)));
}
struct DriverExportRegistry;
impl DriverExportRegistry { fn bind(&mut self, _: &str, _: u64) {} }

use std::ptr::{read_unaligned, write_unaligned};
use std::sync::atomic::{AtomicU32, Ordering};
"##;

const CASES: &str = r##"
use module::*;

#[test]
fn the_last_part_completes_the_request() {
    let master = block("master");
    unsafe {
        write_unaligned((master + 0x98) as *mut u64, 0x7777);
        write_unaligned((master + 0x18) as *mut u32, 2);
        let parts = [make(master, 3), make(master, 3)];
        for part in parts {
            assert_eq!(read_unaligned((part + 0x98) as *const u64), 0x7777);
            let (first, second) = (block("mdl"), block("mdl"));
            write_unaligned(first as *mut u64, second);
            write_unaligned((part + 8) as *mut u64, first);
        }
        assert!(finish(parts[1], 1));
        assert_eq!(COMPLETED.take(), []);
        assert!(finish(parts[0], 2));
        assert_eq!(COMPLETED.take(), [(master, 2)]);
        assert_eq!(LIVE.with_borrow(|live| live.len()), 1, "only the request is left");
        assert!(!finish(master, 0), "an ordinary request");
        FULL.set(true);
        assert_eq!(make(master, 3), 0);
    }
}
"##;
