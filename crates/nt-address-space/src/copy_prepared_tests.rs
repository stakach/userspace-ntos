//! #677: `xas_read` copied through a page's persistent alias without preparing the page, so a
//! read after re-backing or a COW promotion returned the superseded frame (KVM 47858691047:
//! SMSS's `\Device\Null` symbolic-link target read as a stale `\Device\MailSlot` remnant).

use super::*;
use crate::{FaultAccess, VmResidencySource, PAGE_READWRITE};
use alloc::{vec, vec::Vec};

const BASE: u64 = 0x7ff0_0000;

/// Each page has the frame the process sees and the frame a persistent alias still names.
/// Only preparation retires the alias in favour of the current frame.
struct Space {
    current: Vec<u8>,
    alias: Vec<u8>,
    prepared: Vec<u64>,
}

impl Space {
    fn new(pages: usize, fill: u8) -> Self {
        let frame = vec![fill; pages * PAGE_SIZE as usize];
        Self { current: frame.clone(), alias: frame, prepared: Vec::new() }
    }

    /// The process wrote the page through a fresh private frame (re-back or COW promotion);
    /// the old frame, still named by the alias, keeps its prior bytes.
    fn reback(&mut self, page: usize, fill: u8) {
        let range = page * PAGE_SIZE as usize..(page + 1) * PAGE_SIZE as usize;
        self.current[range].fill(fill);
    }

    fn offset(address: u64) -> usize {
        (address - BASE) as usize
    }
}

impl PreparedPageSource for Space {
    fn prepare(&mut self, address: u64) -> Result<(), u32> {
        let page = address & !(PAGE_SIZE - 1);
        self.prepared.push(page);
        let start = Self::offset(page);
        let end = start + PAGE_SIZE as usize;
        self.alias[start..end].copy_from_slice(&self.current[start..end]);
        Ok(())
    }

    fn copy(&mut self, address: u64, output: &mut [u8]) -> Result<(), u32> {
        let start = Self::offset(address);
        output.copy_from_slice(&self.alias[start..start + output.len()]);
        Ok(())
    }
}

#[test]
fn a_read_after_a_reback_returns_the_new_frame() {
    let mut space = Space::new(1, b'M');
    space.reback(0, b'N');
    let mut output = [0u8; 16];
    read_prepared(BASE + 0x20, &mut output, u64::MAX, &mut space).unwrap();
    assert_eq!(output, [b'N'; 16], "the read copied the superseded frame");
}

#[test]
fn every_page_of_a_span_is_prepared_before_it_is_copied() {
    // The c000021a shape: the first page is current, only the second was re-backed.
    let mut space = Space::new(2, b'M');
    space.reback(1, b'N');
    let mut output = [0u8; 8];
    read_prepared(BASE + PAGE_SIZE - 4, &mut output, u64::MAX, &mut space).unwrap();
    assert_eq!(output, *b"MMMMNNNN");
    assert_eq!(space.prepared, [BASE, BASE + PAGE_SIZE]);
}

#[test]
fn a_failed_preparation_copies_nothing() {
    struct Refused;
    impl PreparedPageSource for Refused {
        fn prepare(&mut self, _: u64) -> Result<(), u32> {
            Err(0xC000_0006)
        }
        fn copy(&mut self, _: u64, _: &mut [u8]) -> Result<(), u32> {
            panic!("copied an unprepared page")
        }
    }
    let mut output = [0u8; 4];
    assert_eq!(read_prepared(BASE, &mut output, u64::MAX, &mut Refused), Err(0xC000_0006));
}

fn plan() -> VmResidencyPagePlan {
    VmResidencyPagePlan {
        access: FaultAccess::Read,
        page: BASE,
        source: VmResidencySource::Private,
        protection: PAGE_READWRITE,
        map_protection: PAGE_READWRITE,
    }
}

#[test]
fn a_capture_consumes_a_guard_page_and_names_a_routed_page_in() {
    assert_eq!(PrepareMode::Capture.step(CopyPagePlan::Resident(plan())),
        CopyPageStep::MakeResident(plan()));
    assert_eq!(PrepareMode::Capture.step(CopyPagePlan::ConsumeGuard(plan())),
        CopyPageStep::ConsumeGuard(plan()));
    assert!(PrepareMode::Capture.defers_routed_page_in());
}

#[test]
fn an_inspection_never_consumes_a_guard_page_or_names_a_page_in() {
    assert_eq!(PrepareMode::Inspect.step(CopyPagePlan::Resident(plan())),
        CopyPageStep::MakeResident(plan()));
    assert_eq!(PrepareMode::Inspect.step(CopyPagePlan::ConsumeGuard(plan())),
        CopyPageStep::Refuse(STATUS_GUARD_PAGE_VIOLATION),
        "a read after dispatch changed the page's protection");
    assert!(!PrepareMode::Inspect.defers_routed_page_in(),
        "a read after dispatch named a page-in the tail would treat as this call's");
}
