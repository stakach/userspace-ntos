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

/// Lay a UNICODE_STRING header at page 0 whose buffer starts in page 1.
fn unicode_string(space: &mut Space, units: &[u16], maximum: u16) {
    let header = &mut space.current[..16];
    header[..2].copy_from_slice(&((units.len() * 2) as u16).to_le_bytes());
    header[2..4].copy_from_slice(&maximum.to_le_bytes());
    header[8..16].copy_from_slice(&(BASE + PAGE_SIZE).to_le_bytes());
    let start = PAGE_SIZE as usize;
    for (index, unit) in units.iter().enumerate() {
        space.current[start + index * 2..start + index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
    }
}

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

#[test]
fn a_unicode_string_reads_the_buffer_frame_the_process_now_sees() {
    // KVM 47858691047: SMSS rewrote its target buffer to \Device\Null; the alias still held a
    // \Device\MailSlot remnant, and the unprepared buffer read returned the remnant.
    let mut space = Space::new(2, 0);
    unicode_string(&mut space, &units("\\Device\\MailSlot"), 64);
    space.alias.copy_from_slice(&space.current);
    unicode_string(&mut space, &units("\\Device\\Null"), 64);
    let captured = capture_unicode_string16(BASE, u64::MAX, &mut space, |_| Ok(())).unwrap();
    assert_eq!(captured, units("\\Device\\Null"), "the buffer was read from a superseded frame");
    assert_eq!(space.prepared, [BASE, BASE + PAGE_SIZE]);
}

#[test]
fn a_refused_header_reads_no_buffer() {
    let mut space = Space::new(2, 0);
    unicode_string(&mut space, &units("abc"), 64);
    let refused = capture_unicode_string16(BASE, u64::MAX, &mut space, |string| {
        assert_eq!(string, UnicodeString16 { length: 6, maximum: 64, buffer: BASE + PAGE_SIZE });
        Err(0xC000_0033)
    });
    assert_eq!(refused, Err(0xC000_0033));
    assert_eq!(space.prepared, [BASE], "only the header page");
}

#[test]
fn a_well_formed_string_is_even_and_within_both_bounds() {
    let string = |length, maximum| UnicodeString16 { length, maximum, buffer: 1 };
    assert!(string(6, 6).well_formed(6));
    assert!(!string(5, 6).well_formed(6), "odd");
    assert!(!string(8, 6).well_formed(8), "beyond MaximumLength");
    assert!(!string(8, 8).well_formed(6), "beyond the caller's bound");
}
