//! Class and atom output must survive a parked win32k dispatch without copying
//! beyond the caller's buffer or into a replacement process.

use nt_kernel_exec::win32k_class_output::{AtomStringOutput, ClassStringOutput, ClassStringOutputPlan};
use nt_kernel_exec::win32k_staged_output::{
    ParkedStagedOutputs, StageBytes, StageWindow, StagedOutputPlan, TakeError,
};
use nt_types::{ProcessGeneration, ProcessIdentity};

const BASE: u64 = 0x100_071a_0000;
const DESC: u64 = BASE + 0x100;
const BUFFER: u64 = BASE + 0x120;
const SHARED: StageWindow = StageWindow { base: BASE, bytes: 0x1000 };
const OWNER: ProcessIdentity = ProcessIdentity {
    pid: 17,
    generation: ProcessGeneration::Hosted(5),
};

fn plan() -> ClassStringOutputPlan {
    ClassStringOutputPlan {
        owner: OWNER,
        staged_descriptor: DESC,
        staged_buffer: BUFFER,
        staged_maximum: 16,
        client_buffer: 0x7_0000_1230,
        client_maximum: 32,
    }
}

fn page() -> Vec<u8> {
    let mut page = vec![0; 0x1000];
    let desc = (DESC - BASE) as usize;
    page[desc + 2..desc + 4].copy_from_slice(&16u16.to_le_bytes());
    page[desc + 8..desc + 16].copy_from_slice(&BUFFER.to_le_bytes());
    let buffer = (BUFFER - BASE) as usize;
    page[buffer..buffer + 10].copy_from_slice(b"T\0e\0s\0t\0\0\0");
    page
}

struct Live<'a>(&'a [u8]);

impl StageBytes for Live<'_> {
    fn bytes(&self, va: u64, len: usize) -> Option<&[u8]> {
        let offset = va.checked_sub(BASE)? as usize;
        self.0.get(offset..offset.checked_add(len)?)
    }
}

#[test]
fn direct_and_parked_copy_the_same_bounded_name_after_page_reuse() {
    let mut page = page();
    let plan = plan();
    let live = Live(&page);
    let direct = ClassStringOutput::prepare(&live, plan, OWNER, 4).unwrap();
    assert_eq!(direct.text, b"T\0e\0s\0t\0\0\0");
    assert_eq!(direct.descriptor[2..4], 32u16.to_le_bytes());
    assert_eq!(direct.descriptor[8..16], plan.client_buffer.to_le_bytes());
    let direct_text = direct.text.to_vec();
    let direct_descriptor = direct.descriptor;

    let mut parked = ParkedStagedOutputs::new();
    parked.retain(41, plan).unwrap();
    assert!(parked.capture(41, SHARED, |va, out| {
        let offset = (va - BASE) as usize;
        out.copy_from_slice(&page[offset..offset + out.len()]);
        true
    }));
    page.fill(0xcc);
    let (saved_plan, saved) = parked.take(41).unwrap().unwrap();
    let completed = ClassStringOutput::prepare(&saved, saved_plan, OWNER, 4).unwrap();
    assert_eq!(completed.text, direct_text);
    assert_eq!(completed.descriptor, direct_descriptor);
    assert_eq!(completed.fnv1a64(), 0x6d24_c3e6_e276_7d23,
        "receipt hashes the saved UTF-16LE text and its terminating NUL");
}

#[test]
fn malformed_or_overlong_outputs_never_authorize_a_write() {
    let mut page = page();
    let plan = plan();
    assert!(ClassStringOutput::prepare(&Live(&page), plan, OWNER, 8).is_none());
    let replacement = ProcessIdentity { generation: ProcessGeneration::Hosted(6), ..OWNER };
    assert!(ClassStringOutput::prepare(&Live(&page), plan, replacement, 4).is_none());

    let desc = (DESC - BASE) as usize;
    page[desc + 8..desc + 16].copy_from_slice(&(BUFFER + 2).to_le_bytes());
    assert!(ClassStringOutput::prepare(&Live(&page), plan, OWNER, 4).is_none());
    page[desc + 8..desc + 16].copy_from_slice(&BUFFER.to_le_bytes());
    page[desc..desc + 2].copy_from_slice(&3u16.to_le_bytes());
    assert!(ClassStringOutput::prepare(&Live(&page), plan, OWNER, 4).is_none());
    page[desc..desc + 2].copy_from_slice(&18u16.to_le_bytes());
    assert!(ClassStringOutput::prepare(&Live(&page), plan, OWNER, 4).is_none());
}

#[test]
fn parked_class_output_requires_a_captured_stage() {
    let mut parked = ParkedStagedOutputs::new();
    parked.retain(7, plan()).unwrap();
    assert!(matches!(parked.take(7), Some(Err(TakeError::Uncaptured))));
    let mut ranges = Vec::new();
    plan().output_ranges(&mut ranges);
    assert_eq!(ranges.len(), 2);
    assert_eq!(ranges[0].len, 16);
    assert_eq!(ranges[1].len, 16);
}

#[test]
fn uncertain_class_copyback_keeps_the_captured_plan_until_explicit_retirement() {
    let mut page = page();
    let mut parked = ParkedStagedOutputs::new();
    parked.retain(9, plan()).unwrap();
    assert!(parked.capture(9, SHARED, |va, out| {
        let offset = (va - BASE) as usize;
        out.copy_from_slice(&page[offset..offset + out.len()]);
        true
    }));
    page.fill(0xcc);

    let (saved_plan, saved) = parked.inspect(9).unwrap().unwrap();
    assert_eq!(ClassStringOutput::prepare(saved, saved_plan, OWNER, 4).unwrap().text,
        b"T\0e\0s\0t\0\0\0");
    // A write entered the client before failing. The exact captured output remains evidence,
    // even though this completion must never be replayed.
    assert_eq!(parked.len(), 1);
    assert!(parked.quarantine(9));
    assert!(parked.is_quarantined(9));
    assert!(matches!(parked.take(9), Some(Err(TakeError::Quarantined))));
    let (saved_plan, saved) = parked.inspect(9).unwrap().unwrap();
    assert!(ClassStringOutput::prepare(saved, saved_plan, OWNER, 4).is_some());
    parked.discard(9);
    assert!(parked.is_empty());
}

#[test]
fn duplicate_output_admission_fails_closed_without_overwriting_the_existing_owner() {
    let mut parked = ParkedStagedOutputs::new();
    parked.retain(11, plan()).unwrap();
    assert!(parked.retain(11, plan()).is_err());
    assert!(parked.failed_retention());
    assert!(!parked.capture(11, SHARED, |_, _| panic!("duplicate must not recapture")));
    assert!(matches!(parked.inspect(11), Some(Err(TakeError::Uncaptured))));
    assert_eq!(parked.len(), 1);
}

#[test]
fn atom_name_requires_only_the_buffer_and_never_copies_a_descriptor() {
    let mut page = page();
    let plan = plan();
    let mut parked = ParkedStagedOutputs::new();
    // The native atom plan declares only the buffer, as ReactOS treats the descriptor as input.
    #[derive(Clone, Copy)]
    struct AtomPlan(ClassStringOutputPlan);
    impl StagedOutputPlan for AtomPlan {
        fn output_ranges(&self, out: &mut Vec<nt_kernel_exec::win32k_staged_output::OutputRange>) {
            out.push(nt_kernel_exec::win32k_staged_output::OutputRange {
                va: self.0.staged_buffer,
                len: self.0.staged_maximum as usize,
            });
        }
    }
    parked.retain(8, AtomPlan(plan)).unwrap();
    assert!(parked.capture(8, SHARED, |va, out| {
        assert_eq!(va, BUFFER);
        let offset = (va - BASE) as usize;
        out.copy_from_slice(&page[offset..offset + out.len()]);
        true
    }));
    page.fill(0xee);
    let (saved_plan, saved) = parked.take(8).unwrap().unwrap();
    assert_eq!(
        AtomStringOutput::prepare(&saved, saved_plan.0, OWNER, 4).unwrap().text,
        b"T\0e\0s\0t\0\0\0"
    );
    assert!(AtomStringOutput::prepare(&saved, saved_plan.0, OWNER, 8).is_none());
}
