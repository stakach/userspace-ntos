//! #1032: a process may own the only frame of a clean image page.
use super::*;
use crate::{ClientFrameRecord, ClientFrameRegistry, MemoryLifetime};
use alloc::{vec, vec::Vec};

const PROCESS: MemoryLifetime = MemoryLifetime::Process(crate::ProcessIdentity {
    pid: 1,
    generation: crate::ProcessGeneration::Hosted(1),
});
const RELEASE: ClientFrameReclaimIntent = ClientFrameReclaimIntent::Release;
const MAP_CAP: u64 = 11;
const FRAME: u64 = 13;

#[derive(Default)]
struct Io {
    deleted: Vec<u64>,
    revoked: Vec<u64>,
}
impl ClientFrameReclaimIo for Io {
    fn revoke(&mut self, cap: u64) -> Result<(), u32> {
        self.revoked.push(cap);
        Ok(())
    }
    fn unmap(&mut self, _: u64) -> Result<(), u32> {
        Ok(())
    }
    fn delete(&mut self, cap: u64) -> Result<(), u32> {
        self.deleted.push(cap);
        Ok(())
    }
    fn recycle_empty(&mut self, _: u64) -> Result<(), u32> {
        Ok(())
    }
}

fn clean_page() -> (ClientFrameRegistry, ClientFrameRecord) {
    let mut registry = ClientFrameRegistry::new();
    registry
        .insert_with_backing(7, PROCESS, 0x1000, MAP_CAP, 0, 0, FRAME, false, FRAME)
        .expect("a clean page may own its backing");
    let record = registry.get(7, 0x1000).unwrap();
    (registry, record)
}

fn released(registry: &mut ClientFrameRegistry, record: ClientFrameRecord) -> (Io, Vec<u64>) {
    let (mut io, mut frames) = (Io::default(), vec![]);
    let row = registry.begin_reclaim_exact(record, RELEASE).unwrap();
    let row = registry
        .cleanup_reclaim_exact(row, RELEASE, &mut io)
        .unwrap();
    registry
        .commit_reclaim_exact(row, RELEASE, |ready| {
            frames.push(ready.owned_backing_cap);
            Ok(())
        })
        .unwrap();
    (io, frames)
}

#[test]
fn releasing_a_clean_page_gives_its_frame_back_once() {
    let (mut registry, record) = clean_page();
    let (io, frames) = released(&mut registry, record);
    assert_eq!(io.deleted, [MAP_CAP], "the frame's own capability survives");
    assert_eq!(io.revoked, [FRAME], "nothing else may still map it");
    assert_eq!(frames, [FRAME]);
    assert!(registry.get(7, 0x1000).is_none());
}

#[test]
fn a_clean_page_is_neither_private_memory_nor_paged_out() {
    let (mut registry, record) = clean_page();
    assert!(!record.owns_frame);
    assert_eq!(
        registry.begin_reclaim_exact(record, ClientFrameReclaimIntent::Pageout { protection: 4 }),
        Err(ClientFrameReclaimError::InvalidState)
    );
}

#[test]
fn the_first_write_makes_the_same_frame_private() {
    let (mut registry, record) = clean_page();
    let private = registry.make_backing_private(record).unwrap();
    assert!(private.owns_frame);
    assert_eq!(
        (private.frame, private.owned_backing_cap),
        (MAP_CAP, FRAME),
        "no copy and no new frame"
    );
    assert_eq!(registry.get(7, 0x1000), Some(private));
    let (_, frames) = released(&mut registry, private);
    assert_eq!(frames, [FRAME]);
}

#[test]
fn only_an_exact_live_owner_of_its_backing_becomes_private() {
    let (mut registry, record) = clean_page();
    registry.touch(7, 0x1000);
    assert!(registry.make_backing_private(record).is_none(), "stale row");
    let record = registry.get(7, 0x1000).unwrap();
    let closing = registry.begin_reclaim_exact(record, RELEASE).unwrap();
    assert!(registry.make_backing_private(closing).is_none(), "closing");

    registry
        .insert(7, PROCESS, 0x2000, 21, 0, 0, 23, false)
        .unwrap();
    let borrowed = registry.get(7, 0x2000).unwrap();
    assert!(
        registry.make_backing_private(borrowed).is_none(),
        "a borrowed frame still needs a copy"
    );
}

#[test]
fn private_memory_always_names_its_backing() {
    let mut registry = ClientFrameRegistry::new();
    assert_eq!(
        registry.insert_with_backing(7, PROCESS, 0x1000, MAP_CAP, 0, 0, FRAME, true, 0),
        Err(crate::ClientFrameInsertError::InvalidRecord)
    );
    assert_eq!(
        registry.insert_with_backing(7, PROCESS, 0x1000, MAP_CAP, 0, 0, FRAME, false, 99),
        Err(crate::ClientFrameInsertError::InvalidRecord),
        "the backing must be one of the row's own capabilities"
    );
}
