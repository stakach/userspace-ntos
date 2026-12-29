use super::*;
use crate::image_section::{ImageAcquire, ImageAreaId, ImageSectionPurge, ImageSectionTable};
use crate::{
    GenericSectionBacking, GenericSectionTable, SectionIdentity, SectionMountIds,
    SectionRetirementIo,
};

fn shared() -> &'static FileSectionUse {
    alloc::boxed::Box::leak(alloc::boxed::Box::new(FileSectionUse::new()))
}

fn files() -> (SectionFileIdentity, SectionFileIdentity) {
    let mount = SectionMountIds::new().allocate().unwrap();
    (SectionFileIdentity { mount, file_id: 7 }, SectionFileIdentity { mount, file_id: 8 })
}

struct Retire;
impl SectionRetirementIo for Retire {
    fn release_frame(&mut self, _: u64) -> Result<(), u32> {
        Ok(())
    }
    fn release_backing(&mut self, _: SectionIdentity, _: GenericSectionBacking) -> Result<(), u32> {
        Ok(())
    }
}

struct Purge;
impl ImageSectionPurge for Purge {
    fn purge_image(&mut self, _: ImageAreaId, _: SectionFileIdentity) -> Result<(), u32> {
        Ok(())
    }
}

#[test]
fn a_file_without_sections_may_change_freely() {
    let (file, _) = files();
    let uses = FileSectionUse::new();
    assert!(uses.can_be_truncated(file, 0));
    assert!(uses.flush_image(file, FlushFor::Delete));
    assert!(!uses.image_outdated(file));
}

#[test]
fn a_mapped_data_file_keeps_its_mapped_size() {
    let (file, other) = files();
    let uses = shared();
    let mut table = GenericSectionTable::new();
    table.tell_file_systems(uses);
    let backing = GenericSectionBacking::disk(3, 0x1800, file);
    let index = table.create(1, 0x40, 0x1800, 4, 0x0800_0000, backing).unwrap();
    assert!(!uses.can_be_truncated(file, 0));
    assert!(!uses.can_be_truncated(file, 0x17ff));
    assert!(uses.can_be_truncated(file, 0x1800));
    assert!(uses.can_be_truncated(other, 0));
    assert!(uses.flush_image(file, FlushFor::Write), "a data mapping lets others write");
    assert!(!uses.flush_image(file, FlushFor::Delete));

    // A larger sibling raises the floor until the last one is gone.
    let backing = GenericSectionBacking::disk(3, 0x3000, file);
    let sibling = table.create(1, 0x44, 0x3000, 4, 0x0800_0000, backing).unwrap();
    assert!(!uses.can_be_truncated(file, 0x1800));
    assert!(table.release_handle(sibling));
    assert_eq!(table.drain_retired(&mut Retire), Ok(()));
    assert!(!uses.can_be_truncated(file, 0x1800));
    assert!(table.release_handle(index));
    assert_eq!(table.drain_retired(&mut Retire), Ok(()));
    assert!(uses.can_be_truncated(file, 0));
    assert!(uses.flush_image(file, FlushFor::Delete));
}

#[test]
fn an_extended_section_raises_the_size_its_file_must_keep() {
    let (file, _) = files();
    let uses = shared();
    let mut table = GenericSectionTable::new();
    table.tell_file_systems(uses);
    let backing = GenericSectionBacking::disk(3, 0x1000, file);
    let index = table.create(1, 0x40, 0x1000, 4, 0x0800_0000, backing).unwrap();
    let section = table.section_identity(index).unwrap();
    assert_eq!(table.commit_section_extension(section, 0x3000, 0x3000), Ok(0x3000));
    assert!(!uses.can_be_truncated(file, 0x2000));
    assert!(uses.can_be_truncated(file, 0x3000));
}

#[test]
fn an_image_in_use_stops_changes_and_a_kept_one_is_outdated() {
    let (file, _) = files();
    let uses = shared();
    let mut table = ImageSectionTable::new();
    table.tell_file_systems(uses);
    let ImageAcquire::Create(creation) = table.acquire(file).unwrap() else { panic!() };
    assert!(!uses.flush_image(file, FlushFor::Write), "its header is being read");
    let section = table.publish(creation).unwrap();
    let view = table.reference_view(section).unwrap();
    table.close_section(section).unwrap();
    assert!(!uses.flush_image(file, FlushFor::Write));
    assert!(!uses.flush_image(file, FlushFor::Delete));
    assert!(!uses.can_be_truncated(file, u64::MAX));
    table.release_view(view).unwrap();
    assert!(!uses.image_outdated(file));
    assert!(uses.flush_image(file, FlushFor::Write));
    assert!(uses.image_outdated(file));

    table.flush_for_write(file, &mut Purge).unwrap();
    assert!(!uses.image_outdated(file));
    assert!(matches!(table.acquire(file), Ok(ImageAcquire::Create(_))));
}
