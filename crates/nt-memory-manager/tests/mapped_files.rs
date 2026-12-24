//! `NtAreMappedFilesTheSame`, as Wine's kernel32 virtual test records it from Windows.

use nt_memory_manager::mapped_files::{compare_mapped_files, AddressUse, MappedFileView};
use nt_memory_manager::{SectionFileIdentity, SectionMountIds};

const INVALID_ADDRESS: Result<(), u32> = Err(0xC000_0141);
const CONFLICTING: Result<(), u32> = Err(0xC000_0018);
const NOT_SAME: Result<(), u32> = Err(0xC000_00D4);

fn view(base: u64, image: bool, file_id: u64) -> Option<AddressUse> {
    let mount = SectionMountIds::new().allocate().unwrap();
    let file = Some(SectionFileIdentity { mount, file_id });
    Some(AddressUse::File(MappedFileView { base, image, file }))
}

#[test]
fn both_addresses_must_be_in_a_file_view() {
    let file = view(0x10000, false, 1);
    assert_eq!(compare_mapped_files(None, None), INVALID_ADDRESS);
    assert_eq!(compare_mapped_files(file, None), INVALID_ADDRESS);
    assert_eq!(compare_mapped_files(None, Some(AddressUse::NoFile)), INVALID_ADDRESS);
    assert_eq!(compare_mapped_files(file, Some(AddressUse::NoFile)), CONFLICTING);
}

#[test]
fn two_data_views_of_one_file_are_not_the_same() {
    assert_eq!(compare_mapped_files(view(0x10000, false, 1), view(0x20000, false, 1)), NOT_SAME);
    assert_eq!(compare_mapped_files(view(0x10000, false, 1), view(0x10000, false, 1)), Ok(()));
}

#[test]
fn an_image_view_matches_every_view_of_its_file() {
    let image = view(0x10000, true, 1);
    assert_eq!(compare_mapped_files(image, view(0x20000, true, 1)), Ok(()));
    assert_eq!(compare_mapped_files(image, view(0x20000, false, 1)), Ok(()));
    assert_eq!(compare_mapped_files(view(0x20000, false, 1), image), NOT_SAME);
    assert_eq!(compare_mapped_files(image, view(0x20000, true, 2)), NOT_SAME);
}

#[test]
fn files_without_an_identity_never_match() {
    let unnamed = |base| Some(AddressUse::File(MappedFileView { base, image: true, file: None }));
    assert_eq!(compare_mapped_files(unnamed(0x10000), unnamed(0x20000)), NOT_SAME);
    assert_eq!(compare_mapped_files(unnamed(0x10000), unnamed(0x10000)), Ok(()));
}
