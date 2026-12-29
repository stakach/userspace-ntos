use super::*;
use core::cell::Cell;

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
const NAME: &[u8] = b"\\mapped.bin";

/// One file with a mapped size and an image that is or is not in use.
#[derive(Default)]
struct Mapped {
    file_id: Cell<u64>,
    extent: Cell<Option<u64>>,
    image: Cell<bool>,
}

impl FileSectionChecks for Mapped {
    fn can_be_truncated(&self, file_id: u64, size: u64) -> bool {
        self.image_free_for_write(file_id)
            && (file_id != self.file_id.get() || self.extent.get().is_none_or(|extent| size >= extent))
    }
    fn image_free_for_write(&self, file_id: u64) -> bool {
        file_id != self.file_id.get() || !self.image.get()
    }
    fn free_for_delete(&self, file_id: u64) -> bool {
        self.image_free_for_write(file_id)
            && (file_id != self.file_id.get() || self.extent.get().is_none())
    }
}

fn open(fs: &mut FileSystem, name: &[u8], access: u32, disposition: u32, options: u32) -> CreateResult {
    fs.zw_create_file_relative(name, access, 0, SHARE_ALL, disposition, options)
}

fn fixture() -> (FileSystem, &'static Mapped, u64) {
    let mapped: &'static Mapped = alloc::boxed::Box::leak(Default::default());
    let mut fs = FileSystem::new(MemFs::new());
    fs.set_section_checks(mapped);
    let created = open(&mut fs, NAME, FILE_READ_DATA | FILE_WRITE_DATA | DELETE, FILE_CREATE, 0);
    assert_eq!(created.status, STATUS_SUCCESS);
    assert_eq!(set_size(&mut fs, created.handle, FILE_END_OF_FILE_INFORMATION, 0x3000), STATUS_SUCCESS);
    mapped.file_id.set(fs.query_file_object_information(created.handle).unwrap().metadata.file_id);
    (fs, mapped, created.handle)
}

fn set_size(fs: &mut FileSystem, handle: u64, class: u32, size: u64) -> u32 {
    fs.zw_set_information_file(handle, class, &size.to_le_bytes())
}

#[test]
fn a_mapped_file_is_not_cut_below_its_mapped_size() {
    let (mut fs, mapped, handle) = fixture();
    mapped.extent.set(Some(0x2000));
    for class in [FILE_END_OF_FILE_INFORMATION, FILE_ALLOCATION_INFORMATION] {
        assert_eq!(set_size(&mut fs, handle, class, 0x1000), STATUS_USER_MAPPED_FILE);
    }
    assert_eq!(set_size(&mut fs, handle, FILE_END_OF_FILE_INFORMATION, 0x4000), STATUS_SUCCESS);
    assert_eq!(set_size(&mut fs, handle, FILE_END_OF_FILE_INFORMATION, 0x2000), STATUS_SUCCESS);
    for disposition in [FILE_OVERWRITE, FILE_OVERWRITE_IF, FILE_SUPERSEDE] {
        assert_eq!(open(&mut fs, NAME, FILE_READ_DATA, disposition, 0).status, STATUS_USER_MAPPED_FILE);
    }
    assert_eq!(fs.query_file_object_information(handle).unwrap().metadata.end_of_file, 0x2000);
    mapped.extent.set(None);
    assert_eq!(set_size(&mut fs, handle, FILE_END_OF_FILE_INFORMATION, 0), STATUS_SUCCESS);
    assert_eq!(open(&mut fs, NAME, FILE_READ_DATA, FILE_SUPERSEDE, 0).status, STATUS_SUCCESS);
}

#[test]
fn a_running_image_is_neither_written_nor_deleted() {
    let (mut fs, mapped, handle) = fixture();
    mapped.image.set(true);
    let status = |fs: &mut FileSystem, access, options| open(fs, NAME, access, FILE_OPEN, options).status;
    assert_eq!(status(&mut fs, FILE_WRITE_DATA, 0), STATUS_SHARING_VIOLATION);
    assert_eq!(status(&mut fs, DELETE, FILE_DELETE_ON_CLOSE), STATUS_CANNOT_DELETE);
    assert_eq!(status(&mut fs, FILE_READ_DATA | DELETE, 0), STATUS_SUCCESS);
    assert_eq!(status(&mut fs, 0x0200_0000, 0), STATUS_SUCCESS, "MAXIMUM_ALLOWED asks for no write");
    assert_eq!(fs.zw_set_information_file(handle, FILE_DISPOSITION_INFORMATION, &[1]), STATUS_CANNOT_DELETE);
    assert_eq!(fs.zw_set_information_file(handle, FILE_DISPOSITION_INFORMATION, &[0]), STATUS_SUCCESS);
    mapped.image.set(false);
    assert_eq!(fs.zw_set_information_file(handle, FILE_DISPOSITION_INFORMATION, &[1]), STATUS_SUCCESS);
}

#[test]
fn a_mapped_file_is_neither_deleted_nor_replaced() {
    let (mut fs, mapped, handle) = fixture();
    mapped.extent.set(Some(0x1000));
    assert_eq!(fs.zw_set_information_file(handle, FILE_DISPOSITION_INFORMATION, &[1]), STATUS_CANNOT_DELETE);
    assert_eq!(open(&mut fs, NAME, FILE_WRITE_DATA, FILE_OPEN, 0).status, STATUS_SUCCESS);
    let other = open(&mut fs, b"\\other.bin", FILE_WRITE_DATA | DELETE, FILE_CREATE, 0).handle;
    // Closing every handle leaves only the mapping to protect the target.
    for index in 0..fs.handles.len() as u64 {
        if index != other {
            while fs.obj(index).is_some_and(|object| object.handle_references != 0) {
                fs.zw_close(index);
            }
        }
    }
    let rename = |fs: &mut FileSystem| {
        let target: Vec<u8> = "\\mapped.bin".encode_utf16().flat_map(u16::to_le_bytes).collect();
        fs.zw_rename_file(other, FileRenameRoot::VolumeRoot, &target, true)
    };
    assert_eq!(rename(&mut fs), STATUS_ACCESS_DENIED);
    mapped.extent.set(None);
    assert_eq!(rename(&mut fs), STATUS_SUCCESS);
}
