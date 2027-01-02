use super::*;

/// The id of the installed entry each test file hides.
const INSTALLED: u64 = (7 << 32) | 96;
const OTHER: u64 = (7 << 32) | 32;

fn volume() -> FileSystem {
    let mut fs = FileSystem::new(MemFs::new());
    assert!(fs.provision_file(r"\??\C:\win.ini", b"copied up"));
    assert!(fs.provision_file(r"\??\C:\new.ini", b"new"));
    fs
}

fn open(fs: &mut FileSystem, name: &str, options: u32) -> u64 {
    let opened = fs.zw_create_file(name, DELETE | SYNCHRONIZE, 0, 7, FILE_OPEN,
        FILE_NON_DIRECTORY_FILE | options);
    assert_eq!(opened.status, STATUS_SUCCESS);
    opened.handle
}

fn wide(name: &str) -> Vec<u8> {
    name.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// The budget must name the exact size of what is saved, or the volume refuses to be written.
fn saved(fs: &FileSystem) -> FileSystem {
    let snapshot = fs.export_volume_snapshot().unwrap();
    assert_eq!(fs.snapshot_payload_encoded_len().unwrap(), snapshot.len());
    FileSystem::new(MemFs::from_snapshot(&snapshot).unwrap())
}

fn with_budget() -> FileSystem {
    let mut fs = volume();
    let size = fs.export_volume_snapshot().unwrap().len();
    fs.set_snapshot_payload_capacity(size + 64).unwrap();
    fs
}

#[test]
fn a_deleted_file_takes_the_installed_entry_it_hid_with_it() {
    let mut fs = with_budget();
    let file = open(&mut fs, r"\??\C:\win.ini", 0);
    assert_eq!(fs.note_installed_entry(file, INSTALLED), STATUS_SUCCESS);
    assert_eq!(fs.zw_set_information_file(file, FILE_DISPOSITION_INFORMATION, &[1]), STATUS_SUCCESS);
    // The name is still taken until the last handle is closed.
    assert!(!fs.installed_entry_removed(INSTALLED));
    assert_eq!(fs.zw_close(file), STATUS_SUCCESS);
    assert!(fs.installed_entry_removed(INSTALLED));
    assert!(!fs.installed_entry_removed(OTHER));
    let again = saved(&fs);
    assert!(again.installed_entry_removed(INSTALLED));
    assert!(!again.installed_entry_removed(OTHER));
}

#[test]
fn a_delete_that_was_taken_back_removes_nothing() {
    let mut fs = with_budget();
    let file = open(&mut fs, r"\??\C:\win.ini", 0);
    assert_eq!(fs.note_installed_entry(file, INSTALLED), STATUS_SUCCESS);
    for delete in [1, 0] {
        assert_eq!(fs.zw_set_information_file(file, FILE_DISPOSITION_INFORMATION, &[delete]),
            STATUS_SUCCESS);
    }
    assert_eq!(fs.zw_close(file), STATUS_SUCCESS);
    assert!(!fs.any_installed_entry_removed());
}

#[test]
fn delete_on_close_removes_it_also_when_another_file_named_it() {
    let mut fs = with_budget();
    let first = open(&mut fs, r"\??\C:\win.ini", 0);
    assert_eq!(fs.note_installed_entry(first, INSTALLED), STATUS_SUCCESS);
    assert_eq!(fs.zw_close(first), STATUS_SUCCESS);
    let second = open(&mut fs, r"\??\C:\win.ini", FILE_DELETE_ON_CLOSE);
    assert_eq!(fs.zw_close(second), STATUS_SUCCESS);
    assert!(saved(&fs).installed_entry_removed(INSTALLED));
}

#[test]
fn a_file_that_hides_nothing_leaves_no_trace() {
    let mut fs = with_budget();
    let file = open(&mut fs, r"\??\C:\new.ini", FILE_DELETE_ON_CLOSE);
    assert_eq!(fs.zw_close(file), STATUS_SUCCESS);
    assert!(!saved(&fs).any_installed_entry_removed());
}

#[test]
fn a_rename_removes_the_old_name_and_the_installed_target() {
    let mut fs = with_budget();
    let file = open(&mut fs, r"\??\C:\win.ini", 0);
    assert_eq!(fs.note_installed_entry(file, INSTALLED), STATUS_SUCCESS);
    assert_eq!(fs.zw_rename_file_over_installed(file, FileRenameRoot::VolumeRoot,
        &wide(r"\system.ini"), true, Some(OTHER)), STATUS_SUCCESS);
    assert!(fs.installed_entry_removed(INSTALLED) && fs.installed_entry_removed(OTHER));
    // The file hides nothing under its new name, so a second rename adds nothing.
    assert_eq!(fs.zw_rename_file(file, FileRenameRoot::VolumeRoot, &wide(r"\third.ini"), true),
        STATUS_SUCCESS);
    assert_eq!(fs.volume.removed_installed.ids(), [OTHER, INSTALLED]);
    let again = saved(&fs);
    assert_eq!(again.volume.removed_installed.ids(), [OTHER, INSTALLED]);
}

#[test]
fn a_replaced_writable_file_is_counted_once_with_the_installed_one_it_hid() {
    let mut fs = with_budget();
    let hidden = open(&mut fs, r"\??\C:\win.ini", 0);
    assert_eq!(fs.note_installed_entry(hidden, INSTALLED), STATUS_SUCCESS);
    assert_eq!(fs.zw_close(hidden), STATUS_SUCCESS);
    let file = open(&mut fs, r"\??\C:\new.ini", 0);
    assert_eq!(fs.zw_rename_file_over_installed(file, FileRenameRoot::VolumeRoot,
        &wide(r"\win.ini"), true, Some(INSTALLED)), STATUS_SUCCESS);
    assert_eq!(saved(&fs).volume.removed_installed.ids(), [INSTALLED]);
}

#[test]
fn a_refused_rename_and_a_change_of_case_remove_nothing() {
    let mut fs = with_budget();
    let file = open(&mut fs, r"\??\C:\win.ini", 0);
    assert_eq!(fs.note_installed_entry(file, INSTALLED), STATUS_SUCCESS);
    assert_eq!(fs.zw_rename_file(file, FileRenameRoot::VolumeRoot, &wide(r"\new.ini"), false),
        STATUS_OBJECT_NAME_COLLISION);
    assert_eq!(fs.zw_rename_file_over_installed(file, FileRenameRoot::VolumeRoot,
        &wide(r"\WIN.INI"), true, Some(INSTALLED)), STATUS_SUCCESS);
    assert!(!saved(&fs).any_installed_entry_removed());
    // The entry still hides the installed one.
    assert_eq!(fs.zw_set_information_file(file, FILE_DISPOSITION_INFORMATION, &[1]), STATUS_SUCCESS);
    assert_eq!(fs.zw_close(file), STATUS_SUCCESS);
    assert!(fs.installed_entry_removed(INSTALLED));
}

/// An installed directory with the two installed files `INSTALLED` and `OTHER`.
const DIRECTORY: InstalledDirectory = InstalledDirectory { id: (2 << 32) | 64, first_cluster: 7, children: 2 };

fn open_directory(fs: &mut FileSystem, options: u32) -> u64 {
    assert!(fs.provision_directory(r"\??\C:\Fonts"));
    let opened = fs.zw_create_file(r"\??\C:\Fonts", DELETE | SYNCHRONIZE, 0, 7, FILE_OPEN,
        FILE_DIRECTORY_FILE | options);
    assert_eq!(opened.status, STATUS_SUCCESS);
    assert_eq!(fs.note_installed_directory(opened.handle, DIRECTORY, None), STATUS_SUCCESS);
    opened.handle
}

fn delete_child(fs: &mut FileSystem, name: &str, installed: u64) {
    assert!(fs.provision_file(name, b"copy"));
    let file = open(fs, name, FILE_DELETE_ON_CLOSE);
    assert_eq!(fs.note_installed_entry(file, installed), STATUS_SUCCESS);
    assert_eq!(fs.zw_close(file), STATUS_SUCCESS);
}

#[test]
fn a_directory_is_empty_once_all_its_installed_children_are_removed() {
    let mut fs = volume();
    let directory = open_directory(&mut fs, 0);
    let delete = |fs: &mut FileSystem| {
        fs.zw_set_information_file(directory, FILE_DISPOSITION_INFORMATION, &[1])
    };
    assert_eq!(delete(&mut fs), STATUS_DIRECTORY_NOT_EMPTY);
    delete_child(&mut fs, r"\??\C:\Fonts\a.ttf", INSTALLED);
    assert_eq!(delete(&mut fs), STATUS_DIRECTORY_NOT_EMPTY);
    delete_child(&mut fs, r"\??\C:\Fonts\b.ttf", OTHER);
    // A file that only the writable layer has counts too.
    assert!(fs.provision_file(r"\??\C:\Fonts\new.ttf", b"new"));
    assert_eq!(delete(&mut fs), STATUS_DIRECTORY_NOT_EMPTY);
    let file = open(&mut fs, r"\??\C:\Fonts\new.ttf", FILE_DELETE_ON_CLOSE);
    assert_eq!(fs.zw_close(file), STATUS_SUCCESS);
    assert_eq!(delete(&mut fs), STATUS_SUCCESS);
    assert_eq!(fs.zw_close(directory), STATUS_SUCCESS);
    assert!(fs.query_metadata(r"\??\C:\Fonts").is_none());
    assert_eq!(fs.volume.removed_installed.ids(), [DIRECTORY.id, OTHER, INSTALLED]);
}

#[test]
fn delete_on_close_keeps_a_directory_with_installed_children() {
    let mut fs = volume();
    let directory = open_directory(&mut fs, FILE_DELETE_ON_CLOSE);
    delete_child(&mut fs, r"\??\C:\Fonts\a.ttf", INSTALLED);
    assert_eq!(fs.zw_close(directory), STATUS_SUCCESS);
    assert!(fs.query_metadata(r"\??\C:\Fonts").is_some());
    assert!(!fs.installed_entry_removed(DIRECTORY.id));

    let directory = open_directory(&mut fs, FILE_DELETE_ON_CLOSE);
    delete_child(&mut fs, r"\??\C:\Fonts\b.ttf", OTHER);
    assert_eq!(fs.zw_close(directory), STATUS_SUCCESS);
    assert!(fs.query_metadata(r"\??\C:\Fonts").is_none());
    assert!(fs.installed_entry_removed(DIRECTORY.id));
}

#[test]
fn a_directory_made_for_the_open_looks_like_the_installed_one() {
    let mut fs = volume();
    let directory = open_directory(&mut fs, 0);
    let installed = FileMetadata {
        creation_time: 11, last_access_time: 12, last_write_time: 13, change_time: 14,
        attributes: FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_HIDDEN,
        ..fs.query_metadata(r"\??\C:\Fonts").unwrap()
    };
    assert_eq!(fs.note_installed_directory(directory, DIRECTORY, Some(&installed)), STATUS_SUCCESS);
    assert_eq!(fs.query_metadata(r"\??\C:\Fonts"), Some(installed));
}

#[test]
fn only_removals_from_the_directory_itself_are_counted() {
    let mut removed = RemovedInstalled::default();
    removed.reserve(5).unwrap();
    for id in [(6 << 32) | 0xffff_ffe0, 7 << 32, (7 << 32) | 0xffff_ffe0, 8 << 32, 1 << 32] {
        removed.insert(id);
    }
    assert_eq!([6, 7, 8, 9].map(|cluster| removed.count_in(cluster)), [1, 2, 1, 0]);
    assert_eq!(removed.count_in(u32::MAX), 0);
}

#[test]
fn both_writers_and_both_readers_agree() {
    let mut volume = MemFs::new();
    for id in [INSTALLED, OTHER] {
        volume.removed_installed.reserve(1).unwrap();
        volume.removed_installed.insert(id);
        volume.removed_installed.insert(id);
    }
    let snapshot = volume.to_snapshot().unwrap();
    struct Sink(Vec<u8>);
    impl SnapshotPayloadSink for Sink {
        fn write_all(&mut self, bytes: &[u8]) -> Result<(), SnapshotBlockStoreError> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }
    let mut sink = Sink(Vec::new());
    assert_eq!(volume.write_snapshot_payload_to_sink(&mut sink).unwrap(), 1);
    assert_eq!(sink.0, snapshot[MEMFS_SNAPSHOT_HEADER_LEN..]);
    assert_eq!(MemFs::from_snapshot(&snapshot).unwrap().removed_installed.ids(), [OTHER, INSTALLED]);
    struct Source<'a>(&'a [u8]);
    impl SnapshotPayloadReader for Source<'_> {
        fn read_exact(&mut self, out: &mut [u8]) -> Result<(), SnapshotBlockStoreError> {
            let (now, later) = self.0.split_at(out.len());
            out.copy_from_slice(now);
            self.0 = later;
            Ok(())
        }
        fn remaining(&self) -> usize { self.0.len() }
    }
    let streamed = MemFs::from_snapshot_reader(&mut Source(&snapshot)).unwrap();
    assert_eq!(streamed.removed_installed.ids(), [OTHER, INSTALLED]);
}

#[test]
fn a_saved_list_out_of_order_is_refused() {
    let mut removed = RemovedInstalled::default();
    removed.restore(OTHER).unwrap();
    assert_eq!(removed.restore(OTHER), Err(MemFsSnapshotError::InvalidRecord));
    removed.restore(INSTALLED).unwrap();
}

#[test]
fn removed_parent_precedes_a_missing_leaf_until_the_directory_is_recreated() {
    let mut fs = volume();
    assert_eq!(fs.check_installed_parent(DIRECTORY.id, br"fonts\a.ttf"), Ok(()));
    let directory = open_directory(&mut fs, FILE_DELETE_ON_CLOSE);
    delete_child(&mut fs, r"\??\C:\Fonts\a.ttf", INSTALLED);
    delete_child(&mut fs, r"\??\C:\Fonts\b.ttf", OTHER);
    assert_eq!(fs.zw_close(directory), STATUS_SUCCESS);
    let mut restored = saved(&fs);
    for volume in [&mut fs, &mut restored] {
        assert_eq!(volume.check_installed_parent(DIRECTORY.id, br"fonts\a.ttf"),
            Err(STATUS_OBJECT_PATH_NOT_FOUND));
        assert!(volume.provision_directory(r"\??\C:\Fonts"));
        assert_eq!(volume.check_installed_parent(DIRECTORY.id, br"fonts\a.ttf"), Ok(()));
        assert!(volume.installed_entry_removed(INSTALLED));
    }
}
