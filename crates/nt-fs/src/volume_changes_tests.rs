use super::*;

const HIVE: &str = r"\??\C:\Users\User\NTUSER.DAT";
const LOG: &str = r"\??\C:\Users\User\NTUSER.DAT.LOG";
const OTHER: &str = r"\??\C:\Users\User\other.txt";
const WRITE: u32 = FILE_WRITE_DATA | SYNCHRONIZE | 0x0001_0000;

fn fixture() -> FileSystem {
    let mut fs = FileSystem::new(MemFs::new());
    for (path, bytes) in [(HIVE, b"hive".as_slice()), (LOG, b"one"), (OTHER, b"x")] {
        assert!(fs.provision_file(path, bytes));
    }
    fs
}

fn open(fs: &mut FileSystem, path: &str, options: u32) -> u64 {
    let opened = fs.zw_create_file(path, WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, 0, FILE_OPEN, options);
    assert_eq!(opened.status, STATUS_SUCCESS, "{path}");
    opened.handle
}

fn rename(fs: &mut FileSystem, path: &str, options: u32, name: &str, replace: bool) {
    let handle = open(fs, path, options);
    let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(fs.zw_rename_file(handle, FileRenameRoot::SourceParent, &name, replace), STATUS_SUCCESS);
    assert_eq!(fs.zw_close(handle), STATUS_SUCCESS);
}

fn delete(fs: &mut FileSystem, path: &str) {
    let handle = open(fs, path, FILE_NON_DIRECTORY_FILE);
    assert_eq!(fs.zw_set_information_file(handle, FILE_DISPOSITION_INFORMATION, &[1]), STATUS_SUCCESS);
    assert_eq!(fs.zw_close(handle), STATUS_SUCCESS);
}

/// Whether the log still is what it was at the mark, after `change`.
fn log_survives(change: impl FnOnce(&mut FileSystem)) -> bool {
    let mut fs = fixture();
    let mark = fs.change_mark();
    assert!(fs.path_unchanged_since(LOG, mark));
    change(&mut fs);
    fs.path_unchanged_since(LOG, mark)
}

#[test]
fn a_change_to_another_file_leaves_the_log_unchanged() {
    assert!(log_survives(|fs| { fs.append_file_by_path(OTHER, b"more"); }));
    assert!(log_survives(|fs| { assert!(fs.provision_file(r"\??\C:\Users\User\new.tmp", b"n")); }));
    assert!(log_survives(|fs| delete(fs, OTHER)));
    assert!(log_survives(|fs| rename(fs, OTHER, FILE_NON_DIRECTORY_FILE, "moved.txt", false)));
}

#[test]
fn a_change_to_the_log_itself_is_seen() {
    assert!(!log_survives(|fs| { fs.append_file_by_path(LOG, b"two"); }));
    assert!(!log_survives(|fs| delete(fs, LOG)));
    assert!(!log_survives(|fs| { delete(fs, LOG); assert!(fs.provision_file(LOG, b"one")); }));
    assert!(!log_survives(|fs| {
        let handle = open(fs, LOG, FILE_NON_DIRECTORY_FILE);
        assert_eq!(fs.replace_file_data_owned(handle, b"one".to_vec()), STATUS_SUCCESS);
    }));
    assert!(!log_survives(|fs|
        rename(fs, OTHER, FILE_NON_DIRECTORY_FILE, "NTUSER.DAT.LOG", true)));
    // Named back again, it still counts as changed.
    assert!(!log_survives(|fs| {
        rename(fs, LOG, FILE_NON_DIRECTORY_FILE, "away.LOG", false);
        rename(fs, r"\??\C:\Users\User\away.LOG", FILE_NON_DIRECTORY_FILE, "NTUSER.DAT.LOG", false);
    }));
}

/// The path names a file through its directories. A moved directory can bring an old file to a
/// path where the image holds another one, or none.
#[test]
fn a_moved_directory_changes_every_path() {
    assert!(!log_survives(|fs| {
        rename(fs, r"\??\C:\Users\User", FILE_DIRECTORY_FILE, "Old", false);
        rename(fs, r"\??\C:\Users\Old", FILE_DIRECTORY_FILE, "User", false);
    }));
}

#[test]
fn an_absent_file_is_unchanged_only_if_no_file_left_its_directory() {
    let absent = r"\??\C:\Users\User\UsrClass.dat";
    let mut fs = fixture();
    let mark = fs.change_mark();
    assert!(fs.path_unchanged_since(absent, mark));
    fs.append_file_by_path(OTHER, b"more");
    assert!(fs.path_unchanged_since(absent, mark));
    assert!(fs.provision_file(absent, b"new"));
    assert!(!fs.path_unchanged_since(absent, mark), "the image has no such file");
    delete(&mut fs, absent);
    assert!(!fs.path_unchanged_since(absent, mark), "it may have been there at the mark");
    assert!(fs.path_unchanged_since(absent, fs.change_mark()));
    // A directory that is gone took its files with it, also when another one takes its place.
    let gone = r"\??\C:\Users\Gone\NTUSER.DAT";
    assert!(fs.provision_file(gone, b"g"));
    let mark = fs.change_mark();
    delete(&mut fs, gone);
    assert!(!fs.path_unchanged_since(gone, mark));
    let directory = open(&mut fs, r"\??\C:\Users\Gone", FILE_DIRECTORY_FILE);
    assert_eq!(fs.zw_set_information_file(directory, FILE_DISPOSITION_INFORMATION, &[1]), STATUS_SUCCESS);
    assert_eq!(fs.zw_close(directory), STATUS_SUCCESS);
    assert!(!fs.path_unchanged_since(gone, mark));
    assert!(fs.provision_directory(r"\??\C:\Users\Gone"));
    assert!(!fs.path_unchanged_since(gone, mark));
}

/// What the evidence is for: a record written against the older image replays to the live log
/// although other files have changed since.
#[test]
fn a_record_replays_on_an_image_older_than_an_unrelated_change() {
    let mut fs = fixture();
    let image = fs.export_volume_snapshot().unwrap();
    let mark = fs.change_mark();
    fs.append_file_by_path(OTHER, b"later");
    assert!(fs.provision_file(r"\??\C:\Users\User\new.lnk", b"n"));
    assert!(fs.path_unchanged_since(LOG, mark) && fs.path_unchanged_since(HIVE, mark));
    let file_id = fs.existing_file_id(LOG).unwrap();
    let payload = HiveLogWalPayload { file_id, expected_log_len: 3, path: LOG, record: b"two" };
    assert_eq!(fs.replay_hive_log_wal_payload(payload), Ok(HiveLogWalReplay::Appended));
    assert!(!fs.path_unchanged_since(LOG, mark), "the image lacks the new record");
    let mut restored = FileSystem::from_volume_snapshot(&image).unwrap();
    assert_eq!(restored.replay_hive_log_wal_payload(payload), Ok(HiveLogWalReplay::Appended));
    assert_eq!(restored.file_bytes_owned(LOG).unwrap(), fs.file_bytes_owned(LOG).unwrap());
}
