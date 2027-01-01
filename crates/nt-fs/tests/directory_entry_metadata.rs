//! A directory listing reports what the open file reports: times, sizes and file id.

use nt_fs::*;

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

fn u64_at(record: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(record[offset..offset + 8].try_into().unwrap())
}

fn open(fs: &mut FileSystem, path: &str, disposition: u32, options: u32) -> u64 {
    let file = fs.zw_create_file(
        path,
        FILE_READ_DATA | FILE_WRITE_DATA,
        0,
        SHARE_ALL,
        disposition,
        options,
    );
    assert_eq!(file.status, STATUS_SUCCESS, "{path}");
    file.handle
}

#[test]
fn a_listing_reports_the_times_and_id_of_the_open_file() {
    let mut fs = FileSystem::new(MemFs::new());
    fs.set_current_time_100ns(133_000_000_000_000_000);
    assert!(fs.provision_directory(r"\??\C:\Users"));
    fs.set_current_time_100ns(134_000_000_000_000_000);
    let folder = open(&mut fs, r"\??\C:\Users\folder", FILE_CREATE, FILE_DIRECTORY_FILE);
    fs.set_current_time_100ns(134_000_000_010_000_000);
    let file = open(&mut fs, r"\??\C:\Users\file", FILE_CREATE, FILE_NON_DIRECTORY_FILE);
    fs.set_current_time_100ns(134_000_000_020_000_000);
    assert_eq!(fs.zw_write_file(file, None, b"text").0, STATUS_SUCCESS);
    let parent = open(&mut fs, r"\??\C:\Users", FILE_OPEN, FILE_DIRECTORY_FILE);

    for (name, handle) in [(".", parent), ("folder", folder), ("file", file)] {
        let metadata = fs.zw_query_metadata(handle).unwrap();
        assert_ne!(metadata.creation_time, 0);
        let pattern: Vec<u16> = name.encode_utf16().collect();
        for (class, id_offset) in [
            (FILE_DIRECTORY_INFORMATION, None),
            (FILE_FULL_DIRECTORY_INFORMATION, None),
            (FILE_BOTH_DIRECTORY_INFORMATION, None),
            (FILE_ID_FULL_DIRECTORY_INFORMATION, Some(72)),
            (FILE_ID_BOTH_DIRECTORY_INFORMATION, Some(96)),
        ] {
            let mut record = [0u8; 256];
            let result =
                fs.zw_query_directory_file(parent, class, true, Some(&pattern), true, &mut record);
            assert_eq!(result.status, STATUS_SUCCESS, "{name} class {class}");
            assert_eq!(
                [8, 16, 24, 32, 40, 48].map(|offset| u64_at(&record, offset)),
                [
                    metadata.creation_time,
                    metadata.last_access_time,
                    metadata.last_write_time,
                    metadata.change_time,
                    metadata.end_of_file,
                    metadata.allocation_size,
                ],
                "{name} class {class}"
            );
            if let Some(offset) = id_offset {
                assert_eq!(u64_at(&record, offset), metadata.file_id, "{name} class {class}");
            }
        }
    }
}
