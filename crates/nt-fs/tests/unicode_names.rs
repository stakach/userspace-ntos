//! File names outside ASCII, and the spelling of new names (#1576).

use nt_fs::*;

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn bytes(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn relative(path: &str) -> Vec<u8> {
    let mut out = [0u8; 256];
    let length =
        nt_path_to_volume_relative_into(&units(path), b"windows", &mut out).expect("a C: path");
    out[..length].to_vec()
}

/// What an open, or a create with the caller's own spelling, does for a program.
fn create(fs: &mut FileSystem, path: &str, disposition: u32, options: u32) -> CreateResult {
    let name = units(path);
    fs.zw_create_file_relative(
        CreateName::spelled(&relative(path), &name),
        FILE_READ_DATA | FILE_WRITE_DATA | DELETE,
        0,
        SHARE_ALL,
        disposition,
        options,
    )
}

fn names(fs: &mut FileSystem, directory: &str, pattern: &str) -> Vec<String> {
    let directory = create(fs, directory, FILE_OPEN, FILE_DIRECTORY_FILE);
    assert_eq!(directory.status, STATUS_SUCCESS);
    let mut found = Vec::new();
    loop {
        let mut output = [0u8; 512];
        let result = fs.zw_query_directory_file(
            directory.handle,
            FILE_NAMES_INFORMATION,
            true,
            Some(&units(pattern)),
            false,
            &mut output,
        );
        if result.status != STATUS_SUCCESS {
            break;
        }
        let length = u32::from_le_bytes(output[8..12].try_into().unwrap()) as usize;
        let name: Vec<u16> = output[12..12 + length]
            .chunks_exact(2)
            .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
            .collect();
        found.push(String::from_utf16(&name).unwrap());
    }
    assert_eq!(fs.zw_close(directory.handle), STATUS_SUCCESS);
    found.retain(|name| name != "." && name != "..");
    found
}

fn volume() -> FileSystem {
    let mut fs = FileSystem::new(MemFs::new());
    assert!(fs.provision_directory(r"\??\C:\Temp"));
    fs
}

#[test]
fn a_volume_path_is_utf8_with_every_letter_folded() {
    assert_eq!(relative(r"\??\C:\TEMP\ÄRGER.TXT"), r"temp\ärger.txt".as_bytes());
    assert_eq!(relative(r"\??\C:\Ж日本語\😀"), r"ж日本語\😀".as_bytes());
    let mut out = [0u8; 64];
    let length = nt_file_relative_path_into(&units(r"Ωμέγα\.\ŁÓDŹ"), &mut out).unwrap();
    assert_eq!(&out[..length], r"ωμέγα\łódź".as_bytes());
    // The Windows directory has two spellings, neither of which is a prefix of another name.
    assert_eq!(relative(r"\??\C:\Windowsö"), "windowsö".as_bytes());
}

#[test]
fn a_name_that_is_not_utf16_is_no_path() {
    let mut out = [0u8; 64];
    for bad in [&[0xd800u16][..], &[0xdc00], &[0x61, 0xd800, 0x61], &[0xdc00, 0xd800]] {
        assert_eq!(nt_file_relative_path_into(bad, &mut out), None);
    }
    // A letter that does not fit is refused, not cut.
    assert_eq!(nt_file_relative_path_into(&units("aж"), &mut out[..2]), None);
}

#[test]
fn a_new_file_keeps_its_spelling_and_opens_in_any_case() {
    let mut fs = volume();
    for (made, opened) in [
        ("MyFile.TXT", "myfile.txt"),
        ("Ärger.TXT", "ÄRGER.txt"),
        ("Журнал", "жУРНАЛ"),
        ("日本語.txt", "日本語.TXT"),
        ("😀.txt", "😀.TXT"),
    ] {
        let file = create(
            &mut fs,
            &format!(r"\??\C:\temp\{made}"),
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE,
        );
        assert_eq!(file.status, STATUS_SUCCESS, "{made}");
        assert_eq!(fs.zw_query_opened_name(file.handle).unwrap(), format!(r"\Temp\{made}"));
        let again = create(&mut fs, &format!(r"\??\C:\TEMP\{opened}"), FILE_OPEN, 0);
        assert_eq!(again.status, STATUS_SUCCESS, "{opened}");
        let collision = create(&mut fs, &format!(r"\??\C:\TEMP\{opened}"), FILE_CREATE, 0);
        assert_eq!(collision.status, STATUS_OBJECT_NAME_COLLISION, "{opened}");
        assert_eq!(names(&mut fs, r"\??\C:\Temp", opened), [made]);
    }
    assert_eq!(names(&mut fs, r"\??\C:\Temp", "Ä*"), ["Ärger.TXT"]);
    assert_eq!(names(&mut fs, r"\??\C:\Temp", "ж?????"), ["Журнал"]);
    assert_eq!(
        names(&mut fs, r"\??\C:\Temp", "*.txt"),
        ["MyFile.TXT", "Ärger.TXT", "日本語.txt", "😀.txt"]
    );
}

#[test]
fn only_the_last_component_of_a_name_is_a_new_name() {
    let mut fs = volume();
    let directory = create(&mut fs, r"\??\C:\TEMP\Büro\.\", FILE_CREATE, FILE_DIRECTORY_FILE);
    assert_eq!(directory.status, STATUS_SUCCESS);
    assert_eq!(fs.zw_query_opened_name(directory.handle).unwrap(), r"\Temp\Büro");
    let name = units("Täglich.LOG");
    let mut child = [0u8; 64];
    let length = nt_file_relative_path_into(&name, &mut child).unwrap();
    let file = fs.zw_create_file_relative_to_directory(
        directory.handle,
        CreateName::spelled(&child[..length], &name),
        FILE_WRITE_DATA,
        0,
        SHARE_ALL,
        FILE_CREATE,
        FILE_NON_DIRECTORY_FILE,
    );
    assert_eq!(file.status, STATUS_SUCCESS);
    assert_eq!(fs.zw_query_opened_name(file.handle).unwrap(), r"\Temp\Büro\Täglich.LOG");
}

#[test]
fn a_spelling_of_another_name_is_not_used() {
    let mut fs = volume();
    // `C:\Windows` can have another name on the volume.
    let file = fs.zw_create_file_relative(
        CreateName::spelled(b"temp\\reactos", &units(r"\??\C:\Windows")),
        FILE_WRITE_DATA,
        0,
        SHARE_ALL,
        FILE_CREATE,
        FILE_NON_DIRECTORY_FILE,
    );
    assert_eq!(file.status, STATUS_SUCCESS);
    assert_eq!(fs.zw_query_opened_name(file.handle).unwrap(), r"\Temp\reactos");
}

#[test]
fn a_rename_target_keeps_the_spelling_of_its_last_component() {
    let name = units(r"\??\C:\TEMP\Ärger.TXT");
    let path = relative(r"\??\C:\TEMP\Ärger.TXT");
    let target = CreateName::spelled(&path, &name);
    let mut output = [0u8; 64];
    let length = target.encode_utf16le(&mut output).unwrap();
    assert_eq!(&output[..length], bytes(r"temp\Ärger.TXT"));
    assert_eq!(target.encode_utf16le(&mut output[..length - 1]), None);
    let length = CreateName::from(b"temp").encode_utf16le(&mut output).unwrap();
    assert_eq!(&output[..length], bytes("temp"));
}

#[test]
fn rename_link_and_delete_take_names_outside_ascii() {
    let mut fs = volume();
    let file = create(&mut fs, r"\??\C:\Temp\Ärger", FILE_CREATE, FILE_NON_DIRECTORY_FILE);
    assert_eq!(file.status, STATUS_SUCCESS);
    let root = FileRenameRoot::SourceParent;
    assert_eq!(fs.zw_link_file(file.handle, root, &bytes("Ω"), false), STATUS_SUCCESS);
    let other = create(&mut fs, r"\??\C:\Temp\other", FILE_CREATE, FILE_NON_DIRECTORY_FILE);
    assert_eq!(
        fs.zw_link_file(other.handle, root, &bytes("ω"), false),
        STATUS_OBJECT_NAME_COLLISION
    );
    assert_eq!(
        fs.zw_rename_file(other.handle, root, &bytes("ω"), false),
        STATUS_OBJECT_NAME_COLLISION
    );
    // A change of case only is a rename of the file to itself.
    assert_eq!(fs.zw_rename_file(file.handle, root, &bytes("ÄRGER"), false), STATUS_SUCCESS);
    assert_eq!(names(&mut fs, r"\??\C:\Temp", "*"), ["ÄRGER", "Ω", "other"]);
    assert_eq!(
        fs.zw_set_information_file(file.handle, FILE_DISPOSITION_INFORMATION, &[1]),
        STATUS_SUCCESS
    );
    assert_eq!(fs.zw_close(file.handle), STATUS_SUCCESS);
    assert_eq!(names(&mut fs, r"\??\C:\Temp", "*"), ["Ω", "other"]);
    assert!(fs.try_query_metadata_relative("temp\\ärger".as_bytes()).unwrap().is_none());
    assert!(fs.try_query_metadata_relative("temp\\ω".as_bytes()).unwrap().is_some());
    // A caller that did not fold the path has a defect of its own.
    for unfolded in ["temp\\Ω".as_bytes(), b"Temp", b"temp\\\xff"] {
        assert_eq!(fs.try_query_metadata_relative(unfolded), Err(STATUS_OBJECT_NAME_INVALID));
    }
}

#[test]
fn a_watch_sees_changes_below_a_directory_opened_in_another_case() {
    let mut table = DirectoryNotifyTable::new();
    // These two letters have different lengths in UTF-8.
    table
        .register(1, r"\Ɫ", FILE_NOTIFY_CHANGE_FILE_NAME, false, 256, 10)
        .unwrap();
    for (full_path, expected) in [(r"\ɫx\a", 0), (r"\ж\a", 0), (r"\ɫ\Ä", 1)] {
        assert_eq!(
            table.report_change(DirectoryChange {
                full_path,
                filter: FILE_NOTIFY_CHANGE_FILE_NAME,
                action: FILE_ACTION_ADDED,
            }),
            expected,
            "{full_path}"
        );
    }
    let completion = table.pop_completion().unwrap();
    assert_eq!(completion.bytes[8..], [2, 0, 0, 0, 0xc4, 0][..completion.bytes.len() - 8]);
}

#[test]
fn a_snapshot_keeps_the_names_and_finds_them_in_any_case() {
    let mut fs = volume();
    let file = create(&mut fs, r"\??\C:\Temp\Ärger.TXT", FILE_CREATE, FILE_NON_DIRECTORY_FILE);
    assert_eq!(file.status, STATUS_SUCCESS);
    let image = fs.export_volume_snapshot().unwrap();
    let mut fs = FileSystem::new(MemFs::from_snapshot(&image).unwrap());
    assert_eq!(names(&mut fs, r"\??\C:\Temp", "äRGER*"), ["Ärger.TXT"]);
}

#[test]
fn a_copied_directory_entry_keeps_the_installed_spelling() {
    let entry = |name: &str, file_id| {
        let mut entry = DirectoryEntry { file_id, ..DirectoryEntry::default() };
        assert!(entry.set_name(&units(name)));
        entry
    };
    let merged = merge_layered_directory_entries(
        &[entry("Program Files", 1), entry("Übung", 2), entry("Readme.TXT", 3)],
        &[entry("program files", 11), entry("übung", 12), entry("README.txt", 13)],
    )
    .unwrap();
    let merged: Vec<_> = merged
        .iter()
        .map(|entry| (String::from_utf16(entry.name()).unwrap(), entry.file_id))
        .collect();
    // The writable layer made the first two from a folded path. Somebody renamed the third.
    assert_eq!(
        merged,
        [
            ("Program Files".to_string(), 11),
            ("Übung".to_string(), 12),
            ("README.txt".to_string(), 13),
        ]
    );
}

#[test]
fn long_names_outside_ascii_are_found_on_a_fat_volume() {
    fn directory(name: &str) -> [u8; 512] {
        let mut sector = [0u8; 512];
        let short = b"RGER~1  TXT";
        let checksum = short
            .iter()
            .fold(0u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte));
        let long: Vec<u16> = units(name).into_iter().chain([0]).collect();
        assert!(long.len() <= 13);
        sector[0] = 0x41;
        sector[11] = 0x0f;
        sector[13] = checksum;
        let places = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for (index, at) in places.into_iter().enumerate() {
            let unit = long.get(index).copied().unwrap_or(0xffff);
            sector[at..at + 2].copy_from_slice(&unit.to_le_bytes());
        }
        sector[32..43].copy_from_slice(short);
        sector[43] = 0x20;
        sector[58] = 4;
        sector
    }
    let geometry = FatPathGeometry {
        fat_start_sector: 1,
        data_start_sector: 100,
        total_sectors: 200,
        sectors_per_cluster: 1,
    };
    for (stored, wanted, expected) in [
        ("Ärger.txt", "ärger.txt", FatPathProgress::Found),
        ("日本語😀.txt", "日本語😀.txt", FatPathProgress::Found),
        ("Ärger.txt", "arger.txt", FatPathProgress::NotFound),
        ("Ärger.txt", "ärger.tx", FatPathProgress::NotFound),
        ("Ärger.txt", "rger~1.txt", FatPathProgress::Found),
    ] {
        let mut lookup = FatPathLookup::new(geometry, 2, wanted.as_bytes()).unwrap();
        let request = lookup.request().unwrap();
        assert_eq!(lookup.feed(request, &directory(stored)), Ok(expected), "{wanted}");
    }
    assert!(FatPathLookup::new(geometry, 2, b"\xff").is_err());
}
