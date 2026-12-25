//! A file opened through the boot reader stays readable after the native driver takes the disk.

const HANDOFF: &str =
    include_str!("../../../components/ntos-executive/src/boot_storage_dma_handoff.rs");
const LOADER: &str = include_str!("../../../components/ntos-executive/src/fs_loader.rs");

fn body<'a>(source: &'a str, start: &str) -> &'a str {
    let from = source.find(start).unwrap_or_else(|| panic!("missing `{start}`"));
    let length = source[from..].find("\n}\n").unwrap();
    &source[from..from + length]
}

fn position(body: &str, needle: &str) -> usize {
    body.find(needle).unwrap_or_else(|| panic!("missing `{needle}`"))
}

#[test]
fn open_boot_files_are_kept_before_the_boot_reader_loses_the_disk() {
    let start = body(HANDOFF, "pub(crate) fn begin_native_start_after_preload(");
    let admitted = position(start, "return Ok(NativeStartAdmission::WaitingForRelation)");
    let kept = position(start, "crate::fs_loader::retain_open_boot_files()");
    let drained = position(start, ".begin_drain(");
    assert!(admitted < kept && kept < drained);
}

#[test]
fn a_kept_file_is_read_without_the_disk() {
    let read = body(LOADER, "pub(crate) unsafe fn fat_read_file_range(");
    let kept = position(read, "RETAINED_BOOT_FILES");
    for disk in ["fat_next(", "fat_read_sectors_checked(", "fat_read_sector_checked("] {
        assert!(kept < position(read, disk), "`{disk}` runs before the kept contents are asked");
    }
}
