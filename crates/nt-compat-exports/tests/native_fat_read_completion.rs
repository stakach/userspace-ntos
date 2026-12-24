//! Native FAT readers must not publish DMA bytes unless the HBA released a complete transfer.

const FAT: &str = include_str!("../../../components/ntos-executive/src/fs_loader.rs");

fn body_after(start: &str, end: &str) -> &'static str {
    FAT.split_once(start).unwrap().1.split_once(end).unwrap().0
}

#[test]
fn fat_payload_and_mount_readers_gate_dma_on_task_file_completion() {
    for body in [
        body_after("unsafe fn fat_read_sector_checked(", "unsafe fn fat_read_sectors_checked("),
        body_after("unsafe fn fat_read_sectors_checked(", "pub(crate) fn disk_census_record("),
        body_after("unsafe fn read_disk_sector_into(", "unsafe fn fat32_mount_for_owner("),
    ] {
        assert!(body.contains("if !status.is_completed() {"), "reader lacks the AHCI completion gate");
    }
}

/// #983: once the native storage stack owns the disk, the executive's direct reads are refused.
#[test]
fn volume_size_is_read_at_mount_and_never_from_a_query() {
    let mount = body_after("unsafe fn fat32_mount_for_owner(", "pub(crate) unsafe fn fat32_mount(");
    let boot = mount.find("Fat32Geometry::parse(").unwrap();
    let info = mount.find("geometry.fs_info_sector").unwrap();
    assert!(boot < info && mount.contains("geometry.volume_size(&sector)"));
    let query = include_str!("../../../components/ntos-executive/src/fat_volume_information.rs");
    assert!(query.contains("fs.size"));
    assert!(!query.contains("unsafe"), "a size query performs no device access");
    assert!(!FAT.contains("fn fat_volume_size("));
}
