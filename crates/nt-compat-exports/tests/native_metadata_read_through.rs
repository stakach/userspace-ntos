//! A copied native metadata sector must pass the media fence before bypassing SCSI.

const NATIVE_BLOCK: &str = include_str!("../../../components/ntos-executive/src/mounted_native_block.rs");

#[test]
fn native_metadata_hit_completes_the_exact_claim_before_reserving_physical_io() {
    let body = NATIVE_BLOCK
        .split_once("unsafe fn dispatch_claim(")
        .expect("native block dispatcher")
        .1;
    let fence = body.find("fence.eligible(").expect("exact read-through eligibility");
    let hit = body.find("metadata_shadow_for(route).lookup(")
        .expect("copied sector lookup");
    let complete = body.find("claim.complete_cached(&bytes)")
        .expect("exact cached claim completion");
    let physical = body.find("enter_exec_native_block(")
        .expect("physical block ticket");
    assert!(fence < hit && hit < complete && complete < physical);
    assert!(body.contains("metadata_sector(&claim)"), "only installed metadata may hit");
    let cached = NATIVE_BLOCK.split_once("fn complete_cached(self, bytes: &[u8; 512])")
        .expect("typed cached sector completion").1;
    assert!(cached.contains("complete_cached_mounted_create_sector(claim, bytes)"),
        "a copied CREATE sector must complete the exact logical claim through its cache path");
    assert!(cached.contains("complete_mounted_directory_sector(claim, Ok(bytes))"),
        "a copied DIRECTORY sector must complete its exact logical claim");
}

/// File data has its own block cache; only the FAT sectors that locate it are metadata.
#[test]
fn a_file_read_takes_its_fat_sectors_from_the_metadata_cache() {
    let selector = NATIVE_BLOCK.split_once("fn metadata_sector(claim: &WorkClaim)")
        .expect("metadata selector").1.split_once("\n}\n").unwrap().0;
    let read = selector.split_once("WorkClaim::Sector(SectorClaim::Read(claim)) =>")
        .expect("file reads are considered").1;
    assert!(read.trim_start().starts_with("claim.installed_fat_metadata_sector()"),
        "only the FAT sector of a file read is metadata");
    let cached = NATIVE_BLOCK.split_once("fn complete_cached(self, bytes: &[u8; 512])")
        .expect("typed cached sector completion").1.split_once("\n    }\n").unwrap().0;
    assert!(cached.contains("complete_mounted_read_sectors(claim, Ok(bytes))"),
        "a copied FAT sector completes the exact read claim");
}

/// Copied file data follows the rules of the metadata cache: the same fence before a sector is
/// used, and the same two moments at which everything is dropped.
#[test]
fn copied_file_data_shares_the_metadata_fence_and_its_invalidation() {
    let held = NATIVE_BLOCK.split_once("fn held_installed_sector(")
        .expect("lookup of a held sector").1.split_once("\n}\n").unwrap().0;
    assert!(held.find(".eligible(").unwrap() < held.find(".lookup(").unwrap());
    let invalidations = NATIVE_BLOCK.matches("addr_of_mut!(DATA_BLOCKS)).invalidate()").count();
    assert_eq!(invalidations, 2, "a changed route and a poisoned fence both drop the blocks");
    let settle = NATIVE_BLOCK.split_once("fn settle(pending: Pending").unwrap().1;
    assert!(settle.find("if let Ok(bytes) = &result").unwrap()
        < settle.find("publish_data_blocks(").unwrap());
}

/// A read answered from held sectors finishes in its own dispatch, before the disk is asked.
#[test]
fn a_held_read_completes_before_it_asks_for_the_disk() {
    const BACKEND: &str = include_str!("../../../components/ntos-executive/src/mounted_volume_backend.rs");
    let read = BACKEND.split_once("    fn read(").unwrap().1.split_once("\n    fn query(").unwrap().0;
    let capture = read.find("capture_range(").unwrap();
    let held = read.find("complete_from_held(").unwrap();
    let queued = read.find("request_mounted_native_timer_rearm()").unwrap();
    assert!(capture < held && held < queued);
    assert!(read[held..queued].contains(".current_offset = next"), "the file position moves too");
}
