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

/// File data stays with the read that asked for it; the FAT sectors that locate it are shared.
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
