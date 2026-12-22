use super::*;
use crate::{FileSystem, MemFs, VolumeSnapshotCaptureProof};

fn manifest() -> WalSnapshotManifest {
    WalSnapshotManifest { incarnation: 77, base_serial: 0,
        high_water_serial: 0, high_water_end_lba: 0 }
}

fn image(version: u16, records: u32, payload: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 32];
    header[..8].copy_from_slice(b"USNTFS\0\x01");
    header[8..10].copy_from_slice(&32u16.to_le_bytes());
    header[10..12].copy_from_slice(&version.to_le_bytes());
    header[12..16].copy_from_slice(&records.to_le_bytes());
    header[16..24].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    header[24..28].copy_from_slice(&crc32c(payload).to_le_bytes());
    let header_crc = crc32c(&header[..28]);
    header[28..32].copy_from_slice(&header_crc.to_le_bytes());
    let mut bytes = header.to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

fn v1_volume() -> Vec<u8> {
    // V1 lacked a root record and later fixed metadata fields. Its data extent
    // and leaf still decode through the real historical reader.
    let path = b"old.txt";
    let mut payload = alloc::vec![2];
    payload.extend_from_slice(&0x80u32.to_le_bytes());
    payload.extend_from_slice(&(path.len() as u32).to_le_bytes());
    payload.extend_from_slice(&3u64.to_le_bytes());
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(path);
    payload.push(1);
    payload.extend_from_slice(&3u64.to_le_bytes());
    payload.extend_from_slice(b"abc");
    image(1, 1, &payload)
}

fn v7_record(payload: &mut Vec<u8>, kind: u8, path: &str, key: u64, short_name: &str) {
    payload.push(kind);
    let attributes = if kind == 1 { 0x10u32 } else { 0x80u32 };
    payload.extend_from_slice(&attributes.to_le_bytes());
    payload.extend_from_slice(&(path.len() as u32).to_le_bytes());
    payload.extend_from_slice(&key.to_le_bytes());
    // Four timestamps, EOF, allocation size, initialized length, extent count.
    payload.extend_from_slice(&[0; 4 * 8 + 3 * 8 + 4]);
    let mut short = [0u8; 25];
    let units: Vec<u16> = short_name.encode_utf16().collect();
    assert!(units.len() <= 12);
    short[0] = units.len() as u8;
    for (index, unit) in units.into_iter().enumerate() {
        short[1 + index * 2..3 + index * 2].copy_from_slice(&unit.to_le_bytes());
    }
    payload.extend_from_slice(&short);
    payload.extend_from_slice(path.as_bytes());
}

fn alias_volume() -> Vec<u8> {
    // The decoder accepts an exact short parent alias in a child path. The
    // current serializer emits the canonical parent name, expanding the image.
    let mut payload = Vec::new();
    v7_record(&mut payload, 1, "", 4, "");
    v7_record(&mut payload, 1, "Long Directory Name", 2, "LONGDI~1");
    v7_record(&mut payload, 2, "LONGDI~1\\child.txt", 3, "");
    image(7, 3, &payload)
}

fn measured(bytes: &[u8]) -> usize {
    FileSystem::from_volume_snapshot(bytes).unwrap().snapshot_encoded_len().unwrap()
}

fn canonical_volume(contents: &[u8]) -> (Vec<u8>, VolumeSnapshotCaptureProof) {
    let mut fs = FileSystem::new(MemFs::new());
    assert!(fs.provision_file(r"\??\C:\capacity.bin", contents));
    let mut bytes = Vec::new();
    let proof = fs.export_volume_snapshot_into(&mut bytes).unwrap();
    (bytes, proof)
}

#[test]
fn paired_normalization_measures_both_historical_and_alias_payloads() {
    let store = SnapshotBlockStore::new(0, 32);
    let mut disk = CachedDisk::with_sectors(32);
    let historical = v1_volume();
    let alias = alias_volume();
    let expected = [measured(&historical), measured(&alias)];
    assert!(expected[0] > historical.len(), "V1 upgrades its fixed records");
    assert!(expected[1] > alias.len(), "V7 can normalize a short parent path to a longer path");
    assert_eq!(store.commit_next_with_wal_manifest(&mut disk, &historical, manifest()), Ok(1));
    assert_eq!(store.commit_next_with_wal_manifest(&mut disk, &alias, manifest()), Ok(2));
    let pair = store.verify_paired_wal_snapshot(&mut disk).unwrap();
    assert_eq!(pair.normalized_replay_bases(), [(0, None); 2]);
    let expected_bases = [(0, Some(expected[0])), (0, Some(expected[1]))];
    let directly_measured = store.verify_paired_volume_snapshot(&mut disk).unwrap();
    assert_eq!(directly_measured.normalized_replay_bases(), expected_bases);
}

#[test]
fn canonical_capture_is_bound_to_its_exact_generation_length_and_crc() {
    let store = SnapshotBlockStore::new(0, 32);
    let mut disk = CachedDisk::with_sectors(32);
    let (first, first_capture) = canonical_volume(b"abc");
    let (second, second_capture) = canonical_volume(b"abd");
    let (_, different_length) = canonical_volume(b"abcde");
    assert_eq!(first.len(), second.len());
    assert_eq!(store.commit_next_with_wal_manifest(&mut disk, &first, manifest()), Ok(1));
    assert_eq!(store.commit_next_with_wal_manifest(&mut disk, &second, manifest()), Ok(2));
    let mut pair = store.verify_paired_wal_snapshot(&mut disk).unwrap();
    assert_eq!(pair.certify_canonical_volume_capture(2, &first_capture), Err(SnapshotBlockStoreError::Corrupt));
    assert_eq!(pair.certify_canonical_volume_capture(2, &different_length), Err(SnapshotBlockStoreError::Corrupt));
    assert_eq!(pair.certify_canonical_volume_capture(3, &second_capture), Err(SnapshotBlockStoreError::Corrupt));
    assert_eq!(pair.normalized_replay_bases(), [(0, None); 2]);
    pair.certify_canonical_volume_capture(1, &first_capture).unwrap();
    pair.certify_canonical_volume_capture(2, &second_capture).unwrap();
    assert_eq!(pair.normalized_replay_bases(), [(0, Some(first.len())), (0, Some(second.len()))]);
}

fn complete_async<P: AsRef<[u8]>>(disk: &mut CachedDisk, commit: &mut AsyncSnapshotCommit<P>) {
    while let Some(request) = commit.enter_next().unwrap() {
        match request.kind {
            AsyncSnapshotIoKind::Flush => {
                disk.flush().unwrap();
                commit.complete_effect(request, 0).unwrap();
            }
            AsyncSnapshotIoKind::Write => {
                disk.write_sectors(request.lba, commit.write_bytes(request).unwrap()).unwrap();
                commit.complete_effect(request, request.bytes).unwrap();
            }
            AsyncSnapshotIoKind::Read => {
                let mut bytes = alloc::vec![0; request.bytes];
                disk.read_sectors(request.lba, &mut bytes).unwrap();
                commit.complete_read(request, &bytes).unwrap();
            }
        }
    }
}

#[test]
fn async_commit_and_header_recheck_retain_only_the_unchanged_slot_measurement() {
    let store = SnapshotBlockStore::new(0, 32);
    let mut disk = CachedDisk::with_sectors(32);
    let (old, _) = canonical_volume(b"old larger payload");
    let (new, capture) = canonical_volume(b"new");
    assert_eq!(store.commit_next_with_wal_manifest(&mut disk, &old, manifest()), Ok(1));
    assert_eq!(store.commit_next_with_wal_manifest(&mut disk, &old, manifest()), Ok(2));
    let pair = store.verify_paired_volume_snapshot(&mut disk).unwrap();
    let mut recheck = AsyncSnapshotHeaderRecheck::new(store, pair, 512, 32).ok().unwrap();
    while let Some(request) = recheck.enter_next().unwrap() {
        let mut sector = [0u8; 512];
        disk.read_sector(request.lba, &mut sector).unwrap();
        recheck.complete_read(request, &sector).unwrap();
    }
    let rechecked = unsafe { recheck.finish_proven() }.ok().unwrap();
    assert_eq!(rechecked.normalized_replay_bases(), [(0, Some(old.len())); 2]);
    let mut first = AsyncSnapshotCommit::new_from_rechecked_pair(new, manifest(), rechecked).ok().unwrap();
    complete_async(&mut disk, &mut first);
    let (new, generation, mut pair) = unsafe { first.finish_with_payload_and_paired_proof() }.ok().unwrap();
    assert_eq!(generation, 3);
    assert_eq!(pair.normalized_replay_bases(), [(0, None), (0, Some(old.len()))]);
    pair.certify_canonical_volume_capture(generation, &capture).unwrap();
    assert_eq!(pair.normalized_replay_bases(), [(0, Some(new.len())), (0, Some(old.len()))]);
    let mut second = unsafe { AsyncSnapshotCommit::new_from_verified_pair(
        store, new, manifest(), disk.sector_size(), disk.sector_count(), pair,
    ) }.ok().unwrap();
    complete_async(&mut disk, &mut second);
    let (new, generation, mut pair) = unsafe { second.finish_with_payload_and_paired_proof() }.ok().unwrap();
    assert_eq!(generation, 4);
    assert_eq!(pair.normalized_replay_bases(), [(0, Some(new.len())), (0, None)]);
    pair.certify_canonical_volume_capture(generation, &capture).unwrap();
    assert_eq!(pair.normalized_replay_bases(), [(0, Some(new.len())); 2]);
}

#[test]
fn sync_revalidation_transfers_only_unchanged_payload_identity() {
    let store = SnapshotBlockStore::new(0, 32);
    let mut disk = CachedDisk::with_sectors(32);
    let (old, _) = canonical_volume(b"older");
    let (new, capture) = canonical_volume(b"new longer contents");
    assert_eq!(store.commit_next_with_wal_manifest(&mut disk, &old, manifest()), Ok(1));
    assert_eq!(store.commit_next_with_wal_manifest(&mut disk, &old, manifest()), Ok(2));
    let previous = store.verify_paired_volume_snapshot(&mut disk).unwrap();
    assert_eq!(store.commit_next_with_wal_manifest(&mut disk, &new, manifest()), Ok(3));
    let mut current = store.verify_paired_wal_snapshot(&mut disk).unwrap();
    current.retain_matching_normalized_slots(&previous).unwrap();
    assert_eq!(current.normalized_replay_bases(), [(0, None), (0, Some(old.len()))]);
    current.certify_canonical_volume_capture(3, &capture).unwrap();
    assert_eq!(current.normalized_replay_bases(), [(0, Some(new.len())), (0, Some(old.len()))]);
}

#[test]
fn raw_store_proof_never_guesses_normalized_size() {
    let store = SnapshotBlockStore::new(0, 32);
    let mut disk = CachedDisk::with_sectors(32);
    assert_eq!(store.commit_next_with_wal_manifest(&mut disk, b"opaque raw", manifest()), Ok(1));
    assert_eq!(store.commit_next_with_wal_manifest(&mut disk, b"opaque raw", manifest()), Ok(2));
    let pair = store.verify_paired_wal_snapshot(&mut disk).unwrap();
    assert_eq!(pair.normalized_replay_bases(), [(0, None); 2]);
    assert!(matches!(store.verify_paired_volume_snapshot(&mut disk), Err(SnapshotBlockStoreError::Corrupt)));
    assert_eq!(pair.normalized_replay_bases(), [(0, None); 2]);
}

#[test]
fn anchor_fold_and_rollover_preserve_slot_specific_normalized_bases() {
    use crate::{OwnedBoundedBlockRange, RegistryWal};
    let store = SnapshotBlockStore::new(0, 32);
    let mut disk = CachedDisk::with_sectors(64);
    let (old, _) = canonical_volume(b"old larger payload");
    let (folded, capture) = canonical_volume(b"new");
    store.commit_next_with_wal_manifest(&mut disk, &old, manifest()).unwrap();
    store.commit_next_with_wal_manifest(&mut disk, &old, manifest()).unwrap();
    let pair = store.verify_paired_volume_snapshot(&mut disk).unwrap();
    let range = OwnedBoundedBlockRange::new(disk, 32, 32).ok().unwrap();
    let mut wal = RegistryWal::recover(range, 77).unwrap();
    wal.begin(b"opaque test record".to_vec()).unwrap();
    wal.prepare().unwrap();
    wal.commit().unwrap();
    let verified = wal.into_verified_device().unwrap().into_full_device();
    let mut anchor = WalSnapshotAnchorUpdate::admit_verified_wal_pair(store, verified, pair).ok().unwrap();
    anchor.advance().unwrap();
    let (mut disk, token, pair) = anchor.into_continuation_and_pair().ok().unwrap();
    assert_eq!(token.anchor(), pair.anchor());
    assert_eq!(pair.normalized_replay_bases(), [(0, Some(old.len())); 2]);
    let folded_manifest = WalSnapshotManifest { base_serial: pair.anchor().serial, ..pair.manifest() };
    let mut first = unsafe { AsyncSnapshotCommit::new_from_verified_pair(
        store, folded, folded_manifest, disk.sector_size(), disk.sector_count(), pair,
    ) }.ok().unwrap();
    complete_async(&mut disk, &mut first);
    let (folded, generation, mut pair) = unsafe { first.finish_with_payload_and_paired_proof() }.ok().unwrap();
    pair.certify_canonical_volume_capture(generation, &capture).unwrap();
    assert_eq!(pair.normalized_replay_bases(), [(1, Some(folded.len())), (0, Some(old.len()))]);
    let mut second = unsafe { AsyncSnapshotCommit::new_from_verified_pair(
        store, folded, folded_manifest, disk.sector_size(), disk.sector_count(), pair,
    ) }.ok().unwrap();
    complete_async(&mut disk, &mut second);
    let (folded, generation, mut pair) = unsafe { second.finish_with_payload_and_paired_proof() }.ok().unwrap();
    pair.certify_canonical_volume_capture(generation, &capture).unwrap();
    assert_eq!(pair.normalized_replay_bases(), [(1, Some(folded.len())); 2]);
    let mut rollover = AsyncWalEpochRollover::admit(store, pair, 32, 32, 78,
        disk.sector_size(), disk.sector_count()).ok().unwrap();
    while let Some(request) = rollover.enter_next().unwrap() {
        match request.kind {
            AsyncSnapshotIoKind::Write => disk.write_sectors(request.lba, rollover.write_bytes(request).unwrap()).unwrap(),
            AsyncSnapshotIoKind::Flush => disk.flush().unwrap(),
            AsyncSnapshotIoKind::Read => unreachable!("rollover has no read requests"),
        }
        unsafe { rollover.complete(request, true) }.unwrap();
    }
    let (reset, pair) = rollover.finish().ok().unwrap();
    assert_eq!(reset.anchor(), pair.anchor());
    assert_eq!(pair.anchor().incarnation, 78);
    assert_eq!(pair.normalized_replay_bases(), [(0, Some(folded.len())); 2]);
}
