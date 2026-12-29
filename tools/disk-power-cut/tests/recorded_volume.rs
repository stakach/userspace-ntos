//! A small boot of our own, recorded and then cut everywhere.

use disk_power_cut::{
    check, smallest_system_hive, tear, CutDisk, Epoch, Failure, Recording, Write, SECTOR,
};
use nt_boot_volume::{
    recover, snapshot_store, RecoveredDevice, RESERVE_SECTORS, WAL_SECTORS, WAL_START_SECTORS,
};
use nt_fs::{
    FileSystem, MemFs, OwnedBoundedBlockRange, RegistryWal, SnapshotBlockDevice,
    SnapshotBlockStoreError, WalSnapshotAnchor, WalSnapshotAnchorUpdate, WalSnapshotBaselineRepair,
    WalSnapshotManifest,
};
use nt_hive_core::{encode_log_record, HiveLogOp};

const SYSTEM: &str = r"\??\C:\Windows\System32\Config\SYSTEM";

/// A disk that remembers what was done to it.
struct Recorder {
    disk: CutDisk<'static>,
    epochs: Vec<Epoch>,
}

impl SnapshotBlockDevice for Recorder {
    fn sector_size(&self) -> usize {
        SECTOR
    }
    fn sector_count(&self) -> u64 {
        self.disk.sector_count()
    }
    fn max_transfer_sectors(&self) -> usize {
        32
    }
    fn read_sector(&mut self, lba: u64, out: &mut [u8]) -> Result<(), SnapshotBlockStoreError> {
        self.disk.read_sector(lba, out)
    }
    fn write_sector(&mut self, lba: u64, data: &[u8]) -> Result<(), SnapshotBlockStoreError> {
        self.epochs.last_mut().unwrap().writes.push(Write {
            lba,
            data: data.to_vec(),
            permanent: false,
        });
        self.disk.write_sector(lba, data)
    }
    fn flush(&mut self) -> Result<(), SnapshotBlockStoreError> {
        self.epochs.push(Epoch::default());
        Ok(())
    }
}

fn empty_reserve() -> Vec<u8> {
    vec![0; RESERVE_SECTORS as usize * SECTOR]
}

fn journal(disk: Recorder) -> RegistryWal<OwnedBoundedBlockRange<Recorder>> {
    let range = OwnedBoundedBlockRange::new(disk, WAL_START_SECTORS, WAL_SECTORS).ok().unwrap();
    RegistryWal::recover(range, 1).unwrap()
}

/// The first snapshot of a volume, two journaled SYSTEM changes, and a snapshot that has them.
fn boot() -> Recording {
    let store = snapshot_store();
    let mut fs = FileSystem::new(MemFs::new());
    assert!(fs.provision_file(SYSTEM, &smallest_system_hive()));
    assert!(fs.provision_file(&format!("{SYSTEM}.LOG"), b""));
    assert!(fs.provision_file(r"\??\C:\Windows\first.txt", &[1; 5000]));
    let disk = Recorder {
        disk: CutDisk::new(Vec::leak(empty_reserve())),
        epochs: vec![Epoch::default()],
    };
    let verified = journal(disk).into_verified_device().ok().unwrap().into_full_device();
    let mut baseline = WalSnapshotBaselineRepair::admit(store, verified).ok().unwrap();
    baseline.initialize(&fs).unwrap();
    let mut disk = baseline.into_verified_device().ok().unwrap().into_device();

    let mut anchor = WalSnapshotAnchor { incarnation: 1, serial: 0, end_lba: 0 };
    for (sequence, path) in [(4, r"ControlSet001\Services"), (5, r"ControlSet001\Services\Later")] {
        let mut wal = journal(disk);
        wal.begin(encode_log_record(&HiveLogOp::CreateKey { path }, sequence)).unwrap();
        wal.prepare().unwrap();
        wal.commit().unwrap();
        anchor = wal.settled_anchor().unwrap();
        let verified = wal.into_verified_device().ok().unwrap().into_full_device();
        let mut update = WalSnapshotAnchorUpdate::admit_verified_wal(store, verified).ok().unwrap();
        update.advance().unwrap();
        disk = update.into_device().ok().unwrap();
    }

    let mut later = recover(disk, SYSTEM).unwrap().unwrap();
    assert_eq!(later.system_suffix.map(|suffix| suffix.last_sequence), Some(5));
    let RecoveredDevice::Journaled(verified) = later.device else { panic!("the journal") };
    let mut disk = verified.into_device();
    assert!(later.fs.provision_file(&format!("{SYSTEM}.LOG"), &later.system_log));
    assert!(later.fs.provision_file(r"\??\C:\Windows\second.txt", &[2; 5000]));
    later.fs.commit_volume_snapshot_with_wal_manifest(&store, &mut disk, WalSnapshotManifest {
        incarnation: 1,
        base_serial: anchor.serial,
        high_water_serial: anchor.serial,
        high_water_end_lba: anchor.end_lba,
    }).unwrap();
    Recording { epochs: disk.epochs }
}

#[test]
fn every_cut_recovers_to_the_flush_before_or_after() {
    let recording = boot();
    let report = check(empty_reserve(), 0, &recording, SYSTEM, 4);
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert_eq!(report.flushes, recording.epochs.len() - 1);
    assert!(report.old != 0 && report.new != 0 && report.cuts == report.old + report.new);
    assert_eq!(report.elsewhere, 0);
}

/// Without the flush between a snapshot and its header, the header can be there alone.
#[test]
fn a_missing_flush_is_found() {
    let mut recording = boot();
    let writes = |epoch: &Epoch| epoch.writes.len();
    let snapshot = (0..recording.epochs.len()).max_by_key(|at| writes(&recording.epochs[*at])).unwrap();
    let header = recording.epochs.remove(snapshot + 1);
    recording.epochs[snapshot].writes.extend(header.writes);
    let report = check(empty_reserve(), 0, &recording, SYSTEM, 8);
    assert!(!report.failures.is_empty());
    assert!(report.failures.iter().all(|(flush, _, _)| *flush == snapshot), "{:?}", report.failures);
}

#[test]
fn a_damaged_permanent_sector_is_found() {
    let mut recording = boot();
    let middle = recording.epochs.len() / 2;
    let header = nt_boot_volume::SNAPSHOT_START_SECTORS;
    for epoch in &mut recording.epochs[middle..] {
        epoch.writes.clear();
    }
    recording.epochs[middle].writes.push(Write {
        lba: header,
        data: vec![0x55; 64 * SECTOR],
        permanent: true,
    });
    recording.epochs[middle].writes.push(Write {
        lba: header + nt_boot_volume::SNAPSHOT_SECTORS / 2,
        data: vec![0x55; 64 * SECTOR],
        permanent: false,
    });
    let report = check(empty_reserve(), 0, &recording, SYSTEM, 0);
    assert!(report.failures.iter().any(|(_, _, failure)| matches!(failure, Failure::Refused(_))));
}

#[test]
fn a_torn_disk_boots() {
    let recording = boot();
    let mut disk = std::io::Cursor::new(empty_reserve());
    let torn = tear(&mut disk, 0..RESERVE_SECTORS, &recording, 7).unwrap().unwrap();
    assert!(torn.kept != 0 && torn.lost != 0 && torn.flush >= recording.epochs.len() / 2);
    let disk = disk.into_inner();
    let volume = recover(CutDisk::new(&disk), SYSTEM).unwrap().unwrap();
    assert!(volume.fs.try_file_bytes_owned(r"\??\C:\Windows\first.txt").unwrap().is_some());
}
