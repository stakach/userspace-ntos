use super::*;
use alloc::vec;

const FILE: u64 = 7;
const PAGE: usize = 4096;

/// A volume held as sectors, with one sector per cluster.
struct Disk {
    geometry: FatPathGeometry,
    sectors: Vec<[u8; SECTOR]>,
}

impl Disk {
    fn new(clusters: u32, per_cluster: u32) -> Self {
        let fat = (clusters + 2).div_ceil(FAT_ENTRIES_PER_SECTOR);
        let geometry = FatPathGeometry {
            fat_start_sector: 4,
            data_start_sector: 4 + fat,
            total_sectors: 4 + fat + clusters * per_cluster,
            sectors_per_cluster: per_cluster,
        };
        let mut disk = Self { geometry, sectors: vec![[0; SECTOR]; geometry.total_sectors as usize] };
        disk.mark(0, 0x0fff_fff8);
        disk.mark(1, 0x0fff_ffff);
        disk
    }

    fn mark(&mut self, cluster: u32, value: u32) {
        let sector = self.geometry.fat_start_sector + cluster / FAT_ENTRIES_PER_SECTOR;
        let at = (cluster % FAT_ENTRIES_PER_SECTOR) as usize * 4;
        self.sectors[sector as usize][at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn cluster_of(&self, sector: u32) -> u32 {
        (sector - self.geometry.data_start_sector) / self.geometry.sectors_per_cluster + 2
    }

    /// Carry out every claimable transfer and return them.
    fn drive(&mut self, queue: &mut DiskFileQueue, max: u32) -> Vec<DiskFileClaim> {
        let mut claims = Vec::new();
        while let Some(claim) = queue.claim(max) {
            let range = claim.run.first as usize..(claim.run.first + claim.run.sectors) as usize;
            if claim.write {
                let input = queue.write_input(claim).unwrap().to_vec();
                assert!(queue.owns(claim.run));
                for (sector, bytes) in self.sectors[range].iter_mut().zip(input.chunks(SECTOR)) {
                    sector.copy_from_slice(bytes);
                }
                queue.complete(claim, Ok(&[])).unwrap();
            } else {
                let bytes = self.sectors[range].concat();
                queue.complete(claim, Ok(&bytes)).unwrap();
            }
            claims.push(claim);
        }
        claims
    }

    fn grow(&mut self, queue: &mut DiskFileQueue, irp: u64, file: u64, bytes: u64) -> u32 {
        queue.grow(irp, file, bytes, self.geometry).unwrap();
        self.drive(queue, 32);
        if let Some((grown, id, size)) = queue.grown() {
            assert_eq!((grown, id, size), (irp, file, bytes));
            queue.finish_grow(irp, STATUS_SUCCESS).unwrap();
        }
        let (done, status, moved) = queue.next_completion().unwrap();
        assert_eq!((done, moved), (irp, 0));
        queue.acknowledge(irp).unwrap();
        status
    }
}

fn runs(queue: &DiskFileQueue, file: u64) -> Vec<SectorRun> {
    queue.files.iter().find(|item| item.id == file).unwrap().runs.clone()
}

#[test]
fn space_comes_from_free_clusters_at_the_end_of_the_volume() {
    let mut disk = Disk::new(1000, 1);
    // The last clusters are free, but too few: a used one interrupts them.
    disk.mark(995, 0x0fff_ffff);
    let mut queue = DiskFileQueue::new();
    queue.add_file(FILE).unwrap();
    assert_eq!(disk.grow(&mut queue, 1, FILE, 2 * PAGE as u64), STATUS_SUCCESS);
    let [run] = runs(&queue, FILE)[..] else { panic!("one run") };
    assert_eq!(run.sectors, 16);
    assert_eq!(disk.cluster_of(run.first + run.sectors - 1), 994);
}

#[test]
fn a_volume_without_a_large_enough_hole_is_full() {
    let mut disk = Disk::new(300, 1);
    for cluster in (2..302).step_by(10) {
        disk.mark(cluster, 0x0fff_ffff);
    }
    let mut queue = DiskFileQueue::new();
    queue.add_file(FILE).unwrap();
    assert_eq!(disk.grow(&mut queue, 1, FILE, 2 * PAGE as u64), STATUS_DISK_FULL);
    assert!(runs(&queue, FILE).is_empty());
    // One page still fits between two used clusters.
    assert_eq!(disk.grow(&mut queue, 2, FILE, PAGE as u64), STATUS_SUCCESS);
}

#[test]
fn a_hole_is_found_across_separately_read_fat_sectors() {
    let mut disk = Disk::new(600, 1);
    for cluster in 262..602 {
        disk.mark(cluster, 0x0fff_ffff);
    }
    let mut queue = DiskFileQueue::new();
    queue.add_file(FILE).unwrap();
    queue.grow(1, FILE, 2 * PAGE as u64, disk.geometry).unwrap();
    let claims = disk.drive(&mut queue, 1);
    // Clusters 246 to 261 span the FAT sectors for 128..256 and 256..384.
    assert_eq!(claims.iter().map(|claim| claim.run.first - 4).collect::<Vec<_>>(), [4, 3, 2, 1]);
    assert_eq!(disk.cluster_of(runs(&queue, FILE)[0].first), 246);
}

#[test]
fn files_never_share_clusters() {
    let mut disk = Disk::new(400, 1);
    let mut queue = DiskFileQueue::new();
    queue.add_file(FILE).unwrap();
    queue.add_file(8).unwrap();
    assert_eq!(queue.add_file(8), Err(DiskFileError::Invalid));
    disk.grow(&mut queue, 1, FILE, PAGE as u64);
    disk.grow(&mut queue, 2, 8, PAGE as u64);
    let (one, other) = (runs(&queue, FILE)[0], runs(&queue, 8)[0]);
    assert!(other.first + other.sectors <= one.first);
    // Space of a removed file is free again.
    queue.remove_file(FILE).unwrap();
    assert!(!queue.owns(one));
    queue.add_file(9).unwrap();
    disk.grow(&mut queue, 3, 9, PAGE as u64);
    assert_eq!(runs(&queue, 9)[0], one);
}

#[test]
fn pages_read_back_as_written_across_growth_and_small_transfers() {
    let mut disk = Disk::new(400, 1);
    let mut queue = DiskFileQueue::new();
    queue.add_file(FILE).unwrap();
    disk.grow(&mut queue, 1, FILE, PAGE as u64);
    disk.grow(&mut queue, 2, FILE, 3 * PAGE as u64);
    assert_eq!(runs(&queue, FILE).len(), 2);
    let data: Vec<u8> = (0..3 * PAGE).map(|at| (at / 7) as u8).collect();
    queue.write(3, FILE, 0, &data).unwrap();
    disk.drive(&mut queue, 3);
    assert_eq!(queue.next_completion(), Some((3, STATUS_SUCCESS, data.len())));
    assert_eq!(queue.next_completion(), None);
    queue.acknowledge(3).unwrap();

    queue.read(4, FILE, PAGE as u64, 2 * PAGE).unwrap();
    assert!(queue.copy(4, 0, &mut [0; 1]).is_err());
    disk.drive(&mut queue, 32);
    assert_eq!(queue.next_completion(), Some((4, STATUS_SUCCESS, 2 * PAGE)));
    let mut back = vec![0; 2 * PAGE];
    assert_eq!(queue.copy(4, 0, &mut back), Ok(2 * PAGE));
    assert!(back == data[PAGE..]);
    let mut tail = [0; 16];
    assert_eq!(queue.copy(4, 2 * PAGE - 8, &mut tail), Ok(8));
    queue.acknowledge(4).unwrap();
    assert!(!queue.has_outstanding());
}

#[test]
fn a_file_that_already_has_the_space_needs_no_search() {
    let mut disk = Disk::new(400, 1);
    let mut queue = DiskFileQueue::new();
    queue.add_file(FILE).unwrap();
    disk.grow(&mut queue, 1, FILE, 2 * PAGE as u64);
    queue.grow(2, FILE, PAGE as u64, disk.geometry).unwrap();
    assert!(!queue.has_claimable());
    assert_eq!(queue.grown(), Some((2, FILE, PAGE as u64)));
    // Two sizes cannot be in progress for one file.
    assert_eq!(queue.grow(3, FILE, 9 * PAGE as u64, disk.geometry), Err(DiskFileError::Invalid));
}

#[test]
fn clusters_larger_than_a_page_and_smaller_ones_both_hold_whole_pages() {
    for per_cluster in [1, 2, 8, 16] {
        let mut disk = Disk::new(200, per_cluster);
        let mut queue = DiskFileQueue::new();
        queue.add_file(FILE).unwrap();
        assert_eq!(disk.grow(&mut queue, 1, FILE, 3 * PAGE as u64), STATUS_SUCCESS);
        let run = runs(&queue, FILE)[0];
        assert!(run.sectors >= 24 && run.sectors % 8 == 0 && run.sectors % per_cluster == 0);
        assert!(run.first + run.sectors <= disk.geometry.total_sectors);
    }
}

#[test]
fn only_whole_pages_inside_the_file_are_accepted() {
    let mut disk = Disk::new(400, 1);
    let mut queue = DiskFileQueue::new();
    assert_eq!(queue.read(1, FILE, 0, PAGE), Err(DiskFileError::Invalid));
    queue.add_file(FILE).unwrap();
    assert_eq!(queue.read(1, FILE, 0, PAGE), Err(DiskFileError::Invalid));
    disk.grow(&mut queue, 1, FILE, 2 * PAGE as u64);
    for (offset, length) in [(1, PAGE), (0, 512), (0, 0), (PAGE as u64, 2 * PAGE), (u64::MAX, PAGE)] {
        assert_eq!(queue.read(2, FILE, offset, length), Err(DiskFileError::Invalid));
    }
    queue.read(2, FILE, 0, PAGE).unwrap();
    assert_eq!(queue.read(2, FILE, 0, PAGE), Err(DiskFileError::Invalid));
    assert_eq!(queue.remove_file(FILE), Err(DiskFileError::Invalid));
}

#[test]
fn a_claim_is_settled_once_and_can_be_retried_only_before_it_starts() {
    let mut disk = Disk::new(400, 1);
    let mut queue = DiskFileQueue::new();
    queue.add_file(FILE).unwrap();
    disk.grow(&mut queue, 1, FILE, PAGE as u64);
    queue.write(2, FILE, 0, &[5; PAGE]).unwrap();
    let first = queue.claim(32).unwrap();
    assert!(queue.claim(32).is_none());
    queue.release_unentered(first).unwrap();
    let second = queue.claim(32).unwrap();
    assert_eq!((first.run, first.write), (second.run, second.write));
    assert_eq!(queue.complete(first, Ok(&[])), Err(DiskFileError::WrongClaim));
    queue.complete(second, Err(0xC000_0185)).unwrap();
    assert_eq!(queue.complete(second, Ok(&[])), Err(DiskFileError::WrongClaim));
    assert_eq!(queue.next_completion(), Some((2, 0xC000_0185, 0)));
}

#[test]
fn a_short_read_is_a_data_error() {
    let mut disk = Disk::new(400, 1);
    let mut queue = DiskFileQueue::new();
    queue.add_file(FILE).unwrap();
    disk.grow(&mut queue, 1, FILE, PAGE as u64);
    queue.read(2, FILE, 0, PAGE).unwrap();
    let claim = queue.claim(32).unwrap();
    queue.complete(claim, Ok(&[0; 512])).unwrap();
    assert_eq!(queue.next_completion(), Some((2, STATUS_DATA_ERROR, 0)));
    assert_eq!(queue.copy(2, 0, &mut [0; 8]), Ok(0));
}

#[test]
fn a_run_outside_the_bound_space_is_not_owned() {
    let mut disk = Disk::new(400, 1);
    let mut queue = DiskFileQueue::new();
    queue.add_file(FILE).unwrap();
    disk.grow(&mut queue, 1, FILE, PAGE as u64);
    let run = runs(&queue, FILE)[0];
    assert!(queue.owns(run));
    assert!(!queue.owns(SectorRun { first: run.first - 1, sectors: 2 }));
    assert!(!queue.owns(SectorRun { first: run.first + 1, sectors: run.sectors }));
    assert!(!queue.owns(SectorRun { first: run.first, sectors: 0 }));
}
