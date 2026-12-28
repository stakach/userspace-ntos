//! Retained output of mounted installed-file reads accepted as pending.
//!
//! A backend owns these bytes until the I/O Manager acknowledges the exact completion.
//! A borrowed dispatch buffer cannot survive native SCSI transport entry.

use alloc::vec::Vec;
use crate::installed_data_blocks::DATA_BLOCK_SECTORS;
use crate::{checked_partition_lba, BlockOperation, FatPathError, FatPathGeometry, FatRangeLookup, FatRangeProgress, FatRangeRequest, FatRangeRequestKind, FatVerifiedChain, MountedSectorError, STATUS_DATA_ERROR};

// The installed layer is immutable for this mount generation. A larger file remains readable
// when a bounded chain index stops growing; the cursor resumes from its longest proven prefix.
const CHAIN_INDEX_CAP: usize = 256;
const CHAIN_RUN_CAP: usize = 1024;

struct IndexedChain {
    mount: u64,
    chain: FatVerifiedChain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    Invalid,
    Duplicate,
    NoCapacity,
    WrongIdentity,
    Incomplete,
    NotPublished,
    WrongClaim,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadSectorClaim {
    pub irp: u64,
    pub mount: u64,
    pub file: u64,
    pub request: FatRangeRequest,
    pub sectors: u32,
    /// What the disk reads for this claim: `sectors`, or the whole blocks around them.
    pub fetch: SectorFetch,
    pub generation: u64,
}

/// `lead` sectors before the requested ones, `sectors` in all, in blocks of `block` sectors
/// (0 when the fetch is exactly what was requested).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectorFetch {
    lead: u32,
    sectors: u32,
    block: u32,
}

impl SectorFetch {
    const fn exact(sectors: u32) -> Self { Self { lead: 0, sectors, block: 0 } }

    /// The whole blocks around a file-data request smaller than one. A block is a run of volume
    /// sectors and may hold other files' clusters: each read proves its own chain before it uses
    /// a sector. Blocks count from the data area and never pass the end of the volume.
    fn around(geometry: FatPathGeometry, request: FatRangeRequest, sectors: u32, max: u32) -> Self {
        const BLOCK: u32 = DATA_BLOCK_SECTORS;
        let whole = || {
            if request.kind != FatRangeRequestKind::Data || sectors >= BLOCK { return None; }
            let lead = request.sector.checked_sub(geometry.data_start_sector)? % BLOCK;
            let whole = (lead + sectors).next_multiple_of(BLOCK);
            let end = (request.sector - lead).checked_add(whole)?;
            (whole <= max && end <= geometry.total_sectors)
                .then_some(Self { lead, sectors: whole, block: BLOCK })
        };
        whole().unwrap_or(Self::exact(sectors))
    }
}

impl ReadSectorClaim {
    /// Translate the exact claimed range to a physical read. The route owner checks disk bounds
    /// before entry; this also rejects relative-sector and LBA arithmetic overflow.
    pub fn block_read_operation(self, partition_start: u64) -> Option<BlockOperation> {
        if self.sectors == 0 { return None; }
        let first = self.request.sector.checked_sub(self.fetch.lead)?;
        let last = first.checked_add(self.fetch.sectors.checked_sub(1)?)?;
        let lba = checked_partition_lba(partition_start, first)?;
        checked_partition_lba(partition_start, last)?;
        Some(BlockOperation::Read { lba, sectors: self.fetch.sectors })
    }

    /// First sector and block size of the whole blocks this claim fetches for later small reads.
    pub fn shared_data_block(self) -> Option<(u32, u32)> {
        (self.fetch.block != 0).then(|| (self.request.sector - self.fetch.lead, self.fetch.block))
    }

    /// The installed layer is immutable for this mount generation. File data has its own block
    /// cache and does not share this metadata cache.
    pub const fn installed_fat_metadata_sector(self) -> Option<u32> {
        if matches!(self.request.kind, FatRangeRequestKind::Fat) && self.sectors == 1 {
            Some(self.request.sector)
        } else {
            None
        }
    }
}

struct Entry {
    irp: u64,
    mount: u64,
    file: u64,
    expected: usize,
    output: Vec<u8>,
    terminal: Option<(i32, usize)>,
    published: bool,
    cursor: Option<FatRangeLookup>,
    indexed_clusters: usize,
    claimed: Option<ReadSectorClaim>,
    position: Option<(u32, u64)>,
    position_committed: bool,
}

pub struct ReadCompletions {
    entries: Vec<Entry>,
    next_generation: u64,
    chains: Vec<IndexedChain>,
    next_chain_eviction: usize,
}

impl ReadCompletions {
    pub const fn new() -> Self {
        Self { entries: Vec::new(), next_generation: 0,
            chains: Vec::new(), next_chain_eviction: 0 }
    }

    pub fn has_outstanding(&self) -> bool { !self.entries.is_empty() }

    /// Value-only observation of the oldest retained read; no claim or terminal
    /// ownership changes. Used at the executive's final receive boundary.
    pub fn receive_owner_snapshot(&self) -> Option<[u64; 9]> {
        let entry = self.entries.iter().find(|entry| entry.terminal.is_none())
            .or_else(|| self.entries.first())?;
        Some([
            entry.irp, entry.file, entry.mount, entry.expected as u64,
            u64::from(entry.cursor.as_ref().is_some_and(|cursor| cursor.request().is_some())
                && entry.claimed.is_none() && entry.terminal.is_none()),
            entry.claimed.map_or(0, |claim| claim.generation),
            u64::from(entry.terminal.is_some()),
            u64::from(entry.published), self.entries.len() as u64,
        ])
    }

    pub fn has_claimable_sector(&self) -> bool {
        self.entries.iter().any(|entry| entry.cursor.as_ref().is_some_and(|cursor| cursor.request().is_some())
            && entry.claimed.is_none() && entry.terminal.is_none())
    }

    pub fn needs_backend_service(&self) -> bool { self.pending_position().is_some() }

    /// Allocate the complete output owner before entering a native provider.
    pub fn reserve(&mut self, irp: u64, mount: u64, file: u64, expected: usize) -> Result<(), ReadError> {
        if irp == 0 || mount == 0 || file == 0 || expected == 0 {
            return Err(ReadError::Invalid);
        }
        if self.entries.iter().any(|entry| entry.irp == irp) {
            return Err(ReadError::Duplicate);
        }
        self.entries.try_reserve(1).map_err(|_| ReadError::NoCapacity)?;
        let mut output = Vec::new();
        output.try_reserve_exact(expected).map_err(|_| ReadError::NoCapacity)?;
        output.resize(expected, 0);
        self.entries.push(Entry { irp, mount, file, expected, output, terminal: None,
            published: false, cursor: None, indexed_clusters: 0, claimed: None,
            position: None, position_committed: true });
        Ok(())
    }

    pub fn capture_range(&mut self, irp: u64, mount: u64, file: u64,
        geometry: FatPathGeometry, first_cluster: u32, offset: u32, expected: usize,
        position: Option<(u32, u64)>) -> Result<(), ReadError>
    {
        let cursor = self.chains.iter()
            .find(|entry| entry.mount == mount && entry.chain.geometry() == geometry
                && entry.chain.first_cluster() == first_cluster)
            .map_or_else(
                || FatRangeLookup::new(geometry, first_cluster, offset, expected),
                |entry| match entry.chain.lookup(offset, expected) {
                    // The index is an optimization. A failed prefix clone must not turn a
                    // readable file into a failed I/O when a fresh cursor can be allocated.
                    Err(FatPathError::NoCapacity) =>
                        FatRangeLookup::new(geometry, first_cluster, offset, expected),
                    result => result,
                },
            )
            .map_err(|_| ReadError::Invalid)?;
        self.reserve(irp, mount, file, expected)?;
        let entry = self.entry_mut(irp, mount, file)?;
        entry.cursor = Some(cursor);
        entry.position = position;
        entry.position_committed = position.is_none();
        Ok(())
    }

    /// Claim exactly the sectors the oldest unclaimed read needs next.
    pub fn claim_next(&mut self) -> Option<ReadSectorClaim> {
        let index = self.next_claimable()?;
        self.claim_entry(index, 32, SectorFetch::exact)
    }

    /// The caller supplies the live transport's numeric sector ceiling. FAT and data claims
    /// retain the same exact generation and completion owner regardless of that ceiling. A small
    /// data claim fetches whole blocks, which the caller may keep.
    pub fn claim_next_bounded(&mut self, max_sectors: u32) -> Option<ReadSectorClaim> {
        if max_sectors == 0 { return None; }
        let index = self.next_claimable()?;
        let geometry = self.entries[index].cursor.as_ref()?.geometry();
        let request = self.entries[index].cursor.as_ref()?.request()?;
        self.claim_entry(index, max_sectors,
            |sectors| SectorFetch::around(geometry, request, sectors, max_sectors))
    }

    fn next_claimable(&self) -> Option<usize> {
        self.entries.iter().position(|entry| entry.cursor.is_some()
            && entry.claimed.is_none() && entry.terminal.is_none())
    }

    fn claim_entry(&mut self, index: usize, max_sectors: u32,
        fetch: impl FnOnce(u32) -> SectorFetch) -> Option<ReadSectorClaim>
    {
        let generation = self.next_generation.checked_add(1)?;
        let entry = &mut self.entries[index];
        let cursor = entry.cursor.as_ref()?;
        let request = cursor.request()?;
        let sectors = match request.kind {
            FatRangeRequestKind::Data => cursor.contiguous_data_sectors(max_sectors),
            FatRangeRequestKind::Fat => cursor.fat_walk_sectors(max_sectors),
        }.unwrap_or(1);
        let claim = ReadSectorClaim { irp: entry.irp, mount: entry.mount, file: entry.file,
            request, sectors, fetch: fetch(sectors), generation };
        self.next_generation = generation;
        entry.claimed = Some(claim);
        Some(claim)
    }

    /// Finish a captured read whose sectors are all held already, and hand its status and bytes
    /// to the caller. The first sector that is not held leaves the read queued for the disk.
    pub fn complete_from_held(&mut self, irp: u64,
        mut held: impl FnMut(FatRangeRequest) -> Option<[u8; 512]>) -> Option<(i32, Vec<u8>)>
    {
        let index = self.entries.iter().position(|entry| entry.irp == irp
            && entry.claimed.is_none() && entry.terminal.is_none())?;
        while self.entries[index].terminal.is_none() {
            let request = self.entries[index].cursor.as_ref()?.request()?;
            let sector = held(request)?;
            let claim = self.claim_entry(index, 1, SectorFetch::exact)?;
            self.complete_sectors(claim, Ok(&sector)).ok()?;
        }
        let entry = self.entries.swap_remove(index);
        let (status, transferred) = entry.terminal?;
        let mut output = entry.output;
        output.truncate(transferred);
        Some((status, output))
    }

    pub fn release_unentered(&mut self, claim: ReadSectorClaim) -> Result<(), ReadError> {
        let entry = self.entry_mut(claim.irp, claim.mount, claim.file)?;
        if entry.claimed != Some(claim) { return Err(ReadError::WrongClaim); }
        entry.claimed = None;
        Ok(())
    }

    /// Refuse a certainly unentered physical request without losing its pending IRP owner.
    /// The terminal remains retained until the caller publishes and acknowledges it.
    pub fn refuse_unentered(&mut self, claim: ReadSectorClaim, status: i32)
        -> Result<(), ReadError>
    {
        if status >= 0 { return Err(ReadError::Invalid); }
        let entry = self.entry_mut(claim.irp, claim.mount, claim.file)?;
        if entry.claimed != Some(claim) || entry.terminal.is_some() {
            return Err(ReadError::WrongClaim);
        }
        entry.claimed = None;
        entry.terminal = Some((status, 0));
        entry.position_committed = true;
        Ok(())
    }

    pub fn complete_sectors(&mut self, claim: ReadSectorClaim,
        sectors: Result<&[u8], MountedSectorError>) -> Result<FatRangeProgress, ReadError>
    {
        let entry = self.entries.iter_mut()
            .find(|entry| entry.irp == claim.irp && entry.mount == claim.mount
                && entry.file == claim.file).ok_or(ReadError::WrongIdentity)?;
        if entry.claimed != Some(claim) || entry.terminal.is_some() {
            return Err(ReadError::WrongClaim);
        }
        let result = match sectors {
            Ok(bytes) if bytes.len() == claim.fetch.sectors as usize * 512 => {
                let bytes = &bytes[claim.fetch.lead as usize * 512..][..claim.sectors as usize * 512];
                let cursor = entry.cursor.as_mut().ok_or(ReadError::WrongClaim)?;
                match claim.request.kind {
                    FatRangeRequestKind::Fat =>
                        cursor.feed_fat_walk(claim.request, bytes.as_chunks::<512>().0),
                    FatRangeRequestKind::Data =>
                        cursor.feed_contiguous_data(claim.request, bytes, &mut entry.output),
                }.map_err(MountedSectorError::Fat)
            }
            Ok(_) => Err(MountedSectorError::Fat(FatPathError::WrongRequest)),
            Err(error) => Err(error),
        };
        entry.claimed = None;
        let valid_completion = result.is_ok();
        let progress = match result {
            Ok(FatRangeProgress::Complete) => {
                entry.terminal = Some((0, entry.expected));
                Ok(FatRangeProgress::Complete)
            }
            Ok(FatRangeProgress::Pending) => Ok(FatRangeProgress::Pending),
            Err(error) => {
                entry.terminal = Some((error.status().raw(), 0));
                entry.position_committed = true;
                Ok(FatRangeProgress::Complete)
            }
        };
        if valid_completion {
            let cursor = entry.cursor.as_ref().expect("completed read owner retains cursor");
            if cursor.verified_len() > entry.indexed_clusters {
                if matches!(Self::retain_chain(&mut self.chains, &mut self.next_chain_eviction,
                    claim.mount, cursor), Err(FatPathError::Corrupt | FatPathError::Invalid))
                {
                    entry.terminal = Some((STATUS_DATA_ERROR as i32, 0));
                    entry.position_committed = true;
                    return Ok(FatRangeProgress::Complete);
                }
                // NoCapacity also leaves this read valid. Avoid retrying the same optional
                // index update on every data sector in the current cluster.
                entry.indexed_clusters = cursor.verified_len();
            }
        }
        progress
    }

    fn retain_chain(chains: &mut Vec<IndexedChain>, next_eviction: &mut usize,
        mount: u64, cursor: &FatRangeLookup) -> Result<(), FatPathError>
    {
        if cursor.verified_runs() > CHAIN_RUN_CAP { return Ok(()); }
        if let Some(index) = chains.iter_mut().find(|index| index.mount == mount
            && index.chain.geometry() == cursor.geometry()
            && index.chain.first_cluster() == cursor.first_cluster()) {
            return index.chain.absorb(cursor);
        }
        let mut chain = FatVerifiedChain::new(cursor.geometry(), cursor.first_cluster())?;
        chain.absorb(cursor)?;
        let indexed = IndexedChain { mount, chain };
        if chains.len() < CHAIN_INDEX_CAP {
            chains.try_reserve(1).map_err(|_| FatPathError::NoCapacity)?;
            chains.push(indexed);
        } else {
            chains[*next_eviction] = indexed;
            *next_eviction = (*next_eviction + 1) % CHAIN_INDEX_CAP;
        }
        Ok(())
    }

    pub fn pending_position(&self) -> Option<(u64, u32, u64)> {
        self.entries.iter().find_map(|entry| {
            (entry.terminal.is_some_and(|(status, _)| status == 0) && !entry.position_committed)
                .then(|| entry.position.map(|(open, next)| (entry.irp, open, next))).flatten()
        })
    }

    pub fn mark_position_committed(&mut self, irp: u64) -> Result<(), ReadError> {
        let entry = self.entries.iter_mut().find(|entry| entry.irp == irp)
            .ok_or(ReadError::WrongIdentity)?;
        if entry.terminal.is_none() || entry.position.is_none() { return Err(ReadError::Invalid); }
        entry.position_committed = true;
        Ok(())
    }

    fn entry_mut(&mut self, irp: u64, mount: u64, file: u64) -> Result<&mut Entry, ReadError> {
        self.entries.iter_mut().find(|entry| entry.irp == irp && entry.mount == mount && entry.file == file)
            .ok_or(ReadError::WrongIdentity)
    }

    pub fn complete(&mut self, irp: u64, mount: u64, file: u64, bytes: &[u8]) -> Result<(), ReadError> {
        let entry = self.entry_mut(irp, mount, file)?;
        if entry.terminal.is_some() {
            return Err(ReadError::Duplicate);
        }
        if bytes.len() != entry.expected {
            return Err(ReadError::Incomplete);
        }
        entry.output.copy_from_slice(bytes);
        entry.terminal = Some((0, bytes.len()));
        Ok(())
    }

    pub fn fail(&mut self, irp: u64, mount: u64, file: u64, status: i32) -> Result<(), ReadError> {
        if status >= 0 {
            return Err(ReadError::Invalid);
        }
        let entry = self.entry_mut(irp, mount, file)?;
        if entry.terminal.is_some() {
            return Err(ReadError::Duplicate);
        }
        entry.terminal = Some((status, 0));
        entry.position_committed = true;
        Ok(())
    }

    pub fn next_completion(&mut self) -> Option<(u64, i32, usize)> {
        let entry = self.entries.iter_mut().find(|entry| entry.terminal.is_some()
            && entry.position_committed && !entry.published)?;
        entry.published = true;
        let (status, transferred) = entry.terminal?;
        Some((entry.irp, status, transferred))
    }

    pub fn copy(&self, irp: u64, offset: usize, output: &mut [u8]) -> Result<usize, ReadError> {
        let entry = self.entries.iter().find(|entry| entry.irp == irp).ok_or(ReadError::WrongIdentity)?;
        if !entry.published { return Err(ReadError::NotPublished); }
        let (_, transferred) = entry.terminal.ok_or(ReadError::NotPublished)?;
        let remaining = transferred.checked_sub(offset).ok_or(ReadError::Invalid)?;
        let copied = remaining.min(output.len());
        output[..copied].copy_from_slice(&entry.output[offset..offset + copied]);
        Ok(copied)
    }

    pub fn ack(&mut self, irp: u64) -> Result<(), ReadError> {
        let index = self.entries.iter().position(|entry| entry.irp == irp).ok_or(ReadError::WrongIdentity)?;
        if !self.entries[index].published { return Err(ReadError::NotPublished); }
        self.entries.swap_remove(index);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_single_sector_fat_reads_are_installed_metadata() {
        let mut claim = ReadSectorClaim {
            irp: 1,
            mount: 2,
            file: 3,
            request: FatRangeRequest { sector: 42, kind: FatRangeRequestKind::Fat },
            sectors: 1,
            fetch: SectorFetch::exact(1),
            generation: 4,
        };
        assert_eq!(claim.installed_fat_metadata_sector(), Some(42));

        claim.request.kind = FatRangeRequestKind::Data;
        assert_eq!(claim.installed_fat_metadata_sector(), None);
        claim.sectors = 4;
        assert_eq!(claim.installed_fat_metadata_sector(), None);

        claim.request.kind = FatRangeRequestKind::Fat;
        assert_eq!(claim.installed_fat_metadata_sector(), None);
    }

    #[test]
    fn pending_read_retains_output_until_exact_ack() {
        let mut reads = ReadCompletions::new();
        reads.reserve(0x1_0001, 7, 9, 4).unwrap();
        assert_eq!(reads.reserve(0x1_0001, 7, 9, 4), Err(ReadError::Duplicate));
        assert_eq!(reads.complete(0x1_0002, 7, 9, &[1, 2, 3, 4]), Err(ReadError::WrongIdentity));
        assert_eq!(reads.copy(0x1_0001, 0, &mut [0; 4]), Err(ReadError::NotPublished));
        let mut source = [1, 2, 3, 4];
        reads.complete(0x1_0001, 7, 9, &source).unwrap();
        source.fill(0);
        assert_eq!(reads.next_completion(), Some((0x1_0001, 0, 4)));
        assert_eq!(reads.next_completion(), None);
        let mut out = [0; 4];
        assert_eq!(reads.copy(0x1_0001, 0, &mut out), Ok(4));
        assert_eq!(out, [1, 2, 3, 4]);
        assert_eq!(reads.ack(0x1_0002), Err(ReadError::WrongIdentity));
        assert_eq!(reads.ack(0x1_0001), Ok(()));
        assert_eq!(reads.copy(0x1_0001, 0, &mut out), Err(ReadError::WrongIdentity));
    }

    #[test]
    fn generation_and_length_mismatch_do_not_publish() {
        let mut reads = ReadCompletions::new();
        reads.reserve(0x1_0001, 7, 9, 4).unwrap();
        assert_eq!(reads.complete(0x1_0001, 8, 9, &[1; 4]), Err(ReadError::WrongIdentity));
        assert_eq!(reads.complete(0x1_0001, 7, 9, &[1; 3]), Err(ReadError::Incomplete));
        assert_eq!(reads.next_completion(), None);
        assert_eq!(reads.ack(0x1_0001), Err(ReadError::NotPublished));
    }

    #[test]
    fn terminal_failure_keeps_exact_owner_until_ack() {
        let mut reads = ReadCompletions::new();
        reads.reserve(0x1_0001, 7, 9, 512).unwrap();
        assert_eq!(reads.fail(0x1_0001, 7, 8, -1), Err(ReadError::WrongIdentity));
        reads.fail(0x1_0001, 7, 9, -1).unwrap();
        assert_eq!(reads.next_completion(), Some((0x1_0001, -1, 0)));
        assert_eq!(reads.copy(0x1_0001, 0, &mut [0; 1]), Ok(0));
        reads.ack(0x1_0001).unwrap();
    }

    #[test]
    fn unentered_refusal_requires_exact_claim_and_publishes_one_failure() {
        let mut reads = ReadCompletions::new();
        let geometry = FatPathGeometry {
            fat_start_sector: 1, data_start_sector: 2, total_sectors: 18,
            sectors_per_cluster: 1,
        };
        reads.capture_range(0x51, 7, 9, geometry, 2, 0, 512, Some((11, 512)))
            .unwrap();
        let claim = reads.claim_next_bounded(4).unwrap();
        assert_eq!(reads.refuse_unentered(ReadSectorClaim { generation: claim.generation + 1, ..claim },
            STATUS_DATA_ERROR as i32), Err(ReadError::WrongClaim));
        assert_eq!(reads.refuse_unentered(ReadSectorClaim { file: 10, ..claim },
            STATUS_DATA_ERROR as i32), Err(ReadError::WrongIdentity));
        assert_eq!(reads.refuse_unentered(claim, 0), Err(ReadError::Invalid));
        assert_eq!(reads.next_completion(), None);
        reads.refuse_unentered(claim, STATUS_DATA_ERROR as i32).unwrap();
        assert_eq!(reads.next_completion(), Some((0x51, STATUS_DATA_ERROR as i32, 0)));
        assert_eq!(reads.next_completion(), None);
        assert!(reads.claim_next_bounded(1).is_none());
        assert_eq!(reads.refuse_unentered(claim, STATUS_DATA_ERROR as i32),
            Err(ReadError::WrongClaim));
        reads.ack(0x51).unwrap();
        assert!(!reads.has_outstanding());
    }

    #[test]
    fn entered_read_preserves_authenticated_provider_failure_until_ack() {
        let mut reads = ReadCompletions::new();
        let geometry = FatPathGeometry { fat_start_sector: 1, data_start_sector: 2,
            total_sectors: 18, sectors_per_cluster: 1 };
        reads.capture_range(0x52, 7, 9, geometry, 2, 0, 512, None).unwrap();
        let claim = reads.claim_next_bounded(1).unwrap();
        let failure = MountedSectorError::Provider(nt_status::NtStatus::INSUFFICIENT_RESOURCES);
        assert_eq!(reads.complete_sectors(ReadSectorClaim { generation: claim.generation + 1, ..claim },
            Err(failure)), Err(ReadError::WrongClaim));
        assert_eq!(reads.complete_sectors(claim, Err(failure)), Ok(FatRangeProgress::Complete));
        assert_eq!(reads.complete_sectors(claim, Err(failure)), Err(ReadError::WrongClaim));
        assert!(reads.claim_next().is_none());
        assert_eq!(reads.next_completion(), Some((0x52,
            nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw(), 0)));
        assert_eq!(reads.next_completion(), None);
        reads.ack(0x52).unwrap();
        assert!(!reads.has_outstanding());
    }

    #[test]
    fn native_sector_claim_is_exact_and_completed_read_waits_for_position_commit() {
        let geometry = FatPathGeometry { fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 2 };
        let mut reads = ReadCompletions::new();
        reads.capture_range(11, 7, 9, geometry, 2, 510, 4, Some((5, 514))).unwrap();
        let first = reads.claim_next().unwrap();
        assert_eq!(first.request.sector, 10);
        assert_eq!(first.sectors, 2);
        assert!(reads.claim_next().is_none());
        assert_eq!(reads.complete_sectors(ReadSectorClaim { mount: 8, ..first }, Ok(&[0; 1024])),
            Err(ReadError::WrongIdentity));
        let mut sectors = [0; 1024];
        sectors[510..514].copy_from_slice(&[1, 2, 3, 4]);
        assert_eq!(reads.complete_sectors(first, Ok(&sectors)), Ok(FatRangeProgress::Complete));
        assert!(!reads.has_claimable_sector());
        assert!(reads.needs_backend_service());
        assert!(reads.has_outstanding());
        assert_eq!(reads.next_completion(), None);
        assert_eq!(reads.pending_position(), Some((11, 5, 514)));
        reads.mark_position_committed(11).unwrap();
        assert!(!reads.needs_backend_service());
        assert_eq!(reads.next_completion(), Some((11, 0, 4)));
        let mut output = [0; 4];
        assert_eq!(reads.copy(11, 0, &mut output), Ok(4));
        assert_eq!(output, [1, 2, 3, 4]);
        reads.ack(11).unwrap();
    }

    #[test]
    fn transport_bound_preserves_exact_claim_and_rejects_short_completion() {
        let geometry = FatPathGeometry { fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 4 };
        let mut reads = ReadCompletions::new();
        reads.capture_range(11, 7, 9, geometry, 2, 0, 2048, None).unwrap();
        assert!(reads.claim_next_bounded(0).is_none());
        let first = reads.claim_next_bounded(2).unwrap();
        assert_eq!(first.sectors, 2);
        assert!(reads.claim_next_bounded(2).is_none());
        assert_eq!(reads.complete_sectors(first, Ok(&[1; 512])),
            Ok(FatRangeProgress::Complete));
        assert_eq!(reads.next_completion(), Some((11, STATUS_DATA_ERROR as i32, 0)));
        reads.ack(11).unwrap();

        reads.capture_range(12, 7, 9, geometry, 2, 0, 2048, None).unwrap();
        let first = reads.claim_next_bounded(2).unwrap();
        assert_eq!(first.sectors, 2);
        assert_eq!(reads.complete_sectors(first, Ok(&[1; 1024])),
            Ok(FatRangeProgress::Pending));
        let second = reads.claim_next_bounded(2).unwrap();
        assert_eq!(second.request.sector, first.request.sector + 2);
        assert_eq!(second.sectors, 2);
        assert_eq!(reads.complete_sectors(second, Ok(&[2; 1024])),
            Ok(FatRangeProgress::Complete));
        assert_eq!(reads.next_completion(), Some((12, 0, 2048)));
        let mut output = [0; 2048];
        assert_eq!(reads.copy(12, 0, &mut output), Ok(2048));
        assert_eq!(&output[..1024], &[1; 1024]);
        assert_eq!(&output[1024..], &[2; 1024]);
        reads.ack(12).unwrap();
    }

    fn read_with_proven_contiguous_tail() -> ReadCompletions {
        let geometry = FatPathGeometry { fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 1 };
        let mut reads = ReadCompletions::new();
        reads.capture_range(21, 7, 9, geometry, 2, 0, 40 * 512, None).unwrap();
        let fat_claim = reads.claim_next_bounded(32).unwrap();
        assert_eq!(fat_claim.request.kind, FatRangeRequestKind::Fat);
        assert_eq!(fat_claim.sectors, 1);
        let mut fat = [0; 512];
        for cluster in 2..41 {
            fat[cluster * 4..(cluster + 1) * 4]
                .copy_from_slice(&((cluster + 1) as u32).to_le_bytes());
        }
        assert_eq!(reads.complete_sectors(fat_claim, Ok(&fat)), Ok(FatRangeProgress::Pending));
        reads
    }

    #[test]
    fn retained_read_claims_32_then_8_proven_sectors_with_one_terminal_ack() {
        let mut reads = read_with_proven_contiguous_tail();
        let wide = reads.claim_next_bounded(32).unwrap();
        assert_eq!(wide.request, FatRangeRequest { sector: 10, kind: FatRangeRequestKind::Data });
        assert_eq!(wide.sectors, 32);
        assert_eq!(wide.block_read_operation(100), Some(BlockOperation::Read {
            lba: 110, sectors: 32,
        }));
        assert_eq!(reads.complete_sectors(wide, Ok(&[2; 32 * 512])),
            Ok(FatRangeProgress::Pending));
        assert_eq!(reads.next_completion(), None);
        let tail = reads.claim_next_bounded(32).unwrap();
        assert_eq!(tail.request.sector, 42);
        assert_eq!(tail.sectors, 8);
        assert_eq!(reads.complete_sectors(tail, Ok(&[3; 8 * 512])),
            Ok(FatRangeProgress::Complete));
        assert_eq!(reads.next_completion(), Some((21, 0, 40 * 512)));
        assert_eq!(reads.next_completion(), None);
        let mut output = [0; 40 * 512];
        assert_eq!(reads.copy(21, 0, &mut output), Ok(output.len()));
        assert_eq!(&output[..32 * 512], &[2; 32 * 512]);
        assert_eq!(&output[32 * 512..], &[3; 8 * 512]);
        assert!(reads.has_outstanding());
        reads.ack(21).unwrap();
        assert!(!reads.has_outstanding());
        assert_eq!(reads.ack(21), Err(ReadError::WrongIdentity));
    }

    #[test]
    fn short_32_sector_terminal_cannot_publish_a_prefix() {
        let mut reads = read_with_proven_contiguous_tail();
        let wide = reads.claim_next_bounded(32).unwrap();
        assert_eq!(wide.sectors, 32);
        let before = reads.entries[0].output.clone();
        assert_eq!(reads.complete_sectors(wide, Ok(&[2; 31 * 512])),
            Ok(FatRangeProgress::Complete));
        assert_eq!(reads.entries[0].output, before);
        assert_eq!(reads.next_completion(), Some((21, STATUS_DATA_ERROR as i32, 0)));
        assert_eq!(reads.next_completion(), None);
        assert_eq!(reads.copy(21, 0, &mut [0; 1]), Ok(0));
        reads.ack(21).unwrap();
        assert!(!reads.has_outstanding());
    }

    #[test]
    fn native_block_read_uses_the_entire_verified_claim_and_exact_completion() {
        let geometry = FatPathGeometry { fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 4 };
        let mut reads = ReadCompletions::new();
        reads.capture_range(21, 7, 9, geometry, 2, 0, 2048, None).unwrap();
        let claim = reads.claim_next_bounded(4).unwrap();
        assert_eq!(claim.block_read_operation(100), Some(BlockOperation::Read {
            lba: 110, sectors: 4,
        }));
        assert_eq!(reads.complete_sectors(claim, Ok(&[7; 2048])),
            Ok(FatRangeProgress::Complete));
        assert_eq!(reads.next_completion(), Some((21, 0, 2048)));
        let mut output = [0; 2048];
        assert_eq!(reads.copy(21, 0, &mut output), Ok(2048));
        assert_eq!(output, [7; 2048]);

        assert_eq!(ReadSectorClaim { sectors: 2, fetch: SectorFetch::exact(2), request: FatRangeRequest {
            sector: u32::MAX, kind: FatRangeRequestKind::Data,
        }, ..claim }.block_read_operation(100), None);
        assert_eq!(ReadSectorClaim { sectors: 2, fetch: SectorFetch::exact(2), request: FatRangeRequest {
            sector: 1, kind: FatRangeRequestKind::Fat,
        }, ..claim }.block_read_operation(100), Some(BlockOperation::Read { lba: 101, sectors: 2 }));
    }

    #[test]
    fn changed_transport_bound_releases_unentered_claim_before_replanning() {
        let geometry = FatPathGeometry { fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 4 };
        let mut reads = ReadCompletions::new();
        reads.capture_range(11, 7, 9, geometry, 2, 0, 2048, None).unwrap();
        let obsolete = reads.claim_next_bounded(4).unwrap();
        assert_eq!(obsolete.sectors, 4);
        reads.release_unentered(obsolete).unwrap();
        let current = reads.claim_next_bounded(1).unwrap();
        assert_eq!(current.sectors, 1);
        assert_ne!(current.generation, obsolete.generation);
        assert_eq!(reads.complete_sectors(obsolete, Ok(&[1; 2048])),
            Err(ReadError::WrongClaim));
        for expected_sector in 10..14 {
            let claim = if expected_sector == 10 { current }
                else { reads.claim_next_bounded(1).unwrap() };
            assert_eq!(claim.request.sector, expected_sector);
            let progress = reads.complete_sectors(claim, Ok(&[1; 512])).unwrap();
            assert_eq!(progress, if expected_sector == 13 {
                FatRangeProgress::Complete
            } else { FatRangeProgress::Pending });
        }
        assert_eq!(reads.next_completion(), Some((11, 0, 2048)));
    }

    #[test]
    fn later_page_window_reuses_only_verified_chain_of_the_same_mount() {
        let geometry = FatPathGeometry { fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 1 };
        let mut reads = ReadCompletions::new();
        reads.capture_range(11, 7, 9, geometry, 2, 0, 1536, None).unwrap();
        let fat = reads.claim_next().unwrap();
        assert_eq!(fat.request, FatRangeRequest { sector: 1, kind: FatRangeRequestKind::Fat });
        let mut sector = [0; 512];
        sector[8..12].copy_from_slice(&3u32.to_le_bytes());
        sector[12..16].copy_from_slice(&4u32.to_le_bytes());
        reads.complete_sectors(fat, Ok(&sector)).unwrap();
        let data = reads.claim_next().unwrap();
        assert_eq!(data.request.sector, 10);
        assert_eq!(data.sectors, 3);
        reads.complete_sectors(data, Ok(&[2; 1536])).unwrap();
        assert_eq!(reads.next_completion(), Some((11, 0, 1536)));
        reads.ack(11).unwrap();

        reads.capture_range(12, 7, 9, geometry, 2, 1024, 512, None).unwrap();
        let cached = reads.claim_next().unwrap();
        assert_eq!(cached.request, FatRangeRequest { sector: 12,
            kind: FatRangeRequestKind::Data });
        reads.complete_sectors(cached, Ok(&[3; 512])).unwrap();
        assert_eq!(reads.next_completion(), Some((12, 0, 512)));
        reads.ack(12).unwrap();

        reads.capture_range(13, 8, 9, geometry, 2, 1024, 512, None).unwrap();
        let other_mount = reads.claim_next().unwrap();
        assert_eq!(other_mount.request.kind, FatRangeRequestKind::Fat);
    }

    #[test]
    fn corrupt_fat_completion_never_extends_verified_chain() {
        let geometry = FatPathGeometry { fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 1 };
        let mut reads = ReadCompletions::new();
        reads.capture_range(11, 7, 9, geometry, 2, 512, 512, None).unwrap();
        let fat = reads.claim_next().unwrap();
        assert_eq!(fat.request.kind, FatRangeRequestKind::Fat);
        assert_eq!(reads.complete_sectors(fat, Ok(&[0; 512])),
            Ok(FatRangeProgress::Complete));
        assert_eq!(reads.next_completion(), Some((11, STATUS_DATA_ERROR as i32, 0)));
        reads.ack(11).unwrap();

        reads.capture_range(12, 7, 9, geometry, 2, 512, 512, None).unwrap();
        assert_eq!(reads.claim_next().unwrap().request.kind, FatRangeRequestKind::Fat);
    }

    #[test]
    fn settled_sector_exposes_next_queued_read_without_retry_delay() {
        let geometry = FatPathGeometry { fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 1 };
        let mut reads = ReadCompletions::new();
        reads.capture_range(11, 7, 9, geometry, 2, 0, 512, None).unwrap();
        reads.capture_range(12, 7, 10, geometry, 3, 0, 512, None).unwrap();
        let first = reads.claim_next().unwrap();
        assert_eq!(first.irp, 11);
        assert_eq!(reads.complete_sectors(first, Ok(&[1; 512])),
            Ok(FatRangeProgress::Complete));
        let next = reads.claim_next().unwrap();
        assert_eq!(next.irp, 12);
        assert_eq!(next.request.sector, 11);
    }

    /// Each read proves its own chain, but the FAT sector itself comes from the disk once.
    #[test]
    fn files_that_share_a_fat_sector_fetch_it_once_through_the_metadata_cache() {
        let geometry = FatPathGeometry { fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 1 };
        let mut fat = [0; 512];
        fat[8..12].copy_from_slice(&3u32.to_le_bytes()); // first file: clusters 2, 3
        fat[16..20].copy_from_slice(&5u32.to_le_bytes()); // second file: clusters 4, 5
        let mut cache = crate::InstalledMetadataSectorCache::<u64, 4>::new();
        let mut reads = ReadCompletions::new();
        let mut from_disk = Vec::new();
        for (irp, first_cluster) in [(11, 2), (12, 4)] {
            reads.capture_range(irp, 7, irp, geometry, first_cluster, 0, 1024, None).unwrap();
            while let Some(claim) = reads.claim_next() {
                let metadata = claim.installed_fat_metadata_sector();
                let copied = metadata.and_then(|sector| cache.lookup(claim.mount, sector).copied());
                let bytes = copied.unwrap_or_else(|| {
                    from_disk.push(claim.request.sector);
                    if metadata.is_some() { fat } else { [claim.request.sector as u8; 512] }
                });
                if let Some(sector) = metadata { cache.publish(claim.mount, sector, &bytes); }
                reads.complete_sectors(claim, Ok(&bytes.repeat(claim.sectors as usize))).unwrap();
            }
            assert_eq!(reads.next_completion(), Some((irp, 0, 1024)));
            let mut output = [0; 1024];
            reads.copy(irp, 0, &mut output).unwrap();
            assert_eq!(output, [8 + first_cluster as u8; 1024]);
            reads.ack(irp).unwrap();
        }
        assert_eq!(from_disk, [1, 10, 12]);
    }

    /// Geometry of an 8-sector-cluster volume whose clusters 2 and 3 start at sectors 16 and 24.
    fn block_geometry() -> FatPathGeometry {
        FatPathGeometry { fat_start_sector: 1, data_start_sector: 16,
            total_sectors: 1000, sectors_per_cluster: 8 }
    }

    #[test]
    fn a_small_read_fetches_its_whole_block_and_takes_only_its_bytes() {
        let mut reads = ReadCompletions::new();
        reads.capture_range(11, 7, 9, block_geometry(), 2, 1534, 4, None).unwrap();
        let claim = reads.claim_next_bounded(32).unwrap();
        assert_eq!((claim.request.sector, claim.sectors), (18, 2));
        assert_eq!(claim.block_read_operation(100), Some(BlockOperation::Read { lba: 116, sectors: 8 }));
        assert_eq!(claim.shared_data_block(), Some((16, 8)));
        let mut block = [0; 4096];
        block[1534..1538].copy_from_slice(&[1, 2, 3, 4]);
        assert_eq!(reads.complete_sectors(claim, Ok(&block)), Ok(FatRangeProgress::Complete));
        assert_eq!(reads.next_completion(), Some((11, 0, 4)));
        let mut output = [0; 4];
        reads.copy(11, 0, &mut output).unwrap();
        assert_eq!(output, [1, 2, 3, 4]);
    }

    /// The boot volume has one-sector clusters. Its small reads share blocks all the same: a block
    /// is a run of volume sectors, and each read proves which of them belong to its file.
    #[test]
    fn a_block_spans_clusters_and_stays_inside_the_volume() {
        let geometry = FatPathGeometry { fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 30, sectors_per_cluster: 1 };
        let mut reads = ReadCompletions::new();
        reads.capture_range(11, 7, 9, geometry, 13, 0, 76, None).unwrap();
        let claim = reads.claim_next_bounded(32).unwrap();
        assert_eq!((claim.request.sector, claim.sectors), (21, 1));
        assert_eq!(claim.shared_data_block(), Some((18, 8)));
        assert_eq!(claim.block_read_operation(0), Some(BlockOperation::Read { lba: 18, sectors: 8 }));
        reads.complete_sectors(claim, Ok(&[3; 4096])).unwrap();

        // The next block would end at sector 34, past the last one.
        reads.capture_range(12, 7, 9, geometry, 20, 0, 76, None).unwrap();
        let last = reads.claim_next_bounded(32).unwrap();
        assert_eq!(last.request.sector, 28);
        assert_eq!(last.shared_data_block(), None);
        assert_eq!(last.block_read_operation(0), Some(BlockOperation::Read { lba: 28, sectors: 1 }));
    }

    #[test]
    fn a_large_or_bounded_read_keeps_its_exact_sectors() {
        let mut reads = ReadCompletions::new();
        reads.capture_range(11, 7, 9, block_geometry(), 2, 0, 4096, None).unwrap();
        let whole = reads.claim_next_bounded(32).unwrap();
        assert_eq!(whole.shared_data_block(), None);
        assert_eq!(whole.block_read_operation(0), Some(BlockOperation::Read { lba: 16, sectors: 8 }));
        reads.release_unentered(whole).unwrap();
        let bounded = reads.claim_next_bounded(4).unwrap();
        assert_eq!(bounded.shared_data_block(), None);
        assert_eq!(bounded.block_read_operation(0), Some(BlockOperation::Read { lba: 16, sectors: 4 }));
    }

    #[test]
    fn held_sectors_complete_a_read_without_a_disk_claim() {
        let mut reads = ReadCompletions::new();
        reads.capture_range(11, 7, 9, block_geometry(), 2, 4094, 4, Some((5, 4098))).unwrap();
        let mut fat = [0; 512];
        fat[8..12].copy_from_slice(&3u32.to_le_bytes());
        let mut asked = Vec::new();
        let done = reads.complete_from_held(11, |request| {
            asked.push((request.kind, request.sector));
            Some(if request.kind == FatRangeRequestKind::Fat { fat } else { [request.sector as u8; 512] })
        });
        assert_eq!(done, Some((0, alloc::vec![23, 23, 24, 24])));
        assert_eq!(asked.len(), 3);
        // The caller owns the result: nothing is left to publish, commit or acknowledge.
        assert!(!reads.has_outstanding());
        assert!(!reads.needs_backend_service());
    }

    #[test]
    fn a_missing_sector_leaves_the_read_queued_with_its_progress() {
        let mut reads = ReadCompletions::new();
        reads.capture_range(11, 7, 9, block_geometry(), 2, 1534, 4, None).unwrap();
        assert_eq!(reads.complete_from_held(11, |request|
            (request.sector == 18).then_some([5; 512])), None);
        let rest = reads.claim_next_bounded(32).unwrap();
        assert_eq!((rest.irp, rest.request.sector, rest.sectors), (11, 19, 1));
        reads.complete_sectors(rest, Ok(&[6; 4096])).unwrap();
        assert_eq!(reads.next_completion(), Some((11, 0, 4)));
        let mut output = [0; 4];
        reads.copy(11, 0, &mut output).unwrap();
        assert_eq!(output, [5, 5, 6, 6]);
    }

    #[test]
    fn a_corrupt_held_chain_fails_the_read() {
        let mut reads = ReadCompletions::new();
        reads.capture_range(11, 7, 9, block_geometry(), 2, 4096, 4, Some((5, 4100))).unwrap();
        let (status, bytes) = reads.complete_from_held(11, |_| Some([0; 512])).unwrap();
        assert!(status < 0 && bytes.is_empty());
        assert!(!reads.has_outstanding());
    }

    #[test]
    fn later_window_extends_the_index_only_after_new_fat_evidence() {
        let geometry = FatPathGeometry { fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 1 };
        let mut reads = ReadCompletions::new();
        reads.capture_range(11, 7, 9, geometry, 2, 0, 1024, None).unwrap();
        let fat = reads.claim_next().unwrap();
        let mut sector = [0; 512];
        sector[8..12].copy_from_slice(&3u32.to_le_bytes());
        sector[12..16].copy_from_slice(&4u32.to_le_bytes());
        sector[16..20].copy_from_slice(&5u32.to_le_bytes());
        reads.complete_sectors(fat, Ok(&sector)).unwrap();
        let data = reads.claim_next().unwrap();
        reads.complete_sectors(data, Ok(&[2; 1024])).unwrap();
        assert_eq!(reads.next_completion(), Some((11, 0, 1024)));
        reads.ack(11).unwrap();

        reads.capture_range(12, 7, 9, geometry, 2, 1536, 512, None).unwrap();
        let new_tail = reads.claim_next().unwrap();
        assert_eq!(new_tail.request.kind, FatRangeRequestKind::Fat);
        reads.complete_sectors(new_tail, Ok(&sector)).unwrap();
        let data = reads.claim_next().unwrap();
        assert_eq!(data.request.sector, 13);
        reads.complete_sectors(data, Ok(&[3; 512])).unwrap();
        assert_eq!(reads.next_completion(), Some((12, 0, 512)));
        reads.ack(12).unwrap();

        reads.capture_range(13, 7, 9, geometry, 2, 1536, 512, None).unwrap();
        assert_eq!(reads.claim_next().unwrap().request,
            FatRangeRequest { sector: 13, kind: FatRangeRequestKind::Data });
    }

    #[test]
    fn conflicting_concurrent_fat_successor_fails_without_poisoning_index() {
        let geometry = FatPathGeometry { fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 1 };
        let mut reads = ReadCompletions::new();
        reads.capture_range(11, 7, 9, geometry, 2, 512, 512, None).unwrap();
        reads.capture_range(12, 7, 10, geometry, 2, 512, 512, None).unwrap();
        let first = reads.claim_next().unwrap();
        let second = reads.claim_next().unwrap();
        let mut fat = [0; 512];
        fat[8..12].copy_from_slice(&3u32.to_le_bytes());
        reads.complete_sectors(first, Ok(&fat)).unwrap();
        fat[8..12].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(reads.complete_sectors(second, Ok(&fat)),
            Ok(FatRangeProgress::Complete));
        assert_eq!(reads.next_completion(), Some((12, STATUS_DATA_ERROR as i32, 0)));
        reads.ack(12).unwrap();
        let first_data = reads.claim_next().unwrap();
        assert_eq!(first_data.irp, 11);
        reads.complete_sectors(first_data, Ok(&[1; 512])).unwrap();
        assert_eq!(reads.next_completion(), Some((11, 0, 512)));
        reads.ack(11).unwrap();
        reads.capture_range(13, 7, 11, geometry, 2, 512, 512, None).unwrap();
        let retained = reads.claim_next().unwrap();
        assert_eq!(retained.irp, 13);
        assert_eq!(retained.request,
            FatRangeRequest { sector: 11, kind: FatRangeRequestKind::Data });
    }

    #[test]
    fn evicted_chain_can_still_be_read_from_fresh_fat_evidence() {
        let geometry = FatPathGeometry { fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 1 };
        let mut reads = ReadCompletions::new();
        for index in 0..=CHAIN_INDEX_CAP {
            let cluster = 2 + index as u32;
            let irp = 100 + index as u64;
            reads.capture_range(irp, 7, irp, geometry, cluster, 0, 512, None).unwrap();
            let data = reads.claim_next().unwrap();
            reads.complete_sectors(data, Ok(&[1; 512])).unwrap();
            assert_eq!(reads.next_completion(), Some((irp, 0, 512)));
            reads.ack(irp).unwrap();
        }
        assert_eq!(reads.chains.len(), CHAIN_INDEX_CAP);
        assert!(!reads.chains.iter().any(|entry| entry.chain.first_cluster() == 2));
        reads.capture_range(200, 7, 200, geometry, 2, 512, 512, None).unwrap();
        assert_eq!(reads.claim_next().unwrap().request.kind, FatRangeRequestKind::Fat);
    }

    /// A FAT of `clusters` entries in which each file cluster is followed by the next one.
    fn fat_of_adjacent_clusters(clusters: u32) -> Vec<u8> {
        (0..clusters).flat_map(|cluster| (cluster + 1).to_le_bytes()).collect()
    }

    /// The first fault deep inside a DLL on a volume with one-sector clusters: one FAT sector
    /// says where 64 KB are, and each used to be a disk request of its own (#620).
    #[test]
    fn a_walk_to_a_far_page_reads_its_fat_sectors_in_one_request() {
        let geometry = FatPathGeometry { fat_start_sector: 8, data_start_sector: 208,
            total_sectors: 20_000, sectors_per_cluster: 1 };
        let fat = fat_of_adjacent_clusters(200 * 128);
        let page = 3 * 1024 * 1024;
        let mut reads = ReadCompletions::new();
        reads.capture_range(1, 7, 9, geometry, 2, page, 4096, None).unwrap();
        let walk = reads.claim_next_bounded(128).unwrap();
        // The page ends at cluster 2 + 6151, whose predecessor is in the 49th FAT sector.
        assert_eq!((walk.request.kind, walk.request.sector, walk.sectors),
            (FatRangeRequestKind::Fat, 8, 49));
        assert_eq!(walk.block_read_operation(100), Some(BlockOperation::Read {
            lba: 108, sectors: 49 }));
        assert_eq!(walk.shared_data_block(), None);
        assert_eq!(reads.complete_sectors(walk, Ok(&fat[..49 * 512])),
            Ok(FatRangeProgress::Pending));
        let data = reads.claim_next_bounded(128).unwrap();
        assert_eq!((data.request.kind, data.request.sector, data.sectors),
            (FatRangeRequestKind::Data, 208 + 6144, 8));
    }

    #[test]
    fn a_walk_is_bounded_by_the_transfer_and_the_fat_area() {
        let geometry = FatPathGeometry { fat_start_sector: 8, data_start_sector: 208,
            total_sectors: 20_000, sectors_per_cluster: 1 };
        let fat = fat_of_adjacent_clusters(200 * 128);
        let mut reads = ReadCompletions::new();
        reads.capture_range(1, 7, 9, geometry, 2, 3 * 1024 * 1024, 4096, None).unwrap();
        for (first, sectors) in [(8, 32), (40, 17)] {
            let walk = reads.claim_next_bounded(32).unwrap();
            assert_eq!((walk.request.sector, walk.sectors), (first, sectors));
            let from = (first - 8) as usize * 512;
            reads.complete_sectors(walk, Ok(&fat[from..from + sectors as usize * 512])).unwrap();
        }
        assert_eq!(reads.claim_next_bounded(32).unwrap().request.kind, FatRangeRequestKind::Data);

        // A file near the end of the FAT asks for nothing behind it.
        let tight = FatPathGeometry { data_start_sector: 10, total_sectors: 210, ..geometry };
        let mut reads = ReadCompletions::new();
        reads.capture_range(2, 7, 9, tight, 100, 190 * 512, 60 * 512, None).unwrap();
        assert_eq!(reads.claim_next_bounded(32).unwrap().sectors, 2);
    }

    /// A chain need not go forward. Whatever the fetched sectors prove is used, the rest is
    /// asked for from where the chain is.
    #[test]
    fn a_fragmented_file_is_walked_as_far_as_the_fetched_sectors_reach() {
        let geometry = FatPathGeometry { fat_start_sector: 8, data_start_sector: 208,
            total_sectors: 20_000, sectors_per_cluster: 1 };
        let mut fat = fat_of_adjacent_clusters(200 * 128);
        let link = |fat: &mut [u8], from: usize, to: u32|
            fat[from * 4..][..4].copy_from_slice(&to.to_le_bytes());
        // 2..=9, then sector 2, back to sector 0, then far away.
        link(&mut fat, 9, 300);
        link(&mut fat, 309, 20);
        link(&mut fat, 29, 5000);
        let mut reads = ReadCompletions::new();
        reads.capture_range(1, 7, 9, geometry, 2, 0, 400 * 512, None).unwrap();
        let walk = reads.claim_next_bounded(128).unwrap();
        assert_eq!((walk.request.sector, walk.sectors), (8, 4));
        reads.complete_sectors(walk, Ok(&fat[..4 * 512])).unwrap();
        let rest = reads.claim_next_bounded(128).unwrap();
        assert_eq!((rest.request.kind, rest.request.sector), (FatRangeRequestKind::Fat, 8 + 39));
    }

    #[test]
    fn a_loop_behind_the_first_fetched_sector_is_still_corrupt() {
        let geometry = FatPathGeometry { fat_start_sector: 8, data_start_sector: 208,
            total_sectors: 20_000, sectors_per_cluster: 1 };
        let mut fat = fat_of_adjacent_clusters(200 * 128);
        fat[300 * 4..][..4].copy_from_slice(&50u32.to_le_bytes());
        let mut reads = ReadCompletions::new();
        reads.capture_range(1, 7, 9, geometry, 2, 512 * 1024, 4096, None).unwrap();
        let walk = reads.claim_next_bounded(128).unwrap();
        reads.complete_sectors(walk, Ok(&fat[..walk.sectors as usize * 512])).unwrap();
        assert_eq!(reads.next_completion(), Some((1, STATUS_DATA_ERROR as i32, 0)));
    }
}
