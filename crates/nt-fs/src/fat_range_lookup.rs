//! Resumable FAT file-range reads over exact caller-supplied sectors.

use crate::cluster_runs::ClusterRuns;
use crate::{FatPathError, FatPathGeometry};

const EOC: u32 = 0x0fff_fff8;
const BAD: u32 = 0x0fff_fff7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatRangeRequestKind { Data, Fat }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FatRangeRequest { pub sector: u32, pub kind: FatRangeRequestKind }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FatRangeProgress { Pending, Complete }

/// A verified prefix of one immutable installed file's FAT chain. Only successful cursor
/// completions can extend it; a new range may resume from any proven cluster.
pub struct FatVerifiedChain {
    geometry: FatPathGeometry,
    first_cluster: u32,
    clusters: ClusterRuns,
}

impl FatVerifiedChain {
    pub fn new(geometry: FatPathGeometry, first_cluster: u32) -> Result<Self, FatPathError> {
        let cursor = FatRangeLookup::new(geometry, first_cluster, 0, 1)?;
        Ok(Self { geometry, first_cluster, clusters: cursor.visited })
    }

    pub fn absorb(&mut self, cursor: &FatRangeLookup) -> Result<(), FatPathError> {
        if self.geometry != cursor.geometry || cursor.first_cluster() != self.first_cluster {
            return Err(FatPathError::Invalid);
        }
        if cursor.visited.is_prefix_of(&self.clusters) { return Ok(()); }
        if !self.clusters.is_prefix_of(&cursor.visited) { return Err(FatPathError::Corrupt); }
        self.clusters = cursor.visited.prefix(cursor.visited.len())
            .ok_or(FatPathError::NoCapacity)?;
        Ok(())
    }

    pub fn lookup(&self, offset: u32, length: usize) -> Result<FatRangeLookup, FatPathError> {
        let mut cursor = FatRangeLookup::new(self.geometry, self.first_cluster, offset, length)?;
        cursor.visited = self.clusters.prefix(cursor.needed_clusters)
            .ok_or(FatPathError::NoCapacity)?;
        Ok(cursor)
    }

    pub fn geometry(&self) -> FatPathGeometry { self.geometry }
    pub fn first_cluster(&self) -> u32 { self.first_cluster }
    pub fn len(&self) -> usize { self.clusters.len() }
}

/// Resolves every cluster of the range first, then asks for its data. All of the data is then
/// known to be adjacent or not before the first data command.
pub struct FatRangeLookup {
    geometry: FatPathGeometry,
    /// The file's proven clusters, from its first one.
    visited: ClusterRuns,
    /// Clusters from the file's first one through the last one of the range.
    needed_clusters: usize,
    /// File offset of the next byte.
    position: u64,
    remaining: usize,
    written: usize,
}

impl FatRangeLookup {
    pub fn new(geometry: FatPathGeometry, first_cluster: u32, offset: u32, length: usize)
        -> Result<Self, FatPathError>
    {
        let cluster_bytes = geometry.sectors_per_cluster.checked_mul(512)
            .filter(|bytes| *bytes != 0).ok_or(FatPathError::Invalid)?;
        let clusters = geometry.total_sectors.checked_sub(geometry.data_start_sector)
            .map(|sectors| sectors / geometry.sectors_per_cluster)
            .ok_or(FatPathError::Invalid)?;
        let fat_sectors = clusters.checked_add(2).and_then(|count| count.checked_mul(4))
            .map(|bytes| bytes.div_ceil(512)).ok_or(FatPathError::Invalid)?;
        if length == 0 || geometry.fat_start_sector >= geometry.data_start_sector
            || geometry.data_start_sector >= geometry.total_sectors
            || geometry.fat_start_sector.checked_add(fat_sectors)
                .is_none_or(|end| end > geometry.data_start_sector)
            || first_cluster < 2 || first_cluster.checked_sub(2).is_none_or(|index| index >= clusters)
            || offset / cluster_bytes >= clusters
        { return Err(FatPathError::Invalid); }
        let last_byte = u64::from(offset).checked_add(length as u64 - 1)
            .ok_or(FatPathError::Invalid)?;
        let mut visited = ClusterRuns::new();
        if !visited.push(first_cluster) { return Err(FatPathError::NoCapacity); }
        Ok(Self {
            geometry, visited,
            needed_clusters: (last_byte / u64::from(cluster_bytes)) as usize + 1,
            position: u64::from(offset), remaining: length, written: 0,
        })
    }

    pub fn request(&self) -> Option<FatRangeRequest> {
        if self.is_complete() { return None; }
        let (sector, limit, kind) = if self.visited.len() < self.needed_clusters {
            (self.next_fat_sector()?, self.geometry.data_start_sector, FatRangeRequestKind::Fat)
        } else {
            let (index, sector_in_cluster) = self.data_position();
            let sector = self.geometry.data_start_sector.checked_add(
                self.visited.get(index)?.checked_sub(2)?
                    .checked_mul(self.geometry.sectors_per_cluster)?
            )?.checked_add(sector_in_cluster)?;
            (sector, self.geometry.total_sectors, FatRangeRequestKind::Data)
        };
        (sector < limit).then_some(FatRangeRequest { sector, kind })
    }

    /// The FAT sector that holds the successor of the last proven cluster.
    fn next_fat_sector(&self) -> Option<u32> {
        self.geometry.fat_start_sector.checked_add(self.visited.last()?.checked_mul(4)? / 512)
    }

    /// Chain index of the cluster that holds the next byte, and the sector within it.
    fn data_position(&self) -> (usize, u32) {
        let sector = self.position / 512;
        let per_cluster = u64::from(self.geometry.sectors_per_cluster);
        ((sector / per_cluster) as usize, (sector % per_cluster) as u32)
    }

    /// Number of physically adjacent file-data sectors that the range still needs from here.
    /// The caller still retains the exact first request until completion.
    pub fn contiguous_data_sectors(&self, max: u32) -> Option<u32> {
        if max == 0 || self.request()?.kind != FatRangeRequestKind::Data { return None; }
        let skip = (self.position % 512) as usize;
        // Split before adding: `remaining + skip` can overflow usize for a large request.
        let needed = self.remaining / 512 + (self.remaining % 512 + skip).div_ceil(512);
        let limit = max.min(u32::try_from(needed).unwrap_or(u32::MAX));
        let (index, sector_in_cluster) = self.data_position();
        let adjacent = u32::try_from(self.visited.adjacent_from(index)).unwrap_or(u32::MAX);
        let count = adjacent.saturating_mul(self.geometry.sectors_per_cluster) - sector_in_cluster;
        Some(count.min(limit))
    }

    /// Number of FAT sectors the walk needs from here if the file goes on without a gap. Where
    /// it does not, the walk uses what it can and asks again.
    pub fn fat_walk_sectors(&self, max: u32) -> Option<u32> {
        let request = self.request()?;
        if max == 0 || request.kind != FatRangeRequestKind::Fat { return None; }
        let from = self.visited.last()?;
        let links = u32::try_from(self.needed_clusters - self.visited.len()).unwrap_or(u32::MAX);
        let sectors = from.saturating_add(links - 1) / 128 - from / 128 + 1;
        Some(sectors.min(max).min(self.geometry.data_start_sector - request.sector))
    }

    /// Follow the chain through consecutive FAT sectors, of which `request` names the first.
    pub fn feed_fat_walk(&mut self, request: FatRangeRequest, sectors: &[[u8; 512]])
        -> Result<FatRangeProgress, FatPathError>
    {
        if sectors.is_empty() || request.kind != FatRangeRequestKind::Fat
            || self.request() != Some(request)
        { return Err(FatPathError::WrongRequest); }
        while self.visited.len() < self.needed_clusters {
            let Some(held) = self.next_fat_sector()
                .and_then(|sector| sector.checked_sub(request.sector))
                .and_then(|index| sectors.get(index as usize))
            else { break };
            self.follow_fat_entry(held)?;
        }
        Ok(FatRangeProgress::Pending)
    }

    /// Feed an exact contiguous data read. Validate the whole transfer before changing the
    /// cursor or caller-owned output, so a malformed completion cannot publish a prefix.
    pub fn feed_contiguous_data(&mut self, request: FatRangeRequest, bytes: &[u8],
        output: &mut [u8]) -> Result<FatRangeProgress, FatPathError>
    {
        let count = u32::try_from(bytes.len() / 512).map_err(|_| FatPathError::WrongRequest)?;
        if bytes.is_empty() || bytes.len() % 512 != 0
            || request.kind != FatRangeRequestKind::Data
            || self.request() != Some(request)
            || self.contiguous_data_sectors(count) != Some(count)
            || output.len() < self.written + self.remaining
        { return Err(FatPathError::WrongRequest); }
        let bytes = &bytes[(self.position % 512) as usize..];
        let amount = self.remaining.min(bytes.len());
        output[self.written..self.written + amount].copy_from_slice(&bytes[..amount]);
        self.written += amount;
        self.remaining -= amount;
        self.position += amount as u64;
        Ok(if self.is_complete() { FatRangeProgress::Complete } else { FatRangeProgress::Pending })
    }

    pub fn feed(&mut self, request: FatRangeRequest, bytes: &[u8; 512], output: &mut [u8])
        -> Result<FatRangeProgress, FatPathError>
    {
        if request.kind == FatRangeRequestKind::Data {
            return self.feed_contiguous_data(request, bytes, output);
        }
        if output.len() < self.written + self.remaining { return Err(FatPathError::WrongRequest); }
        self.feed_fat_walk(request, core::slice::from_ref(bytes))
    }

    /// Prove the successor of the last proven cluster from the FAT sector that holds it.
    fn follow_fat_entry(&mut self, bytes: &[u8; 512]) -> Result<(), FatPathError> {
        let byte = (self.visited.last().ok_or(FatPathError::Invalid)? as usize % 128) * 4;
        let next = u32::from_le_bytes(bytes[byte..byte + 4].try_into().unwrap()) & 0x0fff_ffff;
        let clusters = (self.geometry.total_sectors - self.geometry.data_start_sector)
            / self.geometry.sectors_per_cluster;
        if next >= EOC || next == BAD
            || next.checked_sub(2).is_none_or(|index| index >= clusters)
            || self.visited.contains(next)
        { return Err(FatPathError::Corrupt); }
        if self.visited.push(next) { Ok(()) } else { Err(FatPathError::NoCapacity) }
    }

    pub fn written(&self) -> usize { self.written }
    pub fn geometry(&self) -> FatPathGeometry { self.geometry }
    pub fn first_cluster(&self) -> u32 {
        self.visited.get(0).expect("a cursor starts at a cluster")
    }
    pub fn verified_len(&self) -> usize { self.visited.len() }
    pub fn verified_runs(&self) -> usize { self.visited.runs() }
    pub fn is_complete(&self) -> bool { self.remaining == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn geometry() -> FatPathGeometry {
        FatPathGeometry { fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 2 }
    }

    #[test]
    fn sector_claim_is_exact_and_range_output_is_owned_by_caller() {
        let mut cursor = FatRangeLookup::new(geometry(), 2, 510, 6).unwrap();
        let mut output = [0; 6];
        let first = cursor.request().unwrap();
        assert_eq!(first, FatRangeRequest { sector: 10, kind: FatRangeRequestKind::Data });
        assert_eq!(cursor.feed(FatRangeRequest { sector: 11, ..first }, &[1; 512], &mut output),
            Err(FatPathError::WrongRequest));
        let mut sector = [0; 512];
        sector[510..].copy_from_slice(&[1, 2]);
        assert_eq!(cursor.feed(first, &sector, &mut output), Ok(FatRangeProgress::Pending));
        let second = cursor.request().unwrap();
        assert_eq!(second.sector, 11);
        sector[..4].copy_from_slice(&[3, 4, 5, 6]);
        assert_eq!(cursor.feed(second, &sector, &mut output), Ok(FatRangeProgress::Complete));
        assert_eq!(output, [1, 2, 3, 4, 5, 6]);
        assert!(cursor.request().is_none());
    }

    #[test]
    fn skips_unneeded_data_with_fat_hops_and_rejects_cycle() {
        let mut cursor = FatRangeLookup::new(geometry(), 2, 1024, 1).unwrap();
        let mut output = [0; 1];
        let fat = cursor.request().unwrap();
        assert_eq!(fat, FatRangeRequest { sector: 1, kind: FatRangeRequestKind::Fat });
        let mut sector = [0; 512];
        sector[8..12].copy_from_slice(&3u32.to_le_bytes());
        cursor.feed(fat, &sector, &mut output).unwrap();
        assert_eq!(cursor.request().unwrap().sector, 12);
        assert_eq!(cursor.feed(cursor.request().unwrap(), &[9; 512], &mut output),
            Ok(FatRangeProgress::Complete));
        assert_eq!(output, [9]);

        let mut cyclic = FatRangeLookup::new(geometry(), 2, 2048, 1).unwrap();
        sector[12..16].copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(cyclic.feed(cyclic.request().unwrap(), &sector, &mut output),
            Err(FatPathError::Corrupt));
    }

    /// Feed the FAT sector `cursor` asks for, with the given (cluster, successor) entries.
    fn feed_fat(cursor: &mut FatRangeLookup, output: &mut [u8], links: &[(usize, u32)])
        -> Result<FatRangeProgress, FatPathError>
    {
        let mut fat = [0; 512];
        for &(cluster, next) in links {
            fat[cluster % 128 * 4..][..4].copy_from_slice(&next.to_le_bytes());
        }
        let request = cursor.request().unwrap();
        assert_eq!(request.kind, FatRangeRequestKind::Fat);
        cursor.feed(request, &fat, output)
    }

    /// Feed all adjacent data the cursor wants next; returns its first sector and the count.
    fn feed_data(cursor: &mut FatRangeLookup, output: &mut [u8], byte: u8) -> (u32, u32) {
        let request = cursor.request().unwrap();
        let count = cursor.contiguous_data_sectors(32).expect("a data request");
        let bytes = alloc::vec![byte; count as usize * 512];
        cursor.feed_contiguous_data(request, &bytes, output).unwrap();
        (request.sector, count)
    }

    fn one_sector_clusters() -> FatPathGeometry {
        FatPathGeometry { sectors_per_cluster: 1, ..geometry() }
    }

    #[test]
    fn adjacent_clusters_are_one_fat_sector_and_one_data_command() {
        let mut cursor = FatRangeLookup::new(one_sector_clusters(), 2, 0, 4 * 512).unwrap();
        let mut output = [0; 4 * 512];
        assert_eq!(cursor.contiguous_data_sectors(32), None, "the clusters come first");
        feed_fat(&mut cursor, &mut output, &[(2, 3), (3, 4), (4, 5)]).unwrap();
        assert_eq!(feed_data(&mut cursor, &mut output, 1), (10, 4));
        assert!(cursor.is_complete());
        assert_eq!(output, [1; 4 * 512]);
    }

    #[test]
    fn a_nonadjacent_cluster_starts_another_command() {
        let mut cursor = FatRangeLookup::new(geometry(), 2, 0, 7 * 512).unwrap();
        let mut output = [0; 7 * 512];
        feed_fat(&mut cursor, &mut output, &[(2, 3), (3, 7), (7, 5)]).unwrap();
        assert_eq!(feed_data(&mut cursor, &mut output, 1), (10, 4));
        assert_eq!(feed_data(&mut cursor, &mut output, 2), (20, 2));
        assert_eq!(feed_data(&mut cursor, &mut output, 3), (16, 1));
        assert!(cursor.is_complete());
        assert_eq!(output[..2048], [1; 2048]);
        assert_eq!(output[2048..3072], [2; 1024]);
        assert_eq!(output[3072..], [3; 512]);
    }

    #[test]
    fn verified_file_chain_starts_later_range_without_rewalking_earlier_fat() {
        let mut first = FatRangeLookup::new(one_sector_clusters(), 2, 0, 3 * 512).unwrap();
        let mut output = [0; 3 * 512];
        feed_fat(&mut first, &mut output, &[(2, 3), (3, 4)]).unwrap();

        let mut chain = FatVerifiedChain::new(one_sector_clusters(), 2).unwrap();
        chain.absorb(&first).unwrap();
        let later = chain.lookup(2 * 512, 512).unwrap();
        assert_eq!(later.request(), Some(FatRangeRequest { sector: 12,
            kind: FatRangeRequestKind::Data }));
        assert_eq!(later.contiguous_data_sectors(32), Some(1));
        let earlier = chain.lookup(0, 1024).unwrap();
        assert_eq!(earlier.contiguous_data_sectors(32), Some(2));

        let beyond = chain.lookup(3 * 512, 512).unwrap();
        assert_eq!(beyond.request(), Some(FatRangeRequest { sector: 1,
            kind: FatRangeRequestKind::Fat }), "unverified tail still requires FAT I/O");

        let mut extended = chain.lookup(512, 3 * 512).unwrap();
        assert_eq!(feed_fat(&mut extended, &mut output, &[(4, 2)]),
            Err(FatPathError::Corrupt), "a later loop into the shared prefix remains corrupt");
    }

    #[test]
    fn a_chain_that_leaves_the_fat_sector_asks_for_the_next_one() {
        let mut cursor = FatRangeLookup::new(geometry(), 127, 0, 5 * 512).unwrap();
        let mut output = [0; 5 * 512];
        let first = cursor.request().unwrap();
        assert_eq!(first, FatRangeRequest { sector: 1, kind: FatRangeRequestKind::Fat });
        feed_fat(&mut cursor, &mut output, &[(127, 128)]).unwrap();
        assert_eq!(cursor.request(), Some(FatRangeRequest {
            sector: 2, kind: FatRangeRequestKind::Fat,
        }));
        assert_eq!(cursor.feed(first, &[0; 512], &mut output), Err(FatPathError::WrongRequest));
        feed_fat(&mut cursor, &mut output, &[(128, 129)]).unwrap();
        assert_eq!(feed_data(&mut cursor, &mut output, 1), (260, 5));
        assert!(cursor.is_complete());
    }

    #[test]
    fn adjacent_cluster_batch_stops_at_the_caller_command_limit() {
        let mut cursor = FatRangeLookup::new(one_sector_clusters(), 2, 0, 40 * 512).unwrap();
        let mut output = [0; 40 * 512];
        let links: Vec<_> = (2..42).map(|cluster| (cluster, cluster as u32 + 1)).collect();
        feed_fat(&mut cursor, &mut output, &links).unwrap();
        assert_eq!(feed_data(&mut cursor, &mut output, 2), (10, 32));
        assert_eq!(feed_data(&mut cursor, &mut output, 3), (42, 8));
        assert!(cursor.is_complete());
    }

    #[test]
    fn batches_only_the_data_the_range_needs() {
        let mut cursor = FatRangeLookup::new(geometry(), 2, 510, 5).unwrap();
        assert_eq!(cursor.contiguous_data_sectors(32), Some(2));
        assert_eq!(cursor.contiguous_data_sectors(1), Some(1));
        let mut bytes = [0; 1024];
        bytes[510..515].copy_from_slice(&[1, 2, 3, 4, 5]);
        let mut output = [0; 5];
        let first = cursor.request().unwrap();
        assert_eq!(cursor.feed_contiguous_data(first, &bytes, &mut output),
            Ok(FatRangeProgress::Complete));
        assert_eq!(output, [1, 2, 3, 4, 5]);
    }

    #[test]
    fn malformed_batch_does_not_change_cursor_or_output() {
        let mut cursor = FatRangeLookup::new(geometry(), 2, 0, 1024).unwrap();
        let request = cursor.request().unwrap();
        assert_eq!(request.kind, FatRangeRequestKind::Data);
        let mut output = [9; 1024];
        for bytes in [&[1; 511][..], &[1; 1536][..], &[][..]] {
            assert_eq!(cursor.feed_contiguous_data(request, bytes, &mut output),
                Err(FatPathError::WrongRequest));
            assert_eq!(cursor.request(), Some(request));
            assert_eq!(cursor.written(), 0);
            assert!(output.iter().all(|byte| *byte == 9));
        }
        let wrong = FatRangeRequest { sector: request.sector + 1, ..request };
        assert_eq!(cursor.feed_contiguous_data(wrong, &[1; 512], &mut output),
            Err(FatPathError::WrongRequest));
        assert_eq!(cursor.request(), Some(request));
    }

    #[test]
    fn a_range_past_the_largest_offset_is_invalid() {
        assert_eq!(FatRangeLookup::new(geometry(), 2, 510, usize::MAX).err(),
            Some(FatPathError::Invalid));
    }
}
