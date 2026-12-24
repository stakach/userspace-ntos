//! Files whose contents stay in free clusters of the installed FAT volume.
//!
//! The writable volume keeps file contents in memory, which is no use to a paging file. The
//! installed layer never changes while it is mounted, so clusters its FAT calls free are unused
//! disk space. A paging file's contents are worthless after a restart, so the space needs neither
//! a FAT update nor a journal: the runs are simply this mount's to use.
//!
//! The queue owns each accepted request until the I/O manager acknowledges its completion. The
//! caller moves the sectors.

use alloc::vec::Vec;

use crate::{FatPathGeometry, STATUS_DATA_ERROR, STATUS_DISK_FULL};

const SECTOR: usize = 512;
const SECTORS_PER_PAGE: u32 = 8;
const FAT_ENTRIES_PER_SECTOR: u32 = 128;
const STATUS_SUCCESS: u32 = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskFileError {
    /// The request does not describe whole pages of the file, or its identity is in use.
    Invalid,
    NoCapacity,
    /// The claim is not the one this queue has outstanding.
    WrongClaim,
}

/// Adjacent sectors, counted from the start of the volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectorRun {
    pub first: u32,
    pub sectors: u32,
}

impl SectorRun {
    fn contains(self, sector: u32) -> bool {
        sector.checked_sub(self.first).is_some_and(|within| within < self.sectors)
    }

    pub fn covers(self, other: SectorRun) -> bool {
        other.sectors != 0
            && other
                .first
                .checked_sub(self.first)
                .and_then(|within| within.checked_add(other.sectors))
                .is_some_and(|end| end <= self.sectors)
    }
}

/// Looks for one run of free clusters, from the end of the volume down: the formatter fills a
/// volume from the start, so its free space is at the end.
struct FreeRunSearch {
    geometry: FatPathGeometry,
    wanted: u32,
    /// Clusters numbered from here up have been looked at.
    unseen_end: u32,
    /// Free clusters directly above `unseen_end`.
    free: u32,
}

enum SearchStep {
    More,
    Found(SectorRun),
    Exhausted,
}

impl FreeRunSearch {
    fn new(geometry: FatPathGeometry, sectors: u32) -> Option<Self> {
        let per_cluster = geometry.sectors_per_cluster;
        let clusters = geometry
            .total_sectors
            .checked_sub(geometry.data_start_sector)?
            .checked_div(per_cluster)?;
        let unseen_end = clusters.checked_add(2)?;
        let last_fat_sector =
            geometry.fat_start_sector.checked_add((unseen_end - 1) / FAT_ENTRIES_PER_SECTOR)?;
        (sectors != 0 && clusters != 0 && last_fat_sector < geometry.data_start_sector).then_some(
            Self { geometry, wanted: sectors.div_ceil(per_cluster), unseen_end, free: 0 },
        )
    }

    /// The FAT sectors that describe the next clusters down.
    fn request(&self, max: u32) -> SectorRun {
        let last = (self.unseen_end - 1) / FAT_ENTRIES_PER_SECTOR;
        let sectors = (last + 1).min(max.max(1));
        SectorRun { first: self.geometry.fat_start_sector + last + 1 - sectors, sectors }
    }

    fn cluster_sector(&self, cluster: u32) -> u32 {
        self.geometry.data_start_sector + (cluster - 2) * self.geometry.sectors_per_cluster
    }

    fn feed(&mut self, at: SectorRun, bytes: &[u8], taken: impl Fn(u32) -> bool) -> SearchStep {
        let lowest = (at.first - self.geometry.fat_start_sector) * FAT_ENTRIES_PER_SECTOR;
        while self.unseen_end > lowest.max(2) {
            let cluster = self.unseen_end - 1;
            let entry = (cluster - lowest) as usize * 4;
            let value = u32::from_le_bytes(bytes[entry..entry + 4].try_into().unwrap());
            self.unseen_end = cluster;
            if value & 0x0fff_ffff != 0 || taken(self.cluster_sector(cluster)) {
                self.free = 0;
                continue;
            }
            self.free += 1;
            if self.free == self.wanted {
                return SearchStep::Found(SectorRun {
                    first: self.cluster_sector(cluster),
                    sectors: self.wanted * self.geometry.sectors_per_cluster,
                });
            }
        }
        if self.unseen_end <= 2 { SearchStep::Exhausted } else { SearchStep::More }
    }
}

struct DiskFile {
    id: u64,
    runs: Vec<SectorRun>,
}

impl DiskFile {
    fn sectors(&self) -> u32 {
        self.runs.iter().map(|run| run.sectors).sum()
    }

    /// The longest single transfer at `sector` of the file.
    fn locate(&self, mut sector: u32, wanted: u32) -> Option<SectorRun> {
        for run in &self.runs {
            if sector < run.sectors {
                return Some(SectorRun {
                    first: run.first + sector,
                    sectors: wanted.min(run.sectors - sector),
                });
            }
            sector -= run.sectors;
        }
        None
    }
}

enum Work {
    Read { sector: u32, bytes: Vec<u8> },
    Write { sector: u32, bytes: Vec<u8> },
    Grow { end_of_file: u64, search: FreeRunSearch },
    /// The space is bound; the file system has yet to record the new size.
    Grown { end_of_file: u64 },
}

struct Request {
    irp: u64,
    file: u64,
    work: Work,
    sectors_done: u32,
    claimed: Option<DiskFileClaim>,
    status: Option<u32>,
    published: bool,
}

impl Request {
    fn length(&self) -> usize {
        match &self.work {
            Work::Read { bytes, .. } | Work::Write { bytes, .. } => bytes.len(),
            Work::Grow { .. } | Work::Grown { .. } => 0,
        }
    }
}

/// One transfer the caller must carry out and then settle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskFileClaim {
    pub irp: u64,
    pub run: SectorRun,
    pub write: bool,
    generation: u64,
}

#[derive(Default)]
pub struct DiskFileQueue {
    files: Vec<DiskFile>,
    requests: Vec<Request>,
    generation: u64,
}

impl DiskFileQueue {
    pub const fn new() -> Self {
        Self { files: Vec::new(), requests: Vec::new(), generation: 0 }
    }

    /// Give a file disk contents. It has no space until it is grown.
    pub fn add_file(&mut self, id: u64) -> Result<(), DiskFileError> {
        if self.is_file(id) {
            return Err(DiskFileError::Invalid);
        }
        self.files.try_reserve(1).map_err(|_| DiskFileError::NoCapacity)?;
        self.files.push(DiskFile { id, runs: Vec::new() });
        Ok(())
    }

    pub fn is_file(&self, id: u64) -> bool {
        self.files.iter().any(|file| file.id == id)
    }

    /// Free the file's space. Refused while a request still names the file.
    pub fn remove_file(&mut self, id: u64) -> Result<(), DiskFileError> {
        if self.requests.iter().any(|request| request.file == id) {
            return Err(DiskFileError::Invalid);
        }
        self.files.retain(|file| file.id != id);
        Ok(())
    }

    /// Whether a transfer stays inside one bound run, so it cannot touch the installed volume.
    pub fn owns(&self, run: SectorRun) -> bool {
        self.files.iter().flat_map(|file| &file.runs).any(|bound| bound.covers(run))
    }

    pub fn has_outstanding(&self) -> bool {
        !self.requests.is_empty()
    }

    fn admit(&mut self, irp: u64, file: u64, work: Work) -> Result<(), DiskFileError> {
        if irp == 0 || self.requests.iter().any(|request| request.irp == irp) {
            return Err(DiskFileError::Invalid);
        }
        self.requests.try_reserve(1).map_err(|_| DiskFileError::NoCapacity)?;
        self.requests.push(Request {
            irp, file, work, sectors_done: 0, claimed: None, status: None, published: false,
        });
        Ok(())
    }

    /// The first sector of a whole-page transfer that lies inside the file.
    fn transfer_start(&self, file: u64, offset: u64, length: usize) -> Result<u32, DiskFileError> {
        let file = self.files.iter().find(|item| item.id == file).ok_or(DiskFileError::Invalid)?;
        let page = SECTORS_PER_PAGE as usize * SECTOR;
        let end = offset.checked_add(length as u64).ok_or(DiskFileError::Invalid)?;
        if length == 0 || length % page != 0 || offset % page as u64 != 0
            || end > u64::from(file.sectors()) * SECTOR as u64
        {
            return Err(DiskFileError::Invalid);
        }
        u32::try_from(offset / SECTOR as u64).map_err(|_| DiskFileError::Invalid)
    }

    pub fn read(&mut self, irp: u64, file: u64, offset: u64, length: usize)
        -> Result<(), DiskFileError>
    {
        let sector = self.transfer_start(file, offset, length)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(length).map_err(|_| DiskFileError::NoCapacity)?;
        bytes.resize(length, 0);
        self.admit(irp, file, Work::Read { sector, bytes })
    }

    pub fn write(&mut self, irp: u64, file: u64, offset: u64, data: &[u8])
        -> Result<(), DiskFileError>
    {
        let sector = self.transfer_start(file, offset, data.len())?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(data.len()).map_err(|_| DiskFileError::NoCapacity)?;
        bytes.extend_from_slice(data);
        self.admit(irp, file, Work::Write { sector, bytes })
    }

    /// Make the file at least `end_of_file` bytes long. It never gives space back.
    pub fn grow(&mut self, irp: u64, file: u64, end_of_file: u64, geometry: FatPathGeometry)
        -> Result<(), DiskFileError>
    {
        let held = self.files.iter().find(|item| item.id == file)
            .ok_or(DiskFileError::Invalid)?.sectors();
        // One search per file at a time, so two of them cannot both size it from `held`.
        if self.requests.iter().any(|request| request.file == file
            && matches!(request.work, Work::Grow { .. } | Work::Grown { .. }))
        {
            return Err(DiskFileError::Invalid);
        }
        let page = u64::from(SECTORS_PER_PAGE) * SECTOR as u64;
        let sectors = u32::try_from(end_of_file.div_ceil(page) * u64::from(SECTORS_PER_PAGE))
            .map_err(|_| DiskFileError::Invalid)?;
        let work = match sectors.checked_sub(held).filter(|more| *more != 0) {
            None => Work::Grown { end_of_file },
            Some(more) => Work::Grow {
                end_of_file,
                search: FreeRunSearch::new(geometry, page_multiple(more, geometry)?)
                    .ok_or(DiskFileError::Invalid)?,
            },
        };
        self.admit(irp, file, work)
    }

    pub fn has_claimable(&self) -> bool {
        self.requests.iter().any(Self::claimable)
    }

    fn claimable(request: &Request) -> bool {
        request.claimed.is_none() && request.status.is_none()
            && !matches!(request.work, Work::Grown { .. })
    }

    /// Hand out the oldest request's next transfer, of at most `max_sectors`.
    pub fn claim(&mut self, max_sectors: u32) -> Option<DiskFileClaim> {
        let request = self.requests.iter_mut().find(|request| Self::claimable(request))?;
        let (run, write) = match &request.work {
            Work::Grow { search, .. } => (search.request(max_sectors), false),
            Work::Read { sector, bytes } | Work::Write { sector, bytes } => {
                let left = (bytes.len() / SECTOR) as u32 - request.sectors_done;
                let run = self.files.iter().find(|file| file.id == request.file)?
                    .locate(sector + request.sectors_done, left.min(max_sectors.max(1)))?;
                (run, matches!(request.work, Work::Write { .. }))
            }
            Work::Grown { .. } => return None,
        };
        self.generation = self.generation.checked_add(1)?;
        let claim = DiskFileClaim { irp: request.irp, run, write, generation: self.generation };
        request.claimed = Some(claim);
        Some(claim)
    }

    fn claimed(&mut self, claim: DiskFileClaim) -> Result<usize, DiskFileError> {
        self.requests.iter().position(|request| request.claimed == Some(claim))
            .ok_or(DiskFileError::WrongClaim)
    }

    /// The bytes a claimed write must put on the disk.
    pub fn write_input(&self, claim: DiskFileClaim) -> Option<&[u8]> {
        let request = self.requests.iter().find(|request| request.claimed == Some(claim))?;
        let Work::Write { bytes, .. } = &request.work else { return None; };
        let start = request.sectors_done as usize * SECTOR;
        bytes.get(start..start + claim.run.sectors as usize * SECTOR)
    }

    /// The transfer never started; it can be claimed again.
    pub fn release_unentered(&mut self, claim: DiskFileClaim) -> Result<(), DiskFileError> {
        let index = self.claimed(claim)?;
        self.requests[index].claimed = None;
        Ok(())
    }

    /// Settle a transfer. A read brings the sectors it asked for; a write brings none.
    pub fn complete(&mut self, claim: DiskFileClaim, result: Result<&[u8], u32>)
        -> Result<(), DiskFileError>
    {
        let index = self.claimed(claim)?;
        let expected = if claim.write { 0 } else { claim.run.sectors as usize * SECTOR };
        let result = result.and_then(|bytes| {
            (bytes.len() == expected).then_some(bytes).ok_or(STATUS_DATA_ERROR)
        });
        let request = &mut self.requests[index];
        request.claimed = None;
        let bytes = match result {
            Ok(bytes) => bytes,
            Err(status) => {
                request.status = Some(status);
                return Ok(());
            }
        };
        let start = request.sectors_done as usize * SECTOR;
        match &mut request.work {
            Work::Read { bytes: output, .. } => {
                output[start..start + expected].copy_from_slice(bytes);
                request.sectors_done += claim.run.sectors;
            }
            Work::Write { .. } => request.sectors_done += claim.run.sectors,
            Work::Grow { end_of_file, search } => {
                let files = &self.files;
                let step = search.feed(claim.run, bytes, |sector| {
                    files.iter().flat_map(|file| &file.runs).any(|run| run.contains(sector))
                });
                match step {
                    SearchStep::More => {}
                    SearchStep::Exhausted => request.status = Some(STATUS_DISK_FULL),
                    SearchStep::Found(run) => {
                        let end_of_file = *end_of_file;
                        let runs = &mut self.files.iter_mut()
                            .find(|file| file.id == request.file)
                            .expect("a file outlives its requests").runs;
                        if runs.try_reserve(1).is_err() {
                            request.status = Some(crate::STATUS_INSUFFICIENT_RESOURCES);
                        } else {
                            runs.push(run);
                            request.work = Work::Grown { end_of_file };
                        }
                    }
                }
                return Ok(());
            }
            Work::Grown { .. } => return Err(DiskFileError::WrongClaim),
        }
        if request.sectors_done as usize * SECTOR == request.length() {
            request.status = Some(STATUS_SUCCESS);
        }
        Ok(())
    }

    /// A file that has its space and waits for the file system to record its size.
    pub fn grown(&self) -> Option<(u64, u64, u64)> {
        self.requests.iter().find_map(|request| match request.work {
            Work::Grown { end_of_file } if request.status.is_none() =>
                Some((request.irp, request.file, end_of_file)),
            _ => None,
        })
    }

    /// The file system answered a [`Self::grown`] file with `status`.
    pub fn finish_grow(&mut self, irp: u64, status: u32) -> Result<(), DiskFileError> {
        let request = self.requests.iter_mut()
            .find(|request| request.irp == irp && request.status.is_none()
                && matches!(request.work, Work::Grown { .. }))
            .ok_or(DiskFileError::Invalid)?;
        request.status = Some(status);
        Ok(())
    }

    /// The next finished request as (IRP, status, bytes moved). Each is reported once.
    pub fn next_completion(&mut self) -> Option<(u64, u32, usize)> {
        let request = self.requests.iter_mut()
            .find(|request| request.status.is_some() && !request.published)?;
        request.published = true;
        let status = request.status?;
        Some((request.irp, status, if status == STATUS_SUCCESS { request.length() } else { 0 }))
    }

    pub fn owns_irp(&self, irp: u64) -> bool {
        self.requests.iter().any(|request| request.irp == irp)
    }

    /// Copy a finished read's bytes from `offset`.
    pub fn copy(&self, irp: u64, offset: usize, output: &mut [u8]) -> Result<usize, DiskFileError> {
        let request = self.requests.iter()
            .find(|request| request.irp == irp && request.published)
            .ok_or(DiskFileError::Invalid)?;
        let bytes: &[u8] = match (&request.work, request.status) {
            (Work::Read { bytes, .. }, Some(STATUS_SUCCESS)) => bytes,
            _ => &[],
        };
        let rest = bytes.get(offset..).ok_or(DiskFileError::Invalid)?;
        let length = rest.len().min(output.len());
        output[..length].copy_from_slice(&rest[..length]);
        Ok(length)
    }

    /// The I/O manager has the completion; the request is over.
    pub fn acknowledge(&mut self, irp: u64) -> Result<(), DiskFileError> {
        let index = self.requests.iter()
            .position(|request| request.irp == irp && request.published)
            .ok_or(DiskFileError::Invalid)?;
        self.requests.swap_remove(index);
        Ok(())
    }
}

/// The least number of sectors, at least `sectors`, that is whole clusters and whole pages, so
/// that no page is split between two runs.
fn page_multiple(sectors: u32, geometry: FatPathGeometry) -> Result<u32, DiskFileError> {
    let unit = geometry.sectors_per_cluster.max(SECTORS_PER_PAGE);
    if !geometry.sectors_per_cluster.is_power_of_two() {
        return Err(DiskFileError::Invalid);
    }
    sectors.checked_next_multiple_of(unit).ok_or(DiskFileError::Invalid)
}

#[cfg(test)]
#[path = "disk_backed_file_tests.rs"]
mod tests;
