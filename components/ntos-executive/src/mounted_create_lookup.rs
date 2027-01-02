//! Pending mounted CREATE metadata lookup. No native I/O or completion pump runs here.

use alloc::vec::Vec;

use nt_fs::{FatDirectoryRecord, FatPathLookup, FatPathProgress, FatPathRequest, FatPathRequestKind, MountedSectorError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CreateLookupError { Invalid, Duplicate, NoCapacity, WrongClaim }

/// The outer result validates the retained claim. The inner result is the sector lookup's
/// terminal outcome, which remains owned by the CREATE entry for File IRP delivery.
pub(crate) type CreateSectorCompletion = Result<Result<FatPathProgress, MountedSectorError>, CreateLookupError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CreateSectorClaim {
    pub irp: u64,
    pub mount: u64,
    pub request: FatPathRequest,
}

pub(crate) struct ResolvedCreate<P> {
    pub irp: u64,
    pub mount: u64,
    pub payload: P,
    pub result: Result<CreateLookupFound, MountedSectorError>,
    pub attribution: CreateLookupAttribution,
    lookup: Option<FatPathLookup>,
}

impl<P> ResolvedCreate<P> {
    /// The same resolved request with its owner replaced by what `convert` makes of it.
    pub fn map<Q>(self, convert: impl FnOnce(P) -> Q) -> ResolvedCreate<Q> {
        ResolvedCreate {
            irp: self.irp,
            mount: self.mount,
            payload: convert(self.payload),
            result: self.result,
            attribution: self.attribution,
            lookup: self.lookup,
        }
    }

    /// The installed directory that holds the looked-up name's final component, from the walk
    /// this CREATE retained. `None` when that directory is absent, or no walk was needed.
    pub fn final_container(&self) -> Option<nt_fs::FatPathContainer> {
        self.lookup.as_ref().and_then(FatPathLookup::final_container)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CreateLookupAttribution {
    pub directory_cache_copies: u64,
    pub fat_cache_copies: u64,
    pub directory_physical_settlements: u64,
    pub fat_physical_settlements: u64,
    /// Exact accepted cached FAT links to the numerically next directory cluster.
    pub cached_contiguous_fat_links: u64,
    /// Subset whose next cluster's FAT entry lies in the same supplied sector.
    pub cached_contiguous_same_fat_sector_links: u64,
}

impl CreateLookupAttribution {
    pub fn copied_cache_completions(&self) -> u64 {
        self.directory_cache_copies.saturating_add(self.fat_cache_copies)
    }

    pub fn physical_settlements(&self) -> u64 {
        self.directory_physical_settlements.saturating_add(self.fat_physical_settlements)
    }
}

#[derive(Clone, Copy)]
enum CompletionSource { Cached, Physical, Unattributed }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CreateLookupFound {
    Path(Option<FatDirectoryRecord>),
    Root,
    DeferredBoot,
}

struct Entry<P> {
    irp: u64,
    mount: u64,
    payload: Option<P>,
    lookup: Option<FatPathLookup>,
    claimed: Option<FatPathRequest>,
    result: Option<Result<CreateLookupFound, MountedSectorError>>,
    attribution: CreateLookupAttribution,
}

pub(crate) struct CreateLookupQueue<P> {
    entries: Vec<Entry<P>>,
}

impl<P> CreateLookupQueue<P> {
    pub const fn new() -> Self { Self { entries: Vec::new() } }

    /// Includes a sector claim, a completed lookup awaiting publication, and a deferred Boot
    /// CREATE. All retain a File IRP that can still wake its caller.
    pub fn has_outstanding(&self) -> bool { !self.entries.is_empty() }

    pub fn has_claimable_sector(&self) -> bool {
        self.entries.iter().find(|entry| entry.claimed.is_none() && entry.result.is_none())
            .is_some_and(|entry| entry.lookup.as_ref().is_some_and(|lookup| lookup.request().is_some()))
    }

    fn phase(entry: &Entry<P>) -> &'static [u8] {
        if entry.claimed.is_some() {
            b"sector-entered"
        } else if matches!(&entry.result, Some(Ok(CreateLookupFound::DeferredBoot))) {
            b"deferred-boot"
        } else if entry.result.is_some() {
            b"resolved"
        } else {
            b"sector-ready"
        }
    }

    pub fn phase_for(&self, irp: u64, mount: u64) -> Option<&'static [u8]> {
        self.entries.iter().find(|entry| entry.irp == irp && entry.mount == mount)
            .map(Self::phase)
    }

    /// Read-only census of the oldest retained CREATE. A resolved or deferred entry has no
    /// claimable sector, even though it still owns a File IRP and can wake its caller.
    pub fn first_state(&self) -> Option<(u64, u64, &'static [u8])> {
        let entry = self.entries.first()?;
        Some((entry.irp, entry.mount, Self::phase(entry)))
    }

    pub fn capture(&mut self, irp: u64, mount: u64, payload: P, lookup: FatPathLookup) -> Result<(), CreateLookupError> {
        if irp == 0 || mount == 0 || lookup.request().is_none() {
            return Err(CreateLookupError::Invalid);
        }
        if self.entries.iter().any(|entry| entry.irp == irp) {
            return Err(CreateLookupError::Duplicate);
        }
        self.entries.try_reserve(1).map_err(|_| CreateLookupError::NoCapacity)?;
        self.entries.push(Entry { irp, mount, payload: Some(payload), lookup: Some(lookup), claimed: None,
            result: None, attribution: CreateLookupAttribution::default() });
        Ok(())
    }

    pub fn capture_resolved_root(&mut self, irp: u64, mount: u64, payload: P)
        -> Result<(), CreateLookupError>
    {
        if irp == 0 || mount == 0 { return Err(CreateLookupError::Invalid); }
        if self.entries.iter().any(|entry| entry.irp == irp) {
            return Err(CreateLookupError::Duplicate);
        }
        self.entries.try_reserve(1).map_err(|_| CreateLookupError::NoCapacity)?;
        self.entries.push(Entry { irp, mount, payload: Some(payload), lookup: None,
            claimed: None, result: Some(Ok(CreateLookupFound::Root)),
            attribution: CreateLookupAttribution::default() });
        Ok(())
    }

    /// A boot-route CREATE waits for exclusive journal ownership to return before it inspects
    /// either the installed FAT tree or the overlay. No sector may be claimed in this state.
    pub fn capture_deferred_boot(&mut self, irp: u64, mount: u64, payload: P)
        -> Result<(), CreateLookupError>
    {
        if irp == 0 || mount == 0 { return Err(CreateLookupError::Invalid); }
        if self.entries.iter().any(|entry| entry.irp == irp) {
            return Err(CreateLookupError::Duplicate);
        }
        self.entries.try_reserve(1).map_err(|_| CreateLookupError::NoCapacity)?;
        self.entries.push(Entry { irp, mount, payload: Some(payload), lookup: None,
            claimed: None, result: Some(Ok(CreateLookupFound::DeferredBoot)),
            attribution: CreateLookupAttribution::default() });
        Ok(())
    }

    /// The physical route changed while a boot CREATE waited for the journal. Convert the
    /// retained owner to a native sector lookup without allocating or changing its identity.
    pub fn activate_deferred_boot(&mut self, irp: u64, mount: u64, lookup: FatPathLookup)
        -> Result<(), CreateLookupError>
    {
        let entry = self.entries.iter_mut().find(|entry| entry.irp == irp && entry.mount == mount)
            .ok_or(CreateLookupError::WrongClaim)?;
        if entry.result != Some(Ok(CreateLookupFound::DeferredBoot)) || entry.claimed.is_some() {
            return Err(CreateLookupError::WrongClaim);
        }
        entry.lookup = Some(lookup);
        entry.result = None;
        Ok(())
    }

    /// Claim one exact request before dispatch. An uncertain native effect retains this claim.
    pub fn claim_next(&mut self) -> Option<CreateSectorClaim> {
        let entry = self.entries.iter_mut().find(|entry| entry.claimed.is_none() && entry.result.is_none())?;
        let request = entry.lookup.as_ref()?.request()?;
        entry.claimed = Some(request);
        Some(CreateSectorClaim { irp: entry.irp, mount: entry.mount, request })
    }

    /// Roll back only a provider refusal proven to have had no native effect.
    pub fn release_unentered(&mut self, claim: CreateSectorClaim) -> Result<(), CreateLookupError> {
        let entry = self.entries.iter_mut().find(|entry| entry.irp == claim.irp && entry.mount == claim.mount)
            .ok_or(CreateLookupError::WrongClaim)?;
        if entry.claimed != Some(claim.request) { return Err(CreateLookupError::WrongClaim); }
        entry.claimed = None;
        Ok(())
    }

    /// Preserve the existing unattributed completion path, including an unentered refusal.
    /// A failure keeps the owner for terminal CREATE completion; no command is replayed.
    pub fn complete(&mut self, claim: CreateSectorClaim, sector: Result<&[u8; 512], MountedSectorError>)
        -> CreateSectorCompletion
    {
        self.complete_attributed(claim, sector, CompletionSource::Unattributed)
    }

    /// The native block owner calls this only after the command has reached an exact
    /// terminal and a pending command has passed strict provider ACK.
    pub fn complete_physical(&mut self, claim: CreateSectorClaim,
        sector: Result<&[u8; 512], MountedSectorError>) -> CreateSectorCompletion
    {
        self.complete_attributed(claim, sector, CompletionSource::Physical)
    }

    /// A copied sector has no provider command or terminal; count it only after the exact
    /// logical claim has been accepted. Physical completions use `complete_physical`.
    pub fn complete_cached(&mut self, claim: CreateSectorClaim,
        sector: Result<&[u8; 512], MountedSectorError>) -> CreateSectorCompletion
    {
        self.complete_attributed(claim, sector, CompletionSource::Cached)
    }

    fn complete_attributed(&mut self, claim: CreateSectorClaim,
        sector: Result<&[u8; 512], MountedSectorError>, source: CompletionSource)
        -> CreateSectorCompletion
    {
        let entry = self.entries.iter_mut().find(|entry| entry.irp == claim.irp && entry.mount == claim.mount)
            .ok_or(CreateLookupError::WrongClaim)?;
        if entry.claimed != Some(claim.request) || entry.result.is_some() {
            return Err(CreateLookupError::WrongClaim);
        }
        let attribution = &mut entry.attribution;
        let counter = match (claim.request.kind, source) {
            (FatPathRequestKind::Directory, CompletionSource::Cached) if sector.is_ok() =>
                Some(&mut attribution.directory_cache_copies),
            (FatPathRequestKind::Fat, CompletionSource::Cached) if sector.is_ok() =>
                Some(&mut attribution.fat_cache_copies),
            (FatPathRequestKind::Directory, CompletionSource::Physical) =>
                Some(&mut attribution.directory_physical_settlements),
            (FatPathRequestKind::Fat, CompletionSource::Physical) =>
                Some(&mut attribution.fat_physical_settlements),
            _ => None,
        };
        if let Some(counter) = counter {
            *counter = counter.saturating_add(1);
        }
        let result = match sector {
            Ok(bytes) => {
                let lookup = entry.lookup.as_mut().ok_or(CreateLookupError::WrongClaim)?;
                let before = if matches!(source, CompletionSource::Cached)
                    && claim.request.kind == FatPathRequestKind::Fat
                {
                    lookup.current_cluster_fat_location()
                } else {
                    None
                };
                let result = lookup.feed(claim.request, bytes).map_err(MountedSectorError::Fat);
                // Only an accepted valid link changes the selected cluster. EOC,
                // corruption, physical/unattributed input and claims that never
                // entered this function contribute no cached-contiguity evidence.
                let contiguous = before.and_then(|(cluster, sector)| {
                    if !matches!(result, Ok(FatPathProgress::Pending))
                        || sector != claim.request.sector
                    {
                        return None;
                    }
                    let (next, next_sector) = lookup.current_cluster_fat_location()?;
                    (cluster.checked_add(1) == Some(next)).then_some(sector == next_sector)
                });
                if let Some(same_sector) = contiguous {
                    entry.attribution.cached_contiguous_fat_links =
                        entry.attribution.cached_contiguous_fat_links.saturating_add(1);
                    if same_sector {
                        entry.attribution.cached_contiguous_same_fat_sector_links =
                            entry.attribution.cached_contiguous_same_fat_sector_links.saturating_add(1);
                    }
                }
                result
            }
            Err(error) => Err(error),
        };
        entry.claimed = None;
        match result {
            Ok(FatPathProgress::Pending) => Ok(Ok(FatPathProgress::Pending)),
            Ok(FatPathProgress::Found) => {
                entry.result = Some(Ok(CreateLookupFound::Path(
                    entry.lookup.as_mut().and_then(FatPathLookup::take_found))));
                Ok(Ok(FatPathProgress::Found))
            }
            Ok(FatPathProgress::NotFound) => {
                entry.result = Some(Ok(CreateLookupFound::Path(None)));
                Ok(Ok(FatPathProgress::NotFound))
            }
            Err(error) => {
                entry.result = Some(Err(error));
                Ok(Err(error))
            }
        }
    }

    pub fn take_resolved(&mut self) -> Option<ResolvedCreate<P>> {
        let index = self.entries.iter().position(|entry| entry.result.is_some())?;
        let mut entry = self.entries.swap_remove(index);
        Some(ResolvedCreate {
            irp: entry.irp,
            mount: entry.mount,
            payload: entry.payload.take()?,
            result: entry.result.take()?,
            attribution: entry.attribution,
            lookup: entry.lookup,
        })
    }

    pub fn attribution(&self, irp: u64, mount: u64) -> Option<CreateLookupAttribution> {
        self.entries.iter().find(|entry| entry.irp == irp && entry.mount == mount)
            .map(|entry| entry.attribution)
    }

    /// A resident dependency was busy before CREATE entered any native effect.
    pub fn restore_resolved(&mut self, resolved: ResolvedCreate<P>) -> Result<(), CreateLookupError> {
        if self.entries.iter().any(|entry| entry.irp == resolved.irp) {
            return Err(CreateLookupError::Duplicate);
        }
        self.entries.try_reserve(1).map_err(|_| CreateLookupError::NoCapacity)?;
        self.entries.push(Entry {
            irp: resolved.irp, mount: resolved.mount, payload: Some(resolved.payload),
            lookup: resolved.lookup, claimed: None, result: Some(resolved.result),
            attribution: resolved.attribution,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nt_fs::{FatPathError, FatPathGeometry};

    fn lookup() -> FatPathLookup {
        FatPathLookup::new(FatPathGeometry {
            fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 1,
        }, 2, b"windows\\system32").unwrap()
    }

    #[test]
    fn exact_claim_is_not_reissued_and_wrong_completion_is_rejected() {
        let mut queue = CreateLookupQueue::new();
        queue.capture(7, 3, 41, lookup()).unwrap();
        let claim = queue.claim_next().unwrap();
        assert_eq!(claim.request.sector, 10);
        assert!(queue.claim_next().is_none());
        assert_eq!(queue.complete(CreateSectorClaim { mount: 4, ..claim }, Ok(&[0; 512])),
            Err(CreateLookupError::WrongClaim));
        assert!(queue.claim_next().is_none());
        assert_eq!(queue.complete(claim, Ok(&[0; 512])), Ok(Ok(FatPathProgress::NotFound)));
        let resolved = queue.take_resolved().unwrap();
        assert_eq!((resolved.irp, resolved.mount, resolved.payload), (7, 3, 41));
        assert_eq!(resolved.result, Ok(CreateLookupFound::Path(None)));
    }

    #[test]
    fn resolved_lookup_keeps_the_directory_of_a_missing_final_component_across_retry() {
        let mut queue = CreateLookupQueue::new();
        queue.capture(9, 3, 43, lookup()).unwrap();
        let root = queue.claim_next().unwrap();
        let mut sector = [0u8; 512];
        sector[..11].copy_from_slice(b"WINDOWS    ");
        sector[11] = 0x10;
        sector[26..28].copy_from_slice(&3u16.to_le_bytes());
        assert_eq!(queue.complete(root, Ok(&sector)), Ok(Ok(FatPathProgress::Pending)));
        let windows = queue.claim_next().unwrap();
        assert_eq!(queue.complete(windows, Ok(&[0; 512])), Ok(Ok(FatPathProgress::NotFound)));
        let resolved = queue.take_resolved().unwrap();
        assert_eq!(resolved.result, Ok(CreateLookupFound::Path(None)));
        let Some(nt_fs::FatPathContainer::Directory(parent)) = resolved.final_container() else {
            panic!("missing system32 is still held by the installed windows directory");
        };
        assert_eq!(parent.first_cluster, 3);
        queue.restore_resolved(resolved).unwrap();
        assert_eq!(queue.take_resolved().unwrap().final_container(),
            Some(nt_fs::FatPathContainer::Directory(parent)));

        // A missing parent has no container; neither does a CREATE that needed no walk.
        queue.capture(10, 3, 44, lookup()).unwrap();
        let root = queue.claim_next().unwrap();
        assert_eq!(queue.complete(root, Ok(&[0; 512])), Ok(Ok(FatPathProgress::NotFound)));
        assert_eq!(queue.take_resolved().unwrap().final_container(), None);
        queue.capture_resolved_root(11, 3, 45).unwrap();
        assert_eq!(queue.take_resolved().unwrap().final_container(), None);
    }

    #[test]
    fn busy_resident_dependency_restores_terminal_lookup_without_replay() {
        let mut queue = CreateLookupQueue::new();
        queue.capture(8, 3, 42, lookup()).unwrap();
        let claim = queue.claim_next().unwrap();
        assert_eq!(queue.complete(claim, Ok(&[0; 512])), Ok(Ok(FatPathProgress::NotFound)));
        let resolved = queue.take_resolved().unwrap();
        queue.restore_resolved(resolved).unwrap();
        assert!(queue.claim_next().is_none());
        assert_eq!(queue.take_resolved().unwrap().payload, 42);
    }

    #[test]
    fn resolved_root_retains_busy_retry_without_a_sector_claim() {
        let mut queue = CreateLookupQueue::new();
        queue.capture_resolved_root(12, 4, 81).unwrap();
        assert_eq!(queue.phase_for(12, 4), Some(b"resolved".as_slice()));
        assert!(queue.claim_next().is_none());
        let resolved = queue.take_resolved().unwrap();
        assert_eq!(resolved.result, Ok(CreateLookupFound::Root));
        queue.restore_resolved(resolved).unwrap();
        assert!(queue.claim_next().is_none());
        assert_eq!(queue.take_resolved().unwrap().payload, 81);
    }

    #[test]
    fn deferred_boot_create_never_claims_a_sector_before_route_activation() {
        let mut queue = CreateLookupQueue::new();
        queue.capture_deferred_boot(21, 7, b"msgina.dll".to_vec()).unwrap();
        assert!(!queue.has_claimable_sector());
        assert_eq!(queue.phase_for(21, 7), Some(b"deferred-boot".as_slice()));
        assert!(queue.claim_next().is_none());
        let resolved = queue.take_resolved().unwrap();
        assert_eq!(resolved.result, Ok(CreateLookupFound::DeferredBoot));
        assert_eq!(resolved.payload, b"msgina.dll");
        queue.restore_resolved(resolved).unwrap();
        assert!(queue.claim_next().is_none());
        assert_eq!(queue.activate_deferred_boot(21, 8, lookup()), Err(CreateLookupError::WrongClaim));
        queue.activate_deferred_boot(21, 7, lookup()).unwrap();
        assert!(queue.has_claimable_sector());
        assert_eq!(queue.phase_for(21, 7), Some(b"sector-ready".as_slice()));
        let claim = queue.claim_next().unwrap();
        assert!(!queue.has_claimable_sector());
        assert_eq!(queue.phase_for(21, 7), Some(b"sector-entered".as_slice()));
        assert_eq!((claim.irp, claim.mount), (21, 7));
        assert!(queue.claim_next().is_none());
    }

    #[test]
    fn exact_create_attributes_acknowledged_cache_and_physical_sectors() {
        let mut queue = CreateLookupQueue::new();
        queue.capture(31, 7, (), lookup()).unwrap();
        let first = queue.claim_next().unwrap();
        assert_eq!(queue.complete_cached(CreateSectorClaim { irp: 32, ..first }, Ok(&[0; 512])),
            Err(CreateLookupError::WrongClaim));
        assert_eq!(queue.attribution(31, 7), Some(CreateLookupAttribution::default()));
        queue.release_unentered(first).unwrap();
        assert_eq!(queue.attribution(31, 7), Some(CreateLookupAttribution::default()));
        let first = queue.claim_next().unwrap();
        let mut root = [0u8; 512];
        root[..11].copy_from_slice(b"WINDOWS    ");
        root[11] = 0x10;
        root[26..28].copy_from_slice(&3u16.to_le_bytes());
        assert_eq!(queue.complete_cached(first, Ok(&root)), Ok(Ok(FatPathProgress::Pending)));
        assert_eq!(queue.attribution(31, 7), Some(CreateLookupAttribution {
            directory_cache_copies: 1, ..CreateLookupAttribution::default()
        }));
        let second = queue.claim_next().unwrap();
        assert_eq!(second.request.sector, 11);
        assert_eq!(queue.complete_physical(CreateSectorClaim { mount: 8, ..second }, Ok(&[0; 512])),
            Err(CreateLookupError::WrongClaim));
        assert_eq!(queue.complete_physical(second, Ok(&[0; 512])), Ok(Ok(FatPathProgress::NotFound)));
        let resolved = queue.take_resolved().unwrap();
        assert_eq!(resolved.attribution,
            CreateLookupAttribution { directory_cache_copies: 1, directory_physical_settlements: 1, ..CreateLookupAttribution::default() });
        queue.restore_resolved(resolved).unwrap();
        assert_eq!(queue.take_resolved().unwrap().attribution,
            CreateLookupAttribution { directory_cache_copies: 1, directory_physical_settlements: 1, ..CreateLookupAttribution::default() },
            "resident retry cannot reattribute a settled physical command");
    }

    #[test]
    fn unentered_refusal_is_not_attributed_to_a_physical_settlement() {
        let mut queue = CreateLookupQueue::new();
        queue.capture(32, 7, (), lookup()).unwrap();
        let refused = queue.claim_next().unwrap();
        assert_eq!(queue.complete(refused, Err(FatPathError::Corrupt.into())),
            Ok(Err(FatPathError::Corrupt.into())));
        assert_eq!(queue.take_resolved().unwrap().attribution,
            CreateLookupAttribution::default());
    }

    #[test]
    fn failed_physical_sector_is_a_terminal_lookup_with_its_exact_claim() {
        let mut queue = CreateLookupQueue::new();
        queue.capture(33, 7, 91, lookup()).unwrap();
        let claim = queue.claim_next().unwrap();
        assert_eq!(queue.complete_physical(CreateSectorClaim { irp: 34, ..claim },
            Err(FatPathError::Corrupt.into())), Err(CreateLookupError::WrongClaim));
        assert_eq!(queue.complete_physical(claim, Err(FatPathError::Corrupt.into())),
            Ok(Err(FatPathError::Corrupt.into())),
            "a terminal sector error must not be reported as a lost claim");
        assert_eq!(queue.complete_physical(claim, Err(FatPathError::Corrupt.into())),
            Err(CreateLookupError::WrongClaim));
        assert!(queue.claim_next().is_none());
        let resolved = queue.take_resolved().unwrap();
        assert_eq!((resolved.irp, resolved.mount, resolved.payload), (33, 7, 91));
        assert_eq!(resolved.result, Err(FatPathError::Corrupt.into()));
        assert_eq!(resolved.attribution, CreateLookupAttribution {
            directory_physical_settlements: 1, ..CreateLookupAttribution::default()
        });
        queue.restore_resolved(resolved).unwrap();
        assert!(queue.claim_next().is_none());
        let retried = queue.take_resolved().unwrap();
        assert_eq!(retried.result, Err(FatPathError::Corrupt.into()));
        assert_eq!(retried.attribution.physical_settlements(), 1);
    }

    #[test]
    fn equal_aggregate_counts_distinguish_directory_and_fat_settlements() {
        // A full deleted directory sector forces the exact FAT-chain request.
        // Cluster 2 links to cluster 3, whose directory ends without the name.
        let deleted = [0xe5; 512];
        let mut fat = [0u8; 512];
        fat[8..12].copy_from_slice(&3u32.to_le_bytes());
        let end = [0u8; 512];
        let mut observations = Vec::new();

        for cached_fat in [false, true] {
            let mut queue = CreateLookupQueue::new();
            queue.capture(41, 7, (), lookup()).unwrap();
            let directory = queue.claim_next().unwrap();
            assert_eq!(directory.request.kind, nt_fs::FatPathRequestKind::Directory);
            let before = queue.attribution(41, 7).unwrap();
            let wrong_kind = CreateSectorClaim {
                request: FatPathRequest { kind: nt_fs::FatPathRequestKind::Fat, ..directory.request },
                ..directory
            };
            assert_eq!(queue.complete_physical(wrong_kind, Ok(&deleted)), Err(CreateLookupError::WrongClaim));
            assert_eq!(queue.attribution(41, 7), Some(before));
            queue.release_unentered(directory).unwrap();
            assert_eq!(queue.attribution(41, 7), Some(before));
            let directory = queue.claim_next().unwrap();
            let result = if cached_fat {
                queue.complete_physical(directory, Ok(&deleted))
            } else {
                queue.complete_cached(directory, Ok(&deleted))
            };
            assert_eq!(result, Ok(Ok(FatPathProgress::Pending)));

            let chain = queue.claim_next().unwrap();
            assert_eq!(chain.request.kind, nt_fs::FatPathRequestKind::Fat);
            let before = queue.attribution(41, 7).unwrap();
            assert_eq!(queue.complete_cached(CreateSectorClaim { mount: 8, ..chain }, Ok(&fat)),
                Err(CreateLookupError::WrongClaim));
            assert_eq!(queue.complete_physical(CreateSectorClaim { irp: 42, ..chain }, Ok(&fat)),
                Err(CreateLookupError::WrongClaim));
            assert_eq!(queue.attribution(41, 7), Some(before));
            let result = if cached_fat {
                queue.complete_cached(chain, Ok(&fat))
            } else {
                queue.complete_physical(chain, Ok(&fat))
            };
            assert_eq!(result, Ok(Ok(FatPathProgress::Pending)));
            assert_eq!(queue.complete_cached(chain, Ok(&fat)), Err(CreateLookupError::WrongClaim));

            let last = queue.claim_next().unwrap();
            assert_eq!(last.request.kind, nt_fs::FatPathRequestKind::Directory);
            assert_eq!(last.request.sector, 11);
            assert_eq!(queue.complete_physical(last, Ok(&end)), Ok(Ok(FatPathProgress::NotFound)));
            let resolved = queue.take_resolved().unwrap();
            assert_eq!(resolved.result, Ok(CreateLookupFound::Path(None)));
            let attribution = resolved.attribution;
            assert_eq!((attribution.copied_cache_completions(), attribution.physical_settlements()), (1, 2));
            assert_eq!(attribution, if cached_fat {
                CreateLookupAttribution { fat_cache_copies: 1, directory_physical_settlements: 2,
                    cached_contiguous_fat_links: 1, cached_contiguous_same_fat_sector_links: 1,
                    ..CreateLookupAttribution::default() }
            } else {
                CreateLookupAttribution { directory_cache_copies: 1,
                    directory_physical_settlements: 1, fat_physical_settlements: 1,
                    ..CreateLookupAttribution::default() }
            });
            queue.restore_resolved(resolved).unwrap();
            assert!(queue.claim_next().is_none());
            assert_eq!(queue.take_resolved().unwrap().attribution, attribution);
            observations.push(attribution);
        }
        assert_ne!(observations[0], observations[1],
            "cache/physical aggregate alone loses the exact Directory vs FAT cost split");
    }

    #[test]
    fn attributed_failed_fat_and_directory_settlements_remain_distinct() {
        let mut observed = Vec::new();
        let error = nt_fs::MountedSectorError::Provider(nt_status::NtStatus::INSUFFICIENT_RESOURCES);
        for fail_fat in [false, true] {
            let mut queue = CreateLookupQueue::new();
            queue.capture(51, 7, (), lookup()).unwrap();
            let mut claim = queue.claim_next().unwrap();
            if fail_fat {
                // An unattributed Directory completion advances the walk but
                // must not claim any cache hit or physical provider settlement.
                assert_eq!(queue.complete(claim, Ok(&[0xe5; 512])), Ok(Ok(FatPathProgress::Pending)));
                claim = queue.claim_next().unwrap();
                assert_eq!(claim.request.kind, nt_fs::FatPathRequestKind::Fat);
            }
            assert_eq!(queue.complete_physical(claim, Err(error)), Ok(Err(error)));
            assert_eq!(queue.complete_physical(claim, Err(error)), Err(CreateLookupError::WrongClaim));
            let resolved = queue.take_resolved().unwrap();
            assert_eq!(resolved.result, Err(error));
            assert_eq!((resolved.attribution.copied_cache_completions(),
                resolved.attribution.physical_settlements()), (0, 1));
            assert_eq!(resolved.attribution, if fail_fat {
                CreateLookupAttribution { fat_physical_settlements: 1,
                    ..CreateLookupAttribution::default() }
            } else {
                CreateLookupAttribution { directory_physical_settlements: 1,
                    ..CreateLookupAttribution::default() }
            });
            observed.push(resolved.attribution);
        }
        assert_ne!(observed[0], observed[1],
            "an entered terminal provider error is attributed to its actual request kind");
    }

    #[test]
    fn cached_error_and_unentered_refusal_do_not_claim_sector_counts() {
        let error = nt_fs::MountedSectorError::Fat(FatPathError::Corrupt);
        for cached in [false, true] {
            let mut queue = CreateLookupQueue::new();
            queue.capture(61, 7, (), lookup()).unwrap();
            let directory = queue.claim_next().unwrap();
            assert_eq!(queue.complete(directory, Ok(&[0xe5; 512])), Ok(Ok(FatPathProgress::Pending)));
            let fat = queue.claim_next().unwrap();
            assert_eq!(fat.request.kind, nt_fs::FatPathRequestKind::Fat);
            let result = if cached {
                queue.complete_cached(fat, Err(error))
            } else {
                queue.complete(fat, Err(error))
            };
            assert_eq!(result, Ok(Err(error)));
            assert_eq!(queue.take_resolved().unwrap().attribution, CreateLookupAttribution::default());
        }
    }

    fn chain_lookup(start: u32) -> FatPathLookup {
        FatPathLookup::new(FatPathGeometry {
            fat_start_sector: 1, data_start_sector: 10,
            total_sectors: 1000, sectors_per_cluster: 1,
        }, start, b"missing").unwrap()
    }

    fn fat_link(start: u32, next: u32) -> [u8; 512] {
        let mut bytes = [0u8; 512];
        let offset = (start as usize % 128) * 4;
        bytes[offset..offset + 4].copy_from_slice(&next.to_le_bytes());
        bytes
    }

    fn chain_walk(start: u32, next: u32, cached: bool) -> CreateLookupAttribution {
        let mut queue = CreateLookupQueue::new();
        queue.capture(71, 9, (), chain_lookup(start)).unwrap();
        let first = queue.claim_next().unwrap();
        assert_eq!(first.request.kind, nt_fs::FatPathRequestKind::Directory);
        assert_eq!(first.request.sector, 10 + start - 2);
        assert_eq!(queue.complete_physical(first, Ok(&[0xe5; 512])), Ok(Ok(FatPathProgress::Pending)));
        let fat = queue.claim_next().unwrap();
        assert_eq!(fat.request.kind, nt_fs::FatPathRequestKind::Fat);
        assert_eq!(fat.request.sector, 1 + start / 128);
        let bytes = fat_link(start, next);
        let before = queue.attribution(71, 9).unwrap();
        assert_eq!(queue.complete_cached(CreateSectorClaim { mount: 10, ..fat }, Ok(&bytes)),
            Err(CreateLookupError::WrongClaim));
        assert_eq!(queue.attribution(71, 9), Some(before));
        let completed = if cached {
            queue.complete_cached(fat, Ok(&bytes))
        } else {
            queue.complete_physical(fat, Ok(&bytes))
        };
        assert_eq!(completed, Ok(Ok(FatPathProgress::Pending)));
        assert_eq!(queue.complete_cached(fat, Ok(&bytes)), Err(CreateLookupError::WrongClaim));
        let directory = queue.claim_next().unwrap();
        assert_eq!(directory.request.kind, nt_fs::FatPathRequestKind::Directory);
        assert_eq!(directory.request.sector, 10 + next - 2);
        assert_eq!(queue.complete_physical(directory, Ok(&[0; 512])), Ok(Ok(FatPathProgress::NotFound)));
        let resolved = queue.take_resolved().unwrap();
        assert_eq!(resolved.result, Ok(CreateLookupFound::Path(None)));
        let attribution = resolved.attribution;
        queue.restore_resolved(resolved).unwrap();
        assert!(queue.claim_next().is_none());
        assert_eq!(queue.take_resolved().unwrap().attribution, attribution);
        attribution
    }

    #[test]
    fn cached_fat_link_attribution_distinguishes_contiguous_from_fragmented_directory() {
        let contiguous = chain_walk(2, 3, true);
        let fragmented = chain_walk(2, 4, true);
        for attribution in [contiguous, fragmented] {
            assert_eq!((attribution.fat_cache_copies, attribution.directory_physical_settlements), (1, 2));
        }
        assert_ne!(contiguous, fragmented,
            "accepted cached FAT link to an adjacent cluster permits only measured contiguity");
        assert_eq!((contiguous.cached_contiguous_fat_links,
            contiguous.cached_contiguous_same_fat_sector_links), (1, 1));
        assert_eq!((fragmented.cached_contiguous_fat_links,
            fragmented.cached_contiguous_same_fat_sector_links), (0, 0));
    }

    #[test]
    fn contiguous_cached_link_attribution_distinguishes_fat_sector_boundary() {
        let same = chain_walk(2, 3, true);
        let crossing = chain_walk(127, 128, true);
        for attribution in [same, crossing] {
            assert_eq!((attribution.fat_cache_copies, attribution.directory_physical_settlements), (1, 2));
        }
        assert_ne!(same, crossing,
            "adjacent clusters do not imply the next FAT entry lies in the same cached sector");
        assert_eq!((same.cached_contiguous_fat_links,
            same.cached_contiguous_same_fat_sector_links), (1, 1));
        assert_eq!((crossing.cached_contiguous_fat_links,
            crossing.cached_contiguous_same_fat_sector_links), (1, 0));
    }

    #[test]
    fn cached_eoc_corrupt_cycle_and_physical_links_are_not_cached_contiguous_evidence() {
        for (next, expected) in [
            (0x0fff_ffff, Ok(FatPathProgress::NotFound)),
            (2, Err(FatPathError::Corrupt.into())),
        ] {
            let mut queue = CreateLookupQueue::new();
            queue.capture(72, 9, (), chain_lookup(2)).unwrap();
            let first = queue.claim_next().unwrap();
            assert_eq!(queue.complete_physical(first, Ok(&[0xe5; 512])), Ok(Ok(FatPathProgress::Pending)));
            let fat = queue.claim_next().unwrap();
            assert_eq!(queue.complete_cached(fat, Ok(&fat_link(2, next))), Ok(expected));
            let resolved = queue.take_resolved().unwrap();
            assert_eq!(resolved.attribution, CreateLookupAttribution {
                directory_physical_settlements: 1, fat_cache_copies: 1,
                ..CreateLookupAttribution::default()
            });
        }
        assert_eq!(chain_walk(2, 3, false), CreateLookupAttribution {
            directory_physical_settlements: 2, fat_physical_settlements: 1,
            ..CreateLookupAttribution::default()
        });
    }

    #[test]
    fn authenticated_physical_failure_retains_provider_status_and_exact_claim() {
        let mut queue = CreateLookupQueue::new();
        queue.capture(35, 7, 92, lookup()).unwrap();
        let claim = queue.claim_next().unwrap();
        let failure = nt_fs::MountedSectorError::Provider(
            nt_status::NtStatus::INSUFFICIENT_RESOURCES);
        assert_eq!(queue.complete_physical(CreateSectorClaim { mount: 8, ..claim },
            Err(failure)), Err(CreateLookupError::WrongClaim));
        assert_eq!(queue.complete_physical(claim, Err(failure)), Ok(Err(failure)));
        assert_eq!(queue.complete_physical(claim, Err(failure)),
            Err(CreateLookupError::WrongClaim));
        let resolved = queue.take_resolved().unwrap();
        assert_eq!(resolved.result, Err(failure));
        assert_eq!(resolved.attribution.physical_settlements(), 1);
        queue.restore_resolved(resolved).unwrap();
        assert_eq!(queue.take_resolved().unwrap().result, Err(failure));
        assert!(queue.claim_next().is_none());
    }
}
