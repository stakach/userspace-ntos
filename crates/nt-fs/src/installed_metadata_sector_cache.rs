//! Bounded copies of installed-volume metadata sectors under an explicit mutation fence.

#[derive(Clone, Copy)]
struct Entry<K> {
    identity: K,
    sector: u32,
    bytes: [u8; 512],
}

/// Keeps exact completed sector bytes outside a provider's reusable DMA buffer.
///
/// `K` must identify the physical mount generation. The provider route must either be part of
/// `K` or be authenticated and phase-fenced by the caller before every lookup and publication.
/// Callers may publish only a successful, exact 512-byte read after the provider terminal and
/// acknowledgement have been authenticated. Failed or uncertain reads must retain their owner
/// and must never call `publish`. Callers must invalidate before any possible installed-layer
/// mutation and before transferring write authority to another provider. Snapshot/WAL sectors
/// and writable file data do not belong in this cache.
pub struct InstalledMetadataSectorCache<K: Copy + Eq, const N: usize> {
    /// Every slot before `len` is occupied. An entry keeps its slot until it is evicted.
    entries: [Option<Entry<K>>; N],
    /// The occupied slots, least recently used first.
    order: [u16; N],
    len: usize,
}

impl<K: Copy + Eq, const N: usize> InstalledMetadataSectorCache<K, N> {
    pub const fn new() -> Self {
        const { assert!(N <= 1 << 16, "a slot number must fit the order list") };
        Self { entries: [const { None }; N], order: [0; N], len: 0 }
    }

    /// Drop all bytes before mount replacement or any possible installed-layer mutation.
    pub fn invalidate(&mut self) {
        for entry in &mut self.entries[..self.len] {
            *entry = None;
        }
        self.len = 0;
    }

    /// Whether a new sector would require an eviction. A miss here may still be a first read;
    /// capacity alone cannot distinguish a cold sector from one previously evicted.
    pub fn is_full(&self) -> bool { N != 0 && self.len == N }

    /// Return only a copied sector from the caller-authenticated mounted route.
    pub fn lookup(&mut self, identity: K, sector: u32) -> Option<&[u8; 512]> {
        let slot = self.used_now(identity, sector)?;
        self.entries[slot].as_ref().map(|entry| &entry.bytes)
    }

    /// Return a copied sector; fetch exactly once on a miss. The caller's fetch closure must
    /// return success only after exact physical completion and owner retirement. An error or
    /// uncertain result is never published. The caller must fence every possible write first.
    pub fn read_or_fetch<E>(
        &mut self, identity: K, sector: u32,
        fetch: impl FnOnce(u32, &mut [u8; 512]) -> Result<(), E>,
    ) -> Result<[u8; 512], E> {
        if let Some(bytes) = self.lookup(identity, sector) {
            return Ok(*bytes);
        }
        let mut bytes = [0; 512];
        fetch(sector, &mut bytes)?;
        self.publish(identity, sector, &bytes);
        Ok(bytes)
    }

    /// Publish a copied sector after its exact authenticated completion and acknowledgement.
    /// Returns true only when a different sector was evicted to make room.
    pub fn publish(&mut self, identity: K, sector: u32, bytes: &[u8; 512]) -> bool {
        if N == 0 { return false; }
        if let Some(slot) = self.used_now(identity, sector) {
            self.entries[slot].as_mut().unwrap().bytes.copy_from_slice(bytes);
            return false;
        }
        let evicted = self.len == N;
        if evicted {
            self.order.rotate_left(1);
        } else {
            self.order[self.len] = self.len as u16;
            self.len += 1;
        }
        let slot = usize::from(self.order[self.len - 1]);
        self.entries[slot] = Some(Entry { identity, sector, bytes: *bytes });
        evicted
    }

    /// Find a sector's slot and make it the most recently used. The search starts with the
    /// newest: look-ups come in runs over the same few sectors.
    fn used_now(&mut self, identity: K, sector: u32) -> Option<usize> {
        let position = self.order[..self.len].iter().rposition(|&slot| {
            self.entries[usize::from(slot)].as_ref()
                .is_some_and(|entry| entry.identity == identity && entry.sector == sector)
        })?;
        self.order[position..self.len].rotate_left(1);
        Some(usize::from(self.order[self.len - 1]))
    }
}

impl<K: Copy + Eq, const N: usize> Default for InstalledMetadataSectorCache<K, N> {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hit_moves_no_sector_bytes() {
        let mut cache = InstalledMetadataSectorCache::<u64, 8>::new();
        for sector in 0..8 {
            cache.publish(1, sector, &[sector as u8; 512]);
        }
        let place = |cache: &mut InstalledMetadataSectorCache<u64, 8>, sector| {
            cache.lookup(1, sector).unwrap().as_ptr() as usize
        };
        let before: [usize; 8] = core::array::from_fn(|sector| place(&mut cache, sector as u32));
        let after: [usize; 8] = core::array::from_fn(|n| place(&mut cache, (n as u32 * 3) % 8));
        for n in 0..8 {
            assert_eq!(after[n], before[(n * 3) % 8]);
            assert!(!before[..n].contains(&before[n]), "sectors take turns in one slot");
        }
    }

    #[test]
    fn the_least_recently_used_sector_leaves_first() {
        let mut cache = InstalledMetadataSectorCache::<u64, 8>::new();
        let mut model = alloc::vec::Vec::<u32>::new();
        let mut seed = 7u32;
        for step in 0..4000 {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            let sector = (seed >> 16) % 13;
            let cached = model.iter().position(|&known| known == sector);
            let expected = [sector as u8; 512];
            assert_eq!(cache.lookup(1, sector), cached.map(|_| &expected), "step {step}");
            if let Some(index) = cached {
                model.remove(index);
            } else {
                assert_eq!(cache.publish(1, sector, &expected), model.len() == 8);
                if model.len() == 8 {
                    model.remove(0);
                }
            }
            model.push(sector);
            if step % 997 == 0 {
                cache.invalidate();
                model.clear();
            }
        }
    }

    #[test]
    fn copied_metadata_requires_the_exact_mount_and_provider_generation() {
        let mut cache = InstalledMetadataSectorCache::<(u64, u64), 2>::new();
        let mut provider_bytes = [0x5a; 512];
        assert!(!cache.publish((7, 11), 42, &provider_bytes));
        provider_bytes.fill(0);

        assert_eq!(cache.lookup((7, 11), 42), Some(&[0x5a; 512]));
        assert_eq!(cache.lookup((8, 11), 42), None);
        assert_eq!(cache.lookup((7, 12), 42), None);
        assert_eq!(cache.lookup((7, 11), 43), None);
        cache.invalidate();
        assert_eq!(cache.lookup((7, 11), 42), None);
    }
}
