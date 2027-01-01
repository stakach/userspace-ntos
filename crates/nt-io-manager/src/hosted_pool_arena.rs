//! The allocator of a hosted driver's pool: one contiguous chain of blocks, some of them free.
//!
//! Every block has a 16-byte header: its capacity, then its generation while allocated or the
//! address of the next free block while free. The free list is in address order. A free joins the
//! block with free neighbours, so space cut up by small requests becomes whole again, and a
//! request can take any part of a free block. Callers hold the pool lock for every operation.
//!
//! The capacity word also says whether the root has records of the block (`ROOT_KNOWS`). The root
//! sets the mark when it looks at a live block or allocates one. A free clears it.
//!
//! Some readers walk the header chain without the lock. For them the chain stays valid after
//! every single store: new headers are written before the store that makes them reachable, and
//! joining is one store that skips headers without changing them. `generation` moves before any
//! freed space is handed out again, so an unchanged value proves a walk read no reused header.

use super::hosted_pool_range::{
    header_capacity, walk_hosted_pool_allocation, HostedPoolAllocation, ROOT_KNOWS,
};

/// Offset of the end of the used part. It never decreases.
pub const USED_OFFSET: u64 = 0;
/// Offset of the address of the first free block, or zero.
pub const FREE_HEAD_OFFSET: u64 = 8;
/// Offset of the number of allocations made, which is also the newest block's generation.
pub const GENERATION_OFFSET: u64 = 0x20;

const HEADER: u64 = 16;
/// The least space worth keeping as a separate free block: a header and 16 bytes.
const LEAST_BLOCK: u64 = HEADER + 16;
const PAGE: u64 = 0x1000;
/// Requests of at least this size get complete pages of their own.
const PAGE_ALIGNED_MIN: u64 = 0x10000;

/// Loads and stores of 64-bit words by offset from the start of the pool.
pub trait HostedPoolMemory {
    fn read(&self, offset: u64) -> u64;
    fn write(&mut self, offset: u64, value: u64);
    /// Load the end of the used part, with everything stored before it was published.
    fn used(&self) -> u64;
    /// Publish a new end of the used part after the headers below it.
    fn publish_used(&mut self, used: u64);
}

/// What an address names in the pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedPoolBlockState {
    Live,
    /// The address lies in a free block, which may have been joined with others since.
    Free,
    /// The address is not the start of a block.
    NotABlock,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedPoolFreeError {
    AlreadyFree,
    NotABlock,
    /// The headers or the free list contradict each other. Nothing was changed.
    Corrupt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedPoolAllocateError {
    NoRoom,
    /// The headers or the free list contradict each other. Nothing was changed.
    Corrupt,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HostedPoolUsage {
    pub used: u64,
    pub free: u64,
    pub largest_free: u64,
    pub free_blocks: u64,
}

#[derive(Clone, Copy)]
struct FreeBlock {
    block: HostedPoolAllocation,
    /// Offset of the next free block, or zero.
    next: u64,
}

impl FreeBlock {
    fn end(&self) -> u64 {
        self.block.base + self.block.capacity
    }
}

/// How a request divides a free block.
#[derive(Clone, Copy)]
struct Carve {
    /// Capacity left in the block's own header when the payload starts further on.
    leading: Option<u64>,
    payload: HostedPoolAllocation,
    trailing: Option<HostedPoolAllocation>,
}

struct Target {
    state: HostedPoolBlockState,
    block: HostedPoolAllocation,
    previous: Option<FreeBlock>,
}

struct Scan {
    /// The first free block with room for the request, the free block before it, and its division.
    fit: Option<(Option<u64>, FreeBlock, Carve)>,
    target: Option<Target>,
    /// The first free block after the target.
    after_target: Option<FreeBlock>,
    last_free: Option<u64>,
    usage: HostedPoolUsage,
}

/// The pool seen through `memory`. Free links hold the driver's own addresses, from `address`.
pub struct HostedPoolArena<M> {
    memory: M,
    address: u64,
    bytes: u64,
    data_offset: u64,
}

fn round_up(value: u64, to: u64) -> Option<u64> {
    Some(value.checked_add(to - 1)? & !(to - 1))
}

/// The base of the block after one that ends at `end`.
fn base_after(end: u64) -> Option<u64> {
    round_up(end, HEADER)?.checked_add(HEADER)
}

/// Divide a free block for `size` bytes, or `None` if they do not fit.
fn carve(block: HostedPoolAllocation, size: u64) -> Option<Carve> {
    let end = block.base.checked_add(block.capacity)?;
    let large = size >= PAGE_ALIGNED_MIN;
    let payload = if large && block.base & (PAGE - 1) != 0 {
        round_up(block.base.checked_add(LEAST_BLOCK)?, PAGE)?
    } else {
        block.base
    };
    let available = end.checked_sub(payload)?;
    // A large request owns complete pages. A small one may take a block that just holds it.
    let wanted = round_up(size, if large { PAGE } else { HEADER })?;
    if size > available || (large && wanted > available) {
        return None;
    }
    let divides = available.checked_sub(wanted).is_some_and(|rest| rest >= LEAST_BLOCK);
    let capacity = if divides { wanted } else { available };
    if large && capacity != wanted {
        return None;
    }
    let after = payload + capacity;
    Some(Carve {
        leading: (payload != block.base).then(|| payload - HEADER - block.base),
        payload: HostedPoolAllocation { base: payload, capacity },
        trailing: divides.then(|| HostedPoolAllocation {
            base: after + HEADER,
            capacity: end - after - HEADER,
        }),
    })
}

impl<M: HostedPoolMemory> HostedPoolArena<M> {
    pub fn new(memory: M, address: u64, bytes: u64, data_offset: u64) -> Self {
        Self { memory, address, bytes, data_offset }
    }

    /// Allocate `size` bytes and return their address. The block's generation is new.
    pub fn allocate(&mut self, size: u64) -> Result<u64, HostedPoolAllocateError> {
        if size == 0 {
            return Err(HostedPoolAllocateError::NoRoom);
        }
        let scan = self.scan(None, Some(size)).ok_or(HostedPoolAllocateError::Corrupt)?;
        let payload = match scan.fit {
            Some((previous, free, carve)) => self.take(previous, free, carve),
            None => self.extend(size, scan.last_free),
        };
        payload.map(|payload| self.address + payload).ok_or(HostedPoolAllocateError::NoRoom)
    }

    /// Allocate for the root, which keeps records of the block.
    pub fn allocate_known(&mut self, size: u64) -> Result<u64, HostedPoolAllocateError> {
        let address = self.allocate(size)?;
        self.mark(address - self.address);
        Ok(address)
    }

    /// The generation of the live block at `address` if the root has records of it. This needs
    /// no lock: the block's header is reached through a chain that is valid after every store,
    /// a free clears the mark, and the mark was set while the block was live.
    pub fn known_generation(&self, address: u64) -> Option<u64> {
        let offset = address.checked_sub(self.address)?;
        loop {
            let made = self.memory.read(GENERATION_OFFSET);
            let found = walk_hosted_pool_allocation(
                self.bytes, self.used()?, self.data_offset, offset, 1,
                |header| Some(self.memory.read(header)),
            )
            .filter(|block| block.base == offset)
            .filter(|block| self.memory.read(block.base - 16) & ROOT_KNOWS != 0)
            .map(|block| self.memory.read(block.base - 8));
            if self.memory.read(GENERATION_OFFSET) == made {
                return found;
            }
        }
    }

    /// What `address` names, for the root. A live block is marked, since the root may record it.
    /// A block that already has the mark needs no lock.
    pub fn look_at(&mut self, address: u64) -> Option<HostedPoolBlockState> {
        if self.known_generation(address).is_some() {
            return Some(HostedPoolBlockState::Live);
        }
        let state = self.state(address)?;
        if state == HostedPoolBlockState::Live {
            self.mark(address - self.address);
        }
        Some(state)
    }

    /// Free a live block the root has never looked at. False changes nothing: the root must
    /// decide about the block, or report what is wrong with the address.
    pub fn free_private(&mut self, address: u64) -> bool {
        self.free_admitted(address, |header| header & ROOT_KNOWS == 0) == Ok(true)
    }

    /// The capacity of a live block the root has never looked at.
    pub fn private_capacity(&self, address: u64) -> Option<u64> {
        if self.state(address)? != HostedPoolBlockState::Live {
            return None;
        }
        let header = self.memory.read(address - self.address - 16);
        (header & ROOT_KNOWS == 0).then_some(header_capacity(header))
    }

    fn mark(&mut self, base: u64) {
        let header = self.memory.read(base - 16);
        self.memory.write(base - 16, header | ROOT_KNOWS);
    }

    /// Return a block to the pool and join it with the free blocks beside it.
    pub fn free(&mut self, address: u64) -> Result<(), HostedPoolFreeError> {
        self.free_admitted(address, |_| true).map(|_| ())
    }

    /// Free a live block if `admit` accepts its capacity word.
    fn free_admitted(
        &mut self,
        address: u64,
        admit: impl Fn(u64) -> bool,
    ) -> Result<bool, HostedPoolFreeError> {
        let offset = address.checked_sub(self.address).ok_or(HostedPoolFreeError::NotABlock)?;
        let scan = self.scan(Some(offset), None).ok_or(HostedPoolFreeError::Corrupt)?;
        let Some(Target { state, block, previous }) = scan.target else {
            return Err(HostedPoolFreeError::NotABlock);
        };
        match state {
            HostedPoolBlockState::Live => {}
            HostedPoolBlockState::Free => return Err(HostedPoolFreeError::AlreadyFree),
            HostedPoolBlockState::NotABlock => return Err(HostedPoolFreeError::NotABlock),
        }
        if !admit(self.memory.read(block.base - 16)) {
            return Ok(false);
        }
        let mut end = block.base + block.capacity;
        let mut next = scan.after_target.map_or(0, |after| after.block.base);
        if let Some(after) = scan.after_target {
            if base_after(end) == Some(after.block.base) {
                end = after.end();
                next = after.next;
            }
        }
        match previous.filter(|prior| base_after(prior.end()) == Some(block.base)) {
            Some(prior) => {
                self.write_link(prior.block.base, next);
                self.memory.write(prior.block.base - 16, end - prior.block.base);
            }
            None => {
                self.write_link(block.base, next);
                self.memory.write(block.base - 16, end - block.base);
                self.link_from(previous.map(|prior| prior.block.base), block.base);
            }
        }
        Ok(true)
    }

    /// What `address` names, or `None` if the pool's records contradict each other.
    pub fn state(&self, address: u64) -> Option<HostedPoolBlockState> {
        let Some(offset) = address.checked_sub(self.address) else {
            return Some(HostedPoolBlockState::NotABlock);
        };
        let scan = self.scan(Some(offset), None)?;
        Some(scan.target.map_or(HostedPoolBlockState::NotABlock, |target| target.state))
    }

    /// Whether the block that got `generation` at `address` is no longer allocated. Each
    /// allocation has its own generation, so this stays true once it is, also after the space is
    /// used again. `None` if the pool's records contradict each other.
    pub fn is_retired(&self, address: u64, generation: u64) -> Option<bool> {
        let made = self.memory.read(GENERATION_OFFSET);
        let in_pool = address
            .checked_sub(self.address)
            .is_some_and(|offset| (self.data_offset + HEADER..self.bytes).contains(&offset));
        if !in_pool || generation == 0 || generation > made {
            return Some(false);
        }
        Some(match self.state(address)? {
            HostedPoolBlockState::Live => {
                self.memory.read(address - self.address - 8) != generation
            }
            HostedPoolBlockState::Free | HostedPoolBlockState::NotABlock => true,
        })
    }

    pub fn usage(&self) -> Option<HostedPoolUsage> {
        Some(self.scan(None, None)?.usage)
    }

    fn take(&mut self, previous: Option<u64>, free: FreeBlock, carve: Carve) -> Option<u64> {
        let generation = self.next_generation()?;
        let Carve { leading, payload, trailing } = carve;
        if let Some(trailing) = trailing {
            self.memory.write(trailing.base - 16, trailing.capacity);
            self.write_link(trailing.base, free.next);
        }
        self.memory.write(payload.base - 16, payload.capacity);
        self.memory.write(payload.base - 8, generation);
        let next = trailing.map_or(free.next, |trailing| trailing.base);
        if let Some(leading) = leading {
            self.write_link(free.block.base, next);
            self.memory.write(free.block.base - 16, leading);
        } else {
            self.link_from(previous, next);
        }
        Some(payload.base)
    }

    /// Allocate from the part never used. Space skipped for alignment becomes a free block.
    fn extend(&mut self, size: u64, last_free: Option<u64>) -> Option<u64> {
        let first = base_after(self.used()?)?;
        let large = size >= PAGE_ALIGNED_MIN;
        let (payload, capacity) = if !large {
            (first, size)
        } else if first & (PAGE - 1) == 0 {
            (first, round_up(size, PAGE)?)
        } else {
            (round_up(first.checked_add(LEAST_BLOCK)?, PAGE)?, round_up(size, PAGE)?)
        };
        let used = payload.checked_add(capacity).filter(|used| *used <= self.bytes)?;
        let generation = self.next_generation()?;
        if payload != first {
            self.memory.write(first - 16, payload - HEADER - first);
            self.write_link(first, 0);
            self.link_from(last_free, first);
        }
        self.memory.write(payload - 16, capacity);
        self.memory.write(payload - 8, generation);
        self.memory.publish_used(used);
        Some(payload)
    }

    fn next_generation(&mut self) -> Option<u64> {
        let next = self.memory.read(GENERATION_OFFSET).checked_add(1)?;
        self.memory.write(GENERATION_OFFSET, next);
        Some(next)
    }

    fn used(&self) -> Option<u64> {
        match self.memory.used() {
            0 => Some(self.data_offset),
            used => (self.data_offset <= used && used <= self.bytes).then_some(used),
        }
    }

    /// Read a link as an offset. Zero ends the list; a value below the pool is corrupt.
    fn read_link(&self, slot: u64) -> Option<u64> {
        match self.memory.read(slot) {
            0 => Some(0),
            next => next.checked_sub(self.address).filter(|offset| *offset != 0),
        }
    }

    fn write_link(&mut self, base: u64, next: u64) {
        self.link_from(Some(base), next);
    }

    /// Point the free block at `previous`, or the head of the list, to `next`.
    fn link_from(&mut self, previous: Option<u64>, next: u64) {
        let slot = previous.map_or(FREE_HEAD_OFFSET, |base| base - 8);
        self.memory.write(slot, if next == 0 { 0 } else { self.address + next });
    }

    /// Check the complete free list against the header chain before a caller changes anything,
    /// and find the first fit for `request` and the state of `target` on the way. `None` means
    /// the records contradict each other. Only a block of the chain is ever read as a free block.
    fn scan(&self, target: Option<u64>, request: Option<u64>) -> Option<Scan> {
        let used = self.used()?;
        let mut scan = Scan {
            fit: None,
            target: None,
            after_target: None,
            last_free: None,
            usage: HostedPoolUsage { used, ..HostedPoolUsage::default() },
        };
        let mut next_free = self.read_link(FREE_HEAD_OFFSET)?;
        let mut last: Option<FreeBlock> = None;
        let mut end = self.data_offset;
        while end < used {
            let target_pending = target.is_some_and(|at| at >= end) && scan.target.is_none();
            if next_free == 0 && !target_pending {
                break;
            }
            let base = base_after(end)?;
            if base > used {
                return None;
            }
            let block = HostedPoolAllocation { base, capacity: header_capacity(self.memory.read(base - 16)) };
            end = base.checked_add(block.capacity).filter(|end| *end <= used)?;
            if block.capacity == 0 || (next_free != 0 && next_free < end && next_free != base) {
                return None;
            }
            let is_free = next_free == base;
            if target_pending && target.is_some_and(|at| at < end) {
                let state = match (is_free, target == Some(base)) {
                    (true, _) if target >= Some(base) => HostedPoolBlockState::Free,
                    (false, true) => HostedPoolBlockState::Live,
                    _ => HostedPoolBlockState::NotABlock,
                };
                scan.target = Some(Target { state, block, previous: last });
            }
            if !is_free {
                continue;
            }
            let free = FreeBlock { block, next: self.read_link(base - 8)? };
            if free.next != 0 && free.next <= base {
                return None;
            }
            if scan.target.as_ref().is_some_and(|target| target.block.base < base)
                && scan.after_target.is_none()
            {
                scan.after_target = Some(free);
            }
            if scan.fit.is_none() {
                scan.fit = request
                    .and_then(|size| carve(block, size))
                    .map(|carve| (last.map(|last| last.block.base), free, carve));
            }
            scan.usage.free += block.capacity;
            scan.usage.largest_free = scan.usage.largest_free.max(block.capacity);
            scan.usage.free_blocks += 1;
            scan.last_free = Some(base);
            last = Some(free);
            next_free = free.next;
        }
        (next_free == 0).then_some(scan)
    }
}

#[cfg(test)]
#[path = "hosted_pool_arena_tests.rs"]
mod tests;
