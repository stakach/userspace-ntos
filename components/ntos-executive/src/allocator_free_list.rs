//! The durable heap's free blocks, as a balanced tree inside the blocks themselves.
//!
//! Blocks are ordered by address, and each node records the largest block of its subtree. An
//! allocation takes the lowest address that fits, a release joins its neighbours, and a block that
//! reaches the bump top lowers it. Each finds its place in a number of steps that grows with the
//! logarithm of the block count (#620). Only an alignment above a word can take more: it must
//! try each block that is large enough but badly placed.
//!
//! The tree is a treap: a node's rank is a fixed mix of its address, so the shape depends only on
//! which blocks are free, and needs no stored balance. A node is four 32-bit fields, so the
//! smallest block stays two words.
//!
//! The addresses are supplied by the owning heap, so the same operations can be exercised against
//! ordinary aligned memory on the host.

use core::mem::{align_of, size_of};
use core::ptr::{read_volatile, write_volatile};

const WORD: usize = size_of::<usize>();
const NODE_SIZE: usize = WORD * 2;
const GRANULE: usize = align_of::<usize>();
const _: () = assert!(NODE_SIZE == 4 * size_of::<u32>() && NODE_SIZE % GRANULE == 0);

/// Byte offsets of a node's fields. Sizes are in granules. A child is its granule index plus one,
/// or zero for none.
const SIZE: usize = 0;
const LARGEST: usize = 4;
const LEFT: usize = 8;
const RIGHT: usize = 12;

/// No path is longer. The expected depth is about twice the natural logarithm of the block count,
/// so even a million blocks stay far below this; a longer path is a damaged tree.
const MAX_DEPTH: usize = 96;

#[derive(Debug)]
pub(super) struct Corruption {
    pub operation: &'static [u8],
    pub node: usize,
    pub size: usize,
    /// The bound or the block the node contradicts.
    pub next: usize,
}

pub(super) struct FreeList {
    pub data: usize,
    pub counter: usize,
    /// Address of the word that holds the root block's address, or zero.
    pub head: usize,
}

pub(super) struct AdjacentGrowth {
    pub grown: bool,
    pub inspected: usize,
}

#[derive(Debug)]
pub(super) struct TakeFit {
    pub address: Option<usize>,
    pub inspected: usize,
    /// A split suffix smaller than the caller's spill bound, left out of the tree for the caller
    /// to cache or insert. `None` when the suffix was kept or there was none.
    pub spilled_suffix: Option<(usize, usize)>,
}

#[derive(Debug)]
pub(super) struct TakeFitError {
    pub corruption: Corruption,
    pub owner_start: usize,
    pub owner_size: usize,
}

pub(super) fn align_up(value: usize, align: usize) -> Option<usize> {
    debug_assert!(align.is_power_of_two());
    Some(value.checked_add(align - 1)? & !(align - 1))
}

#[derive(Clone, Copy)]
struct Node {
    start: usize,
    size: usize,
    largest: usize,
    left: usize,
    right: usize,
}

impl Node {
    fn end(&self) -> usize { self.start + self.size }
}

/// Where a child's address is stored.
#[derive(Clone, Copy)]
enum Slot {
    Root,
    Left(usize),
    Right(usize),
}

/// The nodes passed on the way down, and how many were read in all.
struct Path {
    nodes: [u32; MAX_DEPTH],
    len: usize,
    inspected: usize,
}

impl Path {
    const fn new() -> Self { Self { nodes: [0; MAX_DEPTH], len: 0, inspected: 0 } }
}

/// Where an aligned allocation starts in a free block; a prefix too small for a node is skipped.
fn aligned_start(block: usize, align: usize) -> Option<usize> {
    let start = align_up(block, align)?;
    if start != block && start - block < NODE_SIZE {
        return align_up(block + NODE_SIZE, align);
    }
    Some(start)
}

/// Whether `a` belongs above `b`.
fn outranks(a: usize, b: usize) -> bool {
    let rank = |start: usize| {
        let mut mixed = (start / GRANULE) as u32;
        mixed = (mixed ^ (mixed >> 16)).wrapping_mul(0x85eb_ca6b);
        mixed = (mixed ^ (mixed >> 13)).wrapping_mul(0xc2b2_ae35);
        mixed ^ (mixed >> 16)
    };
    (rank(a), a) > (rank(b), b)
}

impl FreeList {
    unsafe fn read(addr: usize) -> usize {
        unsafe { read_volatile(addr as *const usize) }
    }

    unsafe fn write(addr: usize, value: usize) {
        unsafe { write_volatile(addr as *mut usize, value) };
    }

    unsafe fn field(node: usize, field: usize) -> usize {
        unsafe { read_volatile((node + field) as *const u32) as usize }
    }

    unsafe fn set_field(node: usize, field: usize, value: usize) {
        unsafe { write_volatile((node + field) as *mut u32, value as u32) };
    }

    fn corrupt(operation: &'static [u8], node: usize, size: usize, next: usize) -> Corruption {
        Corruption { operation, node, size, next }
    }

    fn pack(&self, block: usize) -> usize {
        if block == 0 { 0 } else { (block - self.data) / GRANULE + 1 }
    }

    fn unpack(&self, link: usize) -> usize {
        if link == 0 { 0 } else { self.data + (link - 1) * GRANULE }
    }

    unsafe fn top(&self) -> usize {
        self.data + unsafe { Self::read(self.counter) }
    }

    unsafe fn lower_top(&self, top: usize) {
        unsafe { Self::write(self.counter, top - self.data) };
    }

    unsafe fn load(&self, slot: Slot) -> usize {
        match slot {
            Slot::Root => unsafe { Self::read(self.head) },
            Slot::Left(node) => self.unpack(unsafe { Self::field(node, LEFT) }),
            Slot::Right(node) => self.unpack(unsafe { Self::field(node, RIGHT) }),
        }
    }

    unsafe fn store(&self, slot: Slot, block: usize) {
        match slot {
            Slot::Root => unsafe { Self::write(self.head, block) },
            Slot::Left(node) => unsafe { Self::set_field(node, LEFT, self.pack(block)) },
            Slot::Right(node) => unsafe { Self::set_field(node, RIGHT, self.pack(block)) },
        }
    }

    unsafe fn largest(&self, block: usize) -> usize {
        if block == 0 { 0 } else { unsafe { Self::field(block, LARGEST) * GRANULE } }
    }

    /// Read a node and check it before anything follows its links: it lies within `low..high`,
    /// the space its parents leave for it, and its record of the largest block can be true.
    unsafe fn node(
        &self,
        operation: &'static [u8],
        start: usize,
        low: usize,
        high: usize,
    ) -> Result<Node, Corruption> {
        if start < low
            || start % GRANULE != 0
            || start.checked_add(NODE_SIZE).is_none_or(|end| end > high)
        {
            return Err(Self::corrupt(operation, start, 0, high));
        }
        let node = Node {
            start,
            size: unsafe { Self::field(start, SIZE) } * GRANULE,
            largest: unsafe { Self::field(start, LARGEST) } * GRANULE,
            left: unsafe { self.load(Slot::Left(start)) },
            right: unsafe { self.load(Slot::Right(start)) },
        };
        if node.size < NODE_SIZE || node.size > high - start || node.largest < node.size {
            return Err(Self::corrupt(operation, start, node.size, high));
        }
        Ok(node)
    }

    unsafe fn remember(
        &self,
        operation: &'static [u8],
        path: &mut Path,
        node: usize,
    ) -> Result<(), Corruption> {
        if path.len == MAX_DEPTH {
            return Err(Self::corrupt(operation, node, 0, 0));
        }
        path.nodes[path.len] = self.pack(node) as u32;
        path.len += 1;
        Ok(())
    }

    /// Recompute the largest block of every node on the path, deepest first.
    unsafe fn refresh(&self, path: &Path) {
        for &node in path.nodes[..path.len].iter().rev() {
            let node = self.unpack(node as usize);
            unsafe {
                let largest = (Self::field(node, SIZE) * GRANULE)
                    .max(self.largest(self.load(Slot::Left(node))))
                    .max(self.largest(self.load(Slot::Right(node))));
                Self::set_field(node, LARGEST, largest / GRANULE);
            }
        }
    }

    /// Walk down to the block at `start`. The path holds the nodes above it.
    unsafe fn find(
        &self,
        operation: &'static [u8],
        start: usize,
        path: &mut Path,
    ) -> Result<Option<(Slot, Node)>, Corruption> {
        let (mut low, mut high) = (self.data, unsafe { self.top() });
        let mut slot = Slot::Root;
        loop {
            let current = unsafe { self.load(slot) };
            if current == 0 {
                return Ok(None);
            }
            let node = unsafe { self.node(operation, current, low, high) }?;
            path.inspected += 1;
            if current == start {
                return Ok(Some((slot, node)));
            }
            unsafe { self.remember(operation, path, current) }?;
            if start < current {
                (slot, high) = (Slot::Left(current), current);
            } else {
                (slot, low) = (Slot::Right(current), node.end());
            }
        }
    }

    unsafe fn present(
        &self,
        operation: &'static [u8],
        start: usize,
        path: &mut Path,
    ) -> Result<(Slot, Node), Corruption> {
        unsafe { self.find(operation, start, path) }?
            .ok_or_else(|| Self::corrupt(operation, start, 0, 0))
    }

    /// Add a block that touches no other. Returns the nodes read.
    unsafe fn link(
        &self,
        operation: &'static [u8],
        start: usize,
        size: usize,
    ) -> Result<usize, Corruption> {
        let mut path = Path::new();
        let (mut low, mut high) = (self.data, unsafe { self.top() });
        let mut slot = Slot::Root;
        let mut current = unsafe { self.load(slot) };
        while current != 0 && outranks(current, start) {
            let node = unsafe { self.node(operation, current, low, high) }?;
            path.inspected += 1;
            unsafe { self.remember(operation, &mut path, current) }?;
            if start < current {
                (slot, high) = (Slot::Left(current), current);
            } else {
                (slot, low) = (Slot::Right(current), node.end());
            }
            current = unsafe { self.load(slot) };
        }
        unsafe {
            Self::set_field(start, SIZE, size / GRANULE);
            Self::set_field(start, LARGEST, size / GRANULE);
            self.store(slot, start);
            self.remember(operation, &mut path, start)?;
        }
        // Part the subtree that was here into the blocks below and above the new one.
        let (mut below, mut above) = (Slot::Left(start), Slot::Right(start));
        while current != 0 {
            let node = unsafe { self.node(operation, current, low, high) }?;
            path.inspected += 1;
            unsafe { self.remember(operation, &mut path, current) }?;
            if current < start {
                unsafe { self.store(below, current) };
                (below, low, current) = (Slot::Right(current), node.end(), node.right);
            } else {
                unsafe { self.store(above, current) };
                (above, high, current) = (Slot::Left(current), current, node.left);
            }
        }
        unsafe {
            self.store(below, 0);
            self.store(above, 0);
            self.refresh(&path);
        }
        Ok(path.inspected)
    }

    /// Take a present block out. Returns the nodes read.
    unsafe fn unlink(
        &self,
        operation: &'static [u8],
        start: usize,
    ) -> Result<usize, Corruption> {
        let mut path = Path::new();
        let (mut slot, node) = unsafe { self.present(operation, start, &mut path) }?;
        let top = unsafe { self.top() };
        // Join the blocks below and above it.
        let (mut below, mut above) = (node.left, node.right);
        while below != 0 && above != 0 {
            path.inspected += 1;
            if outranks(below, above) {
                let next = unsafe { self.node(operation, below, self.data, start) }?;
                unsafe { self.store(slot, below) };
                unsafe { self.remember(operation, &mut path, below) }?;
                (slot, below) = (Slot::Right(below), next.right);
            } else {
                let next = unsafe { self.node(operation, above, node.end(), top) }?;
                unsafe { self.store(slot, above) };
                unsafe { self.remember(operation, &mut path, above) }?;
                (slot, above) = (Slot::Left(above), next.left);
            }
        }
        unsafe {
            self.store(slot, if below != 0 { below } else { above });
            self.refresh(&path);
        }
        Ok(path.inspected)
    }

    /// Change a present block's size; its address and so its place stay. Returns the nodes read.
    unsafe fn resize(
        &self,
        operation: &'static [u8],
        start: usize,
        size: usize,
    ) -> Result<usize, Corruption> {
        let mut path = Path::new();
        unsafe {
            self.present(operation, start, &mut path)?;
            self.remember(operation, &mut path, start)?;
            Self::set_field(start, SIZE, size / GRANULE);
            self.refresh(&path);
        }
        Ok(path.inspected)
    }

    /// Check the whole tree, and hand each block to `block` as (start, size) in address order.
    pub(super) unsafe fn for_each(
        &self,
        mut block: impl FnMut(usize, usize),
    ) -> Result<(), Corruption> {
        const OPERATION: &[u8] = b"audit";
        let top = unsafe { self.top() };
        let mut above = Path::new();
        let mut low = self.data;
        let mut current = unsafe { self.load(Slot::Root) };
        loop {
            while current != 0 {
                let node = unsafe { self.node(OPERATION, current, low, top) }?;
                let largest = node.size
                    .max(unsafe { self.checked_largest(node.left, top) }?)
                    .max(unsafe { self.checked_largest(node.right, top) }?);
                if largest != node.largest {
                    return Err(Self::corrupt(OPERATION, current, node.size, node.largest));
                }
                unsafe { self.remember(OPERATION, &mut above, current) }?;
                current = node.left;
            }
            let Some(last) = above.len.checked_sub(1) else { return Ok(()) };
            above.len = last;
            let start = self.unpack(above.nodes[last] as usize);
            // Neighbours are always joined, so a gap separates this block from the one before it.
            let node = unsafe { self.node(OPERATION, start, low, top) }?;
            block(start, node.size);
            low = node.end() + GRANULE;
            current = node.right;
        }
    }

    unsafe fn checked_largest(&self, child: usize, top: usize) -> Result<usize, Corruption> {
        if child == 0 {
            return Ok(0);
        }
        unsafe { self.node(b"audit", child, self.data, top) }.map(|node| node.largest)
    }

    /// The lowest block that holds `needed` bytes at `align`, with that allocation's start.
    unsafe fn first_fit(
        &self,
        align: usize,
        needed: usize,
        path: &mut Path,
    ) -> Result<Option<(Node, usize)>, Corruption> {
        const OPERATION: &[u8] = b"take-fit-walk";
        let top = unsafe { self.top() };
        let (mut low, mut high) = (self.data, top);
        let mut current = unsafe { self.load(Slot::Root) };
        loop {
            // Down the low side, past no subtree without a large enough block.
            while current != 0 {
                let node = unsafe { self.node(OPERATION, current, low, high) }?;
                path.inspected += 1;
                if node.largest < needed {
                    break;
                }
                unsafe { self.remember(OPERATION, path, current) }?;
                (current, high) = (node.left, current);
            }
            let Some(last) = path.len.checked_sub(1) else { return Ok(None) };
            path.len = last;
            let node = unsafe {
                self.node(OPERATION, self.unpack(path.nodes[last] as usize), low, top)
            }?;
            let Some(start) = aligned_start(node.start, align) else { return Ok(None) };
            if (start - node.start).checked_add(needed).is_some_and(|total| total <= node.size) {
                return Ok(Some((node, start)));
            }
            (current, low, high) = (node.right, node.end(), top);
        }
    }

    /// First-fit selection. The unused parts of the block stay free.
    pub(super) unsafe fn take_fit(
        &self,
        align: usize,
        needed: usize,
    ) -> Result<TakeFit, TakeFitError> {
        unsafe { self.take_fit_spilling(align, needed, 0) }
    }

    /// First fit that leaves a split suffix smaller than `spill_below` out of the tree and returns
    /// it in [`TakeFit::spilled_suffix`]. A top-ending suffix is still trimmed from the bump.
    pub(super) unsafe fn take_fit_spilling(
        &self,
        align: usize,
        needed: usize,
        spill_below: usize,
    ) -> Result<TakeFit, TakeFitError> {
        const OPERATION: &[u8] = b"take-fit-split";
        let mut path = Path::new();
        let found = unsafe { self.first_fit(align.max(GRANULE), needed, &mut path) }
            .map_err(|corruption| TakeFitError {
                owner_start: corruption.node, owner_size: 0, corruption,
            })?;
        let Some((block, start)) = found else {
            return Ok(TakeFit { address: None, inspected: path.inspected, spilled_suffix: None });
        };
        let failed = |corruption| TakeFitError {
            corruption, owner_start: block.start, owner_size: block.size,
        };
        let prefix = start - block.start;
        let suffix_start = start + needed;
        let suffix = block.end() - suffix_start;
        let mut inspected = path.inspected;
        inspected += if prefix != 0 {
            unsafe { self.resize(OPERATION, block.start, prefix) }
        } else {
            unsafe { self.unlink(OPERATION, block.start) }
        }.map_err(failed)?;
        let mut spilled_suffix = None;
        if suffix >= NODE_SIZE {
            if block.end() == unsafe { self.top() } {
                unsafe { self.lower_top(suffix_start) };
            } else if suffix < spill_below {
                spilled_suffix = Some((suffix_start, suffix));
            } else {
                inspected += unsafe { self.link(OPERATION, suffix_start, suffix) }
                    .map_err(failed)?;
            }
        }
        Ok(TakeFit { address: Some(start), inspected, spilled_suffix })
    }

    /// Insert one dead allocation, join it with its neighbours, and trim the result if it reaches
    /// the bump top. Returns the nodes read, for bounded allocator telemetry.
    pub(super) unsafe fn insert(&self, start: usize, size: usize) -> Result<usize, Corruption> {
        const OPERATION: &[u8] = b"insert-walk";
        let top = unsafe { self.top() };
        if size < NODE_SIZE
            || size % GRANULE != 0
            || start < self.data
            || start % GRANULE != 0
            || start.checked_add(size).is_none_or(|end| end > top)
        {
            return Err(Self::corrupt(b"insert", start, size, 0));
        }
        let end = start + size;
        let mut visits = 0;
        let (mut low, mut high) = (self.data, top);
        let (mut before, mut after): (Option<Node>, Option<Node>) = (None, None);
        let mut current = unsafe { self.load(Slot::Root) };
        while current != 0 {
            let node = unsafe { self.node(OPERATION, current, low, high) }?;
            visits += 1;
            if visits > MAX_DEPTH {
                return Err(Self::corrupt(OPERATION, current, node.size, 0));
            }
            if current == start {
                return Ok(visits);
            }
            if current < start {
                (before, low, current) = (Some(node), node.end(), node.right);
            } else {
                (after, high, current) = (Some(node), current, node.left);
            }
        }
        if let Some(node) = before.filter(|node| node.end() > start)
            .or(after.filter(|node| node.start < end))
        {
            return Err(Self::corrupt(b"insert-overlap", node.start, node.size, start));
        }
        let before = before.filter(|node| node.end() == start);
        let mut joined_end = end;
        if let Some(node) = after.filter(|node| node.start == end) {
            visits += unsafe { self.unlink(OPERATION, node.start) }?;
            joined_end = node.end();
        }
        visits += match before {
            Some(node) if joined_end == top => {
                let steps = unsafe { self.unlink(OPERATION, node.start) }?;
                unsafe { self.lower_top(node.start) };
                steps
            }
            Some(node) =>
                unsafe { self.resize(OPERATION, node.start, joined_end - node.start) }?,
            None if joined_end == top => {
                unsafe { self.lower_top(start) };
                0
            }
            None => unsafe { self.link(OPERATION, start, joined_end - start) }?,
        };
        Ok(visits)
    }

    /// Consume a free block that starts exactly where the allocation ends.
    pub(super) unsafe fn grow_adjacent(
        &self,
        start: usize,
        old_size: usize,
        new_size: usize,
    ) -> Result<AdjacentGrowth, Corruption> {
        const OPERATION: &[u8] = b"grow-walk";
        let mut path = Path::new();
        let refused = |path: &Path| Ok(AdjacentGrowth { grown: false, inspected: path.inspected });
        let (Some(adjacent), Some(need)) =
            (start.checked_add(old_size), new_size.checked_sub(old_size)) else {
            return refused(&path);
        };
        let Some((_, block)) = (unsafe { self.find(OPERATION, adjacent, &mut path) }?) else {
            return refused(&path);
        };
        if block.size < need {
            return refused(&path);
        }
        let mut inspected = path.inspected + unsafe { self.unlink(OPERATION, adjacent) }?;
        if block.size - need >= NODE_SIZE {
            inspected += unsafe { self.link(OPERATION, adjacent + need, block.size - need) }?;
        }
        Ok(AdjacentGrowth { grown: true, inspected })
    }
}
