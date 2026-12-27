//! The durable heap's free blocks against a plain model of its placement rule (#620): the lowest
//! address that fits, freed neighbours joined, the top trimmed. Every address, every free block
//! and the bump position must agree after every step, and no step may walk the whole heap.
#[path = "../../../components/ntos-executive/src/allocator_free_list.rs"]
mod free_list;

use free_list::FreeList;
use std::collections::BTreeMap;

const WORD: usize = core::mem::size_of::<usize>();
const NODE: usize = 16;

fn align_up(value: usize, align: usize) -> usize { (value + align - 1) & !(align - 1) }

#[derive(Default)]
struct Model { free: BTreeMap<usize, usize>, top: usize }

impl Model {
    fn release(&mut self, mut start: usize, mut size: usize) {
        if let Some(next) = self.free.remove(&(start + size)) { size += next; }
        if let Some((&before, &length)) = self.free.range(..start).next_back() {
            if before + length == start {
                (start, size) = (before, length + size);
            }
        }
        self.free.insert(start, size);
        self.trim();
    }
    fn trim(&mut self) {
        if let Some((&start, &size)) = self.free.last_key_value() {
            if start + size == self.top {
                self.free.remove(&start);
                self.top = start;
            }
        }
    }
    fn take(&mut self, align: usize, needed: usize) -> Option<usize> {
        let (block, size, start) = self.free.iter().find_map(|(&block, &size)| {
            let mut start = align_up(block, align);
            if start != block && start - block < NODE { start = align_up(block + NODE, align); }
            (start - block + needed <= size).then_some((block, size, start))
        })?;
        self.free.remove(&block);
        if start != block { self.free.insert(block, start - block); }
        let rest = block + size - (start + needed);
        if rest >= NODE { self.free.insert(start + needed, rest); }
        self.trim();
        Some(start)
    }
    fn grow(&mut self, end: usize, need: usize) -> bool {
        match self.free.get(&end) {
            Some(&size) if size >= need => {
                self.free.remove(&end);
                if size - need >= NODE { self.free.insert(end + need, size - need); }
                true
            }
            _ => false,
        }
    }
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, limit: usize) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) as usize % limit
    }
}

/// Runs `steps` random operations and returns (free blocks at the end, most steps of any one).
fn compare(seed: u64, steps: usize, live_target: usize, audit_every: usize) -> (usize, usize) {
    let mut words = vec![0usize; 2 + (64 << 20) / WORD].into_boxed_slice();
    let base = words.as_mut_ptr() as usize;
    let data = base + 2 * WORD;
    let list = FreeList { data, counter: base, head: base + WORD };
    let bump = |to: usize| unsafe { (base as *mut usize).write(to - data) };
    let mut model = Model { top: data, ..Model::default() };
    let mut rng = Rng(seed);
    let mut live: Vec<(usize, usize)> = Vec::new();
    let mut most = 0;
    for step in 0..steps {
        match rng.below(if live.len() < live_target { 6 } else { 9 }) {
            0..=3 => {
                let words = if rng.below(10) == 0 { 1500 } else { 40 };
                let needed = 16 + 8 * rng.below(words);
                let align = [8, 8, 8, 8, 16, 64, 4096][rng.below(7)];
                let taken = unsafe { list.take_fit(align, needed) }.unwrap();
                // Any other alignment must try each block that is large enough but badly placed.
                if align == WORD { most = most.max(taken.inspected); }
                assert_eq!(taken.address, model.take(align, needed), "step {step}");
                let start = taken.address.unwrap_or_else(|| {
                    // The gap below an aligned bump allocation is lost, as in the native heap.
                    let start = align_up(model.top, align);
                    model.top = start + needed;
                    bump(model.top);
                    start
                });
                assert_eq!(start % align, 0);
                unsafe { core::ptr::write_bytes(start as *mut u8, 0xa5, needed) };
                live.push((start, needed));
            }
            4 if !live.is_empty() => {
                let index = rng.below(live.len());
                let (start, size) = live[index];
                let need = 8 * (1 + rng.below(30));
                let grown = unsafe { list.grow_adjacent(start, size, size + need) }.unwrap();
                most = most.max(grown.inspected);
                assert_eq!(grown.grown, model.grow(start + size, need), "step {step}");
                if grown.grown { live[index].1 += need; }
            }
            _ if !live.is_empty() => {
                let (start, size) = live.swap_remove(rng.below(live.len()));
                most = most.max(unsafe { list.insert(start, size) }.unwrap());
                model.release(start, size);
            }
            _ => {}
        }
        assert_eq!(data + unsafe { (base as *const usize).read() }, model.top, "step {step}");
        if step % audit_every == 0 || step + 1 == steps {
            let mut blocks = Vec::new();
            unsafe { list.for_each(|start, size| blocks.push((start, size))) }.unwrap();
            assert!(blocks.iter().copied().eq(model.free.iter().map(|(&s, &n)| (s, n))), "step {step}");
        }
    }
    (model.free.len(), most)
}

#[test]
fn every_address_and_free_block_matches_the_placement_rule() {
    for seed in 1..=12 { compare(seed, 4_000, 60 * seed as usize, 1); }
}

/// RED on the address-ordered list: 11,216 steps with 11,215 free blocks.
#[test]
fn no_ordinary_operation_walks_the_whole_heap() {
    let (blocks, most) = compare(99, 200_000, 20_000, 20_000);
    assert!(blocks > 4_000, "{blocks} free blocks");
    assert!(most < 200, "{most} steps with {blocks} free blocks");
}
