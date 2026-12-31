use super::extent_map::*;
use std::vec::Vec;

struct Owned {
    map: ExtentMap,
    blocks: Vec<Vec<u128>>,
}

impl Owned {
    fn new() -> Self {
        Self {
            map: ExtentMap::empty(1),
            blocks: Vec::new(),
        }
    }

    fn with_room<T>(&mut self, change: impl Fn(&mut ExtentMap) -> Result<T, NeedsRoom>) -> T {
        match change(&mut self.map) {
            Ok(done) => done,
            Err(NeedsRoom { pairs }) => {
                assert_eq!(PAIR_SIZE, 16);
                let mut block = std::vec![0u128; pairs as usize];
                unsafe { self.map.grow(block.as_mut_ptr().cast(), pairs) };
                self.blocks.push(block);
                change(&mut self.map).unwrap()
            }
        }
    }

    fn add(&mut self, at: i64, volume: i64, length: i64) -> bool {
        self.with_room(|map| map.add(at, volume, length)) == Added::Yes
    }

    fn remove(&mut self, at: i64, length: i64) {
        self.with_room(|map| map.remove(at, length));
    }

    fn all(&self) -> Vec<(i64, i64, i64)> {
        (0..self.map.runs())
            .map(|index| self.map.run(index).unwrap())
            .map(|run| (run.start, run.length, run.volume))
            .collect()
    }
}

#[test]
fn the_map_has_the_layout_of_the_wdk() {
    assert_eq!(core::mem::size_of::<ExtentMap>(), 0x18);
    assert_eq!(core::mem::offset_of!(ExtentMap, pool_type), 8);
    assert_eq!(core::mem::offset_of!(ExtentMap, flags), 10);
}

#[test]
fn a_gap_is_a_hole_and_runs_that_continue_are_one() {
    let mut map = Owned::new();
    assert!(map.add(10, 100, 5));
    assert_eq!(map.all(), [(0, 10, HOLE), (10, 5, 100)]);
    assert!(map.add(15, 105, 5));
    assert_eq!(map.all(), [(0, 10, HOLE), (10, 10, 100)]);
    assert!(map.add(0, 90, 10));
    assert_eq!(map.all(), [(0, 20, 90)]);
}

#[test]
fn a_mapped_address_does_not_move() {
    let mut map = Owned::new();
    assert!(map.add(0, 100, 10));
    assert!(!map.add(5, 200, 10));
    assert_eq!(map.all(), [(0, 10, 100)]);
    assert!(map.add(5, 105, 10));
    assert_eq!(map.all(), [(0, 15, 100)]);
    for (at, volume, length) in [
        (-1, 0, 1),
        (0, -1, 1),
        (0, 100, 0),
        (i64::MAX, 0, 1),
        (20, i64::MAX, 1),
    ] {
        assert!(!map.add(at, volume, length));
    }
}

#[test]
fn a_lookup_finds_the_run_or_the_hole_but_nothing_behind_the_end() {
    let mut map = Owned::new();
    assert!(map.map.find(0).is_none() && map.map.last().is_none());
    map.add(10, 100, 5);
    assert_eq!(
        map.map.find(12),
        Some(Run {
            index: 1,
            start: 10,
            length: 5,
            volume: 100
        })
    );
    assert_eq!(map.map.find(12).unwrap().volume_at(12), 102);
    assert_eq!(map.map.find(3).unwrap().volume_at(3), HOLE);
    assert!(map.map.find(15).is_none() && map.map.find(-1).is_none());
    assert_eq!(map.map.last().unwrap().index, 1);
}

#[test]
fn a_removed_end_leaves_no_hole_behind() {
    let mut map = Owned::new();
    map.add(0, 100, 5);
    map.add(10, 200, 5);
    map.remove(12, 100);
    assert_eq!(map.all(), [(0, 5, 100), (5, 5, HOLE), (10, 2, 200)]);
    map.map.truncate(10);
    assert_eq!(map.all(), [(0, 5, 100)]);
    map.map.truncate(0);
    assert_eq!(map.map.runs(), 0);
}

/// Every map is what one entry for each address says.
#[test]
fn random_changes_agree_with_a_plain_table() {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % below) as i64
    };
    for _ in 0..200 {
        let mut map = Owned::new();
        let mut table = [HOLE; 80];
        for _ in 0..60 {
            let (at, length) = (random(60), 1 + random(20));
            let range = at as usize..(at + length) as usize;
            match random(5) {
                0 | 1 => {
                    map.remove(at, length);
                    table[range].fill(HOLE);
                }
                2 if random(4) == 0 => {
                    map.map.truncate(at);
                    table[at as usize..].fill(HOLE);
                }
                _ => {
                    // Few places on the volume, so that runs often continue each other.
                    let volume = at + 100 * (1 + random(2));
                    let fits = range
                        .clone()
                        .zip(volume..)
                        .all(|(at, volume)| table[at] == HOLE || table[at] == volume);
                    assert_eq!(map.add(at, volume, length), fits);
                    if fits {
                        range
                            .zip(volume..)
                            .for_each(|(at, volume)| table[at] = volume);
                    }
                }
            }
            let end = table
                .iter()
                .rposition(|volume| *volume != HOLE)
                .map_or(0, |last| last + 1);
            for (at, volume) in table.iter().enumerate() {
                let found = map.map.find(at as i64).map(|run| run.volume_at(at as i64));
                assert_eq!(found, (at < end).then_some(*volume));
            }
            for pair in map.all().windows(2) {
                let [(start, length, volume), (next, _, after)] = pair else {
                    unreachable!()
                };
                assert_eq!(start + length, *next);
                let one = if *volume == HOLE {
                    *after == HOLE
                } else {
                    volume + length == *after
                };
                assert!(!one, "two runs that are one");
            }
        }
    }
}
