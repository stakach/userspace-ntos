use super::*;
use std::boxed::Box;
use std::string::String;
use std::vec::Vec;

/// Blocks as the pool makes them; the test never frees one while the list may hold it.
struct Cache {
    tunnel: Box<Tunnel>,
    blocks: Vec<Vec<u64>>,
    now: i64,
}

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn same_letter(left: u16, right: u16) -> bool {
    let upper =
        |unit: u16| u8::try_from(unit).map_or(unit, |byte| byte.to_ascii_uppercase().into());
    upper(left) == upper(right)
}

impl Cache {
    fn new() -> Self {
        let mut tunnel = Box::new(Tunnel {
            mutex: [0; 7],
            cache: 1,
            entries: ListEntry::UNLINKED,
            count: 7,
        });
        unsafe { Tunnel::initialize(&mut *tunnel) };
        Self {
            tunnel,
            blocks: Vec::new(),
            now: 1_000_000_000,
        }
    }

    fn add(&mut self, directory: u64, short: &str, long: &str, keyed_by_short: bool, data: &[u8]) {
        let (short, long) = (units(short), units(long));
        let from = Remembered {
            directory,
            short: &short,
            long: &long,
            keyed_by_short,
            data,
        };
        let mut block = std::vec![0u64; from.block_size().div_ceil(8)];
        let entry = block.as_mut_ptr().cast::<Entry>();
        self.blocks.push(block);
        unsafe {
            Entry::initialize(entry, &from, self.now);
            Tunnel::add(&mut *self.tunnel, entry, same_letter);
        }
    }

    fn find(&self, directory: u64, name: &str) -> Option<(String, String, Vec<u8>)> {
        let entry = unsafe { Tunnel::find(&*self.tunnel, directory, &units(name), same_letter)? };
        let found = unsafe { Entry::remembered(entry) };
        let text = |units: &[u16]| String::from_utf16(units).unwrap();
        Some((text(found.short), text(found.long), found.data.to_vec()))
    }

    fn expire(&mut self) -> usize {
        core::iter::from_fn(|| unsafe { Tunnel::take_expired(&mut *self.tunnel, self.now) }).count()
    }
}

/// The order of calls in ReactOS's `FsRtlTunnel.c`.
#[test]
fn a_name_is_found_by_its_key_and_the_newest_data_wins() {
    let mut cache = Cache::new();
    let names = |data: u8| {
        Some((
            "LONGFI~1.TXT".into(),
            "Longfilename.txt".into(),
            Vec::from([data]),
        ))
    };
    cache.add(1, "LONGFI~1.TXT", "Longfilename.txt", true, &[1]);
    assert_eq!(cache.find(1, "longfi~1.txt"), names(1));
    cache.add(1, "LONGFI~1.TXT", "Longfilename.txt", true, &[2]);
    assert_eq!(cache.find(1, "LONGFI~1.TXT"), names(2));
    assert_eq!(
        cache.find(1, "LONGFI~1.TXT"),
        names(2),
        "finding does not forget"
    );
    assert_eq!(
        cache.find(1, "Longfilename.txt"),
        None,
        "that is not its key"
    );
    assert_eq!(cache.find(2, "LONGFI~1.TXT"), None);
    cache.add(1, "LONGFI~2.TXT", "Longfilenamr.txt", true, &[3]);
    assert_eq!(cache.find(1, "LONGFI~1.TXT"), names(2));
    assert_eq!(cache.find(1, "LONGFI~2.TXT").unwrap().2, [3]);
    assert_eq!(cache.tunnel.count, 2);
}

#[test]
fn a_directory_is_forgotten_as_a_whole() {
    let mut cache = Cache::new();
    cache.add(1, "", "one", false, b"");
    cache.add(2, "", "two", false, b"");
    cache.add(1, "", "three", false, b"");
    let taken =
        core::iter::from_fn(|| unsafe { Tunnel::take(&mut *cache.tunnel, Some(1)) }).count();
    assert_eq!((taken, cache.tunnel.count), (2, 1));
    assert!(cache.find(2, "TWO").is_some() && cache.find(1, "one").is_none());
    assert!(unsafe { Tunnel::take(&mut *cache.tunnel, None) }.is_some());
    assert!(unsafe { Tunnel::take(&mut *cache.tunnel, None) }.is_none());
}

#[test]
fn old_entries_and_entries_of_the_future_expire() {
    let mut cache = Cache::new();
    cache.add(1, "", "old", false, b"");
    cache.now += MAX_AGE;
    cache.add(1, "", "new", false, b"");
    assert_eq!(cache.expire(), 0);
    cache.now += 1;
    assert_eq!(cache.expire(), 1);
    assert!(cache.find(1, "old").is_none() && cache.find(1, "new").is_some());
    cache.now -= 2;
    assert_eq!(cache.expire(), 1);
}

#[test]
fn a_full_cache_drops_its_oldest_entry() {
    let mut cache = Cache::new();
    for number in 0..=MAX_ENTRIES {
        cache.add(u64::from(number), "", "name", false, b"");
    }
    assert_eq!(cache.expire(), 1);
    assert!(cache.find(0, "name").is_none() && cache.find(1, "name").is_some());
}
