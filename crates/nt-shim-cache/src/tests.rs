use super::*;
use alloc::format;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn stamp(last_write_time: i64, size: i64) -> FileStamp {
    FileStamp {
        last_write_time,
        size,
    }
}

fn names(cache: &ShimCache) -> Vec<alloc::string::String> {
    cache
        .entries()
        .iter()
        .map(|e| alloc::string::String::from_utf16(e.name()).unwrap())
        .collect()
}

#[test]
fn a_name_is_found_without_regard_to_case() {
    let mut cache = ShimCache::new();
    assert!(!cache.contains(&wide("C:\\A.exe")));
    cache.update(&wide("C:\\A.exe"), stamp(1, 2)).unwrap();
    assert!(cache.contains(&wide("c:\\a.EXE")));
    assert!(!cache.contains(&wide("c:\\a.ex")));
}

#[test]
fn a_file_that_matches_keeps_the_entry_and_makes_it_recent() {
    let mut cache = ShimCache::new();
    cache.update(&wide("a"), stamp(1, 2)).unwrap();
    cache.update(&wide("b"), stamp(3, 4)).unwrap();
    assert!(cache.validate(&wide("A"), Some(stamp(1, 2))));
    assert_eq!(names(&cache), ["a", "b"]);
}

#[test]
fn a_file_that_differs_or_cannot_be_read_drops_the_entry() {
    for seen in [Some(stamp(9, 2)), Some(stamp(1, 9)), None] {
        let mut cache = ShimCache::new();
        cache.update(&wide("a"), stamp(1, 2)).unwrap();
        cache.update(&wide("b"), stamp(1, 2)).unwrap();
        assert!(!cache.validate(&wide("a"), seen));
        assert_eq!(names(&cache), ["b"]);
    }
}

#[test]
fn an_update_replaces_the_stamp_of_a_known_name() {
    let mut cache = ShimCache::new();
    cache.update(&wide("a"), stamp(1, 2)).unwrap();
    cache.update(&wide("b"), stamp(3, 4)).unwrap();
    cache.update(&wide("A"), stamp(5, 6)).unwrap();
    assert_eq!(names(&cache), ["a", "b"]);
    assert_eq!(cache.entries()[0].stamp(), stamp(5, 6));
}

#[test]
fn the_entry_unused_for_longest_makes_room() {
    let mut cache = ShimCache::new();
    for index in 0..MAX_ENTRIES {
        cache
            .update(&wide(&format!("{index}")), stamp(1, 1))
            .unwrap();
    }
    assert!(cache.validate(&wide("0"), Some(stamp(1, 1))));
    cache.update(&wide("new"), stamp(1, 1)).unwrap();
    assert_eq!(cache.entries().len(), MAX_ENTRIES);
    assert!(cache.contains(&wide("0")));
    assert!(!cache.contains(&wide("1")));
}

#[test]
fn removal_reports_whether_the_name_was_known() {
    let mut cache = ShimCache::new();
    cache.update(&wide("a"), stamp(1, 2)).unwrap();
    assert!(cache.remove(&wide("A")));
    assert!(!cache.remove(&wide("A")));
}

#[test]
fn an_empty_cache_is_only_the_header() {
    let bytes = ShimCache::new().encode().unwrap();
    assert_eq!(bytes, [0xFE, 0x0F, 0xDC, 0xBA, 0, 0, 0, 0]);
    assert_eq!(ShimCache::decode(&bytes), Ok(ShimCache::new()));
}

#[test]
fn a_record_holds_the_name_offset_and_the_stamp() {
    let mut cache = ShimCache::new();
    cache.update(&wide("ab"), stamp(0x11, 0x22)).unwrap();
    let bytes = cache.encode().unwrap();
    // 8 header, 32 record, 6 name, rounded up to 8.
    assert_eq!(bytes.len(), 48);
    assert_eq!(&bytes[8..12], &[4, 0, 6, 0]);
    assert_eq!(&bytes[16..24], &42u64.to_le_bytes());
    assert_eq!(&bytes[24..32], &0x11u64.to_le_bytes());
    assert_eq!(&bytes[32..40], &0x22u64.to_le_bytes());
    assert_eq!(&bytes[42..48], &[b'a', 0, b'b', 0, 0, 0]);
}

#[test]
fn a_written_cache_reads_back_in_the_same_order() {
    let mut cache = ShimCache::new();
    for index in 0..5 {
        cache
            .update(&wide(&format!("image{index}")), stamp(index, index * 2))
            .unwrap();
    }
    assert_eq!(ShimCache::decode(&cache.encode().unwrap()), Ok(cache));
}

#[test]
fn damaged_values_are_refused() {
    let mut cache = ShimCache::new();
    cache.update(&wide("ab"), stamp(1, 2)).unwrap();
    let good = cache.encode().unwrap();
    let damage = |at: usize, value: u8| {
        let mut bytes = good.clone();
        bytes[at] = value;
        ShimCache::decode(&bytes)
    };
    assert_eq!(ShimCache::decode(&good[..7]), Err(FormatError::Invalid));
    assert_eq!(damage(0, 0), Err(FormatError::Invalid));
    // More records than the value holds, an odd or empty name, and a name outside the value.
    assert_eq!(damage(7, 0xFF), Err(FormatError::Invalid));
    assert_eq!(damage(8, 3), Err(FormatError::Invalid));
    assert_eq!(damage(8, 0), Err(FormatError::Invalid));
    assert_eq!(damage(16, 46), Err(FormatError::Invalid));
    assert_eq!(damage(23, 0xFF), Err(FormatError::Invalid));
}
