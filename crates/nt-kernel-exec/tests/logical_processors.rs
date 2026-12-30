use nt_kernel_exec::logical_processors::*;
use nt_kernel_exec::processor_topology::ProcessorIdentityMap;

fn leaf(eax: u32, ebx: u32, ecx: u32, edx: u32) -> Cpuid {
    Cpuid { eax, ebx, ecx, edx }
}

fn cache_leaf(level: u32, kind: u32, sharing: u32, ways: u32, sets: u32) -> Cpuid {
    leaf(kind | level << 5 | (sharing - 1) << 14, 63 | (ways - 1) << 22, sets - 1, 0)
}

/// Two cores with two threads each; the level 3 cache belongs to the package.
fn intel(function: u32, index: u32) -> Cpuid {
    match (function, index) {
        (0, _) => leaf(0xb, 0, 0, 0),
        (4, 0) => cache_leaf(1, 1, 2, 8, 64),
        (4, 1) => cache_leaf(1, 2, 2, 8, 64),
        (4, 2) => cache_leaf(3, 3, 16, 16, 8192),
        (0xb, 0) => leaf(1, 2, 1 << 8, 0),
        (0xb, 1) => leaf(4, 4, 2 << 8 | 1, 0),
        _ => Cpuid::default(),
    }
}

fn four_intel() -> LogicalProcessors {
    LogicalProcessors::new(ProcessorIdentityMap::new(&[0, 1, 2, 3]).unwrap(), intel)
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn long(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

fn relationships(
    processors: &LogicalProcessors, relation: u32, processor: Option<u32>,
) -> Vec<Vec<u8>> {
    let size = processors.write_relationships(relation, processor, &mut []);
    let mut bytes = vec![0; size];
    assert_eq!(processors.write_relationships(relation, processor, &mut bytes), size);
    let mut records = Vec::new();
    let mut rest = &bytes[..];
    while !rest.is_empty() {
        let (record, tail) = rest.split_at(word(rest, 4) as usize);
        records.push(record.to_vec());
        rest = tail;
    }
    records
}

#[test]
fn threads_of_a_core_share_it_and_the_package_has_all() {
    let processors = four_intel();
    let cores = relationships(&processors, RELATION_PROCESSOR_CORE, None);
    let found: Vec<_> = cores.iter()
        .map(|core| (word(core, 4), core[8], core[0x1e], long(core, 0x20))).collect();
    assert_eq!(found, [(0x30, 1, 1, 0b0011), (0x30, 1, 1, 0b1100)]);

    let packages = relationships(&processors, RELATION_PROCESSOR_PACKAGE, None);
    assert_eq!(packages.len(), 1);
    assert_eq!((word(&packages[0], 0), packages[0][8], long(&packages[0], 0x20)), (3, 0, 0b1111));

    let nodes = relationships(&processors, RELATION_NUMA_NODE, None);
    assert_eq!((nodes.len(), word(&nodes[0], 8), nodes[0][0x1e]), (1, 0, 1));
    assert_eq!(long(&nodes[0], 0x20), 0b1111);
}

#[test]
fn caches_have_their_size_and_their_processors() {
    let caches = relationships(&four_intel(), RELATION_CACHE, None);
    let found: Vec<_> = caches.iter().map(|cache| {
        assert_eq!((cache.len(), cache[0x26], cache[0x0a]), (0x38, 1, 64));
        (cache[8], cache[9], word(cache, 0x0c), word(cache, 0x10), long(cache, 0x28))
    }).collect();
    assert_eq!(found, [
        (1, 8, 0x8000, 2, 0b0011), (1, 8, 0x8000, 2, 0b1100),
        (1, 8, 0x8000, 1, 0b0011), (1, 8, 0x8000, 1, 0b1100),
        (3, 16, 0x80_0000, 0, 0b1111),
    ]);
}

#[test]
fn the_group_record_is_the_one_drivers_always_got() {
    let group = relationships(&four_intel(), RELATION_GROUP, None);
    assert_eq!((group.len(), group[0].len(), word(&group[0], 0)), (1, 0x50, 4));
    assert_eq!((group[0][8], group[0][0x0a], group[0][0x20], group[0][0x21]), (1, 1, 4, 4));
    assert_eq!(long(&group[0], 0x48), 0b1111);
}

#[test]
fn a_processor_selects_its_own_records() {
    let processors = four_intel();
    let masks: Vec<_> = relationships(&processors, RELATION_PROCESSOR_CORE, Some(2)).iter()
        .map(|core| long(core, 0x20)).collect();
    assert_eq!(masks, [0b1100]);
    assert_eq!(relationships(&processors, RELATION_ALL, Some(0)).len(), 1 + 3 + 1 + 1 + 1);
    assert_eq!(relationships(&processors, RELATION_ALL, None).len(), 2 + 5 + 1 + 1 + 1);
    assert!(relationships(&processors, 5, None).is_empty());
}

#[test]
fn a_short_buffer_gets_whole_records_only() {
    let mut bytes = [0xa5; 0x40];
    let processors = four_intel();
    assert_eq!(processors.write_relationships(RELATION_PROCESSOR_CORE, None, &mut bytes), 0x60);
    assert_eq!(word(&bytes, 4), 0x30);
    assert!(bytes[0x30..].iter().all(|&byte| byte == 0xa5));
}

#[test]
fn the_old_records_have_no_group() {
    let processors = four_intel();
    let size = processors.write_legacy(&mut []);
    assert_eq!(size, 9 * LEGACY_RECORD_BYTES);
    let mut bytes = vec![0; size];
    processors.write_legacy(&mut bytes);
    assert_eq!((long(&bytes, 0), word(&bytes, 8), bytes[0x10]), (0b0011, 0, 1));
    let cache = &bytes[2 * LEGACY_RECORD_BYTES..];
    assert_eq!((long(cache, 0), word(cache, 8)), (0b0011, 2));
    assert_eq!((cache[0x10], cache[0x11], cache[0x12]), (1, 8, 64));
    assert_eq!((word(cache, 0x14), word(cache, 0x18)), (0x8000, 2));
}

#[test]
fn amd_describes_its_caches_in_its_own_leaf() {
    let amd = |function, index| match (function, index) {
        (0, _) => leaf(0x10, 0, 0, 0),
        (0xb, 0) => leaf(0, 1, 1 << 8, 0),
        (0xb, 1) => leaf(1, 2, 2 << 8, 0),
        (0x8000_0000, _) => leaf(0x8000_0020, 0, 0, 0),
        (0x8000_0001, _) => leaf(0, 0, 1 << 22, 0),
        (0x8000_001d, 0) => cache_leaf(1, 1, 1, 8, 64),
        (0x8000_001d, 1) => cache_leaf(3, 3, 2, 16, 32768),
        _ => Cpuid::default(),
    };
    let processors = LogicalProcessors::new(ProcessorIdentityMap::new(&[0, 1]).unwrap(), amd);
    let cores = relationships(&processors, RELATION_PROCESSOR_CORE, None);
    let found: Vec<_> = cores.iter().map(|core| (core[8], long(core, 0x20))).collect();
    assert_eq!(found, [(0, 1), (0, 2)]);
    let caches = relationships(&processors, RELATION_CACHE, None);
    let found: Vec<_> = caches.iter().map(|cache| (cache[8], long(cache, 0x28))).collect();
    assert_eq!(found, [(1, 1), (1, 2), (3, 3)]);
}

#[test]
fn processors_without_topology_leaves_are_found_by_the_old_ones() {
    let old = |function, _| match function {
        0 => leaf(4, 0, 0, 0),
        1 => leaf(0, 4 << 16, 0, 1 << 28),
        4 => leaf(1 << 26 | 1, 63, 63, 0),
        _ => Cpuid::default(),
    };
    let ids = ProcessorIdentityMap::new(&[0, 1, 2, 3, 4]).unwrap();
    let processors = LogicalProcessors::new(ids, old);
    let masks = |relation| relationships(&processors, relation, None).iter()
        .map(|record| long(record, 0x20)).collect::<Vec<_>>();
    assert_eq!(masks(RELATION_PROCESSOR_CORE), [0b00011, 0b01100, 0b10000]);
    assert_eq!(masks(RELATION_PROCESSOR_PACKAGE), [0b01111, 0b10000]);

    let plain = LogicalProcessors::new(ids, |_, _| Cpuid::default());
    assert_eq!(relationships(&plain, RELATION_PROCESSOR_CORE, None).len(), 5);
    assert!(relationships(&plain, RELATION_CACHE, None).is_empty());
}

#[test]
fn cpu_sets_name_the_core_and_the_last_cache() {
    let processors = four_intel();
    let mut bytes = [0; 4 * CPU_SET_RECORD_BYTES];
    assert_eq!(processors.write_cpu_sets(&mut bytes), bytes.len());
    let last = &bytes[3 * CPU_SET_RECORD_BYTES..];
    assert_eq!((word(last, 0), word(last, 4), word(last, 8)), (0x20, 0, 0x103));
    assert_eq!((last[0x0e], last[0x0f], last[0x10], last[0x11]), (3, 2, 0, 0));
}

#[test]
fn every_processor_is_in_the_first_numa_node() {
    let map = four_intel().numa_map();
    assert_eq!(map.len(), 24);
    assert_eq!((word(&map, 0), long(&map, 8)), (0, 0b1111));
    assert!(map[16..].iter().all(|&byte| byte == 0));
}

/// A virtual AMD processor (KVM run 52663403588): its caches are only in the oldest leaves.
fn amd_without_topology_extensions(function: u32, index: u32) -> Cpuid {
    match (function, index) {
        (0, _) => leaf(0x10, 0, 0, 0),
        (0xb, 0) => leaf(1, 2, 1 << 8, 0),
        (0xb, 1) => leaf(2, 4, 2 << 8 | 1, 0),
        (0x8000_0000, _) => leaf(0x8000_0021, 0, 0, 0),
        (0x8000_0005, _) => leaf(0, 0, 32 << 24 | 8 << 16 | 1 << 8 | 64, 64 << 24 | 0xff << 16 | 64),
        (0x8000_0006, _) => leaf(0, 0, 512 << 16 | 6 << 12 | 64, 64 << 18 | 9 << 12 | 64),
        _ => Cpuid::default(),
    }
}

#[test]
fn the_oldest_leaves_give_each_core_its_caches_and_the_package_the_last_one() {
    let identities = ProcessorIdentityMap::new(&[0, 1, 2, 3]).unwrap();
    let processors = LogicalProcessors::new(identities, amd_without_topology_extensions);
    let caches = relationships(&processors, RELATION_CACHE, None);
    let found: Vec<_> = caches.iter().map(|cache| {
        assert_eq!(cache[0x0a], 64);
        (cache[8], cache[9], word(cache, 0x0c), word(cache, 0x10), long(cache, 0x28))
    }).collect();
    assert_eq!(found, [
        (1, 8, 0x8000, 2, 0b0011), (1, 8, 0x8000, 2, 0b1100),
        (1, 0xff, 0x1_0000, 1, 0b0011), (1, 0xff, 0x1_0000, 1, 0b1100),
        (2, 8, 0x8_0000, 0, 0b0011), (2, 8, 0x8_0000, 0, 0b1100),
        // Associativity 9 says "see the leaf you do not have".
        (3, 0, 0x200_0000, 0, 0b1111),
    ]);
}

#[test]
fn a_processor_without_a_last_cache_has_none() {
    let small = |function, index| match function {
        0x8000_0006 => leaf(0, 0, 512 << 16 | 6 << 12 | 64, 0),
        _ => amd_without_topology_extensions(function, index),
    };
    let processors = LogicalProcessors::new(ProcessorIdentityMap::new(&[0]).unwrap(), small);
    let levels: Vec<_> = relationships(&processors, RELATION_CACHE, None).iter()
        .map(|cache| cache[8]).collect();
    assert_eq!(levels, [1, 1, 2]);
}
