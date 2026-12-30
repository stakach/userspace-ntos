//! How the logical processors share cores, caches and packages, as CPUID describes it, and the
//! records in which NT reports it to drivers and to user mode.

use crate::processor_topology::{active_processor_mask, ProcessorIdentityMap};

pub const RELATION_PROCESSOR_CORE: u32 = 0;
pub const RELATION_NUMA_NODE: u32 = 1;
pub const RELATION_CACHE: u32 = 2;
pub const RELATION_PROCESSOR_PACKAGE: u32 = 3;
pub const RELATION_GROUP: u32 = 4;
pub const RELATION_ALL: u32 = 0xffff;

/// `SYSTEM_LOGICAL_PROCESSOR_INFORMATION`.
pub const LEGACY_RECORD_BYTES: usize = 0x20;
/// `SYSTEM_CPU_SET_INFORMATION`.
pub const CPU_SET_RECORD_BYTES: usize = 0x20;
/// `SYSTEM_NUMA_INFORMATION` up to the entry of the only node.
pub const NUMA_MAP_BYTES: usize = 8 + GROUP_AFFINITY_BYTES;

const GROUP_AFFINITY_BYTES: usize = 0x10;
const LARGEST_RECORD: usize = 0x50;
const SMT_CORE: u8 = 1;
const FULLY_ASSOCIATIVE: u8 = 0xff;
/// CPU set ids start here; an id is never a processor number.
const FIRST_CPU_SET_ID: u32 = 0x100;
const CACHES: usize = 8;

/// The registers of a CPUID leaf.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cpuid {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cache {
    level: u8,
    associativity: u8,
    line_bytes: u16,
    bytes: u32,
    /// `PROCESSOR_CACHE_TYPE`.
    kind: u32,
    /// Processors whose APIC ids agree above this bit share the cache.
    shift: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Relation {
    Core,
    Cache(Cache),
    Package,
    NumaNode,
    Group,
}

/// The topology of one processor group and one NUMA node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogicalProcessors {
    identities: ProcessorIdentityMap,
    core_shift: u32,
    package_shift: u32,
    caches: [Option<Cache>; CACHES],
}

/// Bits needed to number `count` things.
fn id_bits(count: u32) -> u32 {
    count.max(1).next_power_of_two().trailing_zeros()
}

/// The APIC id bits below the core and below the package.
fn topology_shifts(cpuid: &impl Fn(u32, u32) -> Cpuid) -> (u32, u32) {
    const EXTENDED_TOPOLOGY: u32 = 0xb;
    const SMT_LEVEL: u32 = 1;
    let highest = cpuid(0, 0).eax;
    if highest >= EXTENDED_TOPOLOGY && cpuid(EXTENDED_TOPOLOGY, 0).ebx & 0xffff != 0 {
        let (mut core, mut package) = (0, 0);
        for level in 0..8 {
            let leaf = cpuid(EXTENDED_TOPOLOGY, level);
            let kind = leaf.ecx >> 8 & 0xff;
            if kind == 0 {
                break;
            }
            package = leaf.eax & 0x1f;
            if kind == SMT_LEVEL {
                core = package;
            }
        }
        return (core, package);
    }
    let features = cpuid(1, 0);
    if features.edx & (1 << 28) == 0 {
        return (0, 0);
    }
    let package = id_bits(features.ebx >> 16 & 0xff);
    let cores = if highest >= 4 && cpuid(4, 0).eax & 0x1f != 0 {
        (cpuid(4, 0).eax >> 26) + 1
    } else if cpuid(0x8000_0000, 0).eax >= 0x8000_0008 {
        (cpuid(0x8000_0008, 0).ecx & 0xff) + 1
    } else {
        1
    };
    (package.saturating_sub(id_bits(cores)), package)
}

/// Intel describes the caches in leaf 4, AMD with the same layout in leaf 0x8000_001D.
fn cache_leaf(cpuid: &impl Fn(u32, u32) -> Cpuid) -> Option<u32> {
    const TOPOLOGY_EXTENSIONS: u32 = 1 << 22;
    if cpuid(0, 0).eax >= 4 && cpuid(4, 0).eax & 0x1f != 0 {
        return Some(4);
    }
    (cpuid(0x8000_0000, 0).eax >= 0x8000_001d
        && cpuid(0x8000_0001, 0).ecx & TOPOLOGY_EXTENSIONS != 0)
        .then_some(0x8000_001d)
}

fn cache(leaf: Cpuid) -> Option<Cache> {
    // CPUID: 1 data, 2 instruction, 3 unified. NT: 0 unified, 1 instruction, 2 data.
    let kind = match leaf.eax & 0x1f {
        1 => 2,
        2 => 1,
        3 => 0,
        _ => return None,
    };
    let line = (leaf.ebx & 0xfff) + 1;
    let partitions = (leaf.ebx >> 12 & 0x3ff) + 1;
    let ways = (leaf.ebx >> 22) + 1;
    let bytes = u64::from(line) * u64::from(partitions) * u64::from(ways) * (u64::from(leaf.ecx) + 1);
    Some(Cache {
        level: (leaf.eax >> 5 & 7) as u8,
        associativity: if leaf.eax & (1 << 9) != 0 {
            FULLY_ASSOCIATIVE
        } else {
            ways.min(u32::from(FULLY_ASSOCIATIVE)) as u8
        },
        line_bytes: line as u16,
        bytes: bytes.min(u64::from(u32::MAX)) as u32,
        kind,
        shift: id_bits((leaf.eax >> 14 & 0xfff) + 1),
    })
}

/// AMD's older leaves give size, line and associativity, but not who shares a cache. On these
/// processors a core has its own first and second level, and the package shares the third.
fn older_caches(
    cpuid: &impl Fn(u32, u32) -> Cpuid, core_shift: u32, package_shift: u32,
) -> [Option<Cache>; CACHES] {
    const FIRST_LEVEL: u32 = 0x8000_0005;
    const LOWER_LEVELS: u32 = 0x8000_0006;
    let mut caches = [None; CACHES];
    if cpuid(0x8000_0000, 0).eax < LOWER_LEVELS {
        return caches;
    }
    let (first, lower) = (cpuid(FIRST_LEVEL, 0), cpuid(LOWER_LEVELS, 0));
    let ways = |register: u32| match register >> 12 & 0xf {
        exact @ 1..=4 => exact as u8,
        5 => 6,
        6 => 8,
        8 => 16,
        10 => 32,
        11 => 48,
        12 => 64,
        13 => 96,
        14 => 128,
        15 => FULLY_ASSOCIATIVE,
        _ => 0, // not known
    };
    // (level, PROCESSOR_CACHE_TYPE, KiB, ways, line, shared by)
    let found = [
        (1, 2, first.ecx >> 24, (first.ecx >> 16) as u8, first.ecx, core_shift),
        (1, 1, first.edx >> 24, (first.edx >> 16) as u8, first.edx, core_shift),
        (2, 0, lower.ecx >> 16, ways(lower.ecx), lower.ecx, core_shift),
        (3, 0, (lower.edx >> 18) * 512, ways(lower.edx), lower.edx, package_shift),
    ];
    let present = found.into_iter().filter(|&(_, _, kib, ..)| kib != 0);
    for (slot, (level, kind, kib, associativity, line, shift)) in caches.iter_mut().zip(present) {
        let (line_bytes, bytes) = ((line & 0xff) as u16, kib.saturating_mul(1024));
        *slot = Some(Cache { level, associativity, line_bytes, bytes, kind, shift });
    }
    caches
}

/// Counts every record and writes those that fit.
struct Output<'a> {
    bytes: &'a mut [u8],
    length: usize,
}

impl Output<'_> {
    fn push(&mut self, record: &[u8]) {
        let end = self.length + record.len();
        if let Some(slot) = self.bytes.get_mut(self.length..end) {
            slot.copy_from_slice(record);
        }
        self.length = end;
    }
}

impl LogicalProcessors {
    pub fn new(identities: ProcessorIdentityMap, cpuid: impl Fn(u32, u32) -> Cpuid) -> Self {
        let (core_shift, package_shift) = topology_shifts(&cpuid);
        let mut caches = [None; CACHES];
        if let Some(leaf) = cache_leaf(&cpuid) {
            for (index, slot) in caches.iter_mut().enumerate() {
                *slot = cache(cpuid(leaf, index as u32));
                if slot.is_none() {
                    break;
                }
            }
        }
        if caches[0].is_none() {
            caches = older_caches(&cpuid, core_shift, package_shift);
        }
        Self { identities, core_shift, package_shift, caches }
    }

    fn count(&self) -> u32 {
        u32::from(self.identities.count())
    }

    fn sharing(&self, processor: u32, shift: u32) -> u64 {
        let part = |index| self.identities.apic_id(index).map(|id| id.checked_shr(shift));
        (0..self.count())
            .filter(|&index| part(index) == part(processor))
            .fold(0, |mask, index| mask | 1 << index)
    }

    /// Each distinct set of processors that share what `shift` separates.
    fn sets(&self, shift: u32) -> impl Iterator<Item = u64> + '_ {
        (0..self.count()).filter_map(move |index| {
            let mask = self.sharing(index, shift);
            (mask.trailing_zeros() == index).then_some(mask)
        })
    }

    fn visit(&self, mut report: impl FnMut(Relation, u64)) {
        let all = active_processor_mask(u64::from(self.count()));
        self.sets(self.core_shift).for_each(|mask| report(Relation::Core, mask));
        for cache in self.caches.iter().flatten() {
            self.sets(cache.shift).for_each(|mask| report(Relation::Cache(*cache), mask));
        }
        self.sets(self.package_shift).for_each(|mask| report(Relation::Package, mask));
        report(Relation::NumaNode, all);
        report(Relation::Group, all);
    }

    /// `SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX` records of one relationship or of all, limited
    /// to those that contain `processor`. Returns the size of all of them; a record that does not
    /// fit into `output` is not written.
    pub fn write_relationships(
        &self,
        relationship: u32,
        processor: Option<u32>,
        output: &mut [u8],
    ) -> usize {
        let mut output = Output { bytes: output, length: 0 };
        self.visit(|relation, mask| {
            let kind = relation.kind();
            if (relationship != RELATION_ALL && relationship != kind)
                || processor.is_some_and(|index| mask >> index & 1 == 0)
            {
                return;
            }
            let mut record = [0; LARGEST_RECORD];
            // The offset of the group affinities, each with its count before it.
            let affinity = match relation {
                Relation::Core => {
                    record[0x08] = smt_flag(mask);
                    0x20
                }
                Relation::Package | Relation::NumaNode => 0x20,
                Relation::Cache(cache) => {
                    cache.encode(&mut record[0x08..]);
                    0x28
                }
                Relation::Group => {
                    // MaximumGroupCount and ActiveGroupCount, then one PROCESSOR_GROUP_INFO.
                    record[0x08] = 1;
                    record[0x0a] = 1;
                    record[0x20] = mask.count_ones() as u8;
                    record[0x21] = mask.count_ones() as u8;
                    0x48
                }
            };
            let size = if relation == Relation::Group {
                affinity + 8
            } else {
                record[affinity - 2] = 1;
                affinity + GROUP_AFFINITY_BYTES
            };
            record[0..4].copy_from_slice(&kind.to_le_bytes());
            record[4..8].copy_from_slice(&(size as u32).to_le_bytes());
            record[affinity..affinity + 8].copy_from_slice(&mask.to_le_bytes());
            output.push(&record[..size]);
        });
        output.length
    }

    /// `SYSTEM_LOGICAL_PROCESSOR_INFORMATION` records, which know no groups.
    pub fn write_legacy(&self, output: &mut [u8]) -> usize {
        let mut output = Output { bytes: output, length: 0 };
        self.visit(|relation, mask| {
            let mut record = [0; LEGACY_RECORD_BYTES];
            record[0..8].copy_from_slice(&mask.to_le_bytes());
            record[8..12].copy_from_slice(&relation.kind().to_le_bytes());
            match relation {
                Relation::Core => record[0x10] = smt_flag(mask),
                Relation::Cache(cache) => cache.encode(&mut record[0x10..]),
                Relation::Package | Relation::NumaNode => {}
                Relation::Group => return,
            }
            output.push(&record);
        });
        output.length
    }

    /// `SYSTEM_NUMA_INFORMATION`: every processor is in node 0.
    pub fn numa_map(&self) -> [u8; NUMA_MAP_BYTES] {
        let mut output = [0; NUMA_MAP_BYTES];
        let mask = active_processor_mask(u64::from(self.count()));
        output[8..16].copy_from_slice(&mask.to_le_bytes());
        output
    }

    /// `SYSTEM_CPU_SET_INFORMATION`: one record for each processor.
    pub fn write_cpu_sets(&self, output: &mut [u8]) -> usize {
        let mut output = Output { bytes: output, length: 0 };
        let last_level = self.caches.iter().flatten().max_by_key(|cache| cache.level);
        for index in 0..self.count() {
            // NT names a shared part by its first processor.
            let first = |shift| self.sharing(index, shift).trailing_zeros() as u8;
            let mut record = [0; CPU_SET_RECORD_BYTES];
            record[0..4].copy_from_slice(&(CPU_SET_RECORD_BYTES as u32).to_le_bytes());
            record[8..12].copy_from_slice(&(FIRST_CPU_SET_ID + index).to_le_bytes());
            record[0x0e] = index as u8;
            record[0x0f] = first(self.core_shift);
            record[0x10] = first(last_level.map_or(self.package_shift, |cache| cache.shift));
            output.push(&record);
        }
        output.length
    }
}

fn smt_flag(mask: u64) -> u8 {
    if mask.count_ones() > 1 { SMT_CORE } else { 0 }
}

impl Relation {
    const fn kind(self) -> u32 {
        match self {
            Self::Core => RELATION_PROCESSOR_CORE,
            Self::NumaNode => RELATION_NUMA_NODE,
            Self::Cache(_) => RELATION_CACHE,
            Self::Package => RELATION_PROCESSOR_PACKAGE,
            Self::Group => RELATION_GROUP,
        }
    }
}

impl Cache {
    /// `CACHE_DESCRIPTOR`, with which `CACHE_RELATIONSHIP` begins too.
    fn encode(self, output: &mut [u8]) {
        output[0] = self.level;
        output[1] = self.associativity;
        output[2..4].copy_from_slice(&self.line_bytes.to_le_bytes());
        output[4..8].copy_from_slice(&self.bytes.to_le_bytes());
        output[8..12].copy_from_slice(&self.kind.to_le_bytes());
    }
}
