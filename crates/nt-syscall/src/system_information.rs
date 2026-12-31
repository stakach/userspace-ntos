//! Fixed-layout NT5 x64 system-information records and query-size policy.

use crate::{STATUS_ACCESS_VIOLATION, STATUS_INFO_LENGTH_MISMATCH, STATUS_INVALID_INFO_CLASS};

pub const STATUS_DATATYPE_MISALIGNMENT: u32 = 0x8000_0002;

mod firmware_table;
mod handle_list;
mod machine_records;
mod process_list;
pub mod processor_times;
mod records;
pub use firmware_table::*;
pub use handle_list::*;
pub use machine_records::*;
pub use process_list::*;
pub use records::*;

pub const SYSTEM_BASIC_INFORMATION_CLASS: u32 = 0;
pub const SYSTEM_PROCESSOR_INFORMATION_CLASS: u32 = 1;
pub const SYSTEM_TIME_OF_DAY_INFORMATION_CLASS: u32 = 3;
pub const SYSTEM_FLAGS_INFORMATION_CLASS: u32 = 9;
pub const SYSTEM_MODULE_INFORMATION_CLASS: u32 = 11;
pub const SYSTEM_EXTEND_SERVICE_TABLE_INFORMATION_CLASS: u32 = 38;
pub const SYSTEM_CURRENT_TIME_ZONE_INFORMATION_CLASS: u32 = 44;
pub const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_CLASS: u32 = 8;
pub const SYSTEM_NUMA_PROCESSOR_MAP_CLASS: u32 = 55;
pub const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_CLASS: u32 = 73;
pub const SYSTEM_PROCESSOR_IDLE_CYCLE_TIME_INFORMATION_CLASS: u32 = 83;
/// Classes of `NtQuerySystemInformationEx`.
pub const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX_CLASS: u32 = 107;
pub const SYSTEM_CPU_SET_INFORMATION_CLASS: u32 = 175;
pub const SYSTEM_SESSION_CREATE_CLASS: u32 = 47;
pub const SYSTEM_SESSION_DETACH_CLASS: u32 = 48;

pub const SYSTEM_BASIC_INFORMATION_SIZE: usize = 0x40;
pub const SYSTEM_PROCESSOR_INFORMATION_SIZE: usize = 0x0c;
pub const SYSTEM_TIME_OF_DAY_INFORMATION_SIZE: usize = 0x30;
pub const SYSTEM_FLAGS_INFORMATION_SIZE: usize = 0x04;
pub const SYSTEM_EXTEND_SERVICE_TABLE_INFORMATION_SIZE: usize = 0x10;
pub const RTL_PROCESS_MODULES_HEADER_SIZE: usize = 0x08;
pub const RTL_PROCESS_MODULE_INFORMATION_SIZE: usize = 0x128;
pub const RTL_PROCESS_MODULE_FULL_PATH_NAME_SIZE: usize = 256;
pub const SYSTEM_CURRENT_TIME_ZONE_INFORMATION_SIZE: usize = 0xac;
pub const SYSTEM_SESSION_ID_INFORMATION_SIZE: usize = 0x04;

/// Classes whose query path performs the generic user-output probe.
pub const fn supports_query_output(class: u32) -> bool {
    matches!(class,
        SYSTEM_BASIC_INFORMATION_CLASS | SYSTEM_PROCESSOR_INFORMATION_CLASS
        | SYSTEM_TIME_OF_DAY_INFORMATION_CLASS | SYSTEM_MODULE_INFORMATION_CLASS
        | SYSTEM_FLAGS_INFORMATION_CLASS | SYSTEM_CURRENT_TIME_ZONE_INFORMATION_CLASS
        | SYSTEM_PERFORMANCE_INFORMATION_CLASS | SYSTEM_TIME_ADJUSTMENT_INFORMATION_CLASS
        | SYSTEM_KERNEL_DEBUGGER_INFORMATION_CLASS | SYSTEM_RANGE_START_INFORMATION_CLASS
        | SYSTEM_PAGE_FILE_INFORMATION_CLASS | SYSTEM_PROCESS_INFORMATION_CLASS
        | SYSTEM_EXTENDED_PROCESS_INFORMATION_CLASS | SYSTEM_PROCESS_ID_INFORMATION_CLASS
        | SYSTEM_NUMA_PROCESSOR_MAP_CLASS | SYSTEM_LOGICAL_PROCESSOR_INFORMATION_CLASS
        | SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION_CLASS
        | SYSTEM_PROCESSOR_IDLE_CYCLE_TIME_INFORMATION_CLASS
        | SYSTEM_HANDLE_INFORMATION_CLASS | SYSTEM_EXTENDED_HANDLE_INFORMATION_CLASS
        | SYSTEM_FILE_CACHE_INFORMATION_CLASS | SYSTEM_RECOMMENDED_SHARED_DATA_ALIGNMENT_CLASS
        | SYSTEM_EMULATION_BASIC_INFORMATION_CLASS | SYSTEM_EMULATION_PROCESSOR_INFORMATION_CLASS
        | SYSTEM_MODULE_INFORMATION_EX_CLASS | SYSTEM_DYNAMIC_TIME_ZONE_INFORMATION_CLASS
        | SYSTEM_CODE_INTEGRITY_INFORMATION_CLASS | SYSTEM_PROCESSOR_BRAND_STRING_CLASS
        | SYSTEM_NATIVE_BASIC_INFORMATION_CLASS | SYSTEM_KERNEL_DEBUGGER_INFORMATION_EX_CLASS
        | SYSTEM_PROCESSOR_FEATURES_INFORMATION_CLASS
        | SYSTEM_FIRMWARE_TABLE_INFORMATION_CLASS)
}

#[cfg(test)]
mod query_output_page_tests {
    use super::*;
    use alloc::vec::Vec;

    const LIMIT: u64 = 0x20_000;

    #[test]
    fn enumerates_each_output_page_then_distinct_return_length_page() {
        let pages: Vec<_> = QueryOutputPages::new(0, 0x1ff0, 0x2020, 0x8000, LIMIT)
            .unwrap().collect();
        assert_eq!(pages, [0x1000, 0x2000, 0x3000, 0x4000, 0x8000]);
    }

    #[test]
    fn deduplicates_return_length_page_inside_buffer() {
        let pages: Vec<_> = QueryOutputPages::new(0, 0x2000, 0x3000, 0x3000, LIMIT)
            .unwrap().collect();
        assert_eq!(pages, [0x2000, 0x3000, 0x4000]);
    }

    #[test]
    fn zero_length_does_not_touch_buffer() {
        let pages: Vec<_> = QueryOutputPages::new(0, u64::MAX, 0, 0x5000, LIMIT)
            .unwrap().collect();
        assert_eq!(pages, [0x5000]);
    }

    #[test]
    fn checked_ranges_and_alignment_preserve_query_priority() {
        assert!(matches!(QueryOutputPages::new(u32::MAX, 3, 8, 5, LIMIT),
            Err(STATUS_INVALID_INFO_CLASS)));
        assert!(matches!(QueryOutputPages::new(0, 3, u64::MAX, 5, LIMIT),
            Err(0x8000_0002)));
        assert!(matches!(QueryOutputPages::new(0, 4, u64::MAX, 0, LIMIT),
            Err(0xC000_0005)));
        assert!(matches!(QueryOutputPages::new(0, 4, 8, u64::MAX, LIMIT),
            Err(0x8000_0002)));
        assert!(matches!(QueryOutputPages::new(0, 4, 8, LIMIT, LIMIT),
            Err(0xC000_0005)));
    }

}

/// Pages the generic query output probes may touch, in probe order. This performs only the
/// admission checks that precede the probe; the executive still probes and writes the bytes.
pub struct QueryOutputPages {
    next_buffer: Option<u64>,
    last_buffer: u64,
    ret_page: Option<u64>,
}

impl QueryOutputPages {
    pub fn new(
        class: u32, buffer: u64, length: u64, return_length: u64, user_limit: u64,
    ) -> Result<Self, u32> {
        if !supports_query_output(class) { return Err(STATUS_INVALID_INFO_CLASS); }
        if length != 0 && buffer & (query_output_alignment(class) - 1) != 0 {
            return Err(STATUS_DATATYPE_MISALIGNMENT);
        }
        let end = if length == 0 { buffer } else {
            buffer.checked_add(length).filter(|end| *end <= user_limit)
                .ok_or(STATUS_ACCESS_VIOLATION)?
        };
        if return_length != 0 {
            if return_length & 3 != 0 { return Err(STATUS_DATATYPE_MISALIGNMENT); }
            return_length.checked_add(4).filter(|end| *end <= user_limit)
                .ok_or(STATUS_ACCESS_VIOLATION)?;
        }
        let first = (length != 0).then_some(buffer & !0xfff);
        let last = if length == 0 { 0 } else { (end - 1) & !0xfff };
        let ret_page = (return_length != 0).then_some(return_length & !0xfff)
            .filter(|page| first.is_none_or(|first| *page < first || *page > last));
        Ok(Self { next_buffer: first, last_buffer: last, ret_page })
    }
}

impl Iterator for QueryOutputPages {
    type Item = u64;
    fn next(&mut self) -> Option<Self::Item> {
        if let Some(page) = self.next_buffer {
            self.next_buffer = (page < self.last_buffer).then(|| page + 0x1000);
            return Some(page);
        }
        self.ret_page.take()
    }
}

pub const PROCESSOR_ARCHITECTURE_AMD64: u16 = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum X86Vendor {
    Intel,
    Amd,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemBasicInformation {
    pub timer_resolution_100ns: u32,
    pub page_size: u32,
    pub number_of_physical_pages: u32,
    pub lowest_physical_page_number: u32,
    pub highest_physical_page_number: u32,
    pub allocation_granularity: u32,
    pub minimum_user_mode_address: u64,
    pub maximum_user_mode_address: u64,
    pub active_processors_affinity_mask: u64,
    pub number_of_processors: u8,
}

impl SystemBasicInformation {
    pub fn encode(self) -> [u8; SYSTEM_BASIC_INFORMATION_SIZE] {
        let mut output = [0u8; SYSTEM_BASIC_INFORMATION_SIZE];
        put_u32(&mut output, 0x04, self.timer_resolution_100ns);
        put_u32(&mut output, 0x08, self.page_size);
        put_u32(&mut output, 0x0c, self.number_of_physical_pages);
        put_u32(&mut output, 0x10, self.lowest_physical_page_number);
        put_u32(&mut output, 0x14, self.highest_physical_page_number);
        put_u32(&mut output, 0x18, self.allocation_granularity);
        put_u64(&mut output, 0x20, self.minimum_user_mode_address);
        put_u64(&mut output, 0x28, self.maximum_user_mode_address);
        put_u64(&mut output, 0x30, self.active_processors_affinity_mask);
        output[0x38] = self.number_of_processors;
        output
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemProcessorInformation {
    pub processor_architecture: u16,
    pub processor_level: u16,
    pub processor_revision: u16,
    pub processor_feature_bits: u32,
}

impl SystemProcessorInformation {
    pub fn encode(self) -> [u8; SYSTEM_PROCESSOR_INFORMATION_SIZE] {
        let mut output = [0u8; SYSTEM_PROCESSOR_INFORMATION_SIZE];
        put_u16(&mut output, 0x00, self.processor_architecture);
        put_u16(&mut output, 0x02, self.processor_level);
        put_u16(&mut output, 0x04, self.processor_revision);
        put_u32(&mut output, 0x08, self.processor_feature_bits);
        output
    }
}

/// Converts architectural CPUID leaves to the NT kernel's AMD64 processor fields and KF_* mask.
pub fn amd64_processor_information_from_cpuid(
    vendor: X86Vendor,
    version_eax: u32,
    feature_ecx: u32,
    feature_edx: u32,
    extended_feature_edx: u32,
    xstate_enabled: bool,
) -> SystemProcessorInformation {
    const KF_RDTSC: u32 = 0x0000_0002;
    const KF_CR4: u32 = 0x0000_0004;
    const KF_CMOV: u32 = 0x0000_0008;
    const KF_GLOBAL_PAGE: u32 = 0x0000_0010;
    const KF_LARGE_PAGE: u32 = 0x0000_0020;
    const KF_MTRR: u32 = 0x0000_0040;
    const KF_CMPXCHG8B: u32 = 0x0000_0080;
    const KF_MMX: u32 = 0x0000_0100;
    const KF_DTS: u32 = 0x0000_0200;
    const KF_PAT: u32 = 0x0000_0400;
    const KF_FXSR: u32 = 0x0000_0800;
    const KF_FAST_SYSCALL: u32 = 0x0000_1000;
    const KF_XMMI: u32 = 0x0000_2000;
    const KF_XMMI64: u32 = 0x0001_0000;
    const KF_BRANCH: u32 = 0x0002_0000;
    const KF_SSE3: u32 = 0x0008_0000;
    const KF_CMPXCHG16B: u32 = 0x0010_0000;
    const KF_AUTHENTICAMD: u32 = 0x0020_0000;
    const KF_XSTATE: u32 = 0x0080_0000;
    const KF_GENUINE_INTEL: u32 = 0x0100_0000;
    const KF_NX_BIT: u32 = 0x2000_0000;
    const KF_NX_ENABLED: u32 = 0x8000_0000;

    let base_family = ((version_eax >> 8) & 0x0f) as u16;
    let extended_family = ((version_eax >> 20) & 0xff) as u16;
    let processor_level = if base_family == 0x0f {
        base_family.saturating_add(extended_family)
    } else {
        base_family
    };

    let mut model = ((version_eax >> 4) & 0x0f) as u16;
    if base_family == 0x0f || (base_family == 6 && vendor == X86Vendor::Intel) {
        model |= (((version_eax >> 16) & 0x0f) as u16) << 4;
    }
    let processor_revision = (model << 8) | (version_eax & 0x0f) as u16;

    let mut bits = 0u32;
    if feature_edx & (1 << 1) != 0 {
        bits |= KF_CR4;
    }
    if feature_edx & (1 << 3) != 0 {
        bits |= KF_LARGE_PAGE | KF_CR4;
    }
    if feature_edx & (1 << 4) != 0 {
        bits |= KF_RDTSC;
    }
    if feature_edx & (1 << 8) != 0 {
        bits |= KF_CMPXCHG8B;
    }
    if feature_edx & (1 << 11) != 0 {
        bits |= KF_FAST_SYSCALL;
    }
    if feature_edx & (1 << 12) != 0 {
        bits |= KF_MTRR;
    }
    if feature_edx & (1 << 13) != 0 {
        bits |= KF_GLOBAL_PAGE | KF_CR4;
    }
    if feature_edx & (1 << 15) != 0 {
        bits |= KF_CMOV;
    }
    if feature_edx & (1 << 16) != 0 {
        bits |= KF_PAT;
    }
    if feature_edx & (1 << 21) != 0 {
        bits |= KF_DTS;
    }
    if feature_edx & (1 << 23) != 0 {
        bits |= KF_MMX;
    }
    if feature_edx & (1 << 24) != 0 {
        bits |= KF_FXSR;
    }
    if feature_edx & (1 << 25) != 0 {
        bits |= KF_XMMI;
    }
    if feature_edx & (1 << 26) != 0 {
        bits |= KF_XMMI64;
    }
    if feature_ecx & 1 != 0 {
        bits |= KF_SSE3;
    }
    if feature_ecx & (1 << 13) != 0 {
        bits |= KF_CMPXCHG16B;
    }
    if xstate_enabled && feature_ecx & (1 << 26) != 0 {
        bits |= KF_XSTATE;
    }
    if extended_feature_edx & (1 << 20) != 0 {
        bits |= KF_NX_BIT | KF_NX_ENABLED;
    }
    bits |= match vendor {
        X86Vendor::Intel => KF_GENUINE_INTEL,
        X86Vendor::Amd => KF_AUTHENTICAMD | KF_BRANCH,
        X86Vendor::Other => 0,
    };

    SystemProcessorInformation {
        processor_architecture: PROCESSOR_ARCHITECTURE_AMD64,
        processor_level,
        processor_revision,
        processor_feature_bits: bits,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemTimeOfDayInformation {
    pub boot_time_100ns: u64,
    pub current_time_100ns: u64,
    pub time_zone_bias_100ns: i64,
    pub time_zone_id: u32,
}

impl SystemTimeOfDayInformation {
    pub fn encode(self) -> [u8; SYSTEM_TIME_OF_DAY_INFORMATION_SIZE] {
        let mut output = [0u8; SYSTEM_TIME_OF_DAY_INFORMATION_SIZE];
        put_u64(&mut output, 0x00, self.boot_time_100ns);
        put_u64(&mut output, 0x08, self.current_time_100ns);
        put_u64(&mut output, 0x10, self.time_zone_bias_100ns as u64);
        put_u32(&mut output, 0x18, self.time_zone_id);
        output
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemFlagsInformation {
    pub flags: u32,
}

impl SystemFlagsInformation {
    pub fn encode(self) -> [u8; SYSTEM_FLAGS_INFORMATION_SIZE] {
        self.flags.to_le_bytes()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemModuleEntry {
    pub section: u32,
    pub mapped_base: u64,
    pub image_base: u64,
    pub image_size: u32,
    pub flags: u32,
    pub load_order_index: u16,
    pub init_order_index: u16,
    pub load_count: u16,
    pub offset_to_file_name: u16,
    pub full_path_name_len: u16,
    pub full_path_name: [u8; RTL_PROCESS_MODULE_FULL_PATH_NAME_SIZE],
    /// From the image's own headers.
    pub check_sum: u32,
    pub time_date_stamp: u32,
    pub default_base: u64,
}

impl SystemModuleEntry {
    pub const EMPTY: Self = Self {
        section: 0,
        mapped_base: 0,
        image_base: 0,
        image_size: 0,
        flags: 0,
        load_order_index: 0,
        init_order_index: 0,
        load_count: 0,
        offset_to_file_name: 0,
        full_path_name_len: 0,
        full_path_name: [0; RTL_PROCESS_MODULE_FULL_PATH_NAME_SIZE],
        check_sum: 0,
        time_date_stamp: 0,
        default_base: 0,
    };

    pub fn new(
        full_path_name: &[u8],
        mapped_base: u64,
        image_base: u64,
        image_size: u32,
        flags: u32,
        load_order_index: u16,
        init_order_index: u16,
        load_count: u16,
    ) -> Option<Self> {
        if full_path_name.is_empty()
            || full_path_name.len() > RTL_PROCESS_MODULE_FULL_PATH_NAME_SIZE
            || image_base == 0
            || image_size == 0
        {
            return None;
        }

        let mut entry = Self {
            section: 0,
            mapped_base,
            image_base,
            image_size,
            flags,
            load_order_index,
            init_order_index,
            load_count,
            offset_to_file_name: module_file_name_offset(full_path_name),
            full_path_name_len: full_path_name.len() as u16,
            full_path_name: [0; RTL_PROCESS_MODULE_FULL_PATH_NAME_SIZE],
            check_sum: 0,
            time_date_stamp: 0,
            default_base: 0,
        };
        entry.full_path_name[..full_path_name.len()].copy_from_slice(full_path_name);
        Some(entry)
    }

    pub fn path(&self) -> &[u8] {
        &self.full_path_name[..self.full_path_name_len as usize]
    }
}

pub fn system_module_information_required_length(module_count: usize) -> Option<usize> {
    module_count
        .checked_mul(RTL_PROCESS_MODULE_INFORMATION_SIZE)
        .and_then(|modules| RTL_PROCESS_MODULES_HEADER_SIZE.checked_add(modules))
}

pub fn encode_system_module_information(
    output: &mut [u8],
    modules: &[SystemModuleEntry],
) -> Result<u32, QueryError> {
    let required_length =
        system_module_information_required_length(modules.len()).ok_or(QueryError {
            status: STATUS_INFO_LENGTH_MISMATCH,
            return_length: u32::MAX,
        })?;
    let return_length = required_length.min(u32::MAX as usize) as u32;

    output.fill(0);
    if output.len() >= RTL_PROCESS_MODULES_HEADER_SIZE {
        put_u32(output, 0, modules.len() as u32);
    }

    for (index, module) in modules.iter().enumerate() {
        let Some(entry_span) = index.checked_mul(RTL_PROCESS_MODULE_INFORMATION_SIZE) else {
            break;
        };
        let Some(offset) = RTL_PROCESS_MODULES_HEADER_SIZE.checked_add(entry_span) else {
            break;
        };
        if output.len() < offset + RTL_PROCESS_MODULE_INFORMATION_SIZE {
            break;
        }
        encode_module_entry(output, offset, module);
    }

    if output.len() < required_length {
        Err(QueryError {
            status: STATUS_INFO_LENGTH_MISMATCH,
            return_length,
        })
    } else {
        Ok(return_length)
    }
}

fn encode_module_entry(output: &mut [u8], offset: usize, module: &SystemModuleEntry) {
    put_u32(output, offset, module.section);
    put_u64(output, offset + 0x08, module.mapped_base);
    put_u64(output, offset + 0x10, module.image_base);
    put_u32(output, offset + 0x18, module.image_size);
    put_u32(output, offset + 0x1c, module.flags);
    put_u16(output, offset + 0x20, module.load_order_index);
    put_u16(output, offset + 0x22, module.init_order_index);
    put_u16(output, offset + 0x24, module.load_count);
    put_u16(output, offset + 0x26, module.offset_to_file_name);
    let path_len = (module.full_path_name_len as usize).min(RTL_PROCESS_MODULE_FULL_PATH_NAME_SIZE);
    output[offset + 0x28..offset + 0x28 + path_len]
        .copy_from_slice(&module.full_path_name[..path_len]);
}

fn module_file_name_offset(path: &[u8]) -> u16 {
    let mut offset = 0usize;
    for (index, &byte) in path.iter().enumerate() {
        if byte == b'\\' || byte == b'/' {
            offset = index + 1;
        }
    }
    offset.min(u16::MAX as usize) as u16
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemInformationKind {
    Basic,
    Processor,
    TimeOfDay,
    Flags,
    CurrentTimeZone,
    Performance,
    TimeAdjustment,
    KernelDebugger,
    RangeStart,
    SharedDataAlignment,
    EmulationBasic,
    EmulationProcessor,
    DynamicTimeZone,
    CodeIntegrity,
    ProcessorBrand,
    FileCache,
    KernelDebuggerEx,
    ProcessorFeatures,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryPlan {
    pub kind: SystemInformationKind,
    pub copy_length: usize,
    pub return_length: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryError {
    pub status: u32,
    pub return_length: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemSetInformationKind {
    Flags,
    ExtendServiceTable,
    CurrentTimeZone,
    SessionCreate,
    SessionDetach,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetPlan {
    pub kind: SystemSetInformationKind,
    pub copy_length: usize,
}

/// Applies the ReactOS NT5 query-size rules after the generic syscall buffer probe.
pub fn query_plan(class: u32, buffer_length: usize) -> Result<QueryPlan, QueryError> {
    match class {
        SYSTEM_BASIC_INFORMATION_CLASS => {
            if buffer_length != SYSTEM_BASIC_INFORMATION_SIZE {
                return Err(QueryError {
                    status: STATUS_INFO_LENGTH_MISMATCH,
                    return_length: SYSTEM_BASIC_INFORMATION_SIZE as u32,
                });
            }
            Ok(QueryPlan {
                kind: SystemInformationKind::Basic,
                copy_length: SYSTEM_BASIC_INFORMATION_SIZE,
                return_length: SYSTEM_BASIC_INFORMATION_SIZE as u32,
            })
        }
        SYSTEM_PROCESSOR_INFORMATION_CLASS => {
            if buffer_length < SYSTEM_PROCESSOR_INFORMATION_SIZE {
                return Err(QueryError {
                    status: STATUS_INFO_LENGTH_MISMATCH,
                    return_length: SYSTEM_PROCESSOR_INFORMATION_SIZE as u32,
                });
            }
            Ok(QueryPlan {
                kind: SystemInformationKind::Processor,
                copy_length: SYSTEM_PROCESSOR_INFORMATION_SIZE,
                return_length: SYSTEM_PROCESSOR_INFORMATION_SIZE as u32,
            })
        }
        SYSTEM_TIME_OF_DAY_INFORMATION_CLASS => {
            if buffer_length > SYSTEM_TIME_OF_DAY_INFORMATION_SIZE {
                return Err(QueryError {
                    status: STATUS_INFO_LENGTH_MISMATCH,
                    return_length: 0,
                });
            }
            Ok(QueryPlan {
                kind: SystemInformationKind::TimeOfDay,
                copy_length: buffer_length,
                return_length: buffer_length as u32,
            })
        }
        SYSTEM_FLAGS_INFORMATION_CLASS => {
            if buffer_length != SYSTEM_FLAGS_INFORMATION_SIZE {
                return Err(QueryError {
                    status: STATUS_INFO_LENGTH_MISMATCH,
                    return_length: SYSTEM_FLAGS_INFORMATION_SIZE as u32,
                });
            }
            Ok(QueryPlan {
                kind: SystemInformationKind::Flags,
                copy_length: SYSTEM_FLAGS_INFORMATION_SIZE,
                return_length: SYSTEM_FLAGS_INFORMATION_SIZE as u32,
            })
        }
        SYSTEM_CURRENT_TIME_ZONE_INFORMATION_CLASS => {
            if buffer_length != SYSTEM_CURRENT_TIME_ZONE_INFORMATION_SIZE {
                return Err(QueryError {
                    status: STATUS_INFO_LENGTH_MISMATCH,
                    return_length: SYSTEM_CURRENT_TIME_ZONE_INFORMATION_SIZE as u32,
                });
            }
            Ok(QueryPlan {
                kind: SystemInformationKind::CurrentTimeZone,
                copy_length: SYSTEM_CURRENT_TIME_ZONE_INFORMATION_SIZE,
                return_length: SYSTEM_CURRENT_TIME_ZONE_INFORMATION_SIZE as u32,
            })
        }
        // The remaining classes take a fixed record: either exactly, or as a prefix of a larger
        // buffer. ReactOS reports the required size on a mismatch only for some of them.
        SYSTEM_PERFORMANCE_INFORMATION_CLASS => fixed_record_plan(
            SystemInformationKind::Performance, SYSTEM_PERFORMANCE_INFORMATION_SIZE,
            buffer_length >= SYSTEM_PERFORMANCE_INFORMATION_SIZE, true),
        SYSTEM_TIME_ADJUSTMENT_INFORMATION_CLASS => fixed_record_plan(
            SystemInformationKind::TimeAdjustment, SYSTEM_QUERY_TIME_ADJUST_INFORMATION_SIZE,
            buffer_length == SYSTEM_QUERY_TIME_ADJUST_INFORMATION_SIZE, true),
        SYSTEM_KERNEL_DEBUGGER_INFORMATION_CLASS => fixed_record_plan(
            SystemInformationKind::KernelDebugger, SYSTEM_KERNEL_DEBUGGER_INFORMATION_SIZE,
            buffer_length >= SYSTEM_KERNEL_DEBUGGER_INFORMATION_SIZE, false),
        SYSTEM_RANGE_START_INFORMATION_CLASS => fixed_record_plan(
            SystemInformationKind::RangeStart, SYSTEM_RANGE_START_INFORMATION_SIZE,
            buffer_length == SYSTEM_RANGE_START_INFORMATION_SIZE, false),
        _ => match machine_records::record(class) {
            Some((kind, size, exact)) => fixed_record_plan(
                kind, size, buffer_length == size || !exact && buffer_length > size, true),
            None => Err(QueryError { status: STATUS_INVALID_INFO_CLASS, return_length: 0 }),
        },
    }
}

fn fixed_record_plan(
    kind: SystemInformationKind, size: usize, length_accepted: bool, mismatch_reports_size: bool,
) -> Result<QueryPlan, QueryError> {
    if !length_accepted {
        return Err(QueryError {
            status: STATUS_INFO_LENGTH_MISMATCH,
            return_length: if mismatch_reports_size { size as u32 } else { 0 },
        });
    }
    Ok(QueryPlan { kind, copy_length: size, return_length: size as u32 })
}

/// Validate class 44's set length and return the prefix consumed by the kernel.
pub fn set_current_time_zone_plan(buffer_length: usize) -> Result<usize, u32> {
    if buffer_length < SYSTEM_CURRENT_TIME_ZONE_INFORMATION_SIZE {
        Err(STATUS_INFO_LENGTH_MISMATCH)
    } else {
        Ok(SYSTEM_CURRENT_TIME_ZONE_INFORMATION_SIZE)
    }
}

/// Applies the ReactOS NT5 set-size rules for the system-information classes we implement.
pub fn set_plan(class: u32, buffer_length: usize) -> Result<SetPlan, u32> {
    match class {
        SYSTEM_FLAGS_INFORMATION_CLASS => {
            if buffer_length != SYSTEM_FLAGS_INFORMATION_SIZE {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            Ok(SetPlan {
                kind: SystemSetInformationKind::Flags,
                copy_length: SYSTEM_FLAGS_INFORMATION_SIZE,
            })
        }
        SYSTEM_EXTEND_SERVICE_TABLE_INFORMATION_CLASS => {
            if buffer_length != SYSTEM_EXTEND_SERVICE_TABLE_INFORMATION_SIZE {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            Ok(SetPlan {
                kind: SystemSetInformationKind::ExtendServiceTable,
                copy_length: SYSTEM_EXTEND_SERVICE_TABLE_INFORMATION_SIZE,
            })
        }
        SYSTEM_CURRENT_TIME_ZONE_INFORMATION_CLASS => {
            let copy_length = set_current_time_zone_plan(buffer_length)?;
            Ok(SetPlan {
                kind: SystemSetInformationKind::CurrentTimeZone,
                copy_length,
            })
        }
        SYSTEM_SESSION_CREATE_CLASS => {
            if buffer_length != SYSTEM_SESSION_ID_INFORMATION_SIZE {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            Ok(SetPlan {
                kind: SystemSetInformationKind::SessionCreate,
                copy_length: SYSTEM_SESSION_ID_INFORMATION_SIZE,
            })
        }
        SYSTEM_SESSION_DETACH_CLASS => {
            if buffer_length != SYSTEM_SESSION_ID_INFORMATION_SIZE {
                return Err(STATUS_INFO_LENGTH_MISMATCH);
            }
            Ok(SetPlan {
                kind: SystemSetInformationKind::SessionDetach,
                copy_length: SYSTEM_SESSION_ID_INFORMATION_SIZE,
            })
        }
        _ => Err(STATUS_INVALID_INFO_CLASS),
    }
}

fn put_u16(output: &mut [u8], offset: usize, value: u16) {
    output[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(output: &mut [u8], offset: usize, value: u32) {
    output[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(output: &mut [u8], offset: usize, value: u64) {
    output[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn basic_information_has_the_nt5_x64_layout() {
        let output = SystemBasicInformation {
            timer_resolution_100ns: 10_000,
            page_size: 0x1000,
            number_of_physical_pages: 0x8000,
            lowest_physical_page_number: 0x100,
            highest_physical_page_number: 0x80ff,
            allocation_granularity: 0x1_0000,
            minimum_user_mode_address: 0x1_0000,
            maximum_user_mode_address: 0x0000_07ff_fffe_ffff,
            active_processors_affinity_mask: 1,
            number_of_processors: 1,
        }
        .encode();

        assert_eq!(output.len(), 0x40);
        assert_eq!(&output[0x00..0x04], &[0; 4]);
        assert_eq!(
            u32::from_le_bytes(output[0x04..0x08].try_into().unwrap()),
            10_000
        );
        assert_eq!(
            u32::from_le_bytes(output[0x08..0x0c].try_into().unwrap()),
            0x1000
        );
        assert_eq!(
            u32::from_le_bytes(output[0x0c..0x10].try_into().unwrap()),
            0x8000
        );
        assert_eq!(
            u32::from_le_bytes(output[0x10..0x14].try_into().unwrap()),
            0x100
        );
        assert_eq!(
            u32::from_le_bytes(output[0x14..0x18].try_into().unwrap()),
            0x80ff
        );
        assert_eq!(
            u32::from_le_bytes(output[0x18..0x1c].try_into().unwrap()),
            0x1_0000
        );
        assert_eq!(&output[0x1c..0x20], &[0; 4]);
        assert_eq!(
            u64::from_le_bytes(output[0x20..0x28].try_into().unwrap()),
            0x1_0000
        );
        assert_eq!(
            u64::from_le_bytes(output[0x28..0x30].try_into().unwrap()),
            0x0000_07ff_fffe_ffff
        );
        assert_eq!(
            u64::from_le_bytes(output[0x30..0x38].try_into().unwrap()),
            1
        );
        assert_eq!(output[0x38], 1);
        assert_eq!(&output[0x39..], &[0; 7]);
    }

    #[test]
    fn processor_information_has_the_nt5_x64_layout() {
        let output = SystemProcessorInformation {
            processor_architecture: PROCESSOR_ARCHITECTURE_AMD64,
            processor_level: 6,
            processor_revision: 0x9702,
            processor_feature_bits: 0xa111_39fe,
        }
        .encode();

        assert_eq!(output, [9, 0, 6, 0, 2, 0x97, 0, 0, 0xfe, 0x39, 0x11, 0xa1]);
    }

    #[test]
    fn cpuid_is_translated_to_nt_processor_fields() {
        // Intel family 6, extended model 9, model 7, stepping 2.
        let version = 2 | (7 << 4) | (6 << 8) | (9 << 16);
        let info = amd64_processor_information_from_cpuid(
            X86Vendor::Intel,
            version,
            1 | (1 << 13) | (1 << 26),
            (1 << 1)
                | (1 << 3)
                | (1 << 4)
                | (1 << 8)
                | (1 << 11)
                | (1 << 12)
                | (1 << 13)
                | (1 << 15)
                | (1 << 16)
                | (1 << 23)
                | (1 << 24)
                | (1 << 25)
                | (1 << 26),
            1 << 20,
            true,
        );
        assert_eq!(info.processor_architecture, PROCESSOR_ARCHITECTURE_AMD64);
        assert_eq!(info.processor_level, 6);
        assert_eq!(info.processor_revision, 0x9702);
        assert_ne!(info.processor_feature_bits & 0x0100_0000, 0);
        assert_ne!(info.processor_feature_bits & 0xa000_0000, 0);
        assert_ne!(info.processor_feature_bits & 0x0080_0000, 0);
    }

    #[test]
    fn xstate_requires_kernel_context_support() {
        let info =
            amd64_processor_information_from_cpuid(X86Vendor::Intel, 6 << 8, 1 << 26, 0, 0, false);
        assert_eq!(info.processor_feature_bits & 0x0080_0000, 0);
    }

    #[test]
    fn fixed_class_length_rules_match_reactos() {
        for length in [0, 63, 65] {
            assert_eq!(
                query_plan(0, length).unwrap_err().status,
                STATUS_INFO_LENGTH_MISMATCH
            );
            assert_eq!(query_plan(0, length).unwrap_err().return_length, 64);
        }
        assert_eq!(query_plan(0, 64).unwrap().copy_length, 64);

        for length in [0, 11] {
            assert_eq!(
                query_plan(1, length).unwrap_err().status,
                STATUS_INFO_LENGTH_MISMATCH
            );
            assert_eq!(query_plan(1, length).unwrap_err().return_length, 12);
        }
        assert_eq!(query_plan(1, 12).unwrap().copy_length, 12);
        assert_eq!(query_plan(1, 13).unwrap().copy_length, 12);
    }

    #[test]
    fn time_of_day_supports_prefix_queries() {
        for length in [0, 24, 32, 48] {
            let plan = query_plan(3, length).unwrap();
            assert_eq!(plan.copy_length, length);
            assert_eq!(plan.return_length, length as u32);
        }
        assert_eq!(
            query_plan(3, 49).unwrap_err().status,
            STATUS_INFO_LENGTH_MISMATCH
        );
        assert_eq!(query_plan(3, 49).unwrap_err().return_length, 0);
    }

    #[test]
    fn flags_information_matches_nt5_fixed_length_rule() {
        for length in [0, 3, 5] {
            let error = query_plan(SYSTEM_FLAGS_INFORMATION_CLASS, length).unwrap_err();
            assert_eq!(error.status, STATUS_INFO_LENGTH_MISMATCH);
            assert_eq!(error.return_length, SYSTEM_FLAGS_INFORMATION_SIZE as u32);
            assert_eq!(
                set_plan(SYSTEM_FLAGS_INFORMATION_CLASS, length),
                Err(STATUS_INFO_LENGTH_MISMATCH)
            );
        }
        let plan = query_plan(
            SYSTEM_FLAGS_INFORMATION_CLASS,
            SYSTEM_FLAGS_INFORMATION_SIZE,
        )
        .unwrap();
        assert_eq!(plan.kind, SystemInformationKind::Flags);
        assert_eq!(plan.copy_length, SYSTEM_FLAGS_INFORMATION_SIZE);
        assert_eq!(plan.return_length, SYSTEM_FLAGS_INFORMATION_SIZE as u32);
        let set = set_plan(
            SYSTEM_FLAGS_INFORMATION_CLASS,
            SYSTEM_FLAGS_INFORMATION_SIZE,
        )
        .unwrap();
        assert_eq!(set.kind, SystemSetInformationKind::Flags);
        assert_eq!(set.copy_length, SYSTEM_FLAGS_INFORMATION_SIZE);
        assert_eq!(
            SystemFlagsInformation { flags: 0x200 }.encode(),
            0x200u32.to_le_bytes()
        );
    }

    #[test]
    fn current_timezone_uses_reactos_query_and_set_length_rules() {
        for length in [0, 171, 173] {
            let error = query_plan(SYSTEM_CURRENT_TIME_ZONE_INFORMATION_CLASS, length).unwrap_err();
            assert_eq!(error.status, STATUS_INFO_LENGTH_MISMATCH);
            assert_eq!(error.return_length, 172);
        }
        let plan = query_plan(SYSTEM_CURRENT_TIME_ZONE_INFORMATION_CLASS, 172).unwrap();
        assert_eq!(plan.kind, SystemInformationKind::CurrentTimeZone);
        assert_eq!(plan.copy_length, 172);
        assert_eq!(plan.return_length, 172);

        for length in [0, 171] {
            assert_eq!(
                set_current_time_zone_plan(length),
                Err(STATUS_INFO_LENGTH_MISMATCH),
            );
        }
        assert_eq!(set_current_time_zone_plan(172), Ok(172));
        assert_eq!(set_current_time_zone_plan(173), Ok(172));
        let set = set_plan(SYSTEM_CURRENT_TIME_ZONE_INFORMATION_CLASS, 173).unwrap();
        assert_eq!(set.kind, SystemSetInformationKind::CurrentTimeZone);
        assert_eq!(set.copy_length, SYSTEM_CURRENT_TIME_ZONE_INFORMATION_SIZE);
    }

    #[test]
    fn session_and_service_table_set_classes_use_reactos_length_rules() {
        for class in [
            SYSTEM_EXTEND_SERVICE_TABLE_INFORMATION_CLASS,
            SYSTEM_SESSION_CREATE_CLASS,
            SYSTEM_SESSION_DETACH_CLASS,
        ] {
            assert_eq!(set_plan(class, 0), Err(STATUS_INFO_LENGTH_MISMATCH));
        }

        let service_table = set_plan(
            SYSTEM_EXTEND_SERVICE_TABLE_INFORMATION_CLASS,
            SYSTEM_EXTEND_SERVICE_TABLE_INFORMATION_SIZE,
        )
        .unwrap();
        assert_eq!(
            service_table.kind,
            SystemSetInformationKind::ExtendServiceTable
        );
        assert_eq!(
            service_table.copy_length,
            SYSTEM_EXTEND_SERVICE_TABLE_INFORMATION_SIZE
        );

        let create = set_plan(
            SYSTEM_SESSION_CREATE_CLASS,
            SYSTEM_SESSION_ID_INFORMATION_SIZE,
        )
        .unwrap();
        assert_eq!(create.kind, SystemSetInformationKind::SessionCreate);
        assert_eq!(create.copy_length, SYSTEM_SESSION_ID_INFORMATION_SIZE);

        let detach = set_plan(
            SYSTEM_SESSION_DETACH_CLASS,
            SYSTEM_SESSION_ID_INFORMATION_SIZE,
        )
        .unwrap();
        assert_eq!(detach.kind, SystemSetInformationKind::SessionDetach);
        assert_eq!(detach.copy_length, SYSTEM_SESSION_ID_INFORMATION_SIZE);
    }

    #[test]
    fn unsupported_classes_are_rejected() {
        assert_eq!(
            query_plan(u32::MAX, 0).unwrap_err().status,
            STATUS_INVALID_INFO_CLASS
        );
        assert_eq!(set_plan(u32::MAX, 0), Err(STATUS_INVALID_INFO_CLASS));
    }

    #[test]
    fn time_of_day_fields_are_encoded_and_the_tail_is_zero() {
        let output = SystemTimeOfDayInformation {
            boot_time_100ns: 10,
            current_time_100ns: 20,
            time_zone_bias_100ns: -30,
            time_zone_id: 2,
        }
        .encode();
        assert_eq!(u64::from_le_bytes(output[0..8].try_into().unwrap()), 10);
        assert_eq!(u64::from_le_bytes(output[8..16].try_into().unwrap()), 20);
        assert_eq!(i64::from_le_bytes(output[16..24].try_into().unwrap()), -30);
        assert_eq!(u32::from_le_bytes(output[24..28].try_into().unwrap()), 2);
        assert_eq!(&output[28..], &[0; 20]);
    }

    #[test]
    fn system_module_information_has_the_nt5_x64_layout() {
        let modules = [
            SystemModuleEntry::new(
                b"\\SystemRoot\\system32\\drivers\\npfs.sys",
                0x1000,
                0x2000,
                0x14000,
                0x20,
                0,
                0,
                1,
            )
            .unwrap(),
            SystemModuleEntry::new(
                b"\\SystemRoot\\system32\\win32k.sys",
                0x3000,
                0x3000,
                0x220000,
                0,
                1,
                0,
                1,
            )
            .unwrap(),
        ];
        let required = system_module_information_required_length(modules.len()).unwrap();
        assert_eq!(required, 0x08 + 2 * 0x128);

        let mut output = vec![0xcc; required];
        assert_eq!(
            encode_system_module_information(&mut output, &modules),
            Ok(required as u32)
        );

        assert_eq!(u32::from_le_bytes(output[0..4].try_into().unwrap()), 2);
        assert_eq!(&output[4..8], &[0; 4]);
        let first = RTL_PROCESS_MODULES_HEADER_SIZE;
        assert_eq!(
            u32::from_le_bytes(output[first..first + 4].try_into().unwrap()),
            0
        );
        assert_eq!(
            u64::from_le_bytes(output[first + 0x08..first + 0x10].try_into().unwrap()),
            0x1000
        );
        assert_eq!(
            u64::from_le_bytes(output[first + 0x10..first + 0x18].try_into().unwrap()),
            0x2000
        );
        assert_eq!(
            u32::from_le_bytes(output[first + 0x18..first + 0x1c].try_into().unwrap()),
            0x14000
        );
        assert_eq!(
            u32::from_le_bytes(output[first + 0x1c..first + 0x20].try_into().unwrap()),
            0x20
        );
        assert_eq!(
            u16::from_le_bytes(output[first + 0x20..first + 0x22].try_into().unwrap()),
            0
        );
        assert_eq!(
            u16::from_le_bytes(output[first + 0x24..first + 0x26].try_into().unwrap()),
            1
        );
        assert_eq!(
            u16::from_le_bytes(output[first + 0x26..first + 0x28].try_into().unwrap()),
            29
        );
        assert_eq!(
            &output[first + 0x28..first + 0x28 + modules[0].path().len()],
            modules[0].path()
        );

        let second = RTL_PROCESS_MODULES_HEADER_SIZE + RTL_PROCESS_MODULE_INFORMATION_SIZE;
        assert_eq!(
            u16::from_le_bytes(output[second + 0x20..second + 0x22].try_into().unwrap()),
            1
        );
        assert_eq!(
            &output[second + 0x28..second + 0x28 + modules[1].path().len()],
            modules[1].path()
        );
    }

    #[test]
    fn system_module_information_reports_required_length_and_prefix() {
        let modules = [SystemModuleEntry::new(
            b"\\SystemRoot\\system32\\win32k.sys",
            0x3000,
            0x3000,
            0x220000,
            0,
            0,
            0,
            1,
        )
        .unwrap()];
        let required = system_module_information_required_length(modules.len()).unwrap();

        let mut header = vec![0xcc; RTL_PROCESS_MODULES_HEADER_SIZE];
        let error = encode_system_module_information(&mut header, &modules).unwrap_err();
        assert_eq!(error.status, STATUS_INFO_LENGTH_MISMATCH);
        assert_eq!(error.return_length, required as u32);
        assert_eq!(u32::from_le_bytes(header[0..4].try_into().unwrap()), 1);
        assert_eq!(&header[4..], &[0; 4]);

        let mut too_small_for_header = vec![0xcc; 4];
        let error =
            encode_system_module_information(&mut too_small_for_header, &modules).unwrap_err();
        assert_eq!(error.status, STATUS_INFO_LENGTH_MISMATCH);
        assert_eq!(error.return_length, required as u32);
        assert_eq!(too_small_for_header, [0; 4]);
    }
}
