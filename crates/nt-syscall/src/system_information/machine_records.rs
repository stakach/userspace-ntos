//! Fixed records about the machine and the loaded kernel images, from the classes added after
//! NT 5.2.

use super::{
    put_u16, put_u32, put_u64, SystemBasicInformation, SystemInformationKind, SystemModuleEntry,
    SystemProcessorInformation, SYSTEM_BASIC_INFORMATION_SIZE, SYSTEM_PROCESSOR_INFORMATION_SIZE,
};
use alloc::vec;
use alloc::vec::Vec;

pub const SYSTEM_FILE_CACHE_INFORMATION_CLASS: u32 = 21;
pub const SYSTEM_RECOMMENDED_SHARED_DATA_ALIGNMENT_CLASS: u32 = 58;
pub const SYSTEM_EMULATION_BASIC_INFORMATION_CLASS: u32 = 62;
pub const SYSTEM_EMULATION_PROCESSOR_INFORMATION_CLASS: u32 = 63;
pub const SYSTEM_MODULE_INFORMATION_EX_CLASS: u32 = 77;
pub const SYSTEM_DYNAMIC_TIME_ZONE_INFORMATION_CLASS: u32 = 102;
pub const SYSTEM_CODE_INTEGRITY_INFORMATION_CLASS: u32 = 103;
pub const SYSTEM_PROCESSOR_BRAND_STRING_CLASS: u32 = 105;
pub const SYSTEM_NATIVE_BASIC_INFORMATION_CLASS: u32 = 114;
pub const SYSTEM_KERNEL_DEBUGGER_INFORMATION_EX_CLASS: u32 = 149;
pub const SYSTEM_PROCESSOR_FEATURES_INFORMATION_CLASS: u32 = 154;

/// `RTL_DYNAMIC_TIME_ZONE_INFORMATION`.
pub const SYSTEM_DYNAMIC_TIME_ZONE_INFORMATION_SIZE: usize = 0x1b0;
/// `SYSTEM_FILECACHE_INFORMATION`.
pub const SYSTEM_FILE_CACHE_INFORMATION_SIZE: usize = 0x40;
/// The 48 bytes of the three CPUID leaves and a terminator.
pub const SYSTEM_PROCESSOR_BRAND_STRING_SIZE: usize = 49;
pub const SYSTEM_PROCESSOR_FEATURES_INFORMATION_SIZE: usize = 0x20;

/// Data that different processors write should be this far apart: the cache line of x64.
pub const SHARED_DATA_ALIGNMENT: u32 = 64;

const PROCESSOR_ARCHITECTURE_INTEL: u16 = 0;

/// Kind, size, and whether a larger buffer is refused.
pub(super) fn record(class: u32) -> Option<(SystemInformationKind, usize, bool)> {
    use SystemInformationKind as Kind;
    Some(match class {
        SYSTEM_FILE_CACHE_INFORMATION_CLASS =>
            (Kind::FileCache, SYSTEM_FILE_CACHE_INFORMATION_SIZE, false),
        SYSTEM_RECOMMENDED_SHARED_DATA_ALIGNMENT_CLASS => (Kind::SharedDataAlignment, 4, false),
        SYSTEM_NATIVE_BASIC_INFORMATION_CLASS =>
            (Kind::Basic, SYSTEM_BASIC_INFORMATION_SIZE, true),
        SYSTEM_EMULATION_BASIC_INFORMATION_CLASS =>
            (Kind::EmulationBasic, SYSTEM_BASIC_INFORMATION_SIZE, true),
        SYSTEM_EMULATION_PROCESSOR_INFORMATION_CLASS =>
            (Kind::EmulationProcessor, SYSTEM_PROCESSOR_INFORMATION_SIZE, false),
        SYSTEM_DYNAMIC_TIME_ZONE_INFORMATION_CLASS =>
            (Kind::DynamicTimeZone, SYSTEM_DYNAMIC_TIME_ZONE_INFORMATION_SIZE, false),
        SYSTEM_CODE_INTEGRITY_INFORMATION_CLASS => (Kind::CodeIntegrity, 8, false),
        SYSTEM_PROCESSOR_BRAND_STRING_CLASS =>
            (Kind::ProcessorBrand, SYSTEM_PROCESSOR_BRAND_STRING_SIZE, false),
        SYSTEM_KERNEL_DEBUGGER_INFORMATION_EX_CLASS => (Kind::KernelDebuggerEx, 3, false),
        SYSTEM_PROCESSOR_FEATURES_INFORMATION_CLASS =>
            (Kind::ProcessorFeatures, SYSTEM_PROCESSOR_FEATURES_INFORMATION_SIZE, false),
        _ => return None,
    })
}

/// The pages of files that are in memory. No limit is set for them, nothing counts their faults,
/// and nobody keeps their highest number: the peaks are the present size.
pub fn file_cache(pages: u64) -> [u8; SYSTEM_FILE_CACHE_INFORMATION_SIZE] {
    let (current_size, peak_size, current_pages, peak_pages) = (0, 8, 0x28, 0x30);
    let mut output = [0; SYSTEM_FILE_CACHE_INFORMATION_SIZE];
    for offset in [current_size, peak_size] {
        put_u64(&mut output, offset, pages.saturating_mul(0x1000));
    }
    for offset in [current_pages, peak_pages] {
        put_u64(&mut output, offset, pages);
    }
    output
}

/// The system as a program sees it that only has the addresses below `address_limit`.
pub fn emulation_basic(
    native: SystemBasicInformation,
    address_limit: u64,
) -> SystemBasicInformation {
    let highest = address_limit.saturating_sub(1);
    SystemBasicInformation {
        maximum_user_mode_address: native.maximum_user_mode_address.min(highest),
        ..native
    }
}

/// The processor as a 32-bit program sees it.
pub fn emulation_processor(native: SystemProcessorInformation) -> SystemProcessorInformation {
    SystemProcessorInformation { processor_architecture: PROCESSOR_ARCHITECTURE_INTEL, ..native }
}

/// `SYSTEM_CODEINTEGRITY_INFORMATION`. No option is set: this kernel checks no signatures.
pub fn code_integrity() -> [u8; 8] {
    let mut output = [0; 8];
    put_u32(&mut output, 0, 8);
    output
}

/// `SYSTEM_KERNEL_DEBUGGER_INFORMATION_EX`: allowed, enabled, present.
pub fn kernel_debugger_ex(connected: bool) -> [u8; 3] {
    [connected as u8; 3]
}

/// `SYSTEM_PROCESSOR_FEATURES_INFORMATION`. The low half is the 32-bit mask of the older class.
pub fn processor_features(
    native: SystemProcessorInformation,
    rdrand: bool,
    rdtscp: bool,
) -> [u8; SYSTEM_PROCESSOR_FEATURES_INFORMATION_SIZE] {
    const KF_RDRAND: u64 = 1 << 32;
    const KF_RDTSCP: u64 = 1 << 34;
    let mut bits = u64::from(native.processor_feature_bits);
    if rdrand { bits |= KF_RDRAND; }
    if rdtscp { bits |= KF_RDTSCP; }
    let mut output = [0; SYSTEM_PROCESSOR_FEATURES_INFORMATION_SIZE];
    put_u64(&mut output, 0, bits);
    output
}

impl SystemModuleEntry {
    /// Take what the headers at the start of a loaded image say about it.
    pub fn read_headers(&mut self, image: &[u8]) {
        let word = |offset: usize| {
            Some(u32::from_le_bytes(image.get(offset..offset.checked_add(4)?)?.try_into().ok()?))
        };
        let headers = || {
            let nt = (image.get(..2)? == b"MZ").then(|| word(0x3c))?? as usize;
            let optional = nt.checked_add(0x18)?;
            // PE32+ only: its image base has eight bytes.
            if word(nt)? != 0x4550 || word(optional)? as u16 != 0x20b { return None; }
            let base = u64::from(word(optional + 0x1c)?) << 32 | u64::from(word(optional + 0x18)?);
            Some((word(optional + 0x40)?, word(nt + 8)?, base))
        };
        (self.check_sum, self.time_date_stamp, self.default_base) = headers().unwrap_or_default();
    }
}

/// `RTL_PROCESS_MODULE_INFORMATION_EX` for every module, then a `NextOffset` of zero.
pub fn encode_modules_ex(modules: &[SystemModuleEntry]) -> Vec<u8> {
    const RECORD: usize = 0x140;
    let mut output = vec![0; modules.len() * RECORD + 2];
    for (record, module) in output.chunks_exact_mut(RECORD).zip(modules) {
        put_u16(record, 0, RECORD as u16);
        super::encode_module_entry(record, 8, module);
        put_u32(record, 0x130, module.check_sum);
        put_u32(record, 0x134, module.time_date_stamp);
        put_u64(record, 0x138, module.default_base);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system_information::{query_plan, QueryError};
    use crate::STATUS_INFO_LENGTH_MISMATCH;

    #[test]
    fn a_short_buffer_learns_the_size_and_only_basic_records_must_match() {
        for (class, size, exact) in [(58, 4, false), (62, 0x40, true), (63, 12, false),
            (102, 432, false), (103, 8, false), (105, 49, false), (114, 0x40, true),
            (149, 3, false), (154, 32, false)]
        {
            let mismatch =
                Err(QueryError { status: STATUS_INFO_LENGTH_MISMATCH, return_length: size as u32 });
            assert_eq!(query_plan(class, size - 1), mismatch, "{class}");
            assert_eq!(query_plan(class, size).unwrap().copy_length, size, "{class}");
            let larger = query_plan(class, size + 1);
            if exact {
                assert_eq!(larger, mismatch, "{class}");
            } else {
                assert_eq!(larger.unwrap().return_length, size as u32, "{class}");
            }
        }
    }

    #[test]
    fn processor_records_extend_the_older_one() {
        let native = SystemProcessorInformation {
            processor_architecture: 9, processor_level: 25, processor_revision: 0x101,
            processor_feature_bits: 0xa01b_3dfe,
        };
        assert_eq!(emulation_processor(native).encode()[..6], [0, 0, 25, 0, 1, 1]);
        assert_eq!(processor_features(native, false, false)[..8], 0xa01b_3dfeu64.to_le_bytes());
        assert_eq!(processor_features(native, true, true)[..8], 0x5_a01b_3dfeu64.to_le_bytes());
    }

    #[test]
    fn a_32_bit_program_is_told_its_own_highest_address() {
        let native = SystemBasicInformation {
            timer_resolution_100ns: 1, page_size: 0x1000, number_of_physical_pages: 2,
            lowest_physical_page_number: 1, highest_physical_page_number: 2,
            allocation_granularity: 0x1_0000, minimum_user_mode_address: 0x1_0000,
            maximum_user_mode_address: 0x7ff_fffe_ffff, active_processors_affinity_mask: 1,
            number_of_processors: 1,
        };
        let highest = |limit| emulation_basic(native, limit).maximum_user_mode_address;
        assert_eq!(highest(0x7fff_0000), 0x7ffe_ffff);
        assert_eq!(highest(0x7ff_ffff_0000), 0x7ff_fffe_ffff);
        assert_eq!(emulation_basic(native, 0x7fff_0000).page_size, 0x1000);
    }

    #[test]
    fn the_file_cache_is_told_in_bytes_and_in_pages() {
        let record = file_cache(3);
        let value = |at: usize| u64::from_le_bytes(record[at..at + 8].try_into().unwrap());
        assert_eq!([0, 8, 0x10, 0x18, 0x20, 0x28, 0x30, 0x38].map(value),
            [0x3000, 0x3000, 0, 0, 0, 3, 3, 0]);
    }

    #[test]
    fn a_module_knows_its_headers() {
        let mut image = [0u8; 0x200];
        image[..2].copy_from_slice(b"MZ");
        put_u32(&mut image, 0x3c, 0x80);
        put_u32(&mut image, 0x80, 0x4550);
        put_u32(&mut image, 0x88, 0x1234_5678);
        put_u16(&mut image, 0x98, 0x20b);
        put_u64(&mut image, 0xb0, 0x1_4000_0000);
        put_u32(&mut image, 0xd8, 0xabcd);
        let mut module = SystemModuleEntry::EMPTY;
        module.read_headers(&image);
        assert_eq!((module.check_sum, module.time_date_stamp, module.default_base),
            (0xabcd, 0x1234_5678, 0x1_4000_0000));
        for bad in [&image[..0xda], &[]] {
            module.read_headers(bad);
            assert_eq!((module.check_sum, module.default_base), (0, 0));
        }
        put_u32(&mut image, 0x3c, u32::MAX);
        module.read_headers(&image);
        assert_eq!(module.default_base, 0);
    }

    #[test]
    fn module_records_are_chained_and_end_with_a_zero() {
        let mut first = SystemModuleEntry::new(b"\\SystemRoot\\a.sys", 1, 2, 3, 4, 0, 0, 1).unwrap();
        (first.check_sum, first.time_date_stamp, first.default_base) = (5, 6, 7);
        let second = SystemModuleEntry::new(b"\\SystemRoot\\b.sys", 1, 2, 3, 4, 1, 0, 1).unwrap();
        let output = encode_modules_ex(&[first, second]);
        assert_eq!(output.len(), 2 * 0x140 + 2);
        for start in [0, 0x140] {
            assert_eq!(output[start..start + 2], 0x140u16.to_le_bytes());
        }
        assert_eq!(output[2 * 0x140..], [0, 0]);
        assert_eq!(&output[0x30..0x3f], b"\\SystemRoot\\a.s");
        assert_eq!(output[0x130..0x140], [5, 0, 0, 0, 6, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(output[0x140 + 0x28], 1, "load order");
        assert_eq!(encode_modules_ex(&[]), [0, 0]);
    }
}
