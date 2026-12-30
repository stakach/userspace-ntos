//! The machine records of `NtQuerySystemInformation` that need more than a stored value.

use super::*;
use core::arch::x86_64::__cpuid;
use nt_syscall::system_information as records;
use records::SystemInformationKind as Kind;

const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;

/// The bytes of the three brand leaves, as the processor gives them.
pub(super) fn processor_brand() -> Option<[u8; 48]> {
    if __cpuid(0x8000_0000).eax < 0x8000_0004 {
        return None;
    }
    let mut bytes = [0u8; 48];
    for (leaf, part) in (0x8000_0002..).zip(bytes.chunks_exact_mut(16)) {
        let registers = __cpuid(leaf);
        for (value, bytes) in [registers.eax, registers.ebx, registers.ecx, registers.edx]
            .into_iter().zip(part.chunks_exact_mut(4))
        {
            bytes.copy_from_slice(&value.to_le_bytes());
        }
    }
    (bytes[0] != 0).then_some(bytes)
}

/// The time zone in force, with what the registry says about where it comes from.
fn dynamic_time_zone(
    information: nt_kernel_exec::timezone::TimeZoneInformation,
) -> Result<alloc::vec::Vec<u8>, u32> {
    const KEY: &str = r"\Registry\Machine\System\CurrentControlSet\Control\TimeZoneInformation";
    with_system_hive_key_lease(KEY, |lease| {
        let value = |name| {
            let Some(lease) = lease else { return Ok(None); };
            match unsafe { config_manager_query_leased_system_hive_value(lease, name) } {
                Ok(value) => Ok(Some(value)),
                Err(status) if status as u32 == STATUS_OBJECT_NAME_NOT_FOUND => Ok(None),
                Err(status) => Err(status as u32),
            }
        };
        let key_name = value("TimeZoneKeyName")?;
        let disabled = value("DynamicDaylightTimeDisabled")?;
        Ok(nt_kernel_exec::timezone::encode_dynamic(
            information,
            key_name.as_ref().map(|value| (value.value_type, value.data.as_slice())),
            disabled.as_ref().map(|value| (value.value_type, value.data.as_slice())),
        ).to_vec())
    })
}

impl ExecNtHandler {
    pub(super) fn machine_record(&self, kind: Kind) -> Result<alloc::vec::Vec<u8>, u32> {
        Ok(match kind {
            Kind::SharedDataAlignment => records::SHARED_DATA_ALIGNMENT.to_le_bytes().to_vec(),
            Kind::EmulationProcessor =>
                records::emulation_processor(native_processor_information()).encode().to_vec(),
            Kind::DynamicTimeZone => dynamic_time_zone(self.time_zone_information)?,
            Kind::FileCache => {
                let ctx = self.loop_ctx.ok_or(nt_process::STATUS_INVALID_HANDLE)?;
                let pages = unsafe { (&*ctx.generic_sections).resident_file_page_count() };
                records::file_cache(pages as u64).to_vec()
            }
            Kind::CodeIntegrity => records::code_integrity().to_vec(),
            Kind::ProcessorBrand => {
                let mut output = processor_brand().ok_or(STATUS_NOT_SUPPORTED)?.to_vec();
                output.push(0);
                output
            }
            Kind::KernelDebuggerEx =>
                records::kernel_debugger_ex(crate::kernel_debugger_connected()).to_vec(),
            Kind::ProcessorFeatures => {
                let rdrand = __cpuid(1).ecx & 1 << 30 != 0;
                let rdtscp = __cpuid(0x8000_0000).eax >= 0x8000_0001
                    && __cpuid(0x8000_0001).edx & 1 << 27 != 0;
                records::processor_features(native_processor_information(), rdrand, rdtscp).to_vec()
            }
            _ => return Err(nt_syscall::STATUS_INVALID_INFO_CLASS),
        })
    }
}
