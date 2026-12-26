//! `ZwPowerInformation` and `HalProcessorIdle` for hosted drivers.

use super::*;
use nt_power_manager::information::{
    plan_power_information, PowerInformationQuery, STATUS_NOT_IMPLEMENTED,
    SYSTEM_POWER_CAPABILITIES_SIZE,
};

pub(super) const LABEL: u64 = 0x7F5;
const WORDS_PER_REPLY: usize = 3;
const REPLY_BYTES: usize = WORDS_PER_REPLY * 8;

/// Up to three words of one record, from byte `offset`.
pub(crate) fn service(level: u64, offset: u64) -> (i32, [u64; WORDS_PER_REPLY]) {
    let refuse = |status: u32| (status as i32, [0; WORDS_PER_REPLY]);
    let query = match plan_power_information(level as u32, false, usize::MAX) {
        Ok(query) => query,
        Err(status) => return refuse(status),
    };
    let mut record = [0u8; SYSTEM_POWER_CAPABILITIES_SIZE];
    let Some(length) = (unsafe { crate::power_manager::power_information(query, &mut record) })
    else {
        return refuse(STATUS_NOT_IMPLEMENTED);
    };
    let Some(rest) = usize::try_from(offset).ok().and_then(|offset| record[..length].get(offset..))
    else {
        return refuse(STATUS_INVALID_PARAMETER as u32);
    };
    let mut bytes = [0u8; REPLY_BYTES];
    let count = rest.len().min(REPLY_BYTES);
    bytes[..count].copy_from_slice(&rest[..count]);
    let word = |index: usize| {
        u64::from_le_bytes(core::array::from_fn(|byte| bytes[index * 8 + byte]))
    };
    (STATUS_SUCCESS, [word(0), word(1), word(2)])
}

fn fetch(query: PowerInformationQuery, level: u32, output: &mut [u8]) -> i32 {
    let output = &mut output[..query.output_length()];
    for (index, chunk) in output.chunks_mut(REPLY_BYTES).enumerate() {
        let offset = (index * REPLY_BYTES) as u64;
        let (_, status, first, second, third) =
            unsafe { call_on4((LABEL << 12) | 2, u64::from(level), offset, 0, 0) };
        if status as u32 as i32 != STATUS_SUCCESS {
            return status as u32 as i32;
        }
        let bytes = [first, second, third].map(u64::to_le_bytes);
        for (target, source) in chunk.iter_mut().zip(bytes.as_flattened()) {
            *target = *source;
        }
    }
    STATUS_SUCCESS
}

/// `NTSTATUS ZwPowerInformation(POWER_INFORMATION_LEVEL, PVOID, ULONG, PVOID, ULONG)`. A level
/// that registers processor power states is refused: the microkernel idles the processors.
extern "win64" fn zw_power_information(
    level: u32,
    input: u64,
    _input_length: u32,
    output: u64,
    output_length: u32,
) -> i32 {
    match plan_power_information(level, input != 0, output_length as usize) {
        Ok(_) if output == 0 => STATUS_INVALID_PARAMETER,
        Ok(query) => fetch(query, level, unsafe {
            core::slice::from_raw_parts_mut(output as *mut u8, output_length as usize)
        }),
        Err(status) => status as i32,
    }
}

/// `VOID HalProcessorIdle(VOID)`. Any interrupt may end it, so giving the processor up once is a
/// whole idle period.
extern "win64" fn hal_processor_idle() {
    crate::yield_now();
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("ZwPowerInformation", zw_power_information as *const () as usize as u64);
    reg.bind("HalProcessorIdle", hal_processor_idle as *const () as usize as u64);
}
