//! `NtQuerySystemInformationEx(SystemSupportedProcessorArchitectures)`.
//!
//! The input is a process handle (or 0 for the system). The output is an array of
//! `SYSTEM_SUPPORTED_PROCESSOR_ARCHITECTURES_INFORMATION` (one `ULONG` each: `Machine:16`,
//! `KernelMode:1`, `UserMode:1`, `Native:1`, `Process:1`, `WoW64Container:1`) ending with a zero
//! entry, as Wine's `dlls/ntdll/unix/system.c` produces it: the native AMD64, then i386, whose
//! programs run as WOW64 processes.

pub const SYSTEM_SUPPORTED_PROCESSOR_ARCHITECTURES: u32 = 0xb5;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;

const KERNEL_MODE: u32 = 1 << 16;
const USER_MODE: u32 = 1 << 17;
const NATIVE: u32 = 1 << 18;
const PROCESS: u32 = 1 << 19;
const WOW64_CONTAINER: u32 = 1 << 20;

const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;

/// The entries, terminator included, for a query about a process running `process_machine`
/// (`None` for a system query with a zero handle).
pub fn supported_architectures(process_machine: Option<u16>) -> [u32; 3] {
    let entry = |machine: u16, flags: u32| {
        let process = if process_machine == Some(machine) { PROCESS } else { 0 };
        u32::from(machine) | USER_MODE | flags | process
    };
    [
        entry(IMAGE_FILE_MACHINE_AMD64, KERNEL_MODE | NATIVE),
        entry(IMAGE_FILE_MACHINE_I386, WOW64_CONTAINER),
        0,
    ]
}

/// The bytes to copy and the length to report, or the failure status with the length needed.
pub fn encode(
    input_length: usize,
    output_length: usize,
    process_machine: Option<u16>,
) -> Result<([u8; 12], u32), (u32, u32)> {
    if input_length != 8 {
        return Err((STATUS_INVALID_PARAMETER, 0));
    }
    let entries = supported_architectures(process_machine);
    let mut bytes = [0u8; 12];
    for (target, entry) in bytes.chunks_mut(4).zip(entries) {
        target.copy_from_slice(&entry.to_le_bytes());
    }
    if output_length < bytes.len() {
        let status = if output_length == 0 { STATUS_INFO_LENGTH_MISMATCH } else { STATUS_BUFFER_TOO_SMALL };
        return Err((status, bytes.len() as u32));
    }
    Ok((bytes, bytes.len() as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_native_machine_comes_before_the_wow64_one() {
        let (bytes, length) = encode(8, 64, Some(IMAGE_FILE_MACHINE_AMD64)).unwrap();
        assert_eq!(length, 12);
        assert_eq!(bytes, [0x64, 0x86, 0b1111, 0, 0x4c, 0x01, 0b1_0010, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn only_the_machine_of_the_process_is_marked() {
        assert_eq!(supported_architectures(Some(0x014c)), [0x0007_8664, 0x001a_014c, 0]);
        assert_eq!(supported_architectures(None), [0x0007_8664, 0x0012_014c, 0]);
    }

    #[test]
    fn rejects_a_wrong_input_and_reports_the_size_needed() {
        assert_eq!(encode(4, 64, None), Err((STATUS_INVALID_PARAMETER, 0)));
        assert_eq!(encode(8, 8, None), Err((STATUS_BUFFER_TOO_SMALL, 12)));
        assert_eq!(encode(8, 0, None), Err((STATUS_INFO_LENGTH_MISMATCH, 12)));
    }
}
