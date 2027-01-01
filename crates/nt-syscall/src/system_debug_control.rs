//! `NtSystemDebugControl`: the requests to the kernel debugger.
//!
//! There is no kernel debugger and none can be attached, so a request for one is answered as
//! Windows answers it on a system that was booted without debugging.

use crate::STATUS_INFO_LENGTH_MISMATCH;

const STATUS_ACCESS_DENIED: u32 = 0xC000_0022;
const STATUS_INVALID_INFO_CLASS: u32 = 0xC000_0003;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
const STATUS_DEBUGGER_INACTIVE: u32 = 0xC000_0354;

/// `SysDbgGetLiveKernelDump` writes the memory of the running kernel to a file. It needs no
/// debugger, but there is no NT kernel image whose memory such a file could describe.
const LIVE_KERNEL_DUMP: u32 = 37;
/// `SysDbgMaxInfoClass`.
const COMMANDS: u32 = 39;
/// `SYSDBG_LIVEDUMP_CONTROL` of version 1, which every later version begins with.
const LIVE_DUMP_CONTROL_BYTES: u32 = 64;

pub fn system_debug_control(command: u32, input_length: u32, may_debug: bool) -> u32 {
    if !may_debug {
        return STATUS_ACCESS_DENIED;
    }
    match command {
        LIVE_KERNEL_DUMP if input_length < LIVE_DUMP_CONTROL_BYTES => STATUS_INFO_LENGTH_MISMATCH,
        LIVE_KERNEL_DUMP => STATUS_NOT_SUPPORTED,
        COMMANDS.. => STATUS_INVALID_INFO_CLASS,
        _ => STATUS_DEBUGGER_INACTIVE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wine's `test_system_debug_control` accepts these three answers for every command.
    #[test]
    fn a_system_without_a_kernel_debugger_says_so() {
        for command in 0..COMMANDS {
            assert_eq!(system_debug_control(command, 0, false), STATUS_ACCESS_DENIED);
            let status = system_debug_control(command, 0, true);
            let expected = match command {
                LIVE_KERNEL_DUMP => STATUS_INFO_LENGTH_MISMATCH,
                _ => STATUS_DEBUGGER_INACTIVE,
            };
            assert_eq!(status, expected, "command {command}");
        }
        assert_eq!(system_debug_control(LIVE_KERNEL_DUMP, 64, true), STATUS_NOT_SUPPORTED);
        assert_eq!(system_debug_control(COMMANDS, 0, true), STATUS_INVALID_INFO_CLASS);
        assert_eq!(system_debug_control(COMMANDS, 0, false), STATUS_ACCESS_DENIED);
    }
}
