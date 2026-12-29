//! `Dbg*` — the ntdll debug-print + debugger-client surface (12 imported exports).
//!
//! Two families:
//!
//! * **Debug print** — `DbgPrint` / `DbgPrintEx` / `vDbgPrintEx` / `vDbgPrintExWithPrefix` /
//!   `DbgPrompt`. These format a message ([`render_message`])
//!   and hand it to the kernel's debug service. On our kernel that path is the **`int 0x2d`
//!   DebugService** (`DbgPrint` → `DebugPrint` with the message in registers), which the executive
//!   forwards to serial (see `project_smss_sec_image`). `DbgPrintEx` adds a **component-id + level**
//!   filter (only prints if the component/level filter is enabled) — the filtering logic is
//!   host-tested here; the actual `int 0x2d` is target-gated. `DbgPrompt` writes a prompt then reads
//!   a one-line response (the RtlAssert 'Break/Ignore' path) — the response goes in **`r8`** on our
//!   kernel (the load-bearing DbgPrompt fix from `project_smss_sec_image`).
//! * **DbgUi\*** — the user-mode debugger *client* (`DbgUiConnectToDbg`, `DbgUiWaitStateChange`,
//!   `DbgUiContinue`, `DbgUiDebugActiveProcess`, `DbgUiStopDebugging`,
//!   `DbgUiConvertStateChangeStructure`, `DbgUiGetThreadDebugObject`, `DbgUiIssueRemoteBreakin`).
//!   These wrap the `NtDebug*`/`NtCreateDebugObject` syscalls + the per-thread debug-object TEB slot.
//!   The state-change *conversion* logic is host-testable; the syscalls are transport seams.
//! * **Breakpoints** — `DbgBreakPoint` / `DbgUserBreakPoint` = `int3` (target-gated).

use alloc::vec::Vec;

use crate::crt_printf::BoundedOutput;
use crate::printf::{format_narrow, Arguments};

/// `DEBUGLEVEL` values used by `DbgPrintEx` (the `Level` argument, WinDbg's mask semantics). A level
/// `< 32` is a bit index into the component's filter mask; `>= 32` is a raw importance value where
/// only `DPFLTR_ERROR_LEVEL`/`WARNING`/`TRACE`/`INFO` are recognised.
pub mod level {
    /// `DPFLTR_ERROR_LEVEL`.
    pub const ERROR: u32 = 0;
    /// `DPFLTR_WARNING_LEVEL`.
    pub const WARNING: u32 = 1;
    /// `DPFLTR_TRACE_LEVEL`.
    pub const TRACE: u32 = 2;
    /// `DPFLTR_INFO_LEVEL`.
    pub const INFO: u32 = 3;
    /// The `DPFLTR_MASK` bit: when set in `Level`, the low bits are a raw mask, not a bit index.
    pub const MASK: u32 = 0x8000_0000;
}

pub use nt_compat_exports::debug_filter::{enabled as debug_filter_state,
    level_mask as debug_filter_level_mask};

/// Render `prefix` (which may be null) and then the formatted message into `out`, and return the
/// length to emit. ReactOS `sdk/lib/rtl/debug.c` `vDbgPrintExWithPrefixInternal`.
///
/// # Safety
/// `prefix` is null or NUL-terminated; `format` and `args` satisfy the C printf contract.
pub unsafe fn render_message<A: Arguments>(
    out: &mut [u8],
    prefix: *const u8,
    format: *const u8,
    args: &mut A,
) -> usize {
    let mut length = 0;
    // SAFETY: reads up to the terminator, and formats into the rest of `out`.
    let (written, result) = unsafe {
        while !prefix.is_null() && length < out.len() && *prefix.add(length) != 0 {
            out[length] = *prefix.add(length);
            length += 1;
        }
        let mut rest = BoundedOutput::new(out[length..].as_mut_ptr(), out.len() - length);
        let result = format_narrow(format, args, &mut rest);
        (rest.written(), result)
    };
    finalize_print_buffer(out, length + written, result.is_err())
}

/// Apply the native fixed-buffer overflow policy used by the DbgPrint family.
///
/// A successful render emits its exact byte count. When formatting overflows, ntdll replaces the
/// final two buffer bytes with a newline and NUL and emits every byte except that terminator.
pub fn finalize_print_buffer(buffer: &mut [u8], rendered_len: usize, overflowed: bool) -> usize {
    if overflowed && buffer.len() >= 2 {
        let end = buffer.len();
        buffer[end - 2] = b'\n';
        buffer[end - 1] = 0;
        end - 1
    } else {
        rendered_len.min(buffer.len())
    }
}

/// Write `pid=<pid> tid=<tid> ` and then `message` into `out`, truncating at its end, and return
/// the length. The serial debug service prints every process's DbgPrint output into one log;
/// boot 44873582254 could not tell cmd.exe's `Can't allocate console` from kbswitch.exe's.
pub fn tag_with_client_id(pid: u64, tid: u64, message: &[u8], out: &mut [u8]) -> usize {
    let mut len = 0usize;
    let mut push = |byte: u8| {
        if len < out.len() {
            out[len] = byte;
            len += 1;
        }
    };
    for (label, value) in [(&b"pid="[..], pid), (&b" tid="[..], tid)] {
        label.iter().copied().for_each(&mut push);
        let mut digits = [0u8; 20];
        let mut count = 0usize;
        let mut rest = value;
        loop {
            digits[count] = b'0' + (rest % 10) as u8;
            count += 1;
            rest /= 10;
            if rest == 0 {
                break;
            }
        }
        digits[..count].iter().rev().copied().for_each(&mut push);
    }
    push(b' ');
    message.iter().copied().for_each(&mut push);
    len
}

fn push_hex(out: &mut Vec<u8>, value: u64, minimum_digits: usize) {
    let significant_digits = if value == 0 {
        1
    } else {
        ((64 - value.leading_zeros() as usize) + 3) / 4
    };
    let digits = significant_digits.max(minimum_digits);
    for index in (0..digits).rev() {
        let digit = ((value >> (index * 4)) & 0xf) as u8;
        out.push(if digit < 10 {
            b'0' + digit
        } else {
            b'a' + digit - 10
        });
    }
}

/// Render the diagnostic emitted by `RtlApplicationVerifierStop` before it raises a debugger
/// breakpoint. The value descriptions are narrow strings, matching the native ten-argument ABI.
pub fn render_application_verifier_stop(
    code: usize,
    process_id: usize,
    message: &[u8],
    values: &[(usize, &[u8]); 4],
) -> Vec<u8> {
    const BANNER: &[u8] = b"**************************************************\n";

    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(BANNER);
    out.extend_from_slice(b"VERIFIER STOP ");
    push_hex(&mut out, code as u64, 8);
    out.extend_from_slice(b": pid ");
    push_hex(&mut out, process_id as u64, 4);
    out.extend_from_slice(b":  ");
    out.extend_from_slice(message);
    out.push(b'\n');

    for (value, description) in values {
        out.extend_from_slice(b"    0x");
        push_hex(&mut out, *value as u64, 16);
        out.extend_from_slice(b" : ");
        out.extend_from_slice(description);
        out.push(b'\n');
    }
    out.extend_from_slice(BANNER);
    out
}

/// The `DbgPrompt` response shape: the prompt string is written to the debug service, and up to
/// `response_len` bytes of a reply are read back. On our kernel the reply buffer pointer is passed in
/// **`r8`** (the load-bearing fix from `project_smss_sec_image` — the x64 `DbgPrompt` DebugService
/// response goes in R8, not RCX). This models the request/response pair; the actual DebugService
/// round-trip is target-gated ([`emit_prompt`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptRequest {
    /// The prompt bytes to display.
    pub prompt: Vec<u8>,
    /// The maximum reply length the caller will accept.
    pub response_len: usize,
}

/// Build a `DbgPrompt(Prompt, Response, Length)` request. The response buffer is filled by the debug
/// service (target-side); here we capture the request so tests can assert its shape.
pub fn prompt(prompt_bytes: &[u8], response_len: usize) -> PromptRequest {
    PromptRequest {
        prompt: prompt_bytes.to_vec(),
        response_len,
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum AssertAction {
    BreakRepeatedly,
    BreakOnce,
    Ignore,
    TerminateProcess,
    TerminateThread,
    Reprompt,
    RaiseFailure,
}

/// Decode the one-byte action accepted by `RtlAssert`. An absent debugger response fails the
/// assertion instead of busy-looping in a process with no interactive debug channel.
pub fn assert_action(response: Option<u8>) -> AssertAction {
    match response {
        Some(b'B' | b'b') => AssertAction::BreakRepeatedly,
        Some(b'O' | b'o') => AssertAction::BreakOnce,
        Some(b'I' | b'i') => AssertAction::Ignore,
        Some(b'P' | b'p') => AssertAction::TerminateProcess,
        Some(b'T' | b't') => AssertAction::TerminateThread,
        Some(_) => AssertAction::Reprompt,
        None => AssertAction::RaiseFailure,
    }
}

pub const DBGUI_WAIT_STATE_CHANGE_SIZE: usize = 0xb8;
pub const DEBUG_EVENT_SIZE: usize = 0xb0;
pub const STATUS_UNSUCCESSFUL: u32 = 0xc000_0001;

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn write_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

/// Convert an x64 `DBGUI_WAIT_STATE_CHANGE` into a Win32 `DEBUG_EVENT`.
///
/// The output is deliberately not cleared: native ntdll writes only the common fields and the
/// active union member. `teb_for_thread` models the one fallible ThreadBasicInformation query.
pub fn convert_state_change(
    state: &[u8; DBGUI_WAIT_STATE_CHANGE_SIZE],
    event: &mut [u8; DEBUG_EVENT_SIZE],
    mut teb_for_thread: impl FnMut(u64) -> Option<u64>,
) -> Result<(), u32> {
    const DBG_PRINTEXCEPTION_C: u32 = 0x4001_0006;
    const DBG_RIPEXCEPTION: u32 = 0x4001_0007;

    write_u32(event, 4, read_u64(state, 8) as u32);
    write_u32(event, 8, read_u64(state, 0x10) as u32);

    match read_u32(state, 0) {
        2 => {
            let thread = read_u64(state, 0x18);
            write_u32(event, 0, 2);
            write_u64(event, 0x10, thread);
            write_u64(event, 0x18, teb_for_thread(thread).unwrap_or(0));
            write_u64(event, 0x20, read_u64(state, 0x28));
        }
        3 => {
            let thread = read_u64(state, 0x20);
            write_u32(event, 0, 3);
            write_u64(event, 0x10, read_u64(state, 0x30));
            write_u64(event, 0x18, read_u64(state, 0x18));
            write_u64(event, 0x20, thread);
            write_u64(event, 0x28, read_u64(state, 0x38));
            write_u32(event, 0x30, read_u32(state, 0x40));
            write_u32(event, 0x34, read_u32(state, 0x44));
            write_u64(event, 0x38, teb_for_thread(thread).unwrap_or(0));
            write_u64(event, 0x40, read_u64(state, 0x50));
            write_u64(event, 0x48, 0);
            write_u16(event, 0x50, 1);
        }
        4 | 5 => {
            write_u32(event, 0, read_u32(state, 0));
            write_u32(event, 0x10, read_u32(state, 0x18));
        }
        6..=8 => {
            let exception_code = read_u32(state, 0x18);
            if exception_code == DBG_PRINTEXCEPTION_C {
                write_u32(event, 0, 8);
                write_u64(event, 0x10, read_u64(state, 0x40));
                write_u16(event, 0x18, 0);
                write_u16(event, 0x1a, read_u64(state, 0x38) as u16);
            } else if exception_code == DBG_RIPEXCEPTION {
                write_u32(event, 0, 9);
                write_u32(event, 0x10, read_u64(state, 0x38) as u32);
                write_u32(event, 0x14, read_u64(state, 0x40) as u32);
            } else {
                write_u32(event, 0, 1);
                event[0x10..0xa8].copy_from_slice(&state[0x18..0xb0]);
                write_u32(event, 0xa8, read_u32(state, 0xb0));
            }
        }
        9 => {
            write_u32(event, 0, 6);
            write_u64(event, 0x10, read_u64(state, 0x18));
            write_u64(event, 0x18, read_u64(state, 0x20));
            write_u32(event, 0x20, read_u32(state, 0x28));
            write_u32(event, 0x24, read_u32(state, 0x2c));
            write_u64(event, 0x28, read_u64(state, 0x30));
            write_u16(event, 0x30, 1);
        }
        10 => {
            write_u32(event, 0, 7);
            write_u64(event, 0x10, read_u64(state, 0x18));
        }
        _ => return Err(STATUS_UNSUCCESSFUL),
    }
    Ok(())
}

/// The `int 0x2d` DebugService `ServiceClass` codes our kernel emulates (see
/// `project_smss_sec_image`: the executive services `PRINT`/`PROMPT` and forwards to serial).
pub mod service {
    /// `BREAKPOINT_PRINT` — `DbgPrint` (message → serial).
    pub const PRINT: u32 = 1;
    /// `BREAKPOINT_PROMPT` — `DbgPrompt` (message → serial, response ← R8).
    pub const PROMPT: u32 = 2;
    /// `BREAKPOINT_LOAD_SYMBOLS` / `UNLOAD_SYMBOLS` — no-ops on our kernel.
    pub const LOAD_SYMBOLS: u32 = 3;
    /// `BREAKPOINT_UNLOAD_SYMBOLS`.
    pub const UNLOAD_SYMBOLS: u32 = 4;
}

// --- The remote break-in contract (`DbgUiIssueRemoteBreakin` / `DbgUiRemoteBreakin`) -----------

/// What `DbgUiRemoteBreakin` does once it is running inside the debuggee (`dbgui.c:342`):
///
/// ```c
/// VOID NTAPI DbgUiRemoteBreakin(VOID) {
///     if (NtCurrentPeb()->BeingDebugged) DbgBreakPoint();
///     RtlExitUserThread(STATUS_SUCCESS);
/// }
/// ```
///
/// The whole break-in hinges on one byte the KERNEL side has to have written into the debuggee's
/// live PEB (`DbgkpMarkProcessPeb` at attach). Without it the thread is created, runs, takes the
/// `else` branch and exits silently — the feature is INERT rather than broken, which is exactly the
/// failure mode this enum exists to make explicit and testable.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RemoteBreakinAction {
    /// `PEB->BeingDebugged` is set: raise `DbgBreakPoint()` (`int3`), THEN exit.
    BreakThenExit,
    /// Not being debugged: exit without disturbing the process.
    ExitOnly,
}

/// The offset of `PEB.BeingDebugged` — re-exported from the byte-exact PEB layout so the read here
/// and the kernel-side write cannot drift apart.
pub const PEB_BEING_DEBUGGED_OFFSET: usize = nt_ntdll_layout::PEB_BEING_DEBUGGED_OFFSET;

/// `DbgUiRemoteBreakin`'s decision, given the `BeingDebugged` byte read out of the process's PEB.
/// Any non-zero value counts (NT stores a `BOOLEAN`, and a debugger-written PEB may hold any
/// non-zero truth value).
#[inline]
pub const fn remote_breakin_action(being_debugged: u8) -> RemoteBreakinAction {
    if being_debugged != 0 {
        RemoteBreakinAction::BreakThenExit
    } else {
        RemoteBreakinAction::ExitOnly
    }
}

// --- Target-only breakpoint + emit primitives -------------------------------------------------

/// `DbgBreakPoint` / `DbgUserBreakPoint` — a debugger breakpoint (`int3`).
#[cfg(target_arch = "x86_64")]
#[inline]
pub fn breakpoint() {
    // SAFETY: `int3` raises #BP; on our kernel it faults through the debug path. No memory touched.
    unsafe { core::arch::asm!("int3", options(nomem, nostack, preserves_flags)) };
}

/// Host build: no `int3` available; breakpoint is a no-op (the emit path is target-only).
#[cfg(not(target_arch = "x86_64"))]
#[inline]
pub fn breakpoint() {}

/// Emit a rendered debug message to the kernel debug service (`int 0x2d`, `ServiceClass = PRINT`).
/// Message pointer in `rcx`, length in `rdx` (the ntdll `DebugPrint` convention our executive
/// forwards to serial). Target-only; the host has no debug service.
///
/// # Safety
/// Issues `int 0x2d` with `rcx`/`rdx`/`rax` set. `msg` must point to `len` valid bytes.
#[cfg(target_arch = "x86_64")]
#[inline]
pub unsafe fn emit(msg: *const u8, len: usize) {
    core::arch::asm!(
        // The debug service resumes past the byte that follows the trap, as NT's does.
        "int 0x2d",
        "int3",
        in("eax") service::PRINT,
        in("rcx") msg,
        in("rdx") len,
        options(nostack, preserves_flags),
    );
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn tagged_message_names_its_process_and_thread_and_truncates() {
        let mut out = [0u8; 64];
        let len = tag_with_client_id(664, 668, b"err: Can't allocate console\n", &mut out);
        assert_eq!(&out[..len], b"pid=664 tid=668 err: Can't allocate console\n");
        let mut short = [0u8; 10];
        let len = tag_with_client_id(0, 18_446_744_073_709_551_615, b"x", &mut short);
        assert_eq!(&short[..len], b"pid=0 tid=");
    }

    /// The five debug-object services `DbgUi*` is a thin shim over — name, `sysfuncs.lst`-derived
    /// SSN (its 0-based line index) and parameter count. Kept here so the DbgUi surface's ABI is
    /// asserted next to the conversion logic it feeds.
    const DEBUG_OBJECT_SERVICES: &[(&str, u32, u8)] = &[
        ("NtCreateDebugObject", 35, 4),
        ("NtDebugActiveProcess", 59, 2),
        ("NtDebugContinue", 60, 3),
        ("NtRemoveProcessDebug", 199, 2),
        ("NtWaitForDebugEvent", 279, 4),
    ];

    #[test]
    fn debug_object_services_have_the_reactos_ssns_and_arities() {
        for (name, ssn, argc) in DEBUG_OBJECT_SERVICES {
            assert_eq!(
                nt_syscall_abi::ssn_of(name),
                Some(*ssn),
                "{name} SSN drifted"
            );
            assert_eq!(
                nt_syscall_abi::exact_argc_of(name),
                Some(*argc),
                "{name} argc"
            );
        }
    }

    #[test]
    fn debug_object_services_have_generated_trap_stubs() {
        for (name, ssn, argc) in DEBUG_OBJECT_SERVICES {
            let stub = crate::trap_stubs::trap_stub(name)
                .unwrap_or_else(|| panic!("no trap stub generated for {name}"));
            assert_eq!(stub.ssn, *ssn);
            assert_eq!(stub.argc, *argc);
        }
    }

    #[test]
    fn debug_object_services_have_zw_aliases_on_the_same_ssn() {
        for (name, ssn, _) in DEBUG_OBJECT_SERVICES {
            let zw = std::format!("Zw{}", &name[2..]);
            assert_eq!(
                nt_syscall_abi::ssn_of(&zw),
                Some(*ssn),
                "{zw} missing/drifted"
            );
        }
    }

    /// Build the x64 `DBGUI_WAIT_STATE_CHANGE` a `DbgCreateProcessStateChange` carries, in the exact
    /// layout the kernel side (`nt_process::dbgk::encode_wait_state_change`) writes.
    fn create_process_state_change() -> [u8; DBGUI_WAIT_STATE_CHANGE_SIZE] {
        let mut sc = [0u8; DBGUI_WAIT_STATE_CHANGE_SIZE];
        let put32 =
            |sc: &mut [u8], o: usize, v: u32| sc[o..o + 4].copy_from_slice(&v.to_le_bytes());
        let put64 =
            |sc: &mut [u8], o: usize, v: u64| sc[o..o + 8].copy_from_slice(&v.to_le_bytes());
        put32(&mut sc, 0x00, 3); // DbgCreateProcessStateChange
        put64(&mut sc, 0x08, 0x20); // AppClientId.UniqueProcess
        put64(&mut sc, 0x10, 0x24); // AppClientId.UniqueThread
        put64(&mut sc, 0x18, 0x40); // HandleToProcess
        put64(&mut sc, 0x20, 0x44); // HandleToThread
        put64(&mut sc, 0x30, 0x50); // NewProcess.FileHandle
        put64(&mut sc, 0x38, 0x0000_0001_4000_0000); // NewProcess.BaseOfImage
        put32(&mut sc, 0x40, 0xAABB); // DebugInfoFileOffset
        put32(&mut sc, 0x44, 0xCCDD); // DebugInfoSize
        put64(&mut sc, 0x50, 0x0000_0001_4000_1000); // InitialThread.StartAddress
        sc
    }

    #[test]
    fn dbgui_create_process_state_change_converts_to_a_win32_debug_event() {
        let sc = create_process_state_change();
        let mut event = [0u8; DEBUG_EVENT_SIZE];
        convert_state_change(&sc, &mut event, |thread| {
            assert_eq!(thread, 0x44, "the TEB query uses HandleToThread");
            Some(0x7FFD_0000)
        })
        .unwrap();
        let u32_at = |o: usize| u32::from_le_bytes(event[o..o + 4].try_into().unwrap());
        let u64_at = |o: usize| u64::from_le_bytes(event[o..o + 8].try_into().unwrap());
        assert_eq!(u32_at(0x00), 3); // CREATE_PROCESS_DEBUG_EVENT
        assert_eq!(u32_at(0x04), 0x20);
        assert_eq!(u32_at(0x08), 0x24);
        assert_eq!(u64_at(0x10), 0x50); // hFile
        assert_eq!(u64_at(0x18), 0x40); // hProcess
        assert_eq!(u64_at(0x20), 0x44); // hThread
        assert_eq!(u64_at(0x28), 0x0000_0001_4000_0000); // lpBaseOfImage
        assert_eq!(u32_at(0x30), 0xAABB);
        assert_eq!(u32_at(0x34), 0xCCDD);
        assert_eq!(u64_at(0x38), 0x7FFD_0000); // lpThreadLocalBase (from the TEB query)
        assert_eq!(u64_at(0x40), 0x0000_0001_4000_1000); // lpStartAddress
        assert_eq!(u64_at(0x48), 0); // lpImageName
        assert_eq!(u16::from_le_bytes(event[0x50..0x52].try_into().unwrap()), 1);
        // fUnicode
    }

    #[test]
    fn dbgui_create_process_conversion_tolerates_a_failed_teb_query() {
        let sc = create_process_state_change();
        let mut event = [0u8; DEBUG_EVENT_SIZE];
        convert_state_change(&sc, &mut event, |_| None).unwrap();
        assert_eq!(
            u64::from_le_bytes(event[0x38..0x40].try_into().unwrap()),
            0,
            "a failed ThreadBasicInformation query yields a NULL TEB, as native ntdll specifies"
        );
    }

    #[test]
    fn dbgui_exit_process_state_change_converts() {
        let mut sc = [0u8; DBGUI_WAIT_STATE_CHANGE_SIZE];
        sc[0..4].copy_from_slice(&5u32.to_le_bytes()); // DbgExitProcessStateChange
        sc[0x08..0x10].copy_from_slice(&0x20u64.to_le_bytes());
        sc[0x10..0x18].copy_from_slice(&0x24u64.to_le_bytes());
        sc[0x18..0x1c].copy_from_slice(&0x99u32.to_le_bytes());
        let mut event = [0u8; DEBUG_EVENT_SIZE];
        convert_state_change(&sc, &mut event, |_| None).unwrap();
        assert_eq!(u32::from_le_bytes(event[0..4].try_into().unwrap()), 5); // EXIT_PROCESS
        assert_eq!(
            u32::from_le_bytes(event[0x10..0x14].try_into().unwrap()),
            0x99
        );
        // An unknown DBG_STATE is refused rather than silently mis-converted.
        sc[0..4].copy_from_slice(&99u32.to_le_bytes());
        assert_eq!(
            convert_state_change(&sc, &mut event, |_| None),
            Err(STATUS_UNSUCCESSFUL)
        );
    }

    #[test]
    fn debug_filter_query_uses_system_or_component_mask() {
        assert_eq!(debug_filter_level_mask(level::ERROR), 1);
        assert_eq!(debug_filter_level_mask(level::MASK | 0b0100), 0b0100);
        assert!(debug_filter_state(1, 0, level::ERROR));
        assert!(debug_filter_state(0, 1 << level::WARNING, level::WARNING));
        assert!(!debug_filter_state(0, 0, level::TRACE));
    }

    struct Values(alloc::vec::IntoIter<u64>);

    impl Arguments for Values {
        unsafe fn next(&mut self, _kind: crate::printf::ArgumentKind) -> u64 {
            self.0.next().unwrap()
        }
    }

    fn message(size: usize, prefix: Option<&[u8]>, format: &[u8], values: &[u64]) -> Vec<u8> {
        let mut out = alloc::vec![0; size];
        let prefix = prefix.map_or(core::ptr::null(), <[u8]>::as_ptr);
        let mut values = Values(values.to_vec().into_iter());
        let length =
            unsafe { render_message(&mut out, prefix, format.as_ptr(), &mut values) };
        out.truncate(length);
        out
    }

    #[test]
    fn a_message_is_its_prefix_and_every_kind_of_argument() {
        let name: Vec<u16> = "csrss\0".encode_utf16().collect();
        assert_eq!(
            message(64, Some(b"[smss] \0"), b"%ws|%-4d|%04X|%.2s|%I64u\0",
                &[name.as_ptr() as u64, 7, 0xab, b"abc\0".as_ptr() as u64, u64::MAX]),
            b"[smss] csrss|7   |00AB|ab|18446744073709551615"
        );
        assert_eq!(message(64, None, b"100%%\0", &[]), b"100%");
    }

    #[test]
    fn a_message_too_long_for_the_buffer_ends_its_line() {
        assert_eq!(message(8, Some(b"ab\0"), b"cdefgh\0", &[]), b"abcdefgh");
        assert_eq!(message(8, Some(b"ab\0"), b"cdefghi\0", &[]), b"abcdef\n");
        assert_eq!(message(4, Some(b"abcdef\0"), b"x\0", &[]), b"ab\n");
    }

    #[test]
    fn debug_print_success_preserves_rendered_length() {
        let mut buffer = [b'x'; 8];
        assert_eq!(finalize_print_buffer(&mut buffer, 3, false), 3);
        assert_eq!(&buffer[..3], b"xxx");
    }

    #[test]
    fn debug_print_overflow_ends_with_newline_and_hidden_nul() {
        let mut buffer = [b'x'; 8];
        assert_eq!(finalize_print_buffer(&mut buffer, 8, true), 7);
        assert_eq!(&buffer[..7], b"xxxxxx\n");
        assert_eq!(buffer[7], 0);
    }

    #[test]
    fn application_verifier_stop_matches_native_shape() {
        let rendered = render_application_verifier_stop(
            0x2a,
            0x19,
            b"bad handle",
            &[
                (1, b"first"),
                (0xfeed, b"second"),
                (0, b"third"),
                (usize::MAX, b"fourth"),
            ],
        );
        assert_eq!(
            rendered,
            concat!(
                "**************************************************\n",
                "VERIFIER STOP 0000002a: pid 0019:  bad handle\n",
                "    0x0000000000000001 : first\n",
                "    0x000000000000feed : second\n",
                "    0x0000000000000000 : third\n",
                "    0xffffffffffffffff : fourth\n",
                "**************************************************\n",
            )
            .as_bytes()
        );
    }

    #[test]
    fn application_verifier_stop_does_not_truncate_large_ids() {
        let rendered = render_application_verifier_stop(
            0x1_0000_0000,
            0x1_0000,
            b"message",
            &[(0, b"one"), (0, b"two"), (0, b"three"), (0, b"four")],
        );
        assert!(rendered
            .windows(b"VERIFIER STOP 100000000: pid 10000".len())
            .any(|window| window == b"VERIFIER STOP 100000000: pid 10000"));
    }

    #[test]
    fn prompt_request_shape() {
        let r = prompt(b"Break, Ignore, Proceed (bip)? ", 4);
        assert_eq!(r.response_len, 4);
        assert_eq!(r.prompt.len(), 30);
        // The response buffer is filled by the DebugService (R8 on our kernel) — modelled, not faked.
        assert_eq!(service::PROMPT, 2);
    }

    #[test]
    fn assert_actions_match_the_native_prompt() {
        assert_eq!(assert_action(Some(b'B')), AssertAction::BreakRepeatedly);
        assert_eq!(assert_action(Some(b'o')), AssertAction::BreakOnce);
        assert_eq!(assert_action(Some(b'I')), AssertAction::Ignore);
        assert_eq!(assert_action(Some(b'p')), AssertAction::TerminateProcess);
        assert_eq!(assert_action(Some(b'T')), AssertAction::TerminateThread);
        assert_eq!(assert_action(Some(b'?')), AssertAction::Reprompt);
        assert_eq!(assert_action(None), AssertAction::RaiseFailure);
    }

    fn set_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn set_u64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn state(kind: u32) -> [u8; DBGUI_WAIT_STATE_CHANGE_SIZE] {
        let mut state = [0; DBGUI_WAIT_STATE_CHANGE_SIZE];
        set_u32(&mut state, 0, kind);
        set_u64(&mut state, 8, 0x1111_2222_3333_4444);
        set_u64(&mut state, 0x10, 0xaaaa_bbbb_cccc_dddd);
        state
    }

    #[test]
    fn invalid_debug_state_still_publishes_truncated_ids() {
        let input = state(1);
        let mut event = [0x5a; DEBUG_EVENT_SIZE];
        assert_eq!(
            convert_state_change(&input, &mut event, |_| None),
            Err(STATUS_UNSUCCESSFUL)
        );
        assert_eq!(read_u32(&event, 4), 0x3333_4444);
        assert_eq!(read_u32(&event, 8), 0xcccc_dddd);
        assert_eq!(read_u32(&event, 0), 0x5a5a_5a5a);
        assert_eq!(event[0x10], 0x5a);
    }

    #[test]
    fn create_events_query_the_thread_teb() {
        let mut thread = state(2);
        set_u64(&mut thread, 0x18, 0x1234);
        set_u64(&mut thread, 0x28, 0x5678);
        let mut event = [0xa5; DEBUG_EVENT_SIZE];
        convert_state_change(&thread, &mut event, |handle| {
            assert_eq!(handle, 0x1234);
            Some(0x9abc)
        })
        .unwrap();
        assert_eq!(read_u32(&event, 0), 2);
        assert_eq!(read_u64(&event, 0x10), 0x1234);
        assert_eq!(read_u64(&event, 0x18), 0x9abc);
        assert_eq!(read_u64(&event, 0x20), 0x5678);

        let mut process = state(3);
        set_u64(&mut process, 0x18, 0x10);
        set_u64(&mut process, 0x20, 0x20);
        set_u64(&mut process, 0x30, 0x30);
        set_u64(&mut process, 0x38, 0x40);
        set_u32(&mut process, 0x40, 0x50);
        set_u32(&mut process, 0x44, 0x60);
        set_u64(&mut process, 0x50, 0x70);
        event.fill(0xa5);
        convert_state_change(&process, &mut event, |_| None).unwrap();
        assert_eq!(read_u32(&event, 0), 3);
        assert_eq!(read_u64(&event, 0x10), 0x30);
        assert_eq!(read_u64(&event, 0x18), 0x10);
        assert_eq!(read_u64(&event, 0x20), 0x20);
        assert_eq!(read_u64(&event, 0x28), 0x40);
        assert_eq!(read_u64(&event, 0x38), 0);
        assert_eq!(read_u64(&event, 0x40), 0x70);
        assert_eq!(read_u64(&event, 0x48), 0);
        assert_eq!(u16::from_le_bytes(event[0x50..0x52].try_into().unwrap()), 1);
    }

    #[test]
    fn exception_special_cases_match_win32_events() {
        let mut print = state(6);
        set_u32(&mut print, 0x18, 0x4001_0006);
        set_u64(&mut print, 0x38, 0x1_0002);
        set_u64(&mut print, 0x40, 0x1234_5678);
        let mut event = [0xa5; DEBUG_EVENT_SIZE];
        convert_state_change(&print, &mut event, |_| None).unwrap();
        assert_eq!(read_u32(&event, 0), 8);
        assert_eq!(read_u64(&event, 0x10), 0x1234_5678);
        assert_eq!(u16::from_le_bytes(event[0x18..0x1a].try_into().unwrap()), 0);
        assert_eq!(u16::from_le_bytes(event[0x1a..0x1c].try_into().unwrap()), 2);

        let mut rip = state(7);
        set_u32(&mut rip, 0x18, 0x4001_0007);
        set_u64(&mut rip, 0x38, 0x1111_2222_3333_4444);
        set_u64(&mut rip, 0x40, 0xaaaa_bbbb_cccc_dddd);
        convert_state_change(&rip, &mut event, |_| None).unwrap();
        assert_eq!(read_u32(&event, 0), 9);
        assert_eq!(read_u32(&event, 0x10), 0x3333_4444);
        assert_eq!(read_u32(&event, 0x14), 0xcccc_dddd);
    }

    #[test]
    fn generic_exception_copies_the_complete_record() {
        let mut input = state(8);
        for (index, byte) in input[0x18..0xb0].iter_mut().enumerate() {
            *byte = index as u8;
        }
        set_u32(&mut input, 0x18, 0xc000_0005);
        set_u32(&mut input, 0xb0, 1);
        let mut event = [0xa5; DEBUG_EVENT_SIZE];
        convert_state_change(&input, &mut event, |_| None).unwrap();
        assert_eq!(read_u32(&event, 0), 1);
        assert_eq!(&event[0x10..0xa8], &input[0x18..0xb0]);
        assert_eq!(read_u32(&event, 0xa8), 1);
        assert_eq!(event[0xac], 0xa5);
    }

    #[test]
    fn load_unload_and_exit_events_copy_active_fields_only() {
        let mut load = state(9);
        set_u64(&mut load, 0x18, 1);
        set_u64(&mut load, 0x20, 2);
        set_u32(&mut load, 0x28, 3);
        set_u32(&mut load, 0x2c, 4);
        set_u64(&mut load, 0x30, 5);
        let mut event = [0xa5; DEBUG_EVENT_SIZE];
        convert_state_change(&load, &mut event, |_| None).unwrap();
        assert_eq!(read_u32(&event, 0), 6);
        assert_eq!(read_u64(&event, 0x10), 1);
        assert_eq!(read_u64(&event, 0x18), 2);
        assert_eq!(read_u32(&event, 0x20), 3);
        assert_eq!(read_u32(&event, 0x24), 4);
        assert_eq!(read_u64(&event, 0x28), 5);

        let mut unload = state(10);
        set_u64(&mut unload, 0x18, 0xfeed);
        convert_state_change(&unload, &mut event, |_| None).unwrap();
        assert_eq!(read_u32(&event, 0), 7);
        assert_eq!(read_u64(&event, 0x10), 0xfeed);

        let mut exit = state(5);
        set_u32(&mut exit, 0x18, 0xc000_0001);
        convert_state_change(&exit, &mut event, |_| None).unwrap();
        assert_eq!(read_u32(&event, 0), 5);
        assert_eq!(read_u32(&event, 0x10), 0xc000_0001);
    }

    #[cfg(not(target_arch = "x86_64"))]
    #[test]
    fn breakpoint_is_callable_on_non_x86_host() {
        breakpoint();
    }

    #[cfg(all(target_arch = "x86_64", unix))]
    #[test]
    fn breakpoint_raises_sigtrap_on_x86_host() {
        use std::os::unix::process::ExitStatusExt;

        const CHILD_MARKER: &str = "NTDLL_BREAKPOINT_TEST_CHILD";
        if std::env::var_os(CHILD_MARKER).is_some() {
            breakpoint();
            panic!("breakpoint returned without a debugger");
        }

        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "dbg::tests::breakpoint_raises_sigtrap_on_x86_host"])
            .env(CHILD_MARKER, "1")
            .status()
            .expect("launch isolated breakpoint test");
        assert_eq!(status.signal(), Some(5), "expected SIGTRAP, got {status}");
    }

    #[cfg(all(target_arch = "x86_64", target_os = "windows"))]
    #[test]
    #[ignore = "requires a native debugger to handle and resume the breakpoint"]
    fn native_breakpoint_resumes_after_debugger_continuation() {
        breakpoint();
    }

    #[test]
    fn remote_breakin_breaks_only_when_the_peb_says_so() {
        assert_eq!(remote_breakin_action(0), RemoteBreakinAction::ExitOnly);
        assert_eq!(remote_breakin_action(1), RemoteBreakinAction::BreakThenExit);
        // NT stores a BOOLEAN; any non-zero truth value a debugger writes must break in.
        assert_eq!(
            remote_breakin_action(0xff),
            RemoteBreakinAction::BreakThenExit
        );
    }

    #[test]
    fn being_debugged_lives_at_peb_plus_two() {
        // The kernel side writes this exact byte (`DbgkpMarkProcessPeb`); a drift here would make
        // the break-in silently inert, so pin it against the byte-exact PEB layout.
        assert_eq!(PEB_BEING_DEBUGGED_OFFSET, 2);
        let peb = core::mem::MaybeUninit::<nt_ntdll_layout::Peb>::uninit();
        let base = peb.as_ptr() as usize;
        let flags = unsafe { core::ptr::addr_of!((*peb.as_ptr()).flags_bytes) } as usize;
        assert_eq!(flags - base, 0);
        assert!(
            PEB_BEING_DEBUGGED_OFFSET
                < core::mem::size_of_val(&unsafe {
                    core::ptr::read(core::ptr::addr_of!((*peb.as_ptr()).flags_bytes))
                })
        );
    }
}
