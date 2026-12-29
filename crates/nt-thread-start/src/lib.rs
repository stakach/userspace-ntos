#![no_std]

pub mod stack_vad;
pub mod amd64_context;
pub mod user_exception;
mod aligned_context;
pub use aligned_context::AlignedAmd64Context;

pub const CONTEXT_RCX_OFFSET: u64 = 0x80;
pub const CONTEXT_RDX_OFFSET: u64 = 0x88;
pub const CONTEXT_RAX_OFFSET: u64 = 0x78;
pub const CONTEXT_RBX_OFFSET: u64 = 0x90;
pub const CONTEXT_RSP_OFFSET: u64 = 0x98;
pub const CONTEXT_RBP_OFFSET: u64 = 0xa0;
pub const CONTEXT_RSI_OFFSET: u64 = 0xa8;
pub const CONTEXT_RDI_OFFSET: u64 = 0xb0;
pub const CONTEXT_R8_OFFSET: u64 = 0xb8;
pub const CONTEXT_R9_OFFSET: u64 = 0xc0;
pub const CONTEXT_R10_OFFSET: u64 = 0xc8;
pub const CONTEXT_R11_OFFSET: u64 = 0xd0;
pub const CONTEXT_R12_OFFSET: u64 = 0xd8;
pub const CONTEXT_R13_OFFSET: u64 = 0xe0;
pub const CONTEXT_R14_OFFSET: u64 = 0xe8;
pub const CONTEXT_R15_OFFSET: u64 = 0xf0;
pub const CONTEXT_RIP_OFFSET: u64 = 0xf8;
pub const AMD64_CONTEXT_SIZE: usize = 0x4d0;
/// Where the executive keeps a thread's start CONTEXT until the thread continues from it: behind
/// the last field of its TEB.
pub const START_CONTEXT_TEB_OFFSET: u64 = 0x1900;
pub const AMD64_CONTEXT_ALIGNMENT: u64 = 16;
pub const INITIAL_TEB64_SIZE: usize = 40;
pub const INITIAL_TEB64_ALIGNMENT: u64 = 4;
pub const USER_PAGE_SIZE: u64 = 0x1000;

pub const CONTEXT_P1_HOME_OFFSET: u64 = 0x00;
pub const CONTEXT_P2_HOME_OFFSET: u64 = 0x08;
pub const CONTEXT_P3_HOME_OFFSET: u64 = 0x10;
pub const CONTEXT_P4_HOME_OFFSET: u64 = 0x18;
pub const CONTEXT_DR0_OFFSET: u64 = 0x48;
pub const CONTEXT_DR1_OFFSET: u64 = 0x50;
pub const CONTEXT_DR2_OFFSET: u64 = 0x58;
pub const CONTEXT_DR3_OFFSET: u64 = 0x60;
pub const CONTEXT_DR6_OFFSET: u64 = 0x68;
pub const CONTEXT_DR7_OFFSET: u64 = 0x70;

const CONTEXT_FLAGS_OFFSET: usize = 0x30;
const CONTEXT_MXCSR_OFFSET: usize = 0x34;
const CONTEXT_SEG_CS_OFFSET: usize = 0x38;
const CONTEXT_SEG_DS_OFFSET: usize = 0x3a;
const CONTEXT_SEG_ES_OFFSET: usize = 0x3c;
const CONTEXT_SEG_FS_OFFSET: usize = 0x3e;
const CONTEXT_SEG_GS_OFFSET: usize = 0x40;
const CONTEXT_SEG_SS_OFFSET: usize = 0x42;
const CONTEXT_EFLAGS_OFFSET: usize = 0x44;

const CONTEXT_AMD64_FULL_WITH_SEGMENTS: u32 = 0x0010_000f;
const INITIAL_MXCSR: u32 = 0x1f80;
const EFLAGS_INTERRUPT_MASK: u32 = 0x200;
const USER_CODE_SELECTOR: u16 = 0x33;
const USER_DATA_SELECTOR: u16 = 0x2b;
const USER_CMTEB_SELECTOR: u16 = 0x53;

pub const INITIAL_TEB_STACK_BASE_OFFSET: u64 = 0x10;
pub const INITIAL_TEB_STACK_LIMIT_OFFSET: u64 = 0x18;
pub const INITIAL_TEB_ALLOCATED_STACK_BASE_OFFSET: u64 = 0x20;

pub const CALL_TRAMPOLINE_LEN: usize = 42;
/// The part of a CALL trampoline up to and including the CALL.
const CALL_PREFIX_LEN: usize = 36;
pub const EXITING_CALL_TRAMPOLINE_LEN: usize = CALL_PREFIX_LEN + 16;

/// A CALL trampoline reserves 32 bytes of home space before CALL pushes its return address.
/// Its initial RSP must therefore be 16-byte aligned, unlike a direct function entry.
pub const fn call_trampoline_initial_rsp(stack_end: u64) -> Option<u64> {
    if stack_end < 40 || stack_end & 15 != 0 {
        None
    } else {
        Some(stack_end)
    }
}
pub const AMD64_HW_BREAKPOINT_SLOTS: usize = 4;
pub const AMD64_DR7_RESERVED_ONE: u64 = 0x0000_0400;
pub const DEBUG_BREAKPOINT_DATA: u64 = 0;
pub const DEBUG_BREAKPOINT_INSTRUCTION: u64 = 1;
pub const DEBUG_ACCESS_READ: u64 = 0;
pub const DEBUG_ACCESS_WRITE: u64 = 1;
pub const DEBUG_ACCESS_READWRITE: u64 = 2;

const AMD64_DR7_ENABLE_MASK: u64 = 0x0000_00ff;
const AMD64_DR7_EXACT_MASK: u64 = 0x0000_0300;
const AMD64_DR7_SLOT_CONTROL_MASK: u64 = 0xffff_0000;
const AMD64_DR7_SUPPORTED_MASK: u64 = AMD64_DR7_ENABLE_MASK
    | AMD64_DR7_EXACT_MASK
    | AMD64_DR7_RESERVED_ONE
    | AMD64_DR7_SLOT_CONTROL_MASK;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureError {
    InvalidAddress,
    ReadFailed(u32),
    Misaligned,
    UnsupportedOldStack,
}

impl CaptureError {
    pub const fn status(self) -> u32 {
        match self {
            Self::InvalidAddress => 0xc000_0005,
            Self::ReadFailed(status) => status,
            Self::Misaligned => 0x8000_0002,
            Self::UnsupportedOldStack => 0xc000_00bb,
        }
    }
}

fn capture_bytes<const N: usize>(
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), u32>,
    address: u64,
    alignment: u64,
) -> Result<[u8; N], CaptureError> {
    if address == 0 || address.checked_add(N as u64).is_none() {
        return Err(CaptureError::InvalidAddress);
    }
    if address % alignment != 0 {
        return Err(CaptureError::Misaligned);
    }
    let mut bytes = [0; N];
    read(address, &mut bytes).map_err(CaptureError::ReadFailed)?;
    Ok(bytes)
}

fn captured_u64(bytes: &[u8], offset: u64) -> u64 {
    let offset = offset as usize;
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

/// Four-register startup projection, not a full native AMD64 context implementation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Amd64ThreadContext {
    pub rip: u64,
    pub rsp: u64,
    pub rcx: u64,
    pub rdx: u64,
}

impl Amd64ThreadContext {
    pub fn call_trampoline(self) -> [u8; CALL_TRAMPOLINE_LEN] {
        let mut code = [0u8; CALL_TRAMPOLINE_LEN];
        code[0..4].copy_from_slice(&[0x48, 0x83, 0xec, 0x20]); // sub rsp, 32-byte home space
        code[4..6].copy_from_slice(&[0x48, 0xb9]);
        code[6..14].copy_from_slice(&self.rcx.to_le_bytes());
        code[14..16].copy_from_slice(&[0x48, 0xba]);
        code[16..24].copy_from_slice(&self.rdx.to_le_bytes());
        code[24..26].copy_from_slice(&[0x48, 0xb8]);
        code[26..34].copy_from_slice(&self.rip.to_le_bytes());
        code[34..36].copy_from_slice(&[0xff, 0xd0]);
        code[36..40].copy_from_slice(&[0x48, 0x83, 0xc4, 0x20]);
        code[40..42].copy_from_slice(&[0xeb, 0xfe]);
        code
    }

    /// Like `PspSystemThreadStartup`: when the routine returns, call `exit(STATUS_SUCCESS)`,
    /// which never returns. The home space stays reserved, so `exit` enters aligned too.
    pub fn exiting_call_trampoline(self, exit: u64) -> [u8; EXITING_CALL_TRAMPOLINE_LEN] {
        let mut code = [0u8; EXITING_CALL_TRAMPOLINE_LEN];
        code[..CALL_PREFIX_LEN].copy_from_slice(&self.call_trampoline()[..CALL_PREFIX_LEN]);
        code[36..38].copy_from_slice(&[0x31, 0xc9]); // xor ecx, ecx
        code[38..40].copy_from_slice(&[0x48, 0xb8]);
        code[40..48].copy_from_slice(&exit.to_le_bytes());
        code[48..50].copy_from_slice(&[0xff, 0xd0]);
        code[50..52].copy_from_slice(&[0x0f, 0x0b]); // ud2
        code
    }

}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Amd64DebugBreakpoint {
    pub address: u64,
    pub breakpoint_type: u64,
    pub size: u64,
    pub access: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Amd64DebugRegisterError {
    UnsupportedControlBits,
    UnsupportedIoBreakpoint,
    InvalidBreakpointType,
    InvalidBreakpointAccess,
    InvalidDataBreakpointSize,
    UnalignedDataBreakpoint,
}

/// Convert an NT AMD64 DR0-DR3/DR7 tuple into seL4-style hardware-breakpoint slot operations.
///
/// NT exposes raw architectural DR7. The microkernel backend exposes four breakpoint slots. We
/// accept either local or global enable bits for each slot, ignore stale type/length fields on
/// disabled slots, reject control bits the slot API cannot represent, and clamp enabled breakpoint
/// addresses above the supplied user ceiling the same way ReactOS does before writing a trap frame.
pub fn plan_amd64_debug_registers(
    dr: [u64; AMD64_HW_BREAKPOINT_SLOTS],
    dr7: u64,
    highest_user_address: u64,
) -> Result<[Option<Amd64DebugBreakpoint>; AMD64_HW_BREAKPOINT_SLOTS], Amd64DebugRegisterError> {
    if dr7 & !AMD64_DR7_SUPPORTED_MASK != 0 {
        return Err(Amd64DebugRegisterError::UnsupportedControlBits);
    }

    let mut slots = [None; AMD64_HW_BREAKPOINT_SLOTS];
    for slot in 0..AMD64_HW_BREAKPOINT_SLOTS {
        if ((dr7 >> (slot * 2)) & 0x3) == 0 {
            continue;
        }
        let arch_type = (dr7 >> (16 + slot * 4)) & 0x3;
        let arch_len = (dr7 >> (18 + slot * 4)) & 0x3;
        let (breakpoint_type, access) = match arch_type {
            0 => (DEBUG_BREAKPOINT_INSTRUCTION, DEBUG_ACCESS_READ),
            1 => (DEBUG_BREAKPOINT_DATA, DEBUG_ACCESS_WRITE),
            3 => (DEBUG_BREAKPOINT_DATA, DEBUG_ACCESS_READWRITE),
            _ => return Err(Amd64DebugRegisterError::UnsupportedIoBreakpoint),
        };
        let size = if breakpoint_type == DEBUG_BREAKPOINT_INSTRUCTION {
            0
        } else {
            match arch_len {
                0 => 1,
                1 => 2,
                2 => 8,
                _ => 4,
            }
        };
        let address = if dr[slot] > highest_user_address {
            0
        } else {
            dr[slot]
        };
        let breakpoint = Amd64DebugBreakpoint {
            address,
            breakpoint_type,
            size,
            access,
        };
        validate_amd64_debug_breakpoint(breakpoint)?;
        slots[slot] = Some(breakpoint);
    }
    Ok(slots)
}

fn validate_amd64_debug_breakpoint(
    breakpoint: Amd64DebugBreakpoint,
) -> Result<(), Amd64DebugRegisterError> {
    match breakpoint.breakpoint_type {
        DEBUG_BREAKPOINT_INSTRUCTION => {
            if breakpoint.access != DEBUG_ACCESS_READ {
                return Err(Amd64DebugRegisterError::InvalidBreakpointAccess);
            }
            if breakpoint.size != 0 {
                return Err(Amd64DebugRegisterError::InvalidDataBreakpointSize);
            }
        }
        DEBUG_BREAKPOINT_DATA => {
            if breakpoint.access != DEBUG_ACCESS_WRITE
                && breakpoint.access != DEBUG_ACCESS_READWRITE
                && breakpoint.access != DEBUG_ACCESS_READ
            {
                return Err(Amd64DebugRegisterError::InvalidBreakpointAccess);
            }
            if !matches!(breakpoint.size, 1 | 2 | 4 | 8) {
                return Err(Amd64DebugRegisterError::InvalidDataBreakpointSize);
            }
            if breakpoint.address & (breakpoint.size - 1) != 0 {
                return Err(Amd64DebugRegisterError::UnalignedDataBreakpoint);
            }
        }
        _ => return Err(Amd64DebugRegisterError::InvalidBreakpointType),
    }
    Ok(())
}

/// Build the initialized portion of an AMD64 user thread `CONTEXT` using the same stack and
/// selector contract as ReactOS `RtlInitializeContext`.
pub fn initialize_amd64_user_context(
    context: &mut [u8],
    start_address: u64,
    parameter: u64,
    stack_base: u64,
) -> bool {
    if context.len() < AMD64_CONTEXT_SIZE {
        return false;
    }
    context[..AMD64_CONTEXT_SIZE].fill(0);
    let rsp = stack_base.wrapping_sub(6 * 8) & !15;
    let rsp = rsp.wrapping_sub(8);

    put_u32(
        context,
        CONTEXT_FLAGS_OFFSET,
        CONTEXT_AMD64_FULL_WITH_SEGMENTS,
    );
    put_u32(context, CONTEXT_MXCSR_OFFSET, INITIAL_MXCSR);
    put_u16(context, CONTEXT_SEG_CS_OFFSET, USER_CODE_SELECTOR);
    put_u16(context, CONTEXT_SEG_DS_OFFSET, USER_DATA_SELECTOR);
    put_u16(context, CONTEXT_SEG_ES_OFFSET, USER_DATA_SELECTOR);
    put_u16(context, CONTEXT_SEG_FS_OFFSET, USER_CMTEB_SELECTOR);
    put_u16(context, CONTEXT_SEG_GS_OFFSET, USER_DATA_SELECTOR);
    put_u16(context, CONTEXT_SEG_SS_OFFSET, USER_DATA_SELECTOR);
    put_u32(context, CONTEXT_EFLAGS_OFFSET, EFLAGS_INTERRUPT_MASK);
    put_u64(context, CONTEXT_RCX_OFFSET as usize, parameter);
    put_u64(context, CONTEXT_RSP_OFFSET as usize, rsp);
    put_u64(context, CONTEXT_RIP_OFFSET as usize, start_address);
    true
}

/// The CONTEXT of a process's first thread, which enters the image through `RtlUserThreadStart`.
pub fn initialize_amd64_process_context(
    context: &mut [u8],
    user_thread_start: u64,
    image_entry: u64,
    peb: u64,
    stack_base: u64,
) -> bool {
    let initialized =
        initialize_amd64_user_context(context, user_thread_start, image_entry, stack_base);
    if initialized {
        put_u64(context, CONTEXT_RDX_OFFSET as usize, peb);
    }
    initialized
}

fn put_u16(buffer: &mut [u8], offset: usize, value: u16) {
    buffer[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(buffer: &mut [u8], offset: usize, value: u32) {
    buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buffer: &mut [u8], offset: usize, value: u64) {
    buffer[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InitialTeb64 {
    pub stack_base: u64,
    pub stack_limit: u64,
    pub allocated_stack_base: u64,
}

/// Return the page that may be committed for a guard-style downward stack-growth fault.
///
/// `mapped_low` is the lowest page already backed in the reservation. Growth is deliberately
/// contiguous: a skipped page or an address below the reservation is rejected.
pub fn next_stack_growth_page(
    allocation_base: u64,
    mapped_low: u64,
    fault_address: u64,
) -> Option<u64> {
    if allocation_base & (USER_PAGE_SIZE - 1) != 0
        || mapped_low & (USER_PAGE_SIZE - 1) != 0
        || mapped_low <= allocation_base
    {
        return None;
    }
    let page = fault_address & !(USER_PAGE_SIZE - 1);
    (page >= allocation_base && page.checked_add(USER_PAGE_SIZE) == Some(mapped_low))
        .then_some(page)
}

impl InitialTeb64 {
    /// Capture the 40-byte ReactOS-shaped INITIAL_TEB in one read with native 4-byte alignment.
    /// The reader must return Ok only after filling the entire buffer; errors preserve its exact
    /// status and never expose a partial projection. Only the modern
    /// three-field stack projection is supported: either nonzero OldInitialTeb field is rejected.
    /// Stack geometry is deliberately not validated here; old-stack ABI support remains separate.
    pub fn capture(
        read: impl FnMut(u64, &mut [u8]) -> Result<(), u32>,
        initial_teb_va: u64,
    ) -> Result<Self, CaptureError> {
        let bytes = capture_bytes::<INITIAL_TEB64_SIZE>(
            read, initial_teb_va, INITIAL_TEB64_ALIGNMENT,
        )?;
        if captured_u64(&bytes, 0) != 0 || captured_u64(&bytes, 8) != 0 {
            return Err(CaptureError::UnsupportedOldStack);
        }
        Ok(Self {
            stack_base: captured_u64(&bytes, INITIAL_TEB_STACK_BASE_OFFSET),
            stack_limit: captured_u64(&bytes, INITIAL_TEB_STACK_LIMIT_OFFSET),
            allocated_stack_base: captured_u64(&bytes, INITIAL_TEB_ALLOCATED_STACK_BASE_OFFSET),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_reactos_amd64_context_layout() {
        let context = amd64_context::CapturedAmd64Context::capture(
            |address, bytes| {
                assert_eq!(address, 0x1000);
                assert_eq!(bytes.len(), AMD64_CONTEXT_SIZE);
                put_u64(bytes, CONTEXT_RCX_OFFSET as usize, 0x1111);
                put_u64(bytes, CONTEXT_RDX_OFFSET as usize, 0x2222);
                put_u64(bytes, CONTEXT_RSP_OFFSET as usize, 0x3333);
                put_u64(bytes, CONTEXT_RIP_OFFSET as usize, 0x4444);
                Ok(())
            },
            0x1000,
        ).unwrap();
        assert_eq!(
            context.startup_projection(),
            Amd64ThreadContext {
                rip: 0x4444,
                rsp: 0x3333,
                rcx: 0x1111,
                rdx: 0x2222,
            }
        );
    }

    #[test]
    fn initializes_reactos_amd64_user_context_contract() {
        let mut bytes = [0xa5; AMD64_CONTEXT_SIZE];
        assert!(initialize_amd64_user_context(
            &mut bytes,
            0x1234_5678,
            0xfeed_beef,
            0x7001_0000,
        ));
        assert_eq!(
            u32::from_le_bytes(bytes[0x30..0x34].try_into().unwrap()),
            0x0010_000f
        );
        assert_eq!(
            u32::from_le_bytes(bytes[0x34..0x38].try_into().unwrap()),
            0x1f80
        );
        assert_eq!(
            u16::from_le_bytes(bytes[0x38..0x3a].try_into().unwrap()),
            0x33
        );
        assert_eq!(
            u16::from_le_bytes(bytes[0x3a..0x3c].try_into().unwrap()),
            0x2b
        );
        assert_eq!(
            u16::from_le_bytes(bytes[0x3e..0x40].try_into().unwrap()),
            0x53
        );
        assert_eq!(
            u32::from_le_bytes(bytes[0x44..0x48].try_into().unwrap()),
            0x200
        );
        let decoded = amd64_context::CapturedAmd64Context::capture(
            |address, output| {
                assert_eq!(address, 0x1000);
                output.copy_from_slice(&bytes);
                Ok(())
            },
            0x1000,
        ).unwrap();
        let decoded = decoded.startup_projection();
        assert_eq!(decoded.rip, 0x1234_5678);
        assert_eq!(decoded.rcx, 0xfeed_beef);
        assert_eq!(decoded.rsp, 0x7000_ffc8);
        assert!(bytes[0x100..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn debug_register_plan_accepts_instruction_breakpoint() {
        let plan = plan_amd64_debug_registers([0x401000, 0, 0, 0], 1, 0x7fff_ffff)
            .expect("instruction breakpoint");
        assert_eq!(
            plan[0],
            Some(Amd64DebugBreakpoint {
                address: 0x401000,
                breakpoint_type: DEBUG_BREAKPOINT_INSTRUCTION,
                size: 0,
                access: DEBUG_ACCESS_READ,
            })
        );
    }

    #[test]
    fn debug_register_plan_accepts_global_data_write_watchpoint() {
        let slot = 2usize;
        let dr7 = (1u64 << (slot * 2 + 1)) | (1u64 << (16 + slot * 4)) | (3u64 << (18 + slot * 4));
        let plan = plan_amd64_debug_registers([0, 0, 0x402000, 0], dr7, 0x7fff_ffff)
            .expect("data watchpoint");
        assert_eq!(
            plan[slot],
            Some(Amd64DebugBreakpoint {
                address: 0x402000,
                breakpoint_type: DEBUG_BREAKPOINT_DATA,
                size: 4,
                access: DEBUG_ACCESS_WRITE,
            })
        );
    }

    #[test]
    fn debug_register_plan_ignores_disabled_stale_slot_fields() {
        let stale_io_slot = 2u64 << 16;
        let plan = plan_amd64_debug_registers([0x401000, 0, 0, 0], stale_io_slot, 0x7fff_ffff)
            .expect("disabled stale fields are inert");
        assert_eq!(plan, [None, None, None, None]);
    }

    #[test]
    fn debug_register_plan_clamps_kernel_addresses_like_reactos() {
        let plan = plan_amd64_debug_registers([0x8000_0000, 0, 0, 0], 1, 0x7fff_ffff)
            .expect("clamped instruction breakpoint");
        assert_eq!(plan[0].unwrap().address, 0);
    }

    #[test]
    fn debug_register_plan_rejects_unmodelled_or_invalid_slots() {
        assert_eq!(
            plan_amd64_debug_registers([0; 4], 1u64 << 13, 0x7fff_ffff),
            Err(Amd64DebugRegisterError::UnsupportedControlBits)
        );
        assert_eq!(
            plan_amd64_debug_registers([0x401000, 0, 0, 0], 1 | (2u64 << 16), 0x7fff_ffff),
            Err(Amd64DebugRegisterError::UnsupportedIoBreakpoint)
        );
        assert_eq!(
            plan_amd64_debug_registers(
                [0x401003, 0, 0, 0],
                1 | (1u64 << 16) | (3u64 << 18),
                0x7fff_ffff
            ),
            Err(Amd64DebugRegisterError::UnalignedDataBreakpoint)
        );
    }

    #[test]
    fn shared_apc_fault_codec_preserves_saved_registers_and_io_terminal_status() {
        use amd64_context::{prepare_user_apc, UserApcContinuation, UserApcPayload};
        let mut saved = [0u64; 20];
        for (index, slot) in saved.iter_mut().enumerate() {
            *slot = 0x1000 + index as u64;
        }
        saved[2] = 0x202;
        let mut floating_point = [0; amd64_context::LEGACY_FLOATING_POINT_BYTES];
        floating_point[..2].copy_from_slice(&0x037fu16.to_le_bytes());
        floating_point[24..28].copy_from_slice(&INITIAL_MXCSR.to_le_bytes());
        let prepared = prepare_user_apc(
            &saved,
            &floating_point,
            UserApcContinuation::Fault {
                resume_ip: 0x7fff_1234,
                resume_sp: 0x7000_ff00,
                resume_flags: 0x246,
            },
            0x1000_0000,
            UserApcPayload {
                routine: 0x1111_2222,
                normal_context: 0x3333_4444,
                system_argument1: 0x5555_6666,
                system_argument2: 0x7777_8888,
                options: amd64_context::UserApcOptions::NONE,
            },
            0xc000_0120,
            0x7fff_ffff_ffff,
        ).unwrap();
        let bytes = prepared.frame;
        let read_u64 = |offset: u64| {
            let offset = offset as usize;
            u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
        };
        assert_eq!(read_u64(CONTEXT_P1_HOME_OFFSET), 0x3333_4444);
        assert_eq!(read_u64(CONTEXT_P2_HOME_OFFSET), 0x5555_6666);
        assert_eq!(read_u64(CONTEXT_P3_HOME_OFFSET), 0x7777_8888);
        assert_eq!(read_u64(CONTEXT_P4_HOME_OFFSET), 0x1111_2222);
        assert_eq!(read_u64(CONTEXT_RAX_OFFSET), 0xc000_0120);
        assert_eq!(read_u64(CONTEXT_RCX_OFFSET), 0x7fff_1234);
        assert_eq!(read_u64(CONTEXT_RDX_OFFSET), saved[6]);
        assert_eq!(read_u64(CONTEXT_RBX_OFFSET), saved[4]);
        assert_eq!(read_u64(CONTEXT_RSP_OFFSET), 0x7000_ff00);
        assert_eq!(read_u64(CONTEXT_RBP_OFFSET), saved[9]);
        assert_eq!(read_u64(CONTEXT_RSI_OFFSET), saved[7]);
        assert_eq!(read_u64(CONTEXT_RDI_OFFSET), saved[8]);
        assert_eq!(read_u64(CONTEXT_R8_OFFSET), saved[10]);
        assert_eq!(read_u64(CONTEXT_R9_OFFSET), saved[11]);
        assert_eq!(read_u64(CONTEXT_R10_OFFSET), saved[12]);
        assert_eq!(read_u64(CONTEXT_R11_OFFSET), 0x246);
        assert_eq!(read_u64(CONTEXT_R12_OFFSET), saved[14]);
        assert_eq!(read_u64(CONTEXT_R13_OFFSET), saved[15]);
        assert_eq!(read_u64(CONTEXT_R14_OFFSET), saved[16]);
        assert_eq!(read_u64(CONTEXT_R15_OFFSET), saved[17]);
        assert_eq!(read_u64(CONTEXT_RIP_OFFSET), 0x7fff_1234);
        assert_eq!(
            u32::from_le_bytes(bytes[0x44..0x48].try_into().unwrap()),
            0x246
        );
    }

    #[test]
    fn shared_apc_fault_codec_refuses_zero_resume_coordinates() {
        use amd64_context::{prepare_user_apc, UserApcContinuation, UserApcPayload};
        let mut saved = [0u64; 20];
        saved[0] = 0x1000;
        saved[1] = 0x7000_ff00;
        saved[2] = 0x202;
        let mut floating_point = [0; amd64_context::LEGACY_FLOATING_POINT_BYTES];
        floating_point[..2].copy_from_slice(&0x037fu16.to_le_bytes());
        floating_point[24..28].copy_from_slice(&INITIAL_MXCSR.to_le_bytes());
        for (resume_ip, resume_sp) in [(0, 0x7000_ff00), (0x1000, 0)] {
            assert!(prepare_user_apc(
                &saved,
                &floating_point,
                UserApcContinuation::Fault {
                    resume_ip,
                    resume_sp,
                    resume_flags: 0x202,
                },
                0x2000,
                UserApcPayload {
                    routine: 0x3000,
                    normal_context: 1,
                    system_argument1: 2,
                    system_argument2: 3,
                    options: amd64_context::UserApcOptions::NONE,
                },
                0xc0,
                0x7fff_ffff_ffff,
            )
            .is_err());
        }
    }

    #[test]
    fn a_process_context_enters_the_image_through_the_thread_start_routine() {
        let mut bytes = [0xcc; AMD64_CONTEXT_SIZE];
        assert!(initialize_amd64_process_context(&mut bytes, 0x7000, 0x40_1000, 0x9000, 0x2_0000));
        let field = |offset: u64| captured_u64(&bytes, offset);
        assert_eq!(field(CONTEXT_RIP_OFFSET), 0x7000);
        assert_eq!(field(CONTEXT_RCX_OFFSET), 0x40_1000);
        assert_eq!(field(CONTEXT_RDX_OFFSET), 0x9000);
        assert_eq!(field(CONTEXT_RSP_OFFSET), 0x2_0000 - 0x38);
    }

    #[test]
    fn context_initializer_rejects_short_storage() {
        let mut bytes = [0u8; AMD64_CONTEXT_SIZE - 1];
        assert!(!initialize_amd64_user_context(&mut bytes, 1, 2, 3));
    }

    #[test]
    fn trampoline_restores_both_windows_argument_registers() {
        let code = Amd64ThreadContext {
            rip: 0x8877_6655_4433_2211,
            rsp: 0,
            rcx: 0x1020_3040_5060_7080,
            rdx: 0xfeed_face_cafe_beef,
        }
        .call_trampoline();
        assert_eq!(&code[0..4], &[0x48, 0x83, 0xec, 0x20]);
        assert_eq!(&code[4..6], &[0x48, 0xb9]);
        assert_eq!(
            u64::from_le_bytes(code[6..14].try_into().unwrap()),
            0x1020_3040_5060_7080
        );
        assert_eq!(&code[14..16], &[0x48, 0xba]);
        assert_eq!(
            u64::from_le_bytes(code[16..24].try_into().unwrap()),
            0xfeed_face_cafe_beef
        );
        assert_eq!(&code[24..26], &[0x48, 0xb8]);
        assert_eq!(
            u64::from_le_bytes(code[26..34].try_into().unwrap()),
            0x8877_6655_4433_2211
        );
        assert_eq!(
            &code[34..],
            &[0xff, 0xd0, 0x48, 0x83, 0xc4, 0x20, 0xeb, 0xfe]
        );
    }

    #[test]
    fn a_returning_routine_exits_with_success() {
        let context = Amd64ThreadContext { rip: 0x1111, rsp: 0, rcx: 0x2222, rdx: 0 };
        let code = context.exiting_call_trampoline(0x1122_3344_5566_7788);
        assert_eq!(code[..36], context.call_trampoline()[..36]);
        // xor ecx, ecx; mov rax, exit; call rax; ud2: never a loop, never an `add rsp`.
        assert_eq!(code[36..40], [0x31, 0xc9, 0x48, 0xb8]);
        assert_eq!(code[40..48], 0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(code[48..], [0xff, 0xd0, 0x0f, 0x0b]);
    }

    #[test]
    fn call_trampoline_enters_win64_routine_with_aligned_stack() {
        let initial = call_trampoline_initial_rsp(0x12_000).unwrap();
        let callee_rsp = initial - 32 - 8;
        assert_eq!(callee_rsp & 15, 8);
        assert_eq!((callee_rsp - 3 * 8 - 0x140 + 0x90) & 15, 0);
        assert_eq!(call_trampoline_initial_rsp(initial - 8), None);
    }

    #[test]
    fn decodes_initial_teb_stack_bounds() {
        let teb = InitialTeb64::capture(
            |address, bytes| {
                assert_eq!(address, 0x2000);
                assert_eq!(bytes.len(), INITIAL_TEB64_SIZE);
                put_u64(bytes, INITIAL_TEB_STACK_BASE_OFFSET as usize, 0x9000);
                put_u64(bytes, INITIAL_TEB_STACK_LIMIT_OFFSET as usize, 0x8000);
                put_u64(bytes, INITIAL_TEB_ALLOCATED_STACK_BASE_OFFSET as usize, 0x7000);
                Ok(())
            },
            0x2000,
        ).unwrap();
        assert_eq!(teb.stack_base, 0x9000);
        assert_eq!(teb.stack_limit, 0x8000);
        assert_eq!(teb.allocated_stack_base, 0x7000);
    }

    #[test]
    fn stack_growth_accepts_only_the_next_reserved_page() {
        assert_eq!(
            next_stack_growth_page(0x7000_0000, 0x700f_e000, 0x700f_d123),
            Some(0x700f_d000)
        );
        assert_eq!(
            next_stack_growth_page(0x7000_0000, 0x700f_d000, 0x700f_cfff),
            Some(0x700f_c000)
        );
        assert_eq!(
            next_stack_growth_page(0x7000_0000, 0x700f_e000, 0x700f_cfff),
            None
        );
        assert_eq!(
            next_stack_growth_page(0x7000_0000, 0x7000_1000, 0x6fff_ffff),
            None
        );
        assert_eq!(next_stack_growth_page(1, 0x700f_e000, 0x700f_d123), None);
    }
}

#[cfg(test)]
mod capture_tests;
