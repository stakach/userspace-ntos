use super::{
    CapturedAmd64Context, CodecError, LegacyContextRestore, CONTEXT_AMD64,
    LEGACY_FLOATING_POINT_BYTES,
};
use crate::AMD64_CONTEXT_SIZE;
pub use nt_types::{UserApcContinuation, UserApcOptions};

/// The stack `KiUserApcDispatcher` is entered with: the interrupted `CONTEXT`, a `CONTEXT_EX`,
/// the `KCONTINUE_ARGUMENT` for `NtContinueEx`, an `APC_CALLBACK_DATA` and a machine frame.
pub const USER_APC_FRAME_SIZE: usize = 0x560;
const CONTEXT_EX: usize = 0x4d0;
const CONTEXT_EX_SIZE: u32 = 0x20;
const CONTINUE_ARGUMENT: usize = 0x4f0;
const CALLBACK_DATA: usize = 0x510;
const MACHINE_FRAME: usize = 0x530;

const KCONTINUE_RESUME: u32 = 1;
const KCONTINUE_FLAG_TEST_ALERT: u32 = 1;
const KCONTINUE_FLAG_DELIVER_APC: u32 = 2;

const RIP: usize = 0;
const RSP: usize = 1;
const FLAGS: usize = 2;
const RAX: usize = 3;
const RCX: usize = 5;
const RSI: usize = 7;
const R10: usize = 12;
const R11: usize = 13;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserApcPayload {
    pub routine: u64,
    pub normal_context: u64,
    pub system_argument1: u64,
    pub system_argument2: u64,
    pub options: UserApcOptions,
}

#[derive(Debug, PartialEq, Eq)]
pub struct PreparedUserApc {
    pub frame_va: u64,
    pub frame: [u8; USER_APC_FRAME_SIZE],
    pub install: LegacyContextRestore,
}

/// Prepare an APC without writing memory, dequeuing its payload, or changing the target TCB.
/// Native Call resumes inside ntdll's saved-register prologue, not at the reported Windows RSP.
/// The adapter owns exact thread/APC admission and installs this plan without restarting it.
#[allow(clippy::too_many_arguments)]
pub fn prepare_user_apc(
    live: &[u64; 20],
    floating_point: &[u8; LEGACY_FLOATING_POINT_BYTES],
    continuation: UserApcContinuation,
    dispatcher: u64,
    payload: UserApcPayload,
    return_status: u32,
    highest_user_address: u64,
) -> Result<PreparedUserApc, CodecError> {
    let mut resume = *live;
    match continuation {
        UserApcContinuation::NativeCall => {
            // The stub checks the exact one-word reply envelope, then takes NTSTATUS from MR0.
            resume[RSI] = 1;
            resume[R10] = u64::from(return_status);
        }
        UserApcContinuation::Fault { resume_ip, resume_sp, resume_flags } => {
            resume[RIP] = resume_ip;
            resume[RSP] = resume_sp;
            resume[FLAGS] = resume_flags;
            resume[RCX] = resume_ip;
            resume[R11] = resume_flags;
        }
    }
    resume[RAX] = u64::from(return_status);
    let (frame_va, frame) =
        build_frame(&resume, floating_point, dispatcher, payload, highest_user_address)?;
    let mut registers = *live;
    registers[R11] = live[FLAGS];
    Ok(PreparedUserApc {
        frame_va,
        frame,
        install: enter_dispatcher(
            LegacyContextRestore {
                registers,
                register_mask: 1 << R11,
                floating_point: None,
                debug: None,
            },
            dispatcher,
            frame_va,
        ),
    })
}

/// Prepare an APC that interrupts a thread as `NtContinue` resumes `restore`: the thread enters
/// the dispatcher with `restore` as its interrupted context. `live` and `floating_point` supply
/// what `restore` leaves alone.
pub fn prepare_user_apc_on_continue(
    mut restore: LegacyContextRestore,
    live: &[u64; 20],
    floating_point: &[u8; LEGACY_FLOATING_POINT_BYTES],
    dispatcher: u64,
    payload: UserApcPayload,
    highest_user_address: u64,
) -> Result<PreparedUserApc, CodecError> {
    for (index, value) in live.iter().enumerate() {
        if restore.register_mask & (1 << index) == 0 {
            restore.registers[index] = *value;
        }
    }
    let (frame_va, frame) = build_frame(
        &restore.registers,
        restore.floating_point.as_ref().unwrap_or(floating_point),
        dispatcher,
        payload,
        highest_user_address,
    )?;
    Ok(PreparedUserApc {
        frame_va,
        frame,
        install: enter_dispatcher(restore, dispatcher, frame_va),
    })
}

fn enter_dispatcher(
    mut install: LegacyContextRestore,
    dispatcher: u64,
    frame_va: u64,
) -> LegacyContextRestore {
    for (register, value) in
        [(RIP, dispatcher), (RSP, frame_va), (RAX, 0), (RCX, dispatcher), (R10, 0)]
    {
        install.registers[register] = value;
        install.register_mask |= 1 << register;
    }
    install
}

fn build_frame(
    resume: &[u64; 20],
    floating_point: &[u8; LEGACY_FLOATING_POINT_BYTES],
    dispatcher: u64,
    payload: UserApcPayload,
    highest_user_address: u64,
) -> Result<(u64, [u8; USER_APC_FRAME_SIZE]), CodecError> {
    if dispatcher == 0 || dispatcher > highest_user_address {
        return Err(CodecError::InvalidInstructionPointer);
    }
    let frame_va = (resume[RSP] & !0xf)
        .checked_sub(USER_APC_FRAME_SIZE as u64)
        .filter(|address| *address != 0 && *address <= highest_user_address)
        .ok_or(CodecError::InvalidStackPointer)?;

    let mut context = CapturedAmd64Context { bytes: [0; AMD64_CONTEXT_SIZE] };
    context.bytes[0x30..0x34].copy_from_slice(&(CONTEXT_AMD64 | 0xf).to_le_bytes());
    context.publish_legacy_registers(resume)?;
    context.publish_legacy_floating_point(floating_point)?;
    // Validate the entire saved continuation before publishing even one user byte.
    context.prepare_continue(resume[RIP], resume[RSP], resume[FLAGS], highest_user_address)?;

    let mut frame = [0; USER_APC_FRAME_SIZE];
    frame[..AMD64_CONTEXT_SIZE].copy_from_slice(&context.bytes);
    let mut put = |offset: usize, bytes: &[u8]| {
        frame[offset..offset + bytes.len()].copy_from_slice(bytes);
    };
    let second_argument = if payload.options.callback_data {
        // Parameter and ContextRecord; both reserved fields stay zero.
        put(CALLBACK_DATA, &payload.system_argument1.to_le_bytes());
        put(CALLBACK_DATA + 8, &frame_va.to_le_bytes());
        frame_va + CALLBACK_DATA as u64
    } else {
        payload.system_argument1
    };
    for (index, value) in
        [payload.normal_context, second_argument, payload.system_argument2, payload.routine]
            .into_iter()
            .enumerate()
    {
        put(index * 8, &value.to_le_bytes());
    }
    // CONTEXT_EX: All and Legacy cover the CONTEXT below it; there is no extended state.
    let legacy = AMD64_CONTEXT_SIZE as u32;
    for (index, value) in [
        legacy.wrapping_neg(),
        legacy + CONTEXT_EX_SIZE,
        legacy.wrapping_neg(),
        legacy,
        CONTEXT_EX_SIZE,
        0,
    ]
    .into_iter()
    .enumerate()
    {
        put(CONTEXT_EX + index * 4, &value.to_le_bytes());
    }
    let flags = if payload.options.special {
        KCONTINUE_FLAG_DELIVER_APC
    } else {
        KCONTINUE_FLAG_TEST_ALERT | KCONTINUE_FLAG_DELIVER_APC
    };
    put(CONTINUE_ARGUMENT, &KCONTINUE_RESUME.to_le_bytes());
    put(CONTINUE_ARGUMENT + 4, &flags.to_le_bytes());
    for (index, value) in [resume[RIP], 0x33, resume[FLAGS], resume[RSP], 0x2b]
        .into_iter()
        .enumerate()
    {
        put(MACHINE_FRAME + index * 8, &value.to_le_bytes());
    }
    Ok((frame_va, frame))
}

/// Whether `NtContinueEx` tests for an alert: `argument` is a `KCONTINUE_ARGUMENT` pointer whose
/// `ContinueFlags` `read` supplies, or a plain `BOOLEAN` if it is too small to be one.
pub fn continue_tests_alert<E>(
    argument: u64,
    read: impl FnOnce(u64) -> Result<u32, E>,
) -> Result<bool, E> {
    if argument <= 0xff {
        return Ok(argument != 0);
    }
    Ok(read(argument.wrapping_add(4))? & KCONTINUE_FLAG_TEST_ALERT != 0)
}

#[cfg(test)]
mod tests;
