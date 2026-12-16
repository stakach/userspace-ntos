//! Bounded, read-only evidence for the correlated credential dialog's visibility path.

use crate::*;

const NTUSER_SHOW_WINDOW_SSN: u64 = 0x1057;
const NTUSER_SET_WINDOW_POS_SSN: u64 = 0x1023;
const GENERAL_LIMIT: u64 = 24;
const WINDOW_LIMIT: u64 = 32;
const MODAL_LIMIT: u64 = 64;
const SAMPLE_LIMIT: usize = (GENERAL_LIMIT + WINDOW_LIMIT + MODAL_LIMIT) as usize;

static GENERAL_SAMPLES: AtomicU64 = AtomicU64::new(0);
static WINDOW_SAMPLES: AtomicU64 = AtomicU64::new(0);
static MODAL_SAMPLES: AtomicU64 = AtomicU64::new(0);
static SAMPLED_DISPATCHES: [AtomicU64; SAMPLE_LIMIT] = [const { AtomicU64::new(0) }; SAMPLE_LIMIT];
static SAMPLED_PHASES: [AtomicU64; SAMPLE_LIMIT] = [const { AtomicU64::new(0) }; SAMPLE_LIMIT];

#[derive(Clone, Copy)]
pub(crate) enum Phase {
    Entry,
    Provider,
    Settled,
}

impl Phase {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Entry => b"entry",
            Self::Provider => b"provider",
            Self::Settled => b"settled",
        }
    }

    fn bit(self) -> u64 {
        match self {
            Self::Entry => 1,
            Self::Provider => 2,
            Self::Settled => 4,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ProviderResult {
    pub value: u64,
    pub value_known: bool,
    pub entered: bool,
    pub provider_completed: bool,
    pub handler_known: bool,
}

/// The retained logical caller must still be the published Winlogon main thread.
fn live_main(
    handler: &ExecNtHandler,
    caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
) -> Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller> {
    let caller = caller?;
    let (target, process) =
        handler.unique_live_execution_target(nt_exe_image::HostedProcessRole::InteractiveLogon)?;
    if caller.pi() != target.pi || caller.process() != process {
        return None;
    }
    let (binding, lifetime) = handler.hosted_main_thread_sample_owner(target.pi)?;
    if !caller.names(&binding) || caller.thread() != lifetime {
        return None;
    }
    Some(caller)
}

/// A PI, TID, or reused HWND alone is not enough to read a window's native body.
unsafe fn live_dialog(
    handler: &ExecNtHandler,
    caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
    require_window: bool,
) -> Option<(
    nt_user_host::provider_logical_caller::ProviderLogicalCaller,
    u64,
    u64,
)> {
    let caller = live_main(handler, caller)?;
    if WINLOGON_DIALOG_MODAL_READY.load(Ordering::Relaxed) == 0 {
        return None;
    }
    let hwnd = WINLOGON_IDD_LOGON_HWND.load(Ordering::Relaxed);
    let pwnd = winlogon_pwnd_for_hwnd(hwnd);
    (hwnd != 0 && (!require_window || pwnd != 0)).then_some((caller, hwnd, pwnd))
}

/// The first few unrelated services show where Winlogon goes after creating the
/// dialog. Show/position and modal message services retain a separate budget.
fn sample_allowed(phase: Phase, dispatch_id: u64, ssn: u64, target_hwnd: u64, hwnd: u64) -> bool {
    if dispatch_id == 0 {
        return false;
    }
    if matches!(phase, Phase::Entry) {
        let (base, ordinal) = match ssn {
            NTUSER_SHOW_WINDOW_SSN | NTUSER_SET_WINDOW_POS_SSN if target_hwnd == hwnd => (
                GENERAL_LIMIT as usize,
                WINDOW_SAMPLES.fetch_add(1, Ordering::Relaxed),
            ),
            nt_user_callback::NTUSER_PEEK_MESSAGE_SSN
            | nt_user_callback::NTUSER_GET_MESSAGE_SSN
            | nt_user_callback::NTUSER_DISPATCH_MESSAGE_SSN => (
                (GENERAL_LIMIT + WINDOW_LIMIT) as usize,
                MODAL_SAMPLES.fetch_add(1, Ordering::Relaxed),
            ),
            _ => (0, GENERAL_SAMPLES.fetch_add(1, Ordering::Relaxed)),
        };
        let index = base + ordinal as usize;
        if index >= SAMPLE_LIMIT
            || (base == 0 && ordinal >= GENERAL_LIMIT)
            || (base == GENERAL_LIMIT as usize && ordinal >= WINDOW_LIMIT)
            || (base == (GENERAL_LIMIT + WINDOW_LIMIT) as usize && ordinal >= MODAL_LIMIT)
        {
            return false;
        }
        SAMPLED_PHASES[index].store(Phase::Entry.bit(), Ordering::Relaxed);
        SAMPLED_DISPATCHES[index].store(dispatch_id, Ordering::Release);
        return true;
    }
    SAMPLED_DISPATCHES
        .iter()
        .enumerate()
        .any(|(index, sampled)| {
            sampled.load(Ordering::Acquire) == dispatch_id
                && SAMPLED_PHASES[index].fetch_or(phase.bit(), Ordering::AcqRel) & phase.bit() == 0
        })
}

pub(crate) unsafe fn trace(
    phase: Phase,
    handler: &ExecNtHandler,
    caller: Option<nt_user_host::provider_logical_caller::ProviderLogicalCaller>,
    dispatch_id: u64,
    ssn: u64,
    args: [u64; 4],
    set_window_pos_flags: Option<u64>,
    reply: Option<u64>,
    result: Option<ProviderResult>,
) {
    let Some((caller, hwnd, pwnd)) = live_dialog(handler, caller, matches!(phase, Phase::Entry))
    else {
        return;
    };
    if !sample_allowed(phase, dispatch_id, ssn, args[0], hwnd) {
        return;
    }
    if pwnd == 0 {
        print_str(b"[idd-visibility] phase=");
        print_str(phase.label());
        print_str(b" dispatch=");
        print_u64(dispatch_id);
        print_str(b" hwnd=");
        print_hex_u64(hwnd);
        print_str(b" handle-live=0");
        if let Some(result) = result {
            print_str(b" value-known/value=");
            print_u64(u64::from(result.value_known));
            print_str(b"/");
            print_hex_u64(result.value);
        }
        print_str(b"\n");
        return;
    }
    // _WND layout is the pinned ReactOS layout already used by the paint and
    // credential-window observers. The handle-table lookup above checks generation.
    let state = core::ptr::read_volatile((pwnd + 0x28) as *const u32);
    let style = core::ptr::read_volatile((pwnd + 0x34) as *const u32);
    let rect = [
        core::ptr::read_volatile((pwnd + 0x70) as *const u64),
        core::ptr::read_volatile((pwnd + 0x78) as *const u64),
    ];
    let damage = core::ptr::read_volatile((pwnd + 0xa0) as *const u64);
    let desktop = core::ptr::read_volatile((pwnd + 0x10) as *const u64);
    let expected = winlogon_dialog_modal_expected_ssn();
    let modal_tid = WINLOGON_DIALOG_MODAL_TID.load(Ordering::Relaxed);
    let modal_msg = WINLOGON_DIALOG_MODAL_MSG.load(Ordering::Relaxed);
    if live_main(handler, Some(caller)) != Some(caller)
        || WINLOGON_IDD_LOGON_HWND.load(Ordering::Relaxed) != hwnd
        || winlogon_pwnd_for_hwnd(hwnd) != pwnd
    {
        print_str(b"[idd-visibility] phase=");
        print_str(phase.label());
        print_str(b" dispatch=");
        print_u64(dispatch_id);
        print_str(b" snapshot-invalidated=1");
        if let Some(result) = result {
            print_str(b" value-known/value=");
            print_u64(u64::from(result.value_known));
            print_str(b"/");
            print_hex_u64(result.value);
        }
        print_str(b"\n");
        return;
    }
    print_str(b"[idd-visibility] phase=");
    print_str(phase.label());
    print_str(b" pi/pid/pgen/tid/tgen/badge/tcb/dispatch/ssn/arg0/arg1/pos-flags-known/pos-flags/reply-slot-known/reply-slot/hwnd/pwnd/style/visible/state/rect0/rect1/damage/desktop/expected/modal-owner-tid/modal-msg/modal-ssn-match/modal-msg-match=");
    for (index, value) in [
        caller.pi() as u64,
        caller.process().pid as u64,
        match caller.process().generation {
            nt_types::ProcessGeneration::Hosted(generation)
            | nt_types::ProcessGeneration::Temporary(generation) => generation,
        },
        u64::from(caller.thread().thread_id()),
        caller.thread().generation(),
        caller.badge(),
        caller.tcb(),
        dispatch_id,
        ssn,
        args[0],
        args[1],
        u64::from(set_window_pos_flags.is_some()),
        set_window_pos_flags.unwrap_or(0),
        u64::from(reply.is_some()),
        reply.unwrap_or(0),
        hwnd,
        pwnd,
        style as u64,
        u64::from(style & 0x1000_0000 != 0),
        state as u64,
        rect[0],
        rect[1],
        damage,
        desktop,
        expected,
        modal_tid,
        modal_msg,
        u64::from(expected != 0 && expected == ssn),
        u64::from(modal_msg == 0 || modal_msg == args[0]),
    ]
    .into_iter()
    .enumerate()
    {
        if index != 0 {
            print_str(b"/");
        }
        print_hex_u64(value);
    }
    if let Some(result) = result {
        print_str(b" value-known/value/entered/provider-completed/handler-known=");
        for (index, value) in [
            u64::from(result.value_known),
            result.value,
            u64::from(result.entered),
            u64::from(result.provider_completed),
            u64::from(result.handler_known),
        ]
        .into_iter()
        .enumerate()
        {
            if index != 0 {
                print_str(b"/");
            }
            print_hex_u64(value);
        }
    }
    print_str(b"\n");
}
