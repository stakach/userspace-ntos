//! The services that take the system down.

use super::*;
use nt_power_manager::shutdown::{PowerActionRequest, ShutdownAction};

const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
const STATUS_PRIVILEGE_NOT_HELD: u32 = 0xC000_0061;
const STATUS_ALREADY_COMMITTED: u32 = 0xC000_0021;

impl ExecNtHandler {
    /// `NtSetSystemPowerState(SystemAction, MinSystemState, Flags)`.
    pub(super) fn nt_set_system_power_state(
        &mut self,
        args: &[u64],
        ctx: &NativeCallContext,
    ) -> u32 {
        self.power_action(power_action_request(args), ctx, true)
    }

    /// `NtInitiatePowerAction(SystemAction, MinSystemState, Flags, Asynchronous)`.
    pub(super) fn nt_initiate_power_action(
        &mut self,
        args: &[u64],
        ctx: &NativeCallContext,
    ) -> u32 {
        self.power_action(power_action_request(args), ctx, args[3] as u8 == 0)
    }

    /// `NtShutdownSystem(Action)`.
    pub(super) fn nt_shutdown_system(
        &mut self,
        args: &[u64],
        ctx: &NativeCallContext,
    ) -> u32 {
        let request = ShutdownAction::from_shutdown_action(nt_ulong_arg(args[0]))
            .map(PowerActionRequest::Shutdown);
        self.power_action(request, ctx, true)
    }

    fn power_action(
        &mut self,
        request: Option<PowerActionRequest>,
        ctx: &NativeCallContext,
        wait: bool,
    ) -> u32 {
        let Some(request) = request else {
            return STATUS_INVALID_PARAMETER;
        };
        if ctx.previous_mode != nt_syscall::ProcessorMode::KernelMode
            && !self.current_token_has_privilege(nt_security::SE_SHUTDOWN)
        {
            return STATUS_PRIVILEGE_NOT_HELD;
        }
        let PowerActionRequest::Shutdown(action) = request else {
            return STATUS_NOT_SUPPORTED;
        };
        if driver_launch::system_shutdown::request(action).is_err() {
            return STATUS_ALREADY_COMMITTED;
        }
        if wait {
            // The system goes down under this caller, so its wait has no end.
            self.delay_requested = true;
            self.delay_interval_100ns = i64::MIN;
            self.delay_continuation = None;
        }
        0
    }
}

fn power_action_request(args: &[u64]) -> Option<PowerActionRequest> {
    PowerActionRequest::parse(nt_ulong_arg(args[0]), nt_ulong_arg(args[1]), nt_ulong_arg(args[2]))
}
