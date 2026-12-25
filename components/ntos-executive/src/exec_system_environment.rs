//! The firmware environment services. The platform's CMOS holds the one variable there is.

use super::*;
use nt_persistent_clock::system_environment::answer_variable;

const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
const STATUS_UNSUCCESSFUL: u32 = 0xC000_0001;

impl ExecNtHandler {
    /// NtQuerySystemEnvironmentValue(*VariableName, Value, ValueLength, *ReturnLength OPTIONAL).
    pub(super) unsafe fn nt_query_system_environment_value(
        &mut self,
        ctx: &NativeCallContext,
        args: &[u64],
    ) -> u32 {
        match self.query_system_environment_value(ctx, args) {
            Ok(status) | Err(status) => status,
        }
    }

    unsafe fn query_system_environment_value(
        &mut self,
        ctx: &NativeCallContext,
        args: &[u64],
    ) -> Result<u32, u32> {
        let (name, value, return_length) = (args[0], args[1], args[3]);
        let capacity = nt_ulong_arg(args[2]) as usize;
        self.probe_user_input(name, 16)?;
        if !self.probe_user_output(value, capacity)
            || return_length != 0 && !self.probe_user_output(return_length, 4)
        {
            return Err(STATUS_ACCESS_VIOLATION);
        }
        self.check_system_environment_privilege(ctx)?;
        let name = self.capture_user_unicode_string16(self.pi, name)?;
        let text = platform_environment_variable(&name).map_err(|_| STATUS_UNSUCCESSFUL)?;
        let answer = answer_variable(text, capacity);
        if let Some(text) = &answer.text {
            self.process_memory_write_status(self.pi, value, text)?;
        }
        if return_length != 0 {
            let length = answer.length.to_le_bytes();
            self.process_memory_write_status(self.pi, return_length, &length)?;
        }
        Ok(if answer.text.is_some() { 0 } else { STATUS_BUFFER_OVERFLOW })
    }

    /// NtSetSystemEnvironmentValue(*VariableName, *Value).
    pub(super) unsafe fn nt_set_system_environment_value(
        &mut self,
        ctx: &NativeCallContext,
        args: &[u64],
    ) -> u32 {
        self.set_system_environment_value(ctx, args).err().unwrap_or(0)
    }

    unsafe fn set_system_environment_value(
        &mut self,
        ctx: &NativeCallContext,
        args: &[u64],
    ) -> Result<(), u32> {
        let name = self.capture_user_unicode_string16(self.pi, args[0])?;
        let value = self.capture_user_unicode_string16(self.pi, args[1])?;
        self.check_system_environment_privilege(ctx)?;
        set_platform_environment_variable(&name, &value).map_err(|_| STATUS_UNSUCCESSFUL)
    }

    fn check_system_environment_privilege(&self, ctx: &NativeCallContext) -> Result<(), u32> {
        if ctx.previous_mode == nt_syscall::ProcessorMode::KernelMode
            || self.current_token_has_privilege(nt_security::SE_SYSTEM_ENVIRONMENT)
        {
            Ok(())
        } else {
            Err(STATUS_PRIVILEGE_NOT_HELD)
        }
    }
}
