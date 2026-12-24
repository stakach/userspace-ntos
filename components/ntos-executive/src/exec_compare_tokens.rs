//! `NtCompareTokens`.

use super::*;

impl ExecNtHandler {
    /// NtCompareTokens(FirstTokenHandle, SecondTokenHandle, *Equal).
    pub(super) unsafe fn nt_compare_tokens(&mut self, args: &[u64]) -> u32 {
        const TOKEN_QUERY: u32 = 0x0008;
        if !self.probe_user_output(args[2], 1) {
            return nt_address_space::STATUS_ACCESS_VIOLATION;
        }
        let tokens = self
            .token_id_for_handle(args[0], TOKEN_QUERY)
            .and_then(|first| Ok((first, self.token_id_for_handle(args[1], TOKEN_QUERY)?)));
        let (first, second) = match tokens {
            Ok(tokens) => tokens,
            Err(status) => return status,
        };
        let equal = first == second
            || match (self.token_store.get(first), self.token_store.get(second)) {
                (Some(first), Some(second)) => first.grants_same_access(second),
                _ => return nt_process::STATUS_INVALID_HANDLE,
            };
        match self.process_memory_write_status(self.pi, args[2], &[u8::from(equal)]) {
            Ok(()) => 0,
            Err(status) => status,
        }
    }
}
