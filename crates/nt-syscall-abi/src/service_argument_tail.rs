//! The fifth and later arguments of one system-service request, fixed when the request is
//! accepted. NT's service entry copies them onto the kernel stack before the service runs
//! (`references/reactos/ntoskrnl/ke/amd64/traphandler.c`, `KiSystemCallHandler`). A provider
//! that receives its requests through a shared mailbox must capture them the same way: the
//! mailbox can be reused while the request is suspended, but its arguments cannot change.

use crate::user_stack_args::{user_stack_argument_address, validate_user_stack_argument_tail};

/// The widest service any registered table may declare.
pub const MAX_SERVICE_ARGUMENTS: u64 = 16;
const REGISTER_ARGUMENTS: u64 = 4;
/// Argument slots after the four register arguments.
pub const MAX_TAIL_ARGUMENTS: usize = (MAX_SERVICE_ARGUMENTS - REGISTER_ARGUMENTS) as usize;
pub const STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;

/// Where one accepted request's stack arguments live.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceArgumentTail {
    /// A genuine client syscall: the tail is on the caller's stack at its entry RSP.
    CallerStack(u64),
    /// Values the requester staged with the request. `argc` counts the register arguments.
    Staged { argc: u64, values: [u64; MAX_TAIL_ARGUMENTS] },
    /// The published count exceeds any service a table can declare; no service is admitted.
    Malformed,
}

/// Where the provider finds one stack argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailSlot {
    /// A validated user address on the caller's stack.
    UserAddress(u64),
    Value(u64),
}

impl ServiceArgumentTail {
    /// A request with only register arguments, such as one the provider issues to itself.
    pub const REGISTERS_ONLY: Self = Self::Staged { argc: 0, values: [0; MAX_TAIL_ARGUMENTS] };

    /// Capture the published tail words once. A nonzero caller RSP selects the client stack;
    /// otherwise the staged values serve the request.
    pub fn capture(caller_sp: u64, staged_argc: u64, staged: [u64; MAX_TAIL_ARGUMENTS]) -> Self {
        if staged_argc > MAX_SERVICE_ARGUMENTS {
            Self::Malformed
        } else if caller_sp != 0 {
            Self::CallerStack(caller_sp)
        } else {
            Self::Staged { argc: staged_argc, values: staged }
        }
    }

    /// Admit an `argc`-argument service before any of its stack arguments is read.
    pub fn admit(&self, argc: u64) -> Result<(), i32> {
        if *self == Self::Malformed {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if argc <= REGISTER_ARGUMENTS {
            return Ok(());
        }
        match *self {
            Self::CallerStack(caller_sp) => validate_user_stack_argument_tail(caller_sp, argc),
            Self::Staged { argc: staged, .. } if staged < argc => Err(STATUS_INVALID_PARAMETER),
            Self::Staged { .. } | Self::Malformed => Ok(()),
        }
    }

    /// The 0-based stack argument `index` (at least 4), if this request carries it.
    pub fn slot(&self, index: u64) -> Option<TailSlot> {
        if !(REGISTER_ARGUMENTS..MAX_SERVICE_ARGUMENTS).contains(&index) {
            return None;
        }
        match *self {
            Self::CallerStack(caller_sp) =>
                user_stack_argument_address(caller_sp, index).ok().map(TailSlot::UserAddress),
            Self::Staged { argc, values } => (index < argc)
                .then(|| TailSlot::Value(values[(index - REGISTER_ARGUMENTS) as usize])),
            Self::Malformed => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::user_stack_args::STATUS_ACCESS_VIOLATION;

    const CLIENT_SP: u64 = 0x0000_0100_314b_ed00;

    fn staged(values: &[u64]) -> [u64; MAX_TAIL_ARGUMENTS] {
        let mut tail = [0; MAX_TAIL_ARGUMENTS];
        tail[..values.len()].copy_from_slice(values);
        tail
    }

    /// KVM 47833852238: NtGdiGetTextExtentExW (8 arguments) was published with its four
    /// marshalled outputs staged. The page was then reused by a dispatch that publishes no
    /// tail (caller RSP 0, count 0) before the provider resolved the handler.
    #[test]
    fn a_captured_tail_is_unaffected_by_later_reuse_of_its_mailbox() {
        let mut page_caller_sp = 0;
        let mut page_argc = 8;
        let mut page_tail = staged(&[0x7100_0058, 0, 0x7100_0060, 0]);
        let tail = ServiceArgumentTail::capture(page_caller_sp, page_argc, page_tail);
        page_caller_sp = 0;
        page_argc = 0;
        page_tail = [0; MAX_TAIL_ARGUMENTS];
        let reused = ServiceArgumentTail::capture(page_caller_sp, page_argc, page_tail);
        assert_eq!(reused.admit(8), Err(STATUS_INVALID_PARAMETER), "the reused page refuses");

        assert_eq!(tail.admit(8), Ok(()));
        assert_eq!(tail.slot(4), Some(TailSlot::Value(0x7100_0058)));
        assert_eq!(tail.slot(6), Some(TailSlot::Value(0x7100_0060)));
        assert_eq!(tail.slot(7), Some(TailSlot::Value(0)));
    }

    #[test]
    fn a_staged_tail_admits_only_services_it_covers() {
        let tail = ServiceArgumentTail::capture(0, 6, staged(&[1, 2]));
        assert_eq!(tail.admit(4), Ok(()));
        assert_eq!(tail.admit(6), Ok(()));
        assert_eq!(tail.admit(7), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(tail.slot(5), Some(TailSlot::Value(2)));
        assert_eq!(tail.slot(6), None);
        assert_eq!(tail.slot(3), None, "register arguments are not tail slots");
        assert_eq!(ServiceArgumentTail::REGISTERS_ONLY.admit(5), Err(STATUS_INVALID_PARAMETER));
    }

    #[test]
    fn an_impossible_staged_count_refuses_every_service() {
        for caller_sp in [0, CLIENT_SP] {
            let tail = ServiceArgumentTail::capture(caller_sp, 17, [0; MAX_TAIL_ARGUMENTS]);
            assert_eq!(tail, ServiceArgumentTail::Malformed);
            assert_eq!(tail.admit(2), Err(STATUS_INVALID_PARAMETER));
            assert_eq!(tail.slot(4), None);
        }
    }

    #[test]
    fn a_caller_stack_tail_is_read_from_validated_user_addresses() {
        let tail = ServiceArgumentTail::capture(CLIENT_SP, 0, [0; MAX_TAIL_ARGUMENTS]);
        assert_eq!(tail.admit(8), Ok(()));
        assert_eq!(tail.slot(4), Some(TailSlot::UserAddress(CLIENT_SP + 0x28)));
        assert_eq!(tail.slot(7), Some(TailSlot::UserAddress(CLIENT_SP + 0x40)));
        let kernel = ServiceArgumentTail::capture(0x31, 0, [0; MAX_TAIL_ARGUMENTS]);
        assert_eq!(kernel.admit(5), Err(STATUS_ACCESS_VIOLATION));
        assert_eq!(kernel.slot(4), None);
    }
}
