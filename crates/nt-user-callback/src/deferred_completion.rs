//! Decide whether a completed callback may resume its bound Reply after output settlement.

use crate::DispatchReturn;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletedEffect {
    Settled,
    /// The class/atom stage was rejected before any client write was entered.
    ClassOutputRejectedBeforeWrite,
    /// A class/atom client write was entered and its outcome is uncertain.
    ClassOutputWriteEntered,
    Uncertain,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompletedCallbackAction {
    RestartUnchanged,
    RestartWithZero,
    Quarantine,
}

pub fn decide_completed_callback(
    ssn: u64,
    result: u64,
    returned: Option<DispatchReturn>,
    effect: CompletedEffect,
) -> CompletedCallbackAction {
    match effect {
        CompletedEffect::Settled
            if returned.and_then(DispatchReturn::handler_value) == Some(result) =>
        {
            CompletedCallbackAction::RestartUnchanged
        }
        CompletedEffect::ClassOutputRejectedBeforeWrite
            if matches!(ssn, 0x10ad | 0x10bd | 0x107c)
                && returned.and_then(DispatchReturn::handler_value) == Some(result) =>
        {
            CompletedCallbackAction::RestartWithZero
        }
        _ => CompletedCallbackAction::Quarantine,
    }
}
