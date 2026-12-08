//! How a hosted component terminal is delivered and retired. The executive's terminal drain
//! asks here, once per Ready stage and once at retirement, so the choice has one
//! authoritative, host-tested representation (#671).
//!
//! A lane's external token says only that a user callback is in scope. It does not say that
//! this terminal carries a callback: a syscall completed inside a callback returns through
//! the outer token with no callback attached.

/// What one hosted terminal holds, copied from its identity and payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TerminalShape {
    /// The lane's external callback token named by the terminal identity, if any.
    pub external_token: Option<u64>,
    /// A captured callback transfer is attached to the payload.
    pub callback_attached: bool,
    /// The payload carries a completed hosted syscall return.
    pub hosted_return: bool,
}

/// Which delivery a Ready stage takes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StageRoute {
    /// Prepare, install, publish and restart the attached callback.
    Callback,
    /// Copy the completed output to the client.
    Output,
    /// Context, publication or Reply of a completed result.
    Mechanism,
}

/// How a terminal that names an external token returns its shared lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalReturn {
    /// A new callback is published: the lane reparks under its token.
    Repark(u64),
    /// A completed syscall inside the callback first returns its physical subcall, then the
    /// lane reparks under the outer token.
    ContinueAndRepark(u64),
}

/// Decided by what the payload carries: only an attached callback has callback stages.
pub const fn stage_route(shape: TerminalShape, output_stage: bool) -> StageRoute {
    if shape.callback_attached {
        StageRoute::Callback
    } else if output_stage {
        StageRoute::Output
    } else {
        StageRoute::Mechanism
    }
}

/// `None` when the terminal names no external token, or names one while carrying neither a
/// callback nor a completed return: that terminal has nothing to hand the lane back with.
pub const fn external_return(shape: TerminalShape) -> Option<ExternalReturn> {
    let Some(token) = shape.external_token else {
        return None;
    };
    if shape.callback_attached {
        Some(ExternalReturn::Repark(token))
    } else if shape.hosted_return {
        Some(ExternalReturn::ContinueAndRepark(token))
    } else {
        None
    }
}

#[cfg(test)]
#[path = "terminal_delivery_tests.rs"]
mod tests;
