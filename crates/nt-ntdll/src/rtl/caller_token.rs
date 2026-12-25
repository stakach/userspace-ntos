//! The token an Rtl security routine acts on: the one it was given, or the caller's own.

const STATUS_NO_TOKEN: u32 = 0xc000_007c;

/// Handles to the calling thread's tokens.
pub trait CallerToken {
    /// The calling thread's impersonation token, opened for query (`NtOpenThreadToken` with
    /// `OpenAsSelf`); `Err(STATUS_NO_TOKEN)` when the thread is not impersonating.
    fn open_thread_token(&mut self) -> Result<u64, u32>;
    /// The process's primary token, opened for query.
    fn open_process_token(&mut self) -> Result<u64, u32>;
    fn close(&mut self, handle: u64);
}

/// Run `act` with `token`, or with the caller's effective token (impersonation, else primary),
/// which is closed again afterwards.
pub fn with_token<C: CallerToken, R>(
    caller: &mut C,
    token: Option<u64>,
    act: impl FnOnce(&mut C, u64) -> Result<R, u32>,
) -> Result<R, u32> {
    if let Some(token) = token {
        return act(caller, token);
    }
    let token = match caller.open_thread_token() {
        Err(STATUS_NO_TOKEN) => caller.open_process_token()?,
        opened => opened?,
    };
    let result = act(caller, token);
    caller.close(token);
    result
}
