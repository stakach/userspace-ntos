//! Whether a process or thread handle names the caller: `RtlIsCurrentProcess` and
//! `RtlIsCurrentThread`. A pseudo-handle names the caller outright; any other handle does when
//! querying its basic information reports the caller's client id.

/// `NtCurrentProcess()`.
pub const NT_CURRENT_PROCESS: u64 = u64::MAX;
/// `NtCurrentThread()`.
pub const NT_CURRENT_THREAD: u64 = u64::MAX - 1;

/// `RtlIsCurrentProcess`/`RtlIsCurrentThread`: `handle` is `pseudo_handle`, or `query_id`
/// succeeds for it with the caller's `current_id` (`ClientId.UniqueProcess` or
/// `ClientId.UniqueThread`). A failed query is not the caller.
pub fn is_current(
    handle: u64,
    pseudo_handle: u64,
    current_id: u64,
    query_id: impl FnOnce(u64) -> Result<u64, u32>,
) -> bool {
    handle == pseudo_handle || query_id(handle) == Ok(current_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pseudo_handle_is_current_without_a_query() {
        assert!(is_current(
            NT_CURRENT_PROCESS,
            NT_CURRENT_PROCESS,
            7,
            |_| panic!("queried")
        ));
        assert!(is_current(
            NT_CURRENT_THREAD,
            NT_CURRENT_THREAD,
            7,
            |_| panic!("queried")
        ));
    }

    #[test]
    fn a_real_handle_is_current_only_when_its_query_reports_the_caller() {
        assert!(is_current(44, NT_CURRENT_THREAD, 7, |handle| {
            assert_eq!(handle, 44);
            Ok(7)
        }));
        assert!(!is_current(44, NT_CURRENT_THREAD, 7, |_| Ok(8)));
        assert!(!is_current(44, NT_CURRENT_THREAD, 7, |_| Err(0xc000_0008)));
        // The process pseudo-handle is not the current thread.
        assert!(!is_current(
            NT_CURRENT_PROCESS,
            NT_CURRENT_THREAD,
            7,
            |_| Err(0xc000_0024)
        ));
    }
}
