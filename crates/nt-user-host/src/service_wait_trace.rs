//! Diagnostic selection for successful retained service-wait lifecycles.
//!
//! Selection grants no wait, Reply, or completion authority.

/// Return whether the owner should record every transition of this wait.
/// `ordinal` is one-based and advances only after a successful park.
pub const fn trace_service_wait_lifecycle(
    ordinal: u64,
    selected_pnp: bool,
    anomaly: bool,
    full_trace: bool,
) -> bool {
    selected_pnp || anomaly || full_trace
        || (ordinal != 0 && (ordinal <= 64 || ordinal.is_power_of_two()))
}
