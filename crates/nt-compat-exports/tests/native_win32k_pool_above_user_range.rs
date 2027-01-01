//! win32k takes a string below `MmUserProbeAddress` for its caller's own and hands the address to
//! user mode as it is (`win32ss/user/ntuser/message.c`, `co_IntSendMessageTimeoutSingle`). What it
//! allocates has to lie above, or text from another thread's message reaches the window procedure
//! as a kernel address.

use nt_compat_exports::memory::MM_USER_PROBE_ADDRESS;
use nt_executive_layout::{root, USER_ADDRESS_LIMIT};

const WIN32K: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");

#[test]
fn both_pools_of_win32k_lie_above_the_user_addresses() {
    for pool in [root::PROVIDER_POOL, root::PROVIDER_LARGE_POOL] {
        assert!(pool.base >= USER_ADDRESS_LIMIT, "{}", pool.name);
    }
    assert!(WIN32K.contains(
        "pub const WIN32K_POOL_VADDR: u64 = nt_executive_layout::root::PROVIDER_POOL.base;"
    ));
}

#[test]
fn win32k_and_the_executive_agree_where_user_addresses_end() {
    assert_eq!(MM_USER_PROBE_ADDRESS, USER_ADDRESS_LIMIT);
    for line in [
        "(\"MmSystemRangeStart\", crate::USER_ADDRESS_LIMIT)",
        "(\"MmUserProbeAddress\", crate::USER_ADDRESS_LIMIT)",
        "(\"MmHighestUserAddress\", crate::USER_ADDRESS_LIMIT - 1)",
    ] {
        assert!(WIN32K.contains(line), "{line}");
    }
}
