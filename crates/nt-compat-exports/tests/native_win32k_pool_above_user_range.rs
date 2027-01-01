//! win32k takes a string below `MmUserProbeAddress` for its caller's own and hands the address to
//! user mode as it is (`win32ss/user/ntuser/message.c`, `co_IntSendMessageTimeoutSingle`). What it
//! allocates has to lie above, or text from another thread's message reaches the window procedure
//! as a kernel address.

use nt_compat_exports::memory::MM_USER_PROBE_ADDRESS;
use nt_component_suspension::LaneAddressLayout;
use nt_executive_layout::{component, root, USER_ADDRESS_LIMIT};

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

/// So do its stacks (#1541): what win32k builds on its stack for another driver has an address that
/// means nothing else in that driver, and win32k does not take it for its caller's.
#[test]
fn the_stacks_of_win32k_lie_above_the_user_addresses() {
    let stacks = root::WIN32K_STACKS;
    assert!(stacks.base >= USER_ADDRESS_LIMIT);
    assert!(WIN32K.contains(
        "pub const WIN32K_STACK_VADDR: u64 = nt_executive_layout::root::WIN32K_STACKS.base;"
    ));
    assert!(WIN32K.contains("<= nt_executive_layout::root::WIN32K_STACKS.end()"));
    for other in component::REGIONS {
        assert!(!stacks.overlaps(other), "{}", other.name);
    }
}

/// Driver host code runs on win32k's lanes too and tells by the stack pointer where the lane's
/// IPC buffer is. A range without an end took win32k's stacks for those of driver workers, and the
/// fifth word of a message went nowhere.
#[test]
fn win32ks_stacks_are_not_taken_for_those_of_driver_workers() {
    const DRIVERS: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    const SPIN: &str = include_str!("../../../components/ntos-executive/src/hosted_driver_spin_wait.rs");
    let workers = component::DRIVER_WORKERS;
    let stride = 0x20_0000;
    let lanes = LaneAddressLayout {
        base: workers.base,
        stride,
        stack_bytes: 0x2_0000,
        ipc_buffer_offset: 0x4_0000,
        capacity: (workers.len / stride) as usize,
    };
    assert!(lanes.ipc_buffer_for_stack_pointer(workers.end() - stride + 8).is_some());
    for stack in [workers.end(), root::WIN32K_STACKS.base + 8, root::WIN32K_STACKS.base + stride + 8] {
        assert_eq!(lanes.ipc_buffer_for_stack_pointer(stack), None);
    }
    assert!(DRIVERS.contains("capacity: (nt_executive_layout::component::DRIVER_WORKERS.len / FSD_WORKER_STRIDE) as usize"));
    for (source, name) in [
        (DRIVERS, "fn hosted_worker_component_base_from_rsp("),
        (DRIVERS, "fn hosted_kpcr_layout("),
        (SPIN, "fn lane_token("),
    ] {
        let body = &source[source.find(name).unwrap()..];
        let body = &body[..body.find("\n}").unwrap()];
        assert!(!body.contains("FSD_WORKER_VADDR"), "{name} names the range itself");
    }
}

/// The compositor gives each window two surfaces, and a view takes at least one whole page table.
/// The fonts alone take 64 (#1527).
#[test]
fn views_of_sections_lie_there_too_and_suffice_for_many_windows() {
    const FONTS: u64 = 64;
    const WINDOWS: u64 = 1024;
    const SURFACE: u64 = 16 << 20;
    let views = component::SECTION_VIEWS;
    assert!(views.base >= USER_ADDRESS_LIMIT);
    assert!(views.len >= FONTS * (2 << 20) + WINDOWS * 2 * SURFACE);
    for other in root::REGIONS {
        assert!(views.end() <= other.base || other.end() <= views.base, "{}", other.name);
    }

    // That far away the image's own page directory does not reach.
    const SECTIONS: &str =
        include_str!("../../../components/ntos-executive/src/provider_mm_section_objects.rs");
    let tables = &SECTIONS[SECTIONS.find("unsafe fn map_prepared_tables(").unwrap()..];
    let tables = &tables[..tables.find("\n}").unwrap()];
    let upper = tables.find("ensure_w32_upper_paging(").expect("upper levels");
    assert!(upper < tables.find("untyped_retype_r(").unwrap());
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
