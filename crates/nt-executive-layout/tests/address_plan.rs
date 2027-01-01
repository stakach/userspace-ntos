//! The address plan: no two bands of a VSpace overlap, and every quantity derived from a band
//! agrees with it. A band that is moved or resized fails here before it reaches a boot.

use nt_executive_layout::{
    client, component, first_overlap, is_ascending, root, Region, COMPONENT_HEAP_MAX_FRAMES,
    DEMAND_SCRATCH_WINDOW, DYNAMIC_RUNTIME_STRIDE, HEAP_BASE, HOSTED_PROCESS_LIMIT, PAGE,
    PRIVATE_VM_LIMIT, ROOT_HEAP_RESERVATION_FRAMES, STATIC_PROCESS_COUNT, TABLE_SPAN,
    USER_ADDRESS_LIMIT, WORKER_LANES_PER_PROCESS, WORKER_MIRROR_STRIDE,
};

fn assert_disjoint(space: &str, regions: &[Region]) {
    if let Some((first, second)) = first_overlap(regions) {
        panic!(
            "{space}: {} [{:#x}, {:#x}) overlaps {} [{:#x}, {:#x})",
            regions[first].name,
            regions[first].base,
            regions[first].end(),
            regions[second].name,
            regions[second].base,
            regions[second].end(),
        );
    }
    assert!(
        is_ascending(regions),
        "{space}: table is not in ascending order"
    );
}

#[test]
fn no_two_root_bands_overlap() {
    assert_disjoint("root", root::REGIONS);
}

/// A faulted diagnostic executor stays mapped while the production executor is admitted.
/// Their guarded stacks and private IPC pages must therefore occupy different root addresses.
#[test]
fn diagnostic_and_production_executor_slots_have_disjoint_private_pages() {
    let diagnostic = root::executor_worker_slot(0).expect("diagnostic slot");
    let production = root::executor_worker_slot(1).expect("production slot");
    let supervisor = root::EXECUTOR_FAULT_SUPERVISOR;
    let production_supervisor =
        root::executor_fault_supervisor_slot(1).expect("production supervisor");
    assert_eq!(root::executor_fault_supervisor_slot(0), Some(supervisor));
    assert_eq!(diagnostic.guard.base, root::EXECUTOR_WORKERS.base);
    assert_eq!(diagnostic.guard.len, PAGE);
    assert_eq!(diagnostic.stack.base, diagnostic.guard.end());
    assert_eq!(diagnostic.stack.len, 8 * PAGE);
    assert_eq!(diagnostic.ipc.len, PAGE);
    assert_eq!(
        first_overlap(&[
            diagnostic.guard,
            diagnostic.stack,
            diagnostic.ipc,
            production.guard,
            production.stack,
            production.ipc,
            supervisor.guard,
            supervisor.stack,
            supervisor.ipc,
            production_supervisor.guard,
            production_supervisor.stack,
            production_supervisor.ipc,
        ]),
        None,
    );
    assert!(production.ipc.end() <= root::EXECUTOR_WORKERS.end());
    assert!(supervisor.ipc.end() <= root::EXECUTOR_WORKERS.end());
    assert!(production_supervisor.ipc.end() <= root::EXECUTOR_WORKERS.end());
    assert!(root::executor_worker_slot(usize::MAX).is_none());
}

#[test]
fn no_two_component_bands_overlap() {
    assert_disjoint("component", component::REGIONS);
}

/// The checks themselves: a band that reaches into its neighbour by one page is reported, by
/// both the pairwise scan and the ordering scan, and bands that only touch are not.
#[test]
fn an_overlap_of_one_page_is_reported() {
    let low = Region::new("low", 0x1000_0000, 0x20_0000);
    let touching = Region::new("touching", low.end(), 0x20_0000);
    assert_eq!(first_overlap(&[low, touching]), None);
    assert!(is_ascending(&[low, touching]));
    let reaching = Region::new("reaching", low.end() - PAGE, 0x20_0000);
    assert_eq!(first_overlap(&[low, touching, reaching]), Some((0, 2)));
    assert!(!is_ascending(&[low, reaching]));
    assert!(
        !is_ascending(&[touching, low]),
        "descending order is not accepted"
    );
}

/// The addresses themselves. Moving a band is a decision; it is made here as well as in the
/// table, with the neighbours in view.
#[test]
fn every_root_band_is_where_the_plan_says() {
    let plan: &[(&Region, u64, u64)] = &[
        (&root::FIXED_LOW, 0x0100_0000_0000, 0x0100_1500_0000),
        (&root::FILE_POOL, 0x0100_1500_0000, 0x0100_1800_0000),
        (&root::HEAP, 0x0100_1e00_0000, 0x0100_2e00_0000),
        (
            &root::PROVIDER_BULK_ARENA,
            0x0100_4400_0000,
            0x0100_4800_0000,
        ),
        (&root::PE_SCRATCH, 0x0100_4800_0000, 0x0100_4820_0000),
        (
            &root::WIN32K_STACK_ALIASES,
            0x0100_4820_0000,
            0x0100_48a0_0000,
        ),
        (
            &root::WIN32K_SESSION_VIEWS,
            0x0100_4a00_0000,
            0x0100_5000_0000,
        ),
        (&root::DRIVER_HOST_VIEWS, 0x0100_5000_0000, 0x0101_5000_0000),
        (
            &root::DIAGNOSTIC_ALIASES,
            0x0101_5000_0000,
            0x0101_5200_0000,
        ),
        (
            &root::DRIVER_WORKER_ALIASES,
            0x0102_0000_0000,
            0x0103_0000_0000,
        ),
        (
            &root::CONTIGUOUS_RAM_APERTURE,
            0x0103_0000_0000,
            0x0103_2000_0000,
        ),
        (&root::WORKER_MIRRORS, 0x0104_0000_0000, 0x0105_0000_0000),
        (&root::STATIC_SCRATCH, 0x0105_0000_0000, 0x0105_1c00_0000),
        (&root::SHELL_MIRRORS, 0x0105_1c00_0000, 0x0105_1c40_0000),
        (&root::DMA_GRAPH_SLOTS, 0x0106_0000_0000, 0x0106_1000_0000),
        (&root::EXECUTOR_WORKERS, 0x0106_1000_0000, 0x0106_1020_0000),
        (
            &root::DRIVER_TURN_EXECUTORS,
            0x0106_1020_0000,
            0x0106_10a0_0000,
        ),
        (
            &root::ROOT_FAULT_SUPERVISOR_CELL,
            0x0106_10a0_0000,
            0x0106_10a2_0000,
        ),
        (&root::DYNAMIC_RUNTIME, 0x0107_0000_0000, 0x0107_c800_0000),
        (&root::DISPLAY_WINDOW, 0x0200_0000_0000, 0x0280_0000_0000),
        (&root::PROVIDER_POOL, 0x0800_0000_0000, 0x0800_0080_0000),
        (
            &root::PROVIDER_LARGE_POOL,
            0x0800_0080_0000,
            0x0800_0480_0000,
        ),
        (&root::WIN32K_STACKS, 0x0800_0480_0000, 0x0800_0580_0000),
        (&root::DEVICE_MAPPINGS, 0x4000_0000_0000, 0x4001_0000_0000),
        (&root::PS_OBJECTS, 0x4080_0000_0000, 0x4100_0000_0000),
    ];
    assert_eq!(
        plan.len(),
        root::REGIONS.len(),
        "a band is missing from the plan"
    );
    for ((region, base, end), listed) in plan.iter().zip(root::REGIONS) {
        assert_eq!(
            *region, listed,
            "{} is out of order in the table",
            region.name
        );
        assert_eq!(
            (region.base, region.end()),
            (*base, *end),
            "{}",
            region.name
        );
    }
}

#[test]
fn every_component_band_is_where_the_plan_says() {
    let plan: &[(&Region, u64, u64)] = &[
        (
            &component::EXECUTIVE_IMAGE,
            0x0100_0040_0000,
            0x0100_0440_0000,
        ),
        (&component::DRIVER_FIXED, 0x0100_0e00_0000, 0x0100_1040_0000),
        (
            &component::DRIVER_WORKERS,
            0x0100_1100_0000,
            0x0100_1560_0000,
        ),
        (
            &component::RESOURCE_WINDOWS,
            0x0100_1620_0000,
            0x0100_1e00_0000,
        ),
        (&component::HEAP, 0x0100_1e00_0000, 0x0100_2380_0000),
        (
            &component::SECTION_VIEWS,
            0x0900_0000_0000,
            0x0910_0000_0000,
        ),
        (&component::LOCKED_PAGES, 0x4100_0000_0000, 0x4100_4000_0000),
    ];
    assert_eq!(plan.len(), component::REGIONS.len());
    for ((region, base, end), listed) in plan.iter().zip(component::REGIONS) {
        assert_eq!(*region, listed);
        assert_eq!(
            (region.base, region.end()),
            (*base, *end),
            "{}",
            region.name
        );
    }
}

/// Both kinds of VSpace run one allocator whose metadata sits at one address.
#[test]
fn the_root_and_component_heaps_share_a_base_and_nothing_else() {
    assert_eq!(root::HEAP.base, HEAP_BASE);
    assert_eq!(component::HEAP.base, HEAP_BASE);
    assert_eq!(root::HEAP.frames(), ROOT_HEAP_RESERVATION_FRAMES);
    assert_eq!(component::HEAP.frames(), COMPONENT_HEAP_MAX_FRAMES);
    assert_eq!(ROOT_HEAP_RESERVATION_FRAMES * PAGE, 256 << 20);
    assert_eq!(COMPONENT_HEAP_MAX_FRAMES * PAGE, 88 << 20);
    // The root builds one leaf page table per 2 MiB of its reservation at boot.
    assert_eq!(root::HEAP.base % TABLE_SPAN, 0);
    assert_eq!(root::HEAP.len % TABLE_SPAN, 0);
    // A component's neighbours are placed against the component maximum, not the root's.
    assert_eq!(component::RESOURCE_WINDOWS.end(), component::HEAP.base);
    assert_eq!(component::RESOURCE_WINDOWS.len % TABLE_SPAN, 0);
}

#[test]
fn every_static_process_has_a_whole_scratch_window() {
    assert_eq!(
        root::STATIC_SCRATCH.len,
        STATIC_PROCESS_COUNT as u64 * DEMAND_SCRATCH_WINDOW
    );
    assert_eq!(root::STATIC_SCRATCH.base % TABLE_SPAN, 0);
    assert_eq!(DEMAND_SCRATCH_WINDOW % TABLE_SPAN, 0);
    assert_eq!(root::SHELL_MIRRORS.base, root::STATIC_SCRATCH.end());
}

#[test]
fn every_dynamic_process_has_a_whole_runtime_window() {
    let dynamic = (HOSTED_PROCESS_LIMIT - STATIC_PROCESS_COUNT) as u64;
    assert_eq!(root::DYNAMIC_RUNTIME.len, dynamic * DYNAMIC_RUNTIME_STRIDE);
    const _: () = assert!(DYNAMIC_RUNTIME_STRIDE >= DEMAND_SCRATCH_WINDOW + 4 * 0x10_0000);
    assert_eq!(root::DYNAMIC_RUNTIME.base % TABLE_SPAN, 0);
    assert_eq!(DYNAMIC_RUNTIME_STRIDE % TABLE_SPAN, 0);
    // Raising the process limit to the badge limit keeps the band below its neighbour.
    let at_badge_limit = (nt_exe_image::DYNAMIC_PROCESS_PI_LIMIT - STATIC_PROCESS_COUNT) as u64;
    assert!(
        root::DYNAMIC_RUNTIME.base + at_badge_limit * DYNAMIC_RUNTIME_STRIDE
            <= root::DISPLAY_WINDOW.base
    );
}

#[test]
fn every_lane_of_every_process_has_a_mirror() {
    let lanes = (HOSTED_PROCESS_LIMIT * WORKER_LANES_PER_PROCESS) as u64;
    assert!(lanes * WORKER_MIRROR_STRIDE <= root::WORKER_MIRRORS.len);
    assert_eq!(root::WORKER_MIRRORS.base % WORKER_MIRROR_STRIDE, 0);
    assert_eq!((HOSTED_PROCESS_LIMIT, WORKER_LANES_PER_PROCESS), (32, 32));
    // Lane sets are 64-bit masks.
    const _: () = assert!(WORKER_LANES_PER_PROCESS <= 64);
}

/// A dynamic process is named on its fault endpoint by a badge, and the badges run out.
#[test]
fn every_process_slot_has_a_badge() {
    assert_eq!(STATIC_PROCESS_COUNT, nt_exe_image::DYNAMIC_PROCESS_FIRST_PI);
    const _: () = assert!(HOSTED_PROCESS_LIMIT <= nt_exe_image::DYNAMIC_PROCESS_PI_LIMIT);
    for pi in STATIC_PROCESS_COUNT..HOSTED_PROCESS_LIMIT {
        assert!(
            nt_exe_image::dynamic_top_badge_for_pi(pi).is_some(),
            "pi {pi} has no badge"
        );
    }
}

/// The root builds its heap's page tables before it can build a page directory, so the heap
/// stays inside the 1 GiB the image's directory covers.
#[test]
fn the_root_heap_stays_under_the_image_page_directory() {
    const GIB: u64 = 1 << 30;
    assert_eq!(root::HEAP.base / GIB, root::FIXED_LOW.base / GIB);
    assert_eq!((root::HEAP.end() - 1) / GIB, root::FIXED_LOW.base / GIB);
}

/// Bands numbered below the private-memory limit stay below it; root-only bands start at it.
#[test]
fn the_private_memory_limit_separates_the_two_groups() {
    assert!(root::HEAP.end() <= PRIVATE_VM_LIMIT);
    const _: () = assert!(root::STATIC_SCRATCH.base >= PRIVATE_VM_LIMIT);
    const _: () = assert!(root::PROVIDER_BULK_ARENA.base >= PRIVATE_VM_LIMIT);
    const _: () = assert!(component::SHARED_BAND_END <= PRIVATE_VM_LIMIT);
}

#[test]
fn every_driver_turn_executor_cell_keeps_guarded_private_parts() {
    let first = root::driver_turn_executor_slot(0).unwrap();
    assert_eq!(first.guard.base, root::DRIVER_TURN_EXECUTORS.base);
    assert_eq!(first.stack.base, 0x0106_1020_1000);
    assert_eq!(
        first.stack.len,
        512 * 1024,
        "a nested LPC callback needs measured pump depth plus headroom"
    );
    assert_eq!(first.ipc.base, 0x0106_1028_2000);
    // #382 step 2a: each member's fault supervisor has its own guarded stack and IPC page.
    assert_eq!(first.supervisor.guard.base, 0x0106_1028_3000);
    assert_eq!(first.supervisor.stack.base, 0x0106_1028_4000);
    assert_eq!(
        first.supervisor.stack.len,
        root::EXECUTOR_FAULT_SUPERVISOR.stack.len,
        "the supervisor's stack is the typed supervisors' size"
    );
    assert_eq!(first.supervisor.ipc.base, 0x0106_1028_d000);
    assert_eq!(first.transient.base, 0x0106_1028_f000);
    assert_eq!(first.transient.end(), 0x0106_1030_0000);
    assert!(root::driver_turn_executor_slot(root::DRIVER_TURN_EXECUTOR_SLOTS).is_none());
    let mut parts = Vec::new();
    for index in 0..root::DRIVER_TURN_EXECUTOR_SLOTS {
        let slot = root::driver_turn_executor_slot(index).unwrap();
        // An unmapped page separates the stack from the IPC page and the IPC page from the lane.
        assert_eq!(slot.guard.end(), slot.stack.base);
        assert!(slot.ipc.base > slot.stack.end());
        let supervisor = slot.supervisor;
        assert_eq!(
            supervisor.guard.base,
            slot.ipc.end(),
            "the supervisor's guard is unmapped"
        );
        assert_eq!(supervisor.guard.end(), supervisor.stack.base);
        assert!(supervisor.ipc.base > supervisor.stack.end());
        assert!(slot.transient.base > supervisor.ipc.end());
        assert!(slot.transient.end() <= root::DRIVER_TURN_EXECUTORS.end());
        for part in [
            slot.stack,
            slot.ipc,
            supervisor.stack,
            supervisor.ipc,
            slot.transient,
        ] {
            assert_eq!(part.base % PAGE, 0);
            assert_eq!(part.len % PAGE, 0);
        }
        assert!(root::in_driver_turn_transient_lane(slot.transient.base));
        assert!(root::in_driver_turn_transient_lane(
            slot.transient.end() - 1
        ));
        assert!(!root::in_driver_turn_transient_lane(slot.ipc.base));
        assert!(!root::in_driver_turn_transient_lane(slot.stack.end() - 8));
        assert!(!root::in_driver_turn_transient_lane(supervisor.ipc.base));
        parts.extend([
            slot.guard,
            slot.stack,
            slot.ipc,
            supervisor.guard,
            supervisor.stack,
            supervisor.ipc,
            slot.transient,
        ]);
    }
    assert_disjoint("driver-turn executor cells", &parts);
    assert!(!root::in_driver_turn_transient_lane(
        root::DRIVER_TURN_EXECUTORS.end()
    ));
    assert!(!root::in_driver_turn_transient_lane(
        root::EXECUTOR_WORKERS.end() - 1
    ));
}

/// KVM 48682235932 entered a nested pump with 253,952 bytes already live on a
/// driver-turn member, then faulted while probing its 31,016-byte entry frame.
/// Reserve room for that observed path and 64 KiB beyond it, while retaining
/// the existing private transient lane for callback allocations.
#[test]
fn driver_turn_stack_covers_observed_nested_callback_path() {
    let slot = root::driver_turn_executor_slot(0).expect("driver-turn member");
    let measured_live = 253_952;
    let entry_frame = 31_016;
    let headroom = 64 * 1024;
    assert!(slot.stack.len >= measured_live + entry_frame + headroom);
    assert!(slot.transient.len >= 192 * 1024);
}

#[test]
fn the_root_fault_supervisor_has_guarded_private_pages() {
    let slot = root::ROOT_FAULT_SUPERVISOR;
    let cell = root::ROOT_FAULT_SUPERVISOR_CELL;
    assert_eq!(slot.guard.base, cell.base);
    assert_eq!(slot.stack.base, slot.guard.end());
    assert_eq!(slot.stack.len, root::EXECUTOR_FAULT_SUPERVISOR.stack.len);
    assert!(
        slot.ipc.base > slot.stack.end(),
        "an unmapped page separates stack and IPC"
    );
    assert!(slot.ipc.end() <= cell.end());
    assert_disjoint("root fault supervisor", &[slot.guard, slot.stack, slot.ipc]);
}

/// #1180: a driver follows its caller's pointers at the caller's addresses. A stack buffer or
/// TEB inside a driver's band would show the driver its own memory instead.
#[test]
fn no_client_band_meets_a_driver_band() {
    for client in client::REGIONS {
        for driver in component::REGIONS {
            assert!(
                client.end() <= driver.base || driver.end() <= client.base,
                "{} meets {}",
                client.name,
                driver.name
            );
        }
        // Whole page tables, so no table holds both kinds of mapping.
        let first = client.base / TABLE_SPAN * TABLE_SPAN;
        assert!(!component::driver_owns(first), "{}", client.name);
        assert!(component::in_shared_band(client.base), "{}", client.name);
    }
}

/// A driver's caller has its main stack between the driver's fixed pages and its worker lanes,
/// and its heaps and libraries above every band of the driver.
#[test]
fn a_driver_owns_its_bands_and_nothing_of_its_callers() {
    for region in component::REGIONS {
        assert!(component::driver_owns(region.base));
        assert!(component::driver_owns(region.end() - 1));
        // Section views and locked pages lie above every address that a caller can have.
        assert_eq!(
            component::in_shared_band(region.base),
            region.base < USER_ADDRESS_LIMIT,
            "{}",
            region.name
        );
    }
    for client in [
        0x4000_0000,
        0x0100_1050_0000,
        0x0100_3000_0000,
        0x0100_8000_0000,
    ] {
        assert!(!component::driver_owns(client), "{client:#x}");
    }
    assert!(component::in_shared_band(0x0100_1050_0000));
    assert!(!component::in_shared_band(0x4000_0000));
    assert!(!component::in_shared_band(0x0100_3000_0000));
}
