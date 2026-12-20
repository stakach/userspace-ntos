//! #656: one registry of root-polled owners, `timer_deadline::owners`.
//!
//! A root-polled owner's work completes with no root event, so its own deadline is its only
//! wake. KVM 47880434135 boot 2 stranded behind a parked AddDevice turn whose receive armed a
//! hand-kept list of seven nested runners while the idle receive armed every owner. Each owner
//! now declares its deadline once, in the registry, and every receive arms through one function.

const TIMER_DEADLINE: &str = include_str!("../../../components/ntos-executive/src/timer_deadline.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const COMPONENT_RESUME: &str =
    include_str!("../../../components/ntos-executive/src/component_resume.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const RECEIVE_ARM: &str =
    include_str!("../../../components/ntos-executive/src/executor/receive_arm.rs");
const PARKED: &str =
    include_str!("../../../components/ntos-executive/src/executor/parked_turns.rs");

/// The text of the item declared by `declaration`, by brace matching.
fn body_of<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    let open = start + source[start..].find('{').expect("item body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated `{declaration}`");
}

/// The registry, with the owners the root handler holds.
fn registry() -> String {
    let owners = body_of(TIMER_DEADLINE, "pub(super) unsafe fn owners(");
    let held = body_of(MAIN, "unsafe fn root_polled_owners(");
    normalized(&format!("{owners}\n{held}"))
}

/// One spelling per owner path: the crate root and the service module are implied.
fn normalized(text: &str) -> String {
    text.replace("crate::", "").replace("service_sec_image::", "")
}

/// Today's idle deadline set, in its equal-deadline precedence order. The section broker
/// declares its metadata and capture deadlines as two owners of one source.
const IDLE_SOURCES: &[&str] = &[
    "DELAY_QUEUE", "EVENT_WAIT", "KEYED_WAIT", "KEYED_RELEASE", "IO_COMPLETION", "USER_TIMER",
    "THREAD_ALERT", "PROVIDER_WAIT", "PROVIDER_TIMER", "HOSTED_KERNEL_TIMER", "HOSTED_DRIVER",
    "HOSTED_DYNAMIC_DELETE", "HOSTED_PROVIDER_STARTUP_RESTORE", "NESTED_ACQUIRE_ABORT",
    "WIN32K_STARTUP_RESTORE", "KERNEL_YIELD_RETRY", "KERNEL_RESUMED_SOURCE",
    "ACPI_PCI_ROUTE_RECOVERY", "JOB_TIME",
    "CM_KEY_CLEANUP", "CM_SNAPSHOT_CLEANUP", "REGISTRY_MUTATION", "MUTABLE_HIVE_WORK",
    "SECTION_METADATA", "PROCESS_IMAGE_SNAPSHOT", "SECTION_PAGEIN", "COMPLETION_RETRY",
    "PROVIDER_SECTION_MAP", "WIN32K_SECTION_MAP_CAPTURE", "NATIVE_IMAGE_PAGEIN",
    "VM_LOCK_PAGEIN", "VM_COPY", "ALPC_TIMEOUT", "SECTION_WRITEBACK", "SECTION_EXTEND",
    "NATIVE_DIRECTORY_OPEN", "NATIVE_FILE_TARGET_OPEN", "NATIVE_DIRECTORY_EFFECT",
    "PROVIDER_SECTION", "PROVIDER_SECTION", "GDI_ROUTED_IMAGE", "SOURCE_ARMED",
    "SUBJECT_ASSIGN", "WIN32K_FILE_OBJECT_DEVICE_NAME", "SOURCE_PNP_CAPTURE",
    "SOURCE_IOCTL_CAPTURE", "SOURCE_FSD_CAPTURE", "WIN32K_IOCTL_CAPTURE", "WIN32K_READ_CAPTURE",
    "WIN32K_QUERY_CAPTURE", "WIN32K_CREATE_CAPTURE", "WIN32K_PROCESS_QUERY", "SOURCE_IRP_PROBE",
    "PROVIDER_DIRECTORY", "HOSTED_FILE_RETRY", "MOUNTED_NATIVE_BLOCK", "SYSTEM_WAL_BATCH",
    "COMPONENT_RESUME",
    "ROOT_RECEIVE_RESTORE_RETRY", "QUEUED_WORK_RECEIVE_POLL",
    "INSTALLER_CLOSE_GAP", "PRIMARY_ALIAS_RETRY", "HOSTED_SPAWN_ABORT", "SYSTEM_WAL_FOLD",
    "VOLUME_LAZY_FLUSH", "WATCHDOG", "HOSTED_DPC", "HOSTED_IRQ_RETRY",
];

#[test]
fn the_registry_is_exactly_the_idle_deadline_set() {
    let owners = body_of(TIMER_DEADLINE, "pub(super) unsafe fn owners(");
    let sources: Vec<&str> = owners.match_indices("DELAY_TIMER_SOURCE_")
        .map(|(at, prefix)| {
            let name = &owners[at + prefix.len()..];
            &name[..name.find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
                .unwrap()]
        })
        .collect();
    assert_eq!(sources, IDLE_SOURCES);
    assert!(TIMER_DEADLINE.contains(&format!("OWNER_COUNT: usize = {};", IDLE_SOURCES.len())));
    assert!(body_of(TIMER_DEADLINE, "pub(super) unsafe fn next(")
        .contains("nt_time::earliest_deadline(owners(now, owner))"));
    assert!(body_of(MAIN, "unsafe fn delay_timer_next_deadline(")
        .contains("nt_time::earliest_deadline(root_polled_owners(handler, now))"));
}

/// The idle receive and every parked turn's receive arm through `arm_root_receive`.
#[test]
fn every_receive_arms_through_the_one_function() {
    let idle = body_of(SERVICE, "unsafe fn prepare_service_receive(");
    assert!(idle.contains("return arm_root_receive(handler, ReceiveArm::Idle)"));
    for prepare in [
        "pub(super) unsafe fn prepare_parked_add_device_receive(",
        "pub(super) unsafe fn prepare_parked_queued_callback_receive(",
        "pub(super) unsafe fn prepare_parked_retained_receive(",
    ] {
        assert!(body_of(PARKED, prepare)
            .contains("arm_root_receive(handler, ReceiveArm::Parked(&mut current.due_owners))"),
            "{prepare}");
    }
    // Every parked receive arms the whole registry; the idle receive selects from it too.
    let parked = RECEIVE_ARM.split_once("ReceiveArm::Parked(due_owners) => {")
        .expect("parked arm").1;
    assert!(parked.contains("root_polled_owners(handler, now)"));
    let receive = include_str!("../../../components/ntos-executive/src/executor/receive.rs");
    let preparation = body_of(receive, "unsafe fn prepare_receive(");
    for prepare in ["prepare_parked_add_device_receive(", "prepare_parked_queued_callback_receive(",
        "prepare_parked_retained_receive(", "prepare_service_receive("]
    {
        assert!(preparation.contains(prepare), "the root receive prepares through {prepare}");
    }
    let arm = body_of(RECEIVE_ARM, "pub(super) unsafe fn arm_root_receive(");
    assert!(arm.contains("delay_timer_rearm(handler).deadline_programmed()"),
        "the idle receive selects from the registry");
}

/// A `next_deadline` call in the root's owner modules names an owner the registry must hold:
/// a deadline read anywhere else could again be armed by one receive and not another.
#[test]
fn every_next_deadline_call_in_the_root_owners_is_registered() {
    let registry = registry();
    let composite = body_of(COMPONENT_RESUME, "pub(crate) unsafe fn next_deadline(");
    let mut checked = 0;
    for (file, source) in [("component_resume.rs", COMPONENT_RESUME), ("service_sec_image.rs", SERVICE)] {
        for (at, _) in source.match_indices("next_deadline") {
            let rest = &source[at + "next_deadline".len()..];
            if !rest.trim_start().starts_with('(') { continue; }
            let start = source[..at]
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
                .map_or(0, |end| end + 1);
            let path = &source[start..at + "next_deadline".len()];
            let before = source[..start].trim_end();
            // A definition, or a method on a queue the owning registry entry reads.
            if before.ends_with("fn") || source[..start].ends_with('.') { continue; }
            // component_resume's own deadline is the registered composite of its owners.
            if path == "next_deadline" && file == "component_resume.rs" { continue; }
            let inside_composite = composite.as_ptr() as usize <= source[at..].as_ptr() as usize
                && (source[at..].as_ptr() as usize) < composite.as_ptr() as usize + composite.len();
            if file == "component_resume.rs" && inside_composite { continue; }
            let path = normalized(path);
            if path == "driver_launch::mounted_native_block_next_deadline" {
                // Diagnostics retain the combined observation, while the root registry
                // owns its two exact candidate rows independently.
                assert!(registry.contains("driver_launch::mounted_native_block_timer_deadline("));
                assert!(registry.contains("driver_launch::system_wal_batch_timer_deadline("));
                let driver = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
                let block = include_str!("../../../components/ntos-executive/src/mounted_native_block.rs");
                let combined = body_of(driver, "pub(crate) fn mounted_native_block_next_deadline(");
                assert!(combined.contains("mounted_native_block::next_deadline("));
                let next = body_of(block, "pub(super) fn next_deadline(");
                assert!(next.contains("shared_timer_deadline(") && next.contains("batch_timer_deadline("));
                checked += 1;
                continue;
            }
            assert!(registry.contains(&format!("{path}(")),
                "{file}: `{path}()` is read but not registered in `timer_deadline::owners`");
            checked += 1;
        }
    }
    assert!(registry.contains("component_resume::next_deadline("));
    assert!(checked >= 20, "the scan found the owners' deadline reads: {checked}");
}

/// These are distinct polled owners even though they share one physical native block slot.
/// The parked due-owner guard must see both rows, not just their minimum.
#[test]
fn system_wal_batch_owns_an_independent_parked_deadline_and_publication() {
    let owners = body_of(TIMER_DEADLINE, "pub(super) unsafe fn owners(");
    assert!(owners.contains("driver_launch::mounted_native_block_timer_deadline(now.monotonic_100ns)"));
    assert!(owners.contains("driver_launch::system_wal_batch_timer_deadline(now.monotonic_100ns)"));
    assert!(MAIN.contains("const DELAY_TIMER_SOURCE_SYSTEM_WAL_BATCH: u64 = 71;"));
    let arm = body_of(RECEIVE_ARM, "pub(super) unsafe fn arm_root_receive(");
    assert!(arm.contains("system_wal_batch_timer_publication(now.monotonic_100ns)"));
    assert!(arm.contains("due_owners.select_with_publication("));
}
