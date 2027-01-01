//! #984: memory pressure is judged by the kernel's Untyped watermark, and a refused provider map
//! can always be undone.

const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const FRAMES: &str = include_str!("../../../components/ntos-executive/src/frame_acquisition.rs");
const SECTIONS: &str =
    include_str!("../../../components/ntos-executive/src/provider_mm_section_objects.rs");
const PREFETCH: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn function<'a>(source: &'a str, declaration: &str) -> &'a str {
    let body = &source[source.find(declaration).unwrap_or_else(|| panic!("{declaration}"))..];
    &body[..body.find("\n}\n").unwrap()]
}

/// #1504: each wrapper asks for the block with room, names it to the kernel and counts it there.
#[test]
fn every_boot_untyped_retype_uses_and_moves_the_mark_of_one_block() {
    for wrapper in ["fn untyped_retype(", "unsafe fn untyped_retype_r(", "unsafe fn untyped_retype_from_r("] {
        let body = function(MAIN, wrapper);
        let chosen = body.find("let source = retype_source(untyped, obj, bits, num);").unwrap();
        let named = body.find("untyped_retype(source,")
            .or(body.find("inout(\"rdi\") source => _")).unwrap();
        let counted = body.find("note_retype_success(source,")
            .or(body.find("advance_untyped_mark(source,")).unwrap();
        assert!(chosen < named && named < counted, "{wrapper}");
    }
    assert!(function(MAIN, "fn note_retype_success(").contains("advance_untyped_mark("));
    assert!(function(MAIN, "fn advance_untyped_mark(").contains("RAM_BLOCKS.made("));
    assert!(function(MAIN, "fn root_untyped_free_bytes(").contains("RAM_BLOCKS.free_bytes()"));
}

/// A low-memory test has the first block only; memory for devices is nobody else's.
#[test]
fn the_other_blocks_are_used_except_for_devices_and_low_memory_tests() {
    let add = MAIN.find("RAM_BLOCKS.add(").unwrap();
    let before = &MAIN[add - 700..add];
    assert!(before.contains("if device_ram == Some(cap) {\n            continue;"));
    assert!(before.contains("!low_memory::may_use_more_blocks() ||"));
}

#[test]
fn no_limit_is_judged_by_live_objects() {
    for (source, declaration) in
        [(MAIN, "fn vm_pool_headroom_spec("), (PREFETCH, "fn sec_image_forward_policy(")]
    {
        assert!(!function(source, declaration).contains("UT_RETYPE_LIVE_BYTES"), "{declaration}");
    }
}

/// Page tables and other kernel objects cannot be made from recycled pages.
#[test]
fn pages_leave_untyped_memory_for_kernel_objects() {
    let retype = FRAMES.find("fn retype_frame(").unwrap();
    let body = &FRAMES[retype..FRAMES[retype..].find("\n    }\n").unwrap() + retype];
    let reserve = body.find("low_memory::pages_may_use_untyped()").unwrap();
    assert!(reserve < body.find("untyped_retype_r(").unwrap());
}

/// An error label means the kernel did nothing, so the mapping is not uncertain.
#[test]
fn a_refused_provider_mapping_is_not_uncertain() {
    for declaration in ["unsafe fn map_prepared_tables(", "unsafe fn map_prepared_frame("] {
        let body = function(SECTIONS, declaration);
        assert_eq!(body.matches("!= 0").count(), body.matches("return refused(").count() + usize::from(body.contains(".slot != 0")),
            "{declaration}");
    }
    assert!(function(SECTIONS, "unsafe fn refused(").contains("uncertain = false"));
}

/// Pages leave working sets, and written pages give up their frames, at the pager's own turn.
#[test]
fn the_pager_makes_memory_available() {
    const PAGER: &str = include_str!("../../../components/ntos-executive/src/pagefile_work.rs");
    const LOW: &str = include_str!("../../../components/ntos-executive/src/low_memory.rs");
    let turn = function(PAGER, "pub(crate) unsafe fn redrive(");
    let balance = turn.find("low_memory::balance(handler)").unwrap();
    assert!(balance < turn.find("write_pages(handler)").unwrap(), "trimmed pages are written");
    let balance = function(LOW, "pub(crate) unsafe fn balance(");
    assert!(balance.contains("reuse_standby()") && balance.contains("trim(handler)"));
}

/// Only the demand window's aliases are reached through the frame record. Paging out any other
/// aliased page would unmap an address the executive reads directly.
#[test]
fn pages_the_executive_maps_for_good_stay_resident() {
    const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
    const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
    let pages = function(MAIN, "unsafe fn process_working_set_resident_pages(");
    assert!(pages.contains("record.alias == 0 || demand_aliases.contains(&record.alias)"));
    let trim = function(HANDLER, "pub(crate) unsafe fn trim_process_working_set(");
    assert!(trim.contains("record.owns_frame"), "a shared page gives no memory back");
}

/// A thread's bootstrap stack grows outside any reservation, and its pages can be trimmed. Such a
/// page is found by the contents kept for it, which let it come back but never be made afresh.
#[test]
fn a_trimmed_page_without_a_reservation_comes_back() {
    const RESIDENCY: &str =
        include_str!("../../../components/ntos-executive/src/exec_private_residency.rs");
    let lookup = function(RESIDENCY, "unsafe fn retained_private_information(");
    assert!(lookup.contains("PROCESS_PAGEFILE)).contains("));
    assert!(lookup.contains("MEM_PRIVATE"), "image and section pages have their own restore");
    for service in [
        "pub(crate) unsafe fn service_committed_private_page_residency(",
        "unsafe fn private_page_residency(",
    ] {
        let body = function(RESIDENCY, service).split("\n    }\n").next().unwrap();
        assert!(body.contains("self.retained_private_information("), "{service}");
    }
}

/// #984: the check comes before the fault grows a stack, takes a guard page or maps anything, so
/// the thread only repeats its instruction.
#[test]
fn a_user_fault_waits_for_memory_before_it_does_anything() {
    const FAULT: &str = include_str!("../../../components/ntos-executive/src/executor/vm_fault.rs");
    let fault = function(FAULT, "pub(super) unsafe fn vm_fault(");
    let wait = fault.find("pagefile_work::wait_for_memory(").expect("the wait");
    assert!(fault.find("STATUS_ACCESS_VIOLATION").is_none_or(|at| at > wait));
    assert!(fault.find("hosted_thread_memory_access(").unwrap() < wait, "a bad address never waits");
    for effect in ["service_hosted_stack_growth(", "service_private_guard_page_fault(",
        "submit_fault(", "service_committed_private_page_residency("]
    {
        assert!(wait < fault.find(effect).unwrap(), "{effect}");
    }
}

/// A waiter is answered as soon as the wait has no more reason, including when the pager can free
/// nothing: the repeated fault then fails in the ordinary way instead of waiting forever.
#[test]
fn a_memory_wait_ends_when_its_reason_does() {
    const PAGER: &str = include_str!("../../../components/ntos-executive/src/pagefile_work.rs");
    const LOW: &str = include_str!("../../../components/ntos-executive/src/low_memory.rs");
    let result = function(PAGER, "unsafe fn page_result(");
    let memory = result.find("(!crate::low_memory::fault_must_wait()).then_some(Ok(()))").unwrap();
    assert!(memory < result.find("waiter.failure").unwrap(), "a page's I/O failure is not its own");
    assert!(function(LOW, "pub(crate) unsafe fn fault_must_wait(").contains("reclaim().fault_must_wait("));
    assert!(function(PAGER, "unsafe fn drive_growth(").contains("low_memory::note_write("));
    assert!(function(PAGER, "unsafe fn advance_transfer(").contains("low_memory::note_write("));
}

/// #984: a process that pages keeps faulting. Nothing it does may be counted against a limit that
/// ends it, and a filled page may hold no address in the executive that it never gives back.
#[test]
fn a_process_may_fault_without_limit() {
    const FAULT: &str = include_str!("../../../components/ntos-executive/src/executor/vm_fault.rs");
    const IMAGE: &str = include_str!("../../../components/ntos-executive/src/image_page_frame.rs");
    for source in [MAIN, PREFETCH, FAULT] {
        assert!(!source.contains("SEC_IMAGE_FAULT_CAP"));
    }
    let residency = function(PREFETCH, "pub(crate) unsafe fn service_image_page_residency(");
    assert!(residency.contains("image_page_frame::fill("));
    assert!(!residency.contains("faults.checked_mul(0x1000)"));
    // Recycled pages first, and never the untyped memory kernel objects need.
    let fill = function(IMAGE, "pub(super) unsafe fn fill(");
    assert!(fill.contains("frame_acquisition::acquire(") && !fill.contains("alloc_frame_r("));
    assert!(fill.contains("temporary_frame_alias::with_scratch_range("));
}

/// #1032: a clean page of the main image has a frame no other process maps. Trimming the page, or
/// ending the process, gives that frame back; the first write keeps it instead of copying it.
#[test]
fn a_clean_image_page_gives_its_frame_back() {
    const CLEANUP: &str = include_str!("../../../components/ntos-executive/src/client_frame_cleanup.rs");
    let residency = function(PREFETCH, "pub(crate) unsafe fn service_image_page_residency(");
    let register = residency.split("csrss_frame_put_at_cap_source_backing(").nth(1).unwrap();
    let register = register.split(") {").next().unwrap();
    assert!(register.trim_end().ends_with("private_source_cap,"), "always names its backing");
    assert!(!register.contains("if fault_plan"));

    let release = function(CLEANUP, "pub(super) unsafe fn release_at_exact_with_access(");
    let admit = function(CLEANUP, "unsafe fn admit(");
    assert!(!release.contains("owns_frame") && !admit.contains("owns_frame"));
    assert_eq!(release.matches("owned_backing_cap != 0").count(), 2, "prepare and publish");

    let promote = function(MAIN, "unsafe fn vm_promote_image_cow_page(");
    let keep = promote.find("make_backing_private(record)").expect("keeps its frame");
    assert!(keep < promote.find("vm_frame_acquire(").unwrap());
}
