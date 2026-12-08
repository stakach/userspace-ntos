//! #703: the root boot TCB has its own fault supervisor. It records one bounded chain and
//! halts; it never resumes the root or reports success for it.

const SUPERVISOR: &str =
    include_str!("../../../components/ntos-executive/src/executor/root_fault_supervisor.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const LINK: &str = include_str!("../../../components/ntos-executive/link.ld");

fn after<'a>(source: &'a str, marker: &str) -> &'a str {
    source.split_once(marker).unwrap_or_else(|| panic!("`{marker}`")).1
}

#[test]
fn the_supervisor_prints_one_record_and_never_resumes_the_root() {
    let entry = after(SUPERVISOR, "extern \"C\" fn root_fault_entry(");
    for resume in ["SYS_REPLY", "SYS_SEND", "reply_on", "tcb_resume", "resume_owned_tcb", "tcb_write_registers"] {
        assert!(!entry.contains(resume), "the root fault is never answered: {resume}");
    }
    assert_eq!(entry.matches("print_record(").count(), 1, "one bounded record");
    assert!(entry.contains("walk_frame_pointers("), "the frame-pointer chain, not a text scan");
    assert!(entry.contains("halt(args.fault_endpoint)"));
}

#[test]
fn only_the_roots_own_fault_is_reported() {
    let entry = after(SUPERVISOR, "extern \"C\" fn root_fault_entry(");
    assert!(entry.contains("reply_binding::query(ROOT_TCB, args.fault_reply)"));
    let install = after(SUPERVISOR, "pub(crate) unsafe fn install(");
    let started = install.find("self.thread.start(").expect("started");
    let handler = install.find("tcb_set_space_r(ROOT_TCB, fault_endpoint, 0, 0)").expect("handler");
    assert!(started < handler, "the root names the endpoint only once its receiver waits");
}

#[test]
fn boot_installs_it_once_the_heap_and_stack_bounds_exist() {
    let boot = after(MAIN, "unsafe extern \"C\" fn _start(");
    let heap = boot.find("map_own_heap();").expect("heap");
    let stack = boot.find("allocator::publish_root_stack(").expect("stack");
    let install = boot.find("install_root_fault_supervisor(bi.ipc_buffer as u64").expect("install");
    let providers = boot.find("ps_bootstrap::initialize(").expect("providers");
    assert!(heap < install && stack < install && install < providers);
    let bss = after(LINK, ".bss : {");
    let end = bss.find("__executive_image_end = .;").expect("image end");
    assert!(end > bss.find("*(COMMON)").unwrap() && end < bss.find('}').unwrap());
}
