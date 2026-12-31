//! A returning image entry ends its thread: the first thread enters through `RtlUserThreadStart`.

const SPAWN: &str = include_str!("../../../components/ntos-executive/src/img_spawn.rs");
const START: &str = include_str!("../../../components/ntos-executive/src/process_start.rs");

#[test]
fn every_entry_point_is_resolved_before_native_resources_are_allocated() {
    let function = SPAWN.split("pub(crate) unsafe fn spawn_sec_image(").nth(1).unwrap();
    let preflight = function.split("trace_spawn_phase(pi, b\"begin\")").next().unwrap();
    assert!(preflight.contains("process_start::prepare(ntdll, layout.entry(), stack_top, environment)?"));
    assert!(!preflight.contains("alloc_slot()"));
}

#[test]
fn the_first_context_enters_the_image_through_the_thread_start_routine() {
    let context = START.split("Amd64ThreadContext {").nth(1).unwrap().split('}').next().unwrap();
    assert!(context.contains("rip: entry(\"RtlUserThreadStart\")?"));
    assert!(context.contains("rcx: image_entry"));
    assert!(context.contains("rdx: environment.peb"));
}
