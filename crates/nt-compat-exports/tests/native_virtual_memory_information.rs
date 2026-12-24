//! #988: NtSetInformationVirtualMemory checks everything before it accepts a prefetch.

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/exec_virtual_memory_information.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");

#[test]
fn the_service_is_routed() {
    assert!(HANDLER.contains("self.nt_set_information_virtual_memory(args)"));
    assert!(MAIN.contains("(NativeService::NtSetInformationVirtualMemory, 0x30a)"));
}

#[test]
fn arguments_then_process_then_every_range() {
    let position = |needle: &str| {
        SERVICE.find(needle).unwrap_or_else(|| panic!("missing {needle}"))
    };
    let arguments = position("check_request(");
    let process = position("resolve_process_for_access(args[0], PROCESS_VM_OPERATION)");
    let ranges = position("MemoryRange::parse(");
    assert!(arguments < process && process < ranges);
}
