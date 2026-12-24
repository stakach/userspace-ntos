//! #988: NtAllocateVirtualMemoryEx adds its parameters to the one private allocation path.

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/exec_allocate_virtual_memory_ex.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn position(needle: &str) -> usize {
    SERVICE.find(needle).unwrap_or_else(|| panic!("missing {needle}"))
}

#[test]
fn the_service_is_routed() {
    assert!(HANDLER.contains("self.nt_allocate_virtual_memory_ex(args)"));
    assert!(MAIN.contains("(NativeService::NtAllocateVirtualMemoryEx, 0x409)"));
}

/// Wine judges the parameters, then the range, and only then opens the process.
#[test]
fn parameters_then_range_then_process() {
    let parameters = position("self.capture_extended_parameters(args[5]");
    let range = position("self.capture_vm_range(");
    let fixed = position("allows_fixed_base()");
    let allocate = position("self.allocate_captured_range(");
    assert!(parameters < range && range < fixed && fixed < allocate);
}
