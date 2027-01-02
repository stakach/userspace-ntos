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

/// A placeholder is replaced in the same prepared map the rest of the allocation commits.
#[test]
fn placeholders_use_the_prepared_region_map() {
    assert!(SERVICE.contains("PlaceholderUse::split(allocation_type, protection)"));
    let start = HANDLER.find("unsafe fn allocate_private_virtual_memory(").unwrap();
    let body = &HANDLER[start..];
    let body = &body[..body.find("\n    }\n").unwrap()];
    let at = |needle: &str| body.find(needle).unwrap_or_else(|| panic!("missing {needle}"));
    let snapshot = at("let after = &mut before.clone();");
    let replace = at("after.replace_placeholder(");
    let mark = at("after.mark_placeholder(");
    let commit = at("prepare_process_commit_charge(");
    assert!(snapshot < replace && replace < commit && mark < commit);
}

/// #28: both section view services share one path, and a view replaces its placeholder in the same
/// prepared map the mapping commits.
#[test]
fn views_replace_placeholders_in_the_prepared_region_map() {
    let views = include_str!("../../../components/ntos-executive/src/exec_section_views.rs");
    assert_eq!(views.matches("self.map_view_of_section(\n").count(), 2);
    assert_eq!(views.matches("self.unmap_view_of_section(").count(), 2);
    let admit = views.find("request.space.admit(base_in, view_size_in, section_offset)").unwrap();
    assert!(admit < views.find("self.map_generic_section_view_internal(").unwrap());

    let start = HANDLER.find("unsafe fn map_generic_section_view_internal(").unwrap();
    let body = &HANDLER[start..];
    let body = &body[..body.find("\n    }\n").unwrap()];
    let snapshot = body.find("let after = &mut before.clone();").unwrap();
    let replace = body.find("after.replace_placeholder(").unwrap();
    let commit = body.find("*vm_map = after.clone();").unwrap();
    assert!(snapshot < replace && replace < commit);
}
