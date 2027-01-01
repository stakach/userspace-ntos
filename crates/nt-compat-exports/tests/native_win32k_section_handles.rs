//! The composition engine makes a window's surface with `ZwCreateSection`, takes the object with
//! `ObReferenceObjectByHandle(MmSectionObjectType)`, and hands dwm.exe its own handle with
//! `ObOpenObjectByPointer` (#1527).

const WIN32K: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const OBJECTS: &str =
    include_str!("../../../components/ntos-executive/src/provider_mm_section_objects.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let source = &source[source.find(start).unwrap_or_else(|| panic!("{start}"))..];
    &source[..source.find(end).unwrap_or_else(|| panic!("{end}"))]
}

#[test]
fn a_section_handle_names_its_object() {
    let export = between(WIN32K, "fn s_ob_reference_object_by_handle(", "\n}\n");
    assert!(export.contains("obj_type == nt_object_manager::object_type::section_object_type_addr()"));
    assert!(export.contains("mm_section::reference_handle(handle, access as u32, mode)"));
    let root = between(OBJECTS, "pub(crate) unsafe fn reference_handle(", "\n}\n");
    let typed = root.find("lookup_native_section_handle(caller, handle)?").unwrap();
    let access = root.find("STATUS_ACCESS_DENIED").unwrap();
    let existing = root.find("reference(handler, address, physical)").unwrap();
    let new = root.find("prepare_reference(").unwrap();
    assert!(typed < access && access < existing, "a refused handle takes no reference");
    assert!(existing < new, "one section has one object");
    assert!(root.contains("names_kernel_table(handle)"), "a program can't name a kernel handle");
}

#[test]
fn a_section_object_opens_a_handle_of_the_caller() {
    let export = between(WIN32K, "fn s_ob_open_object_by_pointer(", "\n}\n");
    assert!(export.contains("mm_section::open_handle("));
    let root = between(OBJECTS, "pub(crate) unsafe fn open_handle(", "\n}\n");
    assert!(root.contains(".creator_access(desired_access)"));
    assert!(root.contains("open_section_reference_handle("));
}

#[test]
fn both_operations_need_the_live_executive() {
    let service = between(SERVICE, "unsafe fn service_win32k_section_create_request(",
        "pub(crate) unsafe fn service_win32k_section_map_request(");
    let bootstrap = between(service, "if bootstrap_section_table().is_err()", "{");
    for op in ["OP_MAP_CLIENT", "OP_REFERENCE_HANDLE", "OP_OPEN_HANDLE"] {
        assert!(bootstrap.contains(op), "{op}");
    }
}
