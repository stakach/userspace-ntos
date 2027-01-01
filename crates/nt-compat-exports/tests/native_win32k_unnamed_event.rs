//! `ZwCreateEvent` of win32k with OBJECT_ATTRIBUTES that hold no name. win32k creates the wake
//! event of the desktop compositor like this (#1527), and the channel events of DirectComposition
//! with OBJ_KERNEL_HANDLE.

const WIN32K: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const CAPTURE: &str =
    include_str!("../../../components/ntos-executive/src/win32k_subsystem/named_event.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const EXEC: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");

fn section<'a>(source: &'a str, from: &str, to: &str) -> &'a str {
    source.split(from).nth(1).unwrap_or_else(|| panic!("{from} exists")).split(to).next().unwrap()
}

#[test]
fn attributes_without_a_name_create_an_unnamed_event() {
    let create = section(WIN32K, "fn s_zw_create_event(", "fn s_zw_close(");
    let unnamed = create.find("named_event::unnamed_attributes(").expect("the name is looked for");
    let named = create.find("named_event::create_named_event(").unwrap();
    assert!(unnamed < named);
    assert!(create.contains("event_type | (u64::from(attributes) << 32)"),
        "the unnamed create carries the handle's attributes");
    assert!(CAPTURE.contains("object_attributes_are_valid(") && CAPTURE.contains("name_presence("));
}

#[test]
fn a_kernel_handle_goes_to_systems_table_and_is_found_there_again() {
    let arm = section(SERVICE, "win32k_subsystem::W32_EVENT_OP_CREATE =>", "W32_EVENT_OP_REFERENCE =>");
    assert!(arm.contains("(arg2 >> 32) as u32"));
    let create = section(EXEC, "fn provider_create_event(", "\n    }\n");
    assert!(create.contains("OBJ_KERNEL_HANDLE") && create.contains("initial_system_identity()"));
    for function in ["fn provider_reference_event(", "fn provider_close_event("] {
        let body = section(EXEC, function, "\n    }\n");
        assert!(body.contains("native_handle_entry(pid, KernelMode, handle)"), "{function}");
    }
}

#[test]
fn a_program_cannot_name_a_kernel_handle_through_win32k() {
    for function in ["fn s_ob_reference_object_by_handle(", "fn s_ob_close_handle("] {
        let body = section(WIN32K, function, "\n}\n");
        let refuse = body.find("names_kernel_table(handle)").expect(function);
        let broker = body.find("win32k_event_broker_call(").unwrap();
        assert!(refuse < broker, "{function}");
    }
}
