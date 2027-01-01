//! #753: a named LPC port is a named object. ReactOS `LpcpCreatePort` inserts it with
//! `ObInsertObject` (`lpc/create.c:178`), so it gets a descriptor and its name must be free, and
//! `NtSecureConnectPort` references it by name for `PORT_CONNECT` (`lpc/connect.c:245-252`).
//!
//! The access decision is tested in `nt-security` (`port.rs`, `named_object_security_tests.rs`)
//! and the broker's name policy in `nt-port-core`.

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const PORTS: &str = include_str!("../../../components/ntos-executive/src/exec_named_lpc_ports.rs");
const VIEWS: &str = include_str!("../../../components/ntos-executive/src/lpc_connection_views.rs");
const BROKER: &str = include_str!("../../nt-lpc-server/src/lib.rs");

fn squash(source: &str) -> String {
    source.split_whitespace().collect()
}

fn section(source: &str, start: &str, end: &str) -> String {
    let tail = source
        .split_once(start)
        .unwrap_or_else(|| panic!("missing `{start}`"))
        .1;
    squash(tail.split_once(end).unwrap().0)
}

fn position(haystack: &str, needle: &str) -> usize {
    haystack
        .find(&squash(needle))
        .unwrap_or_else(|| panic!("missing `{needle}`"))
}

#[test]
fn a_create_is_admitted_and_assigned_before_the_broker_makes_the_port() {
    let service = section(HANDLER, "NativeService::NtCreatePort => unsafe {", "\n            NativeService::");
    let attributes = position(&service, "attributes & named_lpc_ports::PORT_INVALID_ATTRIBUTES != 0");
    let admit = position(&service, "self.admit_named_lpc_port(");
    let create = position(&service, "client.create_port_with_owner(");
    let publish = position(&service, "self.publish_named_lpc_port(");
    assert!(attributes < admit && admit < create && create < publish);

    let admission = section(PORTS, "fn admit_named_lpc_port", "\n    }\n");
    let name = position(&admission, "self.admit_named_object_create(");
    let assign = position(&admission, "assign_named_object_security(");
    assert!(name < assign);
}

#[test]
fn an_unpublished_port_is_closed_again() {
    let publish = section(PORTS, "fn publish_named_lpc_port", "\n    }\n");
    position(&publish, "client.close_port(handle)");
}

#[test]
fn both_connect_services_check_the_port_before_any_output_or_connection() {
    for (start, effect) in [
        ("NativeService::NtConnectPort => unsafe {", "self.validate_secure_lpc_connect("),
        ("NativeService::NtSecureConnectPort => unsafe {", "self.secure_lpc_client_connect("),
    ] {
        let service = section(HANDLER, start, "\n            NativeService::");
        let check = position(&service, "self.authorize_lpc_port_connect(&name16, ctx.previous_mode)");
        assert!(check < position(&service, effect), "{start}");
        assert!(!service.contains("lpc_port_handle_for_name16("), "{start}");
    }
    let connect = section(HANDLER, "unsafe fn secure_lpc_client_connect(", "\n    }\n");
    assert!(!connect.contains("lpc_port_handle_for_name16("));

    let check = section(PORTS, "fn authorize_lpc_port_connect(", "\n    }\n");
    let walk = position(&check, "self.admit_named_object_open(");
    let access = position(&check, "authorize_port_connect(");
    assert!(walk < access);
    position(&check, "DeniedObject::Port");
}

#[test]
fn a_closed_port_gives_its_name_back() {
    let close = section(HANDLER, "fn close_lpc_handle_for_current_process(", "\n    }\n");
    let closed = position(&close, ".close_port(handle)");
    assert!(closed < position(&close, "self.retire_closed_lpc_port_names()"));
    let rundown = section(VIEWS, "unsafe fn retire_lpc_process_handles(", "\n    }\n");
    let closed = position(&rundown, ".close_process_ports(");
    assert!(closed < position(&rundown, "self.retire_closed_lpc_port_names()"));

    // Only the broker's own answer that the handle is gone retires a name.
    let retire = section(PORTS, "fn retire_closed_lpc_port_names(", "\n    }\n");
    position(&retire, "NtStatus::INVALID_HANDLE");
    position(&retire, "self.drop_named_object_security(");
}

#[test]
fn the_broker_refuses_a_name_in_use() {
    let create = section(BROKER, "fn op_create_port(", "\n    }\n");
    position(&create, "create_port_with_owner_and_limits_checked(");
}

#[test]
fn the_kernel_command_port_is_assigned_the_system_descriptor() {
    let srm = section(HANDLER, "fn provision_kernel_srm_objects(", "\n    }\n");
    position(&srm, "self.provision_kernel_lpc_port(");
    let port = section(PORTS, "fn provision_kernel_lpc_port(", "\n    }\n");
    position(&port, "self.admit_kernel_object_name(");
}

/// #1514: the broker used to look the caller's own string up again, which a symbolic link or
/// another spelling made a different port, or none.
#[test]
fn the_connection_goes_to_the_port_that_was_checked() {
    let check = section(PORTS, "fn authorize_lpc_port_connect(", "\n    }\n");
    let access = position(&check, "authorize_port_connect(");
    let name = position(&check, "self.object_namespace_path_exact(index,");
    assert!(access < name);
    for (start, effect) in [
        ("NativeService::NtConnectPort => unsafe {", "c.connect_port_with_client_security( &port.name,"),
        ("NativeService::NtSecureConnectPort => unsafe {", "self.secure_lpc_client_connect( &port.name, port.listen_handle,"),
    ] {
        let service = section(HANDLER, start, "\n            NativeService::");
        let check = position(&service, "self.authorize_lpc_port_connect(");
        assert!(check < position(&service, effect), "{start}");
    }
}

/// Like any object of a type that isn't case-insensitive, a port is found by its exact name.
#[test]
fn a_port_name_keeps_its_case() {
    const NAMES: &str = include_str!("../../../components/ntos-executive/src/exec_named_objects.rs");
    assert!(!section(NAMES, "fn name_ignores_case(", "\n}\n").contains("LPC_PORT"));
    assert!(!section(PORTS, "fn lpc_port_path(", "\n}\n").contains("lowercase"));
    let create = section(HANDLER, "NativeService::NtCreatePort => unsafe {", "\n            NativeService::");
    position(&create, "self.admit_named_lpc_port( root_dir, &path[..path_len], attributes, creator,");
    let admission = section(PORTS, "fn admit_named_lpc_port", "\n    }\n");
    position(&admission, "OBJ_KIND_LPC_PORT, attributes, root, path)");
}
