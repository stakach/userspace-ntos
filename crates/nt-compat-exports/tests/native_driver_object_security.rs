//! A driver's security calls decide from real descriptors and a retained subject (#1147).

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const SECURITY: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_object_security.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");

#[test]
fn every_descriptor_call_is_bound_to_its_implementation() {
    for (export, implementation) in [
        ("IoGetFileObjectGenericMapping", "file_generic_mapping"),
        ("SeAssignSecurity", "se_assign_security"),
        ("SeAccessCheck", "se_access_check"),
        ("SeAppendPrivileges", "se_append_privileges"),
        ("SeFreePrivileges", "se_free_privileges"),
        ("SeOpenObjectAuditAlarm", "se_open_object_audit_alarm"),
        ("SeQuerySecurityDescriptorInfo", "se_query_security_descriptor_info"),
        ("SeSetSecurityDescriptorInfo", "se_set_security_descriptor_info"),
        ("ObSetSecurityObjectByPointer", "ob_set_security_object_by_pointer"),
        ("ObLogSecurityDescriptor", "ob_log_security_descriptor"),
        ("ObReferenceSecurityDescriptor", "ob_reference_security_descriptor"),
        ("ObDereferenceSecurityDescriptor", "ob_dereference_security_descriptor"),
    ] {
        let binding = &LAUNCH[LAUNCH.find(&format!("\"{export}\",")).expect(export)..];
        let binding = &binding[..binding.find(");").unwrap()];
        assert!(
            binding.contains(&format!("hosted_driver_object_security::{implementation} as")),
            "{export}"
        );
    }
}

#[test]
fn a_kernel_check_never_asks_and_a_user_check_is_decided_by_root() {
    let check = &SECURITY[SECURITY.find("fn se_access_check(").unwrap()..];
    let kernel = check.find("if access_mode == 0 {").unwrap();
    let ask = check.find("ask(").unwrap();
    assert!(kernel < ask);
    let decide = &SECURITY[SECURITY.find("unsafe fn decide(").unwrap()..];
    assert!(decide.contains("lookup_subject_context(provider, subject_context)"));
    assert!(decide.contains("subject.check_access_after("));
}

/// `btrfs.sys` captures the calling thread's context on its stack, which root does not read (#1476).
#[test]
fn the_driver_sends_what_its_subject_context_holds() {
    for call in ["unsafe fn assign(", "fn se_access_check(", "unsafe fn audit_open("] {
        let body = &SECURITY[SECURITY.find(call).unwrap()..];
        assert!(body[..body.find("\n}\n").unwrap()].contains("read_subject("), "{call}");
    }
    let decide = &SECURITY[SECURITY.find("unsafe fn decide(").unwrap()..];
    let named = decide.find("request.subject").unwrap();
    assert!(named < decide.find("projected_subject(provider, ").unwrap());
}

#[test]
fn a_create_passes_the_descriptor_its_caller_named() {
    let capture = &HANDLER[HANDLER.find("unsafe fn capture_file_object_attributes(").unwrap()..];
    let capture = &capture[..capture.find("\n    }\n").unwrap()];
    assert!(capture.contains("oa[32..40]"));
    assert!(LAUNCH.contains("access_state.security_descriptor = nt_kernel_abi::GuestAddr(creator_security)"));
}

#[test]
fn a_reply_is_checked_by_its_message_length() {
    // `call_on4` shifts the length away and returns the label, which is zero in every reply.
    let ask = &SECURITY[SECURITY.find("unsafe fn ask(").unwrap()..];
    let ask = &ask[..ask.find("\n}\n").unwrap()];
    assert!(ask.contains("call_on4_raw((LABEL << 12) | 2,"));
    assert!(ask.contains("words != 4"));
}

#[test]
fn a_driver_changes_only_the_security_of_a_device_it_owns() {
    let service = &SECURITY[SECURITY.find("unsafe fn service(").unwrap()..];
    let service = &service[..service.find("\n}\n").unwrap()];
    let set = &service[service.find("DriverSecurityOperation::SetDevice").unwrap()..];
    let owned = set.find("instance_hosted_device(provider, ").unwrap();
    assert!(owned < set.find("set_device_security(").unwrap());
}
