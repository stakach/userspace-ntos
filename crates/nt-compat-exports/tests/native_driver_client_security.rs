//! A pipe server that impersonates its client runs with the client's token. The token logic is
//! tested in `nt-security`; this keeps the native half wired to it.

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const CLIENT: &str =
    include_str!("../../../components/ntos-executive/src/hosted_driver_client_security.rs");

fn function(signature: &str) -> &'static str {
    let body = &CLIENT[CLIENT.find(signature).expect(signature)..];
    &body[..body.find("\n}\n").unwrap()]
}

#[test]
fn every_client_call_is_bound_to_its_implementation() {
    for (export, implementation) in [
        ("SeTokenType", "se_token_type"),
        ("SeCreateClientSecurity", "se_create_client_security"),
        ("SeImpersonateClientEx", "se_impersonate_client_ex"),
    ] {
        let binding = &LAUNCH[LAUNCH.find(&format!("\"{export}\",")).expect(export)..];
        let binding = &binding[..binding.find(");").unwrap()];
        assert!(
            binding.contains(&format!("hosted_driver_client_security::{implementation} as")),
            "{export}"
        );
    }
}

#[test]
fn a_context_takes_the_token_of_the_thread_that_sent_the_request() {
    let create = function("fn create(");
    let thread = create.find("pm.thread_kernel_object(thread.thread_id()) != Some(client_thread)");
    assert!(thread.unwrap() < create.find("ClientSecurityContext::create(").unwrap());
    // The projection keeps its own reference, so the created one is always given back.
    assert!(create.contains("context.release(tokens)"));
}

#[test]
fn impersonation_installs_a_retained_token_on_the_calling_thread() {
    let impersonate = function("fn impersonate(");
    let retain = impersonate.find("tokens.retain(token)").unwrap();
    assert!(retain < impersonate.find("install_client_impersonation(").unwrap());
    assert!(impersonate.contains("caller.original_thread().thread_id()"));
}

#[test]
fn dereferencing_a_token_releases_its_projection() {
    let dereference = &LAUNCH[LAUNCH.find("fn s_obf_dereference_object(").unwrap()..];
    let token = dereference.find("hosted_driver_client_security::dereference_if_token(object)");
    assert!(token.unwrap() < dereference.find("release_if_owned(object)").unwrap());
}

#[test]
fn a_reply_is_checked_by_its_message_length() {
    // `call_on4` shifts the length away and returns the label, which is zero in every reply.
    assert!(function("fn ask(").contains("call_on4_raw((LABEL << 12) | 4,"));
}

/// A file system checks a privilege of the subject in a CREATE's access state. Unless the driver
/// locked the context before, it names no token there, and its address finds the CREATE.
#[test]
fn a_privilege_of_the_subject_of_a_create_is_asked_by_its_context() {
    let check = function("fn se_privilege_check(");
    let own = check.split_once("if token == 0 {").expect("a named token counts").1;
    assert!(own.trim_start().starts_with("ask(SUBJECT_PRIVILEGE, address, luid)"));
    assert!(own.contains("ask(TOKEN_PRIVILEGE, token, luid)"));
    // A client that lends nothing refuses the kernel's own check as well.
    assert!(check.find("return 0;").unwrap() < check.find("mode == 0").unwrap());

    let held = function("fn subject_holds_privilege(");
    assert!(held.contains("hosted_source_create_security::lookup_subject_context("));
    assert!(held.contains("hosted_source_create_security::resolve("));
    assert!(held.contains("subject.effective_token()"));
}
