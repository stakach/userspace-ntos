//! Native wiring for the exact USERCONNECT slot policy. KVM 46816201725
//! captured a nested winlogon text string from the reusable global ARG page.
//! The pure policy test exercises payload/lease identity; these source checks
//! require all native paths to use that policy and retain the slot through copyout.

use syn::visit::Visit;

const ROUTE: &str = include_str!(
    "../../../components/ntos-executive/src/executor/syscall_win32k.rs");
const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const PENDING: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_pending_dispatch.rs");
const COMPLETION: &str = include_str!(
    "../../../components/ntos-executive/src/service_sec_image.rs");
const EXECUTOR: &str = include_str!(
    "../../../components/ntos-executive/src/executor/syscall.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let start_at = source.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let after_start = start_at + start.len();
    let end_at = source[after_start..].find(end)
        .unwrap_or_else(|| panic!("missing {end} after {start}"));
    &source[start_at..after_start + end_at]
}

fn function<'a>(file: &'a syn::File, name: &str) -> &'a syn::ItemFn {
    file.items.iter().find_map(|item| match item {
        syn::Item::Fn(function) if function.sig.ident == name => Some(function),
        _ => None,
    }).unwrap_or_else(|| panic!("native function {name}"))
}

#[derive(Default)]
struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref() {
            self.0.push(path.path.segments.last().unwrap().ident.to_string());
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.0.push(call.method.to_string());
        syn::visit::visit_expr_method_call(self, call);
    }
}

fn calls(file: &syn::File, name: &str) -> Vec<String> {
    let mut found = Calls::default();
    found.visit_block(&function(file, name).block);
    found.0
}

#[test]
fn amd64_process_connect_uses_the_full_0x240_slot_for_stage_and_copyout() {
    // The 0x124 ReactOS sizeof assertion is x86-only. KVM 46822997415
    // observed the installed AMD64 user32 passing Size=0x240.
    assert_eq!(nt_user_callback::USERCONNECT_BYTES, 0x240);
    assert_eq!(nt_user_callback::USERCONNECT_SLOT_BYTES, 0x240);
    let staging = between(ROUTE, "let (mut d_a1, blen) = if has_buf {", "let msg_syscall");
    assert!(staging.contains("size == nt_user_callback::USERCONNECT_BYTES as u64"));
    assert!(staging.contains("capacity: n as u32"));
    assert!(staging.contains("RC_ARG_CAPTURE_SLOT as usize"));
    let direct = between(ROUTE,
        "if has_buf && ok && st == 0 && !sc.redirected_user_callback {",
        "// Use the request's sampling decision");
    assert!(direct.contains("blen as usize == bytes.len()"));
    assert!(direct.contains("complete_ntuser_process_connect_copyout("));
}

#[test]
fn process_connect_reserves_a_private_slot_and_passes_its_stage_to_the_provider() {
    let staging = between(ROUTE, "let (mut d_a1, blen) = if has_buf {", "let msg_syscall");
    assert!(staging.contains("arg_capture.reserve_slot()"),
        "USERCONNECT must reserve its exact 0x240 ARG capture slot before write");
    assert!(staging.contains("rc_arg_slot_base"),
        "provider pointer must derive from the leased capture region");
    assert!(!staging.contains("WIN32K_ARG_VADDR"),
        "global ARG page cannot hold parked USERCONNECT output");
    let dispatch = between(ROUTE, "dispatch_win32k_for_client_with_completion_args(",
        "authenticated_handler_result");
    assert!(dispatch.contains("userconnect_output_stage"),
        "USERCONNECT slot must travel in DispatchContext.output_stage");
}

#[test]
fn direct_completion_uses_the_slot_and_releases_after_copyout() {
    let direct = between(ROUTE, "if has_buf && ok && st == 0 && !sc.redirected_user_callback {",
        "// Use the request's sampling decision");
    assert!(direct.contains("capture_userconnect_output"),
        "direct return must authenticate exact slot and physical handler return");
    assert!(!direct.contains("WIN32K_ARG_VADDR"),
        "direct return cannot copy another dispatch's global ARG bytes");
    let route = syn::parse_file(ROUTE).unwrap();
    let calls = calls(&route, "syscall_win32k_route");
    let copyout = calls.iter().position(|call| call == "complete_ntuser_process_connect_copyout")
        .expect("direct copyout");
    let release = calls.iter().rposition(|call| call == "complete_dispatch")
        .expect("exact ARG slot terminal retirement");
    assert!(copyout < release, "slot cannot retire before caller output settles");
}

#[test]
fn callback_and_provider_wait_completions_read_only_their_retained_stage() {
    let glue = syn::parse_file(GLUE).unwrap();
    let resumed = calls(&glue, "capture_resumed_userconnect_snapshot");
    assert!(resumed.iter().any(|call| call == "capture_userconnect_output"),
        "provider and LPC resumes must authenticate their exact output slot");
    assert!(!resumed.iter().any(|call| call == "capture_arg_snapshot"),
        "provider resume cannot snapshot the global ARG page");
    for name in ["complete_resumed_dispatch", "resume_suspended_lpc_wait_component"] {
        let path = calls(&glue, name);
        let capture = path.iter().position(|call| call == "capture_resumed_userconnect_snapshot")
            .unwrap_or_else(|| panic!("{name} lost resumed USERCONNECT capture"));
        let release = path.iter().rposition(|call| call == "release_dispatch_output_stage")
            .unwrap_or_else(|| panic!("{name} lost output-stage retirement"));
        assert!(capture < release, "{name} released stage before capture");
    }
    let callback = calls(&glue, "complete_controlled_user_callback");
    assert!(callback.iter().any(|call| call == "capture_resumed_userconnect_snapshot"),
        "callback completion must read its exact retained output stage");
    assert!(!callback.iter().any(|call| call == "capture_arg_snapshot"),
        "callback cannot fall back to the global ARG page");
}

#[test]
fn no_precompletion_process_connect_snapshot_comes_from_the_global_page() {
    let pending_start = PENDING.find("pub(super) unsafe fn capture_initial_arg_snapshot(")
        .expect("initial ARG snapshot function");
    let pending = &PENDING[pending_start..];
    assert!(!pending.contains("SSN_NT_USER_INITIALIZE"),
        "precompletion bytes cannot prove USERCONNECT provider output");
    if GLUE.contains("unsafe fn remember_active_dispatch_arg_snapshot(") {
        let early = between(GLUE, "unsafe fn remember_active_dispatch_arg_snapshot(",
            "fn main_gui_callback_teb_alias(");
        assert!(!early.contains("SSN_NT_USER_INITIALIZE"),
            "nonzero shared-page text cannot become a callback-owned USERCONNECT snapshot");
    }
    let completion = syn::parse_file(COMPLETION).unwrap();
    let calls = calls(&completion, "process_completed_user_callback_outer_dispatch");
    assert!(calls.iter().any(|call| call == "complete_ntuser_process_connect_copyout"),
        "outer completion must settle USERCONNECT before reporting its effect");
    let retained = between(EXECUTOR,
        "let effect = process_completed_user_callback_outer_dispatch(",
        "outer_dispatch_completed = true;");
    let decide = retained.find("decide_completed_callback(").expect("effect classification");
    let quarantine = retained.find("CompletedCallbackAction::Quarantine")
        .expect("uncertain output quarantine");
    let release = retained.find("win32k_arg_capture::complete_dispatch(")
        .expect("ARG slot terminal retirement");
    assert!(decide < quarantine && quarantine < release,
        "callback slot must survive output settlement and uncertain-effect classification");
}

#[test]
fn preentry_slot_exhaustion_is_a_real_process_connect_ntstatus_failure() {
    let refusal = between(ROUTE, "} else if let Some(error) = arg_capture.error() {",
        "} else if message_output_stage_failed {");
    assert!(refusal.contains("has_buf") && refusal.contains("STATUS_INSUFFICIENT_RESOURCES"),
        "NtUserProcessConnect is NTSTATUS: slot exhaustion must not return success (0)");
}
