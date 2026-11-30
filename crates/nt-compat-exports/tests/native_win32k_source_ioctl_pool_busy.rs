//! Source IOCTL admission owns the physical Reply before reading provider pool
//! memory. A suspended win32k lane may itself be needed to service that pool.

use syn::{visit::{self, Visit}, Expr, ImplItem, Item};

const COMPONENT: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_source_irp_call.rs");
const ROOT: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs");
const SERVICE: &str = include_str!(
    "../../../components/ntos-executive/src/service_sec_image.rs");
const BRIDGE: &str = include_str!(
    "../../../components/ntos-executive/src/driver_launch.rs");
const PUMP: &str = include_str!(
    "../../../components/ntos-executive/src/spawn_hosts.rs");
const TIMER: &str = include_str!(
    "../../../components/ntos-executive/src/timer_deadline.rs");
const FLOW: &str = include_str!(
    "../../../components/ntos-executive/src/executor/flow.rs");

fn function(source: &str, name: &str) -> syn::ItemFn {
    syn::parse_file(source).expect("native source parses").items.into_iter()
        .find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing native function {name}"))
}

fn method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
    syn::parse_file(source).expect("native source parses").items.into_iter()
        .filter_map(|item| match item {
            Item::Impl(item) if matches!(item.self_ty.as_ref(), syn::Type::Path(path)
                if path.path.segments.last().is_some_and(|part| part.ident == owner)) => Some(item),
            _ => None,
        })
        .flat_map(|item| item.items)
        .find_map(|item| match item {
            ImplItem::Fn(method) if method.sig.ident == name => Some(method),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing {owner}::{name}"))
}

#[derive(Default)]
struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = call.func.as_ref() {
            if let Some(part) = path.path.segments.last() {
                self.0.push(part.ident.to_string());
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.0.push(call.method.to_string());
        visit::visit_expr_method_call(self, call);
    }
}

#[derive(Default)]
struct Names(Vec<String>);

impl<'ast> Visit<'ast> for Names {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        if let Some(part) = path.segments.last() {
            self.0.push(part.ident.to_string());
        }
        visit::visit_path(self, path);
    }

    fn visit_expr_field(&mut self, field: &'ast syn::ExprField) {
        if let syn::Member::Named(name) = &field.member {
            self.0.push(name.to_string());
        }
        visit::visit_expr_field(self, field);
    }
}

#[derive(Default)]
struct Locals(Vec<syn::Local>);

impl<'ast> Visit<'ast> for Locals {
    fn visit_local(&mut self, local: &'ast syn::Local) {
        self.0.push(local.clone());
        visit::visit_local(self, local);
    }
}

#[derive(Default)]
struct CaptureCalls(Vec<syn::ExprCall>);

impl<'ast> Visit<'ast> for CaptureCalls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if matches!(call.func.as_ref(), Expr::Path(path)
            if path.path.segments.last().is_some_and(|part|
                part.ident == "try_capture_root_provider_pool_packet_by_generation")) {
            self.0.push(call.clone());
        }
        visit::visit_expr_call(self, call);
    }
}

#[derive(Default)]
struct CaptureMatches(Vec<syn::ExprMatch>);

impl<'ast> Visit<'ast> for CaptureMatches {
    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        let mut calls = Calls::default();
        calls.visit_expr(&expression.expr);
        if calls.0.iter().any(|name|
            name == "try_capture_root_provider_pool_packet_by_generation") {
            self.0.push(expression.clone());
        }
        visit::visit_expr_match(self, expression);
    }
}

fn named_input(function: &syn::ItemFn, name: &str) -> bool {
    function.sig.inputs.iter().any(|input| matches!(input, syn::FnArg::Typed(arg)
        if matches!(arg.pat.as_ref(), syn::Pat::Ident(ident) if ident.ident == name)))
}

fn uses_generation(call: &syn::ExprCall, generation: &str) -> bool {
    let mut names = Names::default();
    if let Some(argument) = call.args.last() { names.visit_expr(argument); }
    names.0.iter().any(|name| name == generation)
}

#[test]
fn origin_sends_exact_pinned_request_generation_in_fifth_word() {
    let origin = function(COMPONENT, "iof_call_driver");
    let mut calls = Calls::default();
    calls.visit_item_fn(&origin);
    assert!(calls.0.iter().any(|name| name == "pin_system_buffer"),
        "request packet must be pinned before the source IOCTL Call");
    assert!(calls.0.iter().any(|name| name == "take_request_packet"),
        "the same packet pin must be retained until the Call returns");

    let mut locals = Locals::default();
    locals.visit_item_fn(&origin);
    let generation = locals.0.iter().find_map(|local| {
        if matches!(&local.pat, syn::Pat::Ident(ident) if ident.ident == "packet_generation") {
            local.init.as_ref().map(|init| init.expr.as_ref())
        } else { None }
    }).expect("generation extracted from request packet pin");
    let mut names = Names::default();
    names.visit_expr(generation);
    let mut derivation = Calls::default();
    derivation.visit_expr(generation);
    assert!(names.0.iter().any(|name| name == "packet_pin")
        && names.0.iter().any(|name| name == "allocation_generation")
        && derivation.0.iter().any(|name| name == "native_identity"),
        "word five must use the already pinned packet's native allocation generation");

    struct RawCalls(Vec<syn::ExprCall>);
    impl<'ast> Visit<'ast> for RawCalls {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if matches!(call.func.as_ref(), Expr::Path(path)
                if path.path.segments.last().is_some_and(|part| part.ident == "call_on5_raw")) {
                self.0.push(call.clone());
            }
            visit::visit_expr_call(self, call);
        }
    }
    let mut raw = RawCalls(Vec::new());
    raw.visit_item_fn(&origin);
    assert_eq!(raw.0.len(), 1, "one source IOCTL five-word request Call");
    assert_eq!(raw.0[0].args.len(), 6, "label plus five message words");
    assert!(matches!(raw.0[0].args.last(), Some(Expr::Path(path))
        if path.path.is_ident("packet_generation")));
}

#[test]
fn physical_ingress_owns_reply_before_any_provider_pool_read() {
    let ingress = function(SERVICE, "service_win32k_source_ioctl_request");
    let bridge = function(BRIDGE, "service_win32k_source_ioctl");
    let submit = function(ROOT, "submit");
    for function in [&ingress, &bridge, &submit] {
        assert!(named_input(function, "packet_generation"),
            "the exact request generation must cross ingress and root admission");
    }
    assert!(named_input(&bridge, "source") && named_input(&submit, "source"),
        "the physical provider source must cross the service bridge");
    let mut ingress_calls = Calls::default();
    ingress_calls.visit_item_fn(&ingress);
    assert!(ingress_calls.0.iter().any(|name| name == "physical_win32k_provider"),
        "packet bytes and badge alone do not authenticate the provider");
    let branch = PUMP.split("} else if label == crate::win32k_subsystem::W32_SOURCE_IOCTL_LABEL")
        .nth(1).expect("source IOCTL pump branch")
        .split("} else if label == crate::win32k_subsystem::W32_SOURCE_PNP_LABEL")
        .next().unwrap();
    assert!(branch.contains("msg.m4") && branch.contains("service_wait_yields"),
        "fifth word and original physical Reply reach deferred root work");

    let owner = syn::parse_file(ROOT).expect("root source IOCTL parses").items.into_iter()
        .find_map(|item| match item {
            Item::Struct(row) if row.ident == "CaptureWork" => Some(row),
            _ => None,
        }).expect("pre-admission source IOCTL owner");
    let fields: Vec<_> = owner.fields.iter().filter_map(|field| field.ident.as_ref())
        .map(ToString::to_string).collect();
    for identity in ["route", "dispatch", "reply", "token", "source", "packet_address",
        "packet_length", "packet_generation", "provider_stack_pointer"] {
        assert!(fields.iter().any(|field| field == identity),
            "capture owner must retain exact {identity}");
    }
    let mut submit_calls = Calls::default();
    submit_calls.visit_item_fn(&submit);
    let publish = submit_calls.0.iter().position(|name| name == "push")
        .expect("publish capture owner");
    let park = submit_calls.0.iter().position(|name| name == "park_retained_service")
        .expect("park original physical Reply");
    assert!(publish < park, "owner publication must precede Reply parking");
    for forbidden in ["capture_provider_pool_packet", "capture_source", "capture_event",
        "try_capture_root_provider_pool_packet_by_generation"] {
        assert!(!submit_calls.0.iter().any(|name| name == forbidden),
            "{forbidden} must run only after owner publication");
    }
}

#[test]
fn busy_request_capture_cannot_enter_target_event_irp_or_reply_effect() {
    let advance = method(ROOT, "CaptureWork", "advance");
    let mut captures = CaptureMatches::default();
    captures.visit_impl_item_fn(&advance);
    assert!(!captures.0.is_empty(), "one-attempt typed request capture is required");
    for capture in &captures.0 {
        let busy = capture.arms.iter().find(|arm| {
            let mut names = Names::default();
            names.visit_pat(&arm.pat);
            names.0.iter().any(|name| name == "BusyNoEffect")
        }).expect("typed BusyNoEffect branch");
        let mut calls = Calls::default();
        calls.visit_expr(&busy.body);
        for forbidden in ["capture", "capture_event", "capture_source", "register",
            "prepare_external", "dispatch_prepared", "wake_service", "publish_reply"] {
            assert!(!calls.0.iter().any(|name| name == forbidden),
                "Busy cannot enter {forbidden}");
        }
    }
    let mut all = Calls::default();
    all.visit_impl_item_fn(&advance);
    assert!(!all.0.iter().any(|name| name == "capture_provider_pool_packet"),
        "retained capture cannot fall back to blocking pool access");
    assert!(!all.0.iter().any(|name| name == "next_source_reply_token"
        || name == "park_retained_service"),
        "admission must transfer the original Reply and token, not create a second owner");
}

#[test]
fn source_irp_and_optional_buffers_use_their_exact_generations() {
    for (helper, generation) in [
        ("capture_source_header", "native_allocation_generation"),
        ("capture_source_full", "native_allocation_generation"),
        ("capture_system_buffer", "system_buffer_generation"),
        ("capture_mdl", "mdl_generation"),
    ] {
        let source = function(ROOT, helper);
        let mut calls = Calls::default();
        calls.visit_item_fn(&source);
        assert!(!calls.0.iter().any(|name| name == "capture_provider_pool_packet"),
            "{helper} cannot use a blocking root pool capture");
        let mut captures = CaptureCalls::default();
        captures.visit_item_fn(&source);
        assert!(captures.0.iter().any(|call| uses_generation(call, generation)),
            "{helper} must authenticate its own allocation generation");
    }

    let advance = method(ROOT, "CaptureWork", "advance");
    let mut request_captures = CaptureCalls::default();
    request_captures.visit_impl_item_fn(&advance);
    assert!(request_captures.0.iter().any(|call| uses_generation(call, "packet_generation")),
        "the pre-admission request capture requires the pinned fifth word");
}

#[test]
fn handlerless_terminal_capture_remains_due_and_can_settle_the_exact_reply() {
    // Handler absence only blocks admission, which may touch handler-owned objects.
    // A failed pre-admission capture, an entered Reply, and a sealed cancellation
    // must still make progress without that handler.
    let advance = method(ROOT, "CaptureWork", "advance");
    let mut calls = Calls::default();
    calls.visit_impl_item_fn(&advance);
    let position = |name: &str| calls.0.iter().position(|call| call == name)
        .unwrap_or_else(|| panic!("missing {name} in capture redrive"));
    assert!(position("reconcile_retained_service_reply")
        < position("retained_service_cancelled")
        && position("retained_service_cancelled") < position("source_current")
        && position("source_current") < position("wake_service"),
        "ACK and cancellation settle before physical-source checks; ReadyReply wakes afterward");

    #[derive(Default)]
    struct PhaseMatches(Vec<syn::ExprMatch>);
    impl<'ast> Visit<'ast> for PhaseMatches {
        fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
            let mut names = Names::default();
            names.visit_expr(&expression.expr);
            if names.0.iter().any(|name| name == "phase") {
                self.0.push(expression.clone());
            }
            visit::visit_expr_match(self, expression);
        }
    }
    let mut matches = PhaseMatches::default();
    matches.visit_impl_item_fn(&advance);
    let phases = matches.0.iter().find(|expression| expression.arms.iter().any(|arm| {
        let mut names = Names::default();
        names.visit_pat(&arm.pat);
        names.0.iter().any(|name| name == "Admit")
    })).expect("capture phase dispatch");
    for (phase, required) in [("Admit", "is_null"), ("ReadyReply", "wake_service")] {
        let arm = phases.arms.iter().find(|arm| {
            let mut names = Names::default();
            names.visit_pat(&arm.pat);
            names.0.iter().any(|name| name == phase)
        }).expect("required capture phase");
        let mut arm_calls = Calls::default();
        arm_calls.visit_expr(&arm.body);
        assert!(arm_calls.0.iter().any(|name| name == required),
            "{phase} must retain its {required} action");
    }
    for arm in &phases.arms {
        let mut names = Names::default();
        names.visit_pat(&arm.pat);
        if names.0.iter().any(|name| name == "Admit") { continue; }
        let mut arm_calls = Calls::default();
        arm_calls.visit_expr(&arm.body);
        assert!(!arm_calls.0.iter().any(|name| name == "is_null"),
            "only Admit may require a live ExecNtHandler");
    }

    assert!(TIMER.contains("driver_launch::source_ioctl_capture_next_deadline()")
        && FLOW.contains("driver_launch::source_ioctl_capture_outstanding()"),
        "a parked Reply must keep a retry deadline and prevent false quiescence");
}

#[test]
fn nested_capture_admit_needs_a_handler_from_the_actual_redrive_context() {
    // The physical timer can consult the published handler, but a nested
    // redrive receives its own handler pointer, which may still be null.
    // All three selectors must share the same eligibility rule.
    #[derive(Default)]
    struct NamedCalls(Vec<syn::ExprCall>);
    impl<'ast> Visit<'ast> for NamedCalls {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if matches!(call.func.as_ref(), Expr::Path(path)
                if path.path.segments.last().is_some_and(|part|
                    part.ident == "capture_next_deadline_for" || part.ident == "capture_ready")) {
                self.0.push(call.clone());
            }
            visit::visit_expr_call(self, call);
        }
    }
    let eligible = method(ROOT, "CaptureWork", "eligible_with_handler");
    assert!(eligible.sig.inputs.iter().any(|input| matches!(input, syn::FnArg::Typed(arg)
        if matches!(arg.pat.as_ref(), syn::Pat::Ident(ident)
            if ident.ident == "handler_available"))),
        "one eligibility rule must take the actual handler availability");
    let mut eligible_names = Names::default();
    eligible_names.visit_impl_item_fn(&eligible);
    let mut eligible_calls = Calls::default();
    eligible_calls.visit_impl_item_fn(&eligible);
    assert!(eligible_names.0.iter().any(|name| name == "uncertain")
        && eligible_names.0.iter().any(|name| name == "handler_available")
        && eligible_calls.0.iter().any(|name| name == "retained_service_cancelled"),
        "uncertain rows stay quarantined; a sealed cancellation can bypass handler absence");
    struct AdmitMacro(bool);
    impl<'ast> Visit<'ast> for AdmitMacro {
        fn visit_expr_macro(&mut self, expression: &'ast syn::ExprMacro) {
            if expression.mac.path.is_ident("matches")
                && expression.mac.tokens.to_string().contains("Admit") {
                self.0 = true;
            }
            visit::visit_expr_macro(self, expression);
        }
    }
    let mut admit = AdmitMacro(false);
    admit.visit_impl_item_fn(&eligible);
    assert!(admit.0, "only Admit is gated by the live handler");

    let deadline_for = function(ROOT, "capture_next_deadline_for");
    let mut deadline_calls = Calls::default();
    deadline_calls.visit_item_fn(&deadline_for);
    assert!(deadline_calls.0.iter().any(|name| name == "eligible_with_handler"),
        "the timer and redrive must select from one eligibility rule");

    let timer = function(ROOT, "capture_next_deadline");
    let mut timer_calls = NamedCalls::default();
    timer_calls.visit_item_fn(&timer);
    assert!(timer_calls.0.iter().any(|call| {
        if call.args.len() != 1 { return false; }
        let mut calls = Calls::default();
        calls.visit_expr(&call.args[0]);
        calls.0.iter().any(|name| name == "section_create_handler_available")
    }), "the timer uses globally published handler availability");

    let ready = function(ROOT, "capture_ready");
    assert!(named_input(&ready, "handler_available"));
    let mut ready_calls = NamedCalls::default();
    ready_calls.visit_item_fn(&ready);
    assert!(ready_calls.0.iter().any(|call| {
        call.args.len() == 1 && matches!(&call.args[0], Expr::Path(path)
            if path.path.is_ident("handler_available"))
    }), "due checks must use the caller's handler availability");

    let redrive = function(ROOT, "redrive_capture");
    let mut redrive_calls = Calls::default();
    redrive_calls.visit_item_fn(&redrive);
    assert!(redrive_calls.0.iter().any(|name| name == "is_null")
        && redrive_calls.0.iter().any(|name| name == "capture_ready")
        && redrive_calls.0.iter().any(|name| name == "eligible_with_handler"),
        "redrive readiness and selection must use its passed handler");

    let nested = function(ROOT, "nested_work_ready");
    let mut nested_calls = NamedCalls::default();
    nested_calls.visit_item_fn(&nested);
    assert!(nested_calls.0.iter().any(|call| {
        call.args.len() == 1 && matches!(&call.args[0], Expr::Lit(lit)
            if matches!(&lit.lit, syn::Lit::Bool(value) if !value.value()))
    }), "nested readiness has no handler pointer and cannot advertise Admit");
}
