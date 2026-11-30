//! Source PnP pre-admission must never hold a suspended win32k lane while root
//! spins on the same provider pool. The request, native IRP, and relation all
//! carry exact allocation generations before a target or Reply effect begins.

use syn::{visit::{self, Visit}, Expr, ImplItem, Item};

const COMPONENT: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_source_pnp_call.rs");
const ROOT: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_source_pnp.rs");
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
struct Paths(Vec<String>);

impl<'ast> Visit<'ast> for Paths {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        if let Some(part) = path.segments.last() {
            self.0.push(part.ident.to_string());
        }
        visit::visit_path(self, path);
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

#[derive(Default)]
struct Locals(Vec<syn::Local>);

impl<'ast> Visit<'ast> for Locals {
    fn visit_local(&mut self, local: &'ast syn::Local) {
        self.0.push(local.clone());
        visit::visit_local(self, local);
    }
}

#[derive(Default)]
struct CaptureMatches(Vec<syn::ExprMatch>);

impl<'ast> Visit<'ast> for CaptureMatches {
    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        let mut calls = Calls::default();
        calls.visit_expr(&expression.expr);
        if calls.0.iter().any(|call|
            call == "try_capture_root_provider_pool_packet_by_generation") {
            self.0.push(expression.clone());
        }
        visit::visit_expr_match(self, expression);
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

fn busy_arm(expression: &syn::ExprMatch) -> &syn::Arm {
    expression.arms.iter().find(|arm| {
        let mut paths = Paths::default();
        paths.visit_pat(&arm.pat);
        paths.0.iter().any(|name| name == "BusyNoEffect")
    }).expect("one typed no-effect Busy capture arm")
}

fn named_input(function: &syn::ItemFn, name: &str) -> bool {
    function.sig.inputs.iter().any(|input| matches!(input, syn::FnArg::Typed(arg)
        if matches!(arg.pat.as_ref(), syn::Pat::Ident(ident) if ident.ident == name)))
}

#[test]
fn source_pnp_origin_sends_the_pinned_request_generation_as_word_five() {
    let call = function(COMPONENT, "iof_call_driver");
    let mut calls = Calls::default();
    calls.visit_item_fn(&call);
    assert!(calls.0.iter().any(|name| name == "pin_system_buffer"),
        "the request must remain pinned through the source PnP Call");
    let mut raw = RawCalls::default();
    raw.visit_item_fn(&call);
    assert_eq!(raw.0.len(), 1, "one source PnP five-word request Call");
    assert_eq!(raw.0[0].args.len(), 6, "label plus five request words");
    assert!(matches!(raw.0[0].args.last(), Some(Expr::Path(path))
        if path.path.is_ident("packet_generation")),
        "word five must be the native generation of the request packet pin");
    let mut source_paths = Paths::default();
    source_paths.visit_item_fn(&call);
    assert!(source_paths.0.iter().any(|name| name == "W32_SOURCE_PNP_LABEL"),
        "this is the live source PnP Call");
    let mut locals = Locals::default();
    locals.visit_item_fn(&call);
    let generation = locals.0.iter().find_map(|local| {
        if matches!(&local.pat, syn::Pat::Ident(ident) if ident.ident == "packet_generation") {
            local.init.as_ref().map(|init| init.expr.as_ref())
        } else { None }
    }).expect("the packet pin yields one generation for the Call");
    let mut pin_identity = Names::default();
    pin_identity.visit_expr(generation);
    let mut identity_calls = Calls::default();
    identity_calls.visit_expr(generation);
    assert!(pin_identity.0.iter().any(|name| name == "packet_pin")
        && pin_identity.0.iter().any(|name| name == "allocation_generation")
        && identity_calls.0.iter().any(|name| name == "native_identity"),
        "the Call generation must come from the already pinned request allocation");
}

#[test]
fn ingress_publishes_physical_reply_owner_before_any_pool_read() {
    let ingress = function(SERVICE, "service_win32k_source_pnp_request");
    assert!(named_input(&ingress, "packet_generation"),
        "source PnP ingress must receive word five");
    let mut ingress_calls = Calls::default();
    ingress_calls.visit_item_fn(&ingress);
    assert!(ingress_calls.0.iter().any(|name| name == "physical_win32k_provider"),
        "root must authenticate the physical provider, not infer it from packet bytes");
    let bridge = function(BRIDGE, "service_win32k_source_pnp");
    assert!(named_input(&bridge, "packet_generation"),
        "the service bridge must preserve the exact allocation generation");
    let branch = PUMP.split("} else if label == crate::win32k_subsystem::W32_SOURCE_PNP_LABEL")
        .nth(1).expect("source PnP pump branch")
        .split("} else if label == crate::win32k_subsystem::W32_SOURCE_FSD_LABEL")
        .next().unwrap();
    assert!(branch.contains("msg.m4") && branch.contains("service_wait_yields"),
        "the fifth word and original physical Reply reach deferred root work");

    let owner = syn::parse_file(ROOT).expect("root source PnP parses").items.into_iter()
        .find_map(|item| match item {
            Item::Struct(row) if row.ident == "CaptureWork" => Some(row),
            _ => None,
        }).expect("pre-admission source PnP capture owner");
    let fields: Vec<_> = owner.fields.iter().filter_map(|field| field.ident.as_ref())
        .map(ToString::to_string).collect();
    for identity in ["route", "dispatch", "reply", "token", "source", "packet_address",
        "packet_generation", "stack_pointer"] {
        assert!(fields.iter().any(|field| field == identity),
            "capture owner must retain exact {identity}");
    }
    let submit = function(ROOT, "submit");
    for identity in ["source", "packet_generation"] {
        assert!(named_input(&submit, identity), "root submit must receive {identity}");
    }
    let mut calls = Calls::default();
    calls.visit_item_fn(&submit);
    let publish = calls.0.iter().position(|name| name == "push")
        .expect("publish capture owner");
    let park = calls.0.iter().position(|name| name == "park_retained_service")
        .expect("park the original physical Reply");
    assert!(publish < park, "the capture owner must exist before parking its Reply");
    for forbidden in ["capture_provider_pool_packet",
        "try_capture_root_provider_pool_packet_by_generation", "capture_source", "capture_event"] {
        assert!(!calls.0.iter().any(|name| name == forbidden),
            "{forbidden} belongs after the exact Call and Reply are owned");
    }
}

#[test]
fn busy_capture_never_enters_pnp_target_relations_or_reply() {
    let advance = method(ROOT, "CaptureWork", "advance");
    let mut captures = CaptureMatches::default();
    captures.visit_impl_item_fn(&advance);
    assert!(captures.0.len() >= 1,
        "pre-admission must use a typed one-attempt exact-generation capture");
    for capture in &captures.0 {
        let mut calls = Calls::default();
        calls.visit_expr(&busy_arm(capture).body);
        for forbidden in ["capture", "capture_event", "capture_source", "create_kernel",
            "prepare_external_pnp_to_exact_device", "dispatch_prepared_external_pnp",
            "wake_service", "publish_reply"] {
            assert!(!calls.0.iter().any(|name| name == forbidden),
                "Busy pre-admission cannot enter {forbidden}");
        }
    }
    let mut all = Calls::default();
    all.visit_impl_item_fn(&advance);
    assert!(!all.0.iter().any(|name| name == "capture_provider_pool_packet"),
        "redrive must not fall back to a blocking provider-pool capture");
    assert!(all.0.iter().any(|name| name == "reconcile_retained_service_reply"),
        "the original Reply may retire only after its exact acknowledgement");
}

#[test]
fn source_irp_and_relation_are_each_captured_by_their_own_generation() {
    let source = function(ROOT, "capture_source");
    let mut source_calls = Calls::default();
    source_calls.visit_item_fn(&source);
    assert!(!source_calls.0.iter().any(|name| name == "capture_provider_pool_packet"),
        "IRP header and full stack cannot use a blocking root pool capture");
    assert!(source_calls.0.iter().filter(|name|
        *name == "try_capture_root_provider_pool_packet_by_generation").count() >= 2,
        "both dynamic-size IRP reads must authenticate the source allocation generation");
    let mut source_captures = CaptureCalls::default();
    source_captures.visit_item_fn(&source);
    assert!(source_captures.0.iter().all(|call| {
        let mut names = Names::default();
        if let Some(generation) = call.args.last() { names.visit_expr(generation); }
        names.0.iter().any(|name| name == "native_allocation_generation")
    }), "both IRP reads must use the source request's exact native generation");

    let advance = method(ROOT, "CaptureWork", "advance");
    let mut captures = CaptureCalls::default();
    captures.visit_impl_item_fn(&advance);
    assert!(captures.0.iter().any(|call| {
        let mut names = Names::default();
        if let Some(generation) = call.args.last() { names.visit_expr(generation); }
        names.0.iter().any(|name| name == "relation_allocation_generation")
    }),
        "relation bytes need a typed one-attempt capture before target admission");
}

#[test]
fn busy_capture_arms_a_timer_and_prevents_false_quiesce() {
    assert!(TIMER.contains("driver_launch::source_pnp_capture_next_deadline()"),
        "a Busy pre-admission owner must rearm the delay timer");
    assert!(FLOW.contains("driver_launch::source_pnp_capture_outstanding()"),
        "a parked physical Reply must prevent all-live-waiting quiescence");
}

#[test]
fn reply_cleanup_remains_eligible_when_live_handler_disappears() {
    let eligibility = method(ROOT, "CaptureWork", "eligible_with_handler");
    let _ = eligibility;
    let rule = ROOT.split("unsafe fn eligible_with_handler(").nth(1)
        .expect("capture eligibility rule")
        .split("unsafe fn source_current(").next().unwrap();
    for phase in ["ReadyReply", "ReplyEntered"] {
        assert!(rule.contains(phase),
            "{phase} can finish without the live process manager");
    }
    let drive = function(ROOT, "redrive_capture");
    let mut drive_calls = Calls::default();
    drive_calls.visit_item_fn(&drive);
    assert!(drive_calls.0.iter().any(|call| call == "eligible_with_handler"),
        "redrive must select a cleanup row without a live handler");
}

#[test]
fn nested_source_pnp_admit_uses_the_actual_redrive_handler_context() {
    // A timer sees the published global handler. Nested readiness has no
    // handler argument, and a nested redrive can receive null even while that
    // global pointer is live. Both contexts must use the same row policy.
    #[derive(Default)]
    struct NamedCalls(Vec<syn::ExprCall>);
    impl<'ast> Visit<'ast> for NamedCalls {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if matches!(call.func.as_ref(), Expr::Path(path)
                if path.path.segments.last().is_some_and(|part| matches!(
                    part.ident.to_string().as_str(), "capture_next_deadline_for" | "capture_ready"
                ))) {
                self.0.push(call.clone());
            }
            visit::visit_expr_call(self, call);
        }
    }
    let row_policy = method(ROOT, "CaptureWork", "eligible_with_handler");
    let mut row_calls = Calls::default();
    row_calls.visit_impl_item_fn(&row_policy);
    assert!(row_calls.0.iter().any(|name| name == "retained_service_cancelled"),
        "sealed cancellation stays eligible without a handler");
    let mut row_names = Names::default();
    row_names.visit_impl_item_fn(&row_policy);
    assert!(row_names.0.iter().any(|name| name == "uncertain")
        && row_names.0.iter().any(|name| name == "handler_available"),
        "uncertain rows remain quarantined while admission checks the handler");

    let deadline_for = function(ROOT, "capture_next_deadline_for");
    assert!(named_input(&deadline_for, "handler_available"));
    let mut deadline_calls = Calls::default();
    deadline_calls.visit_item_fn(&deadline_for);
    assert!(deadline_calls.0.iter().any(|name| name == "eligible_with_handler"),
        "timer and redrive must reuse CaptureWork's eligibility rule");
    let timer = function(ROOT, "capture_next_deadline");
    let mut timer_calls = Calls::default();
    timer_calls.visit_item_fn(&timer);
    assert!(timer_calls.0.iter().any(|name| name == "section_create_handler_available"),
        "the physical timer may use published handler availability");
    let mut timer_forward = NamedCalls::default();
    timer_forward.visit_item_fn(&timer);
    assert!(timer_forward.0.iter().any(|call| call.args.last().is_some_and(|arg|
        matches!(arg, Expr::Path(path) if path.path.is_ident("handler_available")))),
        "timer must pass its observed availability into the shared deadline selector");

    let ready = function(ROOT, "capture_ready");
    assert!(named_input(&ready, "handler_available"));
    let mut ready_forward = NamedCalls::default();
    ready_forward.visit_item_fn(&ready);
    assert!(ready_forward.0.iter().any(|call| call.args.last().is_some_and(|arg|
        matches!(arg, Expr::Path(path) if path.path.is_ident("handler_available")))),
        "due checks cannot silently substitute the global handler");

    let redrive = function(ROOT, "redrive_capture");
    let mut redrive_calls = Calls::default();
    redrive_calls.visit_item_fn(&redrive);
    assert!(redrive_calls.0.iter().any(|name| name == "is_null")
        && redrive_calls.0.iter().any(|name| name == "eligible_with_handler"),
        "redrive must derive availability from its pointer and select by shared row policy");
    let mut redrive_forward = NamedCalls::default();
    redrive_forward.visit_item_fn(&redrive);
    assert!(redrive_forward.0.iter().any(|call| call.args.last().is_some_and(|arg|
        matches!(arg, Expr::Path(path) if path.path.is_ident("handler_available")))),
        "redrive readiness must use its local handler availability");

    let nested = function(ROOT, "nested_work_ready");
    let mut nested_calls = NamedCalls::default();
    nested_calls.visit_item_fn(&nested);
    assert!(nested_calls.0.iter().any(|call| {
        call.args.len() == 1 && matches!(&call.args[0], Expr::Lit(lit)
            if matches!(&lit.lit, syn::Lit::Bool(value) if !value.value()))
    }), "nested readiness without a handler must not advertise a gated Admit row");
}
