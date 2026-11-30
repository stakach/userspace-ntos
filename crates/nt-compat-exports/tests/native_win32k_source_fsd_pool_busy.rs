//! Source FSD pre-admission owns the physical Call and Reply before reading a
//! provider allocation. These source-backed checks cover the native boundary;
//! the root pool try API has its own executable contract tests.

use syn::{visit::{self, Visit}, Expr, ImplItem, Item};

const ORIGIN: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_source_fsd_call.rs");
const ROOT: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_source_fsd.rs");
const SERVICE: &str = include_str!(
    "../../../components/ntos-executive/src/service_sec_image.rs");
const BRIDGE: &str = include_str!(
    "../../../components/ntos-executive/src/driver_launch.rs");
const WIRE: &str = include_str!(
    "../../nt-io-manager/src/win32k_source_fsd_wire.rs");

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

fn named_input(function: &syn::ItemFn, name: &str) -> bool {
    function.sig.inputs.iter().any(|input| matches!(input, syn::FnArg::Typed(arg)
        if matches!(arg.pat.as_ref(), syn::Pat::Ident(ident) if ident.ident == name)))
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
struct RawCalls(Vec<syn::ExprCall>);

impl<'ast> Visit<'ast> for RawCalls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if matches!(call.func.as_ref(), Expr::Path(path)
            if path.path.segments.last().is_some_and(|part|
                matches!(part.ident.to_string().as_str(), "call_on4_raw" | "call_on5_raw"))) {
            self.0.push(call.clone());
        }
        visit::visit_expr_call(self, call);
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
struct BusyArms(Vec<syn::Arm>);

impl<'ast> Visit<'ast> for BusyArms {
    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        for arm in &expression.arms {
            let mut names = Names::default();
            names.visit_pat(&arm.pat);
            if names.0.iter().any(|name| name == "BusyNoEffect") {
                self.0.push(arm.clone());
            }
        }
        visit::visit_expr_match(self, expression);
    }
}

fn field_names(source: &str, owner: &str) -> Vec<String> {
    syn::parse_file(source).expect("native source parses").items.into_iter()
        .find_map(|item| match item {
            Item::Struct(row) if row.ident == owner => Some(row.fields.iter()
                .filter_map(|field| field.ident.as_ref().map(ToString::to_string)).collect()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing {owner} owner"))
}

#[test]
fn source_fsd_call_sends_the_pinned_request_generation() {
    let origin = function(ORIGIN, "iof_call_driver");
    let mut calls = Calls::default();
    calls.visit_item_fn(&origin);
    assert!(calls.0.iter().any(|name| name == "pin_system_buffer"));
    let mut raw = RawCalls::default();
    raw.visit_item_fn(&origin);
    assert_eq!(raw.0.len(), 1, "one source FSD request Call");
    let word = raw.0[0].args.last().expect("request generation word");
    let mut names = Names::default();
    names.visit_expr(word);
    assert!(names.0.iter().any(|name| name.contains("generation")),
        "the Call must carry the request packet's pinned allocation generation");
    let mut identity = Names::default();
    identity.visit_item_fn(&origin);
    assert!(identity.0.iter().any(|name| name == "allocation_generation")
        && identity.0.iter().any(|name| name == "packet_pin"),
        "generation must come from the existing request packet pin");
}

#[test]
fn ingress_preserves_the_exact_source_and_reply_before_pool_capture() {
    let ingress = function(SERVICE, "service_win32k_source_fsd_request");
    let bridge = function(BRIDGE, "service_win32k_source_fsd");
    let submit = function(ROOT, "submit");
    for (name, function) in [("ingress", &ingress), ("bridge", &bridge), ("submit", &submit)] {
        assert!(named_input(function, "packet_generation"),
            "{name} must preserve the allocation generation sent by the origin");
    }
    let mut ingress_calls = Calls::default();
    ingress_calls.visit_item_fn(&ingress);
    assert!(ingress_calls.0.iter().any(|name| name == "physical_win32k_provider"),
        "authenticate the physical provider of this Call");
    assert!(named_input(&submit, "source"),
        "root retains that physical source rather than reconstructing it from bytes");

    let fields = field_names(ROOT, "CaptureWork");
    for name in ["route", "dispatch", "reply", "token", "source", "packet_address",
        "packet_generation"] {
        assert!(fields.iter().any(|field| field == name),
            "pre-admission owner must retain exact {name}");
    }
    let mut calls = Calls::default();
    calls.visit_item_fn(&submit);
    let publish = calls.0.iter().position(|name| name == "push")
        .expect("publish pre-admission owner");
    let park = calls.0.iter().position(|name| name == "park_retained_service")
        .expect("park the original Reply");
    assert!(publish < park, "owner must precede Reply park");
    for forbidden in ["capture_provider_pool_packet", "capture_source", "capture_event",
        "authenticate", "try_capture_root_provider_pool_packet_by_generation"] {
        assert!(!calls.0.iter().any(|name| name == forbidden),
            "{forbidden} must wait until the Call and Reply are owned");
    }
}

#[test]
fn busy_in_any_capture_phase_retains_the_owner_without_native_effects() {
    let advance = method(ROOT, "CaptureWork", "advance");
    let mut calls = Calls::default();
    calls.visit_impl_item_fn(&advance);
    assert!(calls.0.iter().any(|name| name == "try_capture_root_provider_pool_packet_by_generation"),
        "request capture must use a typed one-attempt root pool read");
    assert!(!calls.0.iter().any(|name| name == "capture_provider_pool_packet"),
        "redrive must never fall back to a blocking read");
    let mut names = Names::default();
    names.visit_impl_item_fn(&advance);
    for state in ["BusyNoEffect", "InvalidIdentity", "Indeterminate"] {
        assert!(names.0.iter().any(|name| name == state),
            "{state} must remain a distinct capture result");
    }
    let mut busy = BusyArms::default();
    busy.visit_impl_item_fn(&advance);
    assert!(!busy.0.is_empty(), "transient Busy needs an explicit retained-wait branch");
    for arm in &busy.0 {
        let mut calls = Calls::default();
        calls.visit_expr(&arm.body);
        for effect in ["finish_capture", "capture_event", "read_exact_device",
            "write_exact_device", "wake_service", "publish_reply"] {
            assert!(!calls.0.iter().any(|name| name == effect),
                "a Busy capture must not enter {effect}");
        }
    }
    assert!(calls.0.iter().any(|name| name == "reconcile_retained_service_reply"),
        "the original Reply retires only after exact acknowledgement");
}

#[test]
fn source_and_auxiliary_allocations_use_their_own_generations() {
    let source = function(ROOT, "capture_source");
    let mut captures = CaptureCalls::default();
    captures.visit_item_fn(&source);
    assert!(captures.0.len() >= 2,
        "the dynamic IRP header and full packet each require an exact-generation read");
    for call in captures.0.iter().take(2) {
        let mut names = Names::default();
        names.visit_expr(call.args.last().expect("IRP generation argument"));
        assert!(names.0.iter().any(|name| name == "native_allocation_generation"),
            "both IRP reads must use the source IRP allocation generation");
    }
    let wire = field_names(WIRE, "SourceFsdRequest");
    let aux_generation = |allocation: &str| wire.iter().any(|name|
        name.contains(allocation) && name.contains("generation"));
    assert!(aux_generation("system_buffer"),
        "BUFFERED IO needs its own pinned system-buffer generation on the request wire");
    assert!(aux_generation("mdl"),
        "DIRECT IO needs its own pinned MDL generation on the request wire");
    let mut all = CaptureCalls::default();
    all.visit_item_fn(&source);
    for allocation in ["system_buffer", "mdl"] {
        assert!(all.0.iter().any(|call| {
            let mut names = Names::default();
            names.visit_expr(call.args.last().expect("auxiliary generation argument"));
            names.0.iter().any(|name| name.contains(allocation) && name.contains("generation"))
        }), "{allocation} must be captured by its own pinned generation");
    }
}

#[test]
fn lease_validation_distinguishes_busy_from_stale_in_capture_and_completion() {
    let validate = method(ROOT, "SourcePhysical", "validate");
    assert!(matches!(&validate.sig.output, syn::ReturnType::Type(_, result)
        if matches!(result.as_ref(), syn::Type::Path(path)
            if path.path.segments.last().is_some_and(|part| part.ident == "Result"))),
        "a held provider lock cannot be represented as a stale bool");
    let mut calls = Calls::default();
    calls.visit_impl_item_fn(&validate);
    assert!(calls.0.iter().any(|name| name == "try_provider_pool_packet_lease_live"),
        "validate every retained IRP, system buffer and MDL lease without blocking");
    assert!(!calls.0.iter().any(|name| name == "provider_pool_packet_lease_live"),
        "blocking/bool lease validation conflates Busy with invalid identity");

    let submit = function(ROOT, "submit");
    let mut submit_calls = Calls::default();
    submit_calls.visit_item_fn(&submit);
    assert!(!submit_calls.0.iter().any(|name| name == "validate"),
        "pre-admission Busy must remain in retained capture work, not return INVALID_PARAMETER");

    for phase in ["enter", "deliver_terminal"] {
        let method = method(ROOT, "Work", phase);
        let mut names = Names::default();
        names.visit_impl_item_fn(&method);
        assert!(names.0.iter().any(|name| name == "BusyNoEffect"),
            "{phase} must retain the entered work on transient pool Busy");
        assert!(names.0.iter().any(|name| name == "InvalidIdentity"),
            "{phase} must not treat a stale lease as a retryable lock conflict");
    }
}

#[test]
fn nested_source_fsd_admit_uses_the_actual_redrive_handler_context() {
    // The timer sees a globally published handler, while a nested redrive
    // receives an independent pointer that can still be null. One retained
    // Admit row must not be advertised as ready in the latter context.
    #[derive(Default)]
    struct NamedCalls(Vec<syn::ExprCall>);
    impl<'ast> Visit<'ast> for NamedCalls {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if matches!(call.func.as_ref(), Expr::Path(path)
                if path.path.segments.last().is_some_and(|part| matches!(
                    part.ident.to_string().as_str(),
                    "capture_row_eligible" | "capture_next_deadline_for" | "capture_ready"
                ))) {
                self.0.push(call.clone());
            }
            visit::visit_expr_call(self, call);
        }
    }
    let row_eligible = function(ROOT, "capture_row_eligible");
    assert!(named_input(&row_eligible, "handler_available"));
    let mut names = Names::default();
    names.visit_item_fn(&row_eligible);
    let mut calls = Calls::default();
    calls.visit_item_fn(&row_eligible);
    assert!(names.0.iter().any(|name| name == "uncertain")
        && names.0.iter().any(|name| name == "handler_available")
        && calls.0.iter().any(|name| name == "retained_service_cancelled"),
        "uncertain rows stay quarantined and sealed cancellation bypasses handler absence");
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
    admit.visit_item_fn(&row_eligible);
    assert!(admit.0, "only the Admit phase needs a live ExecNtHandler");

    let deadline_for = function(ROOT, "capture_next_deadline_for");
    assert!(named_input(&deadline_for, "handler_available"));
    let mut deadline_for_calls = NamedCalls::default();
    deadline_for_calls.visit_item_fn(&deadline_for);
    assert!(deadline_for_calls.0.iter().any(|call| {
        call.args.last().is_some_and(|argument| matches!(argument, Expr::Path(path)
            if path.path.is_ident("handler_available")))
    }), "deadline selection must use the shared per-row eligibility rule");

    let timer = function(ROOT, "capture_next_deadline");
    let mut timer_calls = NamedCalls::default();
    timer_calls.visit_item_fn(&timer);
    assert!(timer_calls.0.iter().any(|call| {
        let Some(argument) = call.args.last() else { return false };
        let mut calls = Calls::default();
        calls.visit_expr(argument);
        calls.0.iter().any(|name| name == "section_create_handler_available")
    }), "the physical timer may use globally published handler availability");

    let ready = function(ROOT, "capture_ready");
    assert!(named_input(&ready, "handler_available"));
    let mut ready_calls = NamedCalls::default();
    ready_calls.visit_item_fn(&ready);
    assert!(ready_calls.0.iter().any(|call| {
        call.args.last().is_some_and(|argument| matches!(argument, Expr::Path(path)
            if path.path.is_ident("handler_available")))
    }), "due checks must use the caller's handler availability");

    let redrive = function(ROOT, "redrive_capture");
    let mut redrive_calls = NamedCalls::default();
    redrive_calls.visit_item_fn(&redrive);
    assert!(redrive_calls.0.iter().any(|call| {
        let Some(argument) = call.args.last() else { return false };
        let mut calls = Calls::default();
        calls.visit_expr(argument);
        calls.0.iter().any(|name| name == "is_null")
    }), "redrive readiness and row selection use its passed handler pointer");
    assert!(redrive_calls.0.iter().any(|call| matches!(call.func.as_ref(), Expr::Path(path)
        if path.path.segments.last().is_some_and(|part| part.ident == "capture_row_eligible"))),
        "redrive row selection must share the timer's eligibility rule");

    let nested = function(ROOT, "nested_work_ready");
    let mut nested_calls = NamedCalls::default();
    nested_calls.visit_item_fn(&nested);
    assert!(nested_calls.0.iter().any(|call| {
        call.args.len() == 1 && matches!(&call.args[0], Expr::Lit(lit)
            if matches!(&lit.lit, syn::Lit::Bool(value) if !value.value()))
    }), "nested readiness has no handler pointer and cannot claim a gated Admit row");
}
