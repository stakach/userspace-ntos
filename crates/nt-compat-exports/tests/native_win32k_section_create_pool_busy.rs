//! Native and kernel-object Section CREATE packets belong to one exact win32k
//! allocation generation. A contended physical pool must retain the original
//! Call/Reply before any Section create effect, including bootstrap admission.

use syn::{visit::{self, Visit}, Expr, ImplItem, Item};

const HANDLE_COMPONENT: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_subsystem/section_create.rs");
const OBJECT_COMPONENT: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_subsystem/mm_section.rs");
const SERVICE: &str = include_str!(
    "../../../components/ntos-executive/src/service_sec_image.rs");
const ROOT: &str = include_str!(
    "../../../components/ntos-executive/src/provider_section_broker.rs");
const OBJECTS: &str = include_str!(
    "../../../components/ntos-executive/src/provider_mm_section_objects.rs");
const PUMP: &str = include_str!(
    "../../../components/ntos-executive/src/spawn_hosts.rs");

#[test]
fn bootstrap_capture_is_admitted_by_the_null_handler_nested_gate() {
    let gate = SERVICE.split("pub(crate) unsafe fn nested_hosted_file_work_ready() -> bool {")
        .nth(1).expect("nested child admission gate")
        .split("pub(crate) unsafe fn nested_hosted_file_work_ready")
        .next().unwrap();
    let null_handler = gate.split("if SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == 0 {")
        .nth(1).expect("bootstrap branch")
        .split("\n    }").next().unwrap();
    assert!(null_handler.contains("provider_section_broker::bootstrap_capture_ready()"),
        "a parked bootstrap Section CREATE must be selectable before a live handler exists");
}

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
            self.0.push(path.path.segments.last().unwrap().ident.to_string());
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.0.push(call.method.to_string());
        visit::visit_expr_method_call(self, call);
    }
}

#[derive(Default)]
struct FiveWordCalls(Vec<syn::ExprCall>);

impl<'ast> Visit<'ast> for FiveWordCalls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if matches!(call.func.as_ref(), Expr::Path(path)
            if path.path.segments.last().is_some_and(|part| part.ident == "call_on5_raw")) {
            self.0.push(call.clone());
        }
        visit::visit_expr_call(self, call);
    }
}

#[derive(Default)]
struct TryCaptureMatches(Vec<syn::ExprMatch>);

impl<'ast> Visit<'ast> for TryCaptureMatches {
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
struct Paths(Vec<String>);

impl<'ast> Visit<'ast> for Paths {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        if let Some(segment) = path.segments.last() {
            self.0.push(segment.ident.to_string());
        }
        visit::visit_path(self, path);
    }
}

#[derive(Default)]
struct UncertaintyWrites(usize);

impl<'ast> Visit<'ast> for UncertaintyWrites {
    fn visit_expr_assign(&mut self, assignment: &'ast syn::ExprAssign) {
        if matches!(assignment.left.as_ref(), Expr::Field(field)
            if matches!(&field.member, syn::Member::Named(name) if name == "uncertain"))
            && matches!(assignment.right.as_ref(), Expr::Lit(literal)
                if matches!(&literal.lit, syn::Lit::Bool(value) if value.value)) {
            self.0 += 1;
        }
        visit::visit_expr_assign(self, assignment);
    }
}

fn named_input(function: &syn::ItemFn, name: &str) -> bool {
    function.sig.inputs.iter().any(|input| matches!(input, syn::FnArg::Typed(arg)
        if matches!(arg.pat.as_ref(), syn::Pat::Ident(ident) if ident.ident == name)))
}

#[test]
fn both_create_packets_pin_generation_across_five_word_call() {
    for (label, source) in [("native handle", HANDLE_COMPONENT), ("kernel object", OBJECT_COMPONENT)] {
        let create = function(source, "create");
        let mut calls = Calls::default();
        calls.visit_item_fn(&create);
        let pin = calls.0.iter().position(|call|
            call == "pin_component_provider_pool_packet_exact")
            .unwrap_or_else(|| panic!("{label} CREATE must pin its exact packet"));
        let invoke = calls.0.iter().position(|call|
            matches!(call.as_str(), "call_on5_raw" | "call_create" | "call"))
            .unwrap_or_else(|| panic!("{label} CREATE must call the Section broker"));
        let release = calls.0.iter().position(|call|
            call == "release_component_provider_pool_packet_exact")
            .unwrap_or_else(|| panic!("{label} CREATE must release the exact pin after Call"));
        assert!(pin < invoke && invoke < release,
            "{label} packet generation must stay pinned through the complete Call");
        let mut raw = FiveWordCalls::default();
        raw.visit_file(&syn::parse_file(source).expect("Section component parses"));
        assert!(raw.0.iter().any(|call| call.args.len() == 6
            && matches!(call.args.last(), Some(Expr::Path(path))
                if path.path.segments.last().is_some_and(|part| part.ident == "generation"))),
            "{label} CREATE must send the pin generation as its fifth request word");
        let mut all = Calls::default();
        all.visit_file(&syn::parse_file(source).unwrap());
        assert!(all.0.iter().any(|call| call == "call_on4_raw"),
            "{label} PUBLISH, ABORT, ACK, and other control operations keep four words");
    }
}

#[test]
fn create_ingress_retains_physical_reply_and_fifth_word_only_for_packet_ops() {
    let service = function(SERVICE, "service_win32k_section_create_request");
    assert!(named_input(&service, "generation"),
        "CREATE ingress must receive its pinned packet generation");
    let mut calls = Calls::default();
    calls.visit_item_fn(&service);
    assert!(calls.0.iter().any(|call| call == "physical_win32k_provider"),
        "both live and bootstrap CREATE need the registered physical provider");
    let branch = PUMP.split("} else if label == crate::win32k_subsystem::W32_SECTION_CREATE_LABEL")
        .nth(1).expect("Section CREATE pump branch")
        .split("} else if label == crate::win32k_subsystem::W32_SECTION_MAP_LABEL")
        .next().unwrap();
    assert!(branch.contains("msg.m4") && branch.contains("service_wait_yields"),
        "CREATE must retain its original Reply when capture is Busy");
    let service_body = SERVICE.split("pub(crate) unsafe fn service_win32k_section_create_request(")
        .nth(1).unwrap().split("\npub(crate) unsafe fn service_win32k_section_map_request(")
        .next().unwrap();
    assert!(service_body.contains("expected_words")
        && service_body.contains("OP_CREATE_OBJECT") && service_body.contains("OP_CREATE"),
        "only packet CREATE operations should authenticate five words; controls keep four");
}

#[derive(Default)]
struct CaptureConstruction(bool);

impl<'ast> Visit<'ast> for CaptureConstruction {
    fn visit_expr_struct(&mut self, expression: &'ast syn::ExprStruct) {
        self.0 |= expression.path.segments.last().is_some_and(|part| part.ident == "CaptureWork");
        visit::visit_expr_struct(self, expression);
    }
}

#[test]
fn live_and_bootstrap_create_park_one_owner_before_typed_capture() {
    let root = syn::parse_file(ROOT).expect("Section broker parses");
    for name in ["submit", "submit_bootstrap"] {
        let mut calls = Calls::default();
        calls.visit_item_fn(&function(ROOT, name));
        assert!(!calls.0.iter().any(|call| call == "capture_provider_pool_packet"),
            "{name} cannot spin root before the original Reply has an owner");
    }
    let owner = root.items.iter().find_map(|item| match item {
        Item::Struct(item) if item.ident == "CaptureWork" => Some(item),
        _ => None,
    }).expect("one pre-effect CREATE capture owner");
    let fields: Vec<_> = owner.fields.iter().filter_map(|field| field.ident.as_ref())
        .map(ToString::to_string).collect();
    for identity in ["route", "dispatch", "reply", "token", "source", "packet", "generation", "op"] {
        assert!(fields.iter().any(|field| field == identity),
            "CREATE capture owner must retain exact {identity}");
    }
    let publisher = root.items.iter().filter_map(|item| match item {
        Item::Fn(function) => Some(function),
        _ => None,
    }).find(|function| {
        let mut construction = CaptureConstruction::default();
        construction.visit_item_fn(function);
        construction.0
    }).expect("CREATE submission must construct a retained capture owner");
    let mut calls = Calls::default();
    calls.visit_item_fn(publisher);
    let publish = calls.0.iter().position(|call| call == "push")
        .expect("publish the exact capture row");
    let park = calls.0.iter().position(|call| call == "park_retained_service")
        .expect("park the original physical Reply");
    assert!(publish < park, "the owner must exist before parking the Reply");
    assert!(!calls.0.iter().any(|call| call == "try_capture_root_provider_pool_packet_by_generation"),
        "capture belongs to redrive after the owner is published and parked");

    let advance = method(ROOT, "CaptureWork", "advance");
    let mut captures = TryCaptureMatches::default();
    captures.visit_impl_item_fn(&advance);
    assert_eq!(captures.0.len(), 1,
        "one exact-generation try-capture must govern both CREATE packet shapes");
    for refusal in ["BusyNoEffect", "InvalidIdentity"] {
        let arm = captures.0[0].arms.iter().find(|arm| {
            let mut paths = Paths::default();
            paths.visit_pat(&arm.pat);
            paths.0.iter().any(|name| name == refusal)
        }).unwrap_or_else(|| panic!("missing typed {refusal} capture refusal"));
        let mut refused = Calls::default();
        refused.visit_expr(&arm.body);
        for forbidden in ["create", "create_kernel", "reserve_generic_data_section",
            "wake_service", "wake_win32k_section_create_service"] {
            assert!(!refused.0.iter().any(|call| call == forbidden),
                "{refusal} cannot enter {forbidden} before exact capture");
        }
        if refusal == "InvalidIdentity" {
            let mut paths = Paths::default();
            paths.visit_expr(&arm.body);
            assert!(paths.0.iter().any(|name| name == "STATUS_INVALID_HANDLE"),
                "a replaced packet must produce one invalid-handle terminal Reply");
        }
    }
    let mut advance_calls = Calls::default();
    advance_calls.visit_impl_item_fn(&advance);
    assert!(advance_calls.0.iter().any(|call| call == "reconcile_retained_service_reply"),
        "the original Reply may retire only after its exact acknowledgement");
}

#[derive(Default)]
struct PrepareMatches(Vec<syn::ExprMatch>);

impl<'ast> Visit<'ast> for PrepareMatches {
    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        let mut calls = Calls::default();
        calls.visit_expr(&expression.expr);
        if calls.0.iter().any(|call| matches!(call.as_str(), "prepare" | "prepare_bootstrap")) {
            self.0.push(expression.clone());
        }
        visit::visit_expr_match(self, expression);
    }
}

fn uncertain_prepare_arm(source: &str, owner: Option<&str>, function_name: &str) -> syn::Arm {
    let mut matches = PrepareMatches::default();
    match owner {
        Some(owner) => matches.visit_impl_item_fn(&method(source, owner, function_name)),
        None => matches.visit_item_fn(&function(source, function_name)),
    }
    matches.0.into_iter().find_map(|expression| {
        expression.arms.into_iter().find(|arm| {
            let mut paths = Paths::default();
            paths.visit_pat(&arm.pat);
            paths.0.iter().any(|name| name == "EffectUncertain")
        })
    }).unwrap_or_else(|| panic!("{function_name} must distinguish post-entry prepare uncertainty"))
}

#[test]
fn live_and_bootstrap_cap_copy_failure_is_typed_as_effect_uncertain() {
    let mut bootstrap = Calls::default();
    bootstrap.visit_item_fn(&function(OBJECTS, "prepare_bootstrap"));
    assert!(bootstrap.0.iter().any(|call| call == "prepare_reference"));
    for name in ["prepare", "prepare_reference"] {
        let prepare = function(OBJECTS, name);
        let mut calls = Calls::default();
        calls.visit_item_fn(&prepare);
        assert!(calls.0.iter().any(|call| call == "copy_cap_into_r"),
            "{name} must still perform the physical capability copy");
        let mut uncertain = Paths::default();
        uncertain.visit_item_fn(&prepare);
        assert!(uncertain.0.iter().any(|path| path == "EffectUncertain"),
            "{name} must distinguish a failed cap copy from a pre-effect terminal error");
    }
}

#[test]
fn post_entry_prepare_uncertainty_retains_broker_owner_without_reply() {
    // The immediate live create and bootstrap create both own PENDING before prepare.
    // An uncertain cap copy cannot be converted to a status Reply or delete that owner.
    for (name, owner) in [("create", None), ("submit_bootstrap", None)] {
        let arm = uncertain_prepare_arm(ROOT, owner, name);
        let mut paths = Paths::default();
        paths.visit_expr(&arm.body);
        assert!(paths.0.iter().any(|path| path == "EffectUncertain"),
            "{name} must quarantine the exact pending Section owner");
        assert!(!paths.0.iter().any(|path| path == "ReadyReply"),
            "{name} cannot enter a terminal Reply after an uncertain cap copy");
        let mut calls = Calls::default();
        calls.visit_expr(&arm.body);
        assert!(!calls.0.iter().any(|call| matches!(call.as_str(),
            "swap_remove" | "wake_section_create_service" | "result_words")),
            "{name} cannot remove PENDING or send a terminal Reply after an uncertain effect");
    }

    // File-backed Section CREATE reaches the same prepare through the metadata worker.
    let arm = uncertain_prepare_arm(ROOT, Some("MetadataWork"), "advance");
    let mut paths = Paths::default();
    paths.visit_expr(&arm.body);
    assert!(paths.0.iter().any(|path| matches!(path.as_str(),
        "Indeterminate" | "EffectUncertain")),
        "metadata CREATE must retain its work and Reply in a non-replayable state");
    assert!(!paths.0.iter().any(|path| path == "ReadyReply"),
        "metadata CREATE must not enter ReadyReply after an uncertain cap copy");
    let mut calls = Calls::default();
    calls.visit_expr(&arm.body);
    assert!(!calls.0.iter().any(|call| matches!(call.as_str(),
        "swap_remove" | "wake_section_create_service")),
        "metadata CREATE must retain its exact PENDING and physical Reply");
}

#[test]
fn capture_owner_does_not_translate_uncertain_prepare_to_status_reply() {
    let submit = function(ROOT, "submit");
    let mut submitted = Paths::default();
    submitted.visit_item_fn(&submit);
    assert!(submitted.0.iter().any(|path| path == "EffectUncertain"),
        "live submit must propagate an uncertain prepare separately from terminal status");

    let advance = method(ROOT, "CaptureWork", "advance");
    let mut matches = Vec::new();
    struct UncertainArm<'a>(&'a mut Vec<syn::Arm>);
    impl<'ast, 'a> Visit<'ast> for UncertainArm<'a> {
        fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
            for arm in &expression.arms {
                let mut paths = Paths::default();
                paths.visit_pat(&arm.pat);
                if paths.0.iter().any(|path| path == "EffectUncertain") {
                    self.0.push(arm.clone());
                }
            }
            visit::visit_expr_match(self, expression);
        }
    }
    UncertainArm(&mut matches).visit_impl_item_fn(&advance);
    assert_eq!(matches.len(), 1,
        "the captured original Reply needs a distinct nonterminal prepare outcome");
    let mut paths = Paths::default();
    paths.visit_expr(&matches[0].body);
    let mut writes = UncertaintyWrites::default();
    writes.visit_expr(&matches[0].body);
    assert!(paths.0.iter().any(|path| path == "Wait")
        && writes.0 != 0
        && !paths.0.iter().any(|path| path == "ReadyReply"),
        "post-entry uncertainty must quarantine CaptureWork with its physical Reply");
    let mut uncertain_calls = Calls::default();
    uncertain_calls.visit_expr(&matches[0].body);
    assert!(!uncertain_calls.0.iter().any(|call| call == "wake_section_create_service"),
        "uncertain cap copy cannot send a terminal status Reply");
    let mut calls = Calls::default();
    calls.visit_impl_item_fn(&advance);
    assert!(calls.0.iter().any(|call| call == "reconcile_retained_service_reply"),
        "successful terminal replies still use exact acknowledgement");
}

#[derive(Default)]
struct FieldNames(Vec<String>);

impl<'ast> Visit<'ast> for FieldNames {
    fn visit_expr_field(&mut self, expression: &'ast syn::ExprField) {
        if let syn::Member::Named(name) = &expression.member {
            self.0.push(name.to_string());
        }
        visit::visit_expr_field(self, expression);
    }
}

fn evaluate_capture_eligibility(expr: &Expr, handler_available: bool,
    bootstrap: bool, uncertain: bool) -> bool {
    match expr {
        Expr::Paren(inner) => evaluate_capture_eligibility(&inner.expr,
            handler_available, bootstrap, uncertain),
        Expr::Group(inner) => evaluate_capture_eligibility(&inner.expr,
            handler_available, bootstrap, uncertain),
        Expr::Unary(inner) if matches!(inner.op, syn::UnOp::Not(_)) =>
            !evaluate_capture_eligibility(&inner.expr, handler_available, bootstrap, uncertain),
        Expr::Binary(inner) if matches!(inner.op, syn::BinOp::And(_)) =>
            evaluate_capture_eligibility(&inner.left, handler_available, bootstrap, uncertain)
                && evaluate_capture_eligibility(&inner.right, handler_available, bootstrap, uncertain),
        Expr::Binary(inner) if matches!(inner.op, syn::BinOp::Or(_)) =>
            evaluate_capture_eligibility(&inner.left, handler_available, bootstrap, uncertain)
                || evaluate_capture_eligibility(&inner.right, handler_available, bootstrap, uncertain),
        Expr::Field(field) if matches!(field.base.as_ref(), Expr::Path(path)
            if path.path.is_ident("self")) => match &field.member {
                syn::Member::Named(name) if name == "bootstrap" => bootstrap,
                syn::Member::Named(name) if name == "uncertain" => uncertain,
                _ => panic!("unexpected capture eligibility field"),
            },
        Expr::Path(path) if path.path.is_ident("handler_available") => handler_available,
        _ => panic!("capture eligibility must be a simple, reviewable Boolean contract"),
    }
}

#[test]
fn missing_handler_suppresses_live_deadlines_but_keeps_bootstrap_capture_due() {
    let eligibility = method(ROOT, "CaptureWork", "eligible_with_handler");
    let mut fields = FieldNames::default();
    fields.visit_impl_item_fn(&eligibility);
    let mut paths = Paths::default();
    paths.visit_impl_item_fn(&eligibility);
    assert!(fields.0.iter().any(|name| name == "uncertain")
        && fields.0.iter().any(|name| name == "bootstrap")
        && paths.0.iter().any(|name| name == "handler_available"),
        "one eligibility predicate must exclude uncertain rows and require a handler only for live rows");
    let Some(syn::Stmt::Expr(eligibility_expr, None)) = eligibility.block.stmts.last() else {
        panic!("capture eligibility must return its Boolean condition directly");
    };
    for handler_available in [false, true] {
        for bootstrap in [false, true] {
            for uncertain in [false, true] {
                assert_eq!(evaluate_capture_eligibility(eligibility_expr,
                    handler_available, bootstrap, uncertain),
                    !uncertain && (handler_available || bootstrap),
                    "wrong deadline eligibility for handler={handler_available}, bootstrap={bootstrap}, uncertain={uncertain}");
            }
        }
    }

    let capture_deadline = function(ROOT, "capture_next_deadline");
    assert!(capture_deadline.sig.inputs.iter().any(|input| matches!(input,
        syn::FnArg::Typed(arg) if matches!(arg.pat.as_ref(), syn::Pat::Ident(ident)
            if ident.ident == "handler_available"))),
        "deadline selection needs a snapshot of handler availability");
    let mut deadline_calls = Calls::default();
    deadline_calls.visit_item_fn(&capture_deadline);
    let mut redrive_calls = Calls::default();
    redrive_calls.visit_item_fn(&function(ROOT, "redrive_capture"));
    for (site, calls) in [("deadline", deadline_calls), ("redrive", redrive_calls)] {
        assert!(calls.0.iter().any(|call| call == "eligible_with_handler"),
            "{site} must use the same handler-aware capture eligibility predicate");
    }

    let next_deadline = function(ROOT, "next_deadline");
    let mut metadata_paths = Paths::default();
    metadata_paths.visit_item_fn(&function(ROOT, "metadata_next_deadline"));
    assert!(metadata_paths.0.iter().any(|path| path == "handler_available"),
        "metadata rows remain owned but cannot advertise a due timer without ExecNtHandler");
    let mut next_calls = Calls::default();
    next_calls.visit_item_fn(&next_deadline);
    let mut capture_calls = Calls::default();
    capture_calls.visit_item_fn(&function(ROOT, "nested_next_deadline"));
    assert!(next_calls.0.iter().any(|call| call == "nested_next_deadline")
        && capture_calls.0.iter().any(|call| call == "capture_next_deadline"),
        "bootstrap capture remains eligible for the deadline even without a handler");
    let bootstrap_ready = ROOT.split("pub(crate) unsafe fn bootstrap_capture_ready()")
        .nth(1).expect("bootstrap capture readiness")
        .split("unsafe fn redrive_capture").next().unwrap();
    assert!(bootstrap_ready.contains("CAPTURES"),
        "bootstrap work must remain selectable while the handler is absent");
}
