//! A held provider-pool gate must not make win32k's synchronous File-handle
//! reference wait inside root while the calling component is suspended.
//! The existing DEVICE_NAME Work demonstrates the physical Reply/ACK owner;
//! this regression requires the same boundary for REFERENCE_HANDLE.

use syn::{visit::{self, Visit}, Expr, ImplItem, Item};

const ROOT: &str = include_str!("../../../components/ntos-executive/src/provider_file_objects.rs");
const FILE: &str = include_str!("../../../components/ntos-executive/src/win32k_file_owners.rs");
const DEVICE: &str = include_str!("../../../components/ntos-executive/src/win32k_device_consumer.rs");

fn function(source: &str, name: &str) -> syn::ItemFn {
    syn::parse_file(source).expect("native source parses").items.into_iter()
        .find_map(|item| match item {
            Item::Fn(value) if value.sig.ident == name => Some(value),
            _ => None,
        }).unwrap_or_else(|| panic!("missing native function {name}"))
}

fn method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
    syn::parse_file(source).expect("native source parses").items.into_iter()
        .filter_map(|item| match item {
            Item::Impl(value) if matches!(value.self_ty.as_ref(), syn::Type::Path(path)
                if path.path.segments.last().is_some_and(|part| part.ident == owner)) => Some(value),
            _ => None,
        })
        .flat_map(|value| value.items)
        .find_map(|item| match item {
            ImplItem::Fn(value) if value.sig.ident == name => Some(value),
            _ => None,
        }).unwrap_or_else(|| panic!("missing {owner}::{name}"))
}

fn work_name() -> String {
    let file = syn::parse_file(ROOT).expect("File-object service parses");
    let mut matches = file.items.iter().filter_map(|item| match item {
        Item::Struct(value) => {
            let mut types = Names::default();
            for field in &value.fields { types.visit_type(&field.ty); }
            let fields: Vec<_> = value.fields.iter().filter_map(|field| field.ident.as_ref())
                .map(ToString::to_string).collect();
            (types.0.iter().any(|name| name == "PreparedConsumerFileReference")
                && ["route", "dispatch", "reply", "token", "source", "caller", "handle"]
                    .iter().all(|name| fields.iter().any(|field| field == name)))
                .then(|| value.ident.to_string())
        }
        _ => None,
    });
    let name = matches.next().expect("one physical REFERENCE_HANDLE Work owns a prepared canonical File reference");
    assert!(matches.next().is_none(), "one owner for the handle-reference Reply");
    name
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
struct Names(Vec<String>);

impl<'ast> Visit<'ast> for Names {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        if let Some(part) = path.segments.last() {
            self.0.push(part.ident.to_string());
        }
        visit::visit_path(self, path);
    }
}

fn submit_for(work: &str) -> syn::ItemFn {
    struct Constructions<'a> { work: &'a str, found: bool }
    impl<'ast> Visit<'ast> for Constructions<'_> {
        fn visit_expr_struct(&mut self, expression: &'ast syn::ExprStruct) {
            self.found |= expression.path.segments.last()
                .is_some_and(|part| part.ident.to_string() == self.work);
            visit::visit_expr_struct(self, expression);
        }
    }
    syn::parse_file(ROOT).expect("File-object service parses").items.into_iter()
        .find_map(|item| match item {
            Item::Fn(value) => {
                let mut constructed = Constructions { work, found: false };
                constructed.visit_item_fn(&value);
                constructed.found.then_some(value)
            }
            _ => None,
        }).expect("ingress constructs the physical retained File-reference Work")
}

#[test]
fn reference_handle_parks_a_canonical_file_owner_before_any_pool_attempt() {
    let work_name = work_name();
    let file = syn::parse_file(ROOT).expect("File-object service parses");
    let work = file.items.iter().find_map(|item| match item {
        Item::Struct(value) if value.ident.to_string() == work_name => Some(value),
        _ => None,
    }).expect("REFERENCE_HANDLE has a retained physical owner");
    let fields: Vec<_> = work.fields.iter().filter_map(|field| field.ident.as_ref())
        .map(ToString::to_string).collect();
    for name in ["route", "dispatch", "reply", "token", "source", "caller", "handle"] {
        assert!(fields.iter().any(|field| field == name), "Work must retain exact {name}");
    }

    let submit = submit_for(&work_name);
    let submit_name = submit.sig.ident.to_string();

    let service = function(ROOT, "service_win32k_file_object_request");
    let mut service_calls = Calls::default();
    service_calls.visit_item_fn(&service);
    let order = |name: &str| service_calls.0.iter().position(|call| call == name)
        .unwrap_or_else(|| panic!("missing live ingress call {name}"));
    assert!(order("physical_win32k_provider") < order(&submit_name),
        "the original physical source is authenticated before parking its Reply");
    assert!(!service_calls.0.iter().any(|call| call == "reference_handle"),
        "ingress cannot run the formerly blocking File-object build inline");

    let mut submit_calls = Calls::default();
    submit_calls.visit_item_fn(&submit);
    let position = |name: &str| submit_calls.0.iter().position(|call| call == name)
        .unwrap_or_else(|| panic!("missing admission call {name}"));
    let prepare = function(FILE, "prepare_reference_handle");
    let mut prepare_calls = Calls::default();
    prepare_calls.visit_item_fn(&prepare);
    assert!(prepare_calls.0.iter().any(|call| call == "lookup_native_routed_file_handle"
        || call == "inspect_native_close_target"),
        "the receipt must derive from the authenticated handle, not its numeric value alone");
    assert!(prepare_calls.0.iter().any(|call| call == "prepare_handle_reference"),
        "admission must retain the canonical File before any pool wait");
    assert!(position("prepare_reference_handle") < position("park_retained_service"),
        "retain the exact File before yielding with a parked Reply");
    for forbidden in ["ensure_projection", "try_ensure_projection",
        "allocate_root_provider_pool_allocation", "try_allocate_root_provider_pool_allocation",
        "reference_file_by_handle", "wake_service"] {
        assert!(!submit_calls.0.iter().any(|call| call == forbidden),
            "admission must not enter {forbidden} before the Reply is parked");
    }
}

#[test]
fn reference_handle_busy_redrives_the_same_work_without_pointer_or_reply_effects() {
    let work = work_name();
    let advance = method(ROOT, &work, "advance");
    let source_current = syn::parse_file(ROOT).expect("File-object service parses").items.into_iter()
        .filter_map(|item| match item {
            Item::Impl(value) if matches!(value.self_ty.as_ref(), syn::Type::Path(path)
                if path.path.segments.last().is_some_and(|part| part.ident.to_string() == work)) => Some(value),
            _ => None,
        })
        .flat_map(|value| value.items)
        .find_map(|item| match item {
            ImplItem::Fn(value) => {
                let mut calls = Calls::default();
                calls.visit_impl_item_fn(&value);
                (calls.0.iter().any(|call| call == "physical_source")
                    && calls.0.iter().any(|call| call == "parked_service_wait_identity"))
                    .then_some(value)
            }
            _ => None,
        }).expect("retained Work revalidates physical source and parked Reply identity");
    let mut source_calls = Calls::default();
    source_calls.visit_impl_item_fn(&source_current);
    assert!(source_calls.0.iter().any(|call| call == "physical_source")
        && source_calls.0.iter().any(|call| call == "parked_service_wait_identity"),
        "every retry revalidates physical source and the original Reply/token");
    let mut calls = Calls::default();
    calls.visit_impl_item_fn(&advance);
    assert!(calls.0.iter().any(|call| call == &source_current.sig.ident.to_string()),
        "the physical source check gates retained redrive");
    assert!(calls.0.iter().any(|call| call == "reconcile_retained_service_reply")
        && calls.0.iter().any(|call| call == "retire_stopped_acknowledged_retained_service"),
        "only exact Reply ACK may retire the retained Work");
    assert!(!calls.0.iter().any(|call| call == "ensure_projection"
        || call == "allocate_root_provider_pool_allocation"),
        "a suspended component cannot wait in a blocking compatibility wrapper");

    let mut paths = Names::default();
    paths.visit_impl_item_fn(&advance);
    assert!(paths.0.iter().any(|name| name == "BusyNoEffect")
        && paths.0.iter().any(|name| name == "Indeterminate"),
        "Busy retries the same owner; uncertain allocation cannot replay");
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
    let mut busy = BusyArms(Vec::new());
    busy.visit_impl_item_fn(&advance);
    assert!(!busy.0.is_empty(), "the one-attempt pool build has an explicit Busy branch");
    for arm in busy.0 {
        let mut names = Names::default();
        names.visit_expr(&arm.body);
        assert!(names.0.iter().any(|name| name == "Wait"),
            "Busy must return Wait with the same Work for a later redrive");
        let mut effects = Calls::default();
        effects.visit_expr(&arm.body);
        for forbidden in ["reference_file_by_handle", "wake_service",
            "wake_file_object_reference_handle_service", "retire"] {
            assert!(!effects.0.iter().any(|name| name == forbidden),
                "Busy must not publish pointer or Reply through {forbidden}");
        }
    }

    let helpers: Vec<_> = syn::parse_file(FILE).expect("File owner source parses").items.into_iter()
        .filter_map(|item| match item {
            Item::Fn(value) if calls.0.iter().any(|call| call == &value.sig.ident.to_string())
                || value.sig.ident == "try_allocate_file_body" =>
                Some(value),
            _ => None,
        }).collect();
    let mut build_calls = Calls::default();
    build_calls.visit_impl_item_fn(&advance);
    for helper in &helpers { build_calls.visit_item_fn(helper); }
    assert!(build_calls.0.iter().any(|call| call == "try_ensure_projection")
        && build_calls.0.iter().any(|call| call == "try_allocate_root_provider_pool_allocation"),
        "both Device and File pool acquisitions must be typed one-attempt operations");
    assert!(!build_calls.0.iter().any(|call| call == "ensure_projection"
        || call == "allocate_root_provider_pool_allocation"),
        "no blocking pool acquisition remains in the retained build phase");
    let typed_device = function(DEVICE, "try_ensure_projection");
    let mut typed_calls = Calls::default();
    typed_calls.visit_item_fn(&typed_device);
    assert!(typed_calls.0.iter().any(|call| call == "try_allocate_root_provider_pool_allocation"),
        "the Device projection itself propagates held-lock BusyNoEffect");
}
