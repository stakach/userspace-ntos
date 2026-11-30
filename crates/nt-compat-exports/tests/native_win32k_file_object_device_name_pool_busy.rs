//! DEVICE_NAME reads and writes a win32k provider-pool packet while the
//! component lane is suspended. Its exact Call and physical Reply must remain
//! owned across a contended root pool without redoing the name lookup.

use syn::{visit::{self, Visit}, Expr, ImplItem, Item};

const COMPONENT: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_subsystem/file_object_query.rs");
const SUBSYSTEM: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_subsystem.rs");
const ROOT: &str = include_str!(
    "../../../components/ntos-executive/src/provider_file_objects.rs");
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

fn named_input(function: &syn::ItemFn, name: &str) -> bool {
    function.sig.inputs.iter().any(|input| matches!(input, syn::FnArg::Typed(arg)
        if matches!(arg.pat.as_ref(), syn::Pat::Ident(ident) if ident.ident == name)))
}

fn match_on_call(method: &syn::ImplItemFn, name: &str) -> syn::ExprMatch {
    struct Matches<'a> { name: &'a str, found: Vec<syn::ExprMatch> }
    impl<'ast> Visit<'ast> for Matches<'_> {
        fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
            let mut calls = Calls::default();
            calls.visit_expr(&expression.expr);
            if calls.0.iter().any(|call| call == self.name) {
                self.found.push(expression.clone());
            }
            visit::visit_expr_match(self, expression);
        }
    }
    let mut matches = Matches { name, found: Vec::new() };
    matches.visit_impl_item_fn(method);
    assert_eq!(matches.found.len(), 1, "one typed {name} transition");
    matches.found.pop().unwrap()
}

fn arm_named(expression: &syn::ExprMatch, name: &str) -> syn::Arm {
    expression.arms.iter().find(|arm| {
        let mut paths = Paths::default();
        paths.visit_pat(&arm.pat);
        paths.0.iter().any(|part| part == name)
    }).unwrap_or_else(|| panic!("missing typed {name} arm")).clone()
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

#[test]
fn device_name_alone_pins_generation_across_a_five_word_call() {
    let query = function(COMPONENT, "query_object");
    let mut calls = Calls::default();
    calls.visit_item_fn(&query);
    let pin = calls.0.iter().position(|call| call == "pin_component_provider_pool_packet_exact")
        .expect("DEVICE_NAME pins the exact packet allocation");
    let invoke = calls.0.iter().position(|call| call == "call_on5_raw")
        .expect("DEVICE_NAME sends its generation as the fifth request word");
    let release = calls.0.iter().position(|call|
        call == "release_component_provider_pool_packet_exact")
        .expect("DEVICE_NAME releases the exact pin after the Call");
    assert!(pin < invoke && invoke < release,
        "the packet cannot be freed or recycled before its Call completes");
    let mut raw = RawCalls::default();
    raw.visit_item_fn(&query);
    assert_eq!(raw.0.len(), 1, "only DEVICE_NAME needs the five-word packet Call");
    assert_eq!(raw.0[0].args.len(), 6, "label plus five request words");
    assert!(matches!(raw.0[0].args.last(), Some(Expr::Path(path))
        if path.path.is_ident("generation")),
        "the fifth word authenticates the pinned allocation generation");
    let ordinary = SUBSYSTEM.split("unsafe fn win32k_file_object_broker_call(")
        .nth(1).expect("control operation helper")
        .split("\nunsafe fn win32k_atom_broker_call(").next().unwrap();
    assert!(ordinary.contains("call_on4_raw") && !ordinary.contains("call_on5_raw"),
        "reference, dereference, wait, and related-device control operations stay four-word");
}

#[test]
fn device_name_ingress_parks_exact_physical_reply_before_pool_capture() {
    let service = function(ROOT, "service_win32k_file_object_request");
    assert!(named_input(&service, "generation"),
        "DEVICE_NAME ingress must receive its fifth request word");
    let mut service_calls = Calls::default();
    service_calls.visit_item_fn(&service);
    assert!(service_calls.0.iter().any(|call| call == "physical_win32k_provider"),
        "the physical provider source must be authenticated at ingress");
    let mut service_paths = Paths::default();
    service_paths.visit_item_fn(&service);
    assert!(service_paths.0.iter().any(|name| name == "W32_FILE_OBJECT_DEVICE_NAME"),
        "the five-word path is restricted to DEVICE_NAME");

    let owner = syn::parse_file(ROOT).expect("File object service parses").items.into_iter()
        .find_map(|item| match item {
            Item::Struct(row) if row.ident == "DeviceNameWork" => Some(row),
            _ => None,
        }).expect("one retained DEVICE_NAME work row");
    let fields: Vec<_> = owner.fields.iter().filter_map(|field| field.ident.as_ref())
        .map(ToString::to_string).collect();
    for identity in ["route", "dispatch", "reply", "token", "source", "packet", "generation"] {
        assert!(fields.iter().any(|field| field == identity),
            "retained DEVICE_NAME must own exact {identity}");
    }
    let submit = function(ROOT, "submit_device_name");
    let mut submit_calls = Calls::default();
    submit_calls.visit_item_fn(&submit);
    assert!(submit_calls.0.iter().any(|call| call == "park_retained_service"),
        "the original Reply must be parked before any pool attempt");
    assert!(!submit_calls.0.iter().any(|call| matches!(call.as_str(),
        "capture_provider_pool_packet" | "try_capture_root_provider_pool_packet_by_generation")),
        "root capture occurs only after work and Reply ownership are published");
    let branch = PUMP.split("} else if label == crate::win32k_subsystem::W32_FILE_OBJECT_LABEL")
        .nth(1).expect("File object pump branch")
        .split("} else if label == crate::win32k_subsystem::W32_DIRECTORY_LABEL")
        .next().unwrap();
    assert!(branch.contains("msg.m4") && branch.contains("service_wait_yields"),
        "a Busy DEVICE_NAME keeps the original physical Reply instead of sending one");
    assert!(branch.contains("pump_reply_recv4_into!"),
        "immediate control and terminal DEVICE_NAME replies keep four words");
}

#[test]
fn busy_exact_capture_never_enters_name_lookup_output_or_reply() {
    let advance = method(ROOT, "DeviceNameWork", "advance");
    let capture = match_on_call(&advance,
        "try_capture_root_provider_pool_packet_by_generation");
    let busy = arm_named(&capture, "BusyNoEffect");
    let mut calls = Calls::default();
    calls.visit_expr(&busy.body);
    for forbidden in ["lookup_native_routed_file_handle", "inspect_native_close_target",
        "file", "device", "try_publish_root_provider_pool_packet",
        "wake_file_object_device_name_service", "wake_service"] {
        assert!(!calls.0.iter().any(|call| call == forbidden),
            "Busy capture must retain the exact Call without {forbidden}");
    }
    let wrong_generation = arm_named(&capture, "InvalidIdentity");
    let mut paths = Paths::default();
    paths.visit_expr(&wrong_generation.body);
    assert!(paths.0.iter().any(|path| path == "STATUS_INVALID_HANDLE"),
        "a replacement allocation cannot enter DEVICE_NAME lookup");
}

#[test]
fn busy_publish_keeps_encoded_name_and_reply_until_acknowledgement() {
    let advance = method(ROOT, "DeviceNameWork", "advance");
    let mut all = Calls::default();
    all.visit_impl_item_fn(&advance);
    assert!(all.0.iter().any(|call| call == "try_publish_root_provider_pool_packet")
        && !all.0.iter().any(|call| call == "publish_provider_pool_packet"),
        "the captured lease and encoded name need a one-attempt publication");
    let publish = match_on_call(&advance, "try_publish_root_provider_pool_packet");
    let Expr::Call(publish_call) = publish.expr.as_ref() else {
        panic!("terminal publication must call the typed one-attempt helper");
    };
    assert_eq!(publish_call.args.len(), 2, "publication needs exact lease and encoded packet");
    let mut lease_names = Names::default();
    lease_names.visit_expr(&publish_call.args[0]);
    assert!(lease_names.0.iter().any(|name| name == "lease"),
        "publish must use the captured allocation lease, not an address-only lookup");
    let mut packet_names = Names::default();
    packet_names.visit_expr(&publish_call.args[1]);
    assert!(packet_names.0.iter().any(|name| matches!(name.as_str(),
        "packet" | "encoded" | "encoded_name")),
        "publish must use the prepared name bytes retained across Busy");
    let busy = arm_named(&publish, "BusyNoEffect");
    let mut busy_calls = Calls::default();
    busy_calls.visit_expr(&busy.body);
    for forbidden in ["lookup_native_routed_file_handle", "inspect_native_close_target",
        "wake_file_object_device_name_service", "wake_service"] {
        assert!(!busy_calls.0.iter().any(|call| call == forbidden),
            "Busy publish must retain the prepared name and Reply without {forbidden}");
    }
    assert!(all.0.iter().any(|call| call == "reconcile_retained_service_reply")
        && all.0.iter().any(|call| call == "retire_stopped_acknowledged_retained_service"),
        "only an acknowledged four-word Reply retires the exact physical owner");
}

#[test]
fn busy_device_name_is_a_timer_owner_and_blocks_false_quiesce() {
    assert!(TIMER.contains("service_sec_image::win32k_file_object_device_name_next_deadline()"),
        "the one-attempt Busy retry needs a real delay timer source");
    assert!(FLOW.contains("service_sec_image::win32k_file_object_device_name_has_outstanding()"),
        "a retained physical Reply must prevent all-live-waiting quiescence");
}

#[test]
fn live_device_name_waits_for_its_process_manager() {
    let deadline = function(ROOT, "device_name_next_deadline");
    let mut calls = Calls::default();
    calls.visit_item_fn(&deadline);
    assert!(calls.0.iter().any(|call| call == "section_create_handler_available"),
        "the live process lookup cannot be timed while the handler is absent");
    let drive = function(ROOT, "redrive_device_name");
    let mut drive_calls = Calls::default();
    drive_calls.visit_item_fn(&drive);
    assert!(drive_calls.0.iter().any(|call| call == "section_create_handler_available"),
        "maintenance must retain a live row until its process manager returns");
}
