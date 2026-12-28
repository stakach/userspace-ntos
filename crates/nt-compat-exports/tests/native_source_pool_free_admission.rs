use syn::visit::Visit;

const LEDGER: &str =
    include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const ROUTING: &str =
    include_str!("../../../components/ntos-executive/src/hosted_source_retirement.rs");

fn function<'a>(file: &'a syn::File, name: &str) -> &'a syn::Block {
    file.items
        .iter()
        .find_map(|item| match item {
            syn::Item::Fn(item) if item.sig.ident == name => Some(&*item.block),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing function {name}"))
}

#[derive(Default)]
struct Facts {
    calls: Vec<String>,
    methods: Vec<String>,
    fields: Vec<String>,
}

impl<'ast> Visit<'ast> for Facts {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            if let Some(last) = path.path.segments.last() {
                self.calls.push(last.ident.to_string());
            }
        }
        syn::visit::visit_expr_call(self, call);
    }
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.methods.push(call.method.to_string());
        syn::visit::visit_expr_method_call(self, call);
    }
    fn visit_expr_field(&mut self, field: &'ast syn::ExprField) {
        if let syn::Member::Named(name) = &field.member {
            self.fields.push(name.to_string());
        }
        syn::visit::visit_expr_field(self, field);
    }
}

fn facts(body: &syn::Block) -> Facts {
    let mut result = Facts::default();
    result.visit_block(body);
    result
}

fn contains(items: &[String], name: &str) -> bool {
    items.iter().any(|item| item == name)
}

#[test]
fn ordinary_and_irq_retirement_share_the_same_admission_bridge() {
    let ledger = syn::parse_file(LEDGER).unwrap();
    assert!(contains(
        &facts(function(&ledger, "service")).calls,
        "retire_allocation"
    ));
    let driver = syn::parse_file(DRIVER).unwrap();
    assert!(contains(
        &facts(function(&driver, "service_hosted_irq_lane_pool_retirement")).calls,
        "retire_allocation"
    ));
    let routing = syn::parse_file(ROUTING).unwrap();
    assert!(contains(
        &facts(function(&routing, "retire")).calls,
        "request_past_pool_holder"
    ));
    let route = facts(function(&routing, "request"));
    assert!(contains(&route.calls, "hosted_irq_lane_service"));
    assert!(contains(&route.calls, "call_on4"));
    assert!(!contains(&route.calls, "pool_free"));
    assert!(!contains(
        &route.calls,
        "hosted_instance_pool_free_unlocked"
    ));
    assert!(contains(&facts(function(&driver, "s_ex_free_pool")).calls, "retire"));
    assert!(contains(&facts(function(&driver, "s_ex_free_pool")).calls, "pool_free_private"),
        "a block without root records costs no message");
    assert!(contains(
        &facts(function(&driver, "hosted_instance_pool_allocation_is_free_unlocked")).methods,
        "look_at"
    ), "the root marks what it may record");
    assert!(contains(&facts(function(&driver, "s_io_free_irp")).calls,
        "free_irp_with_disposition"));
    assert!(contains(&facts(function(&driver, "free_irp_with_disposition")).calls,
        "retire"));
}

#[test]
fn caller_ack_consumes_the_retired_requestor_once() {
    let source = syn::parse_file(LEDGER).unwrap();
    let ack = facts(function(&source, "consume_hosted_caller_ack"));
    assert!(contains(&ack.fields, "terminal_finished"),
        "the caller row remains until terminal retirement completes");
    assert!(contains(&ack.calls, "caller_acks"));
    assert!(contains(&ack.methods, "consume"),
        "the exact owner/node/ticket receipt must be consumed");
    assert!(contains(&ack.calls, "take_retired_requestor"),
        "requestor ownership moves only after verified source retirement");
    assert!(contains(&ack.methods, "swap_remove"),
        "remove the finished projection only after its exact ACK");
    assert!(contains(&ack.calls, "release_current_requestor"),
        "release the retained requestor outside the source lock");
}

/// #1182: a held pool is not a bad pointer. Root says so before it changed anything.
#[test]
fn a_held_pool_is_reported_before_any_effect() {
    let inner = &LEDGER[LEDGER.find("fn retire_allocation_inner(").unwrap()..];
    let refusal = inner.find("nt_hosted_runtime::HOSTED_POOL_BUSY").expect("busy status");
    for effect in ["defer_create_name_free_unlocked(", "prepare_driver_free(", "hosted_instance_pool_free_unlocked("] {
        assert!(refusal < inner.find(effect).unwrap(), "{effect}");
    }
}

/// A stopped driver thread that holds the pool must not make a projected Event look invalid: the
/// driver side ends the system for that answer.
#[test]
fn a_projected_event_does_not_depend_on_who_holds_the_pool() {
    let events =
        include_str!("../../../components/ntos-executive/src/hosted_driver_event_reference.rs");
    for needs_the_pool in [
        "capture_range_allocation",
        "hosted_instance_pool_allocation_exec_if_live",
        "release_temporary_pool_pin(",
    ] {
        assert!(!events.contains(needs_the_pool), "{needs_the_pool}");
    }
    // Making a body needs the pool, so the driver asks again. Freeing one happens after its last
    // owner is gone, so root asks again.
    let reference = events.split("extern \"win64\" fn reference_object_by_handle(").nth(1).unwrap()
        .split("pub(super) fn release_if_owned(").next().unwrap();
    assert!(reference.contains("request_past_pool_holder"));
    let drain = events.split("unsafe fn drain_lane_deletions(").nth(1).unwrap()
        .split("pub(crate) fn service(").next().unwrap();
    assert!(drain.find("RETIRING").unwrap() < drain.find("deletions.is_empty()").unwrap());
}
