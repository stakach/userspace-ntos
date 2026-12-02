//! The IRQ worker's packet words are claims. Only the root's active target-dispatch grant may
//! authorize a projected IRP bind before the source ledger publishes a caller packet.

use syn::visit::Visit;

const BROKER: &str = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const READ_CAPTURE: &str = include_str!("../../../components/ntos-executive/src/hosted_read_capture.rs");
const SOURCE_LEDGER: &str = include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");
const PS_CONTEXT: &str = include_str!("../../../components/ntos-executive/src/driver_ps_context.rs");
const FORWARD_PROJECTION: &str = include_str!("../../../components/ntos-executive/src/hosted_forward_projection.rs");
const FORWARD_OWNERS: &str = include_str!("../../../components/ntos-executive/src/hosted_irq_forward_owners.rs");
const FILE_DISPATCH: &str = include_str!("../../../components/ntos-executive/src/hosted_file_dispatch.rs");

fn function<'a>(source: &'a syn::File, name: &str) -> &'a syn::ItemFn {
    source.items.iter().find_map(|item| match item {
        syn::Item::Fn(function) if function.sig.ident == name => Some(function),
        _ => None,
    }).unwrap_or_else(|| panic!("missing native function {name}"))
}

fn method<'a>(source: &'a syn::File, name: &str) -> &'a syn::ImplItemFn {
    source.items.iter().find_map(|item| match item {
        syn::Item::Impl(item) => item.items.iter().find_map(|method| match method {
            syn::ImplItem::Fn(method) if method.sig.ident == name => Some(method),
            _ => None,
        }),
        _ => None,
    }).unwrap_or_else(|| panic!("missing broker method {name}"))
}

fn is_step_cursor(expr: &syn::Expr) -> bool {
    let syn::Expr::Field(field) = expr else { return false };
    matches!((&*field.base, &field.member),
        (syn::Expr::Path(path), syn::Member::Named(member))
            if path.path.is_ident("step") && member == "cursor")
}

#[derive(Default)]
struct Calls {
    ordered: Vec<String>,
    paths: Vec<String>,
    bind_receives_exact_cursor: bool,
    bind_kind_branch: bool,
    lane_ack_kind: bool,
    typed_lane_reply: bool,
    worker_grant_claim: bool,
    source_publish: bool,
    source_plain_release: bool,
}

impl<'ast> Visit<'ast> for Calls {
    fn visit_pat(&mut self, pat: &'ast syn::Pat) {
        let variant = match pat {
            syn::Pat::Struct(value) => value.path.segments.last(),
            syn::Pat::Path(value) => value.path.segments.last(),
            _ => None,
        };
        if let Some(variant) = variant {
            self.paths.push(variant.ident.to_string());
        }
        syn::visit::visit_pat(self, pat);
    }

    fn visit_expr_field(&mut self, field: &'ast syn::ExprField) {
        self.worker_grant_claim |= matches!((&*field.base, &field.member),
            (syn::Expr::Path(path), syn::Member::Named(member))
                if path.path.is_ident("command") && member == "grant");
        syn::visit::visit_expr_field(self, field);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let name = call.method.to_string();
        if name == "publish" {
            self.source_publish |= matches!(&*call.receiver,
                syn::Expr::Field(field) if matches!((&*field.base, &field.member),
                    (syn::Expr::Path(path), syn::Member::Named(member))
                        if path.path.is_ident("self") && member == "source"));
        }
        if name == "release" {
            self.source_plain_release |= matches!(&*call.receiver,
                syn::Expr::Field(field) if matches!((&*field.base, &field.member),
                    (syn::Expr::Path(path), syn::Member::Named(member))
                        if path.path.is_ident("self") && member == "source"));
        }
        if name == "bind_projected_irp_service" {
            self.bind_receives_exact_cursor = call.args.first().is_some_and(is_step_cursor);
        }
        self.ordered.push(name);
        syn::visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            if let Some(name) = path.path.segments.last() {
                self.ordered.push(name.ident.to_string());
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        if let Some(part) = path.path.segments.last() {
            self.paths.push(part.ident.to_string());
        }
        self.bind_kind_branch |= path.path.segments.last()
            .is_some_and(|part| part.ident == "BindProjectedIrp");
        self.lane_ack_kind |= path.path.segments.last()
            .is_some_and(|part| part.ident == "CallDriverAcknowledge");
        self.typed_lane_reply |= path.path.segments.iter()
            .any(|part| part.ident == "HostedForwardLaneReply");
        syn::visit::visit_expr_path(self, path);
    }
}

#[test]
fn irq_live_read_publication_reconciles_pin_before_entry_and_routes_typed_results() {
    let source = syn::parse_file(BROKER).expect("native broker parses");
    let mut calls = Calls::default();
    calls.visit_block(&method(&source, "call_driver_service").block);
    let ordered = [
        "admit_call_driver", "pin_admitted_forward", "publish", "root_publish_irp",
        "reconcile_forward_publication", "retain_forwarded_irp", "drive_dispatch",
    ];
    let positions: Vec<_> = ordered.iter().map(|name| calls.ordered.iter().position(|call| call == name)
        .unwrap_or_else(|| panic!("live READ path must call {name}"))).collect();
    assert!(positions.windows(2).all(|pair| pair[0] < pair[1]),
        "source pin and durable row must precede target entry");
    for disposition in ["NoEntry", "EnteredTerminal", "EnteredPending", "Uncertain"] {
        assert!(calls.paths.iter().any(|path| path == disposition),
            "target result {disposition} requires an explicit owner transition");
    }
    assert!(calls.ordered.iter().any(|call| call == "rollback_published_no_entry"),
        "certified target NoEntry must retire its accepted source and target owners");
    assert!(calls.ordered.iter().any(|call| call == "settle_inline_read")
        && calls.ordered.iter().any(|call| call == "settle_pending_read"),
        "genuine terminal and pending returns have distinct canonical settlement");
}

#[test]
fn irq_projected_bind_receives_the_exact_root_service_cursor() {
    let source = syn::parse_file(BROKER).expect("native broker parses");
    let mut calls = Calls::default();
    calls.visit_block(&method(&source, "continue_service_step").block);
    assert!(calls.bind_kind_branch,
        "only the BindProjectedIrp service may enter the projected caller bind handler");
    assert!(calls.bind_receives_exact_cursor,
        "continue_service_step must pass step.cursor, including its parent dispatch token");
}

#[test]
fn irq_projected_bind_checks_root_grant_before_source_registration() {
    let source = syn::parse_file(BROKER).expect("native broker parses");
    let handler = method(&source, "bind_projected_irp_service");
    let has_cursor = handler.sig.inputs.iter().any(|input| match input {
        syn::FnArg::Typed(arg) => matches!(&*arg.pat, syn::Pat::Ident(name)
            if name.ident == "cursor"),
        _ => false,
    });
    assert!(has_cursor, "handler must retain the exact service cursor");

    let mut calls = Calls::default();
    calls.visit_block(&handler.block);
    let checked = calls.ordered.iter().position(|call| call == "matches")
        .expect("root-owned HostedIrqProjectedTargetGrant must match cursor and packet claims");
    let registered = calls.ordered.iter().position(|call| call == "register_projected_irq")
        .expect("authorized lane bind must enter the source ledger's IRQ registration");
    assert!(checked < registered,
        "root dispatch grant must match before op6 or any target packet effect");
    assert!(!calls.ordered.iter().any(|call| call == "projected_registration"),
        "the lane cannot use the primary pump's active-transfer owner");
    let ledger = syn::parse_file(SOURCE_LEDGER).expect("source ledger parses");
    let mut registration = Calls::default();
    registration.visit_block(&function(&ledger, "register_projected_irq").block);
    let precheck = registration.ordered.iter().position(|call| call == "precheck_projected_irq")
        .expect("IRQ registration must precheck exact target node and packet");
    let projected = registration.ordered.iter().position(|call| call == "prepare_projected_irq_requestor")
        .expect("IRQ registration must retain the authenticated requestor");
    let published = registration.ordered.iter().position(|call| call == "register_projected_packet")
        .expect("IRQ registration must enter shared physical packet publication");
    assert!(precheck < projected && projected < published,
        "physical precheck precedes PM effects and shared publication");
    for boundary in ["precheck_projected_irq", "register_projected_packet"] {
        let mut physical = Calls::default();
        physical.visit_block(&function(&ledger, boundary).block);
        assert!(physical.ordered.iter().any(|call| call == "projected_registration_packet"),
            "{boundary} must validate the target packet's physical owner");
    }
}

#[test]
fn irq_projected_bind_records_exact_ticket_before_worker_reply() {
    let source = syn::parse_file(BROKER).expect("native broker parses");
    let mut calls = Calls::default();
    calls.visit_block(&method(&source, "bind_projected_irp_service").block);
    let registered = calls.ordered.iter().position(|call| call == "register_projected_irq")
        .expect("op6 must register the exact packet");
    let retained = calls.ordered.iter().position(|call| call == "record_projected_packet")
        .expect("the durable row must own the returned ticket and generation");
    let restored = calls.ordered.iter().position(|call| call == "restore")
        .expect("the root row must be restored before the worker receives its reply");
    assert!(registered < retained && retained < restored,
        "the physical ticket must be retained before any target MajorFunction can run");
}

#[test]
fn irq_projected_graph_release_uses_root_authenticated_lane_control() {
    let driver = syn::parse_file(DRIVER).expect("native driver parses");
    let mut release = Calls::default();
    release.visit_block(&function(&driver, "release_pending_irp_graph_component").block);
    assert!(release.ordered.iter().any(|call| call == "projected_graph_control_request")
        && !release.ordered.iter().any(|call| call == "call_on4_raw"),
        "target graph release must use one transport selector, never a raw primary fallback");
    for name in ["source_irp_release_disposition", "retained_caller_source_pin"] {
        let mut path = Calls::default();
        path.visit_block(&function(&driver, name).block);
        assert!(path.ordered.iter().any(|call| call == "projected_graph_control_request")
            && !path.ordered.iter().any(|call| call == "call_on4_raw"),
            "{name} must use the same typed lane selector for op11/12");
    }
    let mut selector = Calls::default();
    selector.visit_block(&function(&driver, "projected_graph_control_request").block);
    let lane = selector.ordered.iter().position(|call| call == "projected_graph_control_lane")
        .expect("active target IRQ lane must be selected first");
    let primary = selector.ordered.iter().position(|call| call == "call_on4_raw")
        .expect("ordinary pump graph release remains available off lane");
    assert!(lane < primary, "lane release must not fall into primary pump RPC first");
    let mut adapter = Calls::default();
    adapter.visit_block(&function(&driver, "projected_graph_control_lane").block);
    assert!(adapter.ordered.iter().any(|call| call == "hosted_irq_lane_request"),
        "active target IRP uses a typed lane request, not raw primary service opcodes");

    let broker = syn::parse_file(BROKER).expect("native broker parses");
    let mut root = Calls::default();
    root.visit_block(&method(&broker, "projected_irp_graph_control_service").block);
    assert!(root.ordered.iter().any(|call| call == "permits_projected_graph_release")
        && root.ordered.iter().any(|call| call == "permits_projected_pin_query"),
        "root row must authorize exact ticket or bound packet claims before graph effects");
    assert!(root.ordered.iter().any(|call| call == "projected_graph_control_irq"),
        "source ledger must use target instance physical identity, never a pump channel");
}

#[test]
fn irq_call_driver_revalidates_and_pins_exact_source_before_target_publication() {
    let source = syn::parse_file(BROKER).expect("native broker parses");
    let mut calls = Calls::default();
    calls.visit_block(&method(&source, "call_driver_service").block);
    let admitted = calls.ordered.iter().position(|call| call == "admit_call_driver")
        .expect("the lane source packet must be admitted");
    let pinned = calls.ordered.iter().position(|call| call == "pin_admitted_forward")
        .expect("root must relookup ticket and pin the admitted generation");
    let published = calls.ordered.iter().position(|call| call == "root_publish_irp")
        .expect("target dispatch must be published with an owned source pin");
    assert!(admitted < pinned && pinned < published,
        "source ticket and allocation must be retained before target effects");
}

#[test]
fn irq_forward_owner_survives_session_until_exact_source_ack() {
    let source = syn::parse_file(BROKER).expect("native broker parses");
    let mut call_driver = Calls::default();
    call_driver.visit_block(&method(&source, "call_driver_service").block);
    assert!(call_driver.ordered.iter().any(|call| call == "retain_forwarded_irp"),
        "root must move the accepted source, target pins, requestor and dispatch owner into a durable row before returning to the source lane");

    let mut ack = Calls::default();
    ack.visit_block(&method(&source, "acknowledge_forwarded_irp_service").block);
    for required in ["source_row_index", "acknowledge_source", "retire", "retire_after_ack"] {
        assert!(ack.ordered.iter().any(|call| call == required),
            "source ACK must resolve exact retained ownership before physical retirement: {required}");
    }

    let mut dispatch = Calls::default();
    dispatch.visit_block(&method(&source, "execute_service").block);
    assert!(dispatch.lane_ack_kind
        && dispatch.ordered.iter().any(|call| call == "acknowledge_forwarded_irp_service"),
        "the typed CallDriverAcknowledge service must reach the durable row handler");
}

#[test]
fn irq_late_terminal_reads_the_exact_projected_physical_owner_before_root_transition() {
    let ledger = syn::parse_file(SOURCE_LEDGER).expect("source ledger parses");
    let mut verify = Calls::default();
    verify.visit_block(&function(&ledger, "verify_projected_irq_terminal").block);
    for required in [
        "caller_projections", "caller_terminal_ready_unlocked", "projected_node",
        "lock", "hosted_instance_pool_lock",
    ] {
        assert!(verify.ordered.iter().any(|call| call == required),
            "late completion must revalidate exact op6 row and physical packet before root effects: {required}");
    }
    let source_lock = verify.ordered.iter().position(|call| call == "lock").unwrap();
    let pool_lock = verify.ordered.iter().position(|call| call == "hosted_instance_pool_lock").unwrap();
    assert!(source_lock < pool_lock, "late target terminal must keep source-to-pool lock order");

    let owners = syn::parse_file(FORWARD_OWNERS).expect("root forward owners parse");
    let mut scan = Calls::default();
    scan.visit_block(&function(&owners, "reconcile_pending_forwarded_irps").block);
    let physical = scan.ordered.iter().position(|call| call == "verify_projected_irq_terminal")
        .expect("root must verify physical target completion");
    let owner = scan.ordered.iter().position(|call| call == "observe_verified_late_target_terminal")
        .expect("root must transition only the matching retained Pending owner");
    assert!(physical < owner, "numeric ticket words cannot mint a terminal transition");
}

#[test]
fn irq_pending_owner_scans_after_canonical_publication_before_delivery_wake() {
    let driver = syn::parse_file(DRIVER).expect("native driver parses");
    let mut pump = Calls::default();
    pump.visit_block(&function(&driver, "pump_io_manager").block);
    let published = pump.ordered.iter().position(|call| call == "pump_with_report")
        .expect("the normal provider poll publishes the exact canonical completion");
    let reconciled = pump.ordered.iter().position(|call| call == "reconcile_pending_forwarded_irps")
        .expect("root must scan its retained IRQ rows after provider publication");
    assert!(published < reconciled,
        "a target terminal cannot be inferred before the canonical provider poll");
    assert!(pump.paths.iter().any(|path| path == "FILE_IO_DELIVERY_RETRY_PENDING"),
        "a reconciled source terminal must wake the existing File delivery owner");

    let owners = syn::parse_file(FORWARD_OWNERS).expect("root forward owners parse");
    let mut scan = Calls::default();
    scan.visit_block(&function(&owners, "reconcile_pending_forwarded_irps").block);
    let physical = scan.ordered.iter().position(|call| call == "verify_projected_irq_terminal")
        .expect("only exact op6 physical terminal evidence can advance a Pending row");
    let canonical = scan.ordered.iter().position(|call| call == "prepare_pending_terminal")
        .expect("the retained canonical Pending owner must be settled, not dropped");
    let transition = scan.ordered.iter().position(|call| call == "observe_verified_late_target_terminal")
        .expect("root must preserve exact Pending-to-terminal owner order");
    assert!(physical < canonical && canonical < transition,
        "physical proof and canonical completion must precede source-visible terminal ownership");
    let mut preparation = Calls::default();
    preparation.visit_block(&method(&owners, "prepare_pending_terminal").block);
    assert!(preparation.ordered.iter().any(|call| call == "prepare_external_file_irp_completion"),
        "canonical Pending owner must move into the manager's exact completion invocation");
}

#[test]
fn irq_late_source_terminal_retires_canonical_output_only_after_real_backend_ack() {
    let owners = syn::parse_file(FORWARD_OWNERS).expect("root forward owners parse");
    let mut terminal = Calls::default();
    terminal.visit_block(&method(&owners, "settle_pending_source_terminal").block);
    for required in [
        "begin_external_file_irp_copy", "finish_external_file_irp_copy",
        "begin_external_file_irp_acknowledgement", "finish_pending_acknowledgement",
    ] {
        assert!(terminal.ordered.iter().any(|call| call == required),
            "late source terminal must retain exact copy/ACK owner through {required}");
    }
    let mut retirement = Calls::default();
    retirement.visit_block(&method(&owners, "finish_pending_acknowledgement").block);
    let ack = retirement.ordered.iter().position(|call| call == "finish_external_file_irp_completion")
        .unwrap();
    let source = retirement.ordered.iter().position(|call| call == "publish_canonical_output_to_source")
        .unwrap();
    assert!(ack < source, "provider ACK must settle before source-visible output publication");

    let mut scan = Calls::default();
    scan.visit_block(&function(&owners, "reconcile_pending_forwarded_irps").block);
    assert!(scan.ordered.iter().any(|call| call == "awaits_pending_source_publication")
        && scan.ordered.iter().any(|call| call == "settle_pending_source_terminal")
        && scan.ordered.iter().any(|call| call == "publish_source_terminal"),
        "root scan must reconcile source only after target terminal and source phase-3 ACK");
}

#[test]
fn irq_late_copy_and_ack_retain_entered_yielded_provider_controls() {
    let owners = syn::parse_file(FORWARD_OWNERS).expect("retained IRQ owners parse");
    let mut late = Calls::default();
    late.visit_block(&method(&owners, "settle_pending_source_terminal").block);
    assert!(late.ordered.iter().any(|call| call == "copy_kept_exact")
        && late.ordered.iter().any(|call| call == "acknowledge_kept_exact")
        && late.ordered.iter().any(|call| call == "collect"),
        "an entered-yielded COPY or ACK must retain its backend ticket until exact collection");
    assert!(!late.ordered.iter().any(|call| call == "copy" || call == "acknowledge"),
        "the delayed IRQ owner must not use the non-retaining control adapter");

    let dispatch = syn::parse_file(FILE_DISPATCH).expect("File control adapter parses");
    for adapter in ["copy_kept_exact", "acknowledge_kept_exact"] {
        let mut calls = Calls::default();
        calls.visit_block(&function(&dispatch, adapter).block);
        assert!(calls.ordered.iter().any(|call| call == "control_kept_exact_storage"),
            "{adapter} must preserve the entered native pump and exact backend ticket");
    }
}

#[test]
fn irq_nested_callback_keeps_the_exact_forward_slot_reserved() {
    let owners = syn::parse_file(FORWARD_OWNERS).expect("root forward owners parse");
    let mut admission = Calls::default();
    admission.visit_block(&function(&owners, "reserve").block);
    assert!(admission.ordered.iter().any(|call| call == "matches_source_identity")
        && admission.ordered.iter().any(|call| call == "matches_canonical")
        && admission.paths.iter().any(|path| path == "is_vacant"),
        "nested forwarding must see an in-flight source/canonical identity and use only a vacant slot");
    let mut source = Calls::default();
    source.visit_block(&function(&owners, "source_row_index").block);
    let mut target = Calls::default();
    target.visit_block(&function(&owners, "target_row_index").block);
    assert!(source.ordered.iter().any(|call| call == "matches_source_lane")
        && target.ordered.iter().any(|call| call == "matches_target"),
        "a nested callback must distinguish an in-flight exact row from a missing row");
    let mut restore = Calls::default();
    restore.visit_block(&function(&owners, "restore").block);
    let mut retire = Calls::default();
    retire.visit_block(&function(&owners, "retire").block);
    assert!(restore.ordered.iter().any(|call| call == "restore")
        && retire.ordered.iter().any(|call| call == "retire"),
        "only exact row restoration or terminal retirement may clear the busy slot");
}

#[test]
fn irq_pending_copy_and_ack_keep_the_original_completion_storage_owner() {
    let broker = syn::parse_file(BROKER).expect("root broker parses");
    let mut publish = Calls::default();
    publish.visit_block(&method(&broker, "call_driver_service").block);
    let capture = publish.ordered.iter().position(|call| call == "capture_exact_completion_store")
        .expect("root must capture exact route and storage identities before target publication");
    let publication = publish.ordered.iter().position(|call| call == "root_publish_irp").unwrap();
    assert!(capture < publication, "storage owner must be recorded before native target effects");

    let owners = syn::parse_file(FORWARD_OWNERS).expect("root forward owners parse");
    let mut pending = Calls::default();
    pending.visit_block(&method(&owners, "settle_pending_source_terminal").block);
    assert!(pending.ordered.iter().any(|call| call == "copy_kept_exact")
        && pending.ordered.iter().any(|call| call == "acknowledge_kept_exact"),
        "every Pending COPY/ACK turn must use the retained exact completion store");
    assert!(!pending.ordered.iter().any(|call| call == "copy_kept" || call == "acknowledge_kept"),
        "old driver-ID lookup may resolve a replacement provider");

    let dispatch = syn::parse_file(FILE_DISPATCH).expect("File control adapter parses");
    for adapter in ["copy_kept_exact", "acknowledge_kept_exact"] {
        let mut calls = Calls::default();
        calls.visit_block(&function(&dispatch, adapter).block);
        assert!(calls.ordered.iter().any(|call| call == "control_kept_exact_storage"),
            "{adapter} must check exact route/storage identity before any provider effect");
        assert!(!calls.ordered.iter().any(|call| call == "instance_by_driver_id"),
            "{adapter} must not re-resolve a mutable driver ID");
    }
}

#[test]
fn irq_mpr_later_native_terminal_is_marked_after_local_finish_and_scanned_exactly() {
    let driver = syn::parse_file(DRIVER).expect("native driver parses");
    let mut local = Calls::default();
    local.visit_block(&function(&driver, "finish_driver_local_irp").block);
    let free = local.ordered.iter().position(|call| call == "free_irp_with_disposition")
        .expect("local finish must learn whether the exact source free was deferred");
    let marker = local.ordered.iter().position(|call| call == "publish_driver_local_terminal")
        .expect("a later MPR terminal needs a post-finish native receipt");
    assert!(free < marker, "callback IoFreeIrp before MPR cannot mint a terminal receipt");

    let ledger = syn::parse_file(SOURCE_LEDGER).expect("source ledger parses");
    let mut verify = Calls::default();
    verify.visit_block(&function(&ledger, "verify_held_source_terminal").block);
    assert!(verify.ordered.iter().any(|call| call == "driver_local_terminal_completed")
        && verify.ordered.iter().any(|call| call == "matches"),
        "root must match exact ticket/allocation and the post-unwind marker");

    let owners = syn::parse_file(FORWARD_OWNERS).expect("forward owners parse");
    let mut scan = Calls::default();
    scan.visit_block(&function(&owners, "reconcile_pending_forwarded_irps").block);
    for required in ["awaits_verified_held_source_terminal", "verify_held_source_terminal",
        "observe_verified_held_source_terminal", "acknowledge_pending_source_lane",
        "acknowledge_source", "retire_after_ack", "retire"] {
        assert!(scan.ordered.iter().any(|call| call == required),
            "bounded root scan must keep MPR owner until exact {required}");
    }
}

#[test]
fn irq_pending_terminal_phase_two_requires_post_finish_physical_receipt_even_without_iofreeirp() {
    let ledger = syn::parse_file(SOURCE_LEDGER).expect("source ledger parses");
    let mut finish = Calls::default();
    finish.visit_block(&function(&ledger, "finish_native_local_completion").block);
    assert!(finish.ordered.iter().any(|call| call == "mark_driver_local_terminal"),
        "native Terminal finish must mint an exact source-ledger receipt");
    assert!(!finish.ordered.iter().any(|call| call == "deferred_free_requested"),
        "a Terminal callback can finish without IoFreeIrp; free request is not terminal authority");

    let owners = syn::parse_file(FORWARD_OWNERS).expect("forward owners parse");
    let mut scan = Calls::default();
    scan.visit_block(&function(&owners, "reconcile_pending_forwarded_irps").block);
    for required in ["verify_pending_source_terminal", "observe_verified_pending_source_terminal",
        "acknowledge_pending_source_lane", "acknowledge_source", "retire_after_ack"] {
        assert!(scan.ordered.iter().any(|call| call == required),
            "Pending source phase 2 must consume exact {required} before retirement");
    }
    let position = |name| scan.ordered.iter().position(|call| call == name).unwrap();
    assert!(position("verify_pending_source_terminal")
        < position("observe_verified_pending_source_terminal")
        && position("observe_verified_pending_source_terminal")
            < position("acknowledge_pending_source_lane")
        && position("acknowledge_pending_source_lane") < position("acknowledge_source")
        && position("acknowledge_source") < position("retire_after_ack"),
        "root must verify physical source finish before lane ACK, phase 2, and owner release");
}

#[test]
fn irq_phase_two_retirement_consumes_deferred_source_free_and_exact_pool_ticket() {
    let owners = syn::parse_file(FORWARD_OWNERS).expect("forward owners parse");
    let mut phase_two = Calls::default();
    phase_two.visit_block(&method(&owners, "retire_after_ack").block);
    assert!(phase_two.ordered.iter().any(|call| call == "release_after_terminal"),
        "phase-2 must retire the deferred physical source through its exact pool and ledger ticket");
    assert!(!phase_two.source_plain_release,
        "plain unpin leaks an IoFreeIrp request made during the source callback");

    let capture = syn::parse_file(READ_CAPTURE).expect("source capture parses");
    let mut release = Calls::default();
    release.visit_block(&method(&capture, "release_after_terminal").block);
    assert!(release.ordered.iter().any(|call| call == "release_owned"),
        "the move-only capture must reconcile its exact source allocation");
    let mut owned = Calls::default();
    owned.visit_block(&method(&capture, "release_owned").block);
    assert!(owned.ordered.iter().any(|call| call == "release_forward_terminal"),
        "terminal source release must follow the owner-specific root ledger path");

    let ledger = syn::parse_file(SOURCE_LEDGER).expect("source ledger parses");
    let mut native = Calls::default();
    native.visit_block(&function(&ledger, "release_pending_terminal_inner").block);
    for required in ["finish_driver_forward_after_terminal", "hosted_instance_pool_free_unlocked",
        "retire", "release_hosted_caller_terminal_pin"] {
        assert!(native.ordered.iter().any(|call| call == required),
            "driver deferred free and caller projection must each settle at exact {required}");
    }
}

#[test]
fn irq_published_no_entry_reconciles_source_canonical_and_target_owners() {
    let source = syn::parse_file(READ_CAPTURE).expect("READ capture parses");
    let mut source_calls = Calls::default();
    source_calls.visit_block(&method(&source, "rollback_published_no_entry").block);
    assert!(source_calls.ordered.iter().any(|call| call == "rollback_unentered_forward_pin"),
        "certified NoEntry must consume the accepted source pin exactly once");
    assert!(source_calls.ordered.iter().any(|call| call == "accept_no_effect_publication"),
        "certified NoEntry must release the separately retained source File and target");

    let owners = syn::parse_file(FORWARD_OWNERS).expect("durable IRP owners parse");
    let mut calls = Calls::default();
    calls.visit_block(&method(&owners, "rollback_published_no_entry").block);
    let exact = calls.ordered.iter().position(|call| call == "matches_acknowledged_dispatch")
        .expect("target pool bank must match the exact acknowledged dispatch token");
    let canonical = calls.ordered.iter().position(|call| call == "finish_not_entered_canonical")
        .expect("both no-entry paths must share canonical NotEntered settlement");
    let source = calls.ordered.iter().position(|call| call == "rollback_published_no_entry")
        .expect("accepted source pin must be reconciled after canonical NotEntered");
    assert!(exact < canonical && canonical < source);
    let mut canonical_calls = Calls::default();
    canonical_calls.visit_block(&method(&owners, "finish_not_entered_canonical").block);
    assert!(canonical_calls.ordered.iter().any(|call| call == "finish_external_file_irp")
        && canonical_calls.ordered.iter().any(|call| call == "discard_prepared_external_file_irp"),
        "canonical NotEntered preparation must be finished and discarded before owner release");
    assert!(calls.ordered.iter().any(|call| call == "retire_after_no_entry"),
        "both exact target pool allocations retire only after certified NoEntry");
}

#[test]
fn irq_source_accepts_only_owned_terminal_or_pending_and_acknowledges_exact_token() {
    let source = syn::parse_file(DRIVER).expect("native driver launch parses");
    let mut calls = Calls::default();
    calls.visit_block(&function(&source, "lane_call_driver").block);
    for required in ["decode", "complete_hosted_irp_with_owner", "hosted_irq_lane_request"] {
        assert!(calls.ordered.iter().any(|call| call == required),
            "lane CallDriver must use typed reply and source-local completion: {required}");
    }
    assert!(calls.lane_ack_kind,
        "source completion must send an exact typed ACK before releasing root ownership");
    assert!(calls.typed_lane_reply,
        "accepted status requires a nonzero root-owned token before source mutation");
}

#[test]
fn irq_read_capture_consumes_the_pre_admitted_source_pin_once() {
    let source = syn::parse_file(READ_CAPTURE).expect("READ capture parses");
    let capture = function(&source, "capture_admitted");
    assert!(capture.sig.inputs.iter().any(|arg| match arg {
        syn::FnArg::Typed(arg) => match &*arg.ty {
            syn::Type::Path(path) => path.path.segments.last()
                .is_some_and(|segment| segment.ident == "HostedForwardSourcePin"),
            _ => false,
        },
        _ => false,
    }), "READ capture must consume the exact broker pin as an owner");
    let mut calls = Calls::default();
    calls.visit_block(&capture.block);
    assert!(!calls.ordered.iter().any(|call| call == "pin" || call == "pin_admitted_forward"),
        "capturing after broker admission must not acquire a second source pin");
}

#[test]
fn irq_forward_requestor_duplicates_the_checked_source_owner() {
    let source = syn::parse_file(SOURCE_LEDGER).expect("source ledger parses");
    let duplicate = function(&source, "duplicate_forward_requestor");
    assert!(duplicate.sig.inputs.iter().any(|arg| match arg {
        syn::FnArg::Typed(arg) => match &*arg.ty {
            syn::Type::Reference(reference) => matches!(&*reference.elem,
                syn::Type::Path(path) if path.path.segments.last()
                    .is_some_and(|segment| segment.ident == "HostedForwardSourcePin")),
            _ => false,
        },
        _ => false,
    }), "forwarded requestor must be selected from an already held exact source pin");
    let mut calls = Calls::default();
    calls.visit_block(&duplicate.block);
    let checked = calls.ordered.iter().position(|call| call == "checked_current_header")
        .expect("the source witness and complete header must be checked");
    let copied = calls.ordered.iter().position(|call| call == "duplicate_native_irp_requestor")
        .expect("the held source PM reference must be duplicated for the target");
    assert!(checked < copied, "no raw ETHREAD recapture may precede source authentication");
    assert!(!calls.ordered.iter().any(|call| call == "reference_native_irp_requestor"),
        "forwarding may not recapture a caller after its original thread exits");
}

#[test]
fn irq_target_projects_referenced_requestor_bodies_without_live_caller_recapture() {
    let source = syn::parse_file(PS_CONTEXT).expect("Ps context parses");
    let project = function(&source, "project_irp_referenced_caller");
    let mut calls = Calls::default();
    calls.visit_block(&project.block);
    for required in ["checked_process_body_for_apc_environment", "thread_body",
        "grant_referenced_body"] {
        assert!(calls.ordered.iter().any(|call| call == required),
            "target needs a mapped, validated retained body: {required}");
    }
    assert!(!calls.ordered.iter().any(|call| call == "validate_native_handle_caller"),
        "a held source IRP may outlive its originating thread's runnable caller handle");
}

#[test]
fn irq_target_pool_pin_adapter_exposes_exact_physical_allocation_identity() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"),
        "/../../components/ntos-executive/src/hosted_irq_irp_pool.rs");
    let source = std::fs::read_to_string(path).expect("dedicated target IRP pool owner exists");
    let source = syn::parse_file(&source).expect("target IRP pool owner parses");
    let adapter = source.items.iter().find_map(|item| match item {
        syn::Item::Impl(item) if item.trait_.as_ref().is_some_and(|(_, path, _)| {
            path.segments.last().is_some_and(|segment| segment.ident == "HostedIrqIrpPoolPin")
        }) => Some(item),
        _ => None,
    }).expect("native target pin implements the tested runtime bank contract");
    let identity = adapter.items.iter().find_map(|item| match item {
        syn::ImplItem::Fn(method) if method.sig.ident == "allocation_identity" => Some(method),
        _ => None,
    }).expect("bank pin exposes physical allocation identity");
    let mut fields = Vec::new();
    struct FieldVisitor<'a>(&'a mut Vec<String>);
    impl<'ast> Visit<'ast> for FieldVisitor<'_> {
        fn visit_expr_field(&mut self, field: &'ast syn::ExprField) {
            if let syn::Member::Named(name) = &field.member {
                self.0.push(name.to_string());
            }
            syn::visit::visit_expr_field(self, field);
        }
    }
    FieldVisitor(&mut fields).visit_block(&identity.block);
    assert!(fields.iter().any(|field| field == "component_address")
        && fields.iter().any(|field| field == "pool_generation"),
        "two receipts on one physical allocation must share its address+generation identity");
}

#[test]
fn irq_forward_prepares_the_canonical_request_without_recapturing_a_live_caller() {
    let source = syn::parse_file(FORWARD_PROJECTION).expect("forward projection parses");
    let prepare = method(&source, "prepare_irq");
    assert!(!prepare.sig.inputs.iter().any(|arg| match arg {
        syn::FnArg::Typed(arg) => matches!(&*arg.ty,
            syn::Type::Path(path) if path.path.segments.last()
                .is_some_and(|segment| segment.ident == "NativeHandleCaller")),
        _ => false,
    }), "a source-backed IRQ invocation cannot depend on a runnable caller");
    let mut calls = Calls::default();
    calls.visit_block(&prepare.block);
    assert!(calls.ordered.iter().any(|call| call == "prepare"),
        "IRQ and primary dispatch must use the same ExternalFileIrpDispatchPolicy contract");
    assert!(!calls.ordered.iter().any(|call| call == "dispatch_primary"
        || call == "reference_native_requestor"),
        "preparing a checked forwarded IRP must not enter the primary pump or recapture its thread");
}

#[test]
fn irq_target_routine_comes_from_the_exact_registered_driver_object() {
    let source = syn::parse_file(BROKER).expect("native broker parses");
    let route = function(&source, "irq_target_irp_route");
    let mut calls = Calls::default();
    calls.visit_block(&route.block);
    for required in ["hosted_driver_device_route_by_device_id_for_irp",
        "hosted_pool_allocation_exec_va"] {
        assert!(calls.ordered.iter().any(|call| call == required),
            "root must derive the target device and MajorFunction from exact registration: {required}");
    }
}

#[test]
fn irq_inline_read_settles_the_canonical_owner_before_source_publication() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"),
        "/../../components/ntos-executive/src/hosted_irq_forward_owners.rs");
    let source = std::fs::read_to_string(path).expect("durable IRQ IRP owner exists");
    let source = syn::parse_file(&source).expect("durable IRQ IRP owner parses");
    let mut calls = Calls::default();
    calls.visit_block(&method(&source, "settle_inline_read").block);
    let finished = calls.ordered.iter().position(|call| call == "finish_external_file_irp")
        .expect("target return must settle its exact canonical invocation");
    let retired = calls.ordered.iter().position(|call| call == "retire_external_file_irp_terminal")
        .expect("synchronous canonical terminal must yield owned output bytes");
    let published = calls.ordered.iter().position(|call| call == "publish_canonical_output_to_source")
        .expect("source IoStatus/output must follow exact canonical retirement");
    assert!(finished < retired && retired < published,
        "source may observe only a genuinely retired canonical terminal and its owned output");
    let mut source_tail = Calls::default();
    source_tail.visit_block(&method(&source, "publish_canonical_output_to_source").block);
    assert!(source_tail.source_publish,
        "shared inline/Pending publication must write through the retained pinned source capture");
}

#[test]
fn irq_bind_authenticates_the_root_dispatch_grant_before_packet_registration() {
    let source = syn::parse_file(BROKER).expect("native broker parses");
    let handler = method(&source, "bind_projected_irp_service");
    let mut calls = Calls::default();
    calls.visit_block(&handler.block);
    assert!(!calls.ordered.iter().any(|call| call == "lane_driver"),
        "a root-issued IrpDispatch grant is not a connection or DPC grant");
    let row = calls.ordered.iter().position(|call| call == "target_row_index")
        .expect("exact active target row must authorize this bind");
    let registered = calls.ordered.iter().position(|call| call == "register_projected_irq")
        .expect("only the authenticated row may register the projected packet");
    assert!(row < registered, "native registration must follow row authentication");
    assert!(calls.worker_grant_claim && calls.ordered.iter().any(|call| call == "grant"),
        "bind must compare the worker's grant to the root-published dispatch grant");
}

#[test]
fn irq_unpublished_read_rolls_back_canonical_and_exact_pins_before_refusal() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"),
        "/../../components/ntos-executive/src/hosted_irq_forward_owners.rs");
    let source = std::fs::read_to_string(path).expect("durable IRQ IRP owner exists");
    let source = syn::parse_file(&source).expect("durable IRQ IRP owner parses");
    let mut calls = Calls::default();
    calls.visit_block(&method(&source, "rollback_unpublished_read").block);
    for required in ["finish_not_entered_canonical", "retire_unpublished",
        "rollback_unpublished_admitted", "release"] {
        assert!(calls.ordered.iter().any(|call| call == required),
            "unpublished source/canonical/pool owners require exact no-effect cleanup: {required}");
    }
    let mut canonical = Calls::default();
    canonical.visit_block(&method(&source, "finish_not_entered_canonical").block);
    for required in ["finish_external_file_irp", "discard_prepared_external_file_irp"] {
        assert!(canonical.ordered.iter().any(|call| call == required),
            "shared NotEntered settlement must perform {required}");
    }
    assert!(!calls.ordered.iter().any(|call| call == "retire_after_ack"),
        "a never-published target cannot manufacture a terminal ACK");
}

#[test]
fn irq_pending_read_retains_canonical_owner_without_source_terminal() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"),
        "/../../components/ntos-executive/src/hosted_irq_forward_owners.rs");
    let source = std::fs::read_to_string(path).expect("durable IRQ IRP owner exists");
    let source = syn::parse_file(&source).expect("durable IRQ IRP owner parses");
    let mut calls = Calls::default();
    calls.visit_block(&method(&source, "settle_pending_read").block);
    assert!(calls.ordered.iter().any(|call| call == "finish_external_file_irp"),
        "a genuine pending target must transfer its canonical invocation to the I/O Manager");
    assert!(!calls.ordered.iter().any(|call| call == "publish"
        || call == "retire_after_ack"),
        "target pending and transport ACK cannot publish source output or release its pin");
}

#[test]
fn admitted_read_pin_must_cross_publication_and_no_effect_reconciliation() {
    let source = syn::parse_file(READ_CAPTURE).expect("native READ capture parses");
    for required in ["take_admitted_publication_pin", "accept_published_pin",
        "rollback_unpublished_admitted"] {
        let _ = method(&source, required);
    }
    let mut rollback = Calls::default();
    rollback.visit_block(&method(&source, "rollback_unpublished_admitted").block);
    assert!(rollback.ordered.iter().any(|call| call == "rollback_unentered_forward_pin"),
        "a never-published source must use the ledger's exact NoEffect reconciliation");
    let mut release = Calls::default();
    release.visit_block(&method(&source, "release_owned").block);
    assert!(release.ordered.iter().any(|call| call == "accepted_publication"),
        "an accepted source cannot be released before target terminal and exact source ACK");
}

#[test]
fn irq_root_publication_reconciles_exact_source_pin_before_durable_target_row() {
    let source = syn::parse_file(BROKER).expect("native broker parses");
    let mut calls = Calls::default();
    calls.visit_block(&method(&source, "call_driver_service").block);
    let at = |name: &str| calls.ordered.iter().position(|call| call == name)
        .unwrap_or_else(|| panic!("missing root source-backed publication operation {name}"));
    assert!(at("publish") < at("root_publish_irp")
        && at("root_publish_irp") < at("reconcile_forward_publication")
        && at("reconcile_forward_publication") < at("retain_forwarded_irp"),
        "the exact source pin must own target publication before the durable row can be installed");
}

#[test]
fn no_effect_publication_releases_capture_without_a_second_source_unpin() {
    let source = syn::parse_file(READ_CAPTURE).expect("native READ capture parses");
    let mut calls = Calls::default();
    calls.visit_block(&method(&source, "accept_no_effect_publication").block);
    assert!(calls.ordered.iter().any(|call| call == "release_capture_resources"),
        "the coordinator has already consumed the source pin; only File/target remain");
    assert!(!calls.ordered.iter().any(|call| call == "unpin"
        || call == "rollback_unentered_forward_pin"),
        "NoEffect reconciliation must unpin exactly once");
}
