//! Native requestor ownership boundaries for #426. These inspect the actual export and
//! root service bodies; crate-only witness tests cannot establish native ordering.

use syn::visit::Visit;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");
const PS_CONTEXT: &str = include_str!("../../../components/ntos-executive/src/driver_ps_context.rs");
const BUGCHECK: &str = include_str!("../../../components/ntos-executive/src/provider_bugcheck.rs");

fn native_function<'a>(source: &'a str, start: &str, next: &str) -> &'a str {
    let first = source.find(start).unwrap_or_else(|| panic!("missing native {start}"));
    let end = source[first..].find(next).unwrap_or_else(|| panic!("missing boundary after {start}"));
    let function = &source[first..first + end];
    syn::parse_str::<syn::ItemFn>(function)
        .unwrap_or_else(|error| panic!("extract complete native {start}: {error}"));
    function
}

#[derive(Default)]
struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            if let Some(name) = path.path.segments.last() {
                self.0.push(name.ident.to_string());
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.0.push(call.method.to_string());
        syn::visit::visit_expr_method_call(self, call);
    }
}

fn calls(function: &str) -> Vec<String> {
    let item = syn::parse_str::<syn::ItemFn>(function).unwrap();
    calls_in_block(&item.block)
}

fn calls_in_block(block: &syn::Block) -> Vec<String> {
    let mut calls = Calls::default();
    calls.visit_block(block);
    calls.0
}

fn root_function(name: &str) -> syn::ItemFn {
    syn::parse_file(ROOT).expect("parse actual source IRP owner")
        .items.into_iter().find_map(|item| match item {
            syn::Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        }).unwrap_or_else(|| panic!("missing root-owned {name}"))
}

fn require_call(function: &str, name: &str) {
    assert!(calls(function).iter().any(|call| call == name),
        "native function must execute {name}, not merely mention it in a comment");
}

#[test]
fn built_ioctl_binds_the_written_thread_to_root_owned_requestor_lifetime() {
    let build = native_function(
        DRIVER,
        "extern \"win64\" fn s_io_build_device_io_control_request(",
        "\n/// `BOOLEAN IoCancelIrp(PIRP)`.",
    );
    let thread_write = build.find("write_unaligned((irp + 0x98)")
        .expect("IoBuildDeviceIoControlRequest publishes IRP.Thread");
    require_call(build, "call_on4");
    let bind = build.find("hosted_source_irp_ledger::BIND_REQUESTOR")
        .expect("typed root requestor bind operation");
    let return_irp = build.find("return irp;").expect("return bound IRP");
    assert!(thread_write < bind && bind < return_irp,
        "root must bind the actual IRP.Thread after writing it and before exposing the IRP");

    let root = root_function("bind_current_requestor");
    let effects = calls_in_block(&root.block);
    for effect in ["resolve", "project", "reserve_slot", "reference_native_irp_requestor",
        "bind_current_requestor_locked"] {
        assert!(effects.iter().any(|call| call == effect),
            "root bind must execute {effect}");
    }
    let reserve = effects.iter().position(|call| call == "reserve_slot").unwrap();
    let acquire = effects.iter().position(|call| call == "reference_native_irp_requestor").unwrap();
    let publish = effects.iter().position(|call| call == "bind_current_requestor_locked").unwrap();
    assert!(reserve < acquire && acquire < publish,
        "the move-only PM thread/process pair must be acquired before publishing its witness");
    let locked = root_function("bind_current_requestor_locked");
    let locked_effects = calls_in_block(&locked.block);
    for effect in ["registered", "allocation_unlocked", "bind_reserved"] {
        assert!(locked_effects.iter().any(|call| call == effect),
            "root publication must check {effect}");
    }
    assert!(calls_in_block(&root_function("service").block)
        .iter().any(|call| call == "bind_current_requestor"),
        "the authenticated source-IRP service must actually route the bind operation");
}

#[test]
fn attached_requestor_process_is_mapped_before_the_source_owner_locks() {
    let bind = root_function("bind_current_requestor");
    let calls = calls_in_block(&bind.block);
    let acquire = calls.iter().position(|name| name == "reference_native_irp_requestor")
        .expect("PM reference is acquired before provider publication");
    let project = calls.iter().position(|name| name == "project_irp_effective_process")
        .expect("attached EPROCESS must be projected before the source/pool locks");
    let publish = calls.iter().position(|name| name == "bind_current_requestor_locked")
        .expect("source/pool-locked witness publication");
    assert!(acquire < project && project < publish,
        "map the retained attached EPROCESS before publishing its source witness");

    let context = syn::parse_file(PS_CONTEXT).expect("parse driver Ps projection");
    let projection = context.items.into_iter().find_map(|item| match item {
        syn::Item::Fn(function) if function.sig.ident == "project_irp_effective_process" =>
            Some(function),
        _ => None,
    }).expect("focused effective-process projection");
    let effects = calls_in_block(&projection.block);
    for required in ["checked_process_body_for_apc_environment", "grant_referenced_body", "grant"] {
        assert!(effects.iter().any(|effect| effect == required),
            "effective projection must execute {required} for authenticated attached process");
    }
    assert!(!effects.iter().any(|effect| effect == "lock" || effect == "hosted_instance_pool_lock"),
        "provider mapping cannot run under source/pool locks");

    let rollback = root_function("release_unpublished_requestor");
    let cleanup = calls_in_block(&rollback.block);
    for required in ["release", "quarantine_reservation", "cancel_reservation", "report"] {
        assert!(cleanup.iter().any(|effect| effect == required),
            "failed pre-lock projection must preserve or release its exact PM owner with {required}");
    }
    assert!(calls.iter().any(|call| call == "release_unpublished_requestor"),
        "projection refusal must run the unpublished-owner cleanup before returning");
}

#[test]
fn successful_irp_reinitialization_clears_only_the_current_header_witness() {
    let mutation = native_function(
        ROOT,
        "fn mutate_local_irp_packet_inner(",
        "\n/// Perform the void export's effect",
    );
    require_call(mutation, "clear_current_requestor");
    let scsi_commit = mutation.find("packet.copy_from_slice(&staged);")
        .expect("SCSI reuse commits validated packet bytes");
    let scsi_return = mutation[scsi_commit..].find("return (STATUS_SUCCESS")
        .map(|offset| scsi_commit + offset).expect("SCSI reuse success");
    assert!(mutation[scsi_commit..scsi_return].contains("clear_current_requestor("),
        "SCSI reuse must clear after byte commit and before success, keeping old in-flight owner");

    let ordinary_result = mutation.find("match result {").expect("ordinary mutation result");
    let ordinary_success = mutation[ordinary_result..].find("Ok(()) =>")
        .map(|offset| ordinary_result + offset).expect("ordinary mutation success arm");
    let ordinary_failure = mutation[ordinary_success..].find("Err(_) =>")
        .map(|offset| ordinary_success + offset).expect("ordinary mutation failure arm");
    assert!(mutation[ordinary_success..ordinary_failure].contains("clear_current_requestor("),
        "IoInitializeIrp and IoReuseIrp must clear only after successful packet mutation");
    assert!(!mutation[ordinary_failure..].contains("clear_current_requestor("),
        "a failed packet mutation must leave its current requestor binding intact");

    let clear = root_function("clear_current_requestor");
    let effects = calls_in_block(&clear.block);
    for effect in ["clear_current"] {
        assert!(effects.iter().any(|call| call == effect),
            "clear current must execute {effect}");
    }
    require_call(&ROOT[ROOT.find("fn mutate_local_irp_packet(").unwrap()
        ..ROOT.find("\nfn mutate_local_irp_packet_inner(").unwrap()], "release_current_requestor");
}

#[test]
fn refused_requestor_release_cannot_replay_a_committed_irp_mutation() {
    let release = root_function("release_current_requestor");
    assert!(matches!(release.sig.output, syn::ReturnType::Default),
        "post-commit release cannot return a retryable failure status");
    let effects = calls_in_block(&release.block);
    let quarantine = effects.iter().position(|call| call == "quarantine_release")
        .expect("refused PM release retains its move-only owner");
    let terminal = effects.iter().position(|call| call == "report")
        .expect("refused PM release reports a fatal provider failure");
    assert!(quarantine < terminal, "retain owner before terminal report");

    let report = syn::parse_file(BUGCHECK).expect("parse provider fatal path")
        .items.into_iter().find_map(|item| match item {
            syn::Item::Fn(function) if function.sig.ident == "report" => Some(function),
            _ => None,
        }).expect("provider fatal report");
    assert!(matches!(report.sig.output,
        syn::ReturnType::Type(_, ref ty) if matches!(**ty, syn::Type::Never(_))),
        "provider report must never return to the void IRP export");

    let body = native_function(ROOT, "fn mutate_local_irp_packet(",
        "\nfn mutate_local_irp_packet_inner(");
    assert!(body.contains("if post_commit_fault") && body.contains("provider_bugcheck::report"),
        "a failed witness clear after byte commit must be terminal outside source/pool locks");
    let release_at = body.find("release_current_requestor")
        .expect("release outside source/pool locks");
    let result_at = body.rfind("result").expect("return original committed status");
    assert!(release_at < result_at, "a successful packet mutation returns its original result");

    let retirement = native_function(ROOT, "pub(super) fn retire_allocation(",
        "\nfn retire_allocation_inner(");
    assert!(retirement.contains("if post_commit_fault")
        && retirement.contains("provider_bugcheck::report"),
        "a failed witness extraction after native free must be terminal outside source/pool locks");
}

#[test]
fn deferred_retirement_keeps_requestor_owned_until_all_fallible_teardown_finishes() {
    for (outer_name, inner_name) in [
        ("retire_allocation", "retire_allocation_inner"),
        ("release_pending_terminal", "release_pending_terminal_inner"),
        ("release_pending_scsi_terminal", "release_pending_scsi_terminal_inner"),
    ] {
        let outer = root_function(outer_name);
        let outer_calls = calls_in_block(&outer.block);
        let inner_at = outer_calls.iter().position(|call| call == inner_name)
            .unwrap_or_else(|| panic!("{outer_name} must execute its guarded inner transition"));
        let report_at = outer_calls.iter().position(|call| call == "report")
            .unwrap_or_else(|| panic!("{outer_name} must report a committed refusal after its guards drop"));
        assert!(inner_at < report_at,
            "{outer_name} must report only after its guarded inner transition returns");

        let inner = root_function(inner_name);
        let inner_calls = calls_in_block(&inner.block);
        assert!(!inner_calls.iter().any(|call| call == "report"),
            "{inner_name} must never enter a nonreturning report while holding source/pool locks");
        let auxiliary_at = inner_calls.iter().rposition(|call| call == "retire")
            .unwrap_or_else(|| panic!("{inner_name} must retire auxiliary ownership"));
        let requestor_at = inner_calls.iter().position(|call| call == "take_retired_requestor")
            .unwrap_or_else(|| panic!("{inner_name} must extract the requestor reference"));
        assert!(auxiliary_at < requestor_at,
            "{inner_name} must keep the PM owner in its table slot until auxiliary retirement succeeds");
    }
}
