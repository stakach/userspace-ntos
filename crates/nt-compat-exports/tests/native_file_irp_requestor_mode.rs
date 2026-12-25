//! A File IRP names the mode its request came from (#1145).

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const PARKED_OPEN: &str =
    include_str!("../../../components/ntos-executive/src/native_file_target_open_work.rs");
const SET: &str = include_str!("../../../components/ntos-executive/src/exec_hosted_file_set.rs");
const OWNERS: &str =
    include_str!("../../../components/ntos-executive/src/hosted_file_owners.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const LEDGER: &str =
    include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect(signature);
    let rest = &source[start..];
    &rest[..rest.find("\n    }\n").expect("method end")]
}

#[test]
fn a_request_carries_the_mode_of_its_service_call() {
    assert!(body(HANDLER, "unsafe fn hosted_file_native_caller(")
        .contains("self.hosted_file_caller(self.current_previous_mode)"));
    assert!(body(HANDLER, "unsafe fn hosted_file_caller(")
        .contains("capture_native_handle_caller(caller.thread(), access_mode(requestor_mode))"));
    let handle = HANDLER.find("self.with_previous_mode(ctx.previous_mode, |handler|").unwrap();
    assert!(HANDLER[handle..].trim_start().contains("handler.handle_service(ctx, args, out)"));
    assert!(LEDGER.contains("prepare_projected_owned_reference(irp, caller.mode(),"));
}

#[test]
fn a_parked_open_is_sent_again_in_its_first_mode() {
    assert!(PARKED_OPEN
        .contains("handler.with_previous_mode(work.previous_mode, |handler| match work.kind"));
}

#[test]
fn requests_the_io_manager_makes_for_itself_are_kernel_requests() {
    assert!(body(HANDLER, "unsafe fn hosted_file_kernel_caller(")
        .contains("ProcessorMode::KernelMode"));
    assert!(body(HANDLER, "fn reserve_unpublished_hosted_file_lifecycle(")
        .contains("self.hosted_file_kernel_caller()?"));
    assert!(!SET.contains("hosted_file_native_caller()"));
    assert_eq!(SET.matches("hosted_file_kernel_caller()").count(), 2);
}

/// KVM 51844416947: the owner kept a user-mode caller, which cannot be retained as a kernel
/// requestor, so every open served by a separate driver was refused.
#[test]
fn the_owner_acts_as_the_kernel_and_only_the_irp_names_the_user() {
    let reserve = &OWNERS[OWNERS.find("\nfn reserve(").unwrap()..];
    let recapture = reserve.find("caller.original_thread(), AccessMode::KernelMode)").unwrap();
    assert!(recapture < reserve.find("pm.reference_native_requestor(caller)").unwrap());
    assert!(LAUNCH.contains(
        "caller.restricted_to(hosted_file_owners::requestor_mode(IrpId(canonical_irp_id)))"
    ));
}
