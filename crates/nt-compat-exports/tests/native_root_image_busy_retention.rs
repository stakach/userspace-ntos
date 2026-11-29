//! The root image loader must preserve its exact attempt when the physical provider pool is
//! held by a suspended component. This supplements the source-executing atomic pool fixture:
//! these checks cover the native closure, GDI publication, and rollback ownership boundaries.

const IMAGE: &str = include_str!("../../../components/ntos-executive/src/win32k_image_loader.rs");
const CLOSURE: &str =
    include_str!("../../../components/ntos-executive/src/mounted_image_closure.rs");
const GDI: &str =
    include_str!("../../../components/ntos-executive/src/win32k_subsystem/gdi_images.rs");
const WORK: &str = include_str!("../../../components/ntos-executive/src/gdi_routed_image_work.rs");

fn between<'a>(source: &'a str, first: &str, next: &str) -> &'a str {
    let begin = source
        .find(first)
        .unwrap_or_else(|| panic!("missing native boundary: {first}"));
    let end = source[begin + first.len()..]
        .find(next)
        .map(|offset| begin + first.len() + offset)
        .unwrap_or_else(|| panic!("missing end of native boundary: {next}"));
    &source[begin..end]
}

fn ordered(source: &str, steps: &[&str]) {
    let mut rest = source;
    for step in steps {
        let at = rest
            .find(step)
            .unwrap_or_else(|| panic!("missing ordered step: {step}"));
        rest = &rest[at + step.len()..];
    }
}

#[test]
fn busy_keeps_the_same_demand_reservation_and_selected_map() {
    syn::parse_file(IMAGE).expect("native image loader parses");
    syn::parse_file(CLOSURE).expect("mounted closure parses");

    let reservation = between(
        IMAGE,
        "struct DemandReservation {",
        "static mut DEMAND_RESERVATIONS:",
    );
    for field in [
        "name:",
        "path:",
        "bytes:",
        "provider:",
        "image_owner:",
        "pml4:",
        "base:",
        "frames:",
    ] {
        assert!(
            reservation.contains(field),
            "reservation must retain exact {field} identity"
        );
    }

    let load = between(
        IMAGE,
        "unsafe fn load_snapshot(",
        "unsafe fn checked_image(",
    );
    ordered(
        load,
        &[
            "let prior_base =",
            "row.name == name",
            "row.pml4 == pml4",
            "row.provider == provider",
            "row.image_owner == image_owner",
            "row.frames == frames && row.path == path && row.bytes == bytes",
            "Some(row.base)",
            "None => DEMAND_NEXT",
            "reservations.push(DemandReservation",
            "DEMAND_NEXT = next",
            "let result = load_one_driver_result_with_catalog(",
            "if matches!(result, Err(LoadFailure::BusyNoEffect))",
            "return Err(LoadFailure::BusyNoEffect)",
            "reservations.remove(index)",
        ],
    );

    let advance = between(
        CLOSURE,
        "pub(crate) unsafe fn advance(",
        "fn dependencies_ready(",
    );
    ordered(
        advance,
        &[
            "self.pending_map.as_ref()",
            "LoadAction::Map(name.clone())",
            ".or_else(|| self.plan.next())",
            "Some(LoadAction::Map(name))",
            "self.pending_map = Some(name.clone())",
            "load_installed_from_catalog(",
            "Err(nt_pe_loader::load_failure::LoadFailure::BusyNoEffect) => ClosureStep::Wait",
            "Ok(_) =>",
            "self.pending_map = None",
            "self.mapped_effect = true",
            "self.plan.mapped(&name)",
        ],
    );
    let busy = between(
        advance,
        "Err(nt_pe_loader::load_failure::LoadFailure::BusyNoEffect) =>",
        "Err(error) =>",
    );
    assert!(
        !busy.contains("pending_map = None") && !busy.contains("plan.mapped("),
        "pre-effect Busy cannot consume the selected Map cursor"
    );
}

#[test]
fn busy_gdi_capacity_keeps_the_mapped_work_for_one_publication_retry() {
    syn::parse_file(GDI).expect("native GDI record table parses");
    syn::parse_file(WORK).expect("routed image owner parses");

    let capacity = between(
        GDI,
        "pub(super) unsafe fn ensure_gdi_driver_record_capacity(",
        "pub(crate) fn register_gdi_driver_image(",
    );
    assert!(capacity.contains("Result<(), RootPoolError>"));
    assert!(
        !capacity.contains("= allocate_root_provider_pool_allocation("),
        "GDI record growth must not spin behind a suspended component"
    );
    ordered(
        capacity,
        &[
            "let allocation = try_allocate_root_provider_pool_allocation(bytes)?",
            "owners.push(allocation)",
            "GDI_DRIVER_RECORDS_PTR.store(new_base",
            "GDI_DRIVER_RECORDS_CAP.store(new_cap",
        ],
    );

    let register = between(
        GDI,
        "pub(crate) fn register_gdi_driver_image(",
        "pub(super) fn registered_gdi_driver_record(",
    );
    assert!(register.contains("Result<bool, RootPoolError>"));
    ordered(
        register,
        &[
            "ensure_gdi_driver_record_capacity(required)?",
            "write_volatile(gdi_driver_record_ptr(base, len), record)",
            "GDI_DRIVER_RECORDS_LEN.store(required",
        ],
    );

    let acquire = between(
        WORK,
        "Phase::Acquire => match self.closure.advance(",
        "Phase::ReadyReply =>",
    );
    ordered(
        acquire,
        &[
            "ClosureStep::Mapped =>",
            "load_catalog_and_publish(",
            "else { return Step::Wait; }",
            "self.status = status",
            "self.module = module",
            "self.phase = Phase::ReadyReply",
        ],
    );
    assert!(
        !between(
            acquire,
            "ClosureStep::Mapped =>",
            "else { return Step::Wait; }"
        )
        .contains("self.phase = Phase::ReadyReply"),
        "post-map Busy must keep the mapped closure and Reply owner in Acquire"
    );
}

#[test]
fn quarantine_retries_only_the_exact_pool_busy_after_native_teardown() {
    syn::parse_file(IMAGE).expect("native image loader parses");

    let rollback = between(IMAGE, "unsafe fn rollback_known(", "fn image_identity(");
    ordered(
        rollback,
        &[
            "try_retire_root_provider_pool_allocation(backing.handle)",
            "Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) =>",
            "backing.pool_retire_busy = true",
            "Err(_) => false",
        ],
    );
    let invalid_retirement = rollback
        .split_once("Err(_) => false")
        .expect("non-Busy pool retirement is quarantined")
        .1;
    assert!(
        !invalid_retirement.contains("pool_retire_busy = true"),
        "indeterminate pool retirement cannot authorize replay"
    );

    let finished = between(
        IMAGE,
        "fn native_rollback_finished(",
        "unsafe fn rollback_known(",
    );
    for owner in [
        "exception_image.is_none()",
        "vspace_cap == 0",
        "frame_count == 0",
        "frames_created == 0",
        "exec_mapped == 0",
        "host_mapped == 0",
        "exec_maps.iter().all(|cap| *cap == 0)",
        "host_maps.iter().all(|cap| *cap == 0)",
    ] {
        assert!(
            finished.contains(owner),
            "native owner must be gone before pool retry: {owner}"
        );
    }

    let redrive = between(
        IMAGE,
        "pub(crate) unsafe fn redrive_quarantined(",
        "fn native_rollback_finished(",
    );
    ordered(
        redrive,
        &[
            "if backing.pool_retire_busy && native_rollback_finished(backing)",
            "try_retire_root_provider_pool_allocation(backing.handle)",
            "Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => {}",
            "Err(_) => backing.pool_retire_busy = false",
        ],
    );
    for replay in [
        "rollback_known(",
        "page_unmap_r(",
        "cnode_delete_recycle_r(",
    ] {
        assert!(
            !redrive.contains(replay),
            "uncertain native teardown cannot be replayed: {replay}"
        );
    }
}
