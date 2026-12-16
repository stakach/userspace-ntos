//! The diagnostic must follow real client copyback and retained completion, never a
//! provider result alone. These source contracts accompany the pure trace state tests.

const IMMEDIATE: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_win32k.rs");
const PARKED: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const CALLBACK: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const TRACE: &str = include_str!("../../../components/ntos-executive/src/explorer_text_paint_trace.rs");
const EXEC: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const SECTION: &str = include_str!("../../../components/ntos-executive/src/provider_mm_section_objects.rs");
const PROVIDER: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");

fn ordered(source: &str, steps: &[&str]) {
    let mut cursor = 0;
    for step in steps {
        let at = source[cursor..].find(step).unwrap_or_else(|| panic!("missing stage: {step}"));
        cursor += at + step.len();
    }
}

#[test]
fn immediate_char_arm_follows_exact_successful_client_copyback_and_arg_settlement() {
    let copyback = IMMEDIATE.split("if ok && !sc.redirected_user_callback && msg_returns_to_client {")
        .nth(1).expect("direct MSG copyback");
    ordered(copyback, &["direct_provider_output_len as usize == WIN32K_MSG_BYTES",
        "img_spawn::client_copyout_mapped(", "} else {",
        "published_keyboard_message(", "if explorer_gui_client {",
        "published_char_message(", "published_char_code_unit("]);
    ordered(IMMEDIATE, &["published_keyboard_message(",
        "crate::win32k_arg_capture::complete_dispatch(",
        "if ok && direct_outputs_settled && !sc.redirected_user_callback",
        "authenticated_handler_result == Some(st)",
        "if let Some(message) = published_keyboard_output {",
        "gui_keyboard_trace::immediate(",
        "if let Some(message) = published_char_output {",
        "explorer_text_paint_trace::arm("]);
    assert!(IMMEDIATE.contains("message, published_char_unit, dispatch_id"));
    assert!(IMMEDIATE.contains("wParam=<private>"));
}

#[test]
fn parked_char_arm_follows_all_copyouts_and_only_the_settled_return() {
    let completion = PARKED.split("unsafe fn process_completed_user_callback_outer_dispatch(")
        .nth(1).expect("parked completion");
    ordered(completion, &["message_dispatch_output_length_matches_result(",
        "img_spawn::client_copyout_mapped(", "published_keyboard_message(",
        "published_char_message(",
        "published_char_code_unit(",
        "win32k_staged_output::copy_back_completed(",
        "if output_effect != CompletedEffect::Settled {",
        "gui_keyboard_trace::retained(",
        "explorer_text_paint_trace::arm_retained(", "CompletedEffect::Settled"]);
    assert!(PARKED.contains("wParam=<private>"));
}

#[test]
fn callback_batch_uses_its_retained_dispatch_and_never_claims_pixels() {
    assert!(CALLBACK.contains("frame.dispatch_context().dispatch_id != request.dispatch_id"));
    assert!(CALLBACK.contains("observe_returned_user_callback_gdi_batch(completed_client, request.dispatch_id)"));
    assert!(TRACE.contains("An HDC is not an HWND"));
    assert!(TRACE.contains("phase=pre-dispatch kind=batch"));
    assert!(TRACE.contains("phase=pre-dispatch-geometry"));
    assert!(TRACE.contains("paint.viewport_origin"));
    assert!(TRACE.contains("paint.pdy_advances"));
    assert!(EXEC.contains("record.text.and_then(|(chars, start)|"));
    assert!(EXEC.contains("records.get(start as usize..end)"));
    assert!(TRACE.contains("phase=pre-dispatch-fidelity scope=same-caller-candidate"));
    assert!(TRACE.contains("fidelity.as_str()"));
    assert!(TRACE.contains("phase=pre-dispatch kind=direct"));
    assert!(TRACE.contains("phase=settled-result"));
    assert!(TRACE.contains("compare_exchange(false, true"));
}

#[test]
fn dc_preflight_reads_only_the_authenticated_clients_live_shared_entry() {
    let batch = TRACE.split("pub(crate) fn batch_pre(").nth(1).expect("batch trace");
    ordered(batch, &["client_key(client)", "capture(key, dispatch, now)",
        "TextTraceFidelity::Same", "preflight_candidate_dc(handler, client, hdc)",
        "phase=pre-dispatch-dc-preflight scope=shared-table"]);
    assert!(TRACE.contains("hosted_process_runtime_for_exact("));
    assert!(TRACE.contains("runtime.env_scratch_va.checked_add(0x1000) != Some(client.peb_mirror)"));
    assert!(TRACE.contains("runtime.scratch_base != client.scratch_base"));
    assert!(TRACE.contains("server_view_for_client_alias("));
    assert!(TRACE.contains("copy_published_client_alias_bytes("));
    assert!(SECTION.contains("mapping.view.size >= section.size"));
    assert!(SECTION.contains("if !cap.mapped || cap.uncertain || cap.slot == 0"));
    assert!(SECTION.contains("let chunk = (0x1000 - within).min(output.len() - copied)"));
    assert!(SECTION.contains("temporary_frame_alias::with_scratch_range("));
    assert!(TRACE.contains("preflight_gdi_dc_table_entry(hdc, pid, size, Some(first), Some(second))"));
    assert!(IMMEDIATE.contains("client, Some(nt_handler as *const ExecNtHandler)"));
    assert!(CALLBACK.contains("win32k_client_context_from_callback_client(client),\n        None,"));
}

#[test]
fn exact_owned_hdc_clip_box_is_read_after_batch_flush_before_end_paint() {
    // Pinned LiberNT source revision and the ReactOS reference name
    // GdiGetAppClipBox at 0x1042 with two arguments. The native wrapper must
    // also check the live provider table before invoking that slot.
    assert_eq!(core::mem::size_of::<[i32; 4]>(), 16);

    let dispatch = PROVIDER.split("let mut flushed_records = 0u32;")
        .nth(1).expect("user batch flush path")
        .split("trace_ntuser_real_return(").next().expect("provider dispatch boundary");
    ordered(dispatch, &["batch_witness_provider_pre(",
        "dispatch_gdi_batch_flush_callout(",
        "if user_origin && ssn == 0x1018 && flushed_records != 0",
        "transform_probe_hdc(", "probe_gdi_get_app_clip_box("]);

    let probe = PROVIDER.split("unsafe fn probe_gdi_get_app_clip_box(")
        .nth(1).expect("scoped GDI clip-box query")
        .split("unsafe fn ").next().expect("next provider helper");
    let resolver = PROVIDER.split("unsafe fn checked_registered_gdi_probe_handler(")
        .nth(1).expect("live registered GDI service resolver")
        .split("unsafe fn probe_gdi_world_to_device_transform(")
        .next().expect("resolver boundary");
    ordered(resolver, &["registered_win32k_service_metadata()",
        "registered_win32k_provider_argc(ssn) != Some(argc)",
        "WIN32K_CODE_VA", "service-handler-unavailable"]);
    ordered(probe, &["checked_registered_gdi_probe_handler(SSN_NT_GDI_GET_APP_CLIP_BOX, 2)",
        "current_kpcr_va()",
        "[i32; 4]", "call_win32k_pe("]);
    assert!(probe.contains("0x1042"), "registered amd64 GetAppClipBox slot");
    assert!(probe.contains("teb-context-changed"));
    assert!(probe.contains("Err("), "changed handler/TEB must refuse observation");
    assert!(probe.contains("as_mut_ptr() as u64"), "only a bounded local RECT crosses to win32k");

    let gate = TRACE.split("pub(crate) fn transform_probe_hdc(")
        .nth(1).expect("exact owned-HDC gate")
        .split("pub(crate) fn transform_probe_result(").next().expect("gate boundary");
    for check in ["owner.dispatch_id == dispatch", "owner.client_pi == probe.caller.pi",
        "owner.process_generation == probe.caller.process_generation",
        "owner.thread_id == probe.caller.tid", "owner.client_badge == probe.caller.badge",
        "probe.witness.hdc != 0", "witness == Some(probe.witness)"] {
        assert!(gate.contains(check), "missing exact owner guard: {check}");
    }
    assert!(TRACE.contains("phase=clip-box"));
    assert!(TRACE.contains("complexity"));
    assert!(TRACE.contains("rect"));
}

#[test]
fn post_flush_batch_observer_is_bounded_and_bound_to_the_same_provider_page() {
    let owner = PROVIDER.split("let authenticated_page_owner = ||")
        .nth(1).expect("provider page authority")
        .split("let mut flushed_records = 0u32;")
        .next().expect("batch boundary");
    ordered(owner, &["header.matches_dispatch_identity(",
        "let expected = nt_user_callback::ProviderPageIdentity",
        "current_provider_page_identity(expected, request)",
        "current != expected",
        "SH_REQ_CLIENT_TEB",
        "Some(current)"]);

    let dispatch = PROVIDER.split("let mut flushed_records = 0u32;")
        .nth(1).expect("user batch flush path")
        .split("let callback_flushes = ").next().expect("next dispatch stage");
    ordered(dispatch, &["let pre_page = crate::explorer_text_paint_trace::batch_witness_provider_pre(",
        "let status = dispatch_gdi_batch_flush_callout(",
        "if status == 0", "if let Some(pre_page) = pre_page",
        "batch_witness_provider_post(",
        "write_volatile((current_kpcr_va() + 0x30) as *mut u64, teb_context)"]);
    assert!(dispatch.contains("(current_kpcr_va() + 0x30) as *const u64) == client_teb"));

    let pre = TRACE.split("pub(crate) unsafe fn batch_witness_provider_pre(")
        .nth(1).expect("provider preflush witness")
        .split("pub(crate) unsafe fn batch_witness_provider_post(")
        .next().expect("provider postflush witness");
    assert!(pre.contains("GdiBatchSnapshotComparison::Same"));
    assert!(pre.contains("Some(owner)"));

    let post = TRACE.split("pub(crate) unsafe fn batch_witness_provider_post(")
        .nth(1).expect("provider postflush witness")
        .split("pub(crate) fn publish_begin_paint(")
        .next().expect("next trace stage");
    ordered(post, &["post_owner != Some(pre_page)",
        "snapshot.dispatch_id() != pre_page.dispatch_id",
        "snapshot.original_offset()",
        "TEB_GDI_TEB_BATCH_BUFFER",
        "snapshot.compare_post_flush(",
        "phase=batch-provider-post"]);
    assert!(post.contains("GdiBatchPostFlushComparison::PdyLost"));
    assert!(post.contains("GdiBatchPostFlushComparison::PayloadChanged"));
    assert!(post.contains("if !teb_unchanged"));
}

#[test]
fn bounded_surface_pixels_cross_only_the_exact_paint_probe_boundary() {
    // The pinned LiberNT amd64 table registers GdiGetPixel(HDC, INT, INT)
    // at 0x10c3. The provider may query its own DC, but only root may read
    // the executive's framebuffer mapping and compare pixel values.
    let dispatch = PROVIDER.split("let mut flushed_records = 0u32;")
        .nth(1).expect("user batch flush path")
        .split("trace_ntuser_real_return(").next().expect("provider dispatch boundary");
    ordered(dispatch, &["dispatch_gdi_batch_flush_callout(",
        "transform_probe_hdc(", "probe_gdi_dc_origin(", "probe_gdi_get_pixel(",
        "trace_selected_win32k_return("]);

    let origin = PROVIDER.split("unsafe fn probe_gdi_dc_origin(")
        .nth(1).expect("provider-local origin witness")
        .split("unsafe fn ").next().expect("next provider helper");
    assert!(origin.contains("0x1073"));
    assert!(origin.contains("checked_registered_gdi_probe_handler(SSN_NT_GDI_GET_DC_POINT, 3)"));
    assert!(origin.contains("GDI_GET_DC_ORG: u64 = 6"));
    assert!(origin.contains("let mut origin = [0i32; 2]"));
    assert!(origin.contains("origin.as_mut_ptr() as u64"));
    assert!(!origin.contains("FB_VADDR"));
    assert!(dispatch.contains("origin == permit.expected_origin"));
    assert!(dispatch.contains("identity_transform"));
    assert!(dispatch.contains("samples_in_clip"));

    let probe = PROVIDER.split("unsafe fn probe_gdi_get_pixel(")
        .nth(1).expect("scoped provider GetPixel query")
        .split("unsafe fn ").next().expect("next provider helper");
    assert!(probe.contains("0x10c3"));
    assert!(probe.contains("checked_registered_gdi_probe_handler(SSN_NT_GDI_GET_PIXEL, 3)"));
    assert!(probe.contains("teb-context-changed"));
    assert!(probe.contains("call_win32k_pe("));
    assert!(!probe.contains("FB_VADDR"), "provider cannot read root-only framebuffer mapping");
    assert!(PROVIDER.contains("matches!(clip, Ok((2, rect))"),
        "a complex region's bounding box does not prove samples are visible");

    let gate = TRACE.split("pub(crate) fn transform_probe_hdc(")
        .nth(1).expect("exact owned-HDC gate")
        .split("pub(crate) fn transform_probe_result(")
        .next().expect("gate boundary");
    for check in ["owner.dispatch_id == dispatch", "owner.client_pi == probe.caller.pi",
        "owner.process_generation == probe.caller.process_generation",
        "owner.thread_id == probe.caller.tid", "owner.client_badge == probe.caller.badge",
        "witness == Some(probe.witness)"] {
        assert!(gate.contains(check), "missing exact owner guard: {check}");
    }
    assert!(TRACE.contains("checked_surface_probe_points("));
    assert!(TRACE.contains("phase=surface-scanout"));
    assert!(TRACE.contains("SURFACE_SAMPLE_COUNT"));
}
