//! A Start-thread File syscall may leave the root tail with its exact Call parked.
//! The later owner can change, but a newly acknowledged physical Reply must still
//! settle the original admission. Reusing the numeric Reply cap is not identity.

const TAIL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_tail.rs");
const NT: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_nt.rs");
const SYSCALL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall.rs");
const FILE: &str = include_str!("../../../components/ntos-executive/src/file_dispatch_handoff.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const TRACE: &str = include_str!("../../../components/ntos-executive/src/start_menu_latency_trace.rs");
const HOSTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");

fn braced_body<'a>(source: &'a str, anchor: &str) -> &'a str {
    let after_anchor = source.split_once(anchor).expect(anchor).1;
    let mut depth = 1;
    for (offset, byte) in after_anchor.bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &after_anchor[..offset]; }
            }
            _ => {}
        }
    }
    panic!("unclosed branch after {anchor}");
}

fn function<'a>(source: &'a str, signature: &str) -> &'a str {
    let after = source.split_once(signature).expect(signature).1;
    let (_, body) = after.split_once('{').expect("function body");
    braced_body(body, "")
}

fn must_precede(body: &str, first: &str, second: &str, reason: &str) {
    let first_at = body.find(first).unwrap_or_else(|| panic!("missing {first}: {reason}"));
    let second_at = body.find(second).unwrap_or_else(|| panic!("missing {second}: {reason}"));
    assert!(first_at < second_at, "{reason}");
}

fn exact_park_before(body: &str, later: &str, route: &str) {
    assert!(body.contains("if let Some(token) = sc.start_timing_token"),
        "{route} must use the token from this admitted syscall");
    must_precede(body, "start_menu_latency_trace::file_parked(token)", later,
        &format!("{route} must classify the successful park before reentry or redrive"));
}

#[test]
fn every_file_tail_handoff_classifies_the_exact_park_before_a_possible_reply() {
    let tail = function(TAIL, "unsafe fn syscall_tail(");
    let file_parked = function(TRACE, "pub(crate) fn file_parked(");
    assert!(file_parked.contains("if !wait_parked(token)"),
        "the shared File handoff must register only a successfully classified parked Call");

    let acquired = braced_body(tail, "if sc.synchronous_file_wait_parked {");
    exact_park_before(acquired, "finalize_service_loop_state(", "synchronous File acquisition");

    for (anchor, route) in [
        ("if let Some(transfer) = sc.transfer_native_file_target.take() {", "file target lookup"),
        ("if let Some(transfer) = sc.transfer_native_directory_open.take() {", "directory open"),
        ("if let Some(transfer) = sc.transfer_native_directory_effect.take() {", "directory effect"),
    ] {
        let outer = braced_body(tail, anchor);
        let accepted = braced_body(outer, "Ok(()) => {");
        exact_park_before(accepted, "receive(", route);
        let rejected = outer.split_once("Err(status) =>").expect("no-effect refusal stays direct").1;
        assert!(!rejected.contains("start_menu_latency_trace::file_parked(token)"),
            "{route} refusal must not invent a parked Call");
    }

    let published = braced_body(tail, "if let Some(published) = sc.published_file_io.take() {");
    let (before_redrive, after_redrive) = published.split_once("pending_file_io_redrive_all(")
        .expect("published File must redrive its completion owner");
    let classify = braced_body(before_redrive, "if wait_for_completion {");
    assert!(classify.contains("sc.start_timing_token.take()")
        && classify.contains("start_menu_latency_trace::abandon_unobserved(token)")
        && !published.contains("start_menu_latency_trace::file_parked(token)"),
        "a residual timing token at the tail must never recreate an earlier File park");
    let publication = NT.find("sc.published_file_io = file_dispatch_handoff::finish_after_inline_retirement(")
        .expect("File publication");
    let post_publication = &NT[publication..];
    must_precede(post_publication, "sc.observe_published_file_timing();",
        "redrive_global_post_syscall_work(", "register the observed File before post-work");
    let observe = function(SYSCALL, "unsafe fn observe_published_file_timing(");
    assert!(observe.contains("published.wait_for_completion")
        && observe.contains("self.start_timing_token.take()")
        && observe.contains("published.observe_start_timing(token)"),
        "only a waiting published File transfers the event-local token once");
    let exact_file = function(FILE, "unsafe fn observe_start_timing(");
    must_precede(exact_file, "self.waiting_pending()", "observe_published_file_park(",
        "revalidate the published File before observing its park");
    must_precede(exact_file, "pending_file_caller::caller(", "observe_published_file_park(",
        "use the original caller provenance");
    let exact_park = function(TRACE, "pub(crate) fn observe_published_file_park(");
    must_precede(exact_park, "hosted_file_reply_owner_snapshot(token.key)",
        "register_file_park(token, true)", "observe only the exact retained physical admission");
    assert!(after_redrive.contains("if wait_for_completion {")
        && after_redrive.contains("receive("),
        "the parked File caller must receive another event after redrive");

    let cleanup = braced_body(tail, "if let Some((pending, reservation)) = sc.transfer_file_cleanup_wait.take() {");
    let committed_cleanup = braced_body(cleanup,
        "if file_cleanup_wait_transfer(&mut nt_handler, pending, reservation) {");
    exact_park_before(committed_cleanup, "file_cleanup_redrive_all(", "File cleanup wait");

    let drain = braced_body(tail, "if let Some((pending, reservation)) = sc.transfer_file_irp_drain.take() {");
    exact_park_before(drain, "pending_file_io_redrive_all(", "File IRP drain");
}

#[test]
fn shared_hosted_status_reply_observes_physical_ack_with_full_admission_identity() {
    let client_reply = function(MAIN, "unsafe fn client_reply_on(");
    let hosted = braced_body(client_reply,
        "if spawn_hosts::shared_ingress::owner::runtime::owns_hosted_reply(reply_cptr) {");
    assert!(hosted.contains("start_menu_latency_trace::"),
        "a parked File Reply must reach the Start timing observer through the shared send seam");
    assert!(hosted.contains("reply_hosted_observed(") || hosted.contains("client_reply_on_observed("),
        "the diagnostic path must request a typed receipt from the physical hosted Reply");
    assert!(hosted.contains("reply_hosted("),
        "ordinary hosted Replies must retain their existing fast path");

    let observed = function(HOSTED, "pub(crate) unsafe fn reply_hosted_observed(");
    assert!(observed.contains("reply_hosted_inner(") && observed.contains("true"),
        "the observed wrapper must use the same physical Reply implementation");
    let inner = function(HOSTED, "unsafe fn reply_hosted_inner(");
    assert!(inner.contains("HandoffKey::new(row.binding, call.admission_key())"),
        "the receipt must include the retained Call's binding and admission, not its cap alone");
    assert!(inner.contains("HostedReplyTimingReceipt::AlreadyAcknowledged")
        && inner.contains("HostedReplyTimingReceipt::NewlyAcknowledged"),
        "an idempotent Reply must not be mistaken for a new physical acknowledgement");

    let token = TRACE.split_once("struct StartCallTimingToken {")
        .expect("value-only exact timing token").1;
    assert!(token.split_once('}').expect("token body").0.contains("HandoffKey"),
        "the timing row must retain the full physical key across a File park");
    let send_result = function(TRACE, "pub(crate) fn reply_send_result(");
    assert!(send_result.contains("NewlyAcknowledged(key) if key == token.key"),
        "a cap reused by a different admission or binding must not confirm the old row");
    assert!(send_result.contains("AlreadyAcknowledged")
        && send_result.contains("UnverifiedDelivered")
        && send_result.contains("Refused"),
        "only a newly acknowledged exact Call may contribute confirmed timing");
}

#[test]
fn retry_and_apc_reply_shapes_cannot_be_reported_as_terminal_file_statuses() {
    let status = function(MAIN, "unsafe fn reply_parked_syscall(");
    assert!(status.contains("client_reply_on(reply_cptr, 1, status"),
        "one-word parked File replies carry an NTSTATUS");
    let retry = function(MAIN, "unsafe fn reply_parked_syscall_retry(");
    assert!(retry.contains("retry.length()") && retry.contains("retry.words()"),
        "retry replies carry a wider reentry envelope");
    let apc = include_str!("../../../components/ntos-executive/src/current_apc.rs");
    assert!(apc.contains("client_reply_on(cap, 0, 0, 0, 0, 0)"),
        "current APC sends have no NTSTATUS word");

    let hosted = braced_body(function(MAIN, "unsafe fn client_reply_on("),
        "if spawn_hosts::shared_ingress::owner::runtime::owns_hosted_reply(reply_cptr) {");
    assert!(hosted.contains("msginfo == 1") || hosted.contains("msginfo != 1"),
        "only a one-word status Reply may be classified Terminal or Pending; retry/APC must remain unclassified");
}

#[test]
fn pre_tail_file_apc_retires_unclassifiable_start_timing_before_the_tail_park() {
    let nt = function(NT, "unsafe fn syscall_nt_route(");
    let acquired = braced_body(nt, "if synchronous_file_wait_park(waiter, reservation) {");
    must_precede(acquired,
        "reconcile_user_apc_file_wait(&mut nt_handler, waiter_tid)",
        "if !apc_interrupted {",
        "the immediate APC check runs before the ordinary File wait tail");
    let interrupted = braced_body(acquired, "if apc_interrupted {");
    assert!(interrupted.contains("sc.start_timing_token.take()")
        && interrupted.contains("start_menu_latency_trace::abandon_unobserved(token)"),
        "a pre-tail APC send has no one-word status and must retire only its diagnostic row");
}

#[test]
fn cutoff_reports_each_exact_parked_file_owner_before_retiring_its_timing_key() {
    let cutoff = function(TRACE, "fn finish_call_timing(");
    must_precede(cutoff,
        "print_cutoff_open_file_census(owner, badge, request_dispatch_id, at_100ns)",
        ".finish(",
        "the exact open File rows must be observed before the timing span is finished");
    must_precede(cutoff,
        "print_cutoff_open_file_census(owner, badge, request_dispatch_id, at_100ns)",
        "PARKED_CALL_TOKENS",
        "the full physical handoff keys must remain available for cutoff attribution");

    let census = function(TRACE, "fn print_cutoff_open_file_census(");
    assert!(census.contains(".open_calls_snapshot(owner, badge, request_dispatch_id, at_100ns)"),
        "cutoff must read only the exact owner, badge and Start request");
    assert!(census.contains("OpenCallPhase::HandlerParked"),
        "only a File Call parked across the handoff may be attributed to the retained Reply");
    assert!(census.contains("candidate.call == observation.token")
        && census.contains("candidate.key"),
        "the open timing row must join to its full retained CallToken and HandoffKey");
    assert!(census.contains("exact.next().is_some()"),
        "duplicate timing keys must produce an unknown observation, not a guessed owner");
    assert!(census.contains("hosted_file_reply_owner_snapshot(token.key)"),
        "the diagnostic must query the physical Call owner by its full key");
    assert!(census.contains("elapsed_100ns"),
        "each open File row must report monotonic age at the cutoff");
    for effect in ["reply_hosted(", "reply_on(", "reply_owned(",
        "finish_acknowledged(", "settle_parked(", "abandon_unobserved("] {
        assert!(!census.contains(effect), "cutoff census must not enter {effect}");
    }

    let owner = function(HOSTED, "pub(crate) unsafe fn hosted_file_reply_owner_snapshot(");
    assert!(HOSTED.contains("hosted_file_reply_owner_snapshot(\n    key: HandoffKey<"),
        "the native query must accept the full binding and admission identity");
    let retain = function(HOSTED, "pub(super) unsafe fn retain(");
    assert!(retain.contains("let admission = call.admission_key();")
        && retain.contains("admission,")
        && HOSTED.contains("admission: ExternalAdmissionKey,"),
        "the original admission must survive checked Free as immutable row provenance");
    assert!(owner.contains("CALLS")
        && owner.contains("row.binding == key.binding()")
        && owner.contains("row.admission == key.admission()")
        && owner.contains("classify_exact_hosted_reply_owner(key,"),
        "the native query must classify only the exact original binding and admission");
    let phase = function(HOSTED, "fn hosted_file_reply_owner_phase(");
    assert!(phase.contains("call.admission_key() == row.admission")
        && phase.contains("row.recycled.as_ref()")
        && phase.contains("row.released"),
        "retained, recycled and released states need distinct read-only observations");
    assert!(owner.contains("call.is_acknowledged()"),
        "ACK state must come from the retained physical Call, not its numeric Reply");
    assert!(census.contains("PhysicalOwner::Recycled")
        && census.contains("PhysicalOwner::Released")
        && census.contains("PhysicalOwner::Absent")
        && census.contains("PhysicalOwner::Duplicate"),
        "cutoff must distinguish a completed row from an absent or duplicate row");
    for effect in ["reply_hosted(", "reply_on(", "reply_owned(",
        "finish_acknowledged(", "query_component_reply_binding("] {
        assert!(!owner.contains(effect), "read-only owner query must not enter {effect}");
    }
}

#[test]
fn successful_physical_recycle_retires_only_its_exact_unobserved_timing_token() {
    let recycle = function(HOSTED, "pub(super) unsafe fn recycle_completed(");
    must_precede(recycle, ".insert_pending(",
        "start_menu_latency_trace::physical_call_recycled(",
        "the timing token must retire only after the replacement pool accepts the Reply");
    must_precede(recycle, ".map_err(|_| Error::Reply)?;",
        "start_menu_latency_trace::physical_call_recycled(",
        "a failed pool transfer must retain the timing token");
    must_precede(recycle, "start_menu_latency_trace::physical_call_recycled(",
        "*record = None;",
        "the exact key must be observed before the native row is removed");
    assert!(recycle.contains("HandoffKey::new(row.binding, row.admission)"),
        "the native retirement key must include binding and original admission");

    let retired = function(TRACE, "pub(crate) fn physical_call_recycled(");
    assert!(retired.contains("unique_parked_token(key)"));
    let select = function(TRACE, "fn unique_parked_token(");
    assert!(select.contains("candidate.key == key"),
        "a reused numeric Reply with a different binding or admission must not select a token");
    assert!(select.contains("exact.next().is_some()"),
        "duplicate diagnostic keys must refuse attribution");
    assert!(retired.contains("abandon_unobserved(token)"),
        "a removed Call without a typed timing receipt frees capacity as unobserved");
    for effect in ["reply_hosted(", "reply_on(", "reply_owned(", "finish_acknowledged("] {
        assert!(!retired.contains(effect), "retirement cannot enter the guest Reply path: {effect}");
    }
}
