//! #615: a Ps kernel job can park its own page on a direct source IOCTL terminal.
//! Its page belongs to the retained kernel-job runner, not to a Hosted ServiceWait frame.
//! The source Work must keep its validated ACK until that exact runner restores the page.

const SOURCE: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs"
);
const KERNEL: &str = include_str!(
    "../../../components/ntos-executive/src/kernel_provider_source_work.rs"
);
const PAGE: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_pending_dispatch.rs"
);

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    source.split_once(start).expect("source entry").1
        .split_once(end).expect("following source entry").0
}

#[test]
fn kernel_job_parks_an_exact_source_work_owner() {
    let park = between(
        KERNEL,
        "pub(super) unsafe fn park(",
        "/// Continue the receive half once.",
    );
    assert!(park.contains("bind_kernel_job_source_work("),
        "RED: park must bind the exact direct Work to the retained kernel job, so generic redrive cannot hand its ACK to a Hosted continuation");
    assert!(park.contains("park_kernel_job_publication("),
        "the kernel job still owns and lends its full page snapshot");
    assert!(!park.contains("publication.dispatch.dispatch_id != caller.dispatch().epoch()"),
        "RED: the win32k publication ID and provider service epoch are distinct identities; an equality check refused the live Ps exit callout");
}

#[test]
fn kernel_job_source_ack_waits_for_its_runner_page_restore() {
    let redrive = between(
        SOURCE,
        "unsafe fn redrive_one(handler: *mut ExecNtHandler, nested_ready_only: bool) -> bool {",
        "unsafe fn retire_released_monitor_arrays() -> bool {",
    );
    assert!(redrive.contains("work.kernel_job_owner"),
        "RED: direct redrive must distinguish a parked kernel-job owner from Hosted ServiceWait");
    let kernel_owner = redrive.find("work.kernel_job_owner.is_some()")
        .expect("the kernel job retains the ACK for its runner");
    let hosted_handoff = redrive.find("settle_direct_source_ioctl_terminal(")
        .expect("hosted direct handoff remains available");
    assert!(kernel_owner < hosted_handoff,
        "the kernel-job branch must bypass the Hosted ServiceWait page handoff");
    assert!(redrive.contains("settle_direct_source_ioctl_terminal("),
        "hosted direct handoff must remain available for hosted waits");

    let terminal = between(KERNEL, "pub(super) unsafe fn terminal(&self)",
        "/// A long-parked job is visible");
    let exact_terminal = between(KERNEL, "unsafe fn exact_source_terminal(",
        "impl ParkedSourceWork");
    assert!(terminal.contains("exact_source_terminal(")
        && exact_terminal.contains("kernel_job_source_work_page_ready("),
        "RED: terminal ACK alone is insufficient; the Work must have committed its Reply and resources and retained its validated receipt");

    let resume = between(KERNEL, "pub(super) unsafe fn resume(",
        "    let mut attempt = attempt;");
    let restored = resume.find("restore_kernel_job_publication(")
        .expect("the exact runner restores its parked full page");
    let retired = resume.find("retire_kernel_job_source_work(")
        .expect("RED: retire only the matching Work after its parent page has been restored");
    assert!(restored < retired,
        "the source Work must retain its validated ACK until the kernel job's full page is restored");
    assert!(resume.contains("begin_receive_after_source_work("),
        "the retained activation must grant the one receive continuation");
}

#[test]
fn kernel_job_handoff_checks_exact_work_and_caller_identity() {
    let bind = between(SOURCE, "pub(crate) unsafe fn bind_kernel_job_source_work(",
        "/// A refused page lend had no effect");
    for field in ["wait.route", "wait.dispatch", "wait.reply", "wait.token"] {
        assert!(bind.contains(field), "binding must check the exact source {field}");
    }
    assert!(bind.contains("caller.dispatch() != wait.dispatch")
        && bind.contains("work.nested_terminal_key()?"),
        "binding must retain the physical caller and full Work identity");

    let ready = between(SOURCE, "fn kernel_job_page_handoff_ready(",
        "/// Terminal ACK alone does not grant the runner its page");
    assert!(ready.contains("self.nested_terminal_key() == Some(key)")
        && ready.contains("self.kernel_job_owner == Some(caller)")
        && ready.contains("self.terminal_ack_receipt.is_some()")
        && ready.contains("self.resources_committed")
        && ready.contains("self.reply_acked"),
        "the runner can restore only after its exact Work retains the committed validated ACK");

    let retire = between(SOURCE, "pub(crate) unsafe fn retire_kernel_job_source_work(",
        "/// Select the exact retained inline terminal");
    assert!(retire.contains("work.kernel_job_page_handoff_ready(key, caller)")
        && retire.contains("runtime::current_reply(key.route)")
        && retire.contains("runtime::dispatch(key.route)"),
        "retirement must reject a recycled or changed source binding");
}

#[test]
fn kernel_job_lend_refuses_before_releasing_the_active_page() {
    let lend = between(PAGE, "pub(crate) unsafe fn park_kernel_job_publication(",
        "/// Return the lent page to its parked job");
    let checked = lend.find("win32k_shared_page_authority::park_exact(")
        .expect("RED: park authority must accept the exact snapshot before lending");
    let released = lend.find("addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH)")
        .expect("successful lend releases the active publication");
    assert!(checked < released, "a refused authority park must keep the active page");
    assert!(lend.contains("lease_snapshot(job.client)?"),
        "the checked park must carry the full physical page snapshot");
}
