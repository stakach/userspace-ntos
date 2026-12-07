//! The retained scheduler reports work without changing its ownership order.

const SCHEDULER: &str = include_str!("../../../components/ntos-executive/src/component_scheduler.rs");

#[test]
fn retained_scheduler_service_returns_an_observation_only_sample() {
    let service = SCHEDULER.split("pub(crate) unsafe fn service_irq_yield(").nth(1).unwrap()
        .split("\n}\n\nimpl Drop for ComponentSchedulerScope").next().unwrap();
    let park = service.find("runtime::nested::park_current()").unwrap();
    let timer = service.find("service_hosted_timer_work()").unwrap();
    let irq = service.find("drain_pending_hosted_irqs_snapshot()").unwrap();
    let dpc = service.find("drain_hosted_driver_dpcs()").unwrap();
    let prepare = service.find("dispatcher_bootstrap::prepare_receive()").unwrap();
    let restore = service.find("runtime::nested::restore(&mut parent)").unwrap();
    assert!(park < timer && timer < irq && irq < dpc && dpc < prepare && prepare < restore);
    assert!(service.contains("SchedulerServiceClock::new(")
        && service.contains("SchedulerServiceSample"),
        "RED: each retained service pass needs a stack-local phase sample");
}

#[test]
fn only_the_exact_observed_scsi_claim_records_the_sample() {
    let (_, helper) = SCHEDULER.split_once("unsafe fn drive_scheduler_receive_once(").unwrap();
    let (helper, drive) = helper.split_once("unsafe fn drive_entered_pump(").unwrap();
    assert!(helper.contains("(observed_owner, serviced.as_ref())")
        && helper.contains("owner.record_scheduler_service(*sample)"),
        "RED: record the returned sample only through the admitted SCSI owner claim");
    assert!(helper.contains("scope.service_irq_yield(channel.shared_va)"));
    assert!(drive.contains("drive_scheduler_receive_once(scope, &mut entered, timeline.as_mut(), observed_owner,")
        && drive.contains("root_page.as_deref_mut())"),
        "the entered pump must pass its exact observed owner and page to each scheduler service slice");
}
