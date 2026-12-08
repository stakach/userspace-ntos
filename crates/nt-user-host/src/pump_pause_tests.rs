use super::*;

fn only(pause: PumpPause) -> PumpStops {
    let mut stops = PumpStops::default();
    match pause {
        PumpPause::Completed => stops.completed = true,
        PumpPause::CaptureRefused => stops.capture_refused = true,
        PumpPause::Receive => stops.receive = true,
        PumpPause::RootIngress => stops.root_ingress = true,
        PumpPause::ServiceWait => stops.service_wait = true,
        PumpPause::RootMaintenance => stops.root_maintenance = true,
        PumpPause::NestedRestore => stops.nested_restore = true,
        PumpPause::NestedChildReady => stops.nested_child_ready = true,
        PumpPause::NestedChildQuarantined => stops.nested_child_quarantined = true,
        PumpPause::NestedRestoreQuarantined => stops.nested_restore_quarantined = true,
        PumpPause::Scheduler => stops.scheduler = true,
        PumpPause::Callback => stops.callback = true,
        PumpPause::ProviderWait => stops.provider_wait_request = true,
        PumpPause::ServiceDeferred => stops.service_deferred = true,
        PumpPause::LpcWait => stops.lpc_wait = true,
        PumpPause::GuiCopyoutReply => stops.gui_copyout_reply = true,
        PumpPause::GuiCopyoutPending => stops.gui_copyout_pending = true,
        PumpPause::Wall => {}
    }
    stops
}

#[test]
fn each_single_stop_is_its_own_pause() {
    for pause in PumpPause::ALL {
        let stops = only(pause);
        assert_eq!(PumpPause::classify(stops), pause, "{}", pause.name());
        assert_eq!(
            PumpPause::stop_count(stops),
            u32::from(pause != PumpPause::Wall)
        );
    }
}

#[test]
fn a_pump_with_no_stop_hit_a_wall() {
    assert_eq!(PumpPause::classify(PumpStops::default()), PumpPause::Wall);
}

#[test]
fn simultaneous_stops_resolve_in_pump_loop_order() {
    // Not produced by a real pump; the order is fixed so no caller depends on its own.
    for (earlier, later) in PumpPause::ALL.iter().zip(PumpPause::ALL.iter().skip(1)) {
        if *later == PumpPause::Wall {
            continue;
        }
        let mut stops = only(*earlier);
        let extra = only(*later);
        stops = PumpStops {
            completed: stops.completed | extra.completed,
            capture_refused: stops.capture_refused | extra.capture_refused,
            receive: stops.receive | extra.receive,
            root_ingress: stops.root_ingress | extra.root_ingress,
            service_wait: stops.service_wait | extra.service_wait,
            root_maintenance: stops.root_maintenance | extra.root_maintenance,
            nested_restore: stops.nested_restore | extra.nested_restore,
            nested_child_ready: stops.nested_child_ready | extra.nested_child_ready,
            nested_child_quarantined: stops.nested_child_quarantined
                | extra.nested_child_quarantined,
            nested_restore_quarantined: stops.nested_restore_quarantined
                | extra.nested_restore_quarantined,
            scheduler: stops.scheduler | extra.scheduler,
            callback: stops.callback | extra.callback,
            provider_wait_request: stops.provider_wait_request | extra.provider_wait_request,
            service_deferred: stops.service_deferred | extra.service_deferred,
            lpc_wait: stops.lpc_wait | extra.lpc_wait,
            gui_copyout_reply: stops.gui_copyout_reply | extra.gui_copyout_reply,
            gui_copyout_pending: stops.gui_copyout_pending | extra.gui_copyout_pending,
        };
        assert_eq!(PumpPause::classify(stops), *earlier);
        assert_eq!(PumpPause::stop_count(stops), 2);
    }
}

#[test]
fn trace_codes_and_names_are_distinct() {
    for (index, pause) in PumpPause::ALL.iter().enumerate() {
        assert_eq!(pause.code(), index as u64);
        for other in &PumpPause::ALL[index + 1..] {
            assert_ne!(pause.name(), other.name());
        }
    }
}

#[test]
fn a_resumed_pump_keeps_every_possible_pause_exactly() {
    for pause in PumpPause::ALL {
        if matches!(
            pause,
            PumpPause::Scheduler | PumpPause::GuiCopyoutReply | PumpPause::RootMaintenance
        ) {
            continue;
        }
        let resumed = pause.resumed();
        assert_eq!(resumed.pause(), pause);
        assert_eq!(ResumePumpPause::try_from(pause), Ok(resumed));
    }
}

#[test]
fn a_resumed_pump_cannot_yield_to_the_scheduler_or_retain_a_gui_reply() {
    for pause in [
        PumpPause::Scheduler,
        PumpPause::GuiCopyoutReply,
        PumpPause::RootMaintenance,
    ] {
        assert_eq!(ResumePumpPause::try_from(pause), Err(pause));
    }
}

#[test]
#[should_panic(expected = "resumed Win32k pump returned impossible pause scheduler")]
fn a_resumed_scheduler_yield_fails_fast() {
    PumpPause::Scheduler.resumed();
}

#[test]
#[should_panic(expected = "resumed Win32k pump returned impossible pause gui-copyout-reply")]
fn a_resumed_gui_reply_fails_fast() {
    PumpPause::GuiCopyoutReply.resumed();
}

#[test]
#[should_panic(expected = "resumed Win32k pump returned impossible pause root-maintenance")]
fn a_resumed_root_maintenance_yield_fails_fast() {
    PumpPause::RootMaintenance.resumed();
}
