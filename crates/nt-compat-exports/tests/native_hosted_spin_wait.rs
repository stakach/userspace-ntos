//! Hosted spin-style locks must not spin across lanes: a holder lane can be blocked in a root
//! call that the single-threaded root cannot answer while it services a spinning lane.

use std::path::Path;

fn native(name: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src").join(name)).expect("native source")
}

#[test]
fn every_hosted_spin_lock_family_parks_instead_of_spinning() {
    for file in ["hosted_driver_spin_lock.rs", "hosted_driver_queued_spin_lock.rs",
        "hosted_driver_ex_spin_lock.rs"]
    {
        let source = native(file);
        assert!(!source.contains("yield_now"), "{file} spins with yields across lanes");
        assert!(source.contains("hosted_driver_spin_wait::"), "{file} lacks the root-visible wait");
    }
    let launch = native("driver_launch.rs");
    let cancel = launch.split("fn acquire_cancel_spin_lock_word()").nth(1).unwrap()
        .split("fn release_cancel_spin_lock_word()").next().unwrap();
    assert!(cancel.contains("hosted_driver_spin_wait::acquire"));
    assert!(!launch.contains("while IO_CANCEL_SPIN_LOCK"), "the cancel lock still spins");
    let wait = native("hosted_driver_spin_wait.rs");
    assert!(wait.contains("park_hosted_driver_wait("), "contention must use the provider wait owner");
    assert!(wait.contains("holder-lane="), "contention traces name the holder lane");
}

// KVM 52416611273: a DPC interrupted a thread inside the held-completion table and spun on its flag,
// so the thread never ran again on the only processor.
#[test]
fn the_held_completion_table_is_guarded_by_a_hosted_spin_lock() {
    let launch = native("driver_launch.rs");
    let owner = launch.split("struct HostedHeldPnpCompletions {").nth(1).unwrap()
        .split("unsafe fn mark_direct_start_terminal(").next().unwrap();
    assert!(!owner.contains("spin_loop"), "a waiting lane must let the holder run");
    assert_eq!(owner.matches("hosted_driver_spin_lock::acquire_word(lock)").count(), 1);
    assert_eq!(owner.matches("hosted_driver_spin_lock::release_word(lock)").count(), 1);
}

// #423 (boots 44717077667, 44735317922): a DPC lane has no provider wait owner, so a DPC started
// while a lane of its domain holds a spin lock across a root call spins on a holder the root
// cannot answer. The root refuses to start the DPC first; it stays queued for the next pass.
#[test]
fn a_dpc_is_not_started_while_its_domain_holds_a_spin_lock() {
    const BROKER: &str =
        include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
    let dispatch = BROKER.split("unsafe fn dispatch_next_dpc(").nth(1).expect("DPC dispatch");
    let gate = dispatch.find("hosted_dpc_fence::may_start(")
        .expect("the DPC pass checks what the domain holds");
    let begin = dispatch.find("root_begin_transaction(").expect("transaction begin");
    assert!(gate < begin, "the refusal happens before the DPC lane is entered");
    assert!(dispatch[gate..begin].contains("HostedDpcRootDispatchOutcome::DeferredBusy"),
        "a refused DPC stays queued");
}

// 74aae474 checked the domain's IRQL byte, which other lanes rewrite: boot 1 of 44748352997 still
// spun. Every hosted spin lock family counts its acquisitions and releases instead.
#[test]
fn every_hosted_spin_lock_family_counts_what_the_domain_holds() {
    for (file, acquisitions, releases) in [
        ("hosted_driver_spin_lock.rs", 2, 1),
        ("hosted_driver_queued_spin_lock.rs", 1, 1),
        ("hosted_driver_ex_spin_lock.rs", 4, 4),
    ] {
        let source = native(file);
        assert_eq!(source.matches("hosted_driver_spin_wait::note_acquired()").count(), acquisitions,
            "{file}: every acquisition is counted");
        assert_eq!(source.matches("hosted_driver_spin_wait::note_released(lock)").count(), releases,
            "{file}: every release is counted");
    }
    let launch = native("driver_launch.rs");
    let cancel = launch.split("fn acquire_cancel_spin_lock_word()").nth(1).unwrap();
    let cancel = &cancel[..cancel.find("static WDM_FORWARD_CALL_TRACE_COUNT").unwrap()];
    assert!(cancel.contains("note_acquired()") && cancel.contains("note_released("),
        "the cancel spin lock is counted too");
    assert!(native("hosted_dpc_fence.rs").contains("SH_HOSTED_SPIN_LOCKS_HELD"),
        "the DPC gate reads the held count, not an IRQL byte");
}

// Boot 1 of 44862635112: i8042prt's DPC entered mouclass through its class service callback while
// mouclass's ClassRead held the device lock. The DPC gate also counts every class domain the
// port's DPC can enter.
#[test]
fn the_dpc_gate_counts_the_class_domains_its_callbacks_enter() {
    let gate = native("hosted_dpc_fence.rs");
    assert!(gate.contains("hosted_class_callback_thunk::class_domains_entered_by(from)"),
        "a class domain bound to the port's DPC fences it");
    let thunk = native("hosted_class_callback_thunk.rs");
    let entered = thunk.split("fn class_domains_entered_by(").nth(1).unwrap();
    assert!(entered[..entered.find("\n}\n").unwrap()].contains("Phase::Published"));
}

// Network probe 51914093812, second boot: ndis.sys's DPC entered e1000's HandleInterrupt while
// e1000's Send held the adapter lock in a stopped lane. The gate read only ndis.sys's count.
#[test]
fn the_dpc_gate_counts_the_drivers_its_provider_calls_back() {
    let launch = native("driver_launch.rs");
    let body = |name: &str| {
        let rest = launch.split(name).nth(1).unwrap_or_else(|| panic!("{name}")).to_owned();
        rest[..rest.find("\n}\n").unwrap()].to_owned()
    };
    let gate = native("hosted_dpc_fence.rs");
    assert!(gate.contains("hosted_provider_calls_back_into(from, to)"));
    let entered = body("unsafe fn hosted_provider_calls_back_into(");
    for check in ["HostedProviderConstructionState::Published", "record.provider_domain == provider",
        "record.dependent_domain == dependent"] {
        assert!(entered.contains(check), "{check}");
    }
}

// KVM 52411883237 (#1358): ndis.sys's DPC entered tcpip's receive handler, which waited for ever
// for tcpip's pool lock. Root had stopped the holder, and only looked at the pool of the DPC's own
// instance. Every lock a stopped thread can hold is looked at in every driver the DPC reaches.
#[test]
fn the_dpc_gate_looks_at_every_lock_of_every_driver_the_dpc_reaches() {
    let gate = native("hosted_dpc_fence.rs");
    let pools = gate.find("hosted_instance_pool_quiescent(").expect("pool locks");
    let replies = gate.find("hosted_device_reply_dpc_may_start(").expect("device-reply locks");
    let spins = gate.rfind("spin_locks_held(").expect("spin locks");
    let reach = gate.find("dpc_reach(").expect("the drivers the DPC reaches");
    assert!(reach < pools && pools < replies && pools < spins,
        "letting a pool holder run can change the other locks, so they are read after it");
    assert!(gate.contains("hosted_provider_domain_dependencies()"),
        "a driver's DPC also calls the driver it imports from");
    let broker = native("hosted_irq_broker.rs");
    let dispatch = broker.split("unsafe fn dispatch_next_dpc(").nth(1).unwrap();
    let dispatch = &dispatch[..dispatch.find("root_begin_transaction(").unwrap()];
    for single in ["hosted_instance_pool_quiescent(", "hosted_device_reply_dpc_may_start("] {
        assert!(!dispatch.contains(single), "{single} is only looked at for one driver");
    }
}

// A DPC lane has no way to ask root for a wake: a call other than a lane service stops the system.
// A thread on another processor can wait for the lock that such a lane holds.
#[test]
fn a_lock_that_a_dpc_releases_wakes_its_waiters_after_the_dpc() {
    let wait = native("hosted_driver_spin_wait.rs");
    let body = |source: &str, name: &str| {
        let rest = source.split(name).nth(1).unwrap_or_else(|| panic!("{name}")).to_owned();
        rest[..rest.find("\n}\n").unwrap()].to_owned()
    };
    let wake = body(&wait, "fn wake(");
    let lane = wake.find("hosted_irq_lane_context() }.is_some()").expect("a lane does not call root");
    assert!(lane < wake.find("call_on4(").unwrap());
    assert!(wake[lane..wake.find("call_on4(").unwrap()].contains("return;"));

    let released = body(&wait, "fn wake_released(");
    assert!(released.contains("row.observed"), "only a lock that changed wakes its waiters");
    let drain = body(&native("hosted_irq_broker.rs"), "unsafe fn drain_dpcs(");
    assert!(drain.rfind("dispatch_next_dpc(").unwrap() < drain.rfind("wake_released()").unwrap());
    let launch = native("driver_launch.rs");
    let interrupt = launch.split("hosted_irq_broker::dispatch_interrupt(connection);").nth(1).unwrap();
    assert!(interrupt.trim_start().starts_with("hosted_driver_spin_wait::wake_released();"));
}
