//! #910: actual ordinary source op3 admission and retirement selection.
//! Execute the production source ingress arm, exact active CREATE selector,
//! and unregistered-pool retirement path. The pool/catalog and canonical
//! ingress observations are explicit controlled sinks; device_pool_adapter
//! tests their actual physical name and generation retention.
#[path = "support/create_name_fixture.rs"]
mod create_name_fixture;
const SOURCE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
fn item<'a>(source: &'a str, sig: &str) -> &'a str {
    let start = source.find(sig).expect(sig);
    let open = start + source[start..].find('{').expect("item body");
    let mut depth = 0;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        if *byte == b'{' {
            depth += 1;
        }
        if *byte == b'}' {
            depth -= 1;
            if depth == 0 {
                return &source[start..=open + offset];
            }
        }
    }
    panic!("unterminated {sig}");
}

#[test]
fn actual_ordinary_create_name_source_authority_and_pool_gates() {
    let mut fixture = String::from(SUPPORT);
    for sig in [
        "unsafe fn capture_create_source_call(",
        "unsafe fn active_hosted_create_name_owner(",
    ] {
        if DRIVER.contains(sig) {
            fixture.push_str(item(DRIVER, sig));
            fixture.push('\n');
        }
    }
    if SOURCE.contains("fn registered_create_name_source(") {
        fixture.push_str(item(SOURCE, "fn registered_create_name_source("));
        fixture.push('\n');
    }
    // The actual native entry verifies its physical caller before selecting
    // the ordinary op3 arm. Other operation arms are outside this test.
    let service = item(SOURCE, "pub(super) fn service(");
    let prefix = service.split_once("match op {").unwrap().0;
    fixture.push_str(&prefix.replace("pub(super) ", "pub(crate) "));
    fixture.push_str("match op {\n");
    fixture.push_str(item(service, "2 | 3 if bytes == 0 && stack_count == 0 =>"));
    fixture.push_str("\n_ => (STATUS_INVALID_HANDLE,0,0),\n}\n}\n");
    fixture.push_str(
        &item(SOURCE, "pub(super) fn retire_allocation(").replace("pub(super) ", "pub(crate) "),
    );
    fixture.push('\n');
    let inner = item(SOURCE, "fn retire_allocation_inner(");
    // The selected constructor name is unregistered pool storage; the source
    // registered-driver-IRP retirement body is not reached in these cases.
    let (prefix,_)=inner.split_once("    if allocation_unlocked(instance_index, inst, component_address, owner.bytes, owner.stack_count)").unwrap();
    fixture.push_str(prefix);
    fixture.push_str("panic!(\"registered driver IRP retirement is outside this fixture\")\n}\n");
    fixture.push_str(
        &item(SOURCE, "pub(super) unsafe fn reconcile_file_create_name(")
            .replace("pub(super) ", "pub(crate) "),
    );
    fixture.push('\n');
    fixture.push_str(item(
        SOURCE,
        "unsafe fn create_name_source_allocation_unowned(",
    ));
    fixture.push('\n');
    fixture.push_str(CASES);
    create_name_fixture::run(&fixture);
}

#[test]
fn registration_origin_is_captured_before_effects_and_committed_after_source_registration() {
    let service = item(SOURCE, "pub(super) fn service(");
    let register = item(service, "6 => {\n            let node = component_address;");
    assert!(
        register.find("capture_create_source_call(").unwrap()
            < register.find("prepare_projected_requestor(").unwrap()
    );
    let commit = item(SOURCE, "fn register_projected_packet(");
    assert!(
        commit.find("caller_acks().publish_node(").unwrap()
            < commit
                .find("active.create_registration = create_registration")
                .unwrap()
    );
    let irq = item(
        DRIVER,
        "pub(crate) unsafe fn service_hosted_irq_lane_pool_retirement(",
    );
    assert!(
        irq.contains("retire_allocation(instance_index, inst, domain, operation, address, None)")
    );
}

const SUPPORT: &str = include_str!("fixtures/create_name_source_support.rs");

const CASES: &str = r#"
unsafe fn reset(address: u64) {
    CURRENT = Current {
        route: ROUTE,
        source: PHYSICAL,
        dispatch: DISPATCH,
        reply: REPLY,
        uncertain: false,
        acked: false,
        message: Message {
            badge: ROUTE.0,
            info: (FSD_SERVICE_SOURCE_IRP_LABEL << 12) | 4,
            words: [3, address, 0, 0],
        },
    };
    ACTIVE_HOSTED_IRP_TRANSFERS = Some(Transfers {
        active: Some(Transfer {
            shared_va: CHANNEL.shared_va,
            transfer_id: IRP,
            source_instance: 2,
            source_domain: Some(DOMAIN),
            source_registered: true,
            file_create: Some((FILE_ID, DOMAIN)),
            create_registration: Some(ORIGIN),
        }),
    });
    MANAGER = Manager {
        irp: Some(IrpRecord {
            file_id: Some(FILE_ID),
            origin_major: major::IRP_MJ_CREATE,
            state: IrpState::Dispatched,
            client_id: ClientId(IO_MANAGER_COMPONENT_ID),
        }),
        file: Some(FileRecord {
            client_id: ClientId(IO_MANAGER_COMPONENT_ID),
        }),
        address: Some(FILE),
        identity: Some(FileIdentity {
            address: FILE,
            generation: BIND,
        }),
    };
    REGISTERED_LIVE = true;
    caller_projections().clear();
    caller_projections().push(CallerProjection {
        ticket: 85,
        allocation: REGISTERED,
        canonical_irp_id: IRP,
        graph: Graph(ForwardIdentity {
            ticket: 85,
            allocation: REGISTERED,
        }),
        terminal_started: false,
        terminal_finished: false,
    });
    GATE.store(0, Ordering::Relaxed);
    DEFERRED.store(0, Ordering::Relaxed);
    FREED.store(0, Ordering::Relaxed);
}
fn run(ch: &PumpChannel, address: u64) -> i32 {
    service(ch, 3, address, 0, 0, ROUTE.0, REPLY).0
}
fn assert_no_effect() {
    assert_eq!(DEFERRED.load(Ordering::Relaxed), 0);
    assert_eq!(FREED.load(Ordering::Relaxed), 0);
}
#[test]
fn exact_registered_active_create_earns_one_deferred_name_retirement() {
    unsafe {
        reset(NAME);
        assert_eq!(run(&CHANNEL, NAME), nt_status::NtStatus::PENDING.raw());
        assert_eq!(DEFERRED.load(Ordering::Relaxed), 1);
        assert_eq!(
            FREED.load(Ordering::Relaxed),
            0,
            "old allocation must remain physically pinned"
        );
    }
}
#[test]
fn foreign_or_unregistered_active_create_cannot_exempt_name() {
    unsafe {
        for which in 0..20 {
            reset(NAME);
            let active = ACTIVE_HOSTED_IRP_TRANSFERS
                .as_mut()
                .unwrap()
                .active
                .as_mut()
                .unwrap();
            match which {
                0 => active.source_registered = false,
                1 => active.create_registration = None,
                2 => {
                    active.create_registration = Some(HostedCreateSourceProof {
                        dispatch: LaneDispatchIdentity(21, 32),
                        ..ORIGIN
                    })
                }
                3 => active.shared_va += 1,
                4 => active.source_domain = Some(HostedDomainIdentity(6)),
                5 => active.file_create = None,
                6 => CURRENT.acked = true,
                7 => CURRENT.uncertain = true,
                8 => CURRENT.message.words[1] = NAME + 8,
                9 => MANAGER.irp.as_mut().unwrap().state = IrpState::Pending,
                10 => REGISTERED_LIVE = false,
                11 => caller_projections()[0].terminal_started = true,
                12 => MANAGER.identity.as_mut().unwrap().generation += 1,
                13 => caller_projections()[0].canonical_irp_id += 1,
                14 => {
                    CURRENT.source.domain = runtime::PhysicalDomain::Hosted(HostedDomainIdentity(6))
                }
                15 => CURRENT.dispatch = LaneDispatchIdentity(21, 32),
                16 => CURRENT.reply += 1,
                17 => MANAGER.irp.as_mut().unwrap().file_id = Some(FileId(78)),
                18 => caller_projections()[0].graph.0.ticket += 1,
                19 => caller_projections()[0].terminal_finished = true,
                _ => unreachable!(),
            }
            assert_eq!(
                run(&CHANNEL, NAME),
                nt_status::NtStatus::DEVICE_BUSY.raw(),
                "case {which}"
            );
            assert_no_effect();
        }
    }
}
#[test]
fn exact_create_never_exempts_foreign_or_interior_or_file_object() {
    unsafe {
        for address in [NAME + 8, FILE] {
            reset(address);
            assert_eq!(
                run(&CHANNEL, address),
                nt_status::NtStatus::DEVICE_BUSY.raw()
            );
            assert_no_effect();
        }
        reset(NAME);
        assert_eq!(
            run(&CHANNEL, NAME + 0x800),
            STATUS_SUCCESS,
            "ordinary unrelated unregistered free unchanged"
        );
        assert_eq!(
            (
                FREED.load(Ordering::Relaxed),
                DEFERRED.load(Ordering::Relaxed)
            ),
            (1, 0)
        );
    }
}
#[test]
fn exact_name_still_obeys_other_source_pool_gates() {
    unsafe {
        for (gate, status) in [
            (1, nt_status::NtStatus::DEVICE_BUSY.raw()),
            (2, nt_status::NtStatus::DEVICE_BUSY.raw()),
            (3, nt_status::NtStatus::DEVICE_BUSY.raw()),
            (4, STATUS_INVALID_HANDLE),
            (5, nt_status::NtStatus::DELETE_PENDING.raw()),
            (6, nt_status::NtStatus::DELETE_PENDING.raw()),
            (7, nt_status::NtStatus::DEVICE_BUSY.raw()),
            (8, STATUS_INVALID_HANDLE),
            // Another thread holds the pool: the driver asks again (#1182).
            (12, nt_hosted_runtime::HOSTED_POOL_BUSY),
        ] {
            reset(NAME);
            GATE.store(gate, Ordering::Relaxed);
            assert_eq!(run(&CHANNEL, NAME), status, "gate {gate}");
            assert_no_effect();
        }
        // A generic request still returns its existing source-owned pending
        // receipt; only the conflicting selected-name path refuses.
        for gate in [2, 3] {
            reset(NAME + 0x800);
            GATE.store(gate, Ordering::Relaxed);
            assert_eq!(
                run(&CHANNEL, NAME + 0x800),
                nt_status::NtStatus::PENDING.raw()
            );
            assert_no_effect();
        }
    }
}
#[test]
fn capture_registration_call_is_exact_and_read_only() {
    unsafe {
        reset(NAME);
        CURRENT.message.words = [6, 100, IRP, RAW];
        assert_eq!(
            capture_create_source_call(
                &CHANNEL,
                2,
                INST,
                DOMAIN,
                ROUTE.0,
                REPLY,
                [6, 100, IRP, RAW]
            ),
            Some(ORIGIN)
        );
        assert_eq!(
            capture_create_source_call(
                &CHANNEL,
                2,
                INST,
                DOMAIN,
                ROUTE.0,
                REPLY,
                [6, 100, IRP + 1, RAW]
            ),
            None
        );
        CURRENT.acked = true;
        assert_eq!(
            capture_create_source_call(
                &CHANNEL,
                2,
                INST,
                DOMAIN,
                ROUTE.0,
                REPLY,
                [6, 100, IRP, RAW]
            ),
            None
        );
        assert_no_effect();
    }
}
#[test]
fn terminal_reconciliation_keeps_all_other_source_owners_excluded() {
    unsafe {
        reset(NAME);
        assert_eq!(
            reconcile_file_create_name(2, INST, 77, FILE, BIND, Some(IRP), false),
            Ok(())
        );
        assert_eq!(FREED.load(Ordering::Relaxed), 1);
        for gate in [1, 2, 3, 4, 5, 6, 9, 10, 11] {
            reset(NAME);
            GATE.store(gate, Ordering::Relaxed);
            assert_eq!(
                reconcile_file_create_name(2, INST, 77, FILE, BIND, Some(IRP), false),
                Err(nt_status::NtStatus::DEVICE_BUSY),
                "gate {gate}"
            );
            assert_no_effect();
        }
        reset(NAME);
        assert_eq!(
            reconcile_file_create_name(2, INST, 77, FILE, BIND, None, true),
            Ok(())
        );
        assert_eq!(FREED.load(Ordering::Relaxed), 1);
    }
}
#[test]
fn terminal_reconciliation_refuses_stale_physical_instance_without_entry() {
    unsafe {
        for (index, inst) in [
            (3, INST),
            (
                2,
                DriverInstance {
                    used: false,
                    ..INST
                },
            ),
            (
                2,
                DriverInstance {
                    domain: HostedDomainIdentity(6),
                    ..INST
                },
            ),
            (2, DriverInstance { pml4: 12, ..INST }),
            (
                2,
                DriverInstance {
                    exec_pool_va: 2,
                    ..INST
                },
            ),
            (
                2,
                DriverInstance {
                    pool_frame_base: 11,
                    ..INST
                },
            ),
        ] {
            reset(NAME);
            assert_eq!(
                reconcile_file_create_name(index, inst, 77, FILE, BIND, Some(IRP), false),
                Err(nt_status::NtStatus::INVALID_HANDLE)
            );
            assert_no_effect();
        }
    }
}
"#;
