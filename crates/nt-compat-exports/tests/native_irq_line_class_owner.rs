//! A line whose private lane a retained class DPC owns starts no scan. Uses the real scan and
//! rundown contracts.
//! Only the broker's physical worker exchange and hardware operations are simulated.

use std::process::Command;

fn function<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).unwrap_or_else(|| panic!("missing {signature}"));
    let end = start + source[start..].find("\n}").expect("function terminator") + 2;
    &source[start..end]
}

#[test]
fn a_line_waits_for_the_class_dpc_that_owns_its_lane() {
    let source = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let retry = include_str!("../../nt-time/src/deferred_work.rs");
    let retry = &retry[..retry.find("/// Diagnostic cohort only;").unwrap()];
    let mut fixture = format!(
        "extern crate alloc;\n#[path={:?}] mod interrupt;\n#[path={:?}] mod interrupt_rundown;\nmod nt_time {{\n{retry}\n}}\n{}\n",
        root.join("nt-kernel-exec/src/interrupt.rs"),
        root.join("nt-kernel-exec/src/interrupt_rundown.rs"),
        SUPPORT,
    );
    let rows_start = source.find("enum HostedIrqServiceOutcome {").unwrap();
    let rows_end = source[rows_start..].find("struct QuarantinedIrqDelivery {").unwrap() + rows_start;
    fixture.push_str(&source[rows_start..rows_end]);
    let quarantine_start = source.find("struct QuarantinedIrqDelivery {").unwrap();
    let quarantine_end = source.find("unsafe fn retain_walled_irq_delivery(").unwrap();
    fixture.push_str(&source[quarantine_start..quarantine_end]);
    fixture.push_str(function(source, "enum HostedIrqConnectionDispatchOutcome {"));
    fixture.push('\n');
    for signature in [
        "unsafe fn retain_walled_irq_delivery(",
        "unsafe fn defer_hosted_irq_line_delivery(",
        "unsafe fn complete_hosted_irq_connection_leases(",
        "unsafe fn mask_hosted_irq_line_terminal(",
        "unsafe fn abort_hosted_irq_line_delivery(",
        "unsafe fn quarantine_hosted_irq_delivery(",
        "unsafe fn service_hosted_irq_event(",
        "unsafe fn drive_hosted_irq_scan(",
        "unsafe fn finish_hosted_irq_scan(",
        "fn latch_pending_hosted_irq_events(",
        "fn hosted_irq_line_active(",
        "fn hosted_irq_connection_active(",
    ] {
        fixture.push_str(function(source, signature));
        fixture.push('\n');
    }
    fixture.push_str(CASES);

    let directory = std::env::temp_dir().join(format!("nt-irq-line-class-owner-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = Command::new(&binary).args(["--test-threads=1", "root_line_"])
        .output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(ran.status.success(), "{}{}", String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};
mod nt_kernel_exec { pub use crate::{interrupt::*, interrupt_rundown::*}; }
use nt_kernel_exec::*;
use nt_kernel_exec::{InterruptConnection as KernelInterruptConnection, InterruptMode as KernelInterruptMode};

mod nt_status {
    #[derive(Clone, Copy, Eq, PartialEq, Debug)]
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const INVALID_DEVICE_REQUEST: Self = Self(-1);
        pub const DEVICE_NOT_CONNECTED: Self = Self(-2);
        pub const UNSUCCESSFUL: Self = Self(-3);
        pub const DEVICE_BUSY: Self = Self(-4);
        pub const INSUFFICIENT_RESOURCES: Self = Self(-6);
    }
}
mod nt_interrupt_authority { pub type PhysicalInterruptLineId = u64; }
mod nt_hal_abi { pub const INT_MODE_LATCHED: u8 = 1; pub const SHARE_SHARED: u16 = 1; }
mod nt_resource_manager {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Tokens {
        pub interrupt_id: u64, pub vector: u32, pub mode: u8,
        pub service_routine_token: u64, pub service_context_token: u64,
        pub actual_lock_token: u64, pub irql: u8, pub synchronize_irql: u8,
        pub share: u16, pub affinity: u64,
    }
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct ConnectedInterrupt { pub tokens: Tokens }
}
mod nt_hosted_runtime {
    pub struct HostedIrqArenaResult { pub status: i32, pub faulted: bool, pub value_count: u8, pub claimed: bool }
    impl HostedIrqArenaResult { pub fn claimed(&self) -> bool { self.claimed } }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DomainId(u64);
impl DomainId { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Domain { domain_id: DomainId, cookie: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedDeviceBinding { device_id: u64, projection_instance: usize, projection_domain: Domain }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedIrqConnection {
    binding: HostedDeviceBinding,
    route: nt_resource_manager::ConnectedInterrupt,
    physical_line: u64,
    lane_generation: u64,
    rundown: InterruptConnectionRundown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedIrqLine {
    physical_line: u64, event_bit: u8, handler_cap: u64, rundown: InterruptLineRundown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedDpcOwner(u64, u64, u64);
impl HostedDpcOwner {
    fn new(id: u64, cookie: u64, generation: u64) -> Option<Self> { Some(Self(id, cookie, generation)) }
}

mod hosted_irq_broker {
    use super::*;
    pub unsafe fn drain_dpcs(_: HostedDpcOwner) -> Result<u64, nt_status::NtStatus> { Ok(0) }
    // Physical broker boundary. The separate retained-DPC fixture exercises the real
    // continuation; here the exact live lane witness is supplied by that boundary.
    pub unsafe fn retained_class_dpc_pending() -> bool { CLASS_OWNER.is_some() }
    pub unsafe fn retained_class_dpc_blocks_interrupt(connection: HostedIrqConnection) -> bool {
        CLASS_OWNER == Some(ClassLane::from_connection(connection))
    }
}

const STATUS_SUCCESS: i32 = 0;
const STATUS_POSSIBLE_DEADLOCK: i32 = -5;
const HOSTED_IRQ_RETRY_INTERVAL_100NS: u64 = 10;
static HOSTED_IRQ_EVENTS_ACKNOWLEDGED: AtomicU64 = AtomicU64::new(0);
static HOSTED_IRQ_PENDING_EVENTS: AtomicU64 = AtomicU64::new(0);
static HOSTED_IRQ_BITMAP_RETRY_WAKE: nt_time::CoalescedRetryWake = nt_time::CoalescedRetryWake::new();
mod allocator { pub fn enter_durable() {} }
static mut NOW: u64 = 0;
static mut LINES: Vec<HostedIrqLine> = Vec::new();
static mut CONNECTIONS: Vec<HostedIrqConnection> = Vec::new();
static mut ACKS: u64 = 0;
static mut MASKS: u64 = 0;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ClassLane { projection_instance: usize, domain: Domain, generation: u64 }
impl ClassLane {
    fn from_connection(connection: HostedIrqConnection) -> Self {
        Self { projection_instance: connection.binding.projection_instance,
            domain: connection.binding.projection_domain, generation: connection.lane_generation }
    }
}
static mut CLASS_OWNER: Option<ClassLane> = None;
static mut PREFLIGHT_DISPATCHES: u64 = 0;
fn monotonic_time_100ns() -> u64 { unsafe { NOW } }
unsafe fn hosted_irq_lines() -> Option<&'static Vec<HostedIrqLine>> { Some(&*core::ptr::addr_of!(LINES)) }
unsafe fn hosted_irq_lines_mut() -> &'static mut Vec<HostedIrqLine> { &mut *core::ptr::addr_of_mut!(LINES) }
unsafe fn hosted_irq_connections() -> Option<&'static Vec<HostedIrqConnection>> { Some(&*core::ptr::addr_of!(CONNECTIONS)) }
unsafe fn hosted_irq_connections_mut() -> &'static mut Vec<HostedIrqConnection> { &mut *core::ptr::addr_of_mut!(CONNECTIONS) }
unsafe fn hosted_irq_connection_owns_line(connection: HostedIrqConnection, line: u64) -> bool { connection.physical_line == line }
unsafe fn retained_hosted_irq_line_bank_conflict(_: &[HostedIrqLeasedConnection]) -> bool { false }
unsafe fn mask_ioapic_irq_handler_checked(cap: u64) -> Result<(), nt_status::NtStatus> {
    assert_eq!(cap, 99); MASKS += 1; Ok(())
}
unsafe fn delete_ioapic_irq_handler_cap_checked(_: u64) -> Result<(), nt_status::NtStatus> { Ok(()) }
unsafe fn acknowledge_ioapic_irq_handler_checked(cap: u64) -> Result<(), nt_status::NtStatus> { assert_eq!(cap, 99); ACKS += 1; Ok(()) }
unsafe fn dispatch_hosted_irq_connection(connection: HostedIrqConnection) -> Result<HostedIrqConnectionDispatchOutcome, nt_status::NtStatus> {
    PREFLIGHT_DISPATCHES += 1;
    assert!(hosted_irq_connections().unwrap().iter().filter(|row| {
        hosted_irq_connection_active(**row) && row.physical_line == connection.physical_line
    }).all(|row| row.rundown.has_delivery_lease()));
    if hosted_irq_broker::retained_class_dpc_blocks_interrupt(connection) {
        // A Busy at this boundary is too late to avoid prior line/lease/ISR effects.
        return Ok(HostedIrqConnectionDispatchOutcome::DeferredBusy);
    }
    Ok(HostedIrqConnectionDispatchOutcome::Completed(false))
}
fn print_str(_: &[u8]) {}
fn print_u64(_: u64) {}
fn trace_hosted_irq_line_outcome(_: u8, _: &[u8], _: u64, _: bool) {}
"#;

const CASES: &str = r#"
unsafe fn reset() {
    *core::ptr::addr_of_mut!(QUARANTINED_IRQ_DELIVERIES) = Vec::new();
    *core::ptr::addr_of_mut!(LINES) = vec![HostedIrqLine {
        physical_line: 5, event_bit: 7, handler_cap: 99,
        rundown: InterruptLineRundown::new(InterruptLineIdentity::new(0, 5, 3).unwrap()),
    }];
    *core::ptr::addr_of_mut!(CONNECTIONS) = [0x100, 0x200].into_iter().map(|id| HostedIrqConnection {
        binding: HostedDeviceBinding {
            device_id: id, projection_instance: id as usize, projection_domain: Domain { domain_id: DomainId(7), cookie: 11 },
        },
        route: nt_resource_manager::ConnectedInterrupt {
            tokens: nt_resource_manager::Tokens { interrupt_id: id, vector: 0x31, mode: 0,
                service_routine_token: id + 0x1000, service_context_token: 1,
                actual_lock_token: 2, irql: 5, synchronize_irql: 5,
                share: nt_hal_abi::SHARE_SHARED, affinity: 1,
            },
        },
        physical_line: 5, lane_generation: 13,
        rundown: InterruptConnectionRundown::new(InterruptConnectionIdentity::new(7, 11, id, 3).unwrap()),
    }).collect();
    CLASS_OWNER = None; PREFLIGHT_DISPATCHES = 0;
    NOW = 100; ACKS = 0; MASKS = 0;
    HOSTED_IRQ_EVENTS_ACKNOWLEDGED.store(0, Ordering::Relaxed);
    HOSTED_IRQ_PENDING_EVENTS.store(0, Ordering::Relaxed);
}

/// A retained class DPC owns a private IRQ bank; the line must not start a scan,
/// consume the delivery sequence, take a connection lease, or dispatch another ISR.
unsafe fn class_line_still_unentered(held_connection: usize) {
    reset();
    CLASS_OWNER = Some(ClassLane::from_connection(hosted_irq_connections().unwrap()[held_connection]));
    let before_line = hosted_irq_lines().unwrap()[0].rundown;
    let before_connections: Vec<_> = hosted_irq_connections().unwrap().iter()
        .map(|row| row.rundown).collect();
    let outcome = service_hosted_irq_event(7);
    assert!(matches!(outcome, Ok(HostedIrqServiceOutcome::DeferredBusy)));
    assert_eq!(PREFLIGHT_DISPATCHES, 0, "no physical ISR entry or bank projection");
    assert_eq!(hosted_irq_lines().unwrap()[0].rundown, before_line);
    assert_eq!(hosted_irq_connections().unwrap().iter().map(|row| row.rundown)
        .collect::<Vec<_>>(), before_connections);
    assert_eq!((ACKS, MASKS), (0, 0));

    CLASS_OWNER = None;
    assert!(matches!(service_hosted_irq_event(7), Ok(HostedIrqServiceOutcome::Serviced(0))));
    assert_eq!(PREFLIGHT_DISPATCHES, 2);
    assert_eq!((ACKS, MASKS), (1, 0));
}

#[test]
fn root_line_class_owner_first_refuses_before_delivery_or_bank_effects() {
    unsafe { class_line_still_unentered(0); }
}

#[test]
fn root_line_class_owner_later_refuses_before_an_earlier_isr() {
    unsafe { class_line_still_unentered(1); }
}

#[test]
fn root_line_stale_class_generation_does_not_defer_live_connection() {
    unsafe {
        reset();
        let mut stale = ClassLane::from_connection(hosted_irq_connections().unwrap()[1]);
        stale.generation -= 1;
        CLASS_OWNER = Some(stale);
        assert!(matches!(service_hosted_irq_event(7), Ok(HostedIrqServiceOutcome::Serviced(0))));
        assert_eq!(PREFLIGHT_DISPATCHES, 2);
        assert_eq!((ACKS, MASKS), (1, 0));
    }
}

#[test]
fn root_line_class_owner_other_physical_line_does_not_defer() {
    unsafe {
        reset();
        CLASS_OWNER = Some(ClassLane::from_connection(hosted_irq_connections().unwrap()[1]));
        hosted_irq_connections_mut()[1].physical_line = 6;
        assert!(matches!(service_hosted_irq_event(7), Ok(HostedIrqServiceOutcome::Serviced(0))));
        assert_eq!(PREFLIGHT_DISPATCHES, 1);
        assert_eq!((ACKS, MASKS), (1, 0));
    }
}

#[test]
fn root_line_quarantined_connection_does_not_hide_eligible_isr() {
    unsafe {
        reset();
        CLASS_OWNER = Some(ClassLane::from_connection(hosted_irq_connections().unwrap()[1]));
        hosted_irq_connections_mut()[1].rundown.quarantine();
        assert!(matches!(service_hosted_irq_event(7), Ok(HostedIrqServiceOutcome::Serviced(0))));
        assert_eq!(PREFLIGHT_DISPATCHES, 1);
        assert_eq!((ACKS, MASKS), (1, 0));
    }
}
"#;
