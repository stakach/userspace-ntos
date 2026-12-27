//! #591: an authenticated provider export may pass its own worker marshal bank to HAL PCI.
//! The native service and address projection below are compiled from the executive source;
//! the fixture supplies only physical owners, memory, and a deterministic PCI mechanism.

use std::process::Command;

const NATIVE: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn native_function(signature: &str) -> &'static str {
    let start = NATIVE.find(signature).expect("native PCI function");
    let end = NATIVE[start..].find("\n}\n").expect("native PCI function end") + start + 3;
    &NATIVE[start..end]
}

fn native_const(signature: &str) -> &'static str {
    let start = NATIVE.find(signature).expect("native provider marshal constant");
    let end = NATIVE[start..].find(';').expect("native provider marshal constant end") + start + 1;
    &NATIVE[start..end]
}

fn fixture_source() -> String {
    let constants = [
        "mod hosted_dependency_initialize { pub const ARENA_BYTES: u64 = 0x500; }",
        native_const("pub const SH_DLL_INITIALIZE_RECORDS: u64 ="),
        native_const("pub const SH_DLL_INITIALIZE_RECORD_BYTES: u64 ="),
        native_const("pub const SH_PROVIDER_EXPORT_CALLER_RSP: u64 ="),
        native_const("pub const SH_PROVIDER_EXPORT_STACK_BASE: u64 ="),
        native_const("pub const SH_PROVIDER_EXPORT_STACK_QWORDS: u64 ="),
        native_const("pub const SH_PROVIDER_EXPORT_MARSHAL_BASE: u64 ="),
    ].join("\n");
    let functions = [
        native_function("fn translate_component_range("),
        native_function("fn component_to_exec_va_for_instance("),
        native_function("fn hosted_worker_component_base_for_slot("),
        native_function("fn hosted_worker_stack_or_scratch_to_exec_va("),
        native_function("fn hosted_worker_component_to_exec_va("),
        native_function("pub(crate) fn service_hosted_driver_pci_config("),
        native_function("pub(crate) fn pci_config_for("),
    ].join("\n");
    format!("{MOCKS}\n{constants}\n{functions}\n{CASE}")
}

#[test]
fn authenticated_provider_worker_pci_read_projects_only_its_own_marshal_bank() {
    let directory = std::env::temp_dir().join(format!(
        "nt-provider-worker-pci-bank-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-test");
    std::fs::write(&input, fixture_source()).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native PCI fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let output = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(output.status.success(), "provider-worker PCI bank contract:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr));
}

const MOCKS: &str = r#"
use std::sync::atomic::{AtomicU64, Ordering};

const STATUS_SUCCESS: i32 = 0;
const STATUS_ACCESS_DENIED: i32 = 0xc000_0022u32 as i32;
const STATUS_INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;
const HOSTED_PCI_CONFIG_OP_READ: u64 = 0;
const HOSTED_PCI_CONFIG_OP_WRITE: u64 = 1;
const FSD_CODE_VA: u64 = 0x1000;
const FSD_IMAGE_FRAMES: u64 = 1;
const FSD_POOL_VADDR: u64 = 0x2000;
const FSD_POOL_FRAMES: u64 = 1;
const FSD_STACK_VADDR: u64 = 0x3000;
const FSD_STACK_BYTES: u64 = 0x1000;
const FSD_DATA_VADDR: u64 = 0x4000;
const FSD_DATA_FRAMES: u64 = 1;
const FSD_SHARED_VADDR: u64 = 0x5000;
const FSD_SHARED_FRAMES: u64 = 32;
const FSD_ARG_VADDR: u64 = 0x7000;
const FSD_ARG_FRAMES: u64 = 1;
const FSD_WORKER_VADDR: u64 = 0x1000_0000;
const FSD_WORKER_STRIDE: u64 = 0x20_0000;
mod nt_executive_layout { pub mod component {
    pub struct Band;
    impl Band { pub const fn end(&self) -> u64 { crate::FSD_WORKER_VADDR + 4 * crate::FSD_WORKER_STRIDE } }
    pub const DRIVER_WORKERS: Band = Band;
} }
const FSD_WORKER_STACK_FRAMES: u64 = 32;
// hosted_provider_export_lane::BANK_OFFSET = FSD_WORKER_KPCR_OFFSET + 0x6000.
const FSD_WORKER_BANK_OFFSET: u64 = 0x43_000 + 0x6000;
// The executive computes this from its resource-address record layout.
const SH_HANDOFF_ARENA_BASE: u64 = 0x1248;
const FSD_WORKER_EXEC_ALIAS_BASE: u64 = 0x20_0000;

static READS: AtomicU64 = AtomicU64::new(0);
static WORKER_EXEC: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct DriverInstance {
    image_frames: u64,
    exec_pool_va: u64,
    exec_stack_va: u64,
    exec_shared_va: u64,
    exec_arg_va: u64,
}

#[derive(Clone, Copy)]
struct HostedDriverThreadRuntime {
    component_slot: usize,
    exec_alias_slot: u64,
    component_scratch_va: u64,
    exec_scratch_va: u64,
    shared_bank: Option<HostedWorkerSharedBank>,
}

#[derive(Clone, Copy)]
struct HostedWorkerSharedBank { component: u64, executive: u64, bytes: u64 }

struct ExecVaWindow { code_va: u64, data_va: u64 }
impl ExecVaWindow {
    fn try_for_instance(instance: usize) -> Option<Self> {
        (instance == 1).then_some(Self { code_va: 0, data_va: 0 })
    }
}

mod hosted_contiguous_ram_broker { pub const APERTURE_BASE: u64 = u64::MAX; }

fn hosted_worker_exec_base_for_alias(slot: u64) -> Option<u64> {
    (slot == 0).then_some(WORKER_EXEC.load(Ordering::Acquire))
}

mod spawn_hosts {
    pub struct PumpChannel { pub worker: usize, pub generation: u64 }
}

struct HostedDriverCaller { runtime: Option<HostedDriverThreadRuntime> }

fn instance_for_pump_channel(
    ch: &spawn_hosts::PumpChannel, reply: u64,
) -> Option<(usize, DriverInstance)> {
    (ch.worker == 0 && ch.generation == 7 && reply == 0x71).then_some((1, DriverInstance {
        image_frames: 1, exec_pool_va: 0, exec_stack_va: 0,
        exec_shared_va: 0, exec_arg_va: 0,
    }))
}

fn hosted_driver_caller(
    instance: usize, _inst: DriverInstance, badge: u64,
) -> Option<HostedDriverCaller> {
    (instance == 1 && badge == 0x44).then_some(HostedDriverCaller {
        runtime: Some(HostedDriverThreadRuntime {
            component_slot: 0, exec_alias_slot: 0,
            component_scratch_va: FSD_WORKER_VADDR + 0x42000,
            exec_scratch_va: 0,
            shared_bank: Some(HostedWorkerSharedBank {
                component: FSD_WORKER_VADDR + FSD_WORKER_BANK_OFFSET,
                executive: WORKER_EXEC.load(Ordering::Acquire),
                bytes: FSD_SHARED_FRAMES * 0x1000,
            }),
        }),
    })
}

mod nt_status {
    #[derive(Clone, Copy)]
    pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const INVALID_PARAMETER: Self = Self(0xc000_000du32 as i32);
        pub fn raw(self) -> i32 { self.0 }
    }
}

mod nt_pnp {
    #[derive(Clone, Copy)]
    pub struct PciConfigAccess { pub length: u16 }
    pub fn validate_pci_config_access(
        bus: u32, slot: u32, offset: u32, length: u32,
    ) -> Result<PciConfigAccess, ()> {
        if bus == 0 && slot == 3 && offset == 0 && length == 0x100 {
            Ok(PciConfigAccess { length: length as u16 })
        } else { Err(()) }
    }
}

mod pnp {
    use super::*;
    pub unsafe fn read_pci_config(
        _: nt_pnp::PciConfigAccess, output: &mut [u8],
    ) -> Result<(), nt_status::NtStatus> {
        READS.fetch_add(1, Ordering::Relaxed);
        output[..4].copy_from_slice(&0x100e_8086u32.to_le_bytes());
        Ok(())
    }
    pub unsafe fn write_pci_config(
        _: nt_pnp::PciConfigAccess, _: &[u8],
    ) -> Result<(), nt_status::NtStatus> { Ok(()) }
}

fn trace_hosted_pci_root_refusal(_: u64, _: usize, _: u64, _: u64, _: u64, _: i32) {}
fn trace_hosted_pci_config(_: u64, _: usize, _: u32, _: u32, _: u32, _: u32,
    _: i32, _: u64, _: u32) {}
"#;

const CASE: &str = r#"
fn main() {
    assert_eq!(SH_PROVIDER_EXPORT_MARSHAL_BASE, 0x1790,
        "provider marshal offset must match the reviewed executive layout");
    let mut bank = vec![0u8; (FSD_SHARED_FRAMES * 0x1000) as usize];
    WORKER_EXEC.store(bank.as_mut_ptr() as u64, Ordering::Release);
    let channel = spawn_hosts::PumpChannel { worker: 0, generation: 7 };
    let range = 0x100u64 << 32;
    let buffer = FSD_WORKER_VADDR + FSD_WORKER_BANK_OFFSET
        + SH_PROVIDER_EXPORT_MARSHAL_BASE;

    let other_worker_buffer = FSD_WORKER_VADDR + FSD_WORKER_STRIDE
        + FSD_WORKER_BANK_OFFSET + SH_PROVIDER_EXPORT_MARSHAL_BASE;
    assert_eq!(service_hosted_driver_pci_config(&channel, 3u64 << 32,
        other_worker_buffer, range, HOSTED_PCI_CONFIG_OP_READ, 0x44, 0x71),
        (STATUS_INVALID_PARAMETER, 0), "another worker's bank is not authority");

    let stale = spawn_hosts::PumpChannel { worker: 0, generation: 6 };
    assert_eq!(service_hosted_driver_pci_config(&stale, 3u64 << 32,
        buffer, range, HOSTED_PCI_CONFIG_OP_READ, 0x44, 0x71),
        (STATUS_ACCESS_DENIED, 0), "a stale physical channel cannot project a bank");

    assert_eq!(hosted_worker_component_base_for_slot(3), Some(FSD_WORKER_VADDR + 3 * FSD_WORKER_STRIDE));
    assert_eq!(hosted_worker_component_base_for_slot(4), None, "a lane past the driver's band");
    let out_of_range = FSD_WORKER_VADDR + FSD_WORKER_BANK_OFFSET
        + FSD_SHARED_FRAMES * 0x1000 - 0x80;
    assert_eq!(service_hosted_driver_pci_config(&channel, 3u64 << 32,
        out_of_range, range, HOSTED_PCI_CONFIG_OP_READ, 0x44, 0x71),
        (STATUS_INVALID_PARAMETER, 0), "a partial bank crossing cannot be projected");
    assert_eq!(READS.load(Ordering::Relaxed), 0,
        "refused projections must not reach physical PCI configuration I/O");

    let (status, bytes) = service_hosted_driver_pci_config(
        &channel, 3u64 << 32, buffer, range, HOSTED_PCI_CONFIG_OP_READ, 0x44, 0x71);
    assert_eq!((status, bytes), (STATUS_SUCCESS, 0x100),
        "authenticated provider worker must project its own marshal bank");
    assert_eq!(READS.load(Ordering::Relaxed), 1);
    let marshal = SH_PROVIDER_EXPORT_MARSHAL_BASE as usize;
    assert_eq!(u32::from_le_bytes(bank[marshal..marshal + 4].try_into().unwrap()), 0x100e_8086);
    assert_eq!(READS.load(Ordering::Relaxed), 1,
        "refused projections must not reach physical PCI configuration I/O");
}
"#;
