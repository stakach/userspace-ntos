//! #1300: ntfs.sys reads its volume with requests from `IoBuildAsynchronousFsdRequest`. The I/O
//! manager does not track those, so nothing is published with them and the READ was refused with
//! STATUS_INVALID_HANDLE. Runs the production lookup of the memory of a forwarded transfer.

const LEDGER: &str =
    include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");

#[test]
fn a_forwarded_read_finds_its_buffers() {
    let lookup = LEDGER.split_once("unsafe fn device_transfer_buffers_unlocked(").unwrap().1
        .split_once("/// Where the executive reaches the data of a captured transfer").unwrap().0;
    let rule = RULE.split_once("pub const fn system_buffer_of(").map_or(String::new(), |(_, rest)|
        format!("const fn system_buffer_of({}\n}}\n", rest.split_once("\n}\n").unwrap().0));
    let source = format!("{SUPPORT}\n{rule}\nunsafe fn device_transfer_buffers_unlocked({lookup}\n{CASES}");
    let directory = std::env::temp_dir().join(format!("nt-read-buffers-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, source).unwrap();
    let compiled = std::process::Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = std::process::Command::new(&binary).output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(ran.status.success(), "{}{}", String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr));
}

/// cdfs marks a request that it splits by putting the number of its parts in the union.
#[test]
fn a_completed_request_that_was_split_has_no_system_buffer() {
    let launch: String = include_str!("../../../components/ntos-executive/src/driver_launch.rs")
        .split_whitespace().collect();
    let completion = launch.split_once("letinformation=read_unaligned((irp+0x38)as*constu64);").unwrap().1;
    let completion = &completion[..completion.find("letsource=").unwrap()];
    assert!(completion.contains("letsysbuf=nt_io_manager::irp_request_flags::system_buffer_of(irp_flags,"));
}

/// The production rule for `Irp->AssociatedIrp`.
const RULE: &str = include_str!("../../nt-io-manager/src/irp_request_flags.rs");

const SUPPORT: &str = r##"
use core::ptr::read_unaligned;
const IRP_ASSOCIATED_IRP: u32 = 8;
const IRP_BUFFERED_IO: u32 = 0x10;
#[derive(Clone, Copy, PartialEq, Debug)] struct Domain;
#[derive(Clone, Copy, PartialEq, Debug)] enum SourceIrpOwner { HostedDriver(usize), HostedCaller(usize), Win32k }
#[derive(Clone, Copy, PartialEq, Debug)] struct SourceIrpTicket;
#[derive(Clone, Copy, PartialEq, Debug)] enum DeviceTransferKind { Read, Write, Flush, Shutdown }
impl DeviceTransferKind { fn has_data(self) -> bool { matches!(self, Self::Read | Self::Write) } }
#[derive(Clone, Copy, PartialEq, Debug)]
struct SourceIrpAllocation { owner: SourceIrpOwner, domain: Domain, component_address: u64, bytes: u64, stack_count: u8 }
#[derive(Clone, Copy)] struct DriverInstance { exec_pool_va: u64 }
fn instance_domain_identity(_: DriverInstance) -> Option<Domain> { Some(Domain) }
struct Ledger;
impl Ledger {
    fn matches(&self, _: SourceIrpOwner, _: SourceIrpAllocation, _: SourceIrpTicket) -> bool { true }
    fn admits_forward(&self, _: SourceIrpTicket, _: SourceIrpAllocation) -> bool { true }
}
fn ledger() -> Ledger { Ledger }
fn allocation_unlocked(index: usize, inst: DriverInstance, component_address: u64, bytes: u64,
    stack_count: u8) -> Option<SourceIrpAllocation> {
    Some(SourceIrpAllocation { owner: SourceIrpOwner::HostedDriver(index), domain: Domain,
        component_address, bytes, stack_count })
}
#[derive(Clone, Copy, PartialEq)] enum SourceIrpAuxiliaryPhase { Protected, Completing }
#[derive(Clone, Copy)] struct SourceIrpAuxiliary { intact: bool }
#[derive(Clone, Copy)] enum SourceIrpAuxiliaryError { NotFound, WrongIdentity }
type Record = Result<(SourceIrpAuxiliary, SourceIrpAuxiliaryPhase), SourceIrpAuxiliaryError>;
thread_local! { static RECORD: std::cell::Cell<Record> =
    const { std::cell::Cell::new(Err(SourceIrpAuxiliaryError::NotFound)) }; }
struct Auxiliaries;
impl Auxiliaries { fn snapshot(&self, _: SourceIrpTicket, _: SourceIrpAllocation) -> Record { RECORD.get() } }
fn auxiliary() -> Auxiliaries { Auxiliaries }
unsafe fn auxiliary_matches_unlocked(_: usize, _: DriverInstance, record: SourceIrpAuxiliary,
    _: SourceIrpAuxiliaryPhase) -> bool { record.intact }
#[derive(Clone, Copy, PartialEq, Debug)] struct Pool { component_address: u64, bytes: u64 }
#[derive(Clone, Copy, PartialEq, Debug)]
enum SourceMemoryIdentity { Pool { allocation: Pool, component_address: u64, bytes: u64 } }
#[derive(Clone, Copy, PartialEq, Debug)] struct SourceDeviceTransferBuffers {
    source: SourceIrpAllocation, ticket: SourceIrpTicket, memory: Option<SourceMemoryIdentity>,
    system_buffer: Option<Pool>, mdl: Option<Pool>, completion: Option<u8> }
const PUBLISHED: SourceMemoryIdentity = SourceMemoryIdentity::Pool {
    allocation: Pool { component_address: 1, bytes: 1 }, component_address: 1, bytes: 1 };
impl SourceDeviceTransferBuffers { fn built(_: SourceIrpAuxiliary) -> Option<Self> {
    Some(Self { source: PACKET, ticket: SourceIrpTicket, memory: Some(PUBLISHED), system_buffer: None,
        mdl: None, completion: Some(1) }) } }
unsafe fn hosted_pool_allocation_exec_va(pool: u64, _: u64, _: u64) -> Option<u64> { Some(pool) }
unsafe fn exact_pool_identity_unlocked(_: DriverInstance, address: u64, bytes: u64) -> Option<Pool> {
    pool_range_identity_unlocked(DriverInstance { exec_pool_va: 0 }, address, bytes) }
/// Addresses from 0x9000 are not pool memory.
unsafe fn pool_range_identity_unlocked(_: DriverInstance, address: u64, bytes: u64) -> Option<Pool> {
    (address != 0 && address < 0x9000).then_some(Pool { component_address: address, bytes }) }
unsafe fn mdl_identity_unlocked(_: DriverInstance, _: Domain, mdl: u64, _: u32) -> Option<(Pool, u64)> {
    Some((Pool { component_address: mdl, bytes: 0x30 }, 0x5000)) }
"##;

const CASES: &str = r##"
const PACKET: SourceIrpAllocation = SourceIrpAllocation { owner: SourceIrpOwner::HostedDriver(3),
    domain: Domain, component_address: 0x1000, bytes: 0x118, stack_count: 1 };
fn buffers(owner: SourceIrpOwner, mdl: u64, system: u64, user: u64) -> Option<SourceDeviceTransferBuffers> {
    transfer(DeviceTransferKind::Read, owner, mdl, system, user)
}
fn transfer(kind: DeviceTransferKind, owner: SourceIrpOwner, mdl: u64, system: u64, user: u64)
    -> Option<SourceDeviceTransferBuffers> {
    sent(kind, owner, if system != 0 { IRP_BUFFERED_IO } else { 0 }, mdl, system, user)
}
fn sent(kind: DeviceTransferKind, owner: SourceIrpOwner, flags: u32, mdl: u64, associated: u64, user: u64)
    -> Option<SourceDeviceTransferBuffers> {
    let mut irp = [0u64; 32];
    (irp[1], irp[2], irp[3], irp[14]) = (mdl, u64::from(flags), associated, user);
    let inst = DriverInstance { exec_pool_va: irp.as_ptr() as u64 };
    unsafe { device_transfer_buffers_unlocked(3, inst, SourceIrpAllocation { owner, ..PACKET },
        SourceIrpTicket, kind, 0x200) }
}
fn at(component_address: u64) -> SourceMemoryIdentity { SourceMemoryIdentity::Pool {
    allocation: Pool { component_address, bytes: 0x200 }, component_address, bytes: 0x200 } }
const BUILT: SourceIrpOwner = SourceIrpOwner::HostedDriver(3);

#[test]
fn an_untracked_request_names_its_own_buffers() {
    let direct = buffers(BUILT, 0x2000, 0, 0).expect("a locked MDL");
    assert_eq!((direct.memory, direct.mdl.unwrap().component_address), (Some(at(0x5000)), 0x2000));
    assert_eq!(direct.completion, None, "its completion routine ends it");
    let buffered = buffers(BUILT, 0, 0x3000, 0x4000).expect("a system buffer");
    assert_eq!((buffered.memory, buffered.system_buffer.unwrap().component_address),
        (Some(at(0x4000)), 0x3000));
    assert_eq!(buffers(BUILT, 0, 0, 0x4000).expect("neither").memory, Some(at(0x4000)));
    assert_eq!(buffers(BUILT, 0, 0, 0xa000), None, "memory outside the driver's pool");
}

/// #1367: exFAT writes and flushes its volume with packets of its own.
#[test]
fn a_write_names_its_data_and_a_flush_or_shutdown_names_nothing() {
    use DeviceTransferKind::{Flush, Shutdown, Write};
    let direct = transfer(Write, BUILT, 0x2000, 0, 0).expect("a locked MDL");
    assert_eq!(direct.memory, Some(at(0x5000)));
    let buffered = transfer(Write, BUILT, 0, 0x3000, 0).expect("a copy in a system buffer");
    assert_eq!((buffered.memory, buffered.system_buffer.unwrap().component_address), (None, 0x3000));
    assert_eq!(transfer(Write, BUILT, 0, 0, 0), None, "a write of nothing");
    for kind in [Flush, Shutdown] {
        let none = transfer(kind, BUILT, 0, 0, 0).expect("a request without data");
        assert_eq!((none.memory, none.system_buffer, none.mdl), (None, None, None));
    }
}

/// #1450: cdfs reads the last, partly used sector of a file with an IRP of its own. The union that
/// holds a system buffer elsewhere holds the request that the IRP is a part of.
#[test]
fn a_part_of_a_request_does_not_take_the_whole_for_a_buffer() {
    use DeviceTransferKind::{Read, Write};
    for kind in [Read, Write] {
        for master in [0x3000, 0xa000] {
            let part = sent(kind, BUILT, IRP_ASSOCIATED_IRP, 0x2000, master, 0).expect("a locked MDL");
            assert_eq!((part.memory, part.system_buffer), (Some(at(0x5000)), None));
        }
    }
}

#[test]
fn a_tracked_request_has_what_was_published() {
    let record = |intact, phase| RECORD.set(Ok((SourceIrpAuxiliary { intact }, phase)));
    record(true, SourceIrpAuxiliaryPhase::Protected);
    assert_eq!(buffers(BUILT, 0x2000, 0, 0).unwrap().memory, Some(PUBLISHED));
    record(false, SourceIrpAuxiliaryPhase::Protected);
    assert_eq!(buffers(BUILT, 0x2000, 0, 0), None, "a changed packet");
    record(true, SourceIrpAuxiliaryPhase::Completing);
    assert_eq!(buffers(BUILT, 0x2000, 0, 0), None, "a completed packet");
    RECORD.set(Err(SourceIrpAuxiliaryError::WrongIdentity));
    assert_eq!(buffers(BUILT, 0x2000, 0, 0), None, "another packet's record");
}

#[test]
fn only_the_owner_is_answered() {
    assert!(buffers(SourceIrpOwner::HostedCaller(3), 0x2000, 0, 0).is_some());
    for other in [SourceIrpOwner::HostedDriver(4), SourceIrpOwner::HostedCaller(4), SourceIrpOwner::Win32k] {
        assert_eq!(buffers(other, 0x2000, 0, 0), None);
    }
}
"##;
