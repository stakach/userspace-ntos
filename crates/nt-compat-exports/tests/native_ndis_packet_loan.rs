//! #1268, #1269, #1444: the shadow of a packet that a miniport sends or fills, or that a protocol
//! receives, ends with that loan. The
//! packet's address is handed out again at once, so the executive's own functions are run here
//! over two "driver" memories with packets that reuse the addresses of earlier ones.

use std::path::{Path, PathBuf};
use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const RUNTIME: &str = include_str!("../../nt-hosted-runtime/src/lib.rs");
const SHADOW: &str =
    include_str!("../../../components/ntos-executive/src/hosted_ndis_packet_loan.rs");

fn item<'a>(source: &'a str, marker: &str) -> &'a str {
    let start = source.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let open = start + source[start..].find('{').expect("item body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[start..=open + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated {marker}");
}

fn constant<'a>(marker: &str) -> &'a str {
    let start = DRIVER.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    &DRIVER[start..=start + DRIVER[start..].find(';').unwrap()]
}

fn rustc(args: &[&str], input: &Path) {
    let output = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings"]).args(args).arg(input).output().unwrap();
    assert!(output.status.success(), "fixture compile failed:\n{}",
        String::from_utf8_lossy(&output.stderr));
}

struct Directory(PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const TYPES: [&str; 6] = [
    "enum HostedProviderConstructionState {",
    "struct HostedProviderNdisPacketShadow {",
    "impl HostedProviderNdisPacketShadow {",
    "struct HostedProviderNdisBufferShadow {",
    "impl HostedProviderNdisBufferShadow {",
    "enum PacketBufferOwner {",
];

const CONSTANTS: [&str; 10] = [
    "const NDIS_PACKET_PRIVATE_HEAD_OFFSET_X64",
    "const NDIS_PACKET_PRIVATE_TAIL_OFFSET_X64",
    "const NDIS_PACKET_PRIVATE_OOB_OFFSET_X64",
    "const NDIS_PACKET_MIN_LEN_X64",
    "const NDIS_PACKET_OOB_DATA_LEN_X64",
    "const NDIS_PACKET_EXTENSION_LEN_X64",
    "const NDIS_PACKET_SCATTER_GATHER_INFO_INDEX_X64",
    "const NDIS_PACKET_MAX_SHADOW_LEN_X64",
    "const NDIS_PACKET_BUFFER_CHAIN_MAX",
    "const HOSTED_SG_LIST_SIZE_ONE",
];

const FUNCTIONS: [&str; 47] = [
    "hosted_provider_ndis_packet_shadows_mut", "hosted_provider_ndis_packet_shadows",
    "hosted_provider_ndis_buffer_shadows_mut", "hosted_provider_ndis_buffer_shadows",
    "ndis_packet_shadow_len", "ndis_packet_sg_info_cell_exec",
    "find_hosted_provider_ndis_packet_shadow_by_dependent",
    "find_hosted_provider_ndis_packet_shadow_by_provider_for_dependent",
    "update_hosted_provider_ndis_packet_sg_shadow",
    "release_hosted_provider_ndis_packet_shadow_record",
    "register_hosted_provider_ndis_packet_shadow",
    "release_hosted_provider_ndis_packet_shadow_by_dependent",
    "find_hosted_provider_ndis_buffer_shadow_by_dependent",
    "find_hosted_provider_ndis_buffer_shadow_by_provider_for_dependent",
    "release_hosted_provider_ndis_buffer_shadow_record",
    "release_hosted_provider_ndis_buffer_shadow_by_dependent_exact",
    "release_hosted_provider_ndis_buffer_shadow_by_component_mdl",
    "release_waiting_hosted_provider_ndis_shadows",
    "reserve_hosted_provider_ndis_packet_construction",
    "hosted_provider_ndis_packet_construction_mut",
    "attach_hosted_provider_ndis_packet_construction_buffer",
    "retain_or_clear_failed_hosted_provider_ndis_packet_construction",
    "finish_hosted_provider_ndis_packet_construction",
    "reserve_hosted_provider_ndis_buffer_construction",
    "hosted_provider_ndis_buffer_construction_mut",
    "retain_or_clear_failed_hosted_provider_ndis_buffer_construction",
    "finish_hosted_provider_ndis_buffer_construction",
    "register_hosted_provider_ndis_buffer_shadow",
    "ndis_mdl_virtual_address", "write_ndis_mdl",
    "ensure_hosted_provider_ndis_buffer_shadow_for_dependent_from_provider",
    "construct_hosted_provider_ndis_packet_shadow_from_provider",
    "sync_ndis_buffer_shadow_to_provider", "sync_ndis_buffer_shadow_to_dependent",
    "sync_ndis_packet_buffers_to_dependent", "sync_ndis_packet_sg_to_dependent",
    "sync_ndis_packet_sg_to_provider", "sync_ndis_packet_shadow_to_dependent",
    "provider_marshal_sync_packet_buffers",
    "sync_ndis_packet_shadow_to_provider_with_construction",
    "sync_ndis_packet_shadow_to_provider",
    "service_ndis_send_callback", "service_ndis_send_packets_callback",
    "service_ndis_transfer_data_callback",
    "service_ndis_protocol_receive_packet_callback",
    "provider_marshal_ndis_packet", "copy_bytes",
];

#[test]
fn a_reused_packet_address_is_lent_with_its_own_buffers() {
    let directory = std::env::temp_dir()
        .join(format!("ntos-ndis-packet-loan-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let _remove = Directory(directory.clone());
    let mdl = directory.join("libnt_mdl.rlib");
    rustc(&["--crate-type=rlib", "--crate-name=nt_mdl", "-o", mdl.to_str().unwrap()],
        &Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("nt-mdl/src/lib.rs"));

    let mut source = String::from(SUPPORT);
    for marker in CONSTANTS {
        source.push_str(constant(marker));
        source.push('\n');
    }
    for marker in ["pub struct HostedProviderObjectOwner {", "impl HostedProviderObjectOwner {"] {
        source.push_str(if marker.starts_with("impl") { "" } else {
            "#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n" });
        source.push_str(item(RUNTIME, marker));
        source.push('\n');
    }
    for marker in TYPES {
        source.push_str(if marker.starts_with("impl") { "" } else {
            "#[derive(Clone, Copy, Eq, PartialEq)]\n" });
        source.push_str(item(DRIVER, marker));
        source.push('\n');
    }
    source.push_str(constant("const EMPTY_HOSTED_PROVIDER_OBJECT_OWNER"));
    for name in FUNCTIONS {
        source.push_str(item(DRIVER, &format!("\nunsafe fn {name}(")));
    }
    for name in ["component_subrange_offset", "hosted_provider_mdl_key", "hosted_dependent_mdl_key"] {
        source.push_str(item(DRIVER, &format!("\nfn {name}(")));
    }
    source.push_str(&format!("\nmod hosted_ndis_packet_loan {{\n{}\n}}\n",
        SHADOW.replace("//!", "//")));
    source.push_str(CASES);

    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    rustc(&["--test", "--extern", &format!("nt_mdl={}", mdl.display()),
        "-o", binary.to_str().unwrap()], &input);
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "packet loan regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

/// Component addresses are host addresses here; each driver's pool counts what is live.
const SUPPORT: &str = r#"
use std::collections::{BTreeMap, BTreeSet};
use std::ptr::{read_unaligned, write_unaligned};
use std::sync::atomic::{AtomicU64, Ordering};
use nt_mdl::MdlKey;

const STATUS_SUCCESS: i32 = 0;
const STATUS_INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;
const STATUS_DEVICE_NOT_READY: i32 = 0xc000_00a3u32 as i32;
const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xc000_009au32 as i32;
const PROVIDER_CALLBACK_STACK_QWORDS: usize = 8;
static HOSTED_PROVIDER_NDIS_PACKET_SHADOW_REJECTIONS: AtomicU64 = AtomicU64::new(0);
static HOSTED_PROVIDER_NDIS_BUFFER_SHADOW_REJECTIONS: AtomicU64 = AtomicU64::new(0);
static mut HOSTED_PROVIDER_NDIS_PACKET_SHADOWS: Option<Vec<HostedProviderNdisPacketShadow>> = None;
static mut HOSTED_PROVIDER_NDIS_BUFFER_SHADOWS: Option<Vec<HostedProviderNdisBufferShadow>> = None;

mod nt_status {
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct NtStatus(i32);
    impl NtStatus {
        pub const INVALID_PARAMETER: Self = Self(0xc000_000du32 as i32);
        pub const INVALID_DEVICE_REQUEST: Self = Self(0xc000_0010u32 as i32);
        pub const OBJECT_NAME_COLLISION: Self = Self(0xc000_0035u32 as i32);
        pub const DEVICE_BUSY: Self = Self(0x8000_0011u32 as i32);
        pub fn raw(self) -> i32 { self.0 }
    }
}

#[derive(Clone, Copy)]
struct DriverInstance { index: usize, ready: bool, exec_shared_va: u64 }
#[derive(Clone, Copy)]
struct DomainId(u64);
impl DomainId { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy)]
struct HostedDomainIdentity { domain_id: DomainId, cookie: u64 }
fn domain(index: usize) -> HostedDomainIdentity {
    HostedDomainIdentity { domain_id: DomainId(100 + index as u64), cookie: 200 + index as u64 }
}

static mut STOPPED: Option<usize> = None;
fn instance(index: usize) -> Option<DriverInstance> {
    Some(DriverInstance { index, ready: unsafe { STOPPED } != Some(index), exec_shared_va: 0 })
}

fn hosted_provider_object_owner_for_pair(p: usize, d: usize) -> Option<HostedProviderObjectOwner> {
    let (p, d) = (domain(p), domain(d));
    HostedProviderObjectOwner::new(p.domain_id.0, p.cookie, d.domain_id.0, d.cookie)
}
fn hosted_provider_object_owner_is_live(o: HostedProviderObjectOwner, p: usize, d: usize) -> bool {
    hosted_provider_object_owner_for_pair(p, d) == Some(o)
}
fn hosted_provider_object_owner_is_current(o: HostedProviderObjectOwner, p: usize, d: usize) -> bool {
    hosted_provider_object_owner_is_live(o, p, d)
}

#[derive(Default)]
struct World {
    live: BTreeMap<(usize, u64), Vec<u64>>,
    /// Drivers whose pool a stopped thread of theirs holds.
    busy: BTreeSet<usize>,
    mdls: BTreeSet<(u64, u64, u64)>,
}
static mut WORLD: Option<World> = None;
fn world() -> &'static mut World {
    unsafe { (*std::ptr::addr_of_mut!(WORLD)).get_or_insert_with(World::default) }
}
unsafe fn hosted_instance_pool_alloc(inst: DriverInstance, bytes: u64) -> Option<u64> {
    let block = vec![0u64; bytes as usize / 8 + 1];
    let va = block.as_ptr() as u64;
    world().live.insert((inst.index, va), block);
    Some(va)
}
unsafe fn release_hosted_instance_pool_allocation_if_live(inst: DriverInstance, va: u64) -> bool {
    if world().busy.contains(&inst.index) { return false; }
    world().live.remove(&(inst.index, va));
    true
}
unsafe fn hosted_instance_pool_free(inst: DriverInstance, va: u64) {
    world().live.remove(&(inst.index, va));
}
/// Memory that a card and its driver share: no other driver has it.
static mut DMA: Option<(usize, u64, u64)> = None;
fn in_dma(va: u64) -> Option<usize> {
    unsafe { DMA }.filter(|(_, base, len)| (*base..base + len).contains(&va)).map(|(index, ..)| index)
}
fn component_to_exec_va_for_instance(_: usize, _: DriverInstance, va: u64, _: u64) -> Option<u64> {
    (va != 0 && in_dma(va).is_none()).then_some(va)
}
unsafe fn component_or_dma_common_to_exec_va(
    index: usize, inst: DriverInstance, owner: DriverInstance, va: u64, bytes: u64,
) -> Option<u64> {
    component_to_exec_va_for_instance(index, inst, va, bytes)
        .or_else(|| dma_common_subrange_exec_va(owner, va, bytes))
}
unsafe fn dma_common_subrange_exec_va(inst: DriverInstance, va: u64, _: u64) -> Option<u64> {
    (in_dma(va) == Some(inst.index)).then_some(va)
}

struct Registry;
fn raw(key: MdlKey) -> (u64, u64, u64) { (key.domain_id, key.domain_cookie, key.component_va) }
impl Registry {
    fn can_free_key(&self, key: MdlKey) -> Result<(), nt_mdl::MdlError> {
        self.id_for(key).map(|_| ()).ok_or(nt_mdl::MdlError::StaleId)
    }
    fn id_for(&self, key: MdlKey) -> Option<()> { world().mdls.contains(&raw(key)).then_some(()) }
    fn free_key(&mut self, key: MdlKey) -> Result<(), nt_mdl::MdlError> {
        world().mdls.remove(&raw(key)).then_some(()).ok_or(nt_mdl::MdlError::StaleId)
    }
}
fn hosted_mdl_registry_mut() -> Registry { Registry }
unsafe fn register_hosted_projected_mdl(
    _: DriverInstance, key: MdlKey, _: u64, _: u64,
) -> Result<(), nt_status::NtStatus> {
    world().mdls.insert(raw(key)).then_some(()).ok_or(nt_status::NtStatus::OBJECT_NAME_COLLISION)
}

mod hosted_device_allocations {
    pub mod dma_owned_sg_alias { pub fn contains(_: u64) -> bool { false } }
    pub fn copy_dma_private_sg_list(
        _: super::DriverInstance, _: u64, _: u64,
    ) -> Result<(), super::nt_status::NtStatus> { unreachable!() }
}
// The miniport adds no buffers of its own to a packet it was sent.
unsafe fn provider_ndis_buffer_for_dependent(
    p: usize, _: DriverInstance, d: usize, _: DriverInstance, mdl: u64,
) -> Result<(HostedProviderNdisBufferShadow, bool), i32> {
    find_hosted_provider_ndis_buffer_shadow_by_dependent(p, d, mdl)
        .map(|(_, shadow)| (shadow, false)).ok_or(STATUS_INVALID_PARAMETER)
}

#[derive(Default)]
struct ProviderMarshalState {
    ndis_packet_copyback_dependent_component_va: u64,
    ndis_packet_copyback_provider_component_va: u64,
    ndis_packet_copyback_bytes: u64,
}
unsafe fn ensure_hosted_provider_ndis_packet_shadow_for_provider_from_dependent(
    _: usize, _: DriverInstance, _: usize, _: DriverInstance, _: u64, _: bool,
) -> Result<HostedProviderNdisPacketShadow, i32> { unreachable!("ndis made every packet here") }

struct HostedProviderCallbackDispatcher<'a>(&'a mut dyn FnMut([u64; 4]) -> Result<u64, i32>);
#[derive(Clone, Copy)]
struct HostedProviderMarshalWindow { component_base: u64, exec_base: u64, capacity: u64 }
#[derive(Clone, Copy)]
struct HostedProviderMarshalWindowSource;
impl HostedProviderMarshalWindowSource {
    fn source_component_to_exec(self, _: usize, _: DriverInstance, va: u64, _: u64) -> Option<u64> {
        Some(va)
    }
}
#[derive(Clone, Copy)]
struct HostedProviderCallbackRecord { dependent_instance: usize }
#[derive(Clone, Copy)]
struct Binding { device_id: u64 }
fn current_hosted_device_dispatch_binding(_: usize) -> Option<Binding> { None }
fn hosted_resource_binding_by_device_id(_: u64) -> Option<Binding> { None }
fn copy_provider_dma_state_to_bound_dependent(_: Binding, _: u64, _: u64) -> Result<(), i32> { Ok(()) }
fn provider_callback_marshal_window(_: HostedProviderMarshalWindow, _: u64, _: u64) -> Result<(), i32> { Ok(()) }
unsafe fn provider_marshal_zero(va: u64, bytes: u64) { std::ptr::write_bytes(va as *mut u8, 0, bytes as usize) }
fn dispatch_dependent_provider_callback(
    dispatch: &mut HostedProviderCallbackDispatcher<'_>, _: HostedProviderCallbackRecord,
    _: DriverInstance, _: u64, args: [u64; 4], _: [u64; PROVIDER_CALLBACK_STACK_QWORDS],
) -> Result<u64, i32> { (dispatch.0)(args) }
unsafe fn with_tail(
    dispatch: &mut HostedProviderCallbackDispatcher<'_>,
    body: impl FnOnce(&mut HostedProviderCallbackDispatcher<'_>) -> Result<u64, i32>,
    tail: impl FnOnce(&mut HostedProviderCallbackDispatcher<'_>, Result<u64, i32>) -> Result<u64, i32> + 'static,
) -> Result<u64, i32> {
    let result = body(dispatch);
    tail(dispatch, result)
}
"#;

const CASES: &str = r#"
const NDIS: usize = 4;
const TCPIP: usize = 12;
const NIC: usize = 28;
const PENDING: u64 = 0x103;
const BUSY: i32 = 0x8000_0011u32 as i32;

struct Packet { packet: Vec<u64>, mdls: Vec<Vec<u64>>, data: Vec<Vec<u8>> }
impl Packet {
    fn new() -> Self { Self { packet: vec![0; 64], mdls: Vec::new(), data: Vec::new() } }
    /// ndis hands the same memory out again for a packet with other buffers.
    fn fill(&mut self, parts: &[&[u8]]) -> u64 {
        self.packet.fill(0);
        while self.mdls.len() < parts.len() { self.mdls.push(vec![0; 8]); }
        self.data = parts.iter().map(|part| part.to_vec()).collect();
        let base = self.packet.as_ptr() as u64;
        unsafe {
            for (index, part) in self.data.iter().enumerate() {
                let next = if index + 1 < parts.len() { self.mdls[index + 1].as_ptr() as u64 } else { 0 };
                write_ndis_mdl(self.mdls[index].as_ptr() as u64, part.as_ptr() as u64,
                    part.len() as u64, next);
            }
            write_unaligned((base + NDIS_PACKET_PRIVATE_OOB_OFFSET_X64) as *mut u16, 0x68);
            write_unaligned((base + NDIS_PACKET_PRIVATE_HEAD_OFFSET_X64) as *mut u64,
                self.mdls[0].as_ptr() as u64);
            write_unaligned((base + NDIS_PACKET_PRIVATE_TAIL_OFFSET_X64) as *mut u64,
                self.mdls[parts.len() - 1].as_ptr() as u64);
        }
        base
    }
}

/// The bytes the miniport finds behind its packet.
unsafe fn wire(packet: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut mdl = read_unaligned((packet + NDIS_PACKET_PRIVATE_HEAD_OFFSET_X64) as *const u64);
    while mdl != 0 {
        let (va, count) = ndis_mdl_virtual_address(mdl).unwrap();
        bytes.extend_from_slice(std::slice::from_raw_parts(va as *const u8, count as usize));
        mdl = read_unaligned((mdl + nt_mdl::MDL_OFF_NEXT) as *const u64);
    }
    bytes
}

fn send(packet: u64, miniport: &mut dyn FnMut(u64) -> Result<u64, i32>) -> Result<u64, i32> {
    let window = HostedProviderMarshalWindow { component_base: 0, exec_base: 0, capacity: 0 };
    let mut call = |args: [u64; 4]| miniport(args[1]);
    unsafe {
        service_ndis_send_callback(&mut HostedProviderCallbackDispatcher(&mut call), window, NDIS,
            instance(NDIS).unwrap(), HostedProviderCallbackRecord { dependent_instance: NIC },
            instance(NIC).unwrap(), 0, 0, packet, 0)
    }
}
fn complete(packet: u64) { unsafe { hosted_ndis_packet_loan::complete(NDIS, NIC, packet) } }
fn nothing_left() {
    assert!(world().live.is_empty(), "the miniport's copies leaked: {}", world().live.len());
    assert!(world().mdls.is_empty());
}
fn reset() {
    unsafe {
        STOPPED = None;
        DMA = None;
        HOSTED_PROVIDER_NDIS_PACKET_SHADOWS = None;
        HOSTED_PROVIDER_NDIS_BUFFER_SHADOWS = None;
        WORLD = None;
    }
}

#[test]
fn a_pending_send_is_over_when_the_miniport_completes_it() {
    reset();
    let mut memory = Packet::new();
    for parts in [&[&b"arp"[..]][..], &[&b"a longer header"[..], &b"and its payload"[..]], &[&b"x"[..]]] {
        let packet = memory.fill(parts);
        let mut theirs = 0;
        assert_eq!(send(packet, &mut |sent| { theirs = sent; Ok(PENDING) }), Ok(PENDING));
        assert_eq!(unsafe { wire(theirs) }, parts.concat());
        complete(theirs);
    }
    nothing_left();
}

#[test]
fn a_send_that_ends_in_the_call_returns_its_shadow() {
    reset();
    let mut memory = Packet::new();
    for (parts, result) in [(&b"first"[..], Ok(0)), (&b"second, refused by the driver"[..], Err(BUSY)),
        (&b"3"[..], Ok(0xc000_0001)), (&b"the fourth"[..], Ok(0))]
    {
        let packet = memory.fill(&[parts]);
        let mut seen = Vec::new();
        assert_eq!(send(packet, &mut |sent| { seen = unsafe { wire(sent) }; result }), result);
        assert_eq!(seen, parts);
        nothing_left();
    }
}

#[test]
fn a_completion_may_come_before_the_pending_return() {
    reset();
    let mut memory = Packet::new();
    let packet = memory.fill(&[b"quick"]);
    assert_eq!(send(packet, &mut |sent| { complete(sent); Ok(PENDING) }), Ok(PENDING));
    nothing_left();
    // Even when the address is in use for the next packet by then.
    let mut second = 0;
    assert_eq!(send(packet, &mut |sent| {
        complete(sent);
        assert_eq!(send(packet, &mut |next| { second = next; Ok(PENDING) }), Ok(PENDING));
        Ok(PENDING)
    }), Ok(PENDING));
    assert_eq!(unsafe { wire(second) }, b"quick");
    complete(second);
    nothing_left();
}

#[test]
fn ndis_can_free_a_buffer_that_was_sent() {
    reset();
    let mut memory = Packet::new();
    let packet = memory.fill(&[b"data"]);
    let mdl = memory.mdls[0].as_ptr() as u64;
    let data = memory.data[0].as_ptr() as u64;
    // The protocol's own view of the buffer it allocated from ndis.
    let theirs = unsafe { hosted_instance_pool_alloc(instance(TCPIP).unwrap(), 0x40).unwrap() };
    assert!(unsafe { register_hosted_provider_ndis_buffer_shadow(HostedProviderNdisBufferShadow {
        present: true,
        construction_state: HostedProviderConstructionState::Published,
        owner: hosted_provider_object_owner_for_pair(NDIS, TCPIP).unwrap(),
        provider_instance: NDIS, dependent_instance: TCPIP,
        dependent_component_va: theirs, provider_component_va: mdl,
        dependent_data_component_va: data, provider_data_component_va: data, bytes: 4,
        ..HostedProviderNdisBufferShadow::empty()
    }) });
    let mut sent_packet = 0;
    send(packet, &mut |sent| { sent_packet = sent; Ok(PENDING) }).unwrap();
    // A pool that is busy at the completion only delays the release.
    world().busy.insert(NIC);
    complete(sent_packet);
    world().busy.clear();
    unsafe { release_waiting_hosted_provider_ndis_shadows() };
    let freed = unsafe { release_hosted_provider_ndis_buffer_shadow_by_component_mdl(NDIS, domain(NDIS), mdl) };
    assert_eq!(freed, Ok(Some(false)));
    let again = memory.fill(&[b"other data"]);
    assert_eq!(send(again, &mut |sent| { assert_eq!(unsafe { wire(sent) }, b"other data"); Ok(0) }), Ok(0));
    unsafe { hosted_instance_pool_free(instance(TCPIP).unwrap(), theirs) };
    nothing_left();
}

/// The two halves of a buffer that tcpip allocates from ndis; both are root's to free.
fn allocated_buffer(ndis_mdl: u64, tcpip_mdl: u64, data: u64) -> HostedProviderNdisBufferShadow {
    let owner = hosted_provider_object_owner_for_pair(NDIS, TCPIP).unwrap();
    for key in [hosted_provider_mdl_key(owner, ndis_mdl), hosted_dependent_mdl_key(owner, tcpip_mdl)] {
        unsafe { register_hosted_projected_mdl(instance(NDIS).unwrap(), key.unwrap(), data, 4) }.unwrap();
    }
    HostedProviderNdisBufferShadow {
        present: true,
        construction_state: HostedProviderConstructionState::Published,
        owner,
        provider_instance: NDIS, dependent_instance: TCPIP,
        dependent_component_va: tcpip_mdl, provider_component_va: ndis_mdl,
        dependent_data_component_va: data, provider_data_component_va: data, bytes: 4,
        provider_component_owned_by_bridge: true, dependent_component_owned_by_bridge: true,
        ..HostedProviderNdisBufferShadow::empty()
    }
}
fn block(index: usize) -> u64 {
    unsafe { hosted_instance_pool_alloc(instance(index).unwrap(), 0x40).unwrap() }
}
fn free_mdl(index: usize, mdl: u64) -> Result<Option<bool>, nt_status::NtStatus> {
    unsafe {
        release_hosted_provider_ndis_buffer_shadow_by_component_mdl(index, domain(index), mdl)
    }
}

#[test]
fn a_free_does_not_wait_for_the_pool_of_the_other_driver() {
    reset();
    let (theirs, ours) = (block(NDIS), block(TCPIP));
    assert!(unsafe { register_hosted_provider_ndis_buffer_shadow(allocated_buffer(theirs, ours, 0x5000)) });
    world().busy.insert(NDIS);
    assert_eq!(free_mdl(TCPIP, ours), Ok(Some(true)), "tcpip's half is gone, so its free is over");
    assert!(world().live.contains_key(&(NDIS, theirs)));
    // tcpip may get the same address again before the other half is gone.
    let next = block(NDIS);
    assert!(unsafe { register_hosted_provider_ndis_buffer_shadow(allocated_buffer(next, ours, 0x6000)) });
    world().busy.clear();
    unsafe { release_waiting_hosted_provider_ndis_shadows() };
    assert!(!world().live.contains_key(&(NDIS, theirs)));
    assert_eq!(free_mdl(TCPIP, ours), Ok(Some(true)));
    nothing_left();
}

#[test]
fn a_freed_half_leaves_its_address_to_the_next_buffer() {
    reset();
    let (theirs, ours, next) = (block(NDIS), block(TCPIP), block(TCPIP));
    assert!(unsafe { register_hosted_provider_ndis_buffer_shadow(allocated_buffer(theirs, ours, 0x5000)) });
    // Root's half-done free of KVM 52129400883: ndis's half went, tcpip's own pool was held.
    world().busy.insert(TCPIP);
    assert_eq!(free_mdl(TCPIP, ours), Err(nt_status::NtStatus::DEVICE_BUSY));
    assert!(unsafe { register_hosted_provider_ndis_buffer_shadow(allocated_buffer(theirs, next, 0x6000)) },
        "ndis's address is free for its next buffer");
    world().busy.clear();
    assert_eq!(free_mdl(TCPIP, ours), Ok(Some(true)));
    assert_eq!(free_mdl(TCPIP, next), Ok(Some(true)));
    nothing_left();
}

#[test]
fn a_freed_packet_leaves_its_address_to_the_next_packet() {
    reset();
    let ndis_packet = 0x7000;
    let allocated = |ours: u64| HostedProviderNdisPacketShadow {
        present: true,
        construction_state: HostedProviderConstructionState::Published,
        owner: hosted_provider_object_owner_for_pair(NDIS, TCPIP).unwrap(),
        provider_instance: NDIS, dependent_instance: TCPIP,
        dependent_component_va: ours, provider_component_va: ndis_packet,
        bytes: NDIS_PACKET_MIN_LEN_X64, dependent_component_owned_by_bridge: true,
        ..HostedProviderNdisPacketShadow::empty()
    };
    let (first, second) = (block(TCPIP), block(TCPIP));
    unsafe {
        assert!(register_hosted_provider_ndis_packet_shadow(allocated(first)));
        // ndis has taken its packet back and hands it out again at once.
        world().busy.insert(TCPIP);
        assert!(release_hosted_provider_ndis_packet_shadow_by_dependent(NDIS, TCPIP, first));
        assert!(register_hosted_provider_ndis_packet_shadow(allocated(second)));
        world().busy.clear();
        release_waiting_hosted_provider_ndis_shadows();
        assert!(!world().live.contains_key(&(TCPIP, first)));
        assert!(release_hosted_provider_ndis_packet_shadow_by_dependent(NDIS, TCPIP, second));
    }
    nothing_left();
}

#[test]
fn a_stopped_miniport_keeps_its_packet_for_the_teardown() {
    reset();
    let mut memory = Packet::new();
    let packet = memory.fill(&[b"last"]);
    assert_eq!(send(packet, &mut |_| { unsafe { STOPPED = Some(NIC) }; Err(BUSY) }), Err(BUSY));
    assert!(!world().live.is_empty());
}

/// ndis asks the miniport for `into`'s worth of a received frame.
fn transfer(
    packet: u64, miniport: &mut dyn FnMut(u64) -> Result<(u64, u32), i32>,
) -> (Result<u64, i32>, u32) {
    let (window_memory, moved) = ([0u64; 1], [0u32; 1]);
    let base = window_memory.as_ptr() as u64;
    let window = HostedProviderMarshalWindow { component_base: base, exec_base: base, capacity: 8 };
    let mut call = |args: [u64; 4]| miniport(args[0]).map(|(status, bytes)| {
        unsafe { write_unaligned(args[1] as *mut u32, bytes) };
        status
    });
    let result = unsafe {
        service_ndis_transfer_data_callback(&mut HostedProviderCallbackDispatcher(&mut call), window,
            HostedProviderMarshalWindowSource, NDIS, instance(NDIS).unwrap(),
            HostedProviderCallbackRecord { dependent_instance: NIC }, instance(NIC).unwrap(),
            0, packet, moved.as_ptr() as u64, 0, 0, [0; PROVIDER_CALLBACK_STACK_QWORDS])
    };
    (result, unsafe { std::ptr::read_volatile(moved.as_ptr()) })
}
/// The miniport copies `frame` from its card into the packet's one buffer.
unsafe fn receive(packet: u64, frame: &[u8]) {
    let mdl = read_unaligned((packet + NDIS_PACKET_PRIVATE_HEAD_OFFSET_X64) as *const u64);
    let (va, count) = ndis_mdl_virtual_address(mdl).unwrap();
    assert_eq!(count, frame.len() as u64);
    copy_bytes(va, frame.as_ptr() as u64, count);
}

/// The packet of the next frame comes out of the same memory, with a buffer somewhere else.
#[test]
fn a_transfer_fills_the_buffer_of_its_own_packet() {
    reset();
    let mut memory = Packet::new();
    let mut earlier = Vec::new();
    for frame in [&b"an offer"[..], &b"a longer acknowledgement"[..], &b"arp"[..], &b"offer #2"[..]] {
        let packet = memory.fill(&[&vec![0u8; frame.len()]]);
        assert_eq!(
            transfer(packet, &mut |lent| { unsafe { receive(lent, frame) }; Ok((0, frame.len() as u32)) }),
            (Ok(0), frame.len() as u32));
        assert_eq!(unsafe { wire(packet) }, frame);
        nothing_left();
        // Keep the old data in use, so that the next buffer has another address.
        earlier.append(&mut memory.data);
    }
}

#[test]
fn a_refused_transfer_leaves_nothing_behind() {
    reset();
    let mut memory = Packet::new();
    let packet = memory.fill(&[b"....."]);
    assert_eq!(transfer(packet, &mut |_| Err(BUSY)), (Err(BUSY), 0));
    nothing_left();
    assert_eq!(transfer(packet, &mut |_| Ok((0xc000_0001, 0))), (Ok(0xc000_0001), 0));
    nothing_left();
}

#[test]
fn a_pending_transfer_is_over_when_the_miniport_completes_it() {
    reset();
    let mut memory = Packet::new();
    let packet = memory.fill(&[b"....."]);
    let mut theirs = 0;
    assert_eq!(transfer(packet, &mut |lent| { theirs = lent; Ok((PENDING, 0)) }), (Ok(PENDING), 0));
    assert!(!world().live.is_empty(), "the miniport still fills it");
    // `NdisMTransferDataComplete` brings the packet back before ndis is entered.
    unsafe {
        receive(theirs, b"later");
        let (_, shadow) = find_hosted_provider_ndis_packet_shadow_by_dependent(NDIS, NIC, theirs).unwrap();
        sync_ndis_packet_shadow_to_provider(
            NDIS, instance(NDIS).unwrap(), NIC, instance(NIC).unwrap(), shadow, true).unwrap();
    }
    complete(theirs);
    assert_eq!(unsafe { wire(packet) }, b"later");
    nothing_left();
}

#[test]
fn an_array_of_packets_ends_one_by_one() {
    reset();
    let mut memories = [Packet::new(), Packet::new()];
    let packets = [memories[0].fill(&[b"one"]), memories[1].fill(&[b"number two"])];
    let window_memory = [0u64; 2];
    let base = window_memory.as_ptr() as u64;
    let window = HostedProviderMarshalWindow { component_base: base, exec_base: base, capacity: 16 };
    let mut run = |miniport: &mut dyn FnMut([u64; 2]) -> Result<u64, i32>| unsafe {
        let mut call = |args: [u64; 4]| miniport(read_unaligned(args[1] as *const [u64; 2]));
        service_ndis_send_packets_callback(&mut HostedProviderCallbackDispatcher(&mut call), window,
            HostedProviderMarshalWindowSource, NDIS, instance(NDIS).unwrap(),
            HostedProviderCallbackRecord { dependent_instance: NIC }, instance(NIC).unwrap(),
            0, 0, packets.as_ptr() as u64, 2)
    };
    let mut later = 0;
    assert_eq!(run(&mut |sent| {
        assert_eq!(unsafe { (wire(sent[0]), wire(sent[1])) }, (b"one".to_vec(), b"number two".to_vec()));
        complete(sent[0]);
        later = sent[1];
        Ok(0)
    }), Ok(0));
    assert!(!world().live.is_empty());
    complete(later);
    nothing_left();
    assert_eq!(run(&mut |_| Err(BUSY)), Err(BUSY));
    nothing_left();
}

fn indicate(packet: u64, protocol: &mut dyn FnMut(u64) -> Result<u64, i32>) -> Result<u64, i32> {
    let window = HostedProviderMarshalWindow { component_base: 0, exec_base: 0, capacity: 0 };
    let mut call = |args: [u64; 4]| protocol(args[1]);
    unsafe {
        service_ndis_protocol_receive_packet_callback(&mut HostedProviderCallbackDispatcher(&mut call),
            window, NDIS, instance(NDIS).unwrap(),
            HostedProviderCallbackRecord { dependent_instance: TCPIP }, instance(TCPIP).unwrap(),
            0, 0, packet)
    }
}

#[test]
fn a_protocol_that_keeps_nothing_leaves_nothing() {
    reset();
    let mut memory = Packet::new();
    for frame in [&b"arp"[..], &b"a longer reply"[..], &b"3"[..]] {
        let packet = memory.fill(&[frame]);
        assert_eq!(indicate(packet, &mut |lent| { assert_eq!(unsafe { wire(lent) }, frame); Ok(0) }), Ok(0));
        nothing_left();
    }
    let packet = memory.fill(&[b"refused"]);
    assert_eq!(indicate(packet, &mut |_| Err(BUSY)), Err(BUSY));
    nothing_left();
}

/// `NdisReturnPackets`, up to the entry of ndis.
fn give_back(lent: u64) -> Option<u64> {
    unsafe {
        let packet = hosted_ndis_packet_loan::received_packet(NDIS, TCPIP, lent)?;
        hosted_ndis_packet_loan::given_back(NDIS, TCPIP, [packet].as_ptr() as u64, 1);
        Some(packet)
    }
}

#[test]
fn a_protocol_holds_a_packet_until_its_last_return() {
    reset();
    let mut memory = Packet::new();
    for frame in [&b"offer"[..], &b"and the acknowledgement"[..]] {
        let packet = memory.fill(&[frame]);
        let mut held = 0;
        assert_eq!(indicate(packet, &mut |lent| { held = lent; Ok(2) }), Ok(2));
        assert_eq!(unsafe { wire(held) }, frame);
        assert_eq!(give_back(held), Some(packet));
        assert_eq!(unsafe { wire(held) }, frame);
        assert_eq!(give_back(held), Some(packet));
        assert_eq!(give_back(held), None, "it is not the protocol's any more");
        nothing_left();
    }
}

#[test]
fn a_packet_may_come_back_before_the_handler_has_ended() {
    reset();
    let mut memory = Packet::new();
    let packet = memory.fill(&[b"quick"]);
    assert_eq!(indicate(packet, &mut |lent| {
        assert_eq!(give_back(lent), Some(packet));
        assert_eq!(unsafe { wire(lent) }, b"quick", "the handler still has it");
        Ok(1)
    }), Ok(1));
    nothing_left();
}

/// ndis keeps the references of an indicated packet, and the mark that it is still indicating it,
/// in the packet itself. `NdisReturnPackets` waits for that mark to go.
#[test]
fn a_protocol_never_changes_the_state_that_ndis_keeps_in_the_packet() {
    reset();
    let mut memory = Packet::new();
    let packet = memory.fill(&[b"frame"]);
    let state = 0x48;
    let own = unsafe { std::slice::from_raw_parts_mut(packet as *mut u8, 0x68) };
    own[state] = 1;
    let mut held = 0;
    indicate(packet, &mut |lent| { held = lent; Ok(1) }).unwrap();
    own[state] = 0;
    // `NdisGetFirstBufferFromPacket` of the protocol asks ndis about the same packet.
    let asked = unsafe {
        provider_marshal_ndis_packet(&mut ProviderMarshalState::default(), NDIS,
            instance(NDIS).unwrap(), TCPIP, instance(TCPIP).unwrap(), held, false, true, true)
    };
    assert_eq!(asked, Ok(packet));
    give_back(held).unwrap();
    assert_eq!(own[state], 0);
    nothing_left();
}

/// The miniport's half of a packet buffer that lies in its card's DMA memory.
fn card_buffer(memory: &mut Packet, card: &[u8], bytes: u64) -> u64 {
    let (mdl, data) = (memory.mdls[0].as_ptr() as u64, card.as_ptr() as u64);
    unsafe {
        DMA = Some((NIC, data, card.len() as u64));
        write_ndis_mdl(mdl, data, bytes, 0);
    }
    mdl
}

#[test]
fn a_frame_in_the_memory_of_the_card_reaches_the_protocol() {
    reset();
    let mut memory = Packet::new();
    let packet = memory.fill(&[b"-"]);
    let card = b"the frame that the card has written".to_vec();
    let theirs = block(NIC);
    let mdl = card_buffer(&mut memory, &card, card.len() as u64);
    assert!(unsafe { register_hosted_provider_ndis_buffer_shadow(HostedProviderNdisBufferShadow {
        present: true,
        construction_state: HostedProviderConstructionState::Published,
        owner: hosted_provider_object_owner_for_pair(NDIS, NIC).unwrap(),
        provider_instance: NDIS, dependent_instance: NIC,
        dependent_component_va: theirs, provider_component_va: mdl,
        dependent_data_component_va: card.as_ptr() as u64,
        provider_data_component_va: card.as_ptr() as u64, bytes: card.len() as u64,
        ..HostedProviderNdisBufferShadow::empty()
    }) });
    // The driver lends the same buffer again, with a longer frame in it.
    for bytes in [9, card.len()] {
        card_buffer(&mut memory, &card, bytes as u64);
        assert_eq!(indicate(packet, &mut |lent| {
            assert_eq!(unsafe { wire(lent) }, &card[..bytes]);
            let mdl = unsafe { read_unaligned((lent + NDIS_PACKET_PRIVATE_HEAD_OFFSET_X64) as *const u64) };
            assert_eq!(in_dma(unsafe { ndis_mdl_virtual_address(mdl) }.unwrap().0), None);
            Ok(0)
        }), Ok(0));
    }
}
"#;
