//! #1036: win32k reaches an image page of its client through the client's own page rules. Runs
//! the production mapping and the production test for client memory with recorded effects.

use std::process::Command;

const ATTACH: &str = include_str!("../../../components/ntos-executive/src/win32k_attach.rs");
const SOURCE: &str = include_str!("../../../components/ntos-executive/src/client_page_source.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const PAGEIN: &str = include_str!("../../../components/ntos-executive/src/provider_view_pagein.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn function(source: &'static str, start: &str) -> &'static str {
    let from = source.find(start).unwrap_or_else(|| panic!("{start}"));
    let end = source[from..].find("\n}\n").expect("function end") + 3;
    &source[from..from + end]
}

#[test]
fn win32k_maps_client_image_pages_by_the_clients_rules() {
    let production = [
        function(SOURCE, "unsafe fn is_client_view("),
        function(SOURCE, "unsafe fn client_private_protection("),
        function(SOURCE, "unsafe fn follows_client_rules("),
        function(SOURCE, "pub(crate) unsafe fn is_client_page("),
        function(SOURCE, "enum ClientPage {"),
        "mod client_page_source { use super::*;\n",
        function(SOURCE, "pub(super) unsafe fn select("),
        "}\n",
        function(ATTACH, "pub(crate) unsafe fn map_csrss_page_into_win32k("),
        function(ATTACH, "pub(crate) unsafe fn client_view_access("),
        function(PUMP, "unsafe fn pump_client_view_write("),
        function(PUMP, "unsafe fn pump_client_view_refusal("),
        function(PUMP, "unsafe fn client_refusal("),
        function(PUMP, "unsafe fn pump_service_win32k_fault("),
        function(PUMP, "unsafe fn pump_unmapped_client_address("),
    ]
    .concat();
    let directory = std::env::temp_dir().join(format!("nt-w32-image-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&input, HARNESS.replace("/* production */", &production).replace("/* page-in */", PAGEIN)).unwrap();
    let compile = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "-Awarnings", "--test"])
        .arg(input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    let result = if compile.status.success() {
        Command::new(binary)
            .arg("--test-threads=1")
            .output()
            .unwrap()
    } else {
        compile
    };
    std::fs::remove_dir_all(directory).unwrap();
    assert!(
        result.status.success(),
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

/// #1049: a page of the band is given back with its frame, so win32k's alias of it goes first.
#[test]
fn a_released_session_page_leaves_win32k_first() {
    let views = include_str!("../../../components/ntos-executive/src/win32k_session_views.rs");
    let retire = function(views, "unsafe fn retire_page(");
    let detach = retire.find("detach_attached_client_page(").expect("detach");
    assert!(detach < retire.find("release_session_view_page_from_client(").unwrap());
    assert!(detach < retire.find("cnode_revoke_r(").unwrap());
}

/// win32k would repeat its instruction for ever if a page that cannot be mapped were never reported.
#[test]
fn a_page_that_cannot_be_mapped_is_reported_to_win32k() {
    let worker = include_str!("../../../components/ntos-executive/src/native_image_pagein_work.rs");
    let waits = &worker[worker.find("const fn repeats_instruction(").expect("rule")..];
    assert!(waits[..waits.find("\n    }\n").unwrap()].contains("PageInCoordinator::Provider {"));
    assert_eq!(worker.matches("purpose if purpose.repeats_instruction() => Phase::Cancel").count(), 2);
}

/// The write is retried before the fault may become an exception, and a refusal before a wall.
#[test]
fn the_pump_asks_the_client_before_it_raises_or_stops() {
    let pump = &PUMP[PUMP.find("unsafe fn component_pump_loop(").expect("pump")..];
    let retry = pump.find("pump_client_view_write(ch,").expect("retry");
    let native = pump.find("let native_fault =").expect("exception");
    let refusal = pump.find("pump_client_view_refusal(ch,").expect("refusal");
    assert!(retry < native && native < refusal);
}

/// win32k's view of a shared frame ends when the client's first write replaces that frame.
#[test]
fn a_copied_page_detaches_win32k_from_the_shared_frame() {
    let promote = function(MAIN, "unsafe fn vm_promote_image_cow_page(");
    let detach = promote.find("detach_attached_client_page(").expect("detach");
    assert!(promote.find("make_backing_private(").unwrap() < detach);
    assert!(detach < promote.find("shared_image_mapping_take_for(").unwrap());
    assert!(detach < promote.find("vm_frame_acquire(").unwrap());
}

/// #1049: win32k's writable alias would outlive the protection that allowed it.
#[test]
fn a_new_protection_ends_win32ks_alias() {
    let protect = include_str!("../../../components/ntos-executive/src/exec_virtual_memory_protect.rs");
    let remap = &protect[protect.find("unsafe fn remap(").unwrap()..];
    assert!(remap.find("detach_attached_client_page(").expect("detach") < remap.find("vm_reprotect_private_frame(").unwrap());
    let private = function(MAIN, "unsafe fn vm_reprotect_private_page(");
    assert!(private.find("detach_attached_client_page(").expect("detach") < private.find("vm_reprotect_private_frame(").unwrap());
}

const HARNESS: &str = r#"
extern crate alloc;
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
const RW_NX: u64 = 3;
const RO_NX: u64 = 1;
const CLIENT: u64 = 8;
const PAGE: u64 = 0x7ff_b600_0000;
const ACCESS_VIOLATION: u32 = 0xC000_0005;
const IN_PAGE_ERROR: u32 = 0xC000_0006;
const GUARD_PAGE: u32 = 0x8000_0001;

#[derive(Clone, Copy, PartialEq)]
enum Backing { Absent, Shared(u64), Clean(u64), Private(u64) }
struct World { kind: u32, writable: bool, backing: Backing, attached: Option<(u64, u64)>, trimmed: bool, unread: bool,
    epoch: u64, reads: Vec<(u64, nt_address_space::FaultAccess)>, submit: Result<bool, u32>, guarded: bool, caller: usize, elsewhere: bool,
    private: Option<Option<u32>>, reserved: bool, stack: Option<Result<bool, u32>>,
    session: Option<Option<u64>>, own: Vec<u64>, unwritten: bool }
thread_local! { static WORLD: RefCell<World> = RefCell::new(World {
    kind: nt_address_space::MEM_IMAGE, writable: true, backing: Backing::Absent, attached: None, trimmed: false, unread: false, epoch: 1, reads: vec![], submit: Ok(true), guarded: false, caller: CLIENT as usize, elsewhere: false, private: None, reserved: false, stack: None, session: None, own: vec![], unwritten: false }); }
fn world<R>(f: impl FnOnce(&mut World) -> R) -> R { WORLD.with(|w| f(&mut w.borrow_mut())) }

mod nt_address_space {
    pub const MEM_IMAGE: u32 = 0x100_0000; pub const MEM_MAPPED: u32 = 0x4_0000; pub const MEM_PRIVATE: u32 = 0x2_0000;
    pub const STATUS_ACCESS_VIOLATION: u32 = super::ACCESS_VIOLATION;
    pub mod copy { pub const STATUS_GUARD_PAGE_VIOLATION: u32 = crate::GUARD_PAGE; }
    pub const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
    #[derive(Clone, Copy, Debug, PartialEq)] pub enum FaultAccess { Read, Write }
    #[derive(Clone, Copy)] pub struct Info { pub type_: u32 }
    pub const PAGE_READONLY: u32 = 2; pub const PAGE_READWRITE: u32 = 4;
    pub fn protection_permits(protection: u32, access: FaultAccess) -> bool {
        protection == PAGE_READWRITE || protection == PAGE_READONLY && access == FaultAccess::Read
    }
    pub struct Extents; impl Extents {
        pub fn extent_at(&self, _: u64) -> Option<()> { super::world(|w| w.private.map(|_| ())) }
        pub fn protection_at(&self, _: u64) -> Option<u32> { super::world(|w| w.private.flatten()) }
    }
}
mod nt_fs { pub const STATUS_INVALID_HANDLE: u32 = 0xC000_0008; }
#[derive(Clone, Copy, PartialEq)] struct Process { generation: ProcessGeneration }
#[derive(Clone, Copy, PartialEq)] enum ProcessGeneration { Hosted(u64) }
#[derive(Clone, Copy)] struct WindowOwner { pi: usize, process: Process, vspace: u64 }
#[derive(Clone, Copy)] struct Caller;
struct Tid; impl Tid { fn thread_id(&self) -> u32 { 77 } }
impl Caller { fn pi(&self) -> usize { world(|w| w.caller) } fn badge(&self) -> u64 { 5 } fn thread(&self) -> Tid { Tid } }
mod nt_user_host {
    pub mod provider_logical_caller { pub(crate) use crate::Caller as ProviderLogicalCaller; }
    pub mod process_identity { pub(crate) use crate::Process as ProcessIdentity; }
}
struct ExecNtHandler { current_tid: u64 }
impl ExecNtHandler {
    /// The access as the calling thread's own, which takes the guard off once.
    unsafe fn prepare_copy_page(&mut self, pi: usize, page: u64, access: nt_address_space::FaultAccess) -> Result<(), u32> {
        assert_eq!((self.current_tid, pi, page), (77, 8, PAGE));
        world(|w| {
            // Asked again only for a write or a reserved page of the read-only view.
            if w.session.is_some() { return Err(ACCESS_VIOLATION); }
            if w.reserved || access == nt_address_space::FaultAccess::Write && !w.writable { return Err(ACCESS_VIOLATION); }
            if w.caller != CLIENT as usize { return Err(ACCESS_VIOLATION); }
            if std::mem::take(&mut w.guarded) { return Err(GUARD_PAGE); }
            Ok(())
        })
    } fn capture_process_identity(&self, _: usize) -> Option<Process> {
    Some(Process { generation: ProcessGeneration::Hosted(world(|w| w.epoch)) }) } }
static mut HANDLER: ExecNtHandler = ExecNtHandler { current_tid: 1 };
unsafe fn process_vm_region_map(_: usize) -> Option<nt_address_space::Extents> { Some(nt_address_space::Extents) }
mod hosted_stack_growth {
    use super::*;
    pub unsafe fn grow_for_call(handler: &mut ExecNtHandler, pi: usize, badge: u64, page: u64, _: nt_address_space::FaultAccess) -> Result<bool, u32> {
        assert_eq!((handler.current_tid, pi, badge, page), (77, 8, 5, PAGE));
        world(|w| w.stack.take().map_or(Ok(false), |grown| { w.guarded = false; grown }))
    }
}
mod allocator { pub fn enter_durable() {} }
fn print_str(_: &[u8]) {} fn print_u64(_: u64) {} fn print_hex_u64(_: u64) {}
mod routed_pagein_source {
    use super::*;
    #[derive(Clone, Copy)] pub enum PageInCoordinator { Provider { token: u64, caller_pi: usize } }
    /// The worker starts a read for the thread the handler names.
    pub unsafe fn submit(handler: &mut ExecNtHandler, by: PageInCoordinator, pi: usize, page: u64, access: nt_address_space::FaultAccess, reply: u64) -> Result<Option<()>, u32> {
        let PageInCoordinator::Provider { token, caller_pi } = by;
        assert_eq!((handler.current_tid, caller_pi, pi, page, reply), (77, 8, 8, PAGE, 0));
        world(|w| { w.reads.push((token, access)); w.submit.map(|routed| routed.then_some(())) })
    }
}
mod write_watch { pub unsafe fn withholds_write(_: u64, _: u64) -> bool { super::world(|w| w.unwritten) } }
struct Frames; static CLIENT_FRAME_REGISTRY: Frames = Frames;
struct Pagefile; static PROCESS_PAGEFILE: Pagefile = Pagefile;
impl Pagefile { fn contains(&self, _: u64, _: u64) -> bool { world(|w| w.trimmed) } }
fn owned() -> Option<u64> {
    world(|w| match w.backing { Backing::Clean(f) | Backing::Private(f) => Some(f), _ => None })
}
mod nt_memory_manager {
    pub fn admit_client_alias_source(_: u64, _: super::Process, _: u64, _: &super::Frames) -> Result<Option<u64>, u32> { Ok(super::owned()) }
}
mod nt_executive_layout { pub mod root {
    pub struct Region { pub base: u64, pub len: u64 }
    impl Region { pub fn contains(&self, base: u64, len: u64) -> bool { base >= self.base && base + len <= self.base + self.len } }
    pub const FIXED_LOW: Region = Region { base: 0x100_0000_0000, len: 0x1000 }; pub const DISPLAY_WINDOW: Region = Region { base: 0x200_0000_0000, len: 0x1000 };
    pub const WIN32K_STACKS: Region = Region { base: 0x800_0480_0000, len: 0x100_0000 };
} }
mod borrowed_client_pages {
    #[derive(Clone, Copy)] pub struct BorrowedPage { pub frame: u64 }
    pub unsafe fn page(pi: usize, page: u64) -> Option<Option<BorrowedPage>> {
        assert_eq!(pi as u64, super::CLIENT);
        super::world(|w| w.session.filter(|_| page == super::PAGE).map(|frame| frame.map(|frame| BorrowedPage { frame })))
    }
}
const USER_ADDRESS_LIMIT: u64 = 0x7ff_ffff_0000;
const DEBUG_TRACE: bool = false;
const W32_FAULT_LOG_LIMIT: u64 = 0;
fn print_hex(_: u32) {}
fn trace_own_page(_: &PumpChannel, _: u64, _: u64, _: u64) {}
unsafe fn pump_map_win32k_private_page(_: &PumpChannel, page: u64) -> bool { world(|w| w.own.push(page)); true }
mod win32k_glue { pub(crate) use super::{client_view_access, is_client_page, map_csrss_page_into_win32k, w32_attach_mapped};
    pub unsafe fn win32k_dispatch_backtrace() {} }
mod hosted_seh_pump { #[derive(Debug, PartialEq)] pub enum CpuFault { Exception, Raised(u32), PageAway, PageFailed(u32) } }
struct PumpChannel { client_pi: u64, client_generation: u64, pml4: u64, logical_caller: Option<Caller>, code_va: u64, demand_cap: u64 }
const CHANNEL: PumpChannel = PumpChannel { client_pi: CLIENT, client_generation: 1, pml4: 9, logical_caller: Some(Caller), code_va: 0, demand_cap: 100 };
mod service_sec_image {
    use super::*;
    pub static SERVICE_DELAY_DRAIN_HANDLER: AtomicU64 = AtomicU64::new(0);
    pub mod provider_view_pagein {
/* page-in */
    }
    /// The client's own fault rules: bring the page in, and copy it on the first write.
    pub unsafe fn service_admit_client_view(_: u64, _: u64, write: bool, _: Option<u64>) -> Result<u64, u32> {
        world(|w| {
            if w.reserved || write && !w.writable { return Err(ACCESS_VIOLATION); }
            if w.guarded { return Err(if w.elsewhere { ACCESS_VIOLATION } else { GUARD_PAGE }); }
            if w.unread { return Err(IN_PAGE_ERROR); }
            w.backing = match (w.backing, write) {
                (Backing::Absent, false) => Backing::Clean(40),
                (Backing::Absent, true) => Backing::Private(41),
                (Backing::Clean(frame), true) => Backing::Private(frame),
                (Backing::Shared(_), true) => Backing::Private(42),
                (same, _) => same,
            };
            Ok(if write { RW_NX } else { RO_NX })
        })
    }
    pub unsafe fn with_pagein_caller_target_context<R>(handler: &mut ExecNtHandler, _: usize, _: usize, tid: u64, _: u64,
        _: u64, _: u64, _: u64, _: bool, _: u32, run: impl FnOnce(&mut ExecNtHandler) -> R) -> Option<R> {
        let saved = std::mem::replace(&mut handler.current_tid, tid);
        let result = run(handler);
        handler.current_tid = saved;
        Some(result)
    }
    pub unsafe fn service_restore_trimmed_page(_: u64, _: u64, _: u64) -> Result<bool, u32> { Ok(false) }
}
unsafe fn shared_image_source(_: u64, _: Process, _: u64) -> Result<Option<u64>, u32> {
    Ok(world(|w| match w.backing { Backing::Shared(frame) => Some(frame), _ => None }))
}
unsafe fn process_committed_mapping_basic_information(_: u64, _: u64) -> Option<nt_address_space::Info> {
    world(|w| (w.kind != 0).then_some(nt_address_space::Info { type_: w.kind }))
}
unsafe fn attached_owner() -> Option<WindowOwner> {
    Some(WindowOwner { pi: CLIENT as usize, process: Process { generation: ProcessGeneration::Hosted(1) }, vspace: 9 })
}
unsafe fn admit(_: u64, _: u64) -> Result<(), u32> { Ok(()) }
unsafe fn csrss_frame_get(_: u64, _: u64) -> u64 { owned().unwrap_or(0) }
unsafe fn w32_attach_mapped(_: u64) -> bool { world(|w| w.attached.is_some()) }
unsafe fn detach_attached_client_page(_: u64, _: u64) -> Result<(), u32> { world(|w| w.attached = None); Ok(()) }
unsafe fn replace(_: u64, _: u64, source: u64, rights: u64, _: u64) -> Result<(), u32> {
    world(|w| w.attached = Some((source, rights))); Ok(())
}
/* production */
fn touch(write: bool) -> Result<bool, u32> { unsafe { map_csrss_page_into_win32k(PAGE, CLIENT, 1, 9, write) } }
fn with(backing: Backing) { world(|w| w.backing = backing); }
fn attached() -> Option<(u64, u64)> { world(|w| w.attached) }

#[test]
fn a_read_of_a_clean_page_is_read_only_and_a_later_write_makes_it_private() {
    with(Backing::Clean(50));
    assert_eq!(touch(false), Ok(true));
    assert_eq!(attached(), Some((50, RO_NX)));
    assert_eq!(touch(true), Ok(true), "the write faults again on the read-only view");
    assert_eq!(attached(), Some((50, RW_NX)));
    assert!(world(|w| w.backing == Backing::Private(50)), "the pager must keep this page now");
}
const PRESENT_WRITE: u64 = 7;
/// `ProbeForWrite` reads a byte of each page and writes it back.
#[test]
fn a_probe_for_write_ends_with_a_writable_page() {
    with(Backing::Clean(50));
    assert_eq!(touch(false), Ok(true));
    assert!(unsafe { pump_client_view_write(&CHANNEL, PAGE + 8, PRESENT_WRITE) });
    assert_eq!(attached(), Some((50, RW_NX)));
}
/// #952: the client's section view owns the page before its first frame.
#[test]
fn an_absent_section_page_belongs_to_the_client() {
    world(|w| w.kind = nt_address_space::MEM_MAPPED);
    with(Backing::Absent);
    assert!(unsafe { is_client_page(CLIENT, PAGE) }, "never a zero-filled page");
    assert_eq!(touch(false), Ok(true));
    assert_eq!(attached(), Some((40, RO_NX)));
}
use hosted_seh_pump::CpuFault;
fn unread(kind: u32) {
    world(|w| { w.kind = kind; w.unread = true; });
    with(Backing::Absent);
    unsafe { service_sec_image::SERVICE_DELAY_DRAIN_HANDLER.store(&raw mut HANDLER as u64, Ordering::Release); }
    assert_eq!(touch(false), Err(IN_PAGE_ERROR), "win32k's fault never reads the page itself");
}
fn refusal(fsr: u64) -> Option<CpuFault> { unsafe { pump_client_view_refusal(&CHANNEL, PAGE + 4, fsr) }.and_then(Result::err) }
fn finish(status: u32) -> bool {
    let token = world(|w| w.reads.last().unwrap().0);
    unsafe { service_sec_image::provider_view_pagein::page_completed(token, CLIENT as usize, PAGE, status) }
}
/// win32k has started the call, so nothing replays it. It waits for the page and repeats only the
/// instruction.
#[test]
fn win32k_waits_while_a_driver_reads_a_view_page() {
    for kind in [nt_address_space::MEM_MAPPED, nt_address_space::MEM_IMAGE] {
        world(|w| w.reads.clear());
        unread(kind);
        assert_eq!(refusal(6), Some(CpuFault::PageAway));
        assert_eq!(refusal(6), Some(CpuFault::PageAway), "repeated while the read is pending");
        assert_eq!(world(|w| w.reads.iter().map(|read| read.1).collect::<Vec<_>>()),
            [nt_address_space::FaultAccess::Write], "one read, for the access win32k made");
        assert!(finish(0));
        assert!(!finish(0), "a finished read is not known any more");
        world(|w| w.unread = false);
        assert_eq!(touch(true), Ok(true));
    }
}
#[test]
fn a_failed_read_is_reported_once() {
    unread(nt_address_space::MEM_IMAGE);
    assert_eq!(refusal(4), Some(CpuFault::PageAway));
    assert!(finish(0xC000_0185));
    assert_eq!(refusal(4), Some(CpuFault::PageFailed(0xC000_0185)));
    assert_eq!(refusal(4), Some(CpuFault::PageAway), "a later access reads again");
    assert!(finish(0));
}
#[test]
fn a_page_no_driver_can_read_is_an_in_page_error() {
    unread(nt_address_space::MEM_IMAGE);
    world(|w| w.submit = Ok(false));
    assert_eq!(refusal(4), Some(CpuFault::PageFailed(IN_PAGE_ERROR)));
    world(|w| w.submit = Err(0xC000_009A));
    assert_eq!(refusal(4), Some(CpuFault::PageFailed(0xC000_009A)));
    let kernel_only = PumpChannel { logical_caller: None, ..CHANNEL };
    assert_eq!(unsafe { pump_client_view_refusal(&kernel_only, PAGE, 4) }.and_then(Result::err), Some(CpuFault::PageFailed(IN_PAGE_ERROR)));
}
/// The process index can belong to another process by the time win32k faults again.
#[test]
fn a_failure_of_an_ended_process_is_not_reported_to_its_successor() {
    unread(nt_address_space::MEM_IMAGE);
    assert_eq!(refusal(4), Some(CpuFault::PageAway));
    assert!(finish(0xC000_0185));
    world(|w| w.epoch = 2);
    assert_eq!(refusal(4), Some(CpuFault::PageAway));
    assert_eq!(world(|w| w.reads.len()), 2);
    assert!(finish(0));
}
#[test]
fn a_section_view_probed_for_write_becomes_writable_too() {
    world(|w| w.kind = nt_address_space::MEM_MAPPED);
    with(Backing::Clean(50));
    assert_eq!(touch(false), Ok(true));
    assert_eq!(attached(), Some((50, RO_NX)));
    assert!(unsafe { pump_client_view_write(&CHANNEL, PAGE, PRESENT_WRITE) });
    assert_eq!(attached(), Some((50, RW_NX)));
}
#[test]
fn only_a_write_to_an_attached_view_is_retried() {
    with(Backing::Clean(50));
    assert!(!unsafe { pump_client_view_write(&CHANNEL, PAGE, PRESENT_WRITE) }, "not win32k's view");
    assert_eq!(touch(false), Ok(true));
    assert!(!unsafe { pump_client_view_write(&CHANNEL, PAGE, 5) }, "a read");
    assert!(!unsafe { pump_client_view_write(&CHANNEL, PAGE, 0x15) }, "an instruction fetch");
    world(|w| w.kind = nt_address_space::MEM_PRIVATE);
    assert!(!unsafe { pump_client_view_write(&CHANNEL, PAGE, PRESENT_WRITE) }, "private memory");
    world(|w| { w.kind = nt_address_space::MEM_IMAGE; w.writable = false; });
    assert!(!unsafe { pump_client_view_write(&CHANNEL, PAGE, PRESENT_WRITE) }, "the client may not write it");
}
#[test]
fn a_refused_access_is_an_exception_in_win32k() {
    with(Backing::Clean(50));
    world(|w| w.writable = false);
    assert_eq!(refusal(6), Some(CpuFault::Exception));
    assert_eq!(unsafe { pump_client_view_refusal(&CHANNEL, PAGE, 4) }, None, "a read is allowed");
    world(|w| w.kind = 0);
    assert_eq!(unsafe { pump_client_view_refusal(&CHANNEL, PAGE, 6) }, None, "not a view");
}
fn guard(kind: u32) {
    world(|w| { w.kind = kind; w.guarded = true; });
    with(Backing::Clean(50));
    unsafe { service_sec_image::SERVICE_DELAY_DRAIN_HANDLER.store(&raw mut HANDLER as u64, Ordering::Release); }
}
/// #952: NT5 MiAccessCheck takes the guard off and raises its exception once, in kernel mode too.
#[test]
fn the_first_access_to_a_guard_page_is_its_exception() {
    for (kind, elsewhere) in [(nt_address_space::MEM_MAPPED, false), (nt_address_space::MEM_IMAGE, false),
        (nt_address_space::MEM_IMAGE, true)] {
        guard(kind);
        // The executive may be at work for another process when it is asked.
        world(|w| w.elsewhere = elsewhere);
        assert_eq!(refusal(4), Some(CpuFault::Raised(GUARD_PAGE)));
        assert!(!world(|w| w.guarded));
        assert_eq!(touch(false), Ok(true), "the next access reaches the page");
    }
}
#[test]
fn an_access_the_page_forbids_keeps_its_guard() {
    guard(nt_address_space::MEM_IMAGE);
    world(|w| w.writable = false);
    assert_eq!(refusal(6), Some(CpuFault::Exception));
    assert!(world(|w| w.guarded));
}
/// MiAccessCheck: a thread attached to another process may not take that process's guard off.
#[test]
fn a_caller_from_another_process_does_not_take_the_guard() {
    guard(nt_address_space::MEM_IMAGE);
    world(|w| w.caller = 3);
    assert_eq!(refusal(4), Some(CpuFault::Exception));
    let kernel_only = PumpChannel { logical_caller: None, ..CHANNEL };
    assert_eq!(unsafe { pump_client_view_refusal(&kernel_only, PAGE, 4) }.and_then(Result::err), Some(CpuFault::Exception));
    assert!(world(|w| w.guarded));
}
#[test]
fn a_write_to_a_read_only_page_is_refused() {
    with(Backing::Clean(50));
    world(|w| w.writable = false);
    assert_eq!(touch(true), Err(ACCESS_VIOLATION));
    assert_eq!(attached(), None);
}
#[test]
fn shared_and_absent_image_pages_belong_to_the_client() {
    for backing in [Backing::Shared(60), Backing::Absent] {
        with(backing);
        assert!(unsafe { is_client_page(CLIENT, PAGE) }, "never a zero-filled page");
    }
    world(|w| w.kind = 0);
    assert!(!unsafe { is_client_page(CLIENT, PAGE) });
}
#[test]
fn a_shared_page_is_read_through_its_shared_frame_and_copied_for_a_write() {
    with(Backing::Shared(60));
    assert_eq!(touch(false), Ok(true));
    assert_eq!(attached(), Some((60, RO_NX)));
    assert_eq!(touch(true), Ok(true));
    assert_eq!(attached(), Some((42, RW_NX)), "never the shared frame");
}
#[test]
fn an_absent_page_is_brought_in_first() {
    assert_eq!(touch(false), Ok(true));
    assert_eq!(attached(), Some((40, RO_NX)));
}
fn private(protection: Option<u32>) {
    world(|w| { w.kind = 0; w.private = Some(protection); w.writable = protection == Some(nt_address_space::PAGE_READWRITE); });
    with(Backing::Private(70));
}
/// #1049: one fault is enough for a page the client may write.
#[test]
fn a_private_page_has_the_protection_the_client_gave_it() {
    private(Some(nt_address_space::PAGE_READWRITE));
    assert_eq!(touch(false), Ok(true));
    assert_eq!(attached(), Some((70, RW_NX)));
    private(Some(nt_address_space::PAGE_READONLY));
    assert_eq!(touch(false), Ok(true));
    assert_eq!(attached(), Some((70, RO_NX)));
    assert!(!unsafe { pump_client_view_write(&CHANNEL, PAGE, PRESENT_WRITE) });
    assert_eq!(touch(true), Err(ACCESS_VIOLATION));
    assert_eq!(refusal(6), Some(CpuFault::Exception));
}
/// A read must not hide a later write from `NtGetWriteWatch`.
#[test]
fn a_page_watched_for_its_first_write_is_not_made_writable_early() {
    private(Some(nt_address_space::PAGE_READWRITE));
    world(|w| w.unwritten = true);
    assert_eq!(touch(false), Ok(true));
    assert_eq!(attached(), Some((70, RO_NX)));
    assert!(unsafe { pump_client_view_write(&CHANNEL, PAGE, PRESENT_WRITE) });
    assert_eq!(attached(), Some((70, RW_NX)));
}
#[test]
fn a_reserved_page_is_the_clients_and_refused() {
    private(None);
    world(|w| { w.backing = Backing::Absent; w.reserved = true; });
    assert!(unsafe { is_client_page(CLIENT, PAGE) }, "never a zero-filled page");
    assert_eq!(refusal(4), Some(CpuFault::Exception));
}
#[test]
fn the_guard_of_the_callers_stack_grows_the_stack() {
    let reach = || unsafe { pump_client_view_refusal(&CHANNEL, PAGE + 4, 6) };
    let stack = |grown| {
        private(Some(nt_address_space::PAGE_READWRITE));
        guard(0);
        with(Backing::Private(70));
        world(|w| w.stack = Some(grown));
    };
    stack(Ok(true));
    assert_eq!(reach(), Some(Ok(())), "win32k repeats its instruction");
    assert_eq!(touch(true), Ok(true));
    stack(Err(0xC000_00FD));
    assert_eq!(reach(), Some(Err(CpuFault::Raised(0xC000_00FD))));
}
fn serve(addr: u64, fsr: u64) -> bool { unsafe { pump_service_win32k_fault(&CHANNEL, 0, addr, fsr, false, 0) } }
/// #1049: the client reads the USER and desktop heaps through its read-only view of the band, and
/// passes pointers into it. win32k reads the same frame there, not a page of zeroes.
#[test]
fn a_page_of_the_clients_session_view_is_the_session_page() {
    world(|w| { w.kind = 0; w.session = Some(Some(80)); });
    with(Backing::Absent);
    assert!(serve(PAGE + 0xeb4, 4));
    assert_eq!(attached(), Some((80, RO_NX)));
    assert!(!serve(PAGE + 8, 6), "the client may not write it");
    assert_eq!(refusal(6), Some(CpuFault::Exception));
    assert!(!unsafe { pump_client_view_write(&CHANNEL, PAGE, PRESENT_WRITE) });
    world(|w| assert!(w.own.is_empty()));
}
#[test]
fn a_session_page_never_committed_is_an_access_violation() {
    world(|w| { w.kind = 0; w.session = Some(None); });
    with(Backing::Absent);
    assert!(!serve(PAGE, 4));
    assert_eq!(attached(), None);
    assert_eq!(refusal(4), Some(CpuFault::Exception));
}
/// #1049: NT has nothing to read at an address nobody mapped.
#[test]
fn an_address_nobody_has_is_an_access_violation() {
    world(|w| w.kind = 0);
    with(Backing::Absent);
    let refused = |addr, fsr| unsafe { pump_client_view_refusal(&CHANNEL, addr, fsr) }.and_then(Result::err);
    for addr in [PAGE + 4, 0x1_0000, 0x7f12_3456, USER_ADDRESS_LIMIT - 1] {
        assert!(!serve(addr, 4) && !serve(addr, 6), "{addr:#x}");
        assert_eq!((refused(addr, 4), refused(addr, 6)), (Some(CpuFault::Exception), Some(CpuFault::Exception)));
    }
    assert_eq!(refused(PAGE, 0x14), None, "win32k never runs the client's code");
    world(|w| assert!(w.own.is_empty(), "no page of win32k's own"));
}
/// An unexpected fault in win32k's own memory must stop loudly, not reach win32k's handlers.
#[test]
fn a_hole_in_win32ks_own_memory_is_not_the_clients_fault() {
    world(|w| w.kind = 0);
    with(Backing::Absent);
    assert!(!serve(0x100_0a12_3000, 6));
    assert!(unsafe { pump_client_view_refusal(&CHANNEL, 0x100_0a12_3000, 6) }.is_none());
    world(|w| assert!(w.own.is_empty()));
}
/// win32k gets a page of its own above the user addresses, but not beside a stack, where it would
/// hide an overflow.
#[test]
fn a_fault_beside_a_stack_maps_nothing() {
    world(|w| w.kind = 0);
    with(Backing::Absent);
    assert!(!serve(0x800_0480_0000 + 0x1f_fff8, 6));
    world(|w| assert!(w.own.is_empty()));
    assert!(serve(0x800_0580_0000, 6), "the band ends here");
    world(|w| assert_eq!(w.own, [0x800_0580_0000]));
}
#[test]
fn a_private_page_without_a_vad_is_mapped_as_before() {
    world(|w| w.kind = nt_address_space::MEM_PRIVATE);
    with(Backing::Private(70));
    assert_eq!(touch(false), Ok(true));
    assert_eq!(attached(), Some((70, RW_NX)));
}
"#;
