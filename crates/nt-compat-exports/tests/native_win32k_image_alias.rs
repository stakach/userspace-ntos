//! #1036: win32k reaches an image page of its client through the client's own page rules. Runs
//! the production mapping and the production test for client memory with recorded effects.

use std::process::Command;

const ATTACH: &str = include_str!("../../../components/ntos-executive/src/win32k_attach.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn function(source: &'static str, start: &str) -> &'static str {
    let from = source.find(start).unwrap_or_else(|| panic!("{start}"));
    let end = source[from..].find("\n}\n").expect("function end") + 3;
    &source[from..from + end]
}

#[test]
fn win32k_maps_client_image_pages_by_the_clients_rules() {
    let production = [
        function(ATTACH, "unsafe fn is_client_view("),
        function(ATTACH, "pub(crate) unsafe fn is_client_page("),
        function(ATTACH, "pub(crate) unsafe fn map_csrss_page_into_win32k("),
        function(ATTACH, "pub(crate) unsafe fn client_view_access("),
        function(PUMP, "unsafe fn pump_client_view_write("),
        function(PUMP, "unsafe fn pump_client_view_refusal("),
    ]
    .concat();
    let directory = std::env::temp_dir().join(format!("nt-w32-image-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&input, HARNESS.replace("/* production */", &production)).unwrap();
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

/// The pump asks the same question before it may map a zero-filled page of win32k's own.
#[test]
fn the_pump_asks_whether_a_page_is_the_clients() {
    assert!(function(PUMP, "unsafe fn pump_service_win32k_fault(").contains("is_client_page("));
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

const HARNESS: &str = r#"
use std::cell::RefCell;
const RW_NX: u64 = 3;
const RO_NX: u64 = 1;
const CLIENT: u64 = 8;
const PAGE: u64 = 0x7ff_b600_0000;
const ACCESS_VIOLATION: u32 = 0xC000_0005;
const IN_PAGE_ERROR: u32 = 0xC000_0006;

#[derive(Clone, Copy, PartialEq)]
enum Backing { Absent, Shared(u64), Clean(u64), Private(u64) }
struct World { kind: u32, writable: bool, backing: Backing, attached: Option<(u64, u64)>, trimmed: bool, unread: bool }
thread_local! { static WORLD: RefCell<World> = RefCell::new(World {
    kind: nt_address_space::MEM_IMAGE, writable: true, backing: Backing::Absent, attached: None, trimmed: false, unread: false }); }
fn world<R>(f: impl FnOnce(&mut World) -> R) -> R { WORLD.with(|w| f(&mut w.borrow_mut())) }

mod nt_address_space {
    pub const MEM_IMAGE: u32 = 0x100_0000; pub const MEM_MAPPED: u32 = 0x4_0000; pub const MEM_PRIVATE: u32 = 0x2_0000;
    pub const STATUS_ACCESS_VIOLATION: u32 = super::ACCESS_VIOLATION;
    #[derive(Clone, Copy)] pub struct Info { pub type_: u32 }
}
mod nt_fs { pub const STATUS_INVALID_HANDLE: u32 = 0xC000_0008; }
#[derive(Clone, Copy, PartialEq)] struct Process { generation: ProcessGeneration }
#[derive(Clone, Copy, PartialEq)] enum ProcessGeneration { Hosted(u64) }
#[derive(Clone, Copy)] struct WindowOwner { pi: usize, process: Process, vspace: u64 }
struct Frames; static CLIENT_FRAME_REGISTRY: Frames = Frames;
struct Pagefile; static PROCESS_PAGEFILE: Pagefile = Pagefile;
impl Pagefile { fn contains(&self, _: u64, _: u64) -> bool { world(|w| w.trimmed) } }
fn owned() -> Option<u64> {
    world(|w| match w.backing { Backing::Clean(f) | Backing::Private(f) => Some(f), _ => None })
}
mod nt_memory_manager {
    pub fn admit_client_alias_source(_: u64, _: super::Process, _: u64, _: &super::Frames) -> Result<Option<u64>, u32> { Ok(super::owned()) }
}
mod win32k_glue { pub(crate) use super::{client_view_access, w32_attach_mapped}; }
mod hosted_seh_pump { #[derive(Debug, PartialEq)] pub enum CpuFault { Exception, PageFailed(u32) } }
struct PumpChannel { client_pi: u64, client_generation: u64, pml4: u64 }
const CHANNEL: PumpChannel = PumpChannel { client_pi: CLIENT, client_generation: 1, pml4: 9 };
mod service_sec_image {
    use super::*;
    /// The client's own fault rules: bring the page in, and copy it on the first write.
    pub unsafe fn service_admit_client_view(_: u64, _: u64, write: bool, _: Option<u64>) -> Result<u64, u32> {
        world(|w| {
            if write && !w.writable { return Err(ACCESS_VIOLATION); }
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
/// win32k has started the call, so its fault may not arm a replay of it: a page that a driver must
/// read first is refused.
#[test]
fn an_unread_section_page_is_an_in_page_error() {
    world(|w| { w.kind = nt_address_space::MEM_MAPPED; w.unread = true; });
    with(Backing::Absent);
    assert_eq!(touch(false), Err(IN_PAGE_ERROR));
    assert_eq!(
        unsafe { pump_client_view_refusal(&CHANNEL, PAGE, 4) },
        Some(hosted_seh_pump::CpuFault::PageFailed(IN_PAGE_ERROR)),
    );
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
    use hosted_seh_pump::CpuFault;
    with(Backing::Clean(50));
    world(|w| w.writable = false);
    assert_eq!(unsafe { pump_client_view_refusal(&CHANNEL, PAGE + 4, 6) }, Some(CpuFault::Exception));
    assert_eq!(unsafe { pump_client_view_refusal(&CHANNEL, PAGE, 4) }, None, "a read is allowed");
    world(|w| w.unread = true);
    assert_eq!(unsafe { pump_client_view_refusal(&CHANNEL, PAGE, 4) }, Some(CpuFault::PageFailed(IN_PAGE_ERROR)));
    world(|w| w.kind = 0);
    assert_eq!(unsafe { pump_client_view_refusal(&CHANNEL, PAGE, 6) }, None, "not a view");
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
#[test]
fn private_memory_is_mapped_as_before() {
    world(|w| w.kind = nt_address_space::MEM_PRIVATE);
    with(Backing::Private(70));
    assert_eq!(touch(false), Ok(true));
    assert_eq!(attached(), Some((70, RW_NX)));
}
"#;
