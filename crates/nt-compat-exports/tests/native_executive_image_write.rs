//! #1038: the executive writes a system call's results into its client's memory. An image page
//! may be untouched, clean or shared at that time, and must become the client's own first.

use std::process::Command;

const SPAWN: &str = include_str!("../../../components/ntos-executive/src/img_spawn.rs");

fn function(start: &str) -> &'static str {
    let from = SPAWN.find(start).unwrap_or_else(|| panic!("{start}"));
    let end = SPAWN[from..].find("\n}\n").expect("function end") + 3;
    &SPAWN[from..from + end]
}

#[test]
fn an_image_page_is_the_clients_own_before_the_executive_writes_to_it() {
    let fixture = HARNESS.replace(
        "/* production */",
        &[
            function("unsafe fn admit_client_write("),
            function("unsafe fn recorded_frame_copyout_impl("),
            function("unsafe fn client_copyout_mapped_impl("),
        ]
        .concat(),
    );
    let directory = std::env::temp_dir().join(format!("nt-image-write-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture");
    std::fs::write(&input, fixture).unwrap();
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

const HARNESS: &str = r#"
use std::cell::RefCell;
use std::collections::BTreeMap;
const BASE: u64 = 0x1_4000_0000;
#[derive(Clone, Copy, Debug, PartialEq)] enum Page { Absent, Clean, Private }
#[derive(Default)]
struct World { kind: u32, read_only: bool, pages: BTreeMap<u64, Page>, bytes: BTreeMap<u64, u8>, sections: usize }
thread_local! { static WORLD: RefCell<World> = RefCell::default(); }
fn world<R>(f: impl FnOnce(&mut World) -> R) -> R { WORLD.with(|w| f(&mut w.borrow_mut())) }
mod temporary_frame_alias { pub unsafe fn drain() -> Result<(), u32> { Ok(()) } }
mod nt_memory_manager { #[derive(Clone, Copy)] pub struct ProcessIdentity; }
mod nt_address_space {
    pub const MEM_IMAGE: u32 = 1; pub const MEM_MAPPED: u32 = 2; pub const MEM_PRIVATE: u32 = 3;
    pub struct Info { pub type_: u32 }
    pub struct Chunk { pub page_base: u64, pub page_offset: usize, pub length: usize }
    pub fn page_chunks(va: u64, len: usize) -> Option<Vec<Chunk>> {
        let (mut at, end, mut out) = (va, va + len as u64, vec![]);
        while at < end {
            let length = (0x1000 - (at & 0xfff)).min(end - at) as usize;
            out.push(Chunk { page_base: at & !0xfff, page_offset: (at & 0xfff) as usize, length });
            at += length as u64;
        }
        Some(out)
    }
}
mod service_sec_image {
    use crate::*;
    pub unsafe fn service_admit_section_alias(_: u64, _: u64, write: bool, _: Option<u64>) -> Result<Option<u64>, u32> {
        assert!(write);
        world(|w| if w.kind == nt_address_space::MEM_MAPPED { w.sections += 1; Ok(Some(3)) } else { Ok(None) })
    }
    pub unsafe fn service_admit_client_view(_: u64, page: u64, write: bool, _: Option<u64>) -> Result<u64, u32> {
        assert!(write);
        world(|w| if w.read_only { Err(5) } else { w.pages.insert(page, Page::Private); Ok(3) })
    }
}
unsafe fn process_committed_mapping_basic_information(_: u64, _: u64) -> Option<nt_address_space::Info> {
    Some(nt_address_space::Info { type_: world(|w| w.kind) })
}
unsafe fn hosted_thread_memory_access(_: u64, _: u64, _: u64) -> Result<(), u32> { Ok(()) }
fn state(page: u64) -> Page { world(|w| w.pages.get(&page).copied().unwrap_or(Page::Absent)) }
unsafe fn csrss_frame_get_exact_record(_: u64, page: u64) -> Option<()> { (state(page) != Page::Absent).then_some(()) }
unsafe fn with_recorded_frame_alias(_: u64, _: Option<nt_memory_manager::ProcessIdentity>, page: u64, _: u64,
    write: bool, _: bool, copy: impl FnOnce(u64)) -> bool {
    if !write || state(page) == Page::Absent { return false; }
    let mut frame = [0u8; 0x1000];
    copy(frame.as_mut_ptr() as u64);
    world(|w| for (at, byte) in frame.iter().enumerate().filter(|(_, byte)| **byte != 0) { w.bytes.insert(page + at as u64, *byte); });
    true
}
/* production */
fn setup(kind: u32, page: Page) {
    world(|w| { *w = World { kind, ..World::default() }; w.pages.insert(BASE, page); w.pages.insert(BASE + 0x1000, page); });
}
fn mapped(va: u64, bytes: &[u8], admitted: bool) -> bool { unsafe { client_copyout_mapped_impl(8, None, va, bytes, 0, admitted) } }
fn recorded(va: u64, bytes: &[u8]) -> bool { unsafe { recorded_frame_copyout_impl(8, None, va, bytes, 0, false) } }

#[test]
fn a_result_reaches_an_untouched_or_clean_page_and_stays() {
    for write in [(|va, b| mapped(va, b, false)) as fn(u64, &[u8]) -> bool, recorded] {
        for page in [Page::Absent, Page::Clean] {
            setup(nt_address_space::MEM_IMAGE, page);
            assert!(write(BASE + 0xffe, &[1, 2, 3, 4]), "from {page:?}");
            assert_eq!((state(BASE), state(BASE + 0x1000)), (Page::Private, Page::Private));
            assert_eq!(world(|w| w.bytes.values().copied().collect::<Vec<_>>()), [1, 2, 3, 4]);
        }
    }
}
#[test]
fn a_page_the_client_cannot_write_is_refused() {
    for write in [(|va, b| mapped(va, b, false)) as fn(u64, &[u8]) -> bool, recorded] {
        setup(nt_address_space::MEM_IMAGE, Page::Clean);
        world(|w| w.read_only = true);
        assert!(!write(BASE, &[1]));
        assert!(world(|w| w.bytes.is_empty()));
    }
}
#[test]
fn sections_private_memory_and_admitted_writes_are_unchanged() {
    setup(nt_address_space::MEM_MAPPED, Page::Private);
    assert!(mapped(BASE, &[1], false));
    assert_eq!(world(|w| w.sections), 1);
    setup(nt_address_space::MEM_PRIVATE, Page::Private);
    assert!(mapped(BASE, &[1], false) && recorded(BASE, &[1]));
    setup(nt_address_space::MEM_IMAGE, Page::Private);
    world(|w| w.read_only = true);
    assert!(mapped(BASE, &[1], true), "the caller admitted it");
}
"#;
