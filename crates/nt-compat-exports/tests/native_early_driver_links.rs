//! #1478: `btrfs.sys` asks where `\SystemRoot` leads, as a system-start driver before the
//! executive's handler is live. Runs the production name walk and the early open on a bootstrap
//! namespace.

mod compiled_module;

const WALK: &str = include_str!("../../../components/ntos-executive/src/ob/namespace_walk.rs");
const EARLY: &str = include_str!("../../../components/ntos-executive/src/boot_named_objects.rs");

#[test]
fn an_early_driver_reads_a_permanent_link() {
    let walk = WALK.replace("//!", "//").replace("use super::ObjectNamespace;", "");
    compiled_module::run("early-driver-links", &[], &format!("{SUPPORT}\nmod walk {{\n{walk}\n}}"),
        EARLY, CASES);
}

const SUPPORT: &str = r##"
extern crate alloc;
use std::cell::RefCell;
pub const OBJ_KIND_DELETED: u8 = 0;
pub const OBJ_KIND_DIRECTORY: u8 = 1;
pub const OBJ_KIND_SYMBOLIC_LINK: u8 = 2;
pub const OBJ_KIND_EVENT: u8 = 3;
pub const OBJ_PARENT_ROOT: usize = usize::MAX;
#[derive(Clone)]
pub struct ObjEntry { pub identity: u64, pub name: Vec<u8>, pub parent: usize, pub kind: u8,
    pub permanent: bool, pub target: Vec<u8> }
impl ObjEntry {
    pub fn is_live(&self) -> bool { self.kind != OBJ_KIND_DELETED }
    pub fn name(&self) -> &[u8] { &self.name }
    pub fn target(&self) -> &[u8] { &self.target }
}
pub struct ObjectNamespace(pub Vec<ObjEntry>);
impl std::ops::Deref for ObjectNamespace { type Target = [ObjEntry]; fn deref(&self) -> &[ObjEntry] { &self.0 } }

pub mod nt_types { #[derive(Clone, Copy, PartialEq)] pub enum AccessMode { KernelMode, UserMode } }
pub mod nt_process {
    pub const STATUS_INVALID_HANDLE: u32 = 0xc000_0008;
    pub type ProcessId = u32;
    #[derive(Clone, Copy, PartialEq, Debug)] pub enum HandleObject { Opaque(u64), File(u64) }
    pub mod native_handle {
        pub const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xc000_0024;
        pub const KERNEL_HANDLE_TAG: u64 = 0xffff_ffff_8000_0000;
        pub const OBJ_KERNEL_HANDLE: u32 = 0x200;
        #[derive(Clone, Copy)] pub struct NativeHandleCaller(pub crate::nt_types::AccessMode);
        impl NativeHandleCaller { pub fn mode(self) -> crate::nt_types::AccessMode { self.0 } }
    }
}
use nt_process::{HandleObject, native_handle::*};
pub mod nt_security {
    pub enum NamedObjectType { SymbolicLink }
    impl NamedObjectType { pub fn creator_access(self, desired: u32) -> u32 { assert_eq!(desired, 0x8000_0000); 0x2_0001 } }
}
pub mod nt_user_host { pub mod named_object_admission {
    pub fn admit_named_open(existing: Option<(u8, u64)>, kind: u8) -> Result<u64, u32> {
        let (found, identity) = existing.unwrap();
        if found == kind { Ok(identity) } else { Err(0xc000_0024) }
    }
} }
pub struct Target(HandleObject);
impl Target { pub fn object(&self) -> HandleObject { self.0 } }
#[derive(Default)] pub struct Processes(pub Vec<(u32, HandleObject, u32)>);
impl Processes {
    pub fn insert_handle_for_attributes(&mut self, table: u32, object: HandleObject, access: u32, _: u32) -> Result<u32, u32> {
        self.0.push((table, object, access));
        Ok(self.0.len() as u32 * 4)
    }
    pub fn inspect_native_close_target(&self, _: NativeHandleCaller, handle: u64) -> Result<Target, u32> {
        let index = (handle & 0x7fff_ffff) as usize / 4;
        self.0.get(index.wrapping_sub(1)).map(|row| Target(row.1)).ok_or(0xc000_0008)
    }
}
pub mod exec_handler { pub mod provider_named_objects {
    pub fn provider_handle_table(_: &crate::Processes, _: crate::NativeHandleCaller, attributes: u32) -> Result<u32, u32> {
        Ok(if attributes & 0x200 != 0 { 4 } else { 9 })
    }
} }
pub struct ExecNtHandler;
impl ExecNtHandler {
    pub fn object_namespace_handle_tag(kind: u8, index: usize) -> Option<u64> { Some(u64::from(kind) << 32 | index as u64) }
    pub fn opaque_object_namespace_index(tag: u64) -> Option<(u8, usize)> { Some(((tag >> 32) as u8, tag as u32 as usize)) }
}
thread_local! {
    pub static PROCESSES: RefCell<Processes> = RefCell::default();
    pub static NAMESPACE: RefCell<Option<ObjectNamespace>> = const { RefCell::new(None) };
}
pub mod ps_bootstrap {
    pub unsafe fn with_process_manager<R>(run: impl FnOnce(&mut crate::Processes) -> Result<R, u32>) -> Result<R, u32> {
        crate::PROCESSES.with_borrow_mut(run)
    }
}
pub mod dispatcher_bootstrap {
    pub unsafe fn with_object_namespace<R>(run: impl FnOnce(&mut crate::ObjectNamespace) -> R) -> Result<R, u32> {
        crate::NAMESPACE.with_borrow_mut(|namespace| namespace.as_mut().map(run).ok_or(0xc000_00a3))
    }
}
"##;

const CASES: &str = r##"
use module::*;
use nt_types::AccessMode::*;
const KERNEL: NativeHandleCaller = NativeHandleCaller(KernelMode);
const GENERIC_READ: u32 = 0x8000_0000;
const VOLUME: &[u8] = br"\Device\HarddiskVolume2\Windows";

/// `\`, `\Device`, `\SystemRoot`, `\Device\Changed`, `\Device\Link`, `\Away`.
fn start() {
    let entry = |name: &str, parent, kind, permanent, target: &[u8]| ObjEntry {
        identity: 7, name: name.into(), parent, kind, permanent, target: target.to_vec() };
    NAMESPACE.set(Some(ObjectNamespace(vec![
        entry("", OBJ_PARENT_ROOT, OBJ_KIND_DIRECTORY, true, b""),
        entry("Device", 0, OBJ_KIND_DIRECTORY, true, b""),
        entry("systemroot", 0, OBJ_KIND_SYMBOLIC_LINK, true, VOLUME),
        entry("changed", 1, OBJ_KIND_EVENT, true, b""),
        entry("link", 1, OBJ_KIND_SYMBOLIC_LINK, false, b"changed"),
        entry("away", 0, OBJ_KIND_SYMBOLIC_LINK, true, br"\Device"),
    ])));
}
fn open(name: &str) -> Result<u64, u32> {
    unsafe { open_symbolic_link(KERNEL, GENERIC_READ, 0x240, 0, name.as_bytes()) }
}

#[test]
fn the_link_opens_by_any_spelling_and_says_where_it_leads() {
    start();
    let handle = open(r"\SystemRoot").unwrap();
    assert_eq!(handle, 0xffff_ffff_8000_0004, "a handle of the kernel's table");
    PROCESSES.with_borrow(|processes| {
        assert_eq!(processes.0, [(4, HandleObject::Opaque(2 << 32 | 2), 0x2_0001)]);
        assert!(unsafe { is_permanent_link(processes.0[0].1) });
    });
    assert_eq!(unsafe { symbolic_link_target(KERNEL, handle) }.unwrap(), VOLUME);
}

#[test]
fn a_name_that_leads_nowhere_gets_its_own_status() {
    start();
    for (name, status) in [
        (r"\Missing", 0xc000_0034), (r"\Missing\Link", 0xc000_003a), (r"\Device\Missing", 0xc000_0034),
        (r"\Away\Missing", 0xc000_0034), (r"\Device\Changed\x", 0xc000_0024),
        (r"\Device\Changed", 0xc000_0024), ("SystemRoot", 0xc000_0033),
        // Its last close would delete it.
        (r"\Device\Link", 0xc000_00a3),
    ] {
        assert_eq!(open(name), Err(status), "{name}");
    }
    PROCESSES.with_borrow(|processes| assert!(processes.0.is_empty()));
}

#[test]
fn nobody_else_is_served() {
    start();
    let name = br"\SystemRoot";
    let user = NativeHandleCaller(UserMode);
    assert_eq!(unsafe { open_symbolic_link(user, GENERIC_READ, 0x40, 0, name) }, Err(0xc000_00a3));
    assert_eq!(unsafe { open_symbolic_link(KERNEL, GENERIC_READ, 0x40, 8, b"SystemRoot") }, Err(0xc000_0008));
    assert_eq!(unsafe { symbolic_link_target(KERNEL, 0x40) }, Err(0xc000_0008));
    PROCESSES.with_borrow_mut(|processes| processes.0 = vec![
        (4, HandleObject::File(1), 0), (4, HandleObject::Opaque(3 << 32 | 3), 0), (4, HandleObject::Opaque(2 << 32 | 4), 0)]);
    for handle in [4, 8] {
        assert_eq!(unsafe { symbolic_link_target(KERNEL, handle) }, Err(0xc000_0024));
    }
    PROCESSES.with_borrow(|processes| for row in &processes.0 {
        assert!(!unsafe { is_permanent_link(row.1) });
    });
    NAMESPACE.set(None);
    assert_eq!(open(r"\SystemRoot"), Err(0xc000_00a3), "the handler has the namespace");
}

#[test]
fn a_walk_follows_links_on_the_way_and_stops_in_a_circle() {
    start();
    NAMESPACE.with_borrow(|namespace| {
        let namespace = namespace.as_ref().unwrap();
        let walk = |path: &str, follow, fold| namespace.resolve(path.as_bytes(), 0, follow, fold, |_| Ok(())).unwrap();
        assert_eq!(walk(r"\away\changed", true, false), Some(3));
        assert_eq!(walk(r"\Away\changed", true, false), None, "the spelling counts");
        assert_eq!(walk(r"\Away", false, true), Some(5));
        assert_eq!(walk(r"\Away", true, true), Some(1));
        assert_eq!(walk(r"\Device\Link", true, true), Some(3), "relative to the link's Directory");
        assert_eq!(walk(r"\", true, true), Some(0));
        let refused = namespace.resolve(br"\Device\Changed", 0, true, true, |at| if at == 1 { Err(5) } else { Ok(()) });
        assert_eq!(refused, Err(5));
    });
    NAMESPACE.with_borrow_mut(|namespace| {
        let namespace = namespace.as_mut().unwrap();
        namespace.0[5].target = br"\Away".to_vec();
        assert_eq!(namespace.resolve(br"\Away", 0, true, true, |_| Ok(())), Ok(None));
    });
}
"##;
