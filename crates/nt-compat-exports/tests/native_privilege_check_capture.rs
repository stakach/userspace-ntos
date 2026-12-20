//! #721: preserve the actual native NtPrivilegeCheck capture and output contract when
//! removing large stack scratch. Caller memory and handle resolution are fixture sinks;
//! scratch allocation failure is injected through the real host Vec allocator.
use std::{path::Path, process::Command};

#[test]
fn native_privilege_check_full_capture_and_copyout() {
    let source = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
    let start = source.find("unsafe fn nt_privilege_check(").unwrap();
    let end = start + source[start..].find("\n    ///").unwrap();
    let fixture = format!("{SUPPORT}\nimpl ExecNtHandler {{ {} }}\n{CASES}", &source[start..end]);
    let dir = std::env::temp_dir().join(format!("ntos-721-privilege-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&dir).unwrap();
    let input = dir.join("fixture.rs");
    let library = dir.join("libnt_security.rlib");
    let binary = dir.join("fixture-tests");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(&rustc)
        .args(["--edition=2021", "--crate-type=rlib", "--crate-name=nt_security"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../nt-security/src/lib.rs"))
        .arg("-o").arg(&library).output().unwrap();
    assert!(compiled.status.success(), "security crate compile:\n{}", String::from_utf8_lossy(&compiled.stderr));
    let compiled = Command::new(&rustc).args(["--edition=2021", "--test", "-Awarnings", "--extern"])
        .arg(format!("nt_security={}", library.display())).arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native privilege check fixture compile:\n{}", String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(result.status.success(), "{}\n{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use nt_security::{AccessToken, Luid, TokenStore, TokenId};
use std::{alloc::{GlobalAlloc, Layout, System}, cell::Cell};

// The source-extracted handler still uses real Vec. Fail only the requested
// scratch layout on this fixture thread, without affecting the test harness or
// unrelated allocator requests. Allocation failure is an ordinary null return.
thread_local! {
    static FAIL_LAYOUT: Cell<Option<Layout>> = const { Cell::new(None) };
}
struct ScratchFailureAllocator;
#[global_allocator]
static ALLOCATOR: ScratchFailureAllocator = ScratchFailureAllocator;
unsafe impl GlobalAlloc for ScratchFailureAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let fail = FAIL_LAYOUT.try_with(|slot| {
            if slot.get() == Some(layout) {
                slot.set(None);
                true
            } else { false }
        }).unwrap_or(false);
        if fail { return std::ptr::null_mut(); }
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}
mod nt_syscall { pub use nt_security::ProcessorMode; }
struct NativeCallContext { previous_mode: nt_syscall::ProcessorMode }
const SET: u64 = 16;
const MAX: usize = nt_security::MAX_CAPTURED_PRIVILEGES as usize;
const OUT: u64 = SET + 8 + MAX as u64 * 12 + 8;
const OK: u32 = 0;
const INVALID_PARAMETER: u32 = 0xc000000d;
const ACCESS_VIOLATION: u32 = 0xc0000005;
const ACCESS_DENIED: u32 = 0xc0000022;
const INSUFFICIENT_RESOURCES: u32 = 0xc000009a;
const USED: u32 = 0x80000000;
struct ExecNtHandler {
    token_store: TokenStore, token: TokenId, memory: Vec<u8>,
    reads: Vec<(u64, usize)>, writes: Vec<(u64, usize)>,
    fail_read: Option<u64>, denied: bool, handle_checks: usize,
}
impl ExecNtHandler {
    fn new(count: u32, control: u32) -> Self {
        let mut token_store = TokenStore::new();
        let token = token_store.insert(AccessToken::system());
        let mut this = Self { token_store, token, memory: vec![0xcc; OUT as usize + 8],
            reads: vec![], writes: vec![], fail_read: None, denied: false, handle_checks: 0 };
        this.memory[SET as usize..SET as usize+4].copy_from_slice(&count.to_le_bytes());
        this.memory[SET as usize+4..SET as usize+8].copy_from_slice(&control.to_le_bytes());
        this
    }
    fn enabled_luid(&self) -> Luid {
        self.token_store.get(self.token).unwrap().privileges.iter().find(|p|p.enabled).unwrap().luid
    }
    fn entry(&mut self, index: usize, luid: Luid, attrs: u32) {
        let offset = SET as usize + 8 + index*12;
        self.memory[offset..offset+4].copy_from_slice(&luid.low.to_le_bytes());
        self.memory[offset+4..offset+8].copy_from_slice(&luid.high.to_le_bytes());
        self.memory[offset+8..offset+12].copy_from_slice(&attrs.to_le_bytes());
    }
    fn attrs(&self, index: usize) -> u32 {
        let offset = SET as usize + 16 + index*12;
        u32::from_le_bytes(self.memory[offset..offset+4].try_into().unwrap())
    }
    fn probe_user_output(&self, va: u64, len: usize) -> bool {
        va.checked_add(len as u64).is_some_and(|end| end <= self.memory.len() as u64)
    }
    fn capture_user<const N: usize>(&mut self, va: u64) -> Result<[u8;N],u32> {
        self.reads.push((va,N));
        if self.fail_read == Some(va) || !self.probe_user_output(va,N) { return Err(ACCESS_VIOLATION); }
        Ok(self.memory[va as usize..va as usize+N].try_into().unwrap())
    }
    fn token_id_for_handle(&mut self, handle: u64, desired: u32) -> Result<TokenId,u32> {
        self.handle_checks += 1;
        assert_eq!(desired, nt_security::TOKEN_QUERY);
        assert_eq!(handle, 1);
        if self.denied { Err(ACCESS_DENIED) } else { Ok(self.token) }
    }
    fn xas_try_write_buf(&mut self, va: u64, bytes: &[u8]) -> bool {
        self.writes.push((va, bytes.len()));
        self.memory[va as usize..va as usize+bytes.len()].copy_from_slice(bytes);
        true
    }
    fn call(&mut self) -> u32 {
        unsafe { self.nt_privilege_check(&NativeCallContext { previous_mode: nt_syscall::ProcessorMode::UserMode }, &[1,SET,OUT]) }
    }
}
"#;

const CASES: &str = r#"
#[test]
fn maximum_count_copies_every_mark_once_with_original_header() {
    let mut h = ExecNtHandler::new(MAX as u32, 1);
    let luid = h.enabled_luid();
    for i in 0..MAX { h.entry(i,luid,2); }
    let header = h.memory[SET as usize..SET as usize+8].to_vec();
    assert_eq!(h.call(), OK);
    assert_eq!(h.reads.len(), MAX+1);
    assert_eq!(h.handle_checks,1);
    assert_eq!(h.writes, vec![(SET+8,MAX*12),(OUT,1)]);
    assert_eq!(h.memory[OUT as usize], 1);
    assert_eq!(&h.memory[SET as usize..SET as usize+8], header.as_slice());
    for i in 0..MAX { assert_eq!(h.attrs(i),USED|2); }
}
#[test]
fn zero_count_only_writes_boolean() {
    let mut h = ExecNtHandler::new(0,1);
    assert_eq!(h.call(),OK);
    assert_eq!(h.writes,vec![(OUT,1)]);
    assert_eq!(h.memory[OUT as usize],1);
}
#[test]
fn late_capture_failure_precedes_handle_and_all_output() {
    let mut h = ExecNtHandler::new(3,1);
    let luid=h.enabled_luid();
    for i in 0..3 { h.entry(i,luid,0); }
    h.fail_read=Some(SET+8+2*12);
    let before=h.memory.clone();
    assert_eq!(h.call(),ACCESS_VIOLATION);
    assert_eq!(h.reads.len(),4);
    assert_eq!(h.handle_checks,0);
    assert!(h.writes.is_empty());
    assert_eq!(h.memory,before);
}
#[test]
fn invalid_count_and_denied_token_leave_output_unmodified() {
    let mut h = ExecNtHandler::new(MAX as u32+1,1);
    let before=h.memory.clone();
    assert_eq!(h.call(),INVALID_PARAMETER);
    assert_eq!(h.reads.len(),1);
    assert_eq!(h.handle_checks,0);
    assert!(h.writes.is_empty());
    assert_eq!(h.memory,before);
    let mut h=ExecNtHandler::new(1,1);
    h.denied=true;
    let before=h.memory.clone();
    assert_eq!(h.call(),ACCESS_DENIED);
    assert_eq!(h.reads.len(),2);
    assert_eq!(h.handle_checks,1);
    assert!(h.writes.is_empty());
    assert_eq!(h.memory,before);
}
#[test]
fn first_scratch_allocation_failure_has_no_guest_output() {
    const COUNT: usize = 37;
    let mut h = ExecNtHandler::new(COUNT as u32, 1);
    let before = h.memory.clone();
    let layout = Layout::array::<nt_security::PrivilegeAdjustment>(COUNT).unwrap();
    FAIL_LAYOUT.with(|slot| slot.set(Some(layout)));
    let status = h.call();
    assert_eq!(FAIL_LAYOUT.with(Cell::take), None, "exact typed scratch request must have failed");
    assert_eq!(status, INSUFFICIENT_RESOURCES);
    assert_eq!(h.reads, vec![(SET, 8)]);
    assert_eq!(h.handle_checks, 0);
    assert!(h.writes.is_empty());
    assert_eq!(h.memory, before);
}
#[test]
fn output_scratch_failure_preserves_capture_and_token_validation_order() {
    const COUNT: usize = 37;
    let mut h = ExecNtHandler::new(COUNT as u32, 1);
    let luid = h.enabled_luid();
    for i in 0..COUNT { h.entry(i, luid, 2); }
    let before = h.memory.clone();
    let layout = Layout::array::<u8>(COUNT * 12).unwrap();
    FAIL_LAYOUT.with(|slot| slot.set(Some(layout)));
    let status = h.call();
    assert_eq!(FAIL_LAYOUT.with(Cell::take), None, "exact output scratch request must have failed");
    assert_eq!(status, INSUFFICIENT_RESOURCES);
    assert_eq!(h.reads.len(), COUNT + 1);
    assert_eq!(h.handle_checks, 1);
    assert!(h.writes.is_empty());
    assert_eq!(h.memory, before);

    // A denied token precedes even a potential output allocation failure.
    h.denied = true;
    FAIL_LAYOUT.with(|slot| slot.set(Some(layout)));
    let status = h.call();
    assert_eq!(FAIL_LAYOUT.with(Cell::take), Some(layout));
    assert_eq!(status, ACCESS_DENIED);
    assert!(h.writes.is_empty());
    assert_eq!(h.memory, before);
}
#[test]
fn any_privilege_preserves_unexamined_entries() {
    let mut h=ExecNtHandler::new(3,0);
    let luid=h.enabled_luid();
    h.entry(0,Luid::new(u32::MAX),0);
    h.entry(1,luid,2);
    h.entry(2,luid,2);
    assert_eq!(h.call(),OK);
    assert_eq!(h.memory[OUT as usize],1);
    assert_eq!([h.attrs(0),h.attrs(1),h.attrs(2)],[0,USED|2,2]);
}
"#;
