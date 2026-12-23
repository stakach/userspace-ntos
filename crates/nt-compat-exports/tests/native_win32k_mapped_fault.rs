//! Execute the native Win32k demand-fault router. Only the backing registry, attachment
//! operation, private mapper and trace sinks are modeled. A successful private allocation
//! is deliberately observable even when it produces the expected boolean return value.
use std::process::Command;

#[test]
fn win32k_mapped_section_faults_require_the_client_alias() {
    let source = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
    let start = source.find("unsafe fn pump_service_win32k_fault(").unwrap();
    let end = source
        .find("unsafe fn pump_map_win32k_private_page(")
        .unwrap();
    let router = source[start..end]
        .trim_end()
        .trim_end_matches("#[inline(never)]");
    assert!(router.contains("unsafe fn pump_service_win32k_foreign_fault("));

    let attach = include_str!("../../../components/ntos-executive/src/win32k_attach.rs");
    let hint_start = attach.find("pub(crate) unsafe fn client_page_is_mapped_section(").unwrap();
    let hint_end = hint_start + attach[hint_start..].find("\n}").unwrap() + 2;
    let ports = PORTS.replace("/* MAPPED_HINT */", &attach[hint_start..hint_end]);

    let service = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let begin = service
        .find("pub(crate) unsafe fn service_admit_section_alias(")
        .unwrap();
    let until = begin + service[begin..].find("\n}").unwrap() + 2;
    let admission = &service[begin..until];
    let copy = include_str!("../../../components/ntos-executive/src/exec_virtual_memory_copy.rs");
    let begin = copy
        .find("pub(crate) unsafe fn prepare_mapped_section_alias(")
        .unwrap();
    let until = copy
        .find("    unsafe fn prepare_copy_page_checked(")
        .unwrap();
    let prepare = &copy[begin..until];
    let admission = ADMISSION_FIXTURE
        .replace("/* PREPARE */", prepare)
        .replace("/* SERVICE */", admission);
    let dir = std::env::temp_dir().join(format!("nt-win32k-mapped-fault-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let input = dir.join("router.rs");
    let binary = dir.join("router-tests");
    std::fs::write(&input, format!("{ports}\n{router}\n{CASES}\n{admission}")).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    if !compiled.status.success() {
        let _ = std::fs::remove_dir_all(&dir);
        panic!(
            "native router compile failed\n{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
    }
    let result = Command::new(&binary)
        .arg("--test-threads=1")
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(dir);
    assert!(
        result.status.success(),
        "native fault routing mismatch\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

const PORTS: &str = r#"
use std::cell::{Cell, RefCell};

const DEBUG_TRACE: bool = false;
const W32_FAULT_LOG_LIMIT: u64 = 4;
fn print_str(_: &[u8]) {}
fn print_hex(_: u32) {}
fn print_hex_u64(_: u64) {}
mod nt_memory_manager { pub const STATUS_NOT_MAPPED_VIEW: u32 = 0xc0000019; }
fn print_u64(_: u64) {}

struct PumpChannel {
    client_pi: u64,
    client_generation: u64,
    pml4: u64,
    code_va: u64,
    demand_cap: u64,
}

const CH: PumpChannel = PumpChannel {
    client_pi: 24, client_generation: 21, pml4: 167684,
    code_va: 0x100_0680_0000, demand_cap: 64,
};
// Use the address shape from #830, without assuming its historical backing.
const HIGH: u64 = 0x100_311c_026a;
const LOW: u64 = 0x00ab_0321;

mod nt_address_space {
    pub const MEM_MAPPED: u32 = 0x40000;
    pub const MEM_COMMIT: u32 = 0x1000;
    pub struct VmBasicInformation { pub type_: u32, pub state: u32 }
}

#[derive(Debug, PartialEq)]
enum Effect {
    Alias { page: u64, pi: u64, generation: u64, pml4: u64, write: bool },
    Private(u64),
}

thread_local! {
    static SECTION: Cell<Option<(u64, u64)>> = Cell::new(None);
    static RESIDENT: Cell<Option<(u64, u64)>> = Cell::new(None);
    static ADMISSION: Cell<Result<bool, u32>> = Cell::new(Ok(false));
    static EFFECTS: RefCell<Vec<Effect>> = RefCell::new(Vec::new());
}

fn csrss_frame_get(pi: u64, page: u64) -> u64 {
    if RESIDENT.with(Cell::get) == Some((pi, page)) { 117 } else { 0 }
}

fn process_committed_mapping_basic_information(
    pi: u64, page: u64,
) -> Option<nt_address_space::VmBasicInformation> {
    (SECTION.with(Cell::get) == Some((pi, page))).then_some(nt_address_space::VmBasicInformation {
        type_: nt_address_space::MEM_MAPPED, state: nt_address_space::MEM_COMMIT,
    })
}

mod win32k_glue {
    use super::*;
    /* MAPPED_HINT */
    pub fn win32k_dispatch_backtrace() {}
    pub fn map_csrss_page_into_win32k(
        page: u64, pi: u64, generation: u64, pml4: u64, write: bool,
    ) -> Result<bool, u32> {
        EFFECTS.with_borrow_mut(|v| v.push(Effect::Alias {page, pi, generation, pml4, write}));
        ADMISSION.with(Cell::get)
    }
}

fn pump_map_win32k_private_page(_: &PumpChannel, page: u64) -> bool {
    EFFECTS.with_borrow_mut(|v| v.push(Effect::Private(page)));
    true
}
"#;

const CASES: &str = r#"
fn fault(addr: u64, fsr: u64, image: bool, demand: u64) -> (bool, Vec<Effect>) {
    let result = unsafe { pump_service_win32k_fault(&CH, CH.code_va + 0x659a, addr, fsr, image, demand) };
    (result, EFFECTS.with(|v| v.take()))
}

fn section(addr: u64, admission: Result<bool, u32>) {
    SECTION.with(|s| s.set(Some((CH.client_pi, addr & !0xfff))));
    ADMISSION.with(|a| a.set(admission));
}

fn alias(addr: u64, write: bool) -> Effect {
    Effect::Alias {
        page: addr & !0xfff, pi: CH.client_pi, generation: CH.client_generation, pml4: CH.pml4, write,
    }
}

#[test]
fn nonresident_high_section_routes_read_and_write_to_exact_client() {
    section(HIGH, Ok(true));
    assert_eq!(fault(HIGH, 0, false, 1), (true, vec![alias(HIGH, false)]));
    assert_eq!(fault(HIGH, 2, false, 1), (true, vec![alias(HIGH, true)]));
}

#[test]
fn refused_high_section_never_retries_with_private_backing() {
    section(HIGH, Err(0xc0000008));
    assert_eq!(fault(HIGH, 2, false, 1), (false, vec![alias(HIGH, true)]));
}

#[test]
fn missing_alias_source_does_not_authorize_private_substitution() {
    section(HIGH, Ok(false));
    assert_eq!(fault(HIGH, 0, false, 1), (false, vec![alias(HIGH, false)]));
}

#[test]
fn managed_low_address_refusal_is_final() {
    section(LOW, Err(0xc000009a));
    assert_eq!(fault(LOW, 0, false, 1), (false, vec![alias(LOW, false)]));
}

#[test]
fn missing_low_section_alias_never_becomes_provider_memory() {
    section(LOW, Ok(false));
    assert_eq!(fault(LOW, 0, false, 1), (false, vec![alias(LOW, false)]));
}

#[test]
fn resident_client_frame_still_uses_exact_alias() {
    RESIDENT.with(|r| r.set(Some((CH.client_pi, HIGH & !0xfff))));
    ADMISSION.with(|a| a.set(Ok(true)));
    assert_eq!(fault(HIGH, 2, false, 1), (true, vec![alias(HIGH, true)]));
}

#[test]
fn another_clients_section_cannot_claim_a_provider_page() {
    SECTION.with(|s| s.set(Some((CH.client_pi + 1, HIGH & !0xfff))));
    assert_eq!(fault(HIGH, 0, false, 1), (true, vec![Effect::Private(HIGH & !0xfff)]));
}

#[test]
fn genuinely_unmanaged_pages_keep_native_paths() {
    assert_eq!(fault(HIGH, 0, false, 1), (true, vec![Effect::Private(HIGH & !0xfff)]));
    assert_eq!(fault(LOW, 0, false, 1),
        (true, vec![alias(LOW, false), Effect::Private(LOW & !0xfff)]));
}

#[test]
fn native_hard_walls_precede_both_mapping_effects() {
    section(HIGH, Ok(true));
    assert_eq!(fault(0xffff, 0, false, 0), (false, vec![]));
    assert_eq!(fault(CH.code_va + 0x20, 2, true, 0), (false, vec![]));
    assert_eq!(fault(HIGH, 0, false, CH.demand_cap), (false, vec![]));
}

#[test]
fn client_instruction_fetch_is_never_a_data_mapping() {
    section(HIGH, Ok(true));
    assert_eq!(fault(HIGH, 0x10, false, 1), (false, vec![]));
}
"#;

const ADMISSION_FIXTURE: &str = r#"
mod service {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    static SERVICE_DELAY_DRAIN_HANDLER: AtomicUsize = AtomicUsize::new(0);
    const RW_NX: u64 = 3;
    const RO_NX: u64 = 1;
    fn hosted_thread_memory_access(_: u64, _: u64, _: u64) -> Result<(),u32> { Ok(()) }
    mod nt_fs { pub const STATUS_INVALID_HANDLE: u32 = 0xc0000008; }
    mod nt_address_space {
        pub use super::super::nt_address_space::*;
        pub mod copy { pub use super::super::PrepareMode; }
    }
    #[derive(Clone, Copy, Debug)]
    pub enum PrepareMode { Inspect, Capture }
    enum FaultAccess { Read, Write }
    struct Failure(u32);
    type MemoryCopyFailure = Failure;
    impl Failure { fn status(self) -> u32 { self.0 } }
    struct ExecNtHandler {
        deferred: Option<u64>,
        guard: bool,
    }
    impl ExecNtHandler {
        fn hosted_process_generation(&self, _: usize) -> Option<u64> { Some(CH.client_generation) }
        fn prepare_copy_page_checked(&mut self, _: usize, page: u64, _: FaultAccess,
                                     mode: PrepareMode) -> Result<(),Failure> {
            if self.guard {
                if matches!(mode, PrepareMode::Capture) { self.guard = false; }
                return Err(Failure(0x80000001));
            }
            if matches!(mode, PrepareMode::Capture) { self.deferred = Some(page); }
            Err(Failure(0xc0000006))
        }
        /* PREPARE */
    }
    /* SERVICE */

    #[test]
    fn provider_fault_cannot_reissue_the_outer_syscall_or_consume_its_guard() {
        let page = HIGH & !0xfff;
        section(page, Ok(true));
        let mut owner = ExecNtHandler {deferred: Some(0x123000), guard:false};
        SERVICE_DELAY_DRAIN_HANDLER.store(&mut owner as *mut _ as usize, Ordering::Release);
        let request = |generation| unsafe { service_admit_section_alias(CH.client_pi, page, false, generation) };
        assert_eq!(request(Some(0)), Err(0xc0000008));
        assert_eq!(request(Some(CH.client_generation + 1)), Err(0xc0000008));
        assert_eq!(owner.deferred, Some(0x123000));
        assert_eq!(request(Some(CH.client_generation)), Err(0xc0000006));
        assert_eq!(owner.deferred, Some(0x123000));
        owner.guard = true;
        assert_eq!(request(Some(CH.client_generation + 1)), Err(0xc0000008));
        assert!(owner.guard);
        assert_eq!(request(Some(CH.client_generation)), Err(0x80000001));
        assert!(owner.guard);
        assert_eq!(request(None), Err(0x80000001));
        assert!(!owner.guard);
        assert_eq!(request(None), Err(0xc0000006));
        assert_eq!(owner.deferred, Some(page));
        SERVICE_DELAY_DRAIN_HANDLER.store(0, Ordering::Release);
    }
}
"#;
