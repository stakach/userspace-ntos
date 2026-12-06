//! #612: an exact UnknownSyscall win32k Call can be returned behind a busy page.
//!
//! The KVM 47406699126 failure retained Explorer TID 616's delivered Call with message
//! info 0x2013, SSN 0x1035, admission 2131969 and Reply 80644. Its page was busy under
//! TID 708. Exercise the native preentry and downstream busy-owner predicates together:
//! neither a fault transport nor a reused numeric Reply may bypass physical identity.

use std::process::Command;

const HOSTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");

fn function<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).expect("native handback function");
    let open = start + source[start..].find('{').expect("function body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated native handback function")
}

fn busy_owner_predicate() -> &'static str {
    let start = HOSTED.find("    let busy_win32k = (win32k.is_some()")
        .expect("downstream busy owner predicate");
    let end = start + HOSTED[start..].find(";\n").expect("busy owner expression") + 1;
    &HOSTED[start..end]
}

#[test]
fn exact_fault_transport_has_a_physical_busy_handback_owner() {
    let fixture = SUPPORT
        .replace("/* NATIVE_CLASSIFIER */", function(HOSTED, "pub(crate) fn is_win32k_native_call("))
        .replace("/* PREENTRY_CLASSIFIER */", function(HOSTED, "fn is_win32k_preentry_call("))
        .replace("/* PREENTRY */", function(HOSTED, "unsafe fn exact_delivered_win32k_preentry("))
        .replace("/* BUSY_OWNER */", busy_owner_predicate());
    let directory = std::env::temp_dir().join(format!(
        "nt-win32k-fault-busy-handback-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fault_handback.rs");
    let binary = directory.join("fault_handback_tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native handback fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(result.status.success(), "native fault handback regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Error { Admission, PhysicalIdentity, Reply }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Binding { badge: u64, tcb: u64, generation: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ExternalAdmissionKey { executor: u64, reply: u64, sequence: u64 }
#[derive(Clone)]
struct ReceivedMessage { badge: u64, info: u64, service_number: u64 }
impl ReceivedMessage {
    fn badge(&self) -> u64 { self.badge }
    fn info(&self) -> u64 { self.info }
    fn word(&self, index: usize) -> Option<u64> {
        (index == 0).then_some(self.service_number)
    }
}
struct Call {
    reply: u64, executor: u64, admission: ExternalAdmissionKey,
    message: ReceivedMessage, parkable: bool,
}
impl Call {
    fn reply(&self) -> u64 { self.reply }
    fn executor(&self) -> u64 { self.executor }
    fn admission_key(&self) -> ExternalAdmissionKey { self.admission }
    fn message(&self) -> &ReceivedMessage { &self.message }
    fn can_park(&self) -> bool { self.parkable }
}
struct Row {
    binding: Binding, call: Option<Call>, delivered: bool,
    completion: Option<()>, released: bool,
    receive_settlement: Option<()>, root_ingress: Option<()>,
}
static mut CALLS: Vec<Option<Row>> = Vec::new();
static REPLY_MAIN_SLOT: AtomicU64 = AtomicU64::new(0);
static BOUND_REPLY: AtomicU64 = AtomicU64::new(0);
static SHARED_PAGE_BUSY: AtomicBool = AtomicBool::new(false);
const BINDING: Binding = Binding { badge: 47, tcb: 420753, generation: 21 };
const REPLY: u64 = 80644;
const SSN: u64 = 0x1035;
const FAULT_INFO: u64 = 0x2013;
const NATIVE_INFO: u64 = (nt_syscall_abi::NT_NATIVE_SYSCALL_LABEL << 12) | 19;

mod nt_syscall_abi { pub const NT_NATIVE_SYSCALL_LABEL: u64 = 0x4e54; }
mod win32k_subsystem { pub const WIN32K_SERVICE_BASE: u64 = 0x1000; }
mod ipc_message {
    pub struct SavedMessageBuffer;
    impl SavedMessageBuffer { pub fn capture() -> Self { Self } }
}
#[derive(Debug, PartialEq, Eq)]
enum ReplyBindingObservation { BoundToTarget, Unbound }
mod spawn_hosts {
    use super::*;
    pub fn query_component_reply_binding(tcb: u64, reply: u64)
        -> Result<ReplyBindingObservation, ()> {
        if tcb == BINDING.tcb && reply == BOUND_REPLY.load(Ordering::Relaxed) {
            Ok(ReplyBindingObservation::BoundToTarget)
        } else { Ok(ReplyBindingObservation::Unbound) }
    }
}
mod service_sec_image {
    use super::*;
    pub fn hosted_ingress_binding(badge: u64) -> Option<Binding> {
        (badge == BINDING.badge).then_some(BINDING)
    }
    pub fn component_shared_publication_is_busy() -> bool {
        SHARED_PAGE_BUSY.load(Ordering::Relaxed)
    }
}

/* NATIVE_CLASSIFIER */
/* PREENTRY_CLASSIFIER */
/* PREENTRY */

fn row(info: u64) -> Option<Row> {
    Some(Row {
        binding: BINDING,
        call: Some(Call {
            reply: REPLY, executor: BINDING.tcb,
            admission: ExternalAdmissionKey {
                executor: BINDING.tcb, reply: REPLY, sequence: 2131969,
            },
            message: ReceivedMessage { badge: BINDING.badge, info, service_number: SSN },
            parkable: true,
        }),
        delivered: true, completion: None, released: false,
        receive_settlement: None, root_ingress: None,
    })
}
fn reset(info: u64) {
    unsafe { *core::ptr::addr_of_mut!(CALLS) = vec![row(info)]; }
    REPLY_MAIN_SLOT.store(REPLY, Ordering::Relaxed);
    BOUND_REPLY.store(REPLY, Ordering::Relaxed);
    SHARED_PAGE_BUSY.store(false, Ordering::Relaxed);
}
fn preentry() -> Result<(Binding, ExternalAdmissionKey, u64), Error> {
    unsafe { exact_delivered_win32k_preentry(REPLY, BINDING.badge, SSN) }
}
fn busy_owner(index: usize, ticket_present: bool) -> bool {
    let win32k = ticket_present.then_some(());
    unsafe {
        /* BUSY_OWNER */
        busy_win32k
    }
}

#[test]
fn observed_unknown_syscall_call_can_be_witnessed_and_returned() {
    reset(FAULT_INFO);
    assert!(preentry().is_ok(),
        "the exact delivered UnknownSyscall win32k Call needs a prelude witness");
    assert!(busy_owner(0, true),
        "the exact busy-page ticket must grant a handback owner downstream");
}

#[test]
fn native_win32k_transport_remains_eligible() {
    reset(NATIVE_INFO);
    assert!(preentry().is_ok());
    assert!(busy_owner(0, true));
}

#[test]
fn another_fault_transport_cannot_become_a_busy_win32k_call() {
    reset(0x3013);
    assert_eq!(preentry(), Err(Error::Admission));
    assert!(!busy_owner(0, true));
}

#[test]
fn a_fault_call_without_an_exact_ticket_has_no_busy_handback_owner() {
    reset(FAULT_INFO);
    SHARED_PAGE_BUSY.store(true, Ordering::Relaxed);
    assert!(!busy_owner(0, false),
        "a page-busy observation alone cannot authorize fault Call handback");
}

#[test]
fn numeric_reply_without_physical_binding_cannot_mint_a_ticket() {
    reset(FAULT_INFO);
    BOUND_REPLY.store(REPLY + 1, Ordering::Relaxed);
    assert_eq!(preentry(), Err(Error::Reply));
}

#[test]
fn changed_row_or_message_cannot_mint_a_ticket() {
    reset(FAULT_INFO);
    unsafe { (&mut *core::ptr::addr_of_mut!(CALLS))[0].as_mut().unwrap()
        .call.as_mut().unwrap().executor += 1; }
    assert_eq!(preentry(), Err(Error::Admission));
    reset(FAULT_INFO);
    unsafe { (&mut *core::ptr::addr_of_mut!(CALLS))[0].as_mut().unwrap()
        .call.as_mut().unwrap().message.badge += 1; }
    assert_eq!(preentry(), Err(Error::Admission));
    reset(FAULT_INFO);
    unsafe { (&mut *core::ptr::addr_of_mut!(CALLS))[0].as_mut().unwrap()
        .receive_settlement = Some(()); }
    assert_eq!(preentry(), Err(Error::Admission));
}
"#;
