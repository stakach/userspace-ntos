//! #612: a busy shared page may hand back only the exact root win32k Call.
//!
//! Execute the current native row selector with two rows whose numeric badge and Reply are
//! reusable. A pre-entry ticket must bind the original admission, message info and MR0; none
//! of those is physical authority by itself. No Reply-pool or receive effect may follow a
//! mismatched selection.

use std::process::Command;

const HOSTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");
const CONTRACT: &str = include_str!("../../nt-user-host/src/win32k_busy_handback.rs");

fn function<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).expect("handback contract function");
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
    panic!("unterminated handback contract function")
}

fn native_selector() -> &'static str {
    let function = HOSTED.find("unsafe fn defer_hosted_delivery_inner(")
        .expect("native hosted handback entry");
    let start = function + HOSTED[function..]
        .find("let index = (&*core::ptr::addr_of!(CALLS))")
        .expect("native CALLS row selection");
    let end_marker = ".ok_or(Error::Retain)?;";
    let end = start + HOSTED[start..].find(end_marker).expect("row selection result")
        + end_marker.len();
    &HOSTED[start..end]
}

#[test]
fn busy_page_handback_requires_the_exact_preentry_call() {
    let matcher = function(CONTRACT, "    pub fn matches(")
        .replace("HandoffKey<R>", "Key");
    let support = SUPPORT
        .replace("/* NATIVE_SELECTOR */", native_selector())
        .replace("/* PURE_MATCH */", &matcher);
    let fixture = format!("{support}\n{CASES}");
    let directory = std::env::temp_dir().join(format!(
        "nt-win32k-exact-handback-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("handback.rs");
    let binary = directory.join("handback_tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native handback fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(result.status.success(), "native exact handback regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
mod nt_syscall_abi { pub const NT_NATIVE_SYSCALL_LABEL: u64 = 0x4e54; }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Error { Retain }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Binding { badge: u64, tcb: u64, generation: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Admission { executor: u64, reply: u64, sequence: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Key { binding: Binding, admission: Admission }
impl Key { fn binding(self) -> Binding { self.binding } }
struct HandoffKey;
impl HandoffKey {
    fn new(binding: Binding, admission: Admission) -> Option<Key> {
        (binding.tcb == admission.executor && admission.reply != 0 && admission.sequence != 0)
            .then_some(Key { binding, admission })
    }
}
struct Win32kBusyTicket { key: Key, info: u64, service_number: u64 }
impl Win32kBusyTicket {
    /* PURE_MATCH */
}
struct Win32kBusyHandback<'a> {
    ticket: &'a Win32kBusyTicket, current_info: u64, current_service_number: u64,
}
#[derive(Clone, Copy)]
struct Current { badge: u64, reply: u64, info: u64, service_number: u64 }
struct ReceivedMessage { badge: u64, info: u64, service_number: u64 }
impl ReceivedMessage {
    fn badge(&self) -> u64 { self.badge }
    fn info(&self) -> u64 { self.info }
    fn word(&self, index: usize) -> Option<u64> {
        (index == 0).then_some(self.service_number)
    }
}
struct Call { reply: u64, admission: Admission, message: ReceivedMessage, parkable: bool }
impl Call {
    fn reply(&self) -> u64 { self.reply }
    fn can_park(&self) -> bool { self.parkable }
    fn admission_key(&self) -> Admission { self.admission }
    fn message(&self) -> &ReceivedMessage { &self.message }
}
struct Row {
    binding: Binding, call: Option<Call>, delivered: bool,
    completion: Option<()>, released: bool,
    receive_settlement: Option<()>, root_ingress: Option<()>,
}
static mut CALLS: Vec<Option<Row>> = Vec::new();
fn row(admission: u64, info: u64, service_number: u64) -> Option<Row> {
    Some(Row {
        binding: Binding { badge: 46, tcb: 408498, generation: 21 },
        call: Some(Call {
            reply: 80286,
            admission: Admission { executor: 408498, reply: 80286, sequence: admission },
            message: ReceivedMessage { badge: 46, info, service_number },
            parkable: true,
        }),
        delivered: true, completion: None, released: false,
        receive_settlement: None, root_ingress: None,
    })
}
fn reset(rows: Vec<Option<Row>>) { unsafe { *core::ptr::addr_of_mut!(CALLS) = rows; } }
fn current() -> Current { Current { badge: 46, reply: 80286, info: 0x2005, service_number: 0x1002 } }
fn ticket() -> Win32kBusyTicket { Win32kBusyTicket {
    key: Key {
        binding: Binding { badge: 46, tcb: 408498, generation: 21 },
        admission: Admission { executor: 408498, reply: 80286, sequence: 2136905 },
    },
    info: 0x2005, service_number: 0x1002,
} }
fn selected(current: Current, ticket: &Win32kBusyTicket) -> Result<usize, Error> {
    let reply = current.reply;
    let badge = current.badge;
    let win32k = Some(Win32kBusyHandback {
        ticket, current_info: current.info,
        current_service_number: current.service_number,
    });
    unsafe {
        /* NATIVE_SELECTOR */
        Ok(index)
    }
}
"#;

const CASES: &str = r#"
#[test]
fn numeric_reply_and_badge_cannot_select_a_different_admission() {
    reset(vec![row(2136904, 0x2005, 0x1002), row(2136905, 0x2005, 0x1002)]);
    assert_eq!(selected(current(), &ticket()), Ok(1),
        "a stale row with the same numeric Reply must never win first-match selection");
}

#[test]
fn current_message_info_and_mr0_must_match_the_original_ticket_and_row() {
    reset(vec![row(2136905, 0x2005, 0x1002)]);
    let mut changed_info = current();
    changed_info.info = 0x3005;
    assert_eq!(selected(changed_info, &ticket()), Err(Error::Retain),
        "a changed current message tag must not hand back the old Call");
    let mut changed_service = current();
    changed_service.service_number = 0x1003;
    assert_eq!(selected(changed_service, &ticket()), Err(Error::Retain),
        "a changed current MR0 must not hand back the old Call");
}

#[test]
fn prelude_replacement_cannot_reuse_a_stale_preentry_ticket() {
    reset(vec![row(2136906, 0x2005, 0x1002)]);
    assert_eq!(selected(current(), &ticket()), Err(Error::Retain),
        "a later physical admission may reuse the number but cannot reuse the ticket");
}

#[test]
fn exact_call_is_selected_once_and_parked_row_is_not_reselected() {
    reset(vec![row(2136905, 0x2005, 0x1002)]);
    assert_eq!(selected(current(), &ticket()), Ok(0));
    unsafe { (&mut *core::ptr::addr_of_mut!(CALLS))[0].as_mut().unwrap().delivered = false; }
    assert_eq!(selected(current(), &ticket()), Err(Error::Retain),
        "a returned row cannot be handed back twice");
}

#[test]
fn a_selected_receive_child_cannot_be_returned_as_an_ordinary_busy_call() {
    let mut held_row = row(2136905, 0x2005, 0x1002).unwrap();
    held_row.receive_settlement = Some(());
    reset(vec![Some(held_row)]);
    assert_eq!(selected(current(), &ticket()), Err(Error::Retain),
        "the exact child settlement retains its own parent and Reply owner");
}

#[test]
fn a_root_ingress_parent_cannot_be_returned_as_an_ordinary_busy_call() {
    let mut held_row = row(2136905, 0x2005, 0x1002).unwrap();
    held_row.root_ingress = Some(());
    reset(vec![Some(held_row)]);
    assert_eq!(selected(current(), &ticket()), Err(Error::Retain),
        "the root ingress parent retains its separate physical owner");
}
"#;
