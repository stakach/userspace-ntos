//! Exercise the native GUI copyout Reply boundary with a foreign shared page.
//! The service may have a true status while a nested child restore is quarantined.

use std::process::Command;

const SOURCE: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");

fn production_boundary() -> String {
    let (_, pump) = SOURCE
        .split_once("unsafe fn component_pump_loop(")
        .expect("native component pump");
    let (_, branch) = pump
        .split_once("} else if label == crate::win32k_subsystem::W32_GUI_CLIENT_INFO_LABEL")
        .expect("actual GUI client-info service branch");
    let (branch, _) = branch
        .split_once("} else if label == crate::win32k_subsystem::W32_FILE_QUERY_DELIVERED_LABEL")
        .expect("next native service branch");
    assert!(branch.contains("match reply_to_provider_service("));
    assert!(branch.contains("outcome.gui_copyout_reply = Some(reply)"));
    let (_, tail) = SOURCE
        .split_once("unsafe fn reply_to_provider_service(")
        .expect("extracted native GUI copyout Reply boundary");
    let (body, _) = tail
        .split_once("\n#[inline(never)]\nunsafe fn component_pump_loop(")
        .expect("next native pump function");
    let function = format!("unsafe fn reply_to_provider_service({body}");
    syn::parse_str::<syn::ItemFn>(&function).expect("complete native GUI Reply function");
    function
}

#[test]
fn gui_copyout_reply_is_not_sent_after_quarantined_restore() {
    let fixture = format!("{}\n{}\n{}", MOCKS, production_boundary(), CASES);
    let directory = std::env::temp_dir().join(format!(
        "nt-native-gui-copyout-reply-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native GUI copyout fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "native GUI copyout Reply regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

const MOCKS: &str = r#"
use std::sync::Mutex;

#[derive(Clone, Copy)]
struct PumpChannel {
    ingress_route: Option<u64>,
    tcb: u64,
    client_pi: u64,
    client_generation: u64,
}

#[derive(Clone, Copy)]
struct PumpMessage { badge: u64 }

#[derive(Clone, Copy)]
struct GuiCopyoutReply {
    route: Option<u64>,
    tcb: u64,
    client_pi: u64,
    client_generation: u64,
    reply_cap: u64,
    status: i32,
}

enum ProviderServiceReply {
    Replied(PumpMessage),
    Retained(GuiCopyoutReply),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RestoreEffect { Applied, Uncertain }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RowPhase { Receiving, Quarantined }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PageObservation {
    row_generation: u64,
    row_phase: RowPhase,
    parent_dispatch: u64,
    current_dispatch: u64,
    client_generation: u64,
    restore_effect: RestoreEffect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PhysicalReply {
    route: u64,
    tcb: u64,
    client_generation: u64,
    reply_cap: u64,
    words: u64,
    status: u64,
    page_at_send: PageObservation,
}

static PAGE: Mutex<PageObservation> = Mutex::new(PageObservation {
    row_generation: 0,
    row_phase: RowPhase::Quarantined,
    parent_dispatch: 0,
    current_dispatch: 0,
    client_generation: 0,
    restore_effect: RestoreEffect::Uncertain,
});
static PHYSICAL_REPLIES: Mutex<Vec<PhysicalReply>> = Mutex::new(Vec::new());

fn trace_gui_copyout_reply_boundary(
    _: &PumpChannel, _: &PumpMessage, _: u64, _: i32,
) {}

unsafe fn pump_reply_recv(
    channel: &PumpChannel, reply_cap: u64, words: u64, status: u64,
) -> PumpMessage {
    PHYSICAL_REPLIES.lock().unwrap().push(PhysicalReply {
        route: channel.ingress_route.unwrap(),
        tcb: channel.tcb,
        client_generation: channel.client_generation,
        reply_cap,
        words,
        status,
        page_at_send: *PAGE.lock().unwrap(),
    });
    PumpMessage { badge: 0 }
}
"#;

const CASES: &str = r#"
fn parent() -> PumpChannel {
    PumpChannel {
        ingress_route: Some(0x420),
        tcb: 0xabc,
        client_pi: 4,
        client_generation: 7,
    }
}

#[test]
fn unguarded_child_page_sends_the_true_status_once() {
    PHYSICAL_REPLIES.lock().unwrap().clear();
    let channel = parent();
    let page = PageObservation {
        row_generation: 19,
        row_phase: RowPhase::Receiving,
        parent_dispatch: 0x111,
        current_dispatch: 0x111,
        client_generation: channel.client_generation,
        restore_effect: RestoreEffect::Applied,
    };
    *PAGE.lock().unwrap() = page;
    let status = 0xc000_000d_u32 as i32;
    let message = PumpMessage { badge: 0x456 };
    let result = unsafe { reply_to_provider_service(&channel, &message, 0xddd, status, false, true) };
    assert!(matches!(result, ProviderServiceReply::Replied(_)));
    assert_eq!(&*PHYSICAL_REPLIES.lock().unwrap(), &[PhysicalReply {
        route: channel.ingress_route.unwrap(),
        tcb: channel.tcb,
        client_generation: channel.client_generation,
        reply_cap: 0xddd,
        words: 1,
        status: status as u32 as u64,
        page_at_send: page,
    }]);
}

#[test]
fn exact_parent_page_yields_its_reply_for_root_validation() {
    PHYSICAL_REPLIES.lock().unwrap().clear();
    let channel = parent();
    *PAGE.lock().unwrap() = PageObservation {
        row_generation: 19,
        row_phase: RowPhase::Receiving,
        parent_dispatch: 0x111,
        current_dispatch: 0x111,
        client_generation: channel.client_generation,
        restore_effect: RestoreEffect::Applied,
    };
    let status = 0xc000_000d_u32 as i32;
    let message = PumpMessage { badge: 0x456 };
    let retained = unsafe {
        reply_to_provider_service(&channel, &message, 0xddd, status, true, true)
    };
    let ProviderServiceReply::Retained(reply) = retained else {
        panic!("parent Reply must reach root before a physical send");
    };
    assert_eq!(reply.status, status);
    assert_eq!(reply.reply_cap, 0xddd);
    assert!(PHYSICAL_REPLIES.lock().unwrap().is_empty());
}

#[test]
fn foreign_child_page_after_restore_refusal_does_not_send_parent_reply() {
    PHYSICAL_REPLIES.lock().unwrap().clear();
    let channel = parent();
    // The child pump has returned with restoration quarantined. Its page is still current;
    // the old DEFERRED ticket was consumed before this receiving-row phase.
    *PAGE.lock().unwrap() = PageObservation {
        row_generation: 19,
        row_phase: RowPhase::Quarantined,
        parent_dispatch: 0x111,
        current_dispatch: 0x222,
        client_generation: channel.client_generation,
        restore_effect: RestoreEffect::Uncertain,
    };
    let message = PumpMessage { badge: 0x456 };
    let retained = unsafe { reply_to_provider_service(&channel, &message, 0xddd, 0, true, true) };
    let ProviderServiceReply::Retained(reply) = retained else {
        panic!("nested parent Reply must cross to root ownership before any send");
    };
    assert_eq!(reply.route, channel.ingress_route);
    assert_eq!(reply.tcb, channel.tcb);
    assert_eq!(reply.client_pi, channel.client_pi);
    assert_eq!(reply.client_generation, channel.client_generation);
    assert_eq!(reply.reply_cap, 0xddd);
    assert_eq!(reply.status, 0);
    assert!(
        PHYSICAL_REPLIES.lock().unwrap().is_empty(),
        "the physical GUI Reply resumed the parent while the foreign child page was current"
    );
}
"#;
