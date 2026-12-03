//! #612: a no-effect Receive restore keeps the exact Parent and waits for a root notification.
//! The native helper depends on seL4 IRQ capabilities and global timer state, so these checks
//! bind its receipt ordering to the independently tested timer and IRQ ledgers.

use syn::{visit::Visit, Item};

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");

#[derive(Default)]
struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref() {
            if let Some(last) = path.path.segments.last() {
                self.0.push(last.ident.to_string());
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.0.push(call.method.to_string());
        syn::visit::visit_expr_method_call(self, call);
    }
}

fn calls(source: &str, name: &str) -> Vec<String> {
    let file = syn::parse_file(source).unwrap();
    let function = file.items.iter().find_map(|item| match item {
        Item::Fn(function) if function.sig.ident == name => Some(function),
        _ => None,
    }).unwrap_or_else(|| panic!("native boundary missing: {name}"));
    let mut calls = Calls::default();
    calls.visit_block(&function.block);
    calls.0
}

fn count(calls: &[String], name: &str) -> usize {
    calls.iter().filter(|call| call.as_str() == name).count()
}

fn section<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let at = source.find(start).expect("section start");
    let to = source[at..].find(end).expect("section end") + at;
    &source[at..to]
}

#[test]
fn held_parent_notification_latches_receipts_without_entering_providers() {
    let service = calls(SERVICE, "service_parked_receive_restore_notification");
    assert_eq!(count(&service, "latch_hosted_irq_badge"), 1);
    assert_eq!(count(&service, "ack_parked_receive_restore_retry_timer"), 1);
    assert_eq!(count(&service, "fetch_add"), 1, "one pending timer receipt per ACK");
    assert_eq!(count(&service, "drain_pending_hosted_irqs"), 0,
        "an IRQ may enter providers only after the Parent restores");
    assert_eq!(count(&service, "delay_timer_interrupt"), 0,
        "general timer owners may enter providers only after the Parent restores");
    let body = section(SERVICE, "unsafe fn service_parked_receive_restore_notification(",
        "/// A queue claim owns its root turn");
    let ack = body.find("ack_parked_receive_restore_retry_timer()?").unwrap();
    let tick = body.find("DELAY_TIMER_TICKS_PENDING.fetch_add(1").unwrap();
    assert!(ack < tick, "a failed physical timer ACK cannot publish a processed tick");
}

#[test]
fn held_parent_waits_on_notification_cap_and_never_admits_endpoint_calls() {
    let receive = calls(ROOT, "receive_parked_receive_restore_notification");
    assert_eq!(count(&receive, "executive_event_notification"), 1);
    assert_eq!(count(&receive, "ep_recv_full"), 1);
    assert_eq!(count(&receive, "receive"), 0);
    assert_eq!(count(&receive, "reply_receive"), 0);
    let held = section(MAINTENANCE, "if let Some(boundary) = lp.ingress.receive_boundary.take()",
        "// Receive ownership is captured");
    assert!(held.contains("claimed_receive_restore_step(parent.ticket(), boundary.key)"));
    assert!(held.contains("claimed_receive_restore_step(parent.ticket(), retained.key)"));
    assert!(held.contains("receive_parked_receive_restore_notification()"));
    assert!(held.contains("service_parked_receive_restore_notification(received)"));
    assert!(!held.contains("lp.msg.badge = received"),
        "the consumed notification must not reach the ordinary event arm again");
    let restored = section(held, "Ok(None) => {", "super::loop_receive::drive_running_lane");
    assert!(restored.contains("drain_pending_hosted_irqs()"));
    assert!(restored.contains("DELAY_TIMER_TICKS_PENDING.swap(0"));
    assert!(restored.contains("delay_timer_interrupt(&mut *delay_queue"));
}

#[test]
fn held_parent_skips_provider_maintenance_before_exact_restore() {
    let before_restore = section(MAINTENANCE,
        "// The claimed Receive Parent must restore before any other root work",
        "if let Some(boundary) = lp.ingress.receive_boundary.take()");
    assert!(before_restore.contains("if lp.ingress.receive_boundary.is_none() {"),
        "root restores, alias retries, spawn redrives, and process teardown must all wait for the claimed Parent");
    assert!(before_restore.contains("drain_root_restores()"));
    assert!(before_restore.contains("hosted_spawn_uncertainty::redrive"));
}
