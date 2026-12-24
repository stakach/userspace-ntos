//! #783: a guard that restores the root's message buffer must end before the root receives.
//!
//! The service loop captures a native Call's tail words from the root IPC buffer on the turn
//! after its receive. A `SavedMessageBuffer` still alive across that receive writes the previous
//! message back when it drops, so the new Call no longer matches its ingress row and its thread
//! is stopped. SMSS lost an `NtQueryValueKey` this way while an AddDevice turn was parked.

use std::path::{Path, PathBuf};
use syn::visit::{self, Visit};

/// Every service-loop function that returns with the root's next event in the message buffer.
const ROOT_RECEIVES: [&str; 6] = [
    "receive",
    "reply_receive",
    "reply_receive_observed",
    "wait_retained_settlement",
    "park_queued_callback_root_receive",
    "park_unsettled",
];

fn last_segment(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Path(path) => path.path.segments.last().map(|segment| segment.ident.to_string()),
        _ => None,
    }
}

#[derive(Default)]
struct Receives(Vec<String>);

impl<'ast> Visit<'ast> for Receives {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Some(name) = last_segment(&call.func) {
            if ROOT_RECEIVES.contains(&name.as_str()) {
                self.0.push(name);
            }
        }
        visit::visit_expr_call(self, call);
    }
}

fn is_guard(stmt: &syn::Stmt) -> bool {
    let syn::Stmt::Local(local) = stmt else { return false };
    let Some(init) = &local.init else { return false };
    let syn::Expr::Call(call) = &*init.expr else { return false };
    let syn::Expr::Path(path) = &*call.func else { return false };
    let names: Vec<_> = path.path.segments.iter().map(|part| part.ident.to_string()).collect();
    names.ends_with(&["SavedMessageBuffer".to_string(), "capture".to_string()])
}

/// Guards seen, and the receives made while one is alive.
#[derive(Default)]
struct Guards {
    seen: usize,
    crossed: Vec<String>,
}

impl<'ast> Visit<'ast> for Guards {
    fn visit_block(&mut self, block: &'ast syn::Block) {
        for (index, stmt) in block.stmts.iter().enumerate() {
            if is_guard(stmt) {
                self.seen += 1;
                let mut receives = Receives::default();
                block.stmts[index + 1..].iter().for_each(|rest| receives.visit_stmt(rest));
                self.crossed.append(&mut receives.0);
            }
        }
        visit::visit_block(self, block);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if last_segment(&call.func).as_deref() == Some("preserving_received") {
            self.seen += 1;
            let mut receives = Receives::default();
            call.args.iter().for_each(|arg| receives.visit_expr(arg));
            self.crossed.append(&mut receives.0);
        }
        visit::visit_expr_call(self, call);
    }
}

fn guards(source: &str) -> Guards {
    let mut guards = Guards::default();
    guards.visit_file(&syn::parse_file(source).unwrap());
    guards
}

fn service_loop_sources() -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src/executor");
    let mut sources: Vec<_> = std::fs::read_dir(dir).unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
        .collect();
    sources.sort();
    sources
}

#[test]
fn no_message_guard_is_alive_across_a_root_receive() {
    let mut seen = 0;
    let mut crossed = Vec::new();
    for path in service_loop_sources() {
        let found = guards(&std::fs::read_to_string(&path).unwrap());
        seen += found.seen;
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        crossed.extend(found.crossed.into_iter().map(|call| format!("{name}: {call}")));
    }
    assert!(seen > 20, "the scan found only {seen} guards");
    assert!(crossed.is_empty(), "the guard restores the old message over the received one: {crossed:?}");
}

#[test]
fn the_scan_tells_an_ended_guard_from_a_live_one() {
    let live = "fn f() { let _m = ipc::SavedMessageBuffer::capture(); match settle() { _ => receive(1) } }";
    assert_eq!(guards(live).crossed, ["receive"]);
    let closure = "fn f() { preserving_received(|| { wait_retained_settlement(1); }); }";
    assert_eq!(guards(closure).crossed, ["wait_retained_settlement"]);
    let ended = "fn f() { let s = { let _m = ipc::SavedMessageBuffer::capture(); settle() }; receive(s) }";
    let ended = guards(ended);
    assert_eq!((ended.seen, ended.crossed.len()), (1, 0));
}
