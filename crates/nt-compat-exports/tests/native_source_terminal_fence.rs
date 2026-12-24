//! #628, KVM 51587714293: a queued callback asked for one nested child step. A finished source
//! IOCTL was reported ready because a win32k lane was idle, but win32k refuses every fresh
//! dispatch while a returned pump still owns its shared page. The refused step looked like an
//! uncertain effect, so the callback's display lane was quarantined and the desktop stopped.
//! The nested selectors must ask about that fence. The exact selected path must not: its parent
//! sets its own returning frame aside before the terminal enters.

use std::collections::{BTreeMap, BTreeSet};
use syn::{visit::Visit, ImplItem, Item};

const TRANSPORT: &str = "hosted_source_terminal_packet";
const FENCE: &str = "component_fresh_dispatch_fenced_after_park";

fn parse(name: &str) -> syn::File {
    let path = format!("{}/../../components/ntos-executive/src/{name}.rs", env!("CARGO_MANIFEST_DIR"));
    syn::parse_file(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Every function name a body calls or names as a value.
#[derive(Default)]
struct Names(BTreeSet<String>);
impl<'ast> Visit<'ast> for Names {
    fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
        if let Some(segment) = path.path.segments.last() { self.0.insert(segment.ident.to_string()); }
        syn::visit::visit_expr_path(self, path);
    }
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        // The pure progress decision shares a method name with the workers and asks no gate.
        let decision = matches!(&*call.receiver, syn::Expr::Path(path) if path.path.is_ident("progress"));
        if !decision { self.0.insert(call.method.to_string()); }
        syn::visit::visit_expr_method_call(self, call);
    }
}

fn collect(file: &syn::File, bodies: &mut BTreeMap<String, BTreeSet<String>>, only: Option<&[&str]>) {
    let mut add = |name: String, block: &syn::Block| {
        if only.is_some_and(|only| !only.contains(&name.as_str())) { return; }
        let mut names = Names::default();
        names.visit_block(block);
        bodies.entry(name).or_default().extend(names.0);
    };
    for item in &file.items {
        match item {
            Item::Fn(function) => add(function.sig.ident.to_string(), &function.block),
            Item::Impl(block) => for item in &block.items {
                if let ImplItem::Fn(function) = item {
                    add(function.sig.ident.to_string(), &function.block);
                }
            },
            _ => {}
        }
    }
}

/// Whether `entry` in a source worker reaches the win32k fence through its own readiness checks,
/// the shared transport and the win32k admission check.
fn reaches_fence(kind: &str, entry: &str) -> bool {
    let mut bodies = BTreeMap::new();
    collect(&parse(&format!("hosted_kernel_win32k_source_{kind}")), &mut bodies, None);
    collect(&parse(TRANSPORT), &mut bodies, None);
    collect(&parse("win32k_glue"), &mut bodies,
        Some(&["source_terminal_dispatch_ready", "nested_source_terminal_dispatch_ready"]));
    assert!(bodies.contains_key(entry), "{kind} has no {entry}");
    let (mut open, mut seen) = (vec![entry.to_string()], BTreeSet::new());
    while let Some(name) = open.pop() {
        if name == FENCE { return true; }
        if !seen.insert(name.clone()) { continue; }
        open.extend(bodies.get(&name).into_iter().flatten().cloned());
    }
    false
}

#[test]
fn a_nested_source_terminal_is_ready_only_when_win32k_can_admit_it() {
    for kind in ["ioctl", "pnp", "fsd"] {
        assert!(reaches_fence(kind, "nested_work_ready"),
            "{kind}: a fenced terminal must not be offered as a ready nested child");
    }
}

#[test]
fn the_exact_selected_terminal_is_not_blocked_by_its_own_parent() {
    for entry in ["selected_nested_terminal_ready", "next_nested_terminal_selection"] {
        assert!(!reaches_fence("ioctl", entry),
            "{entry}: the parent parks its returning frame only after this selection");
    }
}
