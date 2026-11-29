//! Boot 46309050263 retained three START children that were ready with no root gate, yet the
//! root entered a fresh AddDevice turn and waited there before reaching the START selector.
//! This checks the native root ordering and the one-use ownership of the selected child.

use syn::visit::{self, Visit};

const MAINTENANCE: &str =
    include_str!("../../../components/ntos-executive/src/executor/maintenance.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const BACKEND: &str =
    include_str!("../../../components/ntos-executive/src/hosted_backend_pumps.rs");

fn native_function(source: &str, signature: &str) -> syn::ItemFn {
    let start = source.find(signature).expect("native function entry");
    let end = source[start..].find("\n}\n").expect("native function end") + start + 2;
    syn::parse_str(&source[start..end]).expect("complete native function AST")
}

#[derive(Default)]
struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, expression: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = expression.func.as_ref() {
            if let Some(name) = path.path.segments.last() {
                self.0.push(name.ident.to_string());
            }
        }
        visit::visit_expr_call(self, expression);
    }
}

fn calls_in_stmt(statement: &syn::Stmt) -> Vec<String> {
    let mut calls = Calls::default();
    calls.visit_stmt(statement);
    calls.0
}

fn function_body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.find(signature).expect("native function entry");
    let end = source[start..].find("\n}\n").expect("native function end") + start + 2;
    &source[start..end]
}

fn last_pattern_name(pattern: &syn::Pat) -> Option<String> {
    match pattern {
        syn::Pat::Path(path) => path.path.segments.last().map(|name| name.ident.to_string()),
        _ => None,
    }
}

#[derive(Default)]
struct FileSettlementMatches(Vec<syn::ExprMatch>);

impl<'ast> Visit<'ast> for FileSettlementMatches {
    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        let mut calls = Calls::default();
        calls.visit_expr(&expression.expr);
        if calls
            .0
            .iter()
            .any(|name| name == "settle_suspended_file_pumps")
        {
            self.0.push(expression.clone());
        }
        visit::visit_expr_match(self, expression);
    }
}

#[derive(Default)]
struct Paths(Vec<String>);

impl<'ast> Visit<'ast> for Paths {
    fn visit_expr_path(&mut self, expression: &'ast syn::ExprPath) {
        if let Some(name) = expression.path.segments.last() {
            self.0.push(name.ident.to_string());
        }
        visit::visit_expr_path(self, expression);
    }
}

struct RootLoop<'ast>(Option<&'ast syn::ExprLoop>);

impl<'ast> Visit<'ast> for RootLoop<'ast> {
    fn visit_expr_loop(&mut self, loop_expr: &'ast syn::ExprLoop) {
        if loop_expr
            .label
            .as_ref()
            .is_some_and(|label| label.name.ident == "queued_callback_settlement")
        {
            assert!(
                self.0.is_none(),
                "one callback/AddDevice root ordering boundary"
            );
            self.0 = Some(loop_expr);
        }
        visit::visit_expr_loop(self, loop_expr);
    }
}

#[test]
fn ready_start_child_runs_after_callback_settlement_before_new_add_device_admission() {
    let maintenance = native_function(MAINTENANCE, "pub(super) unsafe fn maintain(");
    let mut finder = RootLoop(None);
    finder.visit_item_fn(&maintenance);
    let root = finder.0.expect("callback/AddDevice root settlement loop");
    let positions = |name: &str| {
        root.body
            .stmts
            .iter()
            .enumerate()
            .filter_map(|(index, statement)| {
                calls_in_stmt(statement)
                    .iter()
                    .any(|call| call == name)
                    .then_some(index)
            })
            .collect::<Vec<_>>()
    };

    let callback = positions("settle_queued_callbacks")[0];
    let start = positions("run_one_pending_start_child_step");
    let add_device_child = positions("run_one_pending_add_device_child_step")[0];
    let fresh_add_device = positions("ready_flat_root_add_device")[0];
    assert_eq!(
        start.len(),
        1,
        "one root child step per callback settlement pass"
    );
    assert!(callback < start[0] && start[0] < add_device_child
        && add_device_child < fresh_add_device,
        "a ready retained START must run after callback settlement and before the root can park on a new AddDevice turn");

    // The child may create a younger callback or File owner. Those must settle before this
    // loop admits a new AddDevice row or allows the START parent to resume.
    let child_statement = calls_in_stmt(&root.body.stmts[start[0]]);
    assert!(child_statement.contains(&"settle_queued_callbacks".to_string()));
    assert!(child_statement.contains(&"settle_suspended_file_pumps".to_string()));
    assert!(child_statement.contains(&"generic_file_pump_unsettled_after".to_string()));
    assert!(child_statement.contains(&"hook_source_unsettled".to_string()));

    let mut all_calls = Calls::default();
    all_calls.visit_item_fn(&maintenance);
    assert_eq!(
        all_calls
            .0
            .iter()
            .filter(|name| *name == "run_one_pending_start_child_step")
            .count(),
        1,
        "moving the START selector to the callback boundary must not leave a second late step"
    );

    let mut file_matches = FileSettlementMatches::default();
    file_matches.visit_stmt(&root.body.stmts[start[0]]);
    assert_eq!(
        file_matches.0.len(),
        1,
        "the selected child must settle its younger File owner once"
    );
    let retained = file_matches.0[0]
        .arms
        .iter()
        .find(|arm| last_pattern_name(&arm.pat).as_deref() == Some("Retained"))
        .expect("Retained File settlement must have an explicit branch");
    let mut retained_calls = Calls::default();
    retained_calls.visit_expr(&retained.body);
    assert!(
        retained_calls
            .0
            .iter()
            .any(|name| name == "wait_retained_settlement"),
        "a retained File owner waits for its next root event instead of exiting the turn"
    );
    let mut retained_paths = Paths::default();
    retained_paths.visit_expr(&retained.body);
    assert!(
        !retained_paths.0.iter().any(|name| name == "Exit"),
        "Retained File settlement must not exit the root turn"
    );
}

#[test]
fn selected_start_child_deposits_once_into_its_exact_retained_parent() {
    let step = native_function(
        DRIVER,
        "pub(crate) unsafe fn run_one_pending_start_child_step(",
    );
    let mut calls = Calls::default();
    calls.visit_item_fn(&step);
    for (name, count) in [
        ("claim_newest_start_child", 1),
        ("drive_one_nested_file_child_step", 1),
        ("deposit_start_child", 1),
        ("release_start_child", 1),
    ] {
        assert_eq!(
            calls.0.iter().filter(|call| *call == name).count(),
            count,
            "the one-use child step must retain or restore its exact START owner: {name}"
        );
    }
    let step_source = function_body(
        DRIVER,
        "pub(crate) unsafe fn run_one_pending_start_child_step(",
    );
    assert!(
        step_source.contains("release_start_child(claim, Some(epoch))")
            && step_source.contains("deposit_start_child(claim, step)"),
        "both refusal and completed child paths must return the exact claimed START parent"
    );
    let claim_source = function_body(BACKEND, "pub(super) fn claim_newest_start_child(");
    assert!(
        claim_source.contains("row.start_irp_id.is_some()")
            && claim_source.contains("continuation.child_work_ready()"),
        "only an exact START parent with a ready child may be removed from its kept row"
    );
}
