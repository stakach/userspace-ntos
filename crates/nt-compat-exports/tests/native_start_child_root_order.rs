//! Boot 46309050263 retained three START children that were ready with no root gate, yet the
//! root entered a fresh AddDevice turn and waited there before reaching the START selector.
//! Boot 46311623279 then ran one START child, but its invocation-wide one-child flag admitted
//! AddDevice while another START child was ready. Check bounded root drain and exact ownership.
//! Boot 46315277825 drained both children, then admitted AddDevice before redriving their
//! retryable parents; neither START returned before the root parked on the new provider.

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

fn root_loop<'ast>(maintenance: &'ast syn::ItemFn) -> &'ast syn::ExprLoop {
    let mut finder = RootLoop(None);
    finder.visit_item_fn(maintenance);
    finder.0.expect("callback/AddDevice root settlement loop")
}

struct RootLoopParent<'ast>(Option<(&'ast syn::Block, usize)>);

impl<'ast> Visit<'ast> for RootLoopParent<'ast> {
    fn visit_block(&mut self, block: &'ast syn::Block) {
        for (index, statement) in block.stmts.iter().enumerate() {
            if matches!(statement, syn::Stmt::Expr(syn::Expr::Loop(loop_expr), _)
                if loop_expr.label.as_ref().is_some_and(|label|
                    label.name.ident == "queued_callback_settlement"))
            {
                assert!(self.0.is_none(), "one callback settlement root loop");
                self.0 = Some((block, index));
            }
        }
        visit::visit_block(self, block);
    }
}

fn start_child_statement(root: &syn::ExprLoop) -> &syn::Stmt {
    let matches = root
        .body
        .stmts
        .iter()
        .filter(|statement| {
            calls_in_stmt(statement)
                .iter()
                .any(|name| name == "run_one_pending_start_child_step")
        })
        .collect::<Vec<_>>();
    assert_eq!(matches.len(), 1, "one START selector in the root loop");
    matches[0]
}

fn finite_budget(name: &str) -> Option<u64> {
    MAINTENANCE.lines().find_map(|line| {
        let line = line.trim();
        let rest = line.strip_prefix("const ")?;
        let (declared, value) = rest.split_once('=')?;
        if declared.trim().split(':').next()?.trim() != name {
            return None;
        }
        value.trim().trim_end_matches(';').parse().ok()
    })
}

#[derive(Default)]
struct DrainGuard(Vec<(String, u64)>);

impl<'ast> Visit<'ast> for DrainGuard {
    fn visit_expr_binary(&mut self, expression: &'ast syn::ExprBinary) {
        if matches!(expression.op, syn::BinOp::Lt(_)) {
            if let syn::Expr::Path(counter) = expression.left.as_ref() {
                if let Some(counter) = counter.path.get_ident() {
                    let bound = match expression.right.as_ref() {
                        syn::Expr::Lit(literal) => match &literal.lit {
                            syn::Lit::Int(number) => number.base10_parse().ok(),
                            _ => None,
                        },
                        syn::Expr::Path(path) => path
                            .path
                            .get_ident()
                            .and_then(|id| finite_budget(&id.to_string())),
                        _ => None,
                    };
                    if let Some(bound) = bound {
                        self.0.push((counter.to_string(), bound));
                    }
                }
            }
        }
        visit::visit_expr_binary(self, expression);
    }
}

struct CounterIncrement<'a> {
    name: &'a str,
    count: usize,
}

impl<'ast> Visit<'ast> for CounterIncrement<'_> {
    fn visit_expr_binary(&mut self, expression: &'ast syn::ExprBinary) {
        if matches!(expression.op, syn::BinOp::AddAssign(_))
            && matches!(expression.left.as_ref(), syn::Expr::Path(path)
                if path.path.is_ident(self.name))
            && matches!(expression.right.as_ref(), syn::Expr::Lit(literal)
                if matches!(&literal.lit, syn::Lit::Int(number)
                    if number.base10_parse::<u64>().ok() == Some(1)))
        {
            self.count += 1;
        }
        visit::visit_expr_binary(self, expression);
    }
}

struct LabelledContinues(usize);

impl<'ast> Visit<'ast> for LabelledContinues {
    fn visit_expr_continue(&mut self, expression: &'ast syn::ExprContinue) {
        if expression
            .label
            .as_ref()
            .is_some_and(|label| label.ident == "queued_callback_settlement")
        {
            self.0 += 1;
        }
        visit::visit_expr_continue(self, expression);
    }
}

#[test]
fn ready_start_child_runs_after_callback_settlement_before_new_add_device_admission() {
    let maintenance = native_function(MAINTENANCE, "pub(super) unsafe fn maintain(");
    let root = root_loop(&maintenance);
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
    let earlier_calls = root.body.stmts[..start[0]]
        .iter().flat_map(calls_in_stmt).collect::<Vec<_>>();
    assert!(earlier_calls.contains(&"generic_file_pump_unsettled_after".to_string()));
    assert!(earlier_calls.contains(&"hook_source_unsettled".to_string()));
    let mut selector_paths = Paths::default();
    selector_paths.visit_stmt(&root.body.stmts[start[0]]);
    assert!(selector_paths.0.iter().any(|name| name == "generic_file_unsettled"));
    assert!(selector_paths.0.iter().any(|name| name == "hook_source_unsettled"));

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
fn additional_ready_start_children_are_drained_with_a_finite_budget_before_add_device() {
    let maintenance = native_function(MAINTENANCE, "pub(super) unsafe fn maintain(");
    let root = root_loop(&maintenance);
    let start = start_child_statement(root);
    let syn::Stmt::Expr(syn::Expr::If(selector), _) = start else {
        panic!("START selection must be a guarded root statement");
    };
    let mut guard = DrainGuard::default();
    guard.visit_expr(&selector.cond);
    let (counter, bound) = guard
        .0
        .into_iter()
        .find(|(_, bound)| *bound > 1)
        .expect("START root drain needs a finite per-turn step budget greater than one");
    assert!(
        bound <= 64,
        "START drain must yield after a finite, fair number of steps"
    );

    let mut parent = RootLoopParent(None);
    parent.visit_item_fn(&maintenance);
    let (parent_block, root_index) = parent.0.expect("block enclosing callback settlement loop");
    assert!(
        parent_block.stmts[..root_index].iter().any(|statement| {
            matches!(statement, syn::Stmt::Local(local)
            if matches!(&local.pat, syn::Pat::Ident(pat)
                if pat.mutability.is_some() && pat.ident.to_string() == counter)
            && local.init.as_ref().is_some_and(|init|
                matches!(init.expr.as_ref(), syn::Expr::Lit(lit)
                    if matches!(&lit.lit, syn::Lit::Int(number)
                        if number.base10_parse::<u64>().ok() == Some(0)))))
        }),
        "the bounded START count must reset for each root turn, outside callback retries"
    );

    let ran_branch = selector
        .then_branch
        .stmts
        .iter()
        .find_map(|statement| {
            let syn::Stmt::Expr(syn::Expr::If(if_expr), _) = statement else {
                return None;
            };
            matches!(if_expr.cond.as_ref(), syn::Expr::Path(path)
            if path.path.is_ident("ran_start_child"))
            .then_some(if_expr)
        })
        .expect("only a completed START step may consume the drain budget");
    let mut increment = CounterIncrement {
        name: &counter,
        count: 0,
    };
    increment.visit_block(&ran_branch.then_branch);
    assert_eq!(increment.count, 1,
        "each selected START child consumes exactly one budget unit after its one-use claim/deposit");

    let mut file_matches = FileSettlementMatches::default();
    file_matches.visit_stmt(start);
    let settled = file_matches
        .0
        .first()
        .and_then(|settlement| {
            settlement
                .arms
                .iter()
                .find(|arm| last_pattern_name(&arm.pat).as_deref() == Some("Settled"))
        })
        .expect("selected START child File settlement needs a Settled branch");
    let mut retry = LabelledContinues(0);
    retry.visit_expr(&settled.body);
    assert!(retry.0 > 0,
        "after one START child settles, recheck callbacks and select another ready START before AddDevice");
}

#[test]
fn deposited_start_children_return_before_new_add_device_admission() {
    let maintenance = native_function(MAINTENANCE, "pub(super) unsafe fn maintain(");
    let root = root_loop(&maintenance);
    let positions = |name: &str| {
        root.body.stmts.iter().enumerate().filter_map(|(index, statement)| {
            calls_in_stmt(statement).iter().any(|call| call == name).then_some(index)
        }).collect::<Vec<_>>()
    };
    let child = positions("run_one_pending_start_child_step");
    assert_eq!(child.len(), 1, "one exact child selector in this root pass");
    let parent_redrives = ["drive_kept_pumps", "redrive_pending_start_parents", "drain_root_restores"]
        .into_iter().flat_map(positions).collect::<Vec<_>>();
    assert_eq!(parent_redrives.len(), 1,
        "after depositing every ready START child, the root must redrive its retained parent once");
    let add_device_child = positions("run_one_pending_add_device_child_step")[0];
    let fresh_add_device = positions("ready_flat_root_add_device")[0];
    assert!(child[0] < parent_redrives[0]
        && parent_redrives[0] < add_device_child
        && add_device_child < fresh_add_device,
        "a retryable START parent must collect its real return before another AddDevice may park the root");

    // The backend's existing one-use return path is the authority for this observation.
    // A source-only root call that invents success would not satisfy the contract.
    let backend = function_body(BACKEND, "pub(super) unsafe fn redrive(");
    let exact = function_body(BACKEND, "pub(super) unsafe fn redrive_exact_start(");
    let resume = function_body(BACKEND, "unsafe fn resume_claimed_backend(");
    assert!(backend.contains("kept.continuation.retryable()")
        && backend.contains("resume_claimed_backend(id, parent)")
        && exact.contains("resume_claimed_backend(id, parent)")
        && resume.contains("continuation.resume(&mut output)")
        && resume.contains("kept().returned(id, (result, output))"),
        "both redrives must use the recorded continuation and publish only its real returned result");
}

#[test]
fn retryable_start_parent_yields_root_even_when_redrive_returns_zero() {
    let maintenance = native_function(MAINTENANCE, "pub(super) unsafe fn maintain(");
    let root = root_loop(&maintenance);
    let candidates = root.body.stmts.iter().filter(|statement| {
        calls_in_stmt(statement).iter().any(|call| call == "pending_start_parent_retryable")
    }).collect::<Vec<_>>();
    assert_eq!(candidates.len(), 1, "one retained START parent admission fence");
    let syn::Stmt::Expr(syn::Expr::If(parent), _) = candidates[0] else {
        panic!("the retained START parent fence must guard AddDevice at the root");
    };
    let mut condition = Calls::default();
    condition.visit_expr(&parent.cond);
    assert!(condition.0.iter().any(|call| call == "pending_start_parent_retryable"));
    assert!(!condition.0.iter().any(|call| call == "drive_kept_pumps"),
        "a redrive returning zero must not turn a retryable START parent into AddDevice permission");

    let drive = parent.then_branch.stmts.iter().position(|statement| {
        calls_in_stmt(statement).iter().any(|call| call == "drive_kept_pumps")
    }).expect("try one exact retained-parent redrive inside the guarded root turn");
    let yield_root = parent.then_branch.stmts.iter().position(|statement| {
        matches!(statement, syn::Stmt::Expr(syn::Expr::Break(exit), _)
            if exit.label.as_ref().is_some_and(|label|
                label.ident == "queued_callback_settlement"))
    }).expect("yield the root turn after redrive, including a zero-progress attempt");
    assert!(drive < yield_root,
        "the bounded redrive must run before yielding without admitting AddDevice");
}

/// Boot 46322943638 returned BasicDisplay's START parent, then i8042's retained parents
/// resumed into a scheduler yield and another ready child. The latter appeared after the
/// final selector pass, so a root break left it behind the mouse AddDevice wait.
#[test]
fn parent_redrive_rechecks_new_start_child_within_the_finite_root_budget() {
    let maintenance = native_function(MAINTENANCE, "pub(super) unsafe fn maintain(");
    let root = root_loop(&maintenance);
    let parent = root.body.stmts.iter().find_map(|statement| {
        let syn::Stmt::Expr(syn::Expr::If(parent), _) = statement else { return None };
        calls_in_stmt(statement).iter().any(|call| call == "pending_start_parent_retryable")
            .then_some(parent)
    }).expect("retained START parent root fence");
    let drive = parent.then_branch.stmts.iter().position(|statement| {
        calls_in_stmt(statement).iter().any(|call| call == "drive_kept_pumps")
    }).expect("retained parent redrive");
    let (recheck_at, recheck) = parent.then_branch.stmts.iter().enumerate().find_map(|(at, statement)| {
        let syn::Stmt::Expr(syn::Expr::If(recheck), _) = statement else { return None };
        calls_in_stmt(statement).iter().any(|call| call == "pending_start_child_ready")
            .then_some((at, recheck))
    }).expect("recheck for a new child made ready by the parent redrive");
    assert!(drive < recheck_at, "recheck only after the parent has resumed once");
    let mut guard = DrainGuard::default();
    guard.visit_expr(&recheck.cond);
    assert!(guard.0.iter().any(|(counter, bound)|
        counter == "start_child_steps" && *bound > 1 && *bound <= 64),
        "a newly ready child may reenter the selector only within its finite per-turn budget");
    let mut retry = LabelledContinues(0);
    retry.visit_block(&recheck.then_branch);
    assert_eq!(retry.0, 1,
        "a new ready child must return to the root selector before AddDevice can park it");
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
    let claim_source = function_body(BACKEND, "fn claimable_start_child(");
    assert!(
        claim_source.contains("row.start_irp_id.is_some()")
            && claim_source.contains("continuation.child_work_ready()"),
        "only an exact START parent with a ready child may be removed from its kept row"
    );
    let claim = function_body(BACKEND, "pub(super) fn claim_newest_start_child(");
    let ready = function_body(BACKEND, "pub(super) fn start_child_ready(");
    assert!(claim.contains("claimable_start_child(row, epoch)")
        && ready.contains("claimable_start_child(row, epoch)"),
        "read-only recheck and one-use claim must share the same exact eligibility rule");
}
