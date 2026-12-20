//! A parked root turn is still a live event owner after every hosted process waits (#798).

use syn::visit::{self, Visit};

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const FLOW: &str = include_str!("../../../components/ntos-executive/src/executor/flow.rs");

#[derive(Default)]
struct RetainedTurnFences {
    add_device: bool,
    queued_callback: bool,
}

impl<'ast> Visit<'ast> for RetainedTurnFences {
    fn visit_expr_field(&mut self, field: &'ast syn::ExprField) {
        if matches!(field.base.as_ref(), syn::Expr::Path(path) if path.path.is_ident("turns")) {
            self.add_device |= matches!(&field.member, syn::Member::Named(name)
                if name == "add_device_exclusive");
            self.queued_callback |= matches!(&field.member, syn::Member::Named(name)
                if name == "queued_callback_exclusive");
        }
        visit::visit_expr_field(self, field);
    }
}

#[derive(Default)]
struct ReturningTurnFences(RetainedTurnFences);

impl<'ast> Visit<'ast> for ReturningTurnFences {
    fn visit_expr_if(&mut self, branch: &'ast syn::ExprIf) {
        struct TrueReturn(bool);
        impl<'ast> Visit<'ast> for TrueReturn {
            fn visit_expr_return(&mut self, expression: &'ast syn::ExprReturn) {
                self.0 |= matches!(expression.expr.as_deref(), Some(syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Bool(value), ..
                })) if value.value);
            }
        }
        let mut returns = TrueReturn(false);
        returns.visit_block(&branch.then_branch);
        if returns.0 {
            self.0.visit_expr(&branch.cond);
        }
        visit::visit_expr_if(self, branch);
    }
}

#[test]
fn all_waiting_quiesce_requires_both_root_turns_to_be_released() {
    let service = syn::parse_file(SERVICE).expect("service source parses");
    let defer = service
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Fn(function)
                if function.sig.ident == "defer_quiesce_for_root_continuations" =>
            {
                Some(function)
            }
            _ => None,
        })
        .expect("shared root continuation quiesce gate");
    assert!(
        defer.block.stmts.iter().any(|statement| matches!(statement,
            syn::Stmt::Local(local) if matches!(&local.pat, syn::Pat::Ident(name)
                if name.ident == "turns") && matches!(&local.init, Some(init)
                    if matches!(init.expr.as_ref(), syn::Expr::Call(call)
                        if matches!(call.func.as_ref(), syn::Expr::Path(path)
                            if path.path.is_ident("parked_turn_snapshot"))))
        )),
        "turns must be the root's published owner snapshot"
    );

    // The common gate is used by both a normal wait-park and a contained fault. A
    // retained AddDevice or callback turn therefore stays alive regardless of which
    // process becomes the last waiter. The no-turn case still reaches the existing
    // continuation and callback checks.
    let mut fences = ReturningTurnFences::default();
    fences.visit_block(&defer.block);
    assert!(
        fences.0.add_device,
        "a retained AddDevice turn must reject quiesce"
    );
    assert!(
        fences.0.queued_callback,
        "a retained callback turn must reject quiesce"
    );

    let flow = syn::parse_file(FLOW).expect("executor flow parses");
    let mark = flow
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Fn(function) if function.sig.ident == "mark_wait_parked" => Some(function),
            _ => None,
        })
        .expect("wait-park quiesce site");
    let gate = flow
        .items
        .iter()
        .find_map(|item| match item {
            syn::Item::Fn(function)
                if function.sig.ident == "quiesce_if_all_live_parked" => Some(function),
            _ => None,
        })
        .expect("ordinary all-live quiesce gate");
    struct CallsGate {
        target: &'static str,
        found: bool,
    }
    impl<'ast> Visit<'ast> for CallsGate {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if matches!(call.func.as_ref(), syn::Expr::Path(path)
                if path.path.is_ident(self.target))
            {
                self.found = true;
            }
            visit::visit_expr_call(self, call);
        }
    }
    let mut calls = CallsGate { target: "quiesce_if_all_live_parked", found: false };
    calls.visit_block(&mark.block);
    assert!(calls.found, "wait-park must enter the ordinary all-live gate");
    let mut calls = CallsGate { target: "defer_quiesce_for_root_continuations", found: false };
    calls.visit_block(&gate.block);
    assert!(calls.found, "ordinary gate must consult the shared root owner gate");
}
