//! An entered TargetDeviceRelation owns its receipt and physical Reply while
//! win32k projects the returned PDO. The held-lock allocation contract is
//! executed separately by `native_root_image_allocation_atomic`; this test
//! checks that the PnP owner uses that typed boundary without replaying PnP.

use syn::{visit::{self, Visit}, Expr, ImplItem, Item};

const PNP: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_source_pnp.rs");
const DEVICE: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_device_consumer.rs");

fn function(source: &str, name: &str) -> syn::ItemFn {
    syn::parse_file(source).expect("native source parses").items.into_iter()
        .find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        }).unwrap_or_else(|| panic!("missing native {name}"))
}

fn method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
    syn::parse_file(source).expect("native source parses").items.into_iter()
        .filter_map(|item| match item {
            Item::Impl(item) if matches!(item.self_ty.as_ref(), syn::Type::Path(path)
                if path.path.segments.last().is_some_and(|part| part.ident == owner)) => Some(item),
            _ => None,
        }).flat_map(|item| item.items)
        .find_map(|item| match item {
            ImplItem::Fn(method) if method.sig.ident == name => Some(method),
            _ => None,
        }).unwrap_or_else(|| panic!("missing {owner}::{name}"))
}

#[derive(Default)]
struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = call.func.as_ref() {
            if let Some(part) = path.path.segments.last() {
                self.0.push(part.ident.to_string());
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.0.push(call.method.to_string());
        visit::visit_expr_method_call(self, call);
    }
}

#[derive(Default)]
struct Names(Vec<String>);

impl<'ast> Visit<'ast> for Names {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        if let Some(part) = path.segments.last() {
            self.0.push(part.ident.to_string());
        }
        visit::visit_path(self, path);
    }

    fn visit_expr_field(&mut self, field: &'ast syn::ExprField) {
        if let syn::Member::Named(name) = &field.member {
            self.0.push(name.to_string());
        }
        visit::visit_expr_field(self, field);
    }
}

struct Matches(Vec<syn::ExprMatch>);

impl<'ast> Visit<'ast> for Matches {
    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        self.0.push(expression.clone());
        visit::visit_expr_match(self, expression);
    }
}

fn projection_match(prepare: &syn::ImplItemFn) -> syn::ExprMatch {
    let mut matches = Matches(Vec::new());
    matches.visit_impl_item_fn(prepare);
    matches.0.into_iter().find(|expression| {
        let mut calls = Calls::default();
        calls.visit_expr(&expression.expr);
        calls.0.iter().any(|call| call == "try_ensure_projection")
    }).expect("one typed projection decision in retained PnP Work")
}

#[test]
fn projection_allocation_uses_the_one_attempt_root_pool_contract() {
    let projection = function(DEVICE, "try_ensure_projection");
    let mut calls = Calls::default();
    calls.visit_item_fn(&projection);
    assert!(calls.0.iter().any(|call| call == "try_allocate_root_provider_pool_allocation"),
        "the exact PDO projection must use typed one-attempt allocation");
    assert!(!calls.0.iter().any(|call| call == "allocate_root_provider_pool_allocation"),
        "a suspended component holder must never make root spin here");
    let mut errors = Names::default();
    errors.visit_signature(&projection.sig);
    assert!(errors.0.iter().any(|name| name == "RootPoolError" || name == "ProjectionError"),
        "BusyNoEffect and Indeterminate must remain distinguishable from guest status");
}

#[test]
fn busy_projection_keeps_the_exact_receipt_and_reply_without_a_second_target_effect() {
    let work = syn::parse_file(PNP).expect("source PnP parses").items.into_iter()
        .find_map(|item| match item {
            Item::Struct(row) if row.ident == "Work" => Some(row),
            _ => None,
        }).expect("retained PnP Work");
    for field in ["route", "dispatch", "reply", "token", "receipt", "source_allocation",
        "source_pdo", "relation", "projected_pdo", "terminal"] {
        assert!(work.fields.iter().any(|member| member.ident.as_ref().is_some_and(|name| name == field)),
            "Busy must keep the exact {field} owner in the same Work");
    }

    let prepare = method(PNP, "Work", "prepare_relation");
    let projection = projection_match(&prepare);
    let busy = projection.arms.iter().find(|arm| {
        let mut names = Names::default();
        names.visit_pat(&arm.pat);
        names.0.iter().any(|name| name == "BusyNoEffect")
    }).expect("typed BusyNoEffect projection branch");
    let mut busy_names = Names::default();
    busy_names.visit_expr(&busy.body);
    for effect in ["projected_pdo", "relation", "relation_packet", "terminal",
        "receipt", "source_allocation", "source_pdo", "reply_entered", "indeterminate",
        "wake_service", "deliver_terminal", "dispatch_prepared_external_pnp"] {
        assert!(!busy_names.0.iter().any(|name| name == effect),
            "Busy must not mutate or consume {effect}");
    }
    assert!(matches!(busy.body.as_ref(), Expr::Return(value)
        if matches!(value.expr.as_deref(), Some(Expr::Lit(literal))
            if matches!(&literal.lit, syn::Lit::Bool(boolean) if !boolean.value))),
        "Busy returns to the retained owner without a terminal or Reply");
    let uncertain = projection.arms.iter().find(|arm| {
        let mut names = Names::default();
        names.visit_pat(&arm.pat);
        names.0.iter().any(|name| name == "Indeterminate")
    }).expect("entered or uncertain projection effect has a distinct quarantine branch");
    let mut uncertain_names = Names::default();
    uncertain_names.visit_expr(&uncertain.body);
    assert!(uncertain_names.0.iter().any(|name| name == "indeterminate"),
        "an uncertain projection result must not be retried as Busy");

    let prepare_source = PNP.split("unsafe fn prepare_relation(&mut self)").nth(1)
        .expect("retained relation preparation").split("unsafe fn deliver_terminal").next().unwrap();
    let projection_at = prepare_source.find("try_ensure_projection(").unwrap();
    let relation_at = prepare_source.find("TargetRelationDelivery::capture(")
        .expect("one TargetRelationDelivery capture after projection");
    assert!(projection_at < relation_at,
        "Busy must stop before relation publication and cannot redispatch the entered target");

    let advance = method(PNP, "Work", "advance");
    let mut advance_calls = Calls::default();
    advance_calls.visit_impl_item_fn(&advance);
    assert!(advance_calls.0.iter().any(|name| name == "prepare_relation"),
        "the retained Work redrives projection after the original target receipt");
    let redrive = function(PNP, "redrive_one");
    let mut redrive_calls = Calls::default();
    redrive_calls.visit_item_fn(&redrive);
    assert!(redrive_calls.0.iter().any(|name| name == "advance")
        && redrive_calls.0.iter().any(|name| name == "Some"),
        "a Busy return must reinsert the same live Work for one post-release projection");
}
