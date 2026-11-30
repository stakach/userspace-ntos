//! The validation source probe already owns a checked module when projection
//! begins. A component-held pool lock must park that exact owner without
//! reacquiring the image load or dispatching the source entry.

use syn::{visit::{self, Visit}, Expr, Item};

const PROBE: &str = include_str!(
    "../../../components/ntos-executive/src/source_irp_integration.rs");
const DEVICE: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_device_consumer.rs");

fn function(source: &str, name: &str) -> syn::ItemFn {
    syn::parse_file(source).expect("native source parses").items.into_iter()
        .find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        }).unwrap_or_else(|| panic!("missing native {name}"))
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

#[test]
fn checked_module_load_transfers_to_a_separate_retained_projection_phase() {
    let file = syn::parse_file(PROBE).unwrap();
    let phase = file.items.iter().find_map(|item| match item {
        Item::Enum(value) if value.ident == "Phase" => Some(value),
        _ => None,
    }).expect("probe phase enum");
    assert!(phase.variants.iter().any(|variant| variant.ident == "Projection"),
        "Busy needs a phase after one checked module load and before source dispatch");
    let loaded = function(PROBE, "loaded");
    let mut calls = Calls::default();
    calls.visit_item_fn(&loaded);
    assert!(calls.0.iter().any(|call| call == "acquire_load")
        && calls.0.iter().any(|call| call == "probe_export"),
        "map the checked module and resolve its entry once");
    assert!(!calls.0.iter().any(|call| call == "retain_probe_projection"
        || call == "try_retain_probe_projection"),
        "loaded must not block or reacquire a projection before parking the phase");
    let mut names = Names::default();
    names.visit_item_fn(&loaded);
    assert!(names.0.iter().any(|name| name == "module")
        && names.0.iter().any(|name| name == "Projection"),
        "retain the exact module handle and resolved entry for Busy retry");
    let step = function(PROBE, "step");
    let mut step_names = Names::default();
    step_names.visit_item_fn(&step);
    assert!(step_names.0.iter().any(|name| name == "Projection"),
        "redrive must resume projection without reentering either image reader");
}

#[test]
fn busy_retry_keeps_the_exact_lane_module_and_entry_without_a_native_effect() {
    let projection = function(PROBE, "project");
    let mut calls = Calls::default();
    calls.visit_item_fn(&projection);
    let position = |name: &str| calls.0.iter().position(|call| call == name)
        .unwrap_or_else(|| panic!("missing probe projection operation {name}"));
    assert!(position("physical_source") < position("try_retain_probe_projection"),
        "each retry must revalidate the exact physical provider before taking a pointer reference");
    assert!(!calls.0.iter().any(|call| call == "acquire_load" || call == "load_installed"
        || call == "load_installed_from_catalog" || call == "retain_probe_projection"),
        "a Busy retry may not repeat the module load or use the blocking projection wrapper");
    let mut matches = Vec::new();
    struct FindMatches<'a>(&'a mut Vec<syn::ExprMatch>);
    impl<'ast> Visit<'ast> for FindMatches<'_> {
        fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
            self.0.push(expression.clone());
            visit::visit_expr_match(self, expression);
        }
    }
    FindMatches(&mut matches).visit_item_fn(&projection);
    let decision = matches.iter().find(|expression| {
        let mut calls = Calls::default();
        calls.visit_expr(&expression.expr);
        calls.0.iter().any(|call| call == "try_retain_probe_projection")
    }).expect("typed one-attempt projection result");
    for (outcome, required) in [("BusyNoEffect", "Projection"), ("Indeterminate", "indeterminate")] {
        let arm = decision.arms.iter().find(|arm| {
            let mut names = Names::default();
            names.visit_pat(&arm.pat);
            names.0.iter().any(|name| name == outcome)
        }).unwrap_or_else(|| panic!("missing {outcome} projection outcome"));
        let mut names = Names::default();
        names.visit_expr(&arm.body);
        assert!(names.0.iter().any(|name| name == required)
            && names.0.iter().any(|name| name == "Wait"),
            "{outcome} must retain the module owner and stop autonomous replay as appropriate");
        assert!(!names.0.iter().any(|name| name == "Dispatch" || name == "registration"
            || name == "reference"),
            "{outcome} cannot dispatch or publish a new pointer reference");
    }
    let helper = function(DEVICE, "try_retain_probe_projection");
    let mut helper_calls = Calls::default();
    helper_calls.visit_item_fn(&helper);
    assert!(helper_calls.0.iter().any(|call| call == "try_ensure_projection")
        && !helper_calls.0.iter().any(|call| call == "ensure_projection"),
        "the feature-only helper must propagate a one-attempt typed Busy");
}
