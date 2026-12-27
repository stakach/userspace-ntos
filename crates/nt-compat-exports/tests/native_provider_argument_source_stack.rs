//! A provider call's arguments are addresses of the calling lane. A driver thread passes
//! locals on its own stack, which only the call's source windows map (#1252).
use syn::visit::Visit;

const DRIVER_LAUNCH: &str =
    include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn ident(expression: &syn::Expr) -> Option<String> {
    let syn::Expr::Path(path) = expression else { return None };
    path.path.get_ident().map(ToString::to_string)
}

/// Translations of a caller's argument, as (function, translator).
#[derive(Default)]
struct Arguments {
    function: String,
    found: Vec<(String, String)>,
}

impl<'a> Visit<'a> for Arguments {
    fn visit_item_fn(&mut self, function: &'a syn::ItemFn) {
        self.function = function.sig.ident.to_string();
        syn::visit::visit_item_fn(self, function);
    }
    fn visit_expr_call(&mut self, call: &'a syn::ExprCall) {
        let names = call.args.iter().filter_map(ident).collect::<Vec<_>>();
        let of_caller = names.iter().any(|name| name.starts_with("dependent_"));
        let argument = names.iter().any(|name| name.ends_with("arg_value"));
        if let (true, true, Some(translator)) = (of_caller, argument, ident(&call.func)) {
            if translator.contains("_to_exec") {
                self.found.push((self.function.clone(), translator));
            }
        }
        syn::visit::visit_expr_call(self, call);
    }
}

#[test]
fn every_caller_argument_is_translated_through_the_source_windows() {
    let mut arguments = Arguments::default();
    arguments.visit_file(&syn::parse_file(DRIVER_LAUNCH).unwrap());
    let translated = arguments.found.iter()
        .filter(|(_, translator)| translator == "provider_marshal_source_to_exec").count();
    assert!(translated >= 5, "the marshal helpers were found: {:?}", arguments.found);
    let bypassed = arguments.found.iter()
        .filter(|(_, translator)| translator != "provider_marshal_source_to_exec")
        .collect::<Vec<_>>();
    assert!(bypassed.is_empty(), "only the main stack is accepted here: {bypassed:?}");
}
