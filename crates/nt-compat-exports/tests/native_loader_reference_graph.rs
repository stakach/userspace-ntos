use syn::visit::Visit;

fn function(name: &str) -> syn::ItemFn {
    syn::parse_file(include_str!("../../nt-ntdll-dll/src/on_target.rs"))
        .unwrap()
        .items
        .into_iter()
        .find_map(|item| match item {
            syn::Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        })
        .expect("actual native loader function")
}

fn parameter_index(function: &syn::ItemFn, name: &str) -> usize {
    function
        .sig
        .inputs
        .iter()
        .position(|argument| {
            matches!(argument,
            syn::FnArg::Typed(argument) if matches!(&*argument.pat,
                syn::Pat::Ident(identifier) if identifier.ident == name))
        })
        .expect("native loader parameter")
}

/// `expansion`, or `Some` of a reborrow of it.
fn names_the_expansion(argument: &syn::Expr) -> bool {
    struct Named(bool);
    impl<'ast> Visit<'ast> for Named {
        fn visit_expr_path(&mut self, path: &'ast syn::ExprPath) {
            self.0 |= path.path.is_ident("expansion");
        }
    }
    let mut named = Named(false);
    named.visit_expr(argument);
    named.0
}

#[derive(Default)]
struct Calls(Vec<(String, Vec<syn::Expr>)>);
impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            self.0.push((
                path.path.segments.last().unwrap().ident.to_string(),
                call.args.iter().cloned().collect(),
            ));
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        syn::visit::visit_expr_method_call(self, call);
        self.0
            .push((call.method.to_string(), call.args.iter().cloned().collect()));
    }
}

#[test]
fn recursive_snap_and_forwarders_retain_one_caller_owned_expansion_context() {
    for name in [
        "snap_module",
        "load_and_snap_dependency",
        "snap_descriptor_against",
        "resolve_export_addr",
        "publish_import_reference_edges",
    ] {
        let caller = function(name);
        parameter_index(&caller, "expansion");
        let mut calls = Calls::default();
        calls.visit_block(&caller.block);
        for (callee, arguments) in calls.0 {
            if [
                "snap_module",
                "load_and_snap_dependency",
                "snap_descriptor_against",
                "resolve_export_addr",
                "publish_import_reference_edges",
            ]
            .contains(&callee.as_str())
            {
                let expansion_index = parameter_index(&function(&callee), "expansion");
                assert!(
                    arguments.get(expansion_index).is_some_and(names_the_expansion),
                    "{name} must forward the actual shared context to {callee}"
                );
            }
        }
        struct ExpansionConstruction(bool);
        impl<'ast> Visit<'ast> for ExpansionConstruction {
            fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
                if let syn::Expr::Path(path) = &*call.func {
                    if path
                        .path
                        .segments
                        .iter()
                        .any(|segment| segment.ident == "ReferenceExpansion")
                    {
                        self.0 = true;
                    }
                }
                syn::visit::visit_expr_call(self, call);
            }
        }
        let mut construction = ExpansionConstruction(false);
        construction.visit_block(&caller.block);
        assert!(
            !construction.0,
            "recursive helpers must not reset expansion state"
        );
    }
}

#[test]
fn runtime_loader_entry_links_only_the_append_before_activation_preparation() {
    let mut runtime = Calls::default();
    runtime.visit_block(&function("add_runtime_ldr_module").block);
    let append = runtime
        .0
        .iter()
        .position(|call| call.0 == "append_runtime_ldr_lists")
        .expect("a new runtime entry must use bounded append instead of the bulk rewrite");
    let prepare = runtime
        .0
        .iter()
        .position(|call| call.0 == "ldr_prepare_entry_activation_context")
        .unwrap();
    assert!(append < prepare);
    assert!(runtime.0.iter().all(|call| call.0 != "thread_ldr_lists"));
    for caller in ["build_peb_ldr", "remove_ldr_module"] {
        let mut calls = Calls::default();
        calls.visit_block(&function(caller).block);
        assert!(calls.0.iter().any(|call| call.0 == "thread_ldr_lists"));
    }
}

#[test]
fn native_acquisition_publication_consumes_weights_before_any_count_store() {
    let source = include_str!("../../nt-ntdll-dll/src/on_target.rs");
    assert!(!source.contains("collect_reference_modules_dfs"));
    for name in ["publish_import_reference_edges", "ldr_add_ref_dll"] {
        let mut calls = Calls::default();
        calls.visit_block(&function(name).block);
        let weighted = calls
            .0
            .iter()
            .position(|call| call.0 == "ldr_plan_module_references")
            .unwrap();
        let publish = calls
            .0
            .iter()
            .position(|call| call.0 == "store")
            .unwrap();
        assert!(weighted < publish);
        assert!(calls.0.iter().all(|call| call.0 != "write_unaligned"));
        assert!(calls
            .0
            .iter()
            .filter(|call| call.0 == "ldr_plan_module_references")
            .all(|call| matches!(call.1.last(), Some(syn::Expr::Field(field))
                if matches!(&field.member, syn::Member::Named(name) if name == "releases"))));
    }
}
