use syn::parse::Parser;
use syn::visit::Visit;

#[test]
fn terminal_receipt_uses_one_fixed_width_hex_prefix_in_the_exact_line_writer() {
    let source = include_str!(
        "../../../../components/ntos-executive/src/process_terminal_receipt.rs"
    );
    let file = syn::parse_file(source).unwrap();
    struct Labels(Vec<String>);
    impl<'ast> Visit<'ast> for Labels {
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if matches!(&*call.func, syn::Expr::Path(path)
                if path.path.segments.last().is_some_and(|name| name.ident == "print_exact_line"))
            {
                if let Some(syn::Expr::Macro(format)) = call.args.first() {
                    assert!(format.mac.path.is_ident("format_args"));
                    let args = syn::punctuated::Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated
                        .parse2(format.mac.tokens.clone()).unwrap();
                    if let Some(syn::Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(label), .. })) = args.first() {
                        self.0.push(label.value());
                    }
                }
            }
            syn::visit::visit_expr_call(self, call);
        }
    }
    let mut labels = Labels(Vec::new());
    labels.visit_file(&file);
    let labels: Vec<_> = labels.0.iter()
        .filter(|label| label.starts_with("[process-terminal-committed] "))
        .collect();
    assert_eq!(labels.len(), 1, "one standalone authoritative terminal receipt");
    let label = labels[0];
    assert!(label.contains(" exit-status=0x{status:08x} signaled=1"),
        "terminal status must match the parser's single prefix and eight-digit hexadecimal field");
    assert_eq!(label.matches("exit-status=").count(), 1);
    assert_eq!(label.matches("0x").count(), 1);
}

#[test]
fn terminal_receipt_follows_canonical_commit_before_effectful_handle_rundown() {
    let file = syn::parse_file(include_str!(
        "../../../../components/ntos-executive/src/exec_handler.rs"
    ))
    .unwrap();
    struct Audit {
        events: Vec<String>,
    }
    impl<'ast> Visit<'ast> for Audit {
        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            if matches!(
                call.method.to_string().as_str(),
                "terminate_process_at" | "release_process_handles"
            ) {
                self.events.push(call.method.to_string());
            }
            syn::visit::visit_expr_method_call(self, call);
        }
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if matches!(&*call.func, syn::Expr::Path(path)
                if path.path.segments.last().is_some_and(|name| name.ident == "note_native_process_terminal"))
            {
                self.events.push("receipt".into());
            }
            syn::visit::visit_expr_call(self, call);
        }
    }
    let mut audit = Audit { events: Vec::new() };
    audit.visit_file(&file);
    assert!(
        audit
            .events
            .windows(3)
            .any(|events| events == ["terminate_process_at", "receipt", "release_process_handles"]),
        "observe canonical process exit status before handles can pump and retire its identity"
    );
}
