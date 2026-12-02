use syn::visit::Visit;

const LEDGER: &str =
    include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");
const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const ROUTING: &str =
    include_str!("../../../components/ntos-executive/src/hosted_source_retirement.rs");

fn function<'a>(file: &'a syn::File, name: &str) -> &'a syn::Block {
    file.items
        .iter()
        .find_map(|item| match item {
            syn::Item::Fn(item) if item.sig.ident == name => Some(&*item.block),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing function {name}"))
}

#[derive(Default)]
struct Facts {
    calls: Vec<String>,
    methods: Vec<String>,
    fields: Vec<String>,
}

impl<'ast> Visit<'ast> for Facts {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            if let Some(last) = path.path.segments.last() {
                self.calls.push(last.ident.to_string());
            }
        }
        syn::visit::visit_expr_call(self, call);
    }
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.methods.push(call.method.to_string());
        syn::visit::visit_expr_method_call(self, call);
    }
    fn visit_expr_field(&mut self, field: &'ast syn::ExprField) {
        if let syn::Member::Named(name) = &field.member {
            self.fields.push(name.to_string());
        }
        syn::visit::visit_expr_field(self, field);
    }
}

fn facts(body: &syn::Block) -> Facts {
    let mut result = Facts::default();
    result.visit_block(body);
    result
}

fn contains(items: &[String], name: &str) -> bool {
    items.iter().any(|item| item == name)
}

#[test]
fn ordinary_and_irq_retirement_share_the_same_admission_bridge() {
    let ledger = syn::parse_file(LEDGER).unwrap();
    assert!(contains(
        &facts(function(&ledger, "service")).calls,
        "retire_allocation"
    ));
    let driver = syn::parse_file(DRIVER).unwrap();
    assert!(contains(
        &facts(function(&driver, "service_hosted_irq_lane_pool_retirement")).calls,
        "retire_allocation"
    ));
    let routing = syn::parse_file(ROUTING).unwrap();
    let route = facts(function(&routing, "retire"));
    assert!(contains(&route.calls, "hosted_irq_lane_service"));
    assert!(contains(&route.calls, "call_on4"));
    assert!(!contains(&route.calls, "pool_free"));
    assert!(!contains(
        &route.calls,
        "hosted_instance_pool_free_unlocked"
    ));
    for name in ["s_ex_free_pool", "s_io_free_irp"] {
        assert!(contains(&facts(function(&driver, name)).calls, "retire"));
    }
}

#[test]
fn caller_op7_and_op8_keep_separate_close_and_physical_acknowledgement() {
    let source = syn::parse_file(LEDGER).unwrap();
    struct CallerRetirement {
        found: bool,
        ack_dispatch_found: bool,
    }
    impl<'ast> Visit<'ast> for CallerRetirement {
        fn visit_expr_if(&mut self, branch: &'ast syn::ExprIf) {
            if matches!(&*branch.cond, syn::Expr::Binary(binary)
                if matches!(binary.op, syn::BinOp::Eq(_))
                && matches!(&*binary.left, syn::Expr::Path(path) if path.path.is_ident("op"))
                && matches!(&*binary.right, syn::Expr::Lit(literal)
                    if matches!(&literal.lit, syn::Lit::Int(integer)
                        if matches!(integer.base10_parse::<u64>(), Ok(13)))))
            {
                let ack = facts(&branch.then_branch);
                if contains(&ack.calls, "consume_hosted_caller_ack") {
                    assert!(!contains(&ack.methods, "swap_remove"),
                        "op13 must use the single retained ACK transaction");
                    self.ack_dispatch_found = true;
                }
            }
            if matches!(&*branch.cond, syn::Expr::Binary(binary)
                if matches!(binary.op, syn::BinOp::Eq(_))
                && matches!(&*binary.left, syn::Expr::Path(path) if path.path.is_ident("op"))
                && matches!(&*binary.right, syn::Expr::Lit(literal)
                    if matches!(&literal.lit, syn::Lit::Int(integer)
                        if matches!(integer.base10_parse::<u64>(), Ok(7)))))
            {
                let begin = facts(&branch.then_branch);
                // The completion probe also tests `op == 7`; select the branch
                // that actually enters caller retirement.
                if !contains(&begin.methods, "begin_hosted_caller_retirement") {
                    syn::visit::visit_expr_if(self, branch);
                    return;
                }
                assert!(contains(&begin.methods, "begin_hosted_caller_retirement"));
                assert!(!contains(&begin.methods, "finish_hosted_caller_retirement"));
                let mut finish = Facts::default();
                finish.visit_expr(&branch.else_branch.as_ref().expect("op8 ack branch").1);
                assert!(contains(
                    &finish.calls,
                    "exact_pool_identity_unlocked"
                ));
                assert!(contains(&finish.methods, "finish_hosted_caller_retirement"));
                assert!(contains(&finish.fields, "terminal_finished"));
                assert!(!contains(&finish.methods, "swap_remove"));
                assert!(!contains(
                    &begin.calls,
                    "hosted_instance_pool_free_unlocked"
                ));
                assert!(contains(
                    &finish.calls,
                    "hosted_instance_pool_free_unlocked"
                ));
                self.found = true;
            }
            syn::visit::visit_expr_if(self, branch);
        }
    }
    let mut caller = CallerRetirement {
        found: false,
        ack_dispatch_found: false,
    };
    caller.visit_block(function(&source, "service"));
    assert!(
        caller.found,
        "retain canonical caller retirement/acknowledgement protocol"
    );
    assert!(
        caller.ack_dispatch_found,
        "route op13 through the exact caller ACK transaction"
    );
    let ack = facts(function(&source, "consume_hosted_caller_ack"));
    assert!(contains(&ack.fields, "terminal_finished"),
        "the caller row remains until terminal retirement completes");
    assert!(contains(&ack.calls, "caller_acks"));
    assert!(contains(&ack.methods, "consume"),
        "the exact owner/node/ticket receipt must be consumed");
    assert!(contains(&ack.calls, "take_retired_requestor"),
        "requestor ownership moves only after verified source retirement");
    assert!(contains(&ack.methods, "swap_remove"),
        "remove the finished projection only after its exact ACK");
    assert!(contains(&ack.calls, "release_current_requestor"),
        "release the retained requestor outside the source lock");
}
