use syn::{visit::Visit, Item};

struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref() {
            self.0.extend(path.path.segments.iter().map(|part| part.ident.to_string()));
        }
        syn::visit::visit_expr_call(self, call);
    }
}

struct Capture {
    calls: usize,
    constructor: Option<String>,
    fields: Vec<(String, bool)>,
    gui_retained: bool,
    /// #703: an arm may hand its canonical capture to a `publish_initial_*` helper, which
    /// builds the pending record in its own frame. Records the helper and whether the arm
    /// passed both snapshot fields unchanged as its last arguments.
    publish: Option<(String, bool)>,
}

impl Capture {
    fn new() -> Self {
        Self { calls: 0, constructor: None, fields: Vec::new(), gui_retained: false, publish: None }
    }
}
impl<'ast> Visit<'ast> for Capture {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if matches!(call.func.as_ref(), syn::Expr::Path(path)
            if path.path.is_ident("capture_initial_arg_snapshot"))
        {
            assert_eq!(call.args.len(), 2);
            for (argument, expected) in call.args.iter().zip(["ssn", "completion_args"]) {
                assert!(matches!(argument, syn::Expr::Path(path) if path.path.is_ident(expected)),
                    "initial capture must use the original syscall and completion arguments");
            }
            self.calls += 1;
        }
        if let syn::Expr::Path(path) = call.func.as_ref() {
            if let Some(helper) = path.path.get_ident()
                .filter(|ident| ident.to_string().starts_with("publish_initial_"))
            {
                let canonical = call.args.len() >= 2
                    && ["arg_snapshot_len", "arg_snapshot"].iter()
                        .zip(call.args.iter().skip(call.args.len() - 2))
                        .all(|(expected, argument)| matches!(argument,
                            syn::Expr::Path(path) if path.path.is_ident(expected)));
                self.publish = Some((helper.to_string(), canonical));
            }
        }
        if matches!(call.func.as_ref(), syn::Expr::Path(path)
            if path.path.segments.last().is_some_and(|part|
                part.ident == "retain_ordinary_gui_copyout"))
        {
            self.gui_retained = call.args.len() >= 2
                && ["arg_snapshot_len", "arg_snapshot"].iter()
                    .zip(call.args.iter().rev().take(2).collect::<Vec<_>>().into_iter().rev())
                    .all(|(expected, argument)| matches!(argument,
                        syn::Expr::Path(path) if path.path.is_ident(expected)));
        }
        syn::visit::visit_expr_call(self, call);
    }
    fn visit_expr_struct(&mut self, expression: &'ast syn::ExprStruct) {
        let name = expression.path.segments.last().unwrap().ident.to_string();
        if matches!(name.as_str(), "PendingProviderWaitDispatch" | "PendingLpcWaitDispatch" | "PendingReceiveDispatch" | "PendingServiceWaitDispatch" | "PendingRootMaintenanceDispatch" | "PendingNestedRestoreDispatch") {
            self.constructor = Some(name);
            let fields = expression.fields.iter().find_map(|field| {
                if matches!(&field.member, syn::Member::Named(name) if name == "snapshot") {
                    if let syn::Expr::Struct(snapshot) = &field.expr {
                        return Some(&snapshot.fields);
                    }
                }
                None
            }).unwrap_or(&expression.fields);
            for field in fields {
                if let syn::Member::Named(name) = &field.member {
                    if matches!(name.to_string().as_str(), "arg_snapshot_len" | "arg_snapshot") {
                        let name = name.to_string();
                        let canonical = matches!(&field.expr, syn::Expr::Path(path)
                            if path.path.is_ident(name.as_str()));
                        self.fields.push((name, canonical));
                    }
                }
            }
        }
        syn::visit::visit_expr_struct(self, expression);
    }
}

#[test]
fn initial_wait_snapshot_capture_has_one_policy_and_reparks_keep_saved_bytes() {
    let bridge = syn::parse_file(include_str!(
        "../../../components/ntos-executive/src/win32k_glue.rs"
    )).unwrap();
    struct InitialBranches<'f>(Vec<String>, &'f syn::File);
    impl InitialBranches<'_> {
        /// One initial suspension arm of the shared pump-pause classification (#671).
        fn check(&mut self, mut capture: Capture, condition: Vec<String>) {
            if capture.calls != 0 {
                assert_eq!(capture.calls, 1, "one canonical capture per initial suspension branch");
                if let Some((helper, canonical)) = capture.publish.take() {
                    assert!(capture.constructor.is_none(), "{helper} owns the pending record");
                    assert!(canonical, "{helper} must receive the canonical capture unchanged");
                    let body = self.1.items.iter().find_map(|item| match item {
                        Item::Fn(function) if function.sig.ident == helper => Some(function),
                        _ => None,
                    }).unwrap_or_else(|| panic!("{helper} exists"));
                    let mut published = Capture::new();
                    published.visit_block(&body.block);
                    assert_eq!(published.calls, 0, "{helper} must not capture again");
                    capture.constructor = published.constructor;
                    capture.fields = published.fields;
                }
                if capture.gui_retained {
                    assert!(capture.constructor.is_none(),
                        "ordinary GUI snapshot must be retained by its dedicated owner");
                    return;
                }
                assert_eq!(capture.fields.len(), 2, "both original snapshot fields must be retained");
                assert!(capture.fields.iter().all(|(_, canonical)| *canonical),
                    "initial pending dispatch must store its canonical capture");
                let constructor = capture.constructor.expect("initial suspension stores a typed pending dispatch");
                let expected: &[&str] = match constructor.as_str() {
                    "PendingProviderWaitDispatch" => &["ProviderWait"],
                    "PendingLpcWaitDispatch" => &["LpcWait"],
                    "PendingReceiveDispatch" => &["Receive"],
                    "PendingServiceWaitDispatch" => &["ServiceWait"],
                    "PendingRootMaintenanceDispatch" => &["RootMaintenance"],
                    "PendingNestedRestoreDispatch" => &["NestedRestore", "NestedRestoreQuarantined"],
                    _ => unreachable!(),
                };
                assert!(expected.iter().all(|expected| condition.iter().any(|field| field == expected)),
                    "{constructor} capture must belong to its actual initial suspension branch");
                self.0.push(constructor);
            }
        }
    }
    impl<'ast> Visit<'ast> for InitialBranches<'_> {
        /// Only the ordinary GUI copyout owner captures in an `if`; a typed pending dispatch
        /// captured there has no classified pause and fails `check`.
        fn visit_expr_if(&mut self, branch: &'ast syn::ExprIf) {
            let mut capture = Capture::new();
            capture.visit_block(&branch.then_branch);
            self.check(capture, Vec::new());
            syn::visit::visit_expr_if(self, branch);
        }
        fn visit_arm(&mut self, arm: &'ast syn::Arm) {
            struct Pauses(Vec<String>);
            impl<'ast> Visit<'ast> for Pauses {
                fn visit_path(&mut self, path: &'ast syn::Path) {
                    let mut segments = path.segments.iter();
                    if segments.next().is_some_and(|part| part.ident == "PumpPause") {
                        self.0.extend(segments.map(|part| part.ident.to_string()));
                    }
                    syn::visit::visit_path(self, path);
                }
            }
            let mut pauses = Pauses(Vec::new());
            pauses.visit_pat(&arm.pat);
            if !pauses.0.is_empty() {
                let mut capture = Capture::new();
                capture.visit_expr(&arm.body);
                self.check(capture, pauses.0);
            }
            syn::visit::visit_arm(self, arm);
        }
    }
    let mut initial = InitialBranches(Vec::new(), &bridge);
    initial.visit_file(&bridge);
    initial.0.sort();
    assert_eq!(initial.0, ["PendingLpcWaitDispatch", "PendingNestedRestoreDispatch", "PendingProviderWaitDispatch", "PendingReceiveDispatch", "PendingRootMaintenanceDispatch", "PendingServiceWaitDispatch"],
        "each initial suspension must use the canonical capture policy");

    // Read at runtime so a missing module is a behavioral assertion, not a compile failure.
    let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"),
        "/../../components/ntos-executive/src/win32k_pending_dispatch.rs"))
        .expect("focused pending-dispatch capture module");
    let pending = syn::parse_file(&source).unwrap();
    let capture = pending.items.iter().find_map(|item| match item {
        Item::Fn(function) if function.sig.ident == "capture_initial_arg_snapshot" => Some(function),
        _ => None,
    }).expect("single initial capture policy");
    let syn::FnArg::Typed(ssn) = capture.sig.inputs.first().unwrap() else {
        panic!("explicit original service number required");
    };
    assert!(matches!(ssn.ty.as_ref(), syn::Type::Path(path) if path.path.is_ident("u64")),
        "capture must preserve the bridge's full service number without narrowing");
    for name in ["capture_provider_wait_repark", "capture_lpc_wait_repark"] {
        let function = pending.items.iter().find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        }).expect("existing repark contract");
        let mut calls = Calls(Vec::new());
        calls.visit_block(&function.block);
        assert!(!calls.0.iter().any(|call| call == "capture_initial_arg_snapshot"
            || call == "copy_nonoverlapping"),
            "a repark must preserve the original captured bytes, not reread client aliases");
    }
    let receive = syn::parse_file(include_str!(
        "../../../components/ntos-executive/src/win32k_receive.rs"
    )).unwrap();
    let resume = receive.items.iter().find_map(|item| match item {
        Item::Fn(function) if function.sig.ident == "resume_suspended_receive_component" => Some(function),
        _ => None,
    }).expect("actual Receive repark bridge");
    let classifier = receive.items.iter().find_map(|item| match item {
        Item::Fn(function) if function.sig.ident == "classify_resumed_receive" => Some(function),
        _ => None,
    }).expect("actual Receive returned-pump classifier");
    let mut calls = Calls(Vec::new());
    calls.visit_block(&resume.block);
    calls.visit_block(&classifier.block);
    assert!(!calls.0.iter().any(|call| call == "capture_initial_arg_snapshot" || call == "copy_nonoverlapping"),
        "Receive reparks must not reread original client aliases");
    fn saved_field(expression: &syn::Expr, name: &str) -> bool {
        let syn::Expr::Field(field) = expression else { return false; };
        if !matches!(&field.member, syn::Member::Named(member) if member == name) {
            return false;
        }
        matches!(field.base.as_ref(), syn::Expr::Path(path) if path.path.is_ident("pending"))
            || matches!(field.base.as_ref(), syn::Expr::Field(snapshot)
                if matches!(&snapshot.member, syn::Member::Named(member) if member == "snapshot")
                    && matches!(snapshot.base.as_ref(), syn::Expr::Path(path)
                        if path.path.is_ident("pending")))
    }
    #[derive(Default)]
    struct ReceiveReparks { receive: bool, provider: bool, lpc: bool }
    impl<'ast> Visit<'ast> for ReceiveReparks {
        fn visit_expr_struct(&mut self, expression: &'ast syn::ExprStruct) {
            if expression.path.is_ident("PendingReceiveDispatch") {
                self.receive |= expression.fields.iter().any(|field| {
                    if !matches!(&field.member, syn::Member::Named(name) if name == "snapshot") {
                        return false;
                    }
                    let syn::Expr::Struct(snapshot) = &field.expr else { return false; };
                    matches!(snapshot.rest.as_deref(), Some(syn::Expr::Field(source))
                        if matches!(&source.member, syn::Member::Named(name) if name == "snapshot")
                            && matches!(source.base.as_ref(), syn::Expr::Path(path) if path.path.is_ident("pending")))
                        && !snapshot.fields.iter().any(|field| matches!(&field.member, syn::Member::Named(name)
                            if name == "arg_snapshot_len" || name == "arg_snapshot"))
                });
            }
            if expression.path.is_ident("PendingProviderWaitDispatch") {
                self.provider |= ["arg_snapshot_len", "arg_snapshot"].iter().all(|name|
                    expression.fields.iter().any(|field|
                        matches!(&field.member, syn::Member::Named(member) if member == *name)
                            && saved_field(&field.expr, name)));
            }
            syn::visit::visit_expr_struct(self, expression);
        }
        fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
            if matches!(call.func.as_ref(), syn::Expr::Path(path) if path.path.is_ident("capture_lpc_wait_repark")) {
                self.lpc |= call.args.len() == 5 && saved_field(&call.args[3], "arg_snapshot_len")
                    && saved_field(&call.args[4], "arg_snapshot");
            }
            syn::visit::visit_expr_call(self, call);
        }
    }
    let mut reparks = ReceiveReparks::default();
    reparks.visit_block(&classifier.block);
    assert!(reparks.receive && reparks.provider && reparks.lpc,
        "actual Receive, Provider and LPC reparks must preserve the saved original snapshot bytes");
}
