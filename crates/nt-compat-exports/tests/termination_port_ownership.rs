use syn::visit::Visit;

const FOCUSED: &str =
    include_str!("../../../components/ntos-executive/src/termination_port_notifications.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");

#[derive(Default)]
struct Calls(Vec<String>);
impl<'a> Visit<'a> for Calls {
    fn visit_expr_method_call(&mut self, expression: &'a syn::ExprMethodCall) {
        self.0.push(expression.method.to_string());
        syn::visit::visit_expr_method_call(self, expression);
    }
    fn visit_expr_call(&mut self, expression: &'a syn::ExprCall) {
        if let syn::Expr::Path(path) = &*expression.func {
            self.0
                .push(path.path.segments.last().unwrap().ident.to_string());
        }
        syn::visit::visit_expr_call(self, expression);
    }
}

fn notification_calls() -> Calls {
    focused_calls("notify_thread_termination_ports")
}

fn focused_calls(name: &str) -> Calls {
    for item in syn::parse_file(FOCUSED).unwrap().items {
        if let syn::Item::Fn(function) = item {
            if function.sig.ident == name {
                let mut calls = Calls::default();
                calls.visit_block(&function.block);
                return calls;
            }
        }
    }
    panic!("actual termination notification function {name}");
}

#[test]
fn termination_registration_retains_real_broker_object_before_canonical_storage() {
    let mut calls = Calls::default();
    for item in syn::parse_file(FOCUSED).unwrap().items {
        if let syn::Item::Fn(function) = item {
            if function.sig.ident == "register_native_thread_termination_port" {
                calls.visit_block(&function.block);
            }
        }
    }
    let mut handler_calls = Calls::default();
    handler_calls.visit_file(&syn::parse_file(HANDLER).unwrap());
    assert!(handler_calls
        .0
        .iter()
        .any(|call| call == "register_native_thread_termination_port"));
    let retained = calls.0.iter().position(|call| call == "retain_port_object");
    let stored = calls
        .0
        .iter()
        .position(|call| call == "register_thread_termination_port");
    assert!(
        retained.is_some(),
        "querying a user handle does not acquire a termination-port object reference"
    );
    assert!(
        stored.is_some() && retained < stored,
        "canonical registration owns the actual retained broker reference"
    );
}

#[test]
fn termination_registration_translates_a_process_local_alpc_handle_first() {
    let calls = focused_calls("register_native_thread_termination_port").0;
    let at = |name: &str| calls.iter().position(|call| call == name);
    let translated = at("resolve_native_connected_port_service_handle")
        .expect("an ALPC handle belongs to the process's table, not to the port service");
    assert!(translated < at("query_handle").unwrap());
    assert!(translated < at("retain_port_object").unwrap());
}

#[test]
fn termination_delivery_keeps_registration_until_checked_delivery_and_release() {
    let calls = notification_calls();
    assert!(
        !calls
            .0
            .iter()
            .any(|call| call == "pop_thread_termination_port"),
        "removing the registration before delivery loses ownership on refusal/uncertainty"
    );
    for required in [
        "peek_thread_termination_port",
        "begin_thread_termination_port_delivery",
        "send_client_died",
        "acknowledge_thread_termination_port_delivery",
        "begin_thread_termination_port_release",
        "release_port_object_with_lifetime",
        "acknowledge_thread_termination_port_release",
    ] {
        assert!(
            calls.0.iter().any(|call| call == required),
            "actual terminal owner boundary: {required}"
        );
    }
    let position = |name| calls.0.iter().position(|call| call == name).unwrap();
    assert!(
        position("begin_thread_termination_port_delivery")
            < position("send_client_died")
    );
    assert!(
        position("send_client_died")
            < position("acknowledge_thread_termination_port_delivery")
    );
    assert!(
        position("acknowledge_thread_termination_port_delivery")
            < position("release_port_object_with_lifetime")
    );
    assert!(
        position("begin_thread_termination_port_release")
            < position("release_port_object_with_lifetime")
    );
    assert!(
        position("release_port_object_with_lifetime")
            < position("acknowledge_thread_termination_port_release")
    );
}

#[test]
fn checked_broker_refusal_has_a_distinct_terminal_transition() {
    let calls = notification_calls();
    assert!(
        calls
            .0
            .iter()
            .any(|call| call == "send_client_died")
            && focused_calls("send_client_died")
                .0
                .iter()
                .any(|call| call == "retained_request_port_outcome"),
        "raw NtStatus cannot distinguish checked no-enqueue refusal from transport uncertainty"
    );
    assert!(calls.0.iter().any(|call| call == "acknowledge_thread_termination_port_refusal"),
        "known PORT_DISCONNECTED must settle delivery without fabricating delivery success or pinning the registration forever");
    #[derive(Default)]
    struct RefusalArm(bool);
    #[derive(Default)]
    struct RefusalPattern(bool);
    impl<'a> Visit<'a> for RefusalPattern {
        fn visit_pat_tuple_struct(&mut self, pattern: &'a syn::PatTupleStruct) {
            self.0 |= pattern.path.segments.last().unwrap().ident == "Refused";
            syn::visit::visit_pat_tuple_struct(self, pattern);
        }
        fn visit_pat_struct(&mut self, pattern: &'a syn::PatStruct) {
            self.0 |= pattern.path.segments.last().unwrap().ident == "Refused";
            syn::visit::visit_pat_struct(self, pattern);
        }
    }
    impl<'a> Visit<'a> for RefusalArm {
        fn visit_arm(&mut self, arm: &'a syn::Arm) {
            let mut pattern = RefusalPattern::default();
            pattern.visit_pat(&arm.pat);
            if pattern.0 {
                let mut calls = Calls::default();
                calls.visit_expr(&arm.body);
                self.0 |= calls
                    .0
                    .iter()
                    .any(|name| name == "acknowledge_thread_termination_port_refusal")
                    && !calls
                        .0
                        .iter()
                        .any(|name| name == "acknowledge_thread_termination_port_delivery");
            }
            syn::visit::visit_arm(self, arm);
        }
    }
    let mut refused = RefusalArm::default();
    refused.visit_file(&syn::parse_file(FOCUSED).unwrap());
    assert!(
        refused.0,
        "checked refusal must not be reported as a delivered notification"
    );
}

fn method_calls(source: &str, name: &str) -> Vec<String> {
    struct Find<'n>(&'n str, Option<Vec<String>>);
    impl<'a> Visit<'a> for Find<'_> {
        fn visit_impl_item_fn(&mut self, function: &'a syn::ImplItemFn) {
            if function.sig.ident == self.0 {
                let mut calls = Calls::default();
                calls.visit_block(&function.block);
                self.1 = Some(calls.0);
            }
        }
    }
    let mut find = Find(name, None);
    find.visit_file(&syn::parse_file(source).unwrap());
    find.1.unwrap_or_else(|| panic!("no method {name}"))
}

/// #1054: PspExitThread tells the exception port when the thread registered no port of its own.
#[test]
fn a_thread_without_a_termination_port_is_announced_to_the_exception_port() {
    let calls = notification_calls();
    let position = |name| calls.0.iter().position(|call| call == name);
    let announced = position("announce_to_exception_port").expect("fallback notice");
    assert!(position("peek_thread_termination_port").unwrap() < announced);
    let calls = focused_calls("announce_to_exception_port").0;
    let position = |name| calls.iter().position(|call| call == name).unwrap();
    assert!(position("take_exception_port_death_notice") < position("send_client_died"));
}

/// The notices of all threads precede the release: only process deletion gives the port back.
#[test]
fn handle_rundown_leaves_the_exception_port_to_process_deletion() {
    let rundown = method_calls(HANDLER, "run_down_process_handles");
    assert!(!rundown.iter().any(|call| call.contains("exception_port")
        || call == "release_lpc_port_object"));
    let deletion = method_calls(HANDLER, "try_delete_hosted_process_object_exact");
    let released = deletion
        .iter()
        .position(|call| call == "release_lpc_port_object")
        .expect("deletion returns the port");
    let quiet = deletion.iter().position(|call| call == "has_process").unwrap();
    assert!(quiet < released);
}
