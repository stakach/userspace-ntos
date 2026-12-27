use syn::{visit::Visit, Expr, Item};

/// The one owner of READ, FLUSH_BUFFERS and QUERY_INFORMATION requests that a driver forwards.
const WORK: &str = "hosted_file_forward_work.rs";

fn source(name: &str) -> syn::File {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src")
        .join(name);
    syn::parse_file(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn function<'a>(file: &'a syn::File, name: &str) -> &'a syn::ItemFn {
    file.items
        .iter()
        .find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing exact hosted source boundary {name}"))
}

#[derive(Default)]
struct Calls(Vec<(String, Vec<Expr>)>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = &*call.func {
            self.0.push((
                path.path.segments.last().unwrap().ident.to_string(),
                call.args.iter().cloned().collect(),
            ));
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.0
            .push((call.method.to_string(), call.args.iter().cloned().collect()));
        syn::visit::visit_expr_method_call(self, call);
    }
}

fn calls(block: &syn::Block) -> Calls {
    let mut calls = Calls::default();
    calls.visit_block(block);
    calls
}

#[derive(Default)]
struct Names(Vec<String>);

impl<'ast> Visit<'ast> for Names {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        self.0.push(ident.to_string());
    }
}

fn position(calls: &Calls, name: &str) -> usize {
    calls
        .0
        .iter()
        .position(|(call, _)| call == name)
        .unwrap_or_else(|| panic!("missing call of {name}"))
}

fn names_in(arguments: &[Expr]) -> Vec<String> {
    let mut names = Names::default();
    for argument in arguments {
        names.visit_expr(argument);
    }
    names.0
}

#[test]
fn a_captured_generation_is_deduplicated_after_its_old_ack_is_settled() {
    let file = source(WORK);
    let submit = calls(&function(&file, "submit").block);
    assert!(position(&submit, "reconcile_source_acks") < position(&submit, "capture"));
    assert!(position(&submit, "capture") < position(&submit, "accept"));

    let accept = calls(&function(&file, "accept").block);
    let duplicate = names_in(&accept.0[position(&accept, "is_duplicate")].1);
    assert!(duplicate.iter().any(|name| name == "source_identity"));
    assert!(
        !duplicate.iter().any(|name| name == "source_irp_address"),
        "a reusable raw address cannot be the duplicate-admission identity"
    );
}

#[test]
fn executing_and_retained_owners_use_full_identity_and_owned_pin() {
    let file = source(WORK);
    let executing = file
        .items
        .iter()
        .find_map(|item| match item {
            Item::Struct(item) if item.ident == "Executing" => Some(item),
            _ => None,
        })
        .unwrap();
    let mut names = Names::default();
    names.visit_item_struct(executing);
    for expected in ["SourceIrpForwardIdentity", "source_pin_owned"] {
        assert!(names.0.iter().any(|name| name == expected), "{expected}");
    }
    let helper = calls(&function(&file, "is_duplicate").block);
    assert_eq!(
        helper
            .0
            .iter()
            .filter(|(name, _)| name == "duplicates_owned")
            .count(),
        2,
        "both the executing and the retained rows count"
    );
    assert!(
        helper.0.iter().any(|(name, _)| name == "source_pin_owned"),
        "a retained transport receipt is not source pin ownership"
    );
}

#[test]
fn only_acknowledged_physical_receipts_are_retired_without_source_replay() {
    let calls = calls(&function(&source(WORK), "reconcile_source_acks").block);
    let reconcile = position(&calls, "reconcile_retained_service_reply");
    let retire = position(&calls, "retire_stopped_acknowledged_retained_service");
    assert!(reconcile < retire);
    for index in [reconcile, retire] {
        let names = names_in(&calls.0[index].1);
        for expected in ["route", "dispatch", "reply", "token"] {
            assert!(
                names.iter().any(|name| name == expected),
                "retained {expected}"
            );
        }
    }
    assert!(!calls.0.iter().any(|(name, _)| matches!(
        name.as_str(),
        "release" | "unpin" | "s_io_free_irp" | "complete_hosted_irp"
    )));
}

#[test]
fn captures_report_full_observational_identity_and_actual_pin_state() {
    // READ keeps its own pin for the IRQ path; the other kinds share one.
    for (name, identity) in [
        ("hosted_read_capture.rs", "source_identity"),
        ("hosted_file_forward_source.rs", "identity"),
    ] {
        let file = source(name);
        let methods: Vec<_> = file
            .items
            .iter()
            .filter_map(|item| match item {
                Item::Impl(item) => Some(item.items.iter()),
                _ => None,
            })
            .flatten()
            .filter_map(|item| match item {
                syn::ImplItem::Fn(method) => Some(method),
                _ => None,
            })
            .collect();
        for (method, expected) in [
            (
                identity,
                &["SourceIrpForwardIdentity", "source", "allocation"][..],
            ),
            ("source_pin_owned", &["pinned"][..]),
        ] {
            let found = methods
                .iter()
                .filter(|item| item.sig.ident == method)
                .any(|item| {
                    let mut names = Names::default();
                    names.visit_block(&item.block);
                    expected
                        .iter()
                        .all(|expected| names.0.iter().any(|name| name == expected))
                });
            assert!(found, "{name}: {method} must report {expected:?}");
        }
    }
}

#[test]
fn further_calls_select_their_row_by_live_source_and_token_before_mutation() {
    let file = source(WORK);
    for (entry, token) in [
        ("arm_pending", Some("token")),
        ("acknowledge_held", Some("token")),
        ("acknowledge", None),
    ] {
        let calls = calls(&function(&file, entry).block);
        let names = names_in(&calls.0[position(&calls, "called_row")].1);
        assert!(names.iter().any(|name| name == "source_irp"), "{entry}");
        assert_eq!(
            names.iter().any(|name| name == "token"),
            token.is_some(),
            "{entry}: only the inline ACK, which has no token, may select without one"
        );
    }
    let called = calls(&function(&file, "called_row").block);
    let selected = names_in(&called.0[position(&called, "source_row")].1);
    assert!(selected.iter().any(|name| name == "token"));

    let row = function(&file, "source_row");
    let mut names = Names::default();
    names.visit_block(&row.block);
    for expected in [
        "origin",
        "token",
        "source_pin_owned",
        "source_released",
        "validate_source",
    ] {
        assert!(names.0.iter().any(|name| name == expected), "{expected}");
    }
    assert!(
        !names.0.iter().any(|name| name == "capture"),
        "completed stack locations need not support a fresh capture"
    );
}
