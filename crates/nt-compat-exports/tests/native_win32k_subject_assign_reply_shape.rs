//! Deferred win32k subject ASSIGN must return the same four-word shape as the
//! immediate pump path. A one-word success can carry status zero but still
//! violates the component's Call contract.

use syn::{visit::{self, Visit}, Expr, ImplItem, Item};

const COMPONENT: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_subsystem/object_security.rs");
const SUBJECT: &str = include_str!(
    "../../../components/ntos-executive/src/provider_win32k_subject.rs");
const COMPLETIONS: &str = include_str!(
    "../../../components/ntos-executive/src/component_ingress_services.rs");
const PUMP: &str = include_str!(
    "../../../components/ntos-executive/src/spawn_hosts.rs");

fn function(source: &str, name: &str) -> syn::ItemFn {
    syn::parse_file(source).expect("native source parses").items.into_iter()
        .find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing native function {name}"))
}

fn method(source: &str, owner: &str, name: &str) -> syn::ImplItemFn {
    syn::parse_file(source).expect("native source parses").items.into_iter()
        .filter_map(|item| match item {
            Item::Impl(item) if matches!(item.self_ty.as_ref(), syn::Type::Path(path)
                if path.path.segments.last().is_some_and(|part| part.ident == owner)) => Some(item),
            _ => None,
        })
        .flat_map(|item| item.items)
        .find_map(|item| match item {
            ImplItem::Fn(method) if method.sig.ident == name => Some(method),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing {owner}::{name}"))
}

#[derive(Default)]
struct Paths(Vec<String>);

impl<'ast> Visit<'ast> for Paths {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        if let Some(part) = path.segments.last() {
            self.0.push(part.ident.to_string());
        }
        visit::visit_path(self, path);
    }
}

#[derive(Default)]
struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = call.func.as_ref() {
            self.0.push(path.path.segments.last().unwrap().ident.to_string());
        }
        visit::visit_expr_call(self, call);
    }
}

#[derive(Default)]
struct CallNodes(Vec<syn::ExprCall>);

impl<'ast> Visit<'ast> for CallNodes {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        self.0.push(call.clone());
        visit::visit_expr_call(self, call);
    }
}

fn called<'a>(calls: &'a CallNodes, name: &str) -> &'a syn::ExprCall {
    calls.0.iter().find(|call| matches!(call.func.as_ref(), Expr::Path(path)
        if path.path.segments.last().is_some_and(|part| part.ident == name)))
        .unwrap_or_else(|| panic!("missing call to {name}"))
}

fn is_status_field(expression: &Expr) -> bool {
    matches!(expression, Expr::Field(field)
        if matches!(field.base.as_ref(), Expr::Path(path)
            if path.path.is_ident("self"))
        && matches!(&field.member, syn::Member::Named(name) if name == "status"))
}

fn is_integer(expression: &Expr, expected: u64) -> bool {
    matches!(expression, Expr::Lit(literal)
        if matches!(&literal.lit, syn::Lit::Int(value)
            if value.base10_parse::<u64>().is_ok_and(|value| value == expected)))
}

#[test]
fn deferred_assign_completion_defines_four_status_and_zero_output_words() {
    let file = syn::parse_file(COMPLETIONS).expect("completion source parses");
    let completion = file.items.iter().find_map(|item| match item {
        Item::Enum(item) if item.ident == "ServiceCompletion" => Some(item),
        _ => None,
    }).expect("retained service completion enum");
    assert!(completion.variants.iter().any(|variant| variant.ident == "SubjectAssign"),
        "ASSIGN needs a distinct four-word deferred completion kind");

    let words = method(COMPLETIONS, "ServiceCompletion", "words");
    let mut matching = Vec::new();
    struct Matches<'a>(&'a mut Vec<syn::Arm>);
    impl<'ast, 'a> Visit<'ast> for Matches<'a> {
        fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
            for arm in &expression.arms {
                let mut paths = Paths::default();
                paths.visit_pat(&arm.pat);
                if paths.0.iter().any(|path| path == "SubjectAssign") {
                    self.0.push(arm.clone());
                }
            }
            visit::visit_expr_match(self, expression);
        }
    }
    Matches(&mut matching).visit_impl_item_fn(&words);
    assert_eq!(matching.len(), 1, "ASSIGN has one exact reply encoding");
    let Expr::Tuple(tuple) = matching[0].body.as_ref() else {
        panic!("ASSIGN completion must return its message length and words together");
    };
    assert_eq!(tuple.elems.len(), 2);
    assert!(is_integer(&tuple.elems[0], 4),
        "the deferred ASSIGN success and failure must advertise four words");
    let Expr::Array(registers) = &tuple.elems[1] else {
        panic!("ASSIGN completion must define four reply registers");
    };
    assert_eq!(registers.elems.len(), 4);
    let mut first = Paths::default();
    first.visit_expr(&registers.elems[0]);
    assert!(first.0.iter().any(|path| path == "status"),
        "MR0 must carry the actual success or terminal failure status");
    assert!(registers.elems.iter().skip(1).all(|word| is_integer(word, 0)),
        "MR1-MR3 are defined zero outputs for either outcome");
}

#[test]
fn ready_reply_uses_four_word_wake_then_existing_exact_ack() {
    let wake = function(COMPLETIONS, "wake_win32k_subject_assign_service");
    let mut wake_calls = Calls::default();
    wake_calls.visit_item_fn(&wake);
    let mut wake_paths = Paths::default();
    wake_paths.visit_item_fn(&wake);
    assert!(wake_calls.0.iter().any(|call| call == "wake_with_completion")
        && wake_paths.0.iter().any(|path| path == "SubjectAssign"),
        "specialized wake must enqueue the four-word ASSIGN completion");
    let mut wake_nodes = CallNodes::default();
    wake_nodes.visit_item_fn(&wake);
    let completion_call = called(&wake_nodes, "SubjectAssign");
    assert!(matches!(completion_call.args.first(), Some(Expr::Path(path))
        if path.path.is_ident("status")),
        "deferred success and terminal failure must carry their actual status");

    let advance = method(SUBJECT, "AssignWork", "advance");
    let mut reply_arms = Vec::new();
    struct ReadyReplyArms<'a>(&'a mut Vec<syn::Arm>);
    impl<'ast, 'a> Visit<'ast> for ReadyReplyArms<'a> {
        fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
            for arm in &expression.arms {
                let mut paths = Paths::default();
                paths.visit_pat(&arm.pat);
                if paths.0.iter().any(|path| path == "ReadyReply") {
                    self.0.push(arm.clone());
                }
            }
            visit::visit_expr_match(self, expression);
        }
    }
    ReadyReplyArms(&mut reply_arms).visit_impl_item_fn(&advance);
    assert_eq!(reply_arms.len(), 1, "one ASSIGN ReadyReply transition");
    let mut calls = Calls::default();
    calls.visit_expr(&reply_arms[0].body);
    assert!(calls.0.iter().any(|call| call == "wake_win32k_subject_assign_service"),
        "both success and terminal failure must use the four-word wake");
    let mut reply_nodes = CallNodes::default();
    reply_nodes.visit_expr(&reply_arms[0].body);
    let wake_call = called(&reply_nodes, "wake_win32k_subject_assign_service");
    assert!(wake_call.args.last().is_some_and(is_status_field),
        "ASSIGN ReadyReply must pass the recorded result through the typed wake");
    assert!(!calls.0.iter().any(|call| call == "wake_service"),
        "generic wake emits one word and causes a component bugcheck");
    let mut all = Calls::default();
    all.visit_impl_item_fn(&advance);
    let advance_source = SUBJECT.split("impl AssignWork {").nth(1)
        .expect("ASSIGN work implementation")
        .split("pub(crate) unsafe fn redrive_assigns").next().unwrap();
    assert!(advance_source.contains("reconcile_retained_service_reply(")
        && all.0.iter().any(|call| call == "retire_stopped_acknowledged_retained_service"),
        "changing reply shape must preserve exact acknowledgement and retirement");

    let immediate = PUMP.split("} else if label == crate::win32k_subsystem::W32_SUBJECT_LABEL")
        .nth(1).expect("subject pump branch")
        .split("} else if label == crate::win32k_subsystem::W32_EVENT_LABEL")
        .next().unwrap();
    assert!(immediate.contains("pump_reply_recv4_into!"),
        "immediate and deferred ASSIGN use the same four-word reply shape");
    let caller = function(COMPONENT, "assign_from_descriptors");
    let mut paths = Paths::default();
    paths.visit_item_fn(&caller);
    assert!(paths.0.iter().any(|path| path == "W32_SUBJECT_LABEL"),
        "the source-backed check covers the actual ASSIGN caller");
    assert!(COMPONENT.contains("if words != 4"),
        "the caller's declared four-word response contract remains strict");
}
