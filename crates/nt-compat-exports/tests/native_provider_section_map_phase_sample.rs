//! The retained OP_MAP Work owns one bounded diagnostic sample. The sample is
//! timing evidence only: neither a page-read completion nor a sent Reply seals it.

use syn::{visit::{self, Visit}, Expr, Item};

const SOURCE: &str = include_str!(
    "../../../components/ntos-executive/src/provider_section_map_work.rs");

fn parsed() -> syn::File { syn::parse_file(SOURCE).expect("Section MAP source parses") }

fn function(name: &str) -> syn::ItemFn {
    parsed().items.into_iter().find_map(|item| match item {
        Item::Fn(function) if function.sig.ident == name => Some(function),
        _ => None,
    }).unwrap_or_else(|| panic!("missing Section MAP function {name}"))
}

#[derive(Default)]
struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = call.func.as_ref() {
            if let Some(last) = path.path.segments.last() {
                self.0.push(last.ident.to_string());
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
        if let Some(last) = path.segments.last() {
            self.0.push(last.ident.to_string());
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

#[derive(Default)]
struct Matches(Vec<syn::ExprMatch>);

impl<'ast> Visit<'ast> for Matches {
    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        self.0.push(expression.clone());
        visit::visit_expr_match(self, expression);
    }
}

fn arm<'a>(expression: &'a syn::ExprMatch, phase: &str) -> Option<&'a syn::Arm> {
    expression.arms.iter().find(|arm| {
        let mut names = Names::default();
        names.visit_pat(&arm.pat);
        names.0.iter().any(|name| name == phase)
    })
}

fn work_phase_match(function: &syn::ItemFn) -> syn::ExprMatch {
    let mut matches = Matches::default();
    matches.visit_item_fn(function);
    matches.0.into_iter().find(|expression| {
        let mut names = Names::default();
        names.visit_expr(&expression.expr);
        names.0.iter().any(|name| name == "phase")
            && arm(expression, "ReplyEntered").is_some()
    }).expect("retained Work phase switch")
}

#[test]
fn first_64_calibrated_samples_belong_to_individual_retained_map_work() {
    let file = parsed();
    let work = file.items.iter().find_map(|item| match item {
        Item::Struct(row) if row.ident == "Work" => Some(row),
        _ => None,
    }).expect("retained Section MAP Work");
    let sample = work.fields.iter().find(|field| field.ident.as_ref()
        .is_some_and(|name| name == "phase_sample"))
        .expect("the sampler is owned by one Work row");
    let mut sample_type = Names::default();
    sample_type.visit_type(&sample.ty);
    assert!(sample_type.0.iter().any(|name| name == "Option")
        && sample_type.0.iter().any(|name| name == "SectionMapPhaseSampler"),
        "one Work optionally owns the bounded pure sampler, not a global mirror");
    for item in &file.items {
        if let Item::Static(value) = item {
            let mut names = Names::default();
            names.visit_type(&value.ty);
            assert!(!names.0.iter().any(|name|
                name == "SectionMapSample" || name == "SectionMapPhaseSampler"),
                "completed or active samples cannot be stored in a shared static mirror");
        }
    }
    let limit = file.items.iter().find_map(|item| match item {
        Item::Const(value) if value.ident == "MAP_SAMPLE_LIMIT" => Some(value),
        _ => None,
    }).expect("bounded per-boot Section MAP sample budget");
    assert!(matches!(limit.expr.as_ref(), Expr::Lit(value)
        if matches!(&value.lit, syn::Lit::Int(number)
            if number.base10_parse::<u64>().ok() == Some(64))),
        "admit only the first 64 retained MAP Work samples");
    let begin = function("begin_map_sample");
    let mut calls = Calls::default();
    calls.visit_item_fn(&begin);
    let mut names = Names::default();
    names.visit_item_fn(&begin);
    assert!(calls.0.iter().any(|name| name == "diagnostic_time_100ns"),
        "no sample may use the uncalibrated monotonic fallback");
    assert!(calls.0.iter().any(|name| name == "fetch_add" || name == "fetch_update")
        && names.0.iter().any(|name| name == "MAP_SAMPLE_LIMIT")
        && calls.0.iter().any(|name| name == "begin"),
        "a bounded ordinal admits at most the first 64 sampler owners");
    let position = |name: &str| calls.0.iter().position(|call| call == name)
        .unwrap_or_else(|| panic!("missing {name} in sample admission"));
    let ordinal = calls.0.iter().position(|name| name == "fetch_add" || name == "fetch_update")
        .expect("bounded sample ordinal");
    assert!(position("diagnostic_time_100ns") < ordinal
        && ordinal < position("begin"),
        "no ordinal is consumed before the calibrated clock gate");
    let submit = function("submit");
    let mut submit_calls = Calls::default();
    submit_calls.visit_item_fn(&submit);
    assert!(submit_calls.0.iter().any(|name| name == "begin_map_sample"),
        "sampler admission happens once when the retained Work is created");
    let submit_source = SOURCE.split("let (ordinal, sample) = begin_map_sample").nth(1)
        .expect("retained Work sample admission").split("SubmitResult::Deferred").next().unwrap();
    assert!(submit_source.contains("sample_enter(SectionMapPhase::Unattributed)"),
        "submit-to-first-redrive delay must not be charged to capture");
}

#[test]
fn routed_pending_read_and_redrive_delay_have_distinct_phase_intervals() {
    let phase = function("map_sample_phase");
    let mut matches = Matches::default();
    matches.visit_item_fn(&phase);
    let phase_mapping = matches.0.iter().find(|expression| arm(expression, "ReadPending").is_some())
        .expect("native MAP phase maps to sampler phase");
    let read_pending = arm(phase_mapping, "ReadPending").unwrap();
    let mut pending_names = Names::default();
    pending_names.visit_expr(&read_pending.body);
    assert!(pending_names.0.iter().any(|name| name == "PendingReadWait"),
        "a pending routed page read is wait time, never MAP service time");
    for (native, measured) in [
        ("Prepare", "Prepare"), ("Tables", "Tables"), ("Query", "Query"),
        ("QueryPending", "PendingQueryWait"),
        ("Frame", "PageVisit"), ("PublishFrame", "FramePublication"),
        ("ReadyReply", "ViewPublication"), ("ReplyEntered", "ReplyAckWait"),
    ] {
        let native_arm = arm(phase_mapping, native)
            .unwrap_or_else(|| panic!("missing native {native} timing phase"));
        let mut names = Names::default();
        names.visit_expr(&native_arm.body);
        assert!(names.0.iter().any(|name| name == measured),
            "native {native} must be measured as {measured}");
    }
    let redrive = function("redrive");
    let mut calls = Calls::default();
    calls.visit_item_fn(&redrive);
    let mut names = Names::default();
    names.visit_item_fn(&redrive);
    assert!(calls.0.iter().any(|name| name == "sample_enter")
        && names.0.iter().any(|name| name == "Unattributed"),
        "redrive brackets its work turns and marks off-turn scheduling time separately");
    let mut redrive_matches = Matches::default();
    redrive_matches.visit_item_fn(&redrive);
    let off_turn = redrive_matches.0.iter().find(|expression|
        arm(expression, "ReadPending").is_some())
        .expect("off-turn pending read classification");
    let mut pending_wait = Names::default();
    pending_wait.visit_expr(&arm(off_turn, "ReadPending").unwrap().body);
    assert!(pending_wait.0.iter().any(|name| name == "PendingReadWait"),
        "a pending routed File read keeps its wait interval across redrive yields");
    let mut query_wait = Names::default();
    query_wait.visit_expr(&arm(off_turn, "QueryPending").expect("off-turn pending query").body);
    assert!(query_wait.0.iter().any(|name| name == "PendingQueryWait"),
        "a pending file-size query keeps its wait interval across redrive yields");
    let advance = function("advance");
    let mut advance_calls = Calls::default();
    advance_calls.visit_item_fn(&advance);
    assert!(advance_calls.0.iter().any(|name| name == "map_sample_phase"),
        "each active turn enters the native phase's timing bucket");
}

#[test]
fn one_bounded_success_record_requires_the_exact_reply_ack() {
    let printed = function("print_phase_sample");
    for field in ["pages", "status"] {
        assert!(printed.sig.inputs.iter().any(|input| matches!(input,
            syn::FnArg::Typed(arg) if matches!(arg.pat.as_ref(), syn::Pat::Ident(name)
                if name.ident == field))),
            "the bounded record must include {field}");
    }
    let advance = function("advance");
    let phases = work_phase_match(&advance);
    let entered_source = SOURCE.split("Phase::ReplyEntered => {").nth(1)
        .expect("exact ReplyEntered arm").split("Phase::Release =>").next().unwrap();
    let reconcile = entered_source.find("reconcile_retained_service_reply")
        .expect("exact Reply ACK reconciliation");
    let record = entered_source.find("work.sample_acknowledged_reply()")
        .expect("sample seal after reconciliation");
    assert!(reconcile < record && entered_source[reconcile..record].contains("Ok(true)"),
        "a sent Reply is not a successful sample until its exact ACK is reconciled");
    let seal = parsed().items.into_iter().find_map(|item| match item {
        Item::Impl(block) if matches!(block.self_ty.as_ref(), syn::Type::Path(path)
            if path.path.is_ident("Work")) => block.items.into_iter().find_map(|item| match item {
                syn::ImplItem::Fn(method) if method.sig.ident == "sample_acknowledged_reply" =>
                    Some(method),
                _ => None,
            }),
        _ => None,
    }).expect("per-Work exact ACK sampler seal");
    let mut seal_calls = Calls::default();
    seal_calls.visit_impl_item_fn(&seal);
    let seal_position = |name: &str| seal_calls.0.iter().position(|call| call == name)
        .unwrap_or_else(|| panic!("missing {name} in sampler seal"));
    assert!(seal_position("take") < seal_position("acknowledge")
        && seal_position("acknowledge") < seal_position("print_phase_sample"),
        "consume this Work's sampler once and record only after ACK");
    let seal_source = SOURCE.split("fn sample_acknowledged_reply(&mut self)").nth(1)
        .expect("sample ACK recorder").split("\n}\n").next().unwrap();
    assert!(seal_source.contains("self.page, self.result.0, sample"),
        "ACK record identifies mapped pages and terminal MAP status");
    let ready = arm(&phases, "ReadyReply").unwrap();
    let mut premature = Calls::default();
    premature.visit_expr(&ready.body);
    assert!(!premature.0.iter().any(|name|
        name == "acknowledge" || name == "sample_acknowledged_reply"),
        "Reply entry and map publication alone cannot count as success");
    let ready_source = SOURCE.split("Phase::ReadyReply => {").nth(1)
        .expect("MAP view publication").split("Phase::ReplyEntered =>").next().unwrap();
    let publication = ready_source.find("publish_map(").expect("view publication before Reply");
    let reply = ready_source.find("sample_enter(SectionMapPhase::Reply)")
        .expect("Reply phase begins after view publication");
    assert!(publication < reply, "view publication cannot be charged to Reply");
    let mut whole = Calls::default();
    whole.visit_item_fn(&advance);
    assert_eq!(whole.0.iter().filter(|name| *name == "sample_acknowledged_reply").count(), 1,
        "one bounded record site per exact retained Work");
}
