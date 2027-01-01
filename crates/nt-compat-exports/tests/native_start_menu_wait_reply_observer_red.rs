//! A parked Start-thread NtWait owns its timing token until the exact retained
//! Reply is newly acknowledged. A numeric Reply cap alone cannot pair Calls.

const TAIL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_tail.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const WAITER: &str = include_str!("../../../components/ntos-executive/src/object_wait.rs");
const SEND: &str = include_str!("../../../components/ntos-executive/src/object_wait_reply.rs");
const TRACE: &str = include_str!("../../../components/ntos-executive/src/start_menu_latency_trace.rs");

fn braced_body<'a>(source: &'a str, anchor: &str) -> (&'a str, &'a str) {
    let after_anchor = source.split_once(anchor).expect(anchor).1;
    let mut depth = 1;
    for (offset, byte) in after_anchor.bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return (&after_anchor[..offset], &after_anchor[offset + 1..]);
                }
            }
            _ => {}
        }
    }
    panic!("unclosed branch after {anchor}");
}

fn function<'a>(source: &'a str, signature: &str) -> (&'a str, &'a str) {
    let after = source.split_once(signature).expect(signature).1;
    let (arguments, body_start) = after.split_once('{').expect("function body");
    let (body, _) = braced_body(body_start, "");
    (arguments, body)
}

fn has_start_token_option(ty: &syn::Type) -> bool {
    let syn::Type::Path(outer) = ty else { return false };
    let Some(option) = outer.path.segments.last() else { return false };
    if option.ident != "Option" { return false; }
    let syn::PathArguments::AngleBracketed(args) = &option.arguments else { return false };
    let Some(syn::GenericArgument::Type(syn::Type::Path(inner))) = args.args.first() else {
        return false;
    };
    inner.path.segments.last().is_some_and(|segment| segment.ident == "StartCallTimingToken")
}

fn struct_field_has_type(source: &str, name: &str, field_name: &str, type_name: &str) -> bool {
    let parsed = syn::parse_file(source).expect("native source parses");
    parsed.items.iter().find_map(|item| match item {
        syn::Item::Struct(item) if item.ident == name => Some(item),
        _ => None,
    }).and_then(|item| item.fields.iter().find(|field| {
        field.ident.as_ref().is_some_and(|ident| ident == field_name)
    })).is_some_and(|field| match &field.ty {
        syn::Type::Path(path) => path.path.segments.last()
            .is_some_and(|segment| segment.ident == type_name),
        _ => false,
    })
}

#[test]
fn successful_single_object_park_carries_exact_start_token_into_owned_waiter() {
    let parsed = syn::parse_file(WAITER).expect("native waiter source parses");
    let waiter = parsed.items.iter().find_map(|item| match item {
        syn::Item::Struct(item) if item.ident == "ObjectWaiterRecord" => Some(item),
        _ => None,
    }).expect("owned waiter record");
    let token_field = waiter.fields.iter().find(|field| {
        field.ident.as_ref().is_some_and(|name| name == "start_timing_token")
    }).expect("exact Start token must live with the retained waiter, not a Reply-cap side map");
    assert!(has_start_token_option(&token_field.ty),
        "waiter must store the value-only StartCallTimingToken with its exact admission key");

    let (single_args, single_body) = function(MAIN, "unsafe fn wait_park(");
    let (multi_args, multi_body) = function(MAIN, "unsafe fn wait_park_multi(");
    let (new_args, new_body) = function(WAITER, "pub(super) fn new(");
    for (name, args) in [("wait_park", single_args), ("wait_park_multi", multi_args),
                         ("ObjectWaiterRecord::new", new_args)] {
        assert!(args.contains("start_timing_token: Option<")
            && args.contains("StartCallTimingToken>"),
            "{name} must carry the optional exact token by value");
    }
    assert!(single_body.contains("wait_park_multi(")
        && single_body.contains("start_timing_token"),
        "single-object wait must forward its token to the shared park path");
    let publish = multi_body.find("object_waiter_park(ObjectWaiterRecord::new(")
        .expect("publish the owned waiter before changing the root Reply selector");
    let commit = multi_body.find("reply_park.commit()")
        .expect("commit the exact parked Reply");
    assert!(publish < commit && multi_body[publish..commit].contains("start_timing_token"),
        "the token must enter the owned waiter before the Reply is parked");
    assert!(new_body.contains("record.start_timing_token = start_timing_token"),
        "the retained waiter must keep the exact passed token");

    let (wait_arm, _) = braced_body(TAIL, "if sc.park_wait_event >= 0 && reply_main != 0 {");
    let after_call = wait_arm.split_once("} else if wait_park(")
        .expect("single-object park path").1;
    let (call, after_arguments) = after_call.split_once(") {")
        .expect("successful wait-park arm");
    let (parked, _) = braced_body(after_arguments, "");
    assert!(call.contains("sc.start_timing_token"),
        "only the exact admitted Start token may cross the park handoff");
    let classify = parked.find("start_menu_latency_trace::wait_parked(token)")
        .expect("successful park must classify the returned Start handler");
    let recheck = parked.find("wait_recheck_after_park(").expect("immediate wake recheck");
    let receive = parked.find("receive(").expect("next root receive");
    assert!(classify < recheck && recheck < receive,
        "classify only after commit, before recheck can send the parked Reply");

    let (multi_arm, _) = braced_body(TAIL, "if sc.park_wait_set_n > 0 && reply_main != 0 {");
    let after_call = multi_arm.split_once("} else if wait_park_multi(")
        .expect("multi-object park path").1;
    let (call, after_arguments) = after_call.split_once(") {")
        .expect("successful multi-object park arm");
    let (parked, _) = braced_body(after_arguments, "");
    assert!(call.contains("sc.start_timing_token"),
        "multi-object wait must forward the same exact admitted Start token");
    let classify = parked.find("start_menu_latency_trace::wait_parked(token)")
        .expect("successful multi-object park must classify the returned Start handler");
    let recheck = parked.find("wait_recheck_after_park(").expect("immediate multi-wait recheck");
    assert!(classify < recheck,
        "multi-object park must classify before an immediate wake can send its Reply");
}

#[test]
fn parked_wait_reply_observes_new_exact_ack_before_marking_send_delivered() {
    assert!(struct_field_has_type(TRACE, "StartCallTimingToken", "key", "HandoffKey"),
        "the waiter-carried timing token must retain full admission and Reply identity");
    let (_, send) = function(SEND, "unsafe fn send(");
    let (timed, after_timed) = braced_body(send, "if let Some(token) = record.start_timing_token {");
    let (ordinary, _) = braced_body(after_timed, "else {");
    let ready = timed.find("start_menu_latency_trace::parked_reply_ready(token, status)")
        .expect("settle the parked handler before its physical send");
    let observed = timed.find("client_reply_on_observed(")
        .expect("parked Start Reply needs a typed physical-send receipt");
    let paired = timed.find("start_menu_latency_trace::reply_send_result(token, observation)")
        .expect("exact token must pair its typed acknowledgment");
    assert!(ready < observed && observed < paired,
        "settlement and exact acknowledgment must surround the physical send in order");
    assert!(send.contains("None => attempt.status(),"),
        "only a debugger's wait may end with another status than the claimed one");
    assert!(ordinary.contains("reply_parked_syscall(record.reply_cap, status)"),
        "ordinary wait replies keep their existing no-token send path");
    let marked = send.find("record.reply_sent = true").expect("published send receipt");
    let paired_in_send = send.find("start_menu_latency_trace::reply_send_result(token, observation)")
        .unwrap();
    assert!(paired_in_send < marked,
        "timing observation must precede treating a native send as delivered");

    let (_, trace) = function(TRACE, "pub(crate) fn reply_send_result(");
    assert!(trace.contains("ClientReplyTimingObservation::NewlyAcknowledged(key) if key == token.key"),
        "only a newly acknowledged matching admission may confirm the parked Call");
}
