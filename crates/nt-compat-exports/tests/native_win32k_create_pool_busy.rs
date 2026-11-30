//! A component may hold the shared provider-pool lock when its CreateFile Call reaches root.
//! Root must park the physical Call before a one-attempt, generation-bound packet capture;
//! Busy is a pre-effect refusal, not a rejected NT create or authority to reuse the packet.

use syn::{visit::{self, Visit}, Expr, Item};

const COMPONENT: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem/file_open.rs");
const INGRESS: &str = include_str!("../../../components/ntos-executive/src/hosted_io_create_file_ingress.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const WORK: &str = include_str!("../../../components/ntos-executive/src/hosted_io_create_file_work.rs");

fn function(source: &str, name: &str) -> syn::ItemFn {
    syn::parse_file(source).expect("native source parses").items.into_iter()
        .find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing native function {name}"))
}

#[derive(Default)]
struct RawCalls(Vec<syn::ExprCall>);

impl<'ast> Visit<'ast> for RawCalls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if matches!(call.func.as_ref(), Expr::Path(path)
            if path.path.segments.last().is_some_and(|part| part.ident == "call_on4_raw")) {
            self.0.push(call.clone());
        }
        visit::visit_expr_call(self, call);
    }
}

fn zero_word(expr: &Expr) -> bool {
    matches!(expr, Expr::Lit(literal)
        if matches!(&literal.lit, syn::Lit::Int(value)
            if matches!(value.base10_parse::<u64>(), Ok(0))))
}

#[test]
fn win32k_create_call_carries_the_pinned_packet_generation() {
    let mut calls = RawCalls::default();
    calls.visit_item_fn(&function(COMPONENT, "dispatch"));
    let call = calls.0.first().expect("CreateFile provider Call");
    let spare = [call.args.iter().nth(3).expect("third IPC word"),
        call.args.iter().nth(4).expect("fourth IPC word")];
    assert!(spare.iter().any(|word| !zero_word(word)),
        "an address alone cannot authorize a retained pool capture after allocation reuse");
    assert!(COMPONENT.contains("pin_component_provider_pool_packet_exact(packet, length, generation)")
        && COMPONENT.contains("release_component_provider_pool_packet_exact(pin)"),
        "the provider must pin the exact allocation until its retained Call returns");

    let service = SERVICE.split("pub(crate) unsafe fn service_win32k_file_create_request(")
        .nth(1).expect("authenticated CreateFile service")
        .split("\npub(crate) unsafe fn service_win32k_file_query_request(")
        .next().unwrap();
    assert!(!service.contains("if spare != [0; 2]"),
        "the service must accept and validate the source allocation generation");
}

#[test]
fn win32k_create_capture_uses_one_typed_try_lock() {
    let capture = WORK.split("impl PendingWin32kCapture {")
        .nth(1).expect("retained win32k CREATE capture")
        .split("\nfn trace_nested_pnp_create_stage").next().unwrap();
    assert!(capture.contains("try_capture_root_provider_pool_packet_by_generation")
        && capture.contains("RootPoolError::BusyNoEffect")
        && !INGRESS.contains("copy_provider_pool_allocation"),
        "a held component pool lock must return typed BusyNoEffect without a root spin");
}

#[test]
fn busy_create_keeps_the_original_call_and_reply_before_create_work() {
    let service = ROOT.split("pub(crate) fn service_win32k_io_create_file(")
        .nth(1).expect("win32k CreateFile root service")
        .split("\npub(crate) unsafe fn redrive_hosted_driver_io_create_file(")
        .next().unwrap();
    assert!(service.contains("submit_win32k") && !service.contains("capture_win32k"),
        "Busy must park the exact provider Call/Reply, not become IoCreateFileReply::Rejected");
    let owner = WORK.split("struct PendingWin32kCapture {")
        .nth(1).expect("retained CREATE pool-capture owner")
        .split("\n}").next().unwrap();
    for identity in ["route", "dispatch", "reply", "generation", "packet"] {
        assert!(owner.contains(identity), "retained CreateFile must own exact {identity}");
    }
    let publish = WORK.split("pub(super) unsafe fn submit_win32k(")
        .nth(1).expect("win32k CREATE submit")
        .split("\nenum CaptureStep").next().unwrap();
    assert!(publish.find("= Some(pending)").unwrap() < publish.find("park_retained_service").unwrap(),
        "the exact Call owner must be published before the park effect");
    assert!(WORK.contains("Some(self.token)") && WORK.contains("retained_token.is_none()"),
        "captured CREATE must reuse the original service token without parking again");
    let branch = PUMP.split("W32_FILE_CREATE_LABEL").nth(1)
        .expect("CreateFile pump branch").split("W32_SECTION_CLOSE_LABEL").next().unwrap();
    assert!(branch.contains("service_wait_yields"),
        "a deferred CreateFile must leave the provider's original Reply parked");
}
