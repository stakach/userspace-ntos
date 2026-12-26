//! The requestor process query must use the exact retained source IRP witness (#426).

use syn::visit::Visit;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");

fn native_function<'a>(source: &'a str, start: &str, next: &str) -> &'a str {
    let first = source.find(start).unwrap_or_else(|| panic!("missing native {start}"));
    let end = source[first..].find(next).unwrap_or_else(|| panic!("missing boundary after {start}"));
    let function = &source[first..first + end];
    syn::parse_str::<syn::ItemFn>(function)
        .unwrap_or_else(|error| panic!("extract complete native {start}: {error}"));
    function
}

#[derive(Default)]
struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            if let Some(name) = path.path.segments.last() {
                self.0.push(name.ident.to_string());
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.0.push(call.method.to_string());
        syn::visit::visit_expr_method_call(self, call);
    }
}

fn calls(function: &str) -> Vec<String> {
    let item = syn::parse_str::<syn::ItemFn>(function).unwrap();
    let mut calls = Calls::default();
    calls.visit_block(&item.block);
    calls.0
}

#[test]
fn requestor_process_lookup_uses_checked_owner_instead_of_raw_ethread() {
    let query = native_function(
        DRIVER,
        "extern \"win64\" fn s_io_get_requestor_process(",
        "\n/// `PVOID IoGetCurrentProcess()`",
    );
    assert!(calls(query).iter().any(|call| call == "query_requestor"));
    for forbidden in ["read_unaligned", "s_io_thread_to_process"] {
        assert!(!calls(query).iter().any(|call| call == forbidden),
            "IoGetRequestorProcess must not trust raw IRP/ETHREAD memory through {forbidden}");
    }
    assert!(!query.contains("KTHREAD_APC_STATE_PROCESS"),
        "an attached APC process needs its own root-validated lifetime witness");

    let file = syn::parse_file(ROOT).expect("parse actual source IRP owner");
    let checked = file.items.into_iter().find_map(|item| match item {
        syn::Item::Fn(function) if function.sig.ident == "query_checked_requestor_process" =>
            Some(function),
        _ => None,
    }).expect("checked requestor query");
    let mut effects = Calls::default();
    effects.visit_block(&checked.block);
    for effect in ["registered", "checked_current", "checked_process_body_for_apc_environment"] {
        assert!(effects.0.iter().any(|call| call == effect),
            "checked query must execute {effect}");
    }
}

/// tcpip.sys asks this for every device control that carries a user structure (#1141).
#[test]
fn a_32_bit_check_follows_the_irp_to_its_own_requestor() {
    let adapter = include_str!(
        "../../../components/ntos-executive/src/hosted_driver_process_bitness.rs"
    );
    let check = adapter.split_once("fn io_is_32bit_process(").expect("export").1;
    let kernel = check.find("WDM_X64_IRP_REQUESTOR_MODE_OFFSET").expect("requestor mode");
    let query = check.find("query_requestor(irp, IrpRequestorQuery::Is32Bit)").expect("query");
    assert!(kernel < query, "a kernel-mode request has no 32-bit caller to ask about");
    assert!(check.contains("if irp == 0"), "only the NULL form asks about the current process");
}
