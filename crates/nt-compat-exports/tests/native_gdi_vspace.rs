//! Native caller authority must survive the system-image service boundary.

use syn::{visit::Visit, Expr, Item, ItemFn};

fn function(source: &str, name: &str) -> ItemFn {
    syn::parse_file(source)
        .expect("native source must parse")
        .items
        .into_iter()
        .find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing native function {name}"))
}

#[derive(Default)]
struct Calls(Vec<(String, Vec<Expr>)>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = &*call.func {
            if let Some(segment) = path.path.segments.last() {
                self.0.push((segment.ident.to_string(), call.args.iter().cloned().collect()));
            }
        }
        syn::visit::visit_expr_call(self, call);
    }
}

fn calls(function: &ItemFn) -> Calls {
    let mut calls = Calls::default();
    calls.visit_block(&function.block);
    calls
}

fn is_name(expression: &Expr, name: &str) -> bool {
    matches!(expression, Expr::Path(path) if path.path.is_ident(name))
}

fn passes_source(function: &ItemFn, callee: &str) {
    assert!(calls(function).0.iter().any(|(name, arguments)| {
        name == callee && arguments.iter().any(|argument| is_name(argument, "source"))
    }), "{} must pass authenticated PhysicalSource to {callee}", function.sig.ident);
}

#[test]
fn native_gdi_loader_uses_authenticated_physical_source() {
    let ingress_source = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let work_source = include_str!("../../../components/ntos-executive/src/gdi_routed_image_work.rs");
    let glue_source = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
    let loader_source = include_str!("../../../components/ntos-executive/src/win32k_image_loader.rs");
    let ingress = function(ingress_source, "service_win32k_gdi_image_request");
    assert!(calls(&ingress).0.iter().any(|(name, arguments)| {
        name == "physical_source" && arguments.len() == 1 && is_name(&arguments[0], "route")
    }), "GDI ingress must derive caller VSpace from its authenticated route");
    passes_source(&ingress, "submit_routed_gdi_image");
    let work = syn::parse_file(work_source).expect("routed GDI work parses");
    assert!(work.items.iter().any(|item| matches!(item,
        Item::Struct(owner) if owner.ident == "Work"
            && owner.fields.iter().any(|field| field.ident.as_ref().is_some_and(|name| name == "source")
                && matches!(&field.ty, syn::Type::Path(path)
                    if path.path.segments.last().is_some_and(|part| part.ident == "PhysicalSource"))))),
        "retained GDI work must own the authenticated physical source");
    let advance = work.items.iter().find_map(|item| match item {
        Item::Impl(implementation) if matches!(implementation.self_ty.as_ref(), syn::Type::Path(path)
            if path.path.is_ident("Work")) => implementation.items.iter().find_map(|member| match member {
                syn::ImplItem::Fn(method) if method.sig.ident == "advance" => Some(method),
                _ => None,
            }),
        _ => None,
    }).expect("retained GDI work advance");
    let mut work_calls = Calls::default();
    work_calls.visit_block(&advance.block);
    let source_pml4 = |expression: &Expr| matches!(expression,
        Expr::Field(pml4) if matches!(&pml4.member, syn::Member::Named(name) if name == "pml4")
            && matches!(pml4.base.as_ref(), Expr::Field(source)
                if matches!(&source.member, syn::Member::Named(name) if name == "source")
                    && is_name(&source.base, "self")));
    for loader in ["load_boot_and_publish", "load_catalog_and_publish"] {
        assert!(work_calls.0.iter().any(|(name, arguments)|
            name == loader && arguments.iter().any(source_pml4)),
            "{loader} must map into the retained physical caller VSpace");
    }
    for source in [glue_source, loader_source] {
        assert!(!source.contains("WIN32K_GDI_LOADER_PML4"), "ambient loader VSpace is not caller authority");
        assert!(!source.contains("fn register_win32k_gdi_loader"), "ambient loader registration must be removed");
    }
}
