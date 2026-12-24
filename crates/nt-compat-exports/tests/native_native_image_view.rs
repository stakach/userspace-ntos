use syn::visit::Visit;

#[derive(Default)]
struct Calls(Vec<String>);
impl<'a> Visit<'a> for Calls {
    fn visit_expr_method_call(&mut self, call: &'a syn::ExprMethodCall) {
        self.0.push(call.method.to_string());
        syn::visit::visit_expr_method_call(self, call);
    }
}

#[test]
fn canonical_image_view_routes_before_generic_data_section_lookup() {
    let source = syn::parse_file(include_str!(
        "../../../components/ntos-executive/src/exec_section_views.rs"
    ))
    .unwrap();
    let service = source.items.iter().find_map(|item| match item {
        syn::Item::Impl(item) => item.items.iter().find_map(|item| match item {
            syn::ImplItem::Fn(method) if method.sig.ident == "nt_map_view_of_section" => Some(method),
            _ => None,
        }),
        _ => None,
    });
    let mut calls = Calls::default();
    calls.visit_block(&service.expect("live NtMapViewOfSection service").block);
    let canonical = calls
        .0
        .iter()
        .position(|call| call == "map_native_image_section_view")
        .expect("canonical SEC_IMAGE handles need their own retained view route");
    let generic = calls
        .0
        .iter()
        .position(|call| call == "section")
        .expect("existing generic data-section route remains available");
    assert!(canonical < generic,
        "tagged canonical image IDs must not be interpreted as generic section indices");
}
