use syn::visit::Visit;

#[derive(Default)]
struct Calls(Vec<String>);
impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_method_call(&mut self, value: &'ast syn::ExprMethodCall) {
        self.0.push(value.method.to_string());
        syn::visit::visit_expr_method_call(self, value);
    }
    fn visit_expr_call(&mut self, value: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*value.func {
            self.0.push(path.path.segments.last().unwrap().ident.to_string());
        }
        syn::visit::visit_expr_call(self, value);
    }
}

fn method<'a>(file: &'a syn::File, name: &str) -> &'a syn::ImplItemFn {
    file.items.iter().filter_map(|item| match item {
        syn::Item::Impl(value) => Some(&value.items), _ => None,
    }).flatten().find_map(|item| match item {
        syn::ImplItem::Fn(value) if value.sig.ident == name => Some(value), _ => None,
    }).unwrap_or_else(|| panic!("missing canonical image process bridge {name}"))
}

#[test]
fn process_creation_requires_a_canonical_retained_section() {
    let file = syn::parse_file(include_str!("../../../../components/ntos-executive/src/exec_handler.rs")).unwrap();
    let mut calls = Calls::default();
    calls.visit_block(&method(&file, "nt_create_process_service").block);
    assert!(calls.0.iter().any(|name| name == "reserve_native_image_process"),
        "native Section handles must select the exact retained image source");
    for forbidden in ["index_for_section", "reserve_spawn_owned_registered"] {
        assert!(!calls.0.iter().any(|name| name == forbidden),
            "numeric ImageTable state cannot authorize a process via {forbidden}");
    }
}

#[test]
fn executable_section_creation_never_mints_a_pseudo_section() {
    let source = include_str!("../../../../components/ntos-executive/src/exec_section_create_service.rs");
    assert!(source.contains("submit_local_image_section("),
        "a mounted executable File must use the retained native Section path");
    assert!(!source.contains("exe_images).create_section("),
        "an observed image File must not create a numeric pseudo Section");
}

#[test]
fn image_process_bridge_retains_exact_source_without_path_reopen_or_leaf_cache() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src/exec_image_process_create.rs");
    let file = syn::parse_file(&std::fs::read_to_string(path).expect("focused native image process bridge module")).unwrap();
    let mut admission = Calls::default();
    admission.visit_block(&method(&file, "reserve_native_image_process").block);
    for required in ["lookup_native_section_handle", "source", "reference_view",
        "reserve_native_image_process_with_bytes"] {
        assert!(admission.0.iter().any(|name| name == required), "retain {required} boundary");
    }
    let mut publication = Calls::default();
    publication.visit_block(&method(&file, "reserve_native_image_process_with_bytes").block);
    for required in ["source_for_view", "register_exact_loaded", "reserve_spawn_from_native_section"] {
        assert!(publication.0.iter().any(|name| name == required), "retain {required} boundary");
    }
    let routed = syn::parse_file(include_str!("../../../../components/ntos-executive/src/process_image_snapshot_work.rs")).unwrap();
    let mut read = Calls::default();
    let advance_read = routed.items.iter().find_map(|item| match item {
        syn::Item::Fn(value) if value.sig.ident == "advance_read" => Some(value),
        _ => None,
    }).expect("retained routed process image reader");
    read.visit_block(&advance_read.block);
    for required in ["completed_irp_exact", "acknowledge_completed_irp_strict", "acknowledge"] {
        assert!(read.0.iter().any(|name| name == required), "retain {required} before publication");
    }
    for forbidden in ["mint_handle", "admit_dynamic_hosted_exe", "load_file_to_pool",
        "load_hosted_executable_from_volume_path", "pe_and_pool_by_leaf", "get_latest_by_leaf"] {
        assert!(!admission.0.iter().chain(&publication.0).any(|name| name == forbidden),
            "no filename-derived source authority via {forbidden}");
    }
}

#[test]
fn exact_loaded_image_registration_does_not_select_an_old_same_leaf_snapshot() {
    let file = syn::parse_file(include_str!("../../../../components/ntos-executive/src/hosted_loaded_images.rs")).unwrap();
    let mut calls = Calls::default();
    calls.visit_block(&method(&file, "register_exact_loaded").block);
    assert!(!calls.0.iter().any(|name| matches!(name.as_str(), "position" | "pe_and_pool_by_leaf" | "register_if_loaded")),
        "a new exact image snapshot must not reuse an earlier cache row by leaf");
}

#[test]
fn generic_image_bridge_checks_preferred_layout_before_publication() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src/exec_image_process_create.rs");
    let file = syn::parse_file(&std::fs::read_to_string(path).unwrap()).unwrap();
    let body = &method(&file, "reserve_native_image_process_with_bytes").block;
    let mut calls = Calls::default();
    calls.visit_block(body);
    let checked = calls.0.iter().position(|name| name == "checked")
        .expect("canonical images require a checked preferred ProcessImageLayout");
    let admitted = calls.0.iter().position(|name| name == "validate_hosted_main_image_layout")
        .expect("constructor-owned mapping conflicts must be rejected before publication");
    assert!(checked < admitted);
    for publication in ["admit_dynamic_executable_observed", "register_exact_loaded",
        "reserve_spawn_from_native_section"] {
        let index = calls.0.iter().position(|name| name == publication).unwrap();
        assert!(admitted < index, "reject invalid preferred placement before {publication}");
    }
    for unchecked in ["relocate_file_snapshot", "apply_relocations_to_buf", "read_unaligned", "write_unaligned", "write_volatile"] {
        assert!(!calls.0.iter().any(|name| name == unchecked), "no unchecked transform via {unchecked}");
    }
    #[derive(Default)]
    struct CheckedResult { try_depth: usize, layout: bool, admission: bool }
    impl<'ast> Visit<'ast> for CheckedResult {
        fn visit_expr_try(&mut self, value: &'ast syn::ExprTry) {
            self.try_depth += 1;
            syn::visit::visit_expr_try(self, value);
            self.try_depth -= 1;
        }
        fn visit_expr_call(&mut self, value: &'ast syn::ExprCall) {
            if let syn::Expr::Path(path) = &*value.func {
                let segments: Vec<_> = path.path.segments.iter()
                    .map(|segment| segment.ident.to_string()).collect();
                if segments.ends_with(&["ProcessImageLayout".to_owned(), "checked".to_owned()]) {
                    assert_eq!(value.args.len(), 3);
                    for (argument, member) in [(0, "image_base"), (2, "entry_point_rva")] {
                        assert!(matches!(&value.args[argument], syn::Expr::Field(field)
                            if matches!(&field.member, syn::Member::Named(name) if name == member)),
                            "layout must preserve canonical header {member}");
                    }
                    self.layout = self.try_depth != 0;
                } else if segments.last().is_some_and(|name| name == "validate_hosted_main_image_layout") {
                    self.admission = self.try_depth != 0;
                }
            }
            syn::visit::visit_expr_call(self, value);
        }
    }
    let mut checked_result = CheckedResult::default();
    checked_result.visit_block(body);
    assert!(checked_result.layout && checked_result.admission,
        "checked layout and conflict errors must propagate before publication");
}
