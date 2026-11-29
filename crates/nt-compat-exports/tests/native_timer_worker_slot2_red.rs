//! #382: a parked timer executor needs a second production worker with its own
//! physical slot and supervisor while the processor worker remains available.

use std::process::Command;

const WORKER: &str = include_str!(
    "../../../components/ntos-executive/src/executor/native_worker.rs"
);
const PROCESSOR_ROUTE: &str = include_str!(
    "../../../components/ntos-executive/src/executor/native_processor_route.rs"
);

fn native_method<'a>(file: &'a syn::File, name: &str) -> &'a syn::ImplItemFn {
    file.items.iter().filter_map(|item| match item {
        syn::Item::Impl(implementation) => Some(implementation),
        _ => None,
    }).filter(|implementation| match implementation.self_ty.as_ref() {
        syn::Type::Path(path) => path.path.is_ident("NativeWorkerProbe"),
        _ => false,
    }).flat_map(|implementation| implementation.items.iter()).find_map(|item| match item {
        syn::ImplItem::Fn(method) if method.sig.ident == name => Some(method),
        _ => None,
    }).expect("native worker method")
}

fn native_struct<'a>(file: &'a syn::File, name: &str) -> &'a syn::ItemStruct {
    file.items.iter().find_map(|item| match item {
        syn::Item::Struct(item) if item.ident == name => Some(item),
        _ => None,
    }).expect("native worker owner struct")
}

fn type_is(ty: &syn::Type, name: &str) -> bool {
    matches!(ty, syn::Type::Path(path) if path.path.segments.last().is_some_and(|part| part.ident == name))
}

#[derive(Default)]
struct ConstructionCalls {
    executor_capacity: Vec<u64>,
    private_reply_capacity: Vec<u64>,
    role_slots: Vec<String>,
}

#[derive(Default)]
struct ProcessorOwnerUses(usize);

impl<'ast> syn::visit::Visit<'ast> for ProcessorOwnerUses {
    fn visit_expr_field(&mut self, field: &'ast syn::ExprField) {
        if matches!(field.base.as_ref(), syn::Expr::Path(path) if path.path.is_ident("self"))
            && matches!(&field.member, syn::Member::Named(name) if name == "production")
        {
            self.0 += 1;
        }
        syn::visit::visit_expr_field(self, field);
    }
}

#[derive(Default)]
struct SupervisorSelection(bool);

impl<'ast> syn::visit::Visit<'ast> for SupervisorSelection {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if matches!(call.func.as_ref(), syn::Expr::Path(path)
            if path.path.segments.last().is_some_and(|part| part.ident == "try_new_boxed_for_worker"))
            && matches!(call.args.first(), Some(syn::Expr::MethodCall(selector))
                if selector.method == "supervisor_slot"
                    && matches!(selector.receiver.as_ref(), syn::Expr::Path(role)
                        if role.path.is_ident("role")))
        {
            self.0 = true;
        }
        syn::visit::visit_expr_call(self, call);
    }
}

impl<'ast> syn::visit::Visit<'ast> for ConstructionCalls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(callee) = call.func.as_ref() {
            let parts: Vec<_> = callee.path.segments.iter()
                .map(|segment| segment.ident.to_string()).collect();
            let literal = call.args.first().and_then(|arg| match arg {
                syn::Expr::Lit(expr) => match &expr.lit {
                    syn::Lit::Int(value) => value.base10_parse::<u64>().ok(),
                    _ => None,
                },
                _ => None,
            });
            match (parts.as_slice(), literal) {
                ([.., owner, method], Some(capacity))
                    if owner == "ExecutorTable" && method == "try_new" =>
                    self.executor_capacity.push(capacity),
                ([.., owner, method], Some(capacity))
                    if owner == "RootReplySlotTable" && method == "new" =>
                    self.private_reply_capacity.push(capacity),
                _ => {}
            }
        }
        syn::visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        if call.method == "worker_slot" {
            if let syn::Expr::Path(role) = call.receiver.as_ref() {
                if let Some(name) = role.path.segments.last() {
                    self.role_slots.push(name.ident.to_string());
                }
            }
        }
        syn::visit::visit_expr_method_call(self, call);
    }
}

#[test]
fn native_owner_has_a_third_worker_and_private_reply_without_reusing_processor_slot() {
    use syn::visit::Visit;
    let file = syn::parse_file(WORKER).expect("native worker source parses");
    let owner = native_struct(&file, "NativeWorkerProbe");
    let physical_workers = owner.fields.iter()
        .filter(|field| type_is(&field.ty, "NativePassiveWorker"))
        .count();
    assert_eq!(physical_workers, 3,
        "a timer-parked production worker must not occupy the processor worker's owner");
    assert!(owner.fields.iter().any(|field| field.ident.as_ref().is_some_and(|name| name == "production")),
        "the existing processor worker remains a distinct owner");
    assert!(owner.fields.iter().any(|field| field.ident.as_ref().is_some_and(|name| name == "timer_supervisor")),
        "the slot-2 timer worker needs its own retained fault supervisor");

    let mut calls = ConstructionCalls::default();
    calls.visit_block(&native_method(&file, "try_new_boxed").block);
    assert_eq!(calls.executor_capacity, [3], "three physical executors need three table entries");
    assert_eq!(calls.private_reply_capacity, [3],
        "a timer worker needs a private Reply independent of the processor worker");
    assert!(calls.role_slots.contains(&"Processor".to_string())
        && calls.role_slots.contains(&"Timer".to_string()),
        "constructor must allocate distinct processor and timer address slots");

    let entry = native_struct(&file, "WorkerEntryArgs");
    assert!(entry.fields.iter().any(|field| field.ident.as_ref().is_some_and(|name| name == "role")
        && type_is(&field.ty, "NativeWorkerRole")),
        "worker entry must carry an explicit physical role, not a production boolean");
    let start = native_method(&file, "start_one");
    assert!(start.sig.inputs.iter().skip(1).any(|arg| match arg {
        syn::FnArg::Typed(argument) => type_is(&argument.ty, "NativeWorkerRole"),
        _ => false,
    }), "worker start must select the exact physical role");
    let mut supervisor = SupervisorSelection::default();
    supervisor.visit_block(&start.block);
    assert!(supervisor.0,
        "native fault installation must select the supervisor for the same physical role");

    let mut processor_uses = ProcessorOwnerUses::default();
    processor_uses.visit_file(&syn::parse_file(PROCESSOR_ROUTE).expect("processor route parses"));
    assert!(processor_uses.0 > 0,
        "processor ingress and terminal must keep using the separately owned slot-1 worker");
}

/// Compile and execute the actual native role selector once it exists. Its indices
/// choose both the worker's address plan and the separately scheduled fault owner.
fn braced_item(source: &str, declaration: &str) -> String {
    let start = source.find(declaration).expect("native physical worker role contract");
    let open = start + source[start..].find('{').expect("role body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return source[start..=open + offset].to_string(); }
            }
            _ => {}
        }
    }
    panic!("unterminated native role contract");
}

#[test]
fn actual_native_role_selector_keeps_processor_and_timer_physical_owners_distinct() {
    let role = braced_item(WORKER, "enum NativeWorkerRole");
    let implementation = braced_item(WORKER, "impl NativeWorkerRole");
    let fixture = format!(r#"
        {role}
        {implementation}
        #[test]
        fn role_slots() {{
            assert_eq!(NativeWorkerRole::Diagnostic.worker_slot(), 0);
            assert_eq!(NativeWorkerRole::Processor.worker_slot(), 1);
            assert_eq!(NativeWorkerRole::Timer.worker_slot(), 2);
            assert_eq!(NativeWorkerRole::Diagnostic.supervisor_slot(), 0);
            assert_eq!(NativeWorkerRole::Processor.supervisor_slot(), 1);
            assert_eq!(NativeWorkerRole::Timer.supervisor_slot(), 2);
        }}
    "#);
    let directory = std::env::temp_dir().join(format!(
        "nt-native-timer-worker-slot2-{}", std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("role.rs");
    let binary = directory.join("role-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native role fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(result.status.success(), "native role fixture:\n{}{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

#[test]
fn slot_two_worker_and_supervisor_have_disjoint_guarded_memory() {
    use nt_executive_layout::root;
    let workers = (0..3).map(|index| root::executor_worker_slot(index).unwrap());
    let supervisors = (0..3).map(|index| root::executor_fault_supervisor_slot(index).unwrap());
    let regions: Vec<_> = workers.chain(supervisors)
        .flat_map(|slot| [slot.guard, slot.stack, slot.ipc]).collect();
    for (index, left) in regions.iter().enumerate() {
        for right in &regions[index + 1..] {
            assert!(left.end() <= right.base || right.end() <= left.base,
                "separate worker and supervisor slots must not alias");
        }
    }
}
