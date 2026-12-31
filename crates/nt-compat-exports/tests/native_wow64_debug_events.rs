//! What a debugger gets from a 32-bit process: the codes of 32-bit breakpoints, and the mark in both
//! PEBs that makes each loader stop once before the program starts (#1480).

use syn::visit::Visit;

#[derive(Default)]
struct Names(Vec<String>);

impl<'ast> Visit<'ast> for Names {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        self.0.push(ident.to_string());
    }
}

impl Names {
    fn position(&self, name: &str) -> usize {
        self.0.iter().position(|found| found == name).unwrap_or_else(|| panic!("no {name}"))
    }
}

/// The names in the body of the only function or method `name`, in source order.
fn names(source: &str, name: &str) -> Names {
    struct Find<'a>(&'a str, Vec<Names>);
    impl<'ast> Visit<'ast> for Find<'_> {
        fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
            if function.sig.ident == self.0 {
                self.1.push(Names::default());
                self.1.last_mut().unwrap().visit_block(&function.block);
            }
        }
        fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
            if function.sig.ident == self.0 {
                self.1.push(Names::default());
                self.1.last_mut().unwrap().visit_block(&function.block);
            }
        }
    }
    let mut found = Find(name, Vec::new());
    found.visit_file(&syn::parse_file(source).unwrap());
    assert_eq!(found.1.len(), 1, "one {name}");
    found.1.pop().unwrap()
}

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");

#[test]
fn an_exception_of_32_bit_code_is_reported_as_one() {
    let forward = names(HANDLER, "dbgk_forward_exception");
    let debugged = forward.position("is_process_being_debugged");
    let code32 = forward.position("thread_runs_32_bit_code");
    assert!(debugged < code32, "a process without a debugger is not asked");
    assert!(code32 < forward.position("raised_by_32_bit_code"));
    assert!(forward.position("raised_by_32_bit_code") < forward.position("report_exception"));
    names(HANDLER, "thread_runs_32_bit_code").position("CODE32_FLAG");
}

#[test]
fn both_pebs_say_that_the_process_is_debugged() {
    let mark = names(HANDLER, "dbgk_mark_process_peb");
    mark.position("PEB_BEING_DEBUGGED_OFFSET");
    mark.position("peb32");
    mark.position("PEB32_BEING_DEBUGGED_OFFSET");
}

#[test]
fn each_loader_stops_for_the_debugger_before_the_program_starts() {
    let native = names(include_str!("../../nt-ntdll-dll/src/on_target.rs"), "ldrp_drive");
    let stop = native.position("stop_for_debugger");
    assert!(native.position("initialize_process_static_tls") < stop);
    assert!(stop < native.position("run_process_attach"));
    assert!(native.position("is_wow64") < stop, "a WOW64 process stops after wow64.dll is ready");
    let wow64 = names(include_str!("../../nt-ntdll-dll/src/wow64_process.rs"), "initialize");
    assert!(wow64.position("ENTER_GUEST") < wow64.position("stop_for_debugger"));
}
