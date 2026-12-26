//! `PsGetCurrentThreadTeb` gives a driver a TEB it can read (#1141).
//!
//! A driver has its own address space, where the client's TEB address is some other mapping.
//! tcpip reads `Teb->SubProcessTag` for every address File, so the root copies the TEB out.

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");

fn module() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../components/ntos-executive/src/hosted_driver_thread_teb.rs"
    ))
    .expect("the TEB copy has its own module")
}

fn body<'a>(source: &'a str, name: &str) -> &'a str {
    let rest = source.split_once(name).unwrap_or_else(|| panic!("{name}")).1;
    &rest[..rest.find("\n}\n").unwrap()]
}

#[test]
fn a_driver_never_receives_the_client_address() {
    assert!(!LAUNCH.contains("fn s_ps_get_current_thread_teb"));
    let module = module();
    let export = body(&module, "fn ps_get_current_thread_teb(");
    let none = export.find("current_ps_value(5) == 0").expect("a system thread has no TEB");
    let copied = export.find("copy_nonoverlapping(").expect("the driver-side copy");
    assert!(none < copied);
    // One block for each lane, kept for its next call.
    assert!(export.contains("read_volatile(slot)") && export.contains("write_volatile(slot, "));
}

#[test]
fn the_root_reads_the_teb_of_the_authenticated_thread() {
    let module = module();
    let service = body(&module, "fn service(");
    let caller = service.find("hosted_driver_pump_caller_tcb(").unwrap();
    let thread = service.find("provider_registry_caller::resolve(").unwrap();
    let read = service.find("process_memory_inspect_status(").unwrap();
    assert!(caller < thread && thread < read);
}

#[test]
fn the_service_is_bound_and_routed() {
    assert!(LAUNCH.contains("hosted_driver_thread_teb::ps_get_current_thread_teb"));
    assert!(PUMP.contains("hosted_driver_thread_teb::service("));
    let labels = LAUNCH.split_once("let labels = [").unwrap().1;
    let labels = &labels[..labels.find("];").unwrap()];
    for label in ["THREAD_TEB", "AFFINITY", "POWER_INFORMATION"] {
        assert!(labels.contains(&format!("FSD_SERVICE_{label}_LABEL,")), "{label}");
    }
}
