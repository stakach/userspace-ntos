//! #673: a win32k service's stack arguments belong to its request, not to the shared page.
//! KVM 47833852238: explorer's nested NtGdiGetTextExtentExW (0x11d9) was published with its
//! four tail arguments staged, parked after the provider entered it, and then failed with
//! STATUS_INVALID_PARAMETER. That status is the staged-arity refusal. The provider read
//! the tail source from the one shared request page after its pre-handler work (the GDI
//! batch flush), while other dispatches may reuse that page and a resume snapshot keeps
//! the non-identity words exactly as it found them.

const PROVIDER: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let (_, tail) = source.split_once(start).expect(start);
    tail.split_once(end).expect(end).0
}

const TAIL_WORDS: [&str; 3] = ["SH_REQ_CALLER_SP", "SH_REQ_NARGS", "SH_REQ_A4"];

#[test]
fn the_provider_captures_the_argument_tail_with_the_register_arguments() {
    let dispatch = between(PROVIDER, "unsafe fn win32k_dispatch(", "\n}\n");
    let capture = dispatch.find("capture_request_argument_tail()")
        .expect("win32k_dispatch captures the tail once");
    let register = dispatch.find("SH_REQ_A3) as *const u64)")
        .expect("win32k_dispatch reads the register arguments");
    let flush = dispatch.find("dispatch_gdi_batch_flush_callout(")
        .expect("the GDI batch flush precedes the handler");
    assert!(capture < flush && register < flush,
        "every request argument is captured before pre-handler work can suspend");
}

#[test]
fn no_service_path_rereads_the_tail_from_the_shared_page() {
    let dispatch = between(PROVIDER, "unsafe fn dispatch_ssn(", "let ret = call(handler");
    for word in TAIL_WORDS {
        assert!(!dispatch.contains(word), "dispatch_ssn reads {word} from the page");
    }
    assert!(!PROVIDER.contains("fn current_request_argument("),
        "job policy reads its tail arguments from the captured request");
    let reads = TAIL_WORDS.iter()
        .map(|word| PROVIDER.matches(&format!("(sh + {word}").as_str()).count()
            + PROVIDER.matches(&format!("(WIN32K_SHARED_VADDR + {word}").as_str()).count())
        .sum::<usize>();
    assert_eq!(reads, 3, "only the entry capture reads the tail words");
}
