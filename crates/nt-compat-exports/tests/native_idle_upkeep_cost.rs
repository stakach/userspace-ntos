//! Work the service loop repeats on every pass or message must not scan everything to learn that
//! nothing changed (#620).

const BACKING: &str = include_str!("../../../components/ntos-executive/src/ps_object_backing.rs");
const LOOP: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const STATE: &str = include_str!("../../../components/ntos-executive/src/executor/loop_state.rs");
const ADMISSION: &str = include_str!("../../../components/ntos-executive/src/executor/admission.rs");
const FLOW: &str = include_str!("../../../components/ntos-executive/src/executor/flow.rs");

fn body<'a>(source: &'a str, start: &str) -> &'a str {
    let from = source.find(start).unwrap_or_else(|| panic!("missing `{start}`"));
    let length = source[from..].find("\n}\n").unwrap();
    &source[from..from + length]
}

#[test]
fn the_backing_census_is_counted_only_after_a_change() {
    let print = body(BACKING, "pub(super) fn print_census_changes(");
    let due = print.find("CENSUS_DUE").expect("the census does not ask whether it is due");
    assert!(due < print.find("arena.rows").unwrap());
    // Every other mutable use of the table must take the borrow that marks the census due.
    let mut rest = BACKING.replace(print, "");
    // A grant finds the body mapped nearly every time, and every win32k call makes two of them.
    // The mapping itself marks the census due.
    for grant in ["unsafe fn grant_published_body(", "unsafe fn grant_referenced_body("] {
        let grant = body(BACKING, grant);
        assert!(grant.contains("Borrow::acquire()"), "a grant marks the census without a change");
        rest = rest.replace(grant, "");
    }
    let map = BACKING.find("fn prepare_alias(").unwrap();
    let map = &BACKING[map..map + BACKING[map..].find("\n    }\n").unwrap()];
    assert!(map.contains("CENSUS_DUE.store(true"));
    let changes = rest.matches("addr_of_mut!(ARENA)").count();
    assert!(changes > 8);
    assert_eq!(rest.matches("Borrow::for_change()").count(), changes);
}

#[test]
fn the_process_retirement_census_is_counted_only_after_a_change() {
    let source = include_str!("../../../components/ntos-executive/src/ps_object_retirement.rs");
    let print = &source[source.find("fn print_census_changes(").unwrap()..];
    // The rows are reached for a change only through the accessor that makes the census due.
    assert!(print.find("take_census_due()").unwrap() < print.find("self.rows.iter()").unwrap());
    assert!(!source.contains("DerefMut"));
}

#[test]
fn a_message_does_not_take_a_census_of_every_thread() {
    assert!(!STATE.contains("wait_parked"), "a stored mask has to be refreshed by every message");
    for census in ["wait_parked_owner_mask", "live_top_badges", "hosted_process_wait_snapshot"] {
        assert!(!ADMISSION.contains(census), "admission takes `{census}`");
        assert!(!FLOW.contains(census), "a park takes `{census}` besides the quiesce question");
    }
}

#[test]
fn a_park_trace_takes_its_census_only_when_it_prints() {
    for trace in ["fn trace_wait_owner_mask_after_mark(", "fn trace_indefinite_wait_park("] {
        let trace = body(LOOP, trace);
        let budget = trace.find("return;").unwrap();
        for census in ["wait_parked_owner_mask(", "live_top_badges("] {
            assert!(budget < trace.find(census).unwrap(), "`{census}` runs before the budget check");
        }
    }
}
