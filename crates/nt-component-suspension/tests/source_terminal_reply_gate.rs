use nt_component_suspension::gate_terminal_reply;
use std::cell::Cell;
use std::rc::Rc;

struct EnteredLoad {
    dispatch: u64,
    drops: Rc<Cell<usize>>,
}

impl Drop for EnteredLoad {
    fn drop(&mut self) {
        self.drops.set(self.drops.get() + 1);
    }
}

#[test]
fn entered_load_stays_owned_until_source_and_publication_are_both_proven() {
    for (source_current, publication_exact) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let drops = Rc::new(Cell::new(0));
        let owner = EnteredLoad { dispatch: 0x771, drops: drops.clone() };
        let decision = gate_terminal_reply(owner, source_current, publication_exact);
        assert_eq!(drops.get(), 0, "gate dropped an entered native owner");
        match decision {
            Ok(owner) => {
                assert!(source_current && publication_exact);
                assert_eq!(owner.dispatch, 0x771);
            }
            Err(owner) => {
                assert!(!source_current || !publication_exact);
                assert_eq!(owner.dispatch, 0x771);
                assert_eq!(drops.get(), 0, "refusal lost the semantic owner");
            }
        }
        assert_eq!(drops.get(), 1, "test must account for the one explicit owner drop");
    }
}
