//! Rows of retained requests, while one of them is out being worked on (#1194).

use nt_hosted_runtime::{fill_row, free_row};

#[test]
fn a_request_that_arrives_while_another_is_out_gets_its_own_row() {
    let mut rows = vec![Some("partmgr to disk")];
    // Root works on row 0. That enters disk, which forwards a request of its own.
    let executing = 0;
    let out = rows[executing].take().unwrap();
    let index = free_row(&rows, |index| index == executing).unwrap_or_else(|| {
        rows.push(None);
        rows.len() - 1
    });
    fill_row(&mut rows[index], "disk to storahci");
    fill_row(&mut rows[executing], out);
    assert_eq!(rows, [Some("partmgr to disk"), Some("disk to storahci")]);
}

#[test]
fn a_row_that_nobody_owns_is_used_again() {
    assert_eq!(free_row(&[Some(1), None, None], |index| index == 1), Some(2));
    assert_eq!(free_row(&[Some(1), None], |_| false), Some(1));
    assert_eq!(free_row(&[Some(1)], |_| false), None);
    assert_eq!(free_row::<u8>(&[], |_| false), None);
}

#[test]
#[should_panic(expected = "a retained request may not replace another")]
fn a_taken_row_is_never_overwritten() {
    fill_row(&mut Some(1), 2);
}

/// Every owner that takes a request out of its table also has to skip that row.
#[test]
fn no_owner_takes_the_row_of_a_request_that_is_out() {
    let sources = concat!(env!("CARGO_MANIFEST_DIR"), "/../../components/ntos-executive/src");
    let mut owners = 0;
    for entry in std::fs::read_dir(sources).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|extension| extension != "rs") {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap();
        if !source.contains("static mut EXECUTING: Vec<") {
            continue;
        }
        owners += 1;
        let compact: String = source.split_whitespace().collect();
        for table in ["rows", "(&*core::ptr::addr_of!(WORK))"] {
            assert!(
                !compact.contains(&format!("{table}.iter().position(Option::is_none)")),
                "{} can take the row of a request that is out",
                path.display()
            );
        }
    }
    assert!(owners > 20, "found only {owners} owners");
}
