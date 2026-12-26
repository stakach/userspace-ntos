//! Rows of retained requests.
//!
//! Root takes a request out of its row while it works on it, and puts it back into the same row.
//! That work can enter a driver, which may hand root another request at once. The empty row is
//! not free then: the first request returns to it.

/// A row that a new request may use. `out` says whether a row's request is only taken out.
pub fn free_row<W>(rows: &[Option<W>], mut out: impl FnMut(usize) -> bool) -> Option<usize> {
    (0..rows.len()).find(|&index| rows[index].is_none() && !out(index))
}

/// Put a request into its row.
#[track_caller]
pub fn fill_row<W>(row: &mut Option<W>, work: W) {
    assert!(row.is_none(), "a retained request may not replace another");
    *row = Some(work);
}
