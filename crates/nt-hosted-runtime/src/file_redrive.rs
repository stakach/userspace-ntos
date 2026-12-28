//! How often the pending File rows are visited after one system call.

use core::sync::atomic::{AtomicBool, Ordering};

/// Visit the pending File rows after a system call.
///
/// `progress_pass` runs when I/O moved or somebody set `retry`, and takes that request. It returns
/// how much it did. `pipe_pass` visits the rows again only when there can be something new for them:
/// `pipe_moved` reports that a pipe end changed state, or the first visit after I/O moved a row or
/// set `retry` again because a row needs another one. That request stays for the loop's finalizer.
pub fn redrive_files_after_call<C>(
    context: &mut C,
    io_moved: bool,
    retry: &AtomicBool,
    progress_pass: impl FnOnce(&mut C) -> u64,
    pipe_moved: impl FnOnce(&C) -> bool,
    pipe_pass: impl FnOnce(&mut C),
) {
    let mut row_owed = false;
    // The visit answers every request made before it, also when moved I/O alone causes it.
    let asked = retry.swap(false, Ordering::AcqRel);
    if io_moved || asked {
        let moved = progress_pass(context);
        row_owed |= io_moved && (moved != 0 || retry.load(Ordering::Acquire));
    }
    if pipe_moved(context) || row_owed {
        pipe_pass(context);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Rows {
        first: usize,
        second: usize,
        pipe: bool,
    }

    /// Run one call boundary. The first visit moves `moved` rows, leaves `retry_left` and
    /// `pipe_left` behind.
    fn run(
        io_moved: bool,
        retry_due: bool,
        pipe: bool,
        (moved, retry_left, pipe_left): (u64, bool, bool),
    ) -> (usize, usize, bool) {
        let retry = AtomicBool::new(retry_due);
        let mut rows = Rows { pipe, ..Rows::default() };
        redrive_files_after_call(
            &mut rows,
            io_moved,
            &retry,
            |rows| {
                rows.first += 1;
                rows.pipe |= pipe_left;
                if retry_left {
                    retry.store(true, Ordering::Release);
                }
                moved
            },
            |rows| rows.pipe,
            |rows| rows.second += 1,
        );
        (rows.first, rows.second, retry.load(Ordering::Acquire))
    }

    #[test]
    fn a_visit_that_found_nothing_is_not_repeated() {
        assert_eq!(run(true, false, false, (0, false, false)), (1, 0, false));
    }

    #[test]
    fn a_visit_answers_the_request_that_came_with_the_io() {
        // The I/O Manager pump asks for a visit whenever it moves anything.
        assert_eq!(run(true, true, false, (0, false, false)), (1, 0, false));
    }

    #[test]
    fn a_visit_that_moved_a_row_is_followed_by_another() {
        assert_eq!(run(true, false, false, (1, false, false)), (1, 1, false));
        // Without I/O progress nothing else is owed to this boundary.
        assert_eq!(run(false, true, false, (1, false, false)), (1, 0, false));
    }

    #[test]
    fn a_row_that_asks_for_another_visit_gets_it_and_keeps_its_request() {
        // The second visit does not answer for the row: the loop's own finalizer takes the flag.
        assert_eq!(run(true, false, false, (0, true, false)), (1, 1, true));
    }

    #[test]
    fn a_pipe_that_moved_before_or_during_the_first_visit_is_visited() {
        assert_eq!(run(false, false, true, (0, false, false)), (0, 1, false));
        assert_eq!(run(true, false, false, (0, false, true)), (1, 1, false));
    }

    #[test]
    fn an_idle_boundary_visits_nothing() {
        assert_eq!(run(false, false, false, (0, false, false)), (0, 0, false));
    }
}
