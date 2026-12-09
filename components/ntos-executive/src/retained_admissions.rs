//! Retained ownership for a wait admission whose outcome is not `Accepted` (#336).
//!
//! A completed user callback can leave its dispatch suspended in a provider, LPC, receive or
//! service wait. Admitting that wait has three outcomes. A refusal with no effect consumed
//! nothing: the item and its bound Reply are kept and admission is retried later. An
//! indeterminate outcome (for example a stale LPC reservation cancel) proves nothing about the
//! effect: the item and its Reply are quarantined. They are never answered, replayed or reused.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RetainedWaitAdmission {
    Accepted,
    RefusedNoEffect,
    Indeterminate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Disposition {
    Admitted,
    RetryLater,
    Quarantined,
}

pub(crate) struct RetainedAdmissions<T> {
    rows: alloc::vec::Vec<RetainedRow<T>>,
    reserved: usize,
}

struct RetainedRow<T> {
    item: T,
    disposition: Disposition,
}

impl<T> RetainedAdmissions<T> {
    pub(crate) const fn new() -> Self {
        Self { rows: alloc::vec::Vec::new(), reserved: 0 }
    }

    /// Reserve a row before native admission. Other admissions account for this reservation
    /// so a later effect can always be recorded without allocation.
    pub(crate) fn reserve_one(&mut self) -> bool {
        let Some(needed) = self.reserved.checked_add(1) else { return false };
        if self.rows.try_reserve(needed).is_err() {
            return false;
        }
        self.reserved = needed;
        true
    }

    pub(crate) fn cancel_reservation(&mut self) {
        self.reserved -= 1;
    }

    pub(crate) fn retain_reserved(&mut self, item: T, outcome: RetainedWaitAdmission) -> Disposition {
        self.reserved -= 1;
        let disposition = match outcome {
            RetainedWaitAdmission::Accepted => return Disposition::Admitted,
            RetainedWaitAdmission::RefusedNoEffect => Disposition::RetryLater,
            RetainedWaitAdmission::Indeterminate => Disposition::Quarantined,
        };
        // reserve_one guaranteed capacity, and every unreserved insertion accounts for it.
        self.rows.push(RetainedRow { item, disposition });
        disposition
    }

    /// Hold a reserved item for good with no admission attempt: its effect became uncertain
    /// before admission could begin. Like an indeterminate outcome, it is never retried,
    /// answered or reused.
    pub(crate) fn quarantine_reserved(&mut self, item: T) {
        self.reserved -= 1;
        // reserve_one guaranteed capacity, and every unreserved insertion accounts for it.
        self.rows.push(RetainedRow { item, disposition: Disposition::Quarantined });
    }

    /// Keep `item` according to its admission outcome. `Err(item)` means no record could be
    /// allocated; the caller must still keep the item's Reply unanswered.
    pub(crate) fn retain(&mut self, item: T, outcome: RetainedWaitAdmission) -> Result<Disposition, T> {
        let disposition = match outcome {
            RetainedWaitAdmission::Accepted => return Ok(Disposition::Admitted),
            RetainedWaitAdmission::RefusedNoEffect => Disposition::RetryLater,
            RetainedWaitAdmission::Indeterminate => Disposition::Quarantined,
        };
        let Some(needed) = self.reserved.checked_add(1) else { return Err(item) };
        if self.rows.try_reserve(needed).is_err() {
            return Err(item);
        }
        self.rows.push(RetainedRow { item, disposition });
        Ok(disposition)
    }

    /// Attempt each retryable admission once. Admitted items leave; a later indeterminate
    /// outcome moves its item to quarantine. Returns the number admitted.
    pub(crate) fn retry(&mut self, mut admit: impl FnMut(&T) -> RetainedWaitAdmission) -> usize {
        let mut admitted = 0;
        let mut index = 0;
        while index < self.rows.len() {
            if self.rows[index].disposition == Disposition::Quarantined {
                index += 1;
                continue;
            }
            match admit(&self.rows[index].item) {
                RetainedWaitAdmission::Accepted => {
                    self.rows.swap_remove(index);
                    admitted += 1;
                }
                RetainedWaitAdmission::RefusedNoEffect => index += 1,
                RetainedWaitAdmission::Indeterminate => {
                    // Change state in its existing row. No second allocation may turn an
                    // uncertain effect back into a retryable one.
                    self.rows[index].disposition = Disposition::Quarantined;
                    index += 1;
                }
            }
        }
        admitted
    }

    pub(crate) fn retrying(&self) -> usize {
        self.rows.iter().filter(|row| row.disposition == Disposition::RetryLater).count()
    }

    pub(crate) fn quarantined(&self) -> usize {
        self.rows.iter().filter(|row| row.disposition == Disposition::Quarantined).count()
    }

    pub(crate) fn any(&self, predicate: impl Fn(&T) -> bool) -> bool {
        self.rows.iter().any(|row| predicate(&row.item))
    }
}
