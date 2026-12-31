//! Which worker of a (driver, caller) pair takes a call that the driver's own lane cannot take.
//!
//! On NT such a call runs in its caller's thread, however many are inside already. A call that
//! is made from inside another one cannot wait for a worker that the outer call is using: the
//! outer call ends only after the inner one. So the pair gets another worker when all are in use.

/// What a worker can do for a new call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderWorkerUse {
    Free,
    /// It has not finished its startup.
    Starting,
    /// It is inside a call.
    InUse,
    /// It returned from its call, and its lane does not admit the next one yet.
    Settling,
    /// Its startup was refused, or it is fenced or retiring.
    Unusable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderWorkerChoice {
    /// The call belongs to this worker, or waits for it, or shares its end.
    Worker(usize),
    New,
}

/// `workers` are those of one pair, oldest first, at most `limit` of which may exist.
pub fn choose_provider_worker(
    workers: impl Iterator<Item = (usize, ProviderWorkerUse)> + Clone,
    limit: usize,
) -> ProviderWorkerChoice {
    use ProviderWorkerUse::*;
    let first = |wanted: ProviderWorkerUse| {
        workers.clone().find(|(_, state)| *state == wanted).map(|(index, _)| index)
    };
    if let Some(index) = first(Free).or_else(|| first(Settling)).or_else(|| first(Starting)) {
        return ProviderWorkerChoice::Worker(index);
    }
    // One that could not be started, or that is lost, says that another would not help.
    let all_in_use = workers.clone().all(|(_, state)| state == InUse);
    if all_in_use && workers.clone().count() < limit {
        return ProviderWorkerChoice::New;
    }
    match first(InUse).or_else(|| first(Unusable)) {
        Some(index) => ProviderWorkerChoice::Worker(index),
        None => ProviderWorkerChoice::New,
    }
}

#[cfg(test)]
mod tests {
    use super::{ProviderWorkerChoice::*, ProviderWorkerUse::*, *};

    fn choose(states: &[ProviderWorkerUse], limit: usize) -> ProviderWorkerChoice {
        // Row numbers of one pair have gaps.
        choose_provider_worker(states.iter().enumerate().map(|(n, state)| (n * 3, *state)), limit)
    }

    #[test]
    fn the_first_call_starts_a_worker() {
        assert_eq!(choose(&[], 1), New);
        assert_eq!(choose(&[], 4), New);
    }

    #[test]
    fn a_call_takes_a_free_worker_first() {
        assert_eq!(choose(&[InUse, Starting, Free], 4), Worker(6));
        assert_eq!(choose(&[Unusable, Free], 4), Worker(3));
        assert_eq!(choose(&[InUse, Settling], 4), Worker(3));
    }

    #[test]
    fn a_call_inside_another_one_gets_a_worker_of_its_own() {
        assert_eq!(choose(&[InUse], 4), New);
        assert_eq!(choose(&[InUse, InUse, InUse], 4), New);
        assert_eq!(choose(&[InUse, Starting], 4), Worker(3), "one is on its way");
    }

    #[test]
    fn a_full_pair_waits() {
        assert_eq!(choose(&[InUse], 1), Worker(0));
        assert_eq!(choose(&[InUse, InUse], 2), Worker(0));
    }

    #[test]
    fn a_worker_that_cannot_run_starts_no_other() {
        assert_eq!(choose(&[InUse, Unusable], 4), Worker(0), "the call still has one to wait for");
        assert_eq!(choose(&[Unusable], 4), Worker(0), "the call ends with its worker");
    }
}
