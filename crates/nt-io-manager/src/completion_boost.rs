//! The priority boosts of completed requests, from `IoCompleteRequest` to the waiting thread.
//!
//! NT queues the completion APC to the thread that issued the request with the driver's increment,
//! which boosts the thread if it waits. Here the completion is taken in the middle of the I/O
//! manager's pump, so the boost is noted and given right after it, before any result is delivered.

use crate::IrpId;
use alloc::vec::Vec;

pub struct CompletionBoosts {
    noted: Vec<(IrpId, u8)>,
}

impl CompletionBoosts {
    pub const fn new() -> Self {
        Self { noted: Vec::new() }
    }

    /// `IO_NO_INCREMENT` boosts nothing. Without memory the boost is lost, not the completion.
    pub fn note(&mut self, irp: IrpId, increment: u8) {
        if increment != 0 && self.noted.try_reserve(1).is_ok() {
            self.noted.push((irp, increment));
        }
    }

    pub fn is_empty(&self) -> bool {
        self.noted.is_empty()
    }

    /// Give each noted boost once to the thread that `requestor` names for the request.
    pub fn give(&mut self, requestor: impl Fn(IrpId) -> Option<u64>, mut boost: impl FnMut(u64, u8)) {
        for (irp, increment) in self.noted.drain(..) {
            // A driver's own request has no thread to boost.
            if let Some(tid) = requestor(irp).filter(|tid| *tid != 0) {
                boost(tid, increment);
            }
        }
    }
}

impl Default for CompletionBoosts {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_boost_is_given_once_to_the_requesting_thread() {
        let mut boosts = CompletionBoosts::new();
        boosts.note(IrpId(1), 2);
        boosts.note(IrpId(2), 0);
        boosts.note(IrpId(3), 1);
        boosts.note(IrpId(4), 6);
        let requestor = |irp: IrpId| match irp.0 {
            1 => Some(40),
            2 => Some(41),
            3 => Some(0),
            _ => None,
        };
        let mut given = Vec::new();
        boosts.give(requestor, |tid, increment| given.push((tid, increment)));
        assert_eq!(given, [(40, 2)], "no increment, no thread and a request that is gone");
        assert!(boosts.is_empty());
        boosts.give(requestor, |_, _| panic!("given twice"));
    }
}
