//! Optional timing of sampled paging reads owned by this manager.

use crate::IrpId;

const WATCH_SLOTS: usize = 8;

/// Clock observations on the same canonical paging IRP. Publication timestamps when the
/// manager makes the result visible. The backend stamp requires a positive foreign ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PagingReadCompletionTiming {
    pub published_at: Option<u64>,
    pub backend_acknowledged_at: Option<u64>,
}

#[derive(Clone, Copy)]
struct Watch {
    irp: IrpId,
    clock: fn() -> Option<u64>,
    published_at: Option<u64>,
}

#[derive(Default)]
pub(crate) struct PagingReadWatches {
    slots: [Option<Watch>; WATCH_SLOTS],
    occupied: usize,
}

impl PagingReadWatches {
    pub(crate) fn arm(&mut self, irp: IrpId, clock: fn() -> Option<u64>) {
        if let Some(slot) = self.slots.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(Watch {
                irp,
                clock,
                published_at: None,
            });
            self.occupied += 1;
        }
    }

    /// Called at the canonical completion publication point.
    pub(crate) fn published(&mut self, irp: IrpId) {
        if self.occupied == 0 {
            return;
        }
        if let Some(watch) = self.slots.iter_mut().flatten().find(|watch| watch.irp == irp) {
            watch.published_at = (watch.clock)();
        }
    }

    pub(crate) fn timing(
        &self,
        irp: IrpId,
        backend_acknowledged: bool,
    ) -> Option<PagingReadCompletionTiming> {
        if self.occupied == 0 {
            return None;
        }
        let watch = self.slots.iter().flatten().find(|watch| watch.irp == irp)?;
        Some(PagingReadCompletionTiming {
            published_at: watch.published_at,
            backend_acknowledged_at: if backend_acknowledged {
                (watch.clock)()
            } else {
                None
            },
        })
    }

    pub(crate) fn retire(&mut self, irp: IrpId) {
        if self.occupied == 0 {
            return;
        }
        if let Some(slot) = self
            .slots
            .iter_mut()
            .find(|slot| slot.is_some_and(|watch| watch.irp == irp))
        {
            *slot = None;
            self.occupied -= 1;
        }
    }
}

#[cfg(test)]
impl<P> crate::IoManager<P> {
    /// Read the sampled publication timestamp without pumping providers.
    pub fn paging_read_published_at(&self, irp: IrpId) -> Option<u64> {
        self.paging_read_watches.timing(irp, false)?.published_at
    }
}
