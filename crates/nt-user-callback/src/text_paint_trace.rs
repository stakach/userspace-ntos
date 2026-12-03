//! Bounded, diagnostic-only correlation of published edit characters and later GDI work.
//! An HDC is not an HWND: a same-caller span is a candidate, never pixel proof.

use crate::{GdiBatchFlushReceipt, PublishedCharMessage};

pub const TEXT_TRACE_MAX_AGE_100NS: u64 = 100_000_000;
pub const TEXT_TRACE_MAX_CANDIDATES: u32 = 16;
const EPOCH_SLOTS: usize = 8;
const PENDING_SLOTS: usize = 16;

/// Captured from the retained, authenticated logical caller, including both lifetimes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TextTraceCaller {
    pub pi: u32,
    pub pid: u32,
    pub process_generation: u64,
    pub tid: u64,
    pub thread_generation: u64,
    pub badge: u64,
    pub tcb: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TextTraceArm {
    pub epoch: u64,
    pub hwnd: u64,
    pub message_time: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TextTraceCandidate {
    pub epoch: u64,
    pub hwnd: u64,
    pub message_time: u32,
    pub dispatch: u64,
    pub ordinal: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TextTraceSettlement {
    pub epoch: u64,
    pub dispatch: u64,
    pub candidates: u32,
    pub receipt: GdiBatchFlushReceipt,
}

#[derive(Clone, Copy)]
struct Epoch {
    key: TextTraceCaller,
    arm: TextTraceArm,
    started: u64,
    candidates: u32,
}

#[derive(Clone, Copy)]
struct Pending {
    key: TextTraceCaller,
    epoch: u64,
    dispatch: u64,
    candidates: u32,
    started: u64,
}

pub struct TextPaintTrace {
    epochs: [Option<Epoch>; EPOCH_SLOTS],
    pending: [Option<Pending>; PENDING_SLOTS],
    next_epoch: u64,
    dropped: u32,
}

impl TextPaintTrace {
    pub const fn new() -> Self {
        Self { epochs: [None; EPOCH_SLOTS], pending: [None; PENDING_SLOTS],
            next_epoch: 0, dropped: 0 }
    }

    pub const fn dropped_candidates(&self) -> u32 { self.dropped }

    pub fn arm(&mut self, key: TextTraceCaller, message: PublishedCharMessage,
               now: u64) -> Option<TextTraceArm> {
        let index = self.epochs.iter().position(|slot| slot.is_none_or(|epoch| {
            now.saturating_sub(epoch.started) > TEXT_TRACE_MAX_AGE_100NS
        })).or_else(|| self.epochs.iter().enumerate()
            .filter_map(|(index, slot)| slot.map(|epoch| (index, epoch.arm.epoch)))
            .min_by_key(|(_, epoch)| *epoch).map(|(index, _)| index))?;
        self.next_epoch = self.next_epoch.checked_add(1)?;
        let arm = TextTraceArm { epoch: self.next_epoch,
            hwnd: message.hwnd, message_time: message.time };
        self.epochs[index] = Some(Epoch { key, arm, started: now, candidates: 0 });
        Some(arm)
    }

    pub fn capture(&mut self, key: TextTraceCaller, dispatch: u64,
                   now: u64) -> Option<TextTraceCandidate> {
        let epoch = self.epochs.iter_mut().filter_map(Option::as_mut)
            .filter(|epoch| epoch.key == key && now >= epoch.started
                && now - epoch.started <= TEXT_TRACE_MAX_AGE_100NS)
            .max_by_key(|epoch| epoch.arm.epoch)?;
        if epoch.candidates >= TEXT_TRACE_MAX_CANDIDATES || dispatch == 0 {
            self.dropped = self.dropped.saturating_add(1);
            return None;
        }
        // An uncertain provider effect has no settlement credit. Reclaim its
        // diagnostic slot only after the bounded observation window expires.
        for slot in &mut self.pending {
            if slot.is_some_and(|item| now.saturating_sub(item.started) > TEXT_TRACE_MAX_AGE_100NS) {
                *slot = None;
            }
        }
        let pending_index = self.pending.iter().position(|slot| slot.is_some_and(|item|
            item.key == key && item.epoch == epoch.arm.epoch && item.dispatch == dispatch))
            .or_else(|| self.pending.iter().position(Option::is_none));
        let Some(pending_index) = pending_index else {
            self.dropped = self.dropped.saturating_add(1);
            return None;
        };
        let entry = self.pending[pending_index].get_or_insert(Pending {
            key, epoch: epoch.arm.epoch, dispatch, candidates: 0, started: now,
        });
        entry.candidates += 1;
        epoch.candidates += 1;
        Some(TextTraceCandidate { epoch: epoch.arm.epoch, hwnd: epoch.arm.hwnd,
            message_time: epoch.arm.message_time, dispatch,
            ordinal: epoch.candidates })
    }

    pub fn settle(&mut self, key: TextTraceCaller, dispatch: u64, now: u64,
                  receipt: GdiBatchFlushReceipt) -> Option<TextTraceSettlement> {
        let slot = self.pending.iter_mut().find(|slot| slot.is_some_and(|item|
            item.key == key && item.dispatch == dispatch))?;
        let pending = slot.take()?;
        if now < pending.started || now - pending.started > TEXT_TRACE_MAX_AGE_100NS {
            return None;
        }
        Some(TextTraceSettlement { epoch: pending.epoch, dispatch,
            candidates: pending.candidates, receipt })
    }
}

impl Default for TextPaintTrace {
    fn default() -> Self { Self::new() }
}
