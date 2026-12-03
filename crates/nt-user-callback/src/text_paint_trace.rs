//! Bounded, diagnostic-only correlation of published edit characters and later GDI work.
//! An HDC is not an HWND: a same-caller span is a candidate, never pixel proof.

use crate::{GdiBatchFlushReceipt, PublishedCharMessage};

pub const TEXT_TRACE_MAX_AGE_100NS: u64 = 100_000_000;
pub const TEXT_TRACE_MAX_CANDIDATES: u32 = 16;
const EPOCH_SLOTS: usize = 8;
const PENDING_SLOTS: usize = 16;
const FIDELITY_UNITS: usize = EPOCH_SLOTS;

/// Equality to recent consumed WM_CHAR units, not edit ownership or pixel proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TextTraceFidelity { Same, Different, Unavailable }

impl TextTraceFidelity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Same => "same",
            Self::Different => "different",
            Self::Unavailable => "unavailable",
        }
    }
}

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
    ordinal_bits: u16,
    candidates: u32,
    started: u64,
}

#[derive(Clone, Copy)]
struct FidelitySequence {
    key: TextTraceCaller,
    hwnd: u64,
    first_epoch: u64,
    last_epoch: u64,
    started: u64,
    count: u8,
    units: [u16; FIDELITY_UNITS],
    invalid: bool,
}

pub struct TextPaintTrace {
    epochs: [Option<Epoch>; EPOCH_SLOTS],
    pending: [Option<Pending>; PENDING_SLOTS],
    fidelity: Option<FidelitySequence>,
    next_epoch: u64,
    dropped: u32,
}

impl TextPaintTrace {
    pub const fn new() -> Self {
        Self { epochs: [None; EPOCH_SLOTS], pending: [None; PENDING_SLOTS],
            fidelity: None,
            next_epoch: 0, dropped: 0 }
    }

    pub const fn dropped_candidates(&self) -> u32 { self.dropped }

    pub fn break_content_continuity(&mut self) { self.fidelity = None; }

    fn expire_content(&mut self, now: u64) {
        if self.fidelity.is_some_and(|sequence|
            now < sequence.started || now - sequence.started > TEXT_TRACE_MAX_AGE_100NS) {
            self.fidelity = None;
        }
    }

    pub fn arm(&mut self, key: TextTraceCaller, message: PublishedCharMessage,
               now: u64) -> Option<TextTraceArm> {
        // An identity-only arm may be an unconsumed Peek. It breaks content continuity.
        self.fidelity = None;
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

    pub fn arm_with_code_unit(&mut self, key: TextTraceCaller,
                              message: PublishedCharMessage, unit: u16,
                              now: u64) -> Option<TextTraceArm> {
        let previous = self.fidelity;
        let arm = self.arm(key, message, now)?;
        let contiguous = previous.is_some_and(|old|
            old.key == key && old.hwnd == message.hwnd
                && old.last_epoch.checked_add(1) == Some(arm.epoch)
                && now >= old.started && now - old.started <= TEXT_TRACE_MAX_AGE_100NS);
        let mut sequence = if contiguous {
            previous.unwrap()
        } else {
            FidelitySequence { key, hwnd: message.hwnd,
                first_epoch: arm.epoch, last_epoch: arm.epoch,
                started: now, count: 0, units: [0; FIDELITY_UNITS], invalid: false }
        };
        sequence.last_epoch = arm.epoch;
        if !self.epochs.iter().any(|slot| slot.is_some_and(|epoch|
            epoch.arm.epoch == sequence.first_epoch && epoch.key == key)) {
            sequence.invalid = true;
        }
        if sequence.count as usize == FIDELITY_UNITS {
            sequence.invalid = true;
        } else if !sequence.invalid {
            sequence.units[sequence.count as usize] = unit;
            sequence.count += 1;
        }
        self.fidelity = Some(sequence);
        Some(arm)
    }

    /// Compare only a previously captured candidate's exact, parser-bounded UTF-16 slice.
    /// ETO_GLYPH_INDEX words are glyph IDs, not text code units.
    pub fn compare_candidate_text(&self, key: TextTraceCaller,
                                  candidate: TextTraceCandidate, text: &[u8],
                                  options: u32, now: u64) -> TextTraceFidelity {
        const ETO_GLYPH_INDEX: u32 = 0x10;
        let Some(sequence) = self.fidelity else { return TextTraceFidelity::Unavailable; };
        if sequence.invalid || sequence.count < 2
            || sequence.key != key || sequence.hwnd != candidate.hwnd
            || sequence.last_epoch != candidate.epoch || options & ETO_GLYPH_INDEX != 0
            || now < sequence.started || now - sequence.started > TEXT_TRACE_MAX_AGE_100NS
            || text.len() != sequence.count as usize * 2
            || !self.epochs.iter().any(|slot| slot.is_some_and(|epoch|
                epoch.key == key && epoch.arm.epoch == sequence.first_epoch))
            || !self.pending.iter().any(|slot| slot.is_some_and(|pending|
                pending.key == key && pending.epoch == candidate.epoch
                    && pending.dispatch == candidate.dispatch
                    && candidate.ordinal.checked_sub(1)
                        .filter(|offset| *offset < TEXT_TRACE_MAX_CANDIDATES)
                        .is_some_and(|offset| pending.ordinal_bits & (1u16 << offset) != 0)))
        {
            return TextTraceFidelity::Unavailable;
        }
        for (index, bytes) in text.chunks_exact(2).enumerate() {
            if u16::from_le_bytes([bytes[0], bytes[1]]) != sequence.units[index] {
                return TextTraceFidelity::Different;
            }
        }
        TextTraceFidelity::Same
    }

    pub fn capture(&mut self, key: TextTraceCaller, dispatch: u64,
                   now: u64) -> Option<TextTraceCandidate> {
        self.expire_content(now);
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
        // Settlement is keyed by caller and dispatch. A second epoch with that
        // identity would make its receipt ambiguous, so retain the first claim.
        if self.pending.iter().any(|slot| slot.is_some_and(|item|
            item.key == key && item.dispatch == dispatch && item.epoch != epoch.arm.epoch)) {
            self.dropped = self.dropped.saturating_add(1);
            return None;
        }
        let pending_index = self.pending.iter().position(|slot| slot.is_some_and(|item|
            item.key == key && item.epoch == epoch.arm.epoch && item.dispatch == dispatch))
            .or_else(|| self.pending.iter().position(Option::is_none));
        let Some(pending_index) = pending_index else {
            self.dropped = self.dropped.saturating_add(1);
            return None;
        };
        let entry = self.pending[pending_index].get_or_insert(Pending {
            key, epoch: epoch.arm.epoch, dispatch,
            ordinal_bits: 0, candidates: 0, started: now,
        });
        entry.ordinal_bits |= 1u16 << epoch.candidates;
        entry.candidates += 1;
        epoch.candidates += 1;
        Some(TextTraceCandidate { epoch: epoch.arm.epoch, hwnd: epoch.arm.hwnd,
            message_time: epoch.arm.message_time, dispatch,
            ordinal: epoch.candidates })
    }

    pub fn settle(&mut self, key: TextTraceCaller, dispatch: u64, now: u64,
                  receipt: GdiBatchFlushReceipt) -> Option<TextTraceSettlement> {
        self.expire_content(now);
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
