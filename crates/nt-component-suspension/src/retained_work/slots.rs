//! The slots of a [`RetainedWork`](super::RetainedWork), and a dense index over them.
//!
//! A held Call carries its whole message, so walking the slots themselves takes a cache miss for
//! each. A search reads the keys, which lie side by side, and then looks only at slots whose key
//! fits. The caller still compares the slot exactly.

use alloc::vec::Vec;

use super::{RetainedWorkError, Slot};
use crate::peer_registry::PeerRoute;

/// What a slot can be found by. Zero stands for a value the slot does not have.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Key {
    reply: u64,
    badge: u64,
}

impl Key {
    fn of<M>(slot: &Slot<M>) -> Self {
        match slot {
            Slot::Vacant => Self::default(),
            Slot::External { reply, .. } | Slot::Reserved { reply, .. } => Self { reply: *reply, badge: 0 },
            Slot::Stored { call, .. } => Self { reply: call.reply(), badge: call.route().badge() },
            Slot::CheckedOut { route, reply, .. } => Self { reply: *reply, badge: route.badge() },
        }
    }
}

pub(super) struct Slots<M> {
    slots: Vec<Slot<M>>,
    /// `keys[i]` belongs to `slots[i]`. Only [`Self::put`] changes a slot's key: a held Call
    /// keeps its Reply and its route for as long as it is stored.
    keys: Vec<Key>,
    /// The slots whose Call can be one that waits for its admission: those that did at the last
    /// change, and the one changed then. Few Calls ever wait, while many are held.
    may_wait: Vec<usize>,
    /// One past the last slot in use. A reservation takes the first vacant slot, so this stays
    /// near the number of Calls held, and a search need not read all of the capacity.
    used_end: usize,
}

impl<M> Slots<M> {
    pub(super) fn new(capacity: usize) -> Result<Self, RetainedWorkError> {
        let (mut slots, mut keys, mut may_wait) = (Vec::new(), Vec::new(), Vec::new());
        slots.try_reserve_exact(capacity).map_err(|_| RetainedWorkError::NoCapacity)?;
        keys.try_reserve_exact(capacity).map_err(|_| RetainedWorkError::NoCapacity)?;
        may_wait.try_reserve_exact(capacity).map_err(|_| RetainedWorkError::NoCapacity)?;
        slots.resize_with(capacity, || Slot::Vacant);
        keys.resize(capacity, Key::default());
        Ok(Self { slots, keys, may_wait, used_end: 0 })
    }

    pub(super) fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Every slot up to the last one in use; vacant ones can lie between.
    pub(super) fn used(&self) -> &[Slot<M>] {
        &self.slots[..self.used_end]
    }

    pub(super) fn get(&self, index: usize) -> Option<&Slot<M>> {
        self.slots.get(index)
    }

    pub(super) fn first_vacant(&self) -> Option<usize> {
        // Every other slot has a Reply, and no Reply is zero.
        self.keys.iter().position(|key| key.reply == 0)
    }

    /// Replace a slot, and give what it held.
    pub(super) fn put(&mut self, index: usize, slot: Slot<M>) -> Slot<M> {
        self.keys[index] = Key::of(&slot);
        let vacated = matches!(slot, Slot::Vacant);
        let old = core::mem::replace(&mut self.slots[index], slot);
        self.note_change(index);
        if !vacated {
            self.used_end = self.used_end.max(index + 1);
        }
        while self.used_end > 0 && matches!(self.slots[self.used_end - 1], Slot::Vacant) {
            self.used_end -= 1;
        }
        old
    }

    fn matching<'a>(&'a self, fits: impl Fn(&Key) -> bool + 'a) -> impl Iterator<Item = usize> + 'a {
        debug_assert!(self.slots.iter().map(Key::of).eq(self.keys.iter().copied()));
        self.keys[..self.used_end]
            .iter()
            .enumerate()
            .filter(move |(_, key)| fits(key))
            .map(|(index, _)| index)
    }

    /// The slots that hold this Reply, in slot order.
    pub(super) fn with_reply(&self, reply: u64) -> impl Iterator<Item = &Slot<M>> {
        self.matching(move |key| key.reply == reply).map(|index| &self.slots[index])
            .filter(|slot| !matches!(slot, Slot::Vacant))
    }

    /// Indices of the slots that may belong to this route, in slot order.
    pub(super) fn of_route(&self, route: PeerRoute) -> impl Iterator<Item = usize> + '_ {
        self.matching(move |key| key.badge == route.badge())
    }

    /// The first stored Call of this route that `fits`.
    pub(super) fn stored(
        &self,
        route: PeerRoute,
        fits: impl Fn(&crate::RetainedIngress<M>) -> bool,
    ) -> Option<(usize, &crate::RetainedIngress<M>)> {
        self.of_route(route).find_map(|index| match &self.slots[index] {
            Slot::Stored { call, .. } if call.route() == route && fits(call) => Some((index, call)),
            _ => None,
        })
    }

    pub(super) fn stored_mut(
        &mut self,
        route: PeerRoute,
        fits: impl Fn(&crate::RetainedIngress<M>) -> bool,
    ) -> Option<&mut crate::RetainedIngress<M>> {
        let (index, _) = self.stored(route, fits)?;
        self.note_change(index);
        match &mut self.slots[index] {
            Slot::Stored { call, .. } => Some(call),
            _ => unreachable!("selected stored Call"),
        }
    }

    /// The first Call of this route that waits for its admission.
    pub(super) fn waiting(&self, route: PeerRoute) -> Option<&crate::RetainedIngress<M>> {
        let waits = |index: &usize| match &self.slots[*index] {
            Slot::Stored { call, .. } if call.route() == route && call.is_held() => Some(call),
            _ => None,
        };
        let first = self.may_wait.iter().filter(|index| waits(index).is_some()).min()
            .and_then(waits);
        debug_assert_eq!(first.map(|call| call.reply()),
            self.stored(route, crate::RetainedIngress::is_held).map(|(_, call)| call.reply()));
        first
    }

    /// Note that the Call in this slot may begin to wait, and forget those that do not.
    fn note_change(&mut self, changed: usize) {
        let slots = &self.slots;
        self.may_wait.retain(|index| *index != changed
            && matches!(&slots[*index], Slot::Stored { call, .. } if call.is_held()));
        self.may_wait.push(changed);
    }

    #[cfg(test)]
    pub(super) fn backing(&self) -> (*const Slot<M>, usize) {
        (self.slots.as_ptr(), self.slots.capacity())
    }
}
