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

/// How many slots of each peer can hold a Call that waits for its admission. An idle driver
/// worker waits all the time for its next dispatch, so there are many such Calls. But most
/// questions are about a peer that has none, and need no search.
struct MayWait {
    /// By the low bits of the badge, which count the peers up.
    peers: [u16; Self::PEERS],
    counted: Vec<bool>,
    /// The Call in this slot can have changed since it was counted.
    changed: Option<usize>,
}

impl MayWait {
    const PEERS: usize = 256;

    fn new(capacity: usize) -> Result<Self, RetainedWorkError> {
        let mut counted = Vec::new();
        counted.try_reserve_exact(capacity).map_err(|_| RetainedWorkError::NoCapacity)?;
        counted.resize(capacity, false);
        Ok(Self { peers: [0; Self::PEERS], counted, changed: None })
    }

    fn any(&self, badge: u64) -> bool {
        self.peers[badge as usize % Self::PEERS] != 0
    }

    fn set(&mut self, slot: usize, badge: u64, waits: bool) {
        if self.counted[slot] != waits {
            self.counted[slot] = waits;
            let peer = &mut self.peers[badge as usize % Self::PEERS];
            *peer = if waits { *peer + 1 } else { *peer - 1 };
        }
    }
}

pub(super) struct Slots<M> {
    slots: Vec<Slot<M>>,
    /// `keys[i]` belongs to `slots[i]`. Only [`Self::put`] changes a slot's key: a held Call
    /// keeps its Reply and its route for as long as it is stored.
    keys: Vec<Key>,
    may_wait: MayWait,
    /// One past the last slot in use. A reservation takes the first vacant slot, so this stays
    /// near the number of Calls held, and a search need not read all of the capacity.
    used_end: usize,
}

impl<M> Slots<M> {
    pub(super) fn new(capacity: usize) -> Result<Self, RetainedWorkError> {
        let (mut slots, mut keys) = (Vec::new(), Vec::new());
        slots.try_reserve_exact(capacity).map_err(|_| RetainedWorkError::NoCapacity)?;
        keys.try_reserve_exact(capacity).map_err(|_| RetainedWorkError::NoCapacity)?;
        slots.resize_with(capacity, || Slot::Vacant);
        keys.resize(capacity, Key::default());
        Ok(Self { slots, keys, may_wait: MayWait::new(capacity)?, used_end: 0 })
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
        self.may_wait.set(index, self.keys[index].badge, false);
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
        let search = || self.stored(route, crate::RetainedIngress::is_held).map(|(_, call)| call);
        if self.may_wait.any(route.badge()) {
            return search();
        }
        debug_assert!(search().is_none());
        None
    }

    /// The Call in this slot can wait from now on. Whether the one changed before still does is
    /// settled only here, because its change was made through a borrow that has ended by now.
    fn note_change(&mut self, index: usize) {
        for slot in self.may_wait.changed.replace(index).into_iter().filter(|slot| *slot != index) {
            let waits = matches!(&self.slots[slot], Slot::Stored { call, .. } if call.is_held());
            self.may_wait.set(slot, self.keys[slot].badge, waits);
        }
        let stored = matches!(self.slots[index], Slot::Stored { .. });
        self.may_wait.set(index, self.keys[index].badge, stored);
    }

    #[cfg(test)]
    pub(super) fn may_wait_for(&self, route: PeerRoute) -> bool {
        self.may_wait.any(route.badge())
    }

    #[cfg(test)]
    pub(super) fn backing(&self) -> (*const Slot<M>, usize) {
        (self.slots.as_ptr(), self.slots.capacity())
    }
}
