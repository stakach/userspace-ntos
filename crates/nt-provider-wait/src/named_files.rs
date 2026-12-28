//! The Files that a provider waits on again and again, named once.
//!
//! Root names the File behind a dispatcher header and leases it for the wait. A provider thread
//! that waits in a loop would ask for the same name each time. The provider keeps the name and
//! its lease here for as long as it holds its own reference to the File: a dropped reference
//! gives the name up first, so the lease never outlives what makes the header valid.

use crate::ProviderWaitObject;

/// A File body in use by a wait. `release` takes it back exactly once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamedFileUse {
    slot: usize,
    token: u64,
}

#[derive(Clone, Copy)]
struct Row {
    header: u64,
    object: ProviderWaitObject,
    token: u64,
    waits: u32,
    given_up: bool,
}

/// At most `N` names. A File without a free row is named for its wait only.
pub struct NamedFiles<const N: usize> {
    rows: [Option<Row>; N],
}

impl<const N: usize> Default for NamedFiles<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> NamedFiles<N> {
    pub const fn new() -> Self {
        Self { rows: [None; N] }
    }

    fn live(&mut self, header: u64) -> Option<(usize, &mut Row)> {
        self.rows.iter_mut().enumerate().find_map(|(slot, row)| {
            row.as_mut()
                .filter(|row| row.header == header && !row.given_up)
                .map(|row| (slot, row))
        })
    }

    /// The known name of the File with this dispatcher header, in use until `release`.
    pub fn acquire(&mut self, header: u64) -> Option<(ProviderWaitObject, NamedFileUse)> {
        let (slot, row) = self.live(header)?;
        row.waits = row.waits.checked_add(1)?;
        Some((row.object, NamedFileUse { slot, token: row.token }))
    }

    /// Keep what root just named, in use by the caller's wait. `None` leaves the lease `token`
    /// with the caller.
    pub fn keep(
        &mut self,
        header: u64,
        object: ProviderWaitObject,
        token: u64,
    ) -> Option<NamedFileUse> {
        if token == 0 || self.live(header).is_some() {
            return None;
        }
        let slot = self.rows.iter().position(Option::is_none)?;
        self.rows[slot] = Some(Row { header, object, token, waits: 1, given_up: false });
        Some(NamedFileUse { slot, token })
    }

    /// End one wait's use. `Ok(Some(token))` is a lease that the caller must now release.
    pub fn release(&mut self, used: NamedFileUse) -> Result<Option<u64>, ()> {
        let entry = self.rows.get_mut(used.slot).ok_or(())?;
        let row = entry.as_mut().filter(|row| row.token == used.token).ok_or(())?;
        row.waits = row.waits.checked_sub(1).ok_or(())?;
        if row.waits != 0 || !row.given_up {
            return Ok(None);
        }
        *entry = None;
        Ok(Some(used.token))
    }

    /// The provider is about to drop a reference to the File. `Some(token)` is a lease that the
    /// caller must release first; with a wait still running, the last `release` returns it.
    pub fn give_up(&mut self, header: u64) -> Option<u64> {
        let (slot, row) = self.live(header)?;
        row.given_up = true;
        if row.waits != 0 {
            return None;
        }
        self.rows[slot].take().map(|row| row.token)
    }
}
