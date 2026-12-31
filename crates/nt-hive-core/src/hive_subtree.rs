//! Copying, deleting and replacing a key together with everything below it, each as one write.
//!
//! The kernel saves a control set this way (`NtInitializeRegistry`, Last Known Good) and restores
//! a key from a hive file (`NtRestoreKey`).

use super::{Cell, CellId, Hive, HiveTransaction, KeyCell, String, ValueCell, Vec};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubtreeEditError {
    NotFound,
    /// Not exactly one path component of a valid length.
    InvalidName,
    /// The parent already has a subkey with this name.
    NameTaken,
    /// The hive's root has no siblings and stays.
    Root,
    MustBeDurable,
    /// The hive to restore from is not a tree.
    Corrupt,
    InsufficientResources,
    RetainedPublication,
}

/// Which cell of a set each source cell becomes.
struct Copies(Vec<(CellId, CellId)>);

impl Copies {
    /// `target` names the copy of each cell by its place in `cells`.
    fn new(cells: &[CellId], target: impl Fn(u64) -> CellId) -> Result<Self, SubtreeEditError> {
        let mut pairs = Vec::new();
        pairs.try_reserve_exact(cells.len()).map_err(|_| SubtreeEditError::InsufficientResources)?;
        pairs.extend((0..).zip(cells).map(|(place, id)| (*id, target(place))));
        pairs.sort_unstable();
        if pairs.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(SubtreeEditError::Corrupt);
        }
        Ok(Self(pairs))
    }

    fn of(&self, id: CellId) -> Option<CellId> {
        self.0.binary_search_by_key(&id, |(id, _)| *id).ok().map(|index| self.0[index].1)
    }

    /// The durable copy of a key, with its links inside the set.
    fn key(&self, key: &KeyCell, sequence: u64, time: u64) -> KeyCell {
        KeyCell {
            kind: key.kind,
            id: self.of(key.id).expect("a copied key"),
            parent: key.parent.and_then(|parent| self.of(parent)),
            name: key.name.clone(),
            subkeys: key.subkeys.iter().filter_map(|id| self.of(*id)).collect(),
            values: key.values.iter().filter_map(|id| self.of(*id)).collect(),
            class_name: key.class_name.clone(),
            security_descriptor: key.security_descriptor.clone(),
            last_write_sequence: sequence,
            last_write_time: time,
            volatile: false,
        }
    }

    fn value(&self, value: &ValueCell, sequence: u64) -> ValueCell {
        ValueCell {
            id: self.of(value.id).expect("a copied value"),
            parent_key: self.of(value.parent_key).expect("a value follows its key"),
            last_write_sequence: sequence,
            ..value.clone()
        }
    }
}

impl Hive {
    /// Refuse a key that is absent or volatile, and any edit while a publication is retained.
    pub(super) fn admit_subtree_edit(&self, key: CellId) -> Result<&KeyCell, SubtreeEditError> {
        if self.pending_value_journal.is_some() {
            return Err(SubtreeEditError::RetainedPublication);
        }
        let cell = self.key(key).ok_or(SubtreeEditError::NotFound)?;
        if cell.volatile {
            return Err(SubtreeEditError::MustBeDurable);
        }
        Ok(cell)
    }

    /// The parent of durable `key`.
    fn subtree_parent(&self, key: CellId) -> Result<CellId, SubtreeEditError> {
        let cell = self.admit_subtree_edit(key)?;
        cell.parent.filter(|_| key != self.root).ok_or(SubtreeEditError::Root)
    }

    /// `key` and all cells below it, keys before what they hold.
    fn subtree_cells(&self, key: CellId, volatile: bool) -> Result<Vec<CellId>, SubtreeEditError> {
        let mut cells = Vec::new();
        cells.try_reserve(1).map_err(|_| SubtreeEditError::InsufficientResources)?;
        cells.push(key);
        let mut next = 0;
        while let Some(id) = cells.get(next).copied() {
            next += 1;
            let Some(cell) = self.key(id) else { continue };
            cells.try_reserve(cell.values.len() + cell.subkeys.len())
                .map_err(|_| SubtreeEditError::InsufficientResources)?;
            cells.extend_from_slice(&cell.values);
            cells.extend(cell.subkeys.iter().filter(|child| volatile || !self.is_volatile(**child)));
            if cells.len() > self.cells.len() {
                return Err(SubtreeEditError::Corrupt);
            }
        }
        Ok(cells)
    }

    /// Whether `key` lies below `ancestor`. A key that is gone lies nowhere.
    pub fn is_below(&self, key: CellId, ancestor: CellId) -> bool {
        let parent = |id: CellId| self.key(id)?.parent;
        core::iter::successors(parent(key), |id| parent(*id))
            .any(|parent| parent == ancestor)
    }

    /// Copy durable `source` and its durable keys and values to its new sibling `name`. The
    /// copied keys are written now, in one write.
    pub fn copy_key(&mut self, source: CellId, name: &str) -> Result<CellId, SubtreeEditError> {
        let parent = self.subtree_parent(source)?;
        if !super::valid_key_name(name) {
            return Err(SubtreeEditError::InvalidName);
        }
        if self.open_subkey(parent, name).is_some() {
            return Err(SubtreeEditError::NameTaken);
        }
        let cells = self.subtree_cells(source, false)?;
        let first = self.next_id;
        let copies = Copies::new(&cells, |place| CellId(first + place))?;
        if !self.reserve_cells(cells.len()) {
            return Err(SubtreeEditError::InsufficientResources);
        }
        self.sequence += 1;
        self.next_id += cells.len() as u64;
        for id in &cells {
            let cell = match self.cells[id.0 as usize].as_ref().expect("a linked cell exists") {
                Cell::Key(key) => Cell::Key(copies.key(key, self.sequence, self.write_time)),
                Cell::Value(value) => Cell::Value(copies.value(value, self.sequence)),
            };
            self.push_cell(cell);
        }
        let copy = self.key_mut(CellId(first)).expect("the copy of the source");
        copy.parent = Some(parent);
        copy.name = String::from(name);
        self.key_mut(parent).expect("the source's parent").subkeys.push(CellId(first));
        self.mark_dirty(parent);
        Ok(CellId(first))
    }

    /// Delete durable `key` with everything below it, in one write.
    pub fn delete_subtree(&mut self, key: CellId) -> Result<(), SubtreeEditError> {
        let parent = self.subtree_parent(key)?;
        for cell in self.subtree_cells(key, true)? {
            self.cells[cell.0 as usize] = None;
        }
        self.sequence += 1;
        self.key_mut(parent).expect("the key's parent").subkeys.retain(|child| *child != key);
        self.mark_dirty(parent);
        Ok(())
    }

    /// Whether this hive can be the source of [`Self::replace_subtree`].
    pub(super) fn admit_replacement(&self) -> Result<(), SubtreeEditError> {
        Copies::new(&self.subtree_cells(self.root, false)?, CellId).map(|_| ())
    }

    /// Replace the content of durable `key` — values, class, security and everything below it —
    /// by the content of `source`'s root, in one write. The key keeps its name and its id; keys
    /// below it keep the times they were saved with.
    pub fn replace_subtree(&mut self, key: CellId, source: &Hive) -> Result<(), SubtreeEditError> {
        self.admit_subtree_edit(key)?;
        let replaced = self.subtree_cells(key, true)?;
        let cells = source.subtree_cells(source.root, false)?;
        let first = self.next_id;
        let copies = Copies::new(&cells, |place| match place {
            0 => key,
            place => CellId(first + place - 1),
        })?;
        let mut blobs = Vec::new();
        blobs.try_reserve_exact(source.value_blobs.len())
            .map_err(|_| SubtreeEditError::InsufficientResources)?;
        blobs.resize(source.value_blobs.len(), None);
        if !self.reserve_cells(cells.len()) || !self.reserve_value_blobs(source.value_blobs.len()) {
            return Err(SubtreeEditError::InsufficientResources);
        }
        let old = self.key(key).expect("the admitted key");
        let (parent, name) = (old.parent, old.name.clone());
        for cell in replaced {
            self.cells[cell.0 as usize] = None;
        }
        self.sequence += 1;
        self.next_id += cells.len() as u64 - 1;
        for id in &cells {
            let cell = match source.cells[id.0 as usize].as_ref().expect("a linked cell exists") {
                Cell::Key(saved) => {
                    let time = match saved.last_write_time { 0 => self.write_time, time => time };
                    Cell::Key(copies.key(saved, self.sequence, time))
                }
                Cell::Value(saved) => {
                    let blob = *blobs[saved.data_blob].get_or_insert_with(|| {
                        self.value_blobs.push(source.value_blobs[saved.data_blob].clone());
                        self.value_blobs.len() - 1
                    });
                    Cell::Value(ValueCell { data_blob: blob, ..copies.value(saved, self.sequence) })
                }
            };
            self.push_cell(cell);
        }
        let restored = self.key_mut(key).expect("the restored key");
        restored.parent = parent;
        restored.name = name;
        self.mark_dirty(key);
        Ok(())
    }
}

impl HiveTransaction<'_> {
    pub fn copy_key(&mut self, source: CellId, name: &str) -> Result<CellId, SubtreeEditError> {
        let parent = self.hive.subtree_parent(source)?;
        self.snapshot_cell(parent);
        self.hive.copy_key(source, name)
    }

    pub fn delete_subtree(&mut self, key: CellId) -> Result<(), SubtreeEditError> {
        let parent = self.hive.subtree_parent(key)?;
        self.snapshot_cell(parent);
        self.snapshot_subtree(key)?;
        self.hive.delete_subtree(key)
    }

    pub fn replace_subtree(&mut self, key: CellId, source: &Hive) -> Result<(), SubtreeEditError> {
        self.hive.admit_subtree_edit(key)?;
        self.snapshot_subtree(key)?;
        self.hive.replace_subtree(key, source)
    }

    fn snapshot_subtree(&mut self, key: CellId) -> Result<(), SubtreeEditError> {
        // Two cells of one subtree are never the same: only earlier edits can have saved one.
        let saved = self.original_cells.len();
        let cells = self.hive.subtree_cells(key, true)?;
        self.original_cells.try_reserve(cells.len())
            .map_err(|_| SubtreeEditError::InsufficientResources)?;
        for cell in cells {
            let index = cell.0 as usize;
            if index < self.original_cells_len
                && self.original_cells[..saved].iter().all(|(known, _)| *known != index)
            {
                self.original_cells.push((index, self.hive.cells[index].clone()));
            }
        }
        Ok(())
    }
}
