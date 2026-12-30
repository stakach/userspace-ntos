//! Copying and deleting a key together with everything below it, each as one write.
//!
//! The kernel saves a control set this way (`NtInitializeRegistry`, Last Known Good).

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
    InsufficientResources,
    RetainedPublication,
}

impl Hive {
    /// The parent of durable `key`.
    fn subtree_parent(&self, key: CellId) -> Result<CellId, SubtreeEditError> {
        if self.pending_value_journal.is_some() {
            return Err(SubtreeEditError::RetainedPublication);
        }
        let cell = self.key(key).ok_or(SubtreeEditError::NotFound)?;
        if cell.volatile {
            return Err(SubtreeEditError::MustBeDurable);
        }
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
        }
        Ok(cells)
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
        // Copies take consecutive ids, so a cell's place in `cells` names its copy.
        let mut places = Vec::new();
        places.try_reserve_exact(cells.len()).map_err(|_| SubtreeEditError::InsufficientResources)?;
        places.extend(cells.iter().copied().enumerate().map(|(place, id)| (id, place as u64)));
        places.sort_unstable();
        if !self.reserve_cells(cells.len()) {
            return Err(SubtreeEditError::InsufficientResources);
        }
        let first = self.next_id;
        let copy_of = |id: CellId| places.binary_search_by_key(&id, |(id, _)| *id).ok()
            .map(|index| CellId(first + places[index].1));
        self.sequence += 1;
        self.next_id += cells.len() as u64;
        for (place, id) in cells.iter().enumerate() {
            let copy = CellId(first + place as u64);
            let cell = match self.cells[id.0 as usize].as_ref().expect("a linked cell exists") {
                Cell::Key(key) => Cell::Key(KeyCell {
                    kind: key.kind,
                    id: copy,
                    parent: if place == 0 { Some(parent) } else { key.parent.and_then(copy_of) },
                    name: if place == 0 { String::from(name) } else { key.name.clone() },
                    subkeys: key.subkeys.iter().copied().filter_map(copy_of).collect(),
                    values: key.values.iter().copied().filter_map(copy_of).collect(),
                    class_name: key.class_name.clone(),
                    security_descriptor: key.security_descriptor.clone(),
                    last_write_sequence: self.sequence,
                    last_write_time: self.write_time,
                    volatile: false,
                }),
                Cell::Value(value) => Cell::Value(ValueCell {
                    id: copy,
                    parent_key: copy_of(value.parent_key).expect("a value follows its key"),
                    last_write_sequence: self.sequence,
                    ..value.clone()
                }),
            };
            self.push_cell(cell);
        }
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
        self.hive.delete_subtree(key)
    }
}
