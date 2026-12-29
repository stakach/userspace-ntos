//! Retained source identity for a canonical File opened through a layered volume.

use alloc::vec::Vec;

use crate::{
    FatShortName, FileMetadata, STATUS_DATA_ERROR, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_HANDLE, STATUS_OBJECT_NAME_INVALID,
};

/// Matches the executive's captured native File-name limit without folding or truncating UTF-16.
pub const LAYERED_OPEN_NAME_CAP: usize = 1024;

/// Compose a child CREATE name beneath a retained directory open without accepting an absolute
/// name or traversal. The effective path is for backing lookup; the child's FileName stays intact.
pub fn join_layered_relative_name_into(
    parent: &[u16],
    child: &[u16],
    output: &mut [u16],
) -> Result<usize, u32> {
    let mut folded = [0u8; LAYERED_OPEN_NAME_CAP];
    let mut relative = [0u8; LAYERED_OPEN_NAME_CAP];
    super::path::nt_file_relative_path_into(child, &mut folded, &mut relative)
        .ok_or(STATUS_OBJECT_NAME_INVALID)?;
    let separator = usize::from(!parent.is_empty() && parent.last() != Some(&(b'\\' as u16)));
    let length = parent
        .len()
        .checked_add(separator)
        .and_then(|length| length.checked_add(child.len()))
        .filter(|length| *length <= output.len() && *length <= LAYERED_OPEN_NAME_CAP)
        .ok_or(STATUS_OBJECT_NAME_INVALID)?;
    output[..parent.len()].copy_from_slice(parent);
    if separator != 0 {
        output[parent.len()] = b'\\' as u16;
    }
    output[parent.len() + separator..length].copy_from_slice(child);
    Ok(length)
}

/// The source selected by CREATE. Later operations must not repeat namespace lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayeredOpenSource {
    /// An exact empty-name open of the mounted volume, distinct from its root directory.
    Volume,
    Installed {
        first_cluster: u32,
        metadata: FileMetadata,
        alternate_name: FatShortName,
    },
    Overlay {
        file_id: u64,
    },
}

/// Set in the file index of a file of the writable layer.
pub const OVERLAY_FILE_INDEX_BIT: u64 = 1 << 63;

impl LayeredOpenSource {
    /// Keep installed and overlay file indexes distinct within one mounted volume.
    pub fn file_internal_index(self, metadata_file_id: u64) -> Result<u64, u32> {
        if metadata_file_id & OVERLAY_FILE_INDEX_BIT != 0 {
            return Err(STATUS_DATA_ERROR);
        }
        match self {
            Self::Installed { metadata, .. } if metadata.file_id == metadata_file_id => {
                Ok(metadata_file_id)
            }
            Self::Overlay { .. } if metadata_file_id != 0 => {
                // The retained overlay id is an open handle; metadata carries the stable node id.
                Ok(OVERLAY_FILE_INDEX_BIT | metadata_file_id)
            }
            _ => Err(STATUS_DATA_ERROR),
        }
    }
}

/// A borrowed view of the CREATE-selected source and exact opened name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayeredOpenRecord<'a> {
    pub source: LayeredOpenSource,
    pub name: &'a [u16],
}

/// Driver-owned context returned by CREATE and retained in the canonical File.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayeredOpenContextId(u64);

impl LayeredOpenContextId {
    pub const fn raw(self) -> u64 {
        self.0
    }

    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }
}

#[derive(Clone, Copy)]
struct OpenEntry {
    canonical_file_id: u64,
    source: Option<LayeredOpenSource>,
    name_len: u16,
    name: [u16; LAYERED_OPEN_NAME_CAP],
}

#[derive(Clone, Copy)]
struct OpenSlot {
    generation: u32,
    entry: Option<OpenEntry>,
}

impl OpenSlot {
    const fn empty() -> Self {
        Self {
            generation: 1,
            entry: None,
        }
    }
}

/// Bounded driver-owned open descriptions. Exhausted generations retire a slot rather than alias
/// a context that may still be retained by a stale IRP.
pub struct LayeredOpenTable<const SLOTS: usize> {
    slots: Vec<OpenSlot>,
}

impl<const SLOTS: usize> LayeredOpenTable<SLOTS> {
    pub const fn new() -> Self {
        assert!(SLOTS > 0 && SLOTS < u32::MAX as usize);
        Self { slots: Vec::new() }
    }

    pub fn insert(
        &mut self,
        canonical_file_id: u64,
        source: LayeredOpenSource,
        volume_relative_name: &[u16],
    ) -> Result<LayeredOpenContextId, u32> {
        let context = self.reserve(canonical_file_id, volume_relative_name)?;
        self.finish(context, canonical_file_id, source)?;
        Ok(context)
    }

    /// Retain the File identity and name before the selected layer performs native effects.
    pub fn reserve(
        &mut self,
        canonical_file_id: u64,
        volume_relative_name: &[u16],
    ) -> Result<LayeredOpenContextId, u32> {
        if volume_relative_name.len() > LAYERED_OPEN_NAME_CAP {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let index = match self
            .slots
            .iter()
            .position(|slot| slot.entry.is_none() && slot.generation != u32::MAX)
        {
            Some(index) => index,
            None if self.slots.len() < SLOTS => {
                self.slots
                    .try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                self.slots.push(OpenSlot::empty());
                self.slots.len() - 1
            }
            None => return Err(STATUS_INSUFFICIENT_RESOURCES),
        };
        let slot = &mut self.slots[index];
        let mut name = [0; LAYERED_OPEN_NAME_CAP];
        name[..volume_relative_name.len()].copy_from_slice(volume_relative_name);
        slot.entry = Some(OpenEntry {
            canonical_file_id,
            source: None,
            name_len: volume_relative_name.len() as u16,
            name,
        });
        Ok(LayeredOpenContextId(
            (u64::from(slot.generation) << 32) | (index as u64 + 1),
        ))
    }

    pub fn finish(
        &mut self,
        context: LayeredOpenContextId,
        canonical_file_id: u64,
        source: LayeredOpenSource,
    ) -> Result<(), u32> {
        let entry = self
            .slot_mut(context, canonical_file_id)?
            .entry
            .as_mut()
            .expect("validated occupied slot");
        if entry.source.is_some() {
            return Err(STATUS_INVALID_HANDLE);
        }
        entry.source = Some(source);
        Ok(())
    }

    pub fn cancel(
        &mut self,
        context: LayeredOpenContextId,
        canonical_file_id: u64,
    ) -> Result<(), u32> {
        let slot = self.slot_mut(context, canonical_file_id)?;
        if slot
            .entry
            .as_ref()
            .expect("validated occupied slot")
            .source
            .is_some()
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        slot.entry = None;
        slot.generation += 1;
        Ok(())
    }

    pub fn get(
        &self,
        context: LayeredOpenContextId,
        canonical_file_id: u64,
    ) -> Result<LayeredOpenRecord<'_>, u32> {
        let entry = self
            .slot(context, canonical_file_id)?
            .entry
            .as_ref()
            .expect("validated occupied slot");
        Ok(LayeredOpenRecord {
            source: entry.source.ok_or(STATUS_INVALID_HANDLE)?,
            name: &entry.name[..entry.name_len as usize],
        })
    }

    /// Immutable-source evidence from the exact CREATE-selected File context. Namespace names
    /// and volume attributes cannot grant this evidence to an overlay or a reused context.
    pub fn immutable_installed_file_extent(
        &self,
        context: LayeredOpenContextId,
        canonical_file_id: u64,
    ) -> Option<u64> {
        let LayeredOpenSource::Installed { metadata, .. } =
            self.get(context, canonical_file_id).ok()?.source
        else {
            return None;
        };
        (!metadata.is_directory && metadata.end_of_file != 0).then_some(metadata.end_of_file)
    }

    /// Find the live open bound to an exact canonical File identity, including its generation.
    pub fn get_by_file_id(
        &self,
        canonical_file_id: u64,
    ) -> Result<(LayeredOpenContextId, LayeredOpenRecord<'_>), u32> {
        let (index, slot) = self
            .slots
            .iter()
            .enumerate()
            .find(|(_, slot)| {
                slot.entry
                    .is_some_and(|entry| entry.canonical_file_id == canonical_file_id)
            })
            .ok_or(STATUS_INVALID_HANDLE)?;
        let context = LayeredOpenContextId((u64::from(slot.generation) << 32) | (index as u64 + 1));
        Ok((context, self.get(context, canonical_file_id)?))
    }

    /// Record the name a completed rename gave this exact open, so its later name queries
    /// report where the File now lives. The source selected by CREATE is unchanged.
    pub fn rename(
        &mut self,
        context: LayeredOpenContextId,
        canonical_file_id: u64,
        volume_relative_name: &[u16],
    ) -> Result<(), u32> {
        if volume_relative_name.len() > LAYERED_OPEN_NAME_CAP {
            return Err(STATUS_OBJECT_NAME_INVALID);
        }
        let entry = self
            .slot_mut(context, canonical_file_id)?
            .entry
            .as_mut()
            .expect("validated occupied slot");
        if entry.source.is_none() {
            return Err(STATUS_INVALID_HANDLE);
        }
        entry.name[..volume_relative_name.len()].copy_from_slice(volume_relative_name);
        entry.name_len = volume_relative_name.len() as u16;
        Ok(())
    }

    pub fn release(
        &mut self,
        context: LayeredOpenContextId,
        canonical_file_id: u64,
    ) -> Result<LayeredOpenSource, u32> {
        let slot = self.slot_mut(context, canonical_file_id)?;
        let source = slot
            .entry
            .as_ref()
            .expect("validated occupied slot")
            .source
            .ok_or(STATUS_INVALID_HANDLE)?;
        slot.entry = None;
        slot.generation += 1;
        Ok(source)
    }

    fn slot(
        &self,
        context: LayeredOpenContextId,
        canonical_file_id: u64,
    ) -> Result<&OpenSlot, u32> {
        let index = (context.0 as u32)
            .checked_sub(1)
            .ok_or(STATUS_INVALID_HANDLE)? as usize;
        self.slots
            .get(index)
            .filter(|slot| {
                slot.generation == (context.0 >> 32) as u32
                    && slot
                        .entry
                        .is_some_and(|entry| entry.canonical_file_id == canonical_file_id)
            })
            .ok_or(STATUS_INVALID_HANDLE)
    }

    fn slot_mut(
        &mut self,
        context: LayeredOpenContextId,
        canonical_file_id: u64,
    ) -> Result<&mut OpenSlot, u32> {
        let index = (context.0 as u32)
            .checked_sub(1)
            .ok_or(STATUS_INVALID_HANDLE)? as usize;
        self.slots
            .get_mut(index)
            .filter(|slot| {
                slot.generation == (context.0 >> 32) as u32
                    && slot
                        .entry
                        .is_some_and(|entry| entry.canonical_file_id == canonical_file_id)
            })
            .ok_or(STATUS_INVALID_HANDLE)
    }
}

impl<const SLOTS: usize> Default for LayeredOpenTable<SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn installed() -> LayeredOpenSource {
        LayeredOpenSource::Installed {
            first_cluster: 42,
            metadata: FileMetadata {
                file_id: 137,
                end_of_file: 4096,
                ..FileMetadata::default()
            },
            alternate_name: FatShortName::EMPTY,
        }
    }

    #[test]
    fn rename_updates_only_the_exact_published_open() {
        let wide = |text: &str| text.encode_utf16().collect::<Vec<u16>>();
        let mut table = LayeredOpenTable::<4>::new();
        let source = LayeredOpenSource::Overlay { file_id: 9 };
        let renamed = table.insert(71, source, &wide("\\Users\\Default\\ntuser.dat")).unwrap();
        let other = table.insert(72, source, &wide("\\Users\\Default\\ntuser.dat")).unwrap();
        let pending = table.reserve(73, &wide("\\Users\\Default\\ntuser.new")).unwrap();

        assert_eq!(table.rename(renamed, 72, &wide("\\x")), Err(STATUS_INVALID_HANDLE));
        assert_eq!(table.rename(pending, 73, &wide("\\x")), Err(STATUS_INVALID_HANDLE));
        assert_eq!(
            table.rename(renamed, 71, &[0; LAYERED_OPEN_NAME_CAP + 1]),
            Err(STATUS_OBJECT_NAME_INVALID)
        );
        assert_eq!(table.rename(renamed, 71, &wide("\\Users\\Default\\ntuser.bak")), Ok(()));
        let record = table.get(renamed, 71).unwrap();
        assert_eq!(record.name, &wide("\\Users\\Default\\ntuser.bak")[..]);
        assert_eq!(record.source, source);
        assert_eq!(table.get(other, 72).unwrap().name, &wide("\\Users\\Default\\ntuser.dat")[..]);
    }

    #[test]
    fn file_internal_indexes_separate_installed_and_overlay_sources() {
        let installed = installed();
        let overlay = LayeredOpenSource::Overlay { file_id: 137 };
        assert_eq!(installed.file_internal_index(137), Ok(137));
        assert_eq!(overlay.file_internal_index(137), Ok((1 << 63) | 137));
        assert_eq!(installed.file_internal_index(138), Err(STATUS_DATA_ERROR));
        assert_eq!(overlay.file_internal_index(138), Ok((1 << 63) | 138));
        assert_eq!(overlay.file_internal_index(1 << 63), Err(STATUS_DATA_ERROR));
        assert_eq!(overlay.file_internal_index(0), Err(STATUS_DATA_ERROR));
        assert_eq!(
            LayeredOpenSource::Overlay { file_id: 0 }.file_internal_index(0),
            Err(STATUS_DATA_ERROR)
        );
    }

    #[test]
    fn overlay_file_index_uses_stable_node_identity_across_distinct_open_handles() {
        let first = LayeredOpenSource::Overlay { file_id: 41 };
        let second = LayeredOpenSource::Overlay { file_id: 42 };
        let zero = LayeredOpenSource::Overlay { file_id: 0 };
        assert_eq!(first.file_internal_index(137), Ok((1 << 63) | 137));
        assert_eq!(second.file_internal_index(137), Ok((1 << 63) | 137));
        assert_eq!(zero.file_internal_index(137), Ok((1 << 63) | 137));
    }

    #[test]
    fn source_selection_is_retained_across_lookup() {
        let mut table = LayeredOpenTable::<2>::new();
        let name: alloc::vec::Vec<u16> = "reactos\\Fonts\\Arial.ttf".encode_utf16().collect();
        let fat = table.insert(10, installed(), &name).unwrap();
        let overlay = table
            .insert(
                11,
                LayeredOpenSource::Overlay { file_id: 99 },
                &[b'x' as u16],
            )
            .unwrap();
        assert_eq!(table.get(fat, 10).unwrap().source, installed());
        assert_eq!(table.get(fat, 10).unwrap().name, name.as_slice());
        assert_eq!(
            table.get(overlay, 11),
            Ok(LayeredOpenRecord {
                source: LayeredOpenSource::Overlay { file_id: 99 },
                name: &[b'x' as u16]
            })
        );
    }

    #[test]
    fn volume_file_keeps_its_own_generation_and_is_not_a_named_file() {
        let mut table = LayeredOpenTable::<1>::new();
        let volume = table.insert(17, LayeredOpenSource::Volume, &[]).unwrap();
        assert_eq!(table.get(volume, 17).unwrap().source, LayeredOpenSource::Volume);
        assert_eq!(table.get(volume, 17).unwrap().name, &[]);
        assert_eq!(
            LayeredOpenSource::Volume.file_internal_index(1),
            Err(STATUS_DATA_ERROR),
        );
        assert_eq!(table.release(volume, 17), Ok(LayeredOpenSource::Volume));
        let next = table.insert(18, LayeredOpenSource::Volume, &[]).unwrap();
        assert_ne!(volume, next);
        assert_eq!(table.get(volume, 17), Err(STATUS_INVALID_HANDLE));
        assert_eq!(table.get(next, 18).unwrap().source, LayeredOpenSource::Volume);
    }

    #[test]
    fn reservation_retains_identity_until_source_is_known() {
        let mut table = LayeredOpenTable::<1>::new();
        let mut name = alloc::vec![b'a' as u16];
        let reserved = table.reserve(17, &name).unwrap();
        name[0] = b'b' as u16;
        assert_eq!(table.get(reserved, 17), Err(STATUS_INVALID_HANDLE));
        assert_eq!(table.release(reserved, 17), Err(STATUS_INVALID_HANDLE));
        assert_eq!(table.reserve(18, &name), Err(STATUS_INSUFFICIENT_RESOURCES));
        assert_eq!(
            table.finish(reserved, 18, installed()),
            Err(STATUS_INVALID_HANDLE)
        );
        table
            .finish(reserved, 17, LayeredOpenSource::Overlay { file_id: 29 })
            .unwrap();
        assert_eq!(table.get(reserved, 17).unwrap().name, &[b'a' as u16]);
        assert_eq!(
            table.finish(reserved, 17, installed()),
            Err(STATUS_INVALID_HANDLE)
        );
        assert_eq!(table.cancel(reserved, 17), Err(STATUS_INVALID_HANDLE));
        assert_eq!(
            table.release(reserved, 17),
            Ok(LayeredOpenSource::Overlay { file_id: 29 })
        );
    }

    #[test]
    fn canceled_reservation_fences_stale_context() {
        let mut table = LayeredOpenTable::<1>::new();
        let first = table.reserve(17, &[b'a' as u16]).unwrap();
        assert_eq!(table.cancel(first, 18), Err(STATUS_INVALID_HANDLE));
        table.cancel(first, 17).unwrap();
        let second = table.reserve(17, &[b'b' as u16]).unwrap();
        assert_ne!(first, second);
        assert_eq!(
            table.finish(first, 17, installed()),
            Err(STATUS_INVALID_HANDLE)
        );
        table.finish(second, 17, installed()).unwrap();
        assert_eq!(table.get(second, 17).unwrap().name, &[b'b' as u16]);
    }

    #[test]
    fn lazy_table_retains_generation_fence_after_reuse() {
        let mut table = LayeredOpenTable::<1>::new();
        assert!(table.slots.is_empty());
        let first = table.insert(7, installed(), &[b'a' as u16]).unwrap();
        assert_eq!(table.slots.len(), 1);
        assert_eq!(table.release(first, 7), Ok(installed()));
        let second = table.insert(7, installed(), &[b'b' as u16]).unwrap();
        assert_ne!(first, second);
        assert_eq!(table.get(first, 7), Err(STATUS_INVALID_HANDLE));
        assert_eq!(table.get(second, 7).unwrap().name, &[b'b' as u16]);
    }

    #[test]
    fn stale_and_cross_file_contexts_cannot_resolve_or_release() {
        let mut table = LayeredOpenTable::<1>::new();
        let first = table.insert(10, installed(), &[b'a' as u16]).unwrap();
        assert_eq!(table.get(first, 11), Err(STATUS_INVALID_HANDLE));
        assert_eq!(table.release(first, 11), Err(STATUS_INVALID_HANDLE));
        assert_eq!(table.release(first, 10), Ok(installed()));
        assert_eq!(table.get(first, 10), Err(STATUS_INVALID_HANDLE));
        let second = table
            .insert(
                11,
                LayeredOpenSource::Overlay { file_id: 99 },
                &[b'b' as u16],
            )
            .unwrap();
        assert_ne!(first, second);
        assert_eq!(table.get(first, 10), Err(STATUS_INVALID_HANDLE));
        assert_eq!(table.get(second, 10), Err(STATUS_INVALID_HANDLE));
        assert_eq!(
            table.get(second, 11),
            Ok(LayeredOpenRecord {
                source: LayeredOpenSource::Overlay { file_id: 99 },
                name: &[b'b' as u16]
            })
        );
        assert_eq!(
            table.release(second, 11),
            Ok(LayeredOpenSource::Overlay { file_id: 99 })
        );
        assert_eq!(table.release(second, 11), Err(STATUS_INVALID_HANDLE));
    }

    #[test]
    fn file_identity_lookup_is_generation_exact() {
        let mut table = LayeredOpenTable::<1>::new();
        let first = table.insert(10, installed(), &[b'a' as u16]).unwrap();
        assert_eq!(table.get_by_file_id(10).unwrap().0, first);
        table.release(first, 10).unwrap();
        assert_eq!(table.get_by_file_id(10), Err(STATUS_INVALID_HANDLE));
        let second = table.insert(11, installed(), &[b'b' as u16]).unwrap();
        assert_ne!(first, second);
        assert_eq!(table.get_by_file_id(10), Err(STATUS_INVALID_HANDLE));
        assert_eq!(table.get_by_file_id(11).unwrap().0, second);
    }

    #[test]
    fn immutable_extent_requires_exact_installed_open_generation_not_name() {
        let mut table = LayeredOpenTable::<2>::new();
        let name = [b'a' as u16];
        let installed_context = table.insert(10, installed(), &name).unwrap();
        assert_eq!(table.immutable_installed_file_extent(installed_context, 10), Some(4096));
        assert_eq!(table.immutable_installed_file_extent(installed_context, 11), None);

        // A later overlay open under the same name must not change the retained installed File.
        let overlay = table
            .insert(11, LayeredOpenSource::Overlay { file_id: 88 }, &name)
            .unwrap();
        assert_eq!(table.immutable_installed_file_extent(installed_context, 10), Some(4096));
        assert_eq!(table.immutable_installed_file_extent(overlay, 11), None);

        table.release(installed_context, 10).unwrap();
        let replacement = table.insert(10, installed(), &name).unwrap();
        assert_ne!(installed_context, replacement);
        assert_eq!(table.immutable_installed_file_extent(installed_context, 10), None);
        assert_eq!(table.immutable_installed_file_extent(replacement, 10), Some(4096));
    }

    #[test]
    fn relative_child_name_stays_beneath_retained_parent() {
        let mut output = [0u16; 32];
        let root =
            join_layered_relative_name_into(&[b'\\' as u16], &[b'a' as u16], &mut output).unwrap();
        assert_eq!(&output[..root], &[b'\\' as u16, b'a' as u16]);
        let nested = join_layered_relative_name_into(
            &[b'\\' as u16, b'a' as u16],
            &[b'B' as u16],
            &mut output,
        )
        .unwrap();
        assert_eq!(
            &output[..nested],
            &[b'\\' as u16, b'a' as u16, b'\\' as u16, b'B' as u16]
        );
        assert_eq!(
            join_layered_relative_name_into(
                &[b'a' as u16],
                &[b'.' as u16, b'.' as u16],
                &mut output
            ),
            Err(STATUS_OBJECT_NAME_INVALID)
        );
        assert_eq!(
            join_layered_relative_name_into(
                &[b'a' as u16],
                &[b'\\' as u16, b'b' as u16],
                &mut output
            ),
            Err(STATUS_OBJECT_NAME_INVALID)
        );
        assert_eq!(
            join_layered_relative_name_into(&[b'a' as u16], &[b'b' as u16], &mut output[..1]),
            Err(STATUS_OBJECT_NAME_INVALID)
        );
    }

    #[test]
    fn full_table_rejects_open_without_disturbing_existing_source() {
        let mut table = LayeredOpenTable::<1>::new();
        let first = table.insert(10, installed(), &[b'a' as u16]).unwrap();
        assert_eq!(
            table.insert(
                11,
                LayeredOpenSource::Overlay { file_id: 99 },
                &[b'b' as u16]
            ),
            Err(STATUS_INSUFFICIENT_RESOURCES)
        );
        assert_eq!(table.get(first, 10).unwrap().source, installed());
    }

    #[test]
    fn captured_name_survives_caller_mutation_and_slot_reuse() {
        let mut table = LayeredOpenTable::<1>::new();
        let mut name = alloc::vec![b'A' as u16, b'.' as u16, b'T' as u16];
        let first = table.insert(10, installed(), &name).unwrap();
        name[0] = b'B' as u16;
        assert_eq!(
            table.get(first, 10).unwrap().name,
            &[b'A' as u16, b'.' as u16, b'T' as u16]
        );
        table.release(first, 10).unwrap();
        let second = table.insert(11, installed(), &name).unwrap();
        assert_eq!(table.get(first, 10), Err(STATUS_INVALID_HANDLE));
        assert_eq!(table.get(second, 11).unwrap().name, name.as_slice());
    }

    #[test]
    fn oversized_name_does_not_allocate_or_mutate_a_slot() {
        let mut table = LayeredOpenTable::<1>::new();
        let long_name = [b'x' as u16; LAYERED_OPEN_NAME_CAP + 1];
        assert_eq!(
            table.insert(10, installed(), &long_name),
            Err(STATUS_OBJECT_NAME_INVALID)
        );
        let opened = table.insert(10, installed(), &[b'a' as u16]).unwrap();
        assert_eq!(table.get(opened, 10).unwrap().name, &[b'a' as u16]);
    }
}
