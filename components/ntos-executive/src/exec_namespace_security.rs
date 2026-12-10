//! Checked namespace captures and exact Directory body references shared by object admission.

use super::*;

impl ExecNtHandler {
    pub(super) fn capture_named_creator_security_descriptor(
        &mut self,
        address: u64,
    ) -> Result<Vec<u8>, u32> {
        let _durable = allocator::enter_durable();
        self.capture_user_security_descriptor(address)
    }

    pub(super) fn directory_security_descriptor(&self, index: usize) -> Result<&[u8], u32> {
        let entry = self.obj_ns.get(index).ok_or(0xC000_0008u32)?;
        if !entry.is_live() || entry.kind != OBJ_KIND_DIRECTORY {
            return Err(0xC000_0024);
        }
        self.directory_security
            .iter()
            .find(|record| record.identity == entry.identity)
            .map(|record| record.descriptor.as_slice())
            .ok_or(0xC000_0022)
    }

    /// The descriptor of the Directory at `(root, parent_path)` into which an object is inserted,
    /// as `ObInsertObject` reads `ObjectNameInfo->Directory` (`ob/obhandle.c:3183-3188`). `root`
    /// is a Directory handle in `caller`'s table; `parent_path` is lower-case ASCII.
    pub(crate) fn created_object_parent_descriptor(
        &self,
        caller: nt_process::native_handle::NativeHandleCaller,
        root: u64,
        parent_path: &[u8],
    ) -> Result<Vec<u8>, u32> {
        const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
        let _durable = allocator::enter_durable();
        let (root, parent_path) =
            self.native_directory_root_and_path(caller, root, parent_path)?;
        let parent = if parent_path.is_empty() || parent_path.iter().all(|&byte| byte == b'\\') {
            root
        } else {
            self.obj_resolve(parent_path, root).ok_or(STATUS_OBJECT_PATH_NOT_FOUND)?
        };
        let descriptor = self.directory_security_descriptor(parent)?;
        let mut owned = Vec::new();
        owned
            .try_reserve_exact(descriptor.len())
            .map_err(|_| 0xC000_009Au32)?;
        owned.extend_from_slice(descriptor);
        Ok(owned)
    }

    pub(super) fn prepare_namespace_directory_references(
        &self,
        indices: [Option<usize>; 3],
    ) -> Result<Vec<(usize, u64)>, u32> {
        let _durable = allocator::enter_durable();
        let mut references = Vec::new();
        references
            .try_reserve_exact(3)
            .map_err(|_| 0xC000_009Au32)?;
        for index in indices.into_iter().flatten() {
            if references.iter().any(|&(owned, _)| owned == index) {
                continue;
            }
            let identity = self.obj_ns[index].identity;
            let record = self
                .directory_security
                .iter()
                .find(|record| record.identity == identity)
                .ok_or(0xC000_0022u32)?;
            record.references.checked_add(1).ok_or(0xC000_009Au32)?;
            references.push((index, identity));
        }
        Ok(references)
    }

    pub(super) fn retain_namespace_directory_references(&mut self, references: &[(usize, u64)]) {
        for &(_, identity) in references {
            self.directory_security
                .iter_mut()
                .find(|record| record.identity == identity)
                .expect("prevalidated directory body reference")
                .references += 1;
        }
    }

    pub(super) fn release_namespace_directory_references(&mut self, references: &[(usize, u64)]) {
        for &(index, identity) in references {
            let record = self
                .directory_security
                .iter_mut()
                .find(|record| record.identity == identity)
                .expect("retained exact directory body and descriptor");
            record.references = record
                .references
                .checked_sub(1)
                .expect("one namespace admission reference release");
            self.release_directory_namespace_reference(identity);
            self.retire_directory_security_body(index, identity);
        }
    }

    pub(super) fn native_directory_root_and_path<'a>(
        &self,
        caller: nt_process::native_handle::NativeHandleCaller,
        root: u64,
        path: &'a [u8],
    ) -> Result<(usize, &'a [u8]), u32> {
        if root == 0 {
            return if path.first() == Some(&b'\\') {
                Ok((0, path))
            } else {
                Err(0xC000_0033)
            };
        }
        if path.first() == Some(&b'\\') {
            return Err(0xC000_0033);
        }
        let identity = self
            .pm
            .lookup_native_object_directory_handle(caller, root, 0)?;
        Ok((self.directory_namespace_index_for_identity(identity)?, path))
    }

    pub(super) fn obj_resolve_authorized(
        &self,
        path: &[u8],
        root_idx: usize,
        follow_final_link: bool,
        traverse: impl FnMut(usize) -> Result<(), u32>,
    ) -> Result<Option<usize>, u32> {
        self.obj_resolve_authorized_case(path, root_idx, follow_final_link, true, traverse)
    }

    pub(super) fn obj_resolve_authorized_case(
        &self,
        path: &[u8],
        root_idx: usize,
        follow_final_link: bool,
        case_insensitive: bool,
        mut traverse: impl FnMut(usize) -> Result<(), u32>,
    ) -> Result<Option<usize>, u32> {
        const SYMLINK_LIMIT: u32 = 32;
        let mut components = Self::object_path_components(path);
        let mut cur = if path.first() == Some(&b'\\') {
            0
        } else {
            root_idx
        };
        let mut index = 0usize;
        let mut hops = 0u32;
        while index < components.len() {
            let Some(cur_entry) = self.obj_ns.get(cur) else {
                return Ok(None);
            };
            if !cur_entry.is_live() || cur_entry.kind != OBJ_KIND_DIRECTORY {
                return Ok(None);
            }
            traverse(cur)?;
            let Some(child) = self.obj_child_case(cur, &components[index], case_insensitive) else {
                return Ok(None);
            };
            let Some(entry) = self.obj_ns.get(child) else {
                return Ok(None);
            };
            if !entry.is_live() {
                return Ok(None);
            }
            let final_component = index + 1 == components.len();
            if entry.kind == OBJ_KIND_SYMBOLIC_LINK && (!final_component || follow_final_link) {
                hops += 1;
                if hops > SYMLINK_LIMIT {
                    return Ok(None);
                }
                let target = entry.target();
                let target_absolute = target.first() == Some(&b'\\');
                let mut rebuilt = Self::object_path_components(target);
                rebuilt.extend(components[index + 1..].iter().cloned());
                components = rebuilt;
                cur = if target_absolute {
                    0
                } else if entry.parent == OBJ_PARENT_ROOT {
                    0
                } else {
                    entry.parent
                };
                index = 0;
                continue;
            }
            cur = child;
            index += 1;
        }
        Ok(Some(cur))
    }
}
