//! Checked namespace captures and exact Directory body references shared by object admission.

use super::*;

/// A name either resolves to an existing object or owns a checked parent descriptor for
/// `ObAssignSecurity`. `identity` is the parent's generation when it was checked.
pub(super) enum NamedDirectoryAdmission {
    Existing(usize),
    Create {
        parent: usize,
        identity: u64,
        descriptor: Vec<u8>,
    },
}

impl ExecNtHandler {
    /// `ObpLookupObjectName` (`ob/obname.c`) of `(root, path)`: check every traversed Directory
    /// and, before a new name is inserted, the parent's CREATE_OBJECT right, using the captured
    /// caller subject. An existing object requires traversal but no create right, and a missing
    /// one is an error unless the caller means to `insert` it. Only a caller that names a symbolic
    /// link itself does not follow the final one (`ObpParseSymbolicLink`).
    pub(super) fn admit_named_object_directory(
        &mut self,
        caller: nt_process::native_handle::NativeHandleCaller,
        root: usize,
        path: &[u8],
        follow_final_link: bool,
        case_insensitive: bool,
        attributes: u32,
        insert: bool,
    ) -> Result<NamedDirectoryAdmission, u32> {
        const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
        const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
        let _durable = allocator::enter_durable();
        self.follow_driver_links();
        let mut subject = nt_user_host::native_caller_subject::NativeCallerSubject::capture(
            &self.pm, &mut self.token_store, caller,
        )?;
        let admission = (|| {
            let tokens = subject.resolve(&self.token_store)?;
            let mode = if attributes & 0x400 != 0 {
                nt_security::ProcessorMode::UserMode // OBJ_FORCE_ACCESS_CHECK
            } else {
                subject.mode()
            };
            let mut privilege = [nt_security::PrivilegeAdjustment {
                luid: nt_security::Luid::new(23), // SeChangeNotifyPrivilege
                attributes: 0,
            }];
            let traverse_bypass = tokens.check_privileges(&mut privilege, true, mode);
            let check = |index, access| {
                let decision = nt_security::authorize_directory_open(
                    &tokens, self.directory_security_descriptor(index)?, access, mode,
                )?;
                if decision.status == 0 {
                    return Ok(());
                }
                self.trace_access_denied(crate::access_denial_trace::DeniedObject::Directory,
                    path.iter().map(|&byte| u16::from(byte)), access,
                    decision.granted_access, decision.status);
                Err(decision.status)
            };
            let check_traverse = |index| {
                if traverse_bypass {
                    return self.directory_security_descriptor(index).map(|_| ());
                }
                check(index, DIRECTORY_TRAVERSE_ACCESS)
            };
            if let Some(index) = self.obj_resolve_authorized_case(
                path, root, follow_final_link, case_insensitive, check_traverse,
            )? {
                return Ok(NamedDirectoryAdmission::Existing(index));
            }
            let leaf = path.rsplit(|&byte| byte == b'\\').next().unwrap_or(&[]);
            let parent_path = &path[..path.len() - leaf.len()];
            let parent = if parent_path.iter().all(|&byte| byte == b'\\') {
                if path.first() == Some(&b'\\') { 0 } else { root }
            } else {
                self.obj_resolve_authorized_case(
                    parent_path, root, true, case_insensitive, check_traverse,
                )?.ok_or(STATUS_OBJECT_PATH_NOT_FOUND)?
            };
            check_traverse(parent)?;
            if !insert {
                return Err(STATUS_OBJECT_NAME_NOT_FOUND);
            }
            check(parent, DIRECTORY_CREATE_OBJECT_ACCESS)?;
            let descriptor = self.directory_security_descriptor(parent)?;
            let mut owned = Vec::new();
            owned.try_reserve_exact(descriptor.len())
                .map_err(|_| nt_process::STATUS_INSUFFICIENT_RESOURCES)?;
            owned.extend_from_slice(descriptor);
            Ok(NamedDirectoryAdmission::Create {
                parent,
                identity: self.obj_ns[parent].identity,
                descriptor: owned,
            })
        })();
        subject.release(&mut self.token_store)?;
        admission
    }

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
