//! Captured directory admission and exact namespace security ownership.

use super::*;

pub(crate) struct DirectorySecurityRecord {
    pub(super) identity: u64,
    pub(super) descriptor: Vec<u8>,
    pub(super) references: u32,
}

impl DirectorySecurityRecord {
    pub(super) fn identity(&self) -> u64 {
        self.identity
    }
}

/// Where the directory is found.
enum DirectoryPlace {
    Named { parent: usize, parent_identity: u64, leaf: Vec<u8> },
    /// A private namespace; `None` when an existing one is opened.
    Private(Option<nt_object_manager::private_namespace::Boundary>),
}

pub(crate) struct DirectorySecurityAdmission {
    subject: nt_user_host::native_caller_subject::NativeCallerSubject,
    place: DirectoryPlace,
    references: Vec<(usize, u64)>,
    existing: Option<(usize, u64)>,
    descriptor: Option<Vec<u8>>,
    pub(super) handle_attributes: u32,
    pub(super) granted_access: u32,
    pub(super) opened_existing: bool,
    case_insensitive: bool,
    permanent: bool,
    released: bool,
}

impl DirectorySecurityAdmission {
    pub(super) fn caller(&self) -> nt_process::native_handle::NativeHandleCaller {
        self.subject.caller()
    }

    pub(super) fn existing_identity(&self) -> Option<u64> {
        self.existing.map(|(_, identity)| identity)
    }

    /// `None` for a directory without a name.
    pub(super) fn parent_and_leaf(&self) -> Option<(usize, &[u8])> {
        match &self.place {
            DirectoryPlace::Named { parent, leaf, .. } => Some((*parent, leaf)),
            DirectoryPlace::Private(_) => None,
        }
    }

    pub(super) fn case_insensitive(&self) -> bool { self.case_insensitive }
}

static ACCESS_CHECKS: AtomicU64 = AtomicU64::new(0);
static ACCESS_DENIALS: AtomicU64 = AtomicU64::new(0);
static PRIVILEGES_USED: AtomicU64 = AtomicU64::new(0);
static PRIVILEGE_DENIALS: AtomicU64 = AtomicU64::new(0);

fn access_audit(result: &nt_security::AccessCheckResult) {
    ACCESS_CHECKS.fetch_add(1, Ordering::Relaxed);
    ACCESS_DENIALS.fetch_add(u64::from(result.status != 0), Ordering::Relaxed);
    PRIVILEGES_USED.fetch_add(result.privileges_used.len() as u64, Ordering::Relaxed);
}

fn privilege(
    subject: &nt_security::CapturedSubjectTokens<'_>,
    mode: nt_security::ProcessorMode,
    luid: u32,
) -> bool {
    let mut required = [nt_security::PrivilegeAdjustment {
        luid: nt_security::Luid::new(luid),
        attributes: 0,
    }];
    let granted = subject.check_privileges(&mut required, true, mode);
    PRIVILEGES_USED.fetch_add(
        u64::from(required[0].attributes & nt_security::SE_PRIVILEGE_USED_FOR_ACCESS != 0),
        Ordering::Relaxed,
    );
    PRIVILEGE_DENIALS.fetch_add(u64::from(!granted), Ordering::Relaxed);
    granted
}

fn assignment_audit(audit: nt_security::SecurityAssignmentAudit) {
    for decision in [audit.security, audit.restore].into_iter().flatten() {
        let granted = decision == nt_security::SecurityAssignmentPrivilegeOutcome::Granted;
        PRIVILEGES_USED.fetch_add(u64::from(granted), Ordering::Relaxed);
        PRIVILEGE_DENIALS.fetch_add(u64::from(!granted), Ordering::Relaxed);
    }
}

/// The descriptor of a directory about to be created, and the access its creator's handle gets.
fn secure_new_directory(
    subject: &nt_security::CapturedSubjectTokens<'_>,
    creator: Option<&[u8]>,
    parent: Option<&[u8]>,
    desired_access: u32,
    mode: nt_security::ProcessorMode,
) -> Result<(Vec<u8>, u32), u32> {
    let mut audit = nt_security::SecurityAssignmentAudit::default();
    let assigned =
        nt_security::assign_directory_security(subject, creator, parent, mode, &mut audit);
    assignment_audit(audit);
    let descriptor = assigned?;
    let mut privilege_audit = None;
    let granted = nt_security::prepare_object_creation_grant(
        subject,
        desired_access,
        &nt_security::DIRECTORY_GENERIC_MAPPING,
        mode,
        &mut privilege_audit,
    );
    if let Some(audit) = privilege_audit {
        PRIVILEGES_USED.fetch_add(
            u64::from(audit.attributes & nt_security::SE_PRIVILEGE_USED_FOR_ACCESS != 0),
            Ordering::Relaxed,
        );
        PRIVILEGE_DENIALS.fetch_add(u64::from(!audit.granted), Ordering::Relaxed);
    }
    Ok((descriptor, granted?))
}

pub(super) fn capture_boot_protection_mode(bytes: &[u8]) -> Result<u32, u32> {
    nt_hive_core::boot_object_protection_mode_from_image(bytes).map_err(|error| match error {
        nt_hive_core::BootObjectPolicyError::Image(_)
        | nt_hive_core::BootObjectPolicyError::Selection(_) => 0xC000_014C,
        nt_hive_core::BootObjectPolicyError::InvalidProtectionMode => 0xC000_0024,
    })
}

pub(super) fn prepare_boot_directory_security(
    pm: &nt_process::ProcessManager,
    tokens: &mut nt_security::TokenStore,
    namespace: &[ObjEntry],
    protection_mode: u32,
) -> Result<Vec<DirectorySecurityRecord>, u32> {
    let _durable = allocator::enter_durable();
    let identity = pm.initial_system_identity().ok_or(0xC000_0008u32)?;
    if !pm.validate_initial_system_caller(identity) {
        return Err(0xC000_0008);
    }
    let primary = pm
        .process_primary_token(identity.process_id())
        .ok_or(0xC000_007Cu32)?;
    let client = pm
        .thread_impersonation(identity.thread_id())
        .map(|context| nt_security::SubjectClientIdentity {
            token: context.token,
            level: context.level,
        });
    let mut captured = nt_security::CapturedSubjectContext::capture(
        tokens,
        primary,
        client,
        u64::from(identity.process_id()),
    )?;
    let result = (|| {
        let subject = captured.resolve(tokens)?;
        let mut records = Vec::new();
        records
            .try_reserve_exact(namespace.len())
            .map_err(|_| 0xC000_009Au32)?;
        for entry in namespace
            .iter()
            .filter(|entry| entry.kind == OBJ_KIND_DIRECTORY)
        {
            let mut audit = nt_security::SecurityAssignmentAudit::default();
            let assigned = if entry.parent == OBJ_PARENT_ROOT || entry.name().eq_ignore_ascii_case(b"device") {
                nt_security::assign_object_directory_root_security(&subject, &mut audit)
            } else if entry.name().eq_ignore_ascii_case(b"global??") {
                nt_security::assign_dos_devices_directory_security(
                    &subject,
                    protection_mode,
                    &mut audit,
                )
            } else if entry.name().eq_ignore_ascii_case(b"security") {
                nt_security::assign_security_directory_security(&subject, &mut audit)
            } else if [b"objecttypes".as_slice(), b"driver", b"filesystem", b"windows", b"kernelobjects"]
                .iter().any(|name| entry.name().eq_ignore_ascii_case(name)) {
                nt_security::assign_directory_security(
                    &subject,
                    None,
                    None,
                    nt_security::ProcessorMode::KernelMode,
                    &mut audit,
                )
            } else if entry.name().eq_ignore_ascii_case(b"windowstations") {
                let parent = namespace.get(entry.parent).ok_or(0xC000_0008u32)?;
                if !parent.name().eq_ignore_ascii_case(b"windows") || parent.parent != 0 {
                    return Err(0xC000_0008);
                }
                let inherited = records
                    .iter()
                    .find(|record: &&DirectorySecurityRecord| record.identity == parent.identity)
                    .ok_or(0xC000_0008u32)?;
                nt_security::assign_directory_security(
                    &subject,
                    None,
                    Some(&inherited.descriptor),
                    nt_security::ProcessorMode::KernelMode,
                    &mut audit,
                )
            } else {
                return Err(0xC000_00BB);
            };
            assignment_audit(audit);
            records.push(DirectorySecurityRecord {
                identity: entry.identity,
                descriptor: assigned?,
                references: 0,
            });
        }
        Ok(records)
    })();
    captured.release(tokens)?;
    result
}

/// The descriptors of the symbolic links created during boot, as `(entry identity, descriptor)`.
/// ReactOS names the DosDevices protection for `\DosDevices` (`ob/obname.c:269`), the unrestricted
/// public default for `\SystemRoot` (`ex/init.c:167`), and the public default for the volume
/// aliases, which `IoCreateSymbolicLink` creates.
pub(super) fn prepare_boot_symbolic_link_security(
    pm: &nt_process::ProcessManager,
    tokens: &mut nt_security::TokenStore,
    namespace: &[ObjEntry],
    directories: &[DirectorySecurityRecord],
    protection_mode: u32,
) -> Result<Vec<(u64, Vec<u8>)>, u32> {
    let _durable = allocator::enter_durable();
    let mut records = Vec::new();
    for link in namespace.iter().filter(|entry| entry.kind == OBJ_KIND_SYMBOLIC_LINK) {
        let parent = namespace.get(link.parent).ok_or(0xC000_0008u32)?;
        let parent_descriptor = directories.iter()
            .find(|record| record.identity == parent.identity)
            .ok_or(0xC000_0008u32)?;
        let creator = if link.parent == 0 && link.name().eq_ignore_ascii_case(b"dosdevices") {
            nt_security::dos_devices_security_descriptor(protection_mode)?
        } else if link.parent == 0 && link.name().eq_ignore_ascii_case(b"systemroot") {
            nt_security::public_default_unrestricted_security_descriptor()?
        } else {
            nt_security::public_default_security_descriptor()?
        };
        let descriptor = nt_user_host::ps_object_security::assign_system_named_object_security(
            nt_security::NamedObjectType::SymbolicLink, pm, tokens, Some(&creator),
            &parent_descriptor.descriptor)?;
        records.try_reserve(1).map_err(|_| 0xC000_009Au32)?;
        records.push((link.identity, descriptor));
    }
    Ok(records)
}

/// Seed the permanent ReactOS-compatible null-handle object from the same captured boot
/// subject and its exact parent directory descriptor. Named opens use this descriptor.
pub(super) fn prepare_boot_default_keyed_event_security(
    pm: &nt_process::ProcessManager,
    tokens: &mut nt_security::TokenStore,
    namespace: &[ObjEntry],
    directories: &[DirectorySecurityRecord],
) -> Result<Vec<(u64, Vec<u8>)>, u32> {
    let _durable = allocator::enter_durable();
    let event = namespace.iter().find(|entry|
        entry.kind == OBJ_KIND_KEYED_EVENT
            && entry.name() == nt_user_host::keyed_event::DEFAULT_KEYED_EVENT_LEAF
            && entry.permanent
            && namespace.get(entry.parent).is_some_and(|parent|
                parent.parent == 0 && parent.name() == b"KernelObjects"))
        .ok_or(0xC000_0008u32)?;
    let parent = namespace.get(event.parent).ok_or(0xC000_0008u32)?;
    let parent_descriptor = directories.iter()
        .find(|record| record.identity == parent.identity)
        .ok_or(0xC000_0008u32)?;
    let identity = pm.initial_system_identity().ok_or(0xC000_0008u32)?;
    if !pm.validate_initial_system_caller(identity) { return Err(0xC000_0008); }
    let primary = pm.process_primary_token(identity.process_id()).ok_or(0xC000_007Cu32)?;
    let client = pm.thread_impersonation(identity.thread_id()).map(|context|
        nt_security::SubjectClientIdentity { token: context.token, level: context.level });
    let mut captured = nt_security::CapturedSubjectContext::capture(
        tokens, primary, client, u64::from(identity.process_id()))?;
    let result = (|| {
        let subject = captured.resolve(tokens)?;
        let mut audit = nt_security::SecurityAssignmentAudit::default();
        let descriptor = nt_security::assign_keyed_event_security(
            &subject, None, Some(&parent_descriptor.descriptor),
            nt_security::ProcessorMode::KernelMode, &mut audit)?;
        assignment_audit(audit);
        Ok(alloc::vec![(event.identity, descriptor)])
    })();
    captured.release(tokens)?;
    result
}

impl ExecNtHandler {
    pub(super) fn query_directory_object_security(
        &self,
        caller: nt_process::native_handle::NativeHandleCaller,
        handle: u64,
        required_access: u32,
        security_information: u32,
    ) -> Result<Vec<u8>, u32> {
        let identity = self
            .pm
            .lookup_native_object_directory_handle(caller, handle, required_access)?;
        let index = self.directory_namespace_index_for_identity(identity)?;
        nt_security::query_security_descriptor_bytes(
            self.directory_security_descriptor(index)?,
            security_information,
        )
    }

    pub(super) fn set_directory_object_security(
        &mut self,
        caller: nt_process::native_handle::NativeHandleCaller,
        handle: u64,
        required_access: u32,
        security_information: u32,
        modification: &[u8],
    ) -> Result<(), u32> {
        let _durable = allocator::enter_durable();
        let identity = self
            .pm
            .lookup_native_object_directory_handle(caller, handle, required_access)?;
        let index = self.directory_namespace_index_for_identity(identity)?;
        let updated = nt_security::set_security_descriptor_bytes(
            self.directory_security_descriptor(index)?,
            security_information,
            modification,
        )?;
        // The namespace body and descriptor share the exact generation identity. Recheck it
        // before replacing the descriptor, so a stale handle cannot write a later body.
        if self.obj_ns.get(index).map(|entry| entry.identity) != Some(identity) {
            return Err(nt_process::STATUS_INVALID_HANDLE);
        }
        let record = self
            .directory_security
            .iter_mut()
            .find(|record| record.identity == identity)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        record.descriptor = updated;
        Ok(())
    }

    /// `provider_creator` is a self-relative creator descriptor a provider uploaded; it is
    /// validated here exactly like a descriptor captured from client memory.
    pub(super) fn prepare_directory_object_security(
        &mut self,
        captured: &CapturedNamedObjectAttributes,
        caller: nt_process::native_handle::NativeHandleCaller,
        desired_access: u32,
        create: bool,
        provider_creator: Option<Vec<u8>>,
    ) -> Result<DirectorySecurityAdmission, u32> {
        let _durable = allocator::enter_durable();
        let attributes = nt_object_manager::directory::admit_directory_object_attributes(
            captured.attributes,
            caller.mode(),
        )
        .map_err(|status| status.0 as u32)?;
        let handle_attributes = attributes & (nt_process::native_handle::OBJ_KERNEL_HANDLE | 0x2);
        let case_insensitive = named_objects::name_ignores_case(OBJ_KIND_DIRECTORY, attributes);
        let mut subject = nt_user_host::native_caller_subject::NativeCallerSubject::capture(
            &self.pm,
            &mut self.token_store,
            caller,
        )?;
        let result = (|| {
            let creator = if let Some(bytes) = provider_creator {
                nt_security::validate_security_descriptor_bytes(&bytes)?;
                Some(bytes)
            } else if captured.security_descriptor != 0 {
                Some(self.capture_named_creator_security_descriptor(captured.security_descriptor)?)
            } else {
                None
            };
            let tokens = subject.resolve(&self.token_store)?;
            let mode = subject.mode();
            let access_mode = if captured.attributes & 0x400 != 0 {
                nt_security::ProcessorMode::UserMode
            } else {
                mode
            };
            let permanent = captured.attributes & OBJ_PERMANENT != 0;
            if create && permanent && !privilege(&tokens, mode, 16) {
                return Err(0xC000_0061);
            }
            let traverse_bypass = privilege(&tokens, access_mode, 23); // SeChangeNotifyPrivilege
            let path = captured.path().ok_or(0xC000_0033u32)?;
            let (root, path) = self.native_directory_root_and_path(caller, captured.root, path)?;
            let (parent_path, leaf) = match path.iter().rposition(|&byte| byte == b'\\') {
                Some(position) => (&path[..position], &path[position + 1..]),
                None => (&[][..], path),
            };
            let check = |index| {
                let descriptor = self.directory_security_descriptor(index)?;
                if traverse_bypass {
                    return Ok(());
                }
                let result = nt_security::authorize_directory_open(
                    &tokens,
                    descriptor,
                    DIRECTORY_TRAVERSE_ACCESS,
                    access_mode,
                )?;
                access_audit(&result);
                if result.status != 0 {
                    self.trace_access_denied(crate::access_denial_trace::DeniedObject::Directory, path.iter().map(|&byte| u16::from(byte)),
                        DIRECTORY_TRAVERSE_ACCESS, result.granted_access, result.status);
                    Err(result.status)
                } else {
                    Ok(())
                }
            };
            let parent = if parent_path.iter().all(|&byte| byte == b'\\') {
                if path.first() == Some(&b'\\') {
                    0
                } else {
                    root
                }
            } else {
                self.obj_resolve_authorized_case(parent_path, root, true, case_insensitive, check)?
                    .ok_or(0xC000_003Au32)?
            };
            check(parent)?;
            let parent_descriptor = self.directory_security_descriptor(parent)?;
            let existing = self.obj_resolve_authorized_case(path, root, true, case_insensitive, check)?;
            let (descriptor, granted_access, opened_existing) = if let Some(index) = existing {
                if create && captured.attributes & 0x80 == 0 {
                    return Err(0xC000_0035);
                }
                let descriptor = self.directory_security_descriptor(index)?;
                let result = nt_security::authorize_directory_open(
                    &tokens,
                    descriptor,
                    desired_access,
                    access_mode,
                )?;
                access_audit(&result);
                if result.status != 0 {
                    self.trace_access_denied(crate::access_denial_trace::DeniedObject::Directory, path.iter().map(|&byte| u16::from(byte)),
                        desired_access, result.granted_access, result.status);
                    return Err(result.status);
                }
                (
                    None,
                    result.granted_access
                        & (nt_security::DIRECTORY_GENERIC_MAPPING.generic_all
                            | nt_security::ACCESS_SYSTEM_SECURITY),
                    create,
                )
            } else {
                if !create {
                    return Err(0xC000_0034);
                }
                let result = nt_security::authorize_directory_open(
                    &tokens,
                    parent_descriptor,
                    DIRECTORY_CREATE_SUBDIRECTORY_ACCESS,
                    access_mode,
                )?;
                access_audit(&result);
                if result.status != 0 {
                    self.trace_access_denied(crate::access_denial_trace::DeniedObject::Directory, path.iter().map(|&byte| u16::from(byte)),
                        DIRECTORY_CREATE_SUBDIRECTORY_ACCESS, result.granted_access,
                        result.status);
                    return Err(result.status);
                }
                let (descriptor, granted) = secure_new_directory(
                    &tokens, creator.as_deref(), Some(parent_descriptor), desired_access, mode)?;
                (Some(descriptor), granted, false)
            };
            let mut owned_leaf = Vec::new();
            owned_leaf
                .try_reserve_exact(leaf.len())
                .map_err(|_| 0xC000_009Au32)?;
            owned_leaf.extend_from_slice(leaf);
            let references =
                self.prepare_namespace_directory_references([Some(root), Some(parent), existing])?;
            if descriptor.is_some() {
                self.directory_security
                    .try_reserve(1)
                    .map_err(|_| 0xC000_009Au32)?;
                self.obj_ns.try_reserve(1).map_err(|_| 0xC000_009Au32)?;
            }
            Ok((
                parent,
                self.obj_ns[parent].identity,
                owned_leaf,
                references,
                existing.map(|index| (index, self.obj_ns[index].identity)),
                descriptor,
                granted_access,
                opened_existing,
                permanent,
            ))
        })();
        match result {
            Ok((
                parent,
                parent_identity,
                leaf,
                references,
                existing,
                descriptor,
                granted_access,
                opened_existing,
                permanent,
            )) => {
                self.retain_namespace_directory_references(&references);
                Ok(DirectorySecurityAdmission {
                    handle_attributes,
                    subject,
                    place: DirectoryPlace::Named { parent, parent_identity, leaf },
                    references,
                    existing,
                    descriptor,
                    granted_access,
                    opened_existing,
                    case_insensitive,
                    permanent,
                    released: false,
                })
            }
            Err(status) => {
                subject
                    .release(&mut self.token_store)
                    .expect("directory admission retains exact subject until release");
                Err(status)
            }
        }
    }

    /// Admit the create or open of the private namespace at `boundary`.
    pub(super) fn prepare_private_namespace_security(
        &mut self,
        mut boundary: nt_object_manager::private_namespace::Boundary,
        captured: &CapturedNamedObjectAttributes,
        caller: nt_process::native_handle::NativeHandleCaller,
        desired_access: u32,
        create: bool,
    ) -> Result<DirectorySecurityAdmission, u32> {
        let _durable = allocator::enter_durable();
        let attributes = nt_object_manager::directory::admit_directory_object_attributes(
            captured.attributes,
            caller.mode(),
        )
        .map_err(|status| status.0 as u32)?;
        let mut subject = nt_user_host::native_caller_subject::NativeCallerSubject::capture(
            &self.pm,
            &mut self.token_store,
            caller,
        )?;
        let result = (|| {
            let creator = if captured.security_descriptor != 0 {
                Some(self.capture_named_creator_security_descriptor(captured.security_descriptor)?)
            } else {
                None
            };
            let tokens = subject.resolve(&self.token_store)?;
            let mode = subject.mode();
            let package = tokens.package_sid()?;
            // The flag says that the caller's package belongs to the boundary: a package must say
            // so, and nobody else can.
            if boundary.adds_package() != package.is_some()
                || !tokens.is_inside_boundary(boundary.sids(), boundary.integrity_level())?
            {
                return Err(0xC000_0022);
            }
            if let Some(package) = package {
                boundary.add_package(&package).map_err(private_namespaces::boundary_status)?;
            }
            let Some(identity) = self.private_namespaces.find(&boundary) else {
                if !create {
                    return Err(0xC000_003A);
                }
                let (descriptor, granted) = secure_new_directory(
                    &tokens, creator.as_deref(), None, desired_access, mode)?;
                return Ok((Some(boundary), None, Vec::new(), Some(descriptor), granted));
            };
            if create {
                return Err(0xC000_0035);
            }
            let index = self.directory_namespace_index_for_identity(identity)?;
            let result = nt_security::authorize_directory_open(
                &tokens,
                self.directory_security_descriptor(index)?,
                desired_access,
                mode,
            )?;
            access_audit(&result);
            if result.status != 0 {
                return Err(result.status);
            }
            let granted = result.granted_access
                & (nt_security::DIRECTORY_GENERIC_MAPPING.generic_all
                    | nt_security::ACCESS_SYSTEM_SECURITY);
            let references = self.prepare_namespace_directory_references([Some(index), None, None])?;
            Ok((None, Some((index, identity)), references, None, granted))
        })();
        match result {
            Ok((boundary, existing, references, descriptor, granted_access)) => {
                self.retain_namespace_directory_references(&references);
                Ok(DirectorySecurityAdmission {
                    handle_attributes: attributes
                        & (nt_process::native_handle::OBJ_KERNEL_HANDLE | 0x2),
                    subject,
                    place: DirectoryPlace::Private(boundary),
                    references,
                    existing,
                    descriptor,
                    granted_access,
                    opened_existing: false,
                    case_insensitive: false,
                    permanent: false,
                    released: false,
                })
            }
            Err(status) => {
                subject
                    .release(&mut self.token_store)
                    .expect("private namespace admission retains exact subject until release");
                Err(status)
            }
        }
    }

    pub(super) fn commit_directory_object_security(
        &mut self,
        admission: &mut DirectorySecurityAdmission,
    ) -> Result<(usize, bool), u32> {
        let _durable = allocator::enter_durable();
        if admission.released {
            return Err(0xC000_0008);
        }
        self.pm
            .validate_native_handle_caller(admission.subject.caller())?;
        let occupied = match &admission.place {
            DirectoryPlace::Named { parent, parent_identity, leaf } => {
                let entry = self.obj_ns.get(*parent).ok_or(0xC000_0008u32)?;
                if !entry.is_live()
                    || entry.kind != OBJ_KIND_DIRECTORY
                    || entry.identity != *parent_identity
                {
                    return Err(0xC000_0008);
                }
                leaf.is_empty()
                    || self.obj_child_case(*parent, leaf, admission.case_insensitive).is_some()
            }
            DirectoryPlace::Private(boundary) => boundary.as_ref()
                .is_some_and(|boundary| self.private_namespaces.find(boundary).is_some()),
        };
        if let Some((index, identity)) = admission.existing {
            if !self.obj_ns[index].is_live()
                || self.obj_ns[index].kind != OBJ_KIND_DIRECTORY
                || self.obj_ns[index].identity != identity
            {
                return Err(0xC000_0008);
            }
            self.directory_security_descriptor(index)?;
            return Ok((index, false));
        }
        if occupied {
            return Err(0xC000_0035);
        }
        self.directory_security
            .try_reserve(1)
            .map_err(|_| 0xC000_009Au32)?;
        self.obj_ns.try_reserve(1).map_err(|_| 0xC000_009Au32)?;
        self.private_namespaces.try_reserve().map_err(|_| 0xC000_009Au32)?;
        let descriptor = admission.descriptor.take().ok_or(0xC000_0008u32)?;
        let (leaf, parent) = match &admission.place {
            DirectoryPlace::Named { parent, leaf, .. } => (&leaf[..], *parent),
            DirectoryPlace::Private(_) => (&[][..], OBJ_PARENT_ANONYMOUS),
        };
        let Some(index) = self.obj_ns.push_dir(leaf, parent, admission.permanent) else {
            admission.descriptor = Some(descriptor);
            return Err(0xC000_009A);
        };
        let identity = self.obj_ns[index].identity;
        self.directory_security.push(DirectorySecurityRecord {
            identity,
            descriptor,
            references: 0,
        });
        if let DirectoryPlace::Private(boundary) = &mut admission.place {
            let boundary = boundary.take().expect("a new private namespace has its boundary");
            assert!(self.private_namespaces.insert(boundary, identity), "the boundary was free");
        }
        Ok((index, true))
    }

    pub(super) fn release_directory_object_security(
        &mut self,
        admission: &mut DirectorySecurityAdmission,
    ) {
        if !admission.released {
            admission
                .subject
                .release(&mut self.token_store)
                .expect("directory terminal owns exact captured token references");
            admission.released = true;
            self.release_namespace_directory_references(&admission.references);
        }
    }

    pub(super) fn retire_directory_security_body(&mut self, index: usize, identity: u64) {
        let Some(entry) = self.obj_ns.get(index) else {
            return;
        };
        if entry.identity != identity || entry.kind != OBJ_KIND_DIRECTORY || entry.permanent
            || entry.parent != OBJ_PARENT_ANONYMOUS || entry.wait_references != 0
            // Live child names own their containing directory in the append-only namespace.
            || self.obj_ns.iter().any(|child| child.is_live() && child.parent == index)
            // A handle that is bound but not yet published to its caller counts too: a new private
            // namespace has nothing else that keeps it.
            || self.pm.handle_object_reference_count(
                nt_process::HandleObject::ObjectDirectory(identity)) != 0
        {
            return;
        }
        let Some(record) = self
            .directory_security
            .iter()
            .find(|record| record.identity == identity)
        else {
            return;
        };
        if record.references != 0 {
            return;
        }
        self.directory_security
            .retain(|record| record.identity != identity);
        self.private_namespaces.remove(identity);
        self.obj_ns[index].unlink();
    }

    pub(crate) fn sweep_directory_security_bodies(&mut self) {
        // Other backing owners can withdraw child names without entering Directory services.
        // The serialized loop converges only proved detached bodies, never uncertain admissions.
        for _ in 0..self.obj_ns.len() {
            let before = self.directory_security.len();
            for index in 0..self.obj_ns.len() {
                let identity = self.obj_ns[index].identity;
                self.retire_directory_security_body(index, identity);
            }
            if before == self.directory_security.len() {
                break;
            }
        }
    }

    pub(super) fn unlink_directory_security_name(&mut self, index: usize) {
        let identity = self.obj_ns[index].identity;
        let parent = self.obj_ns[index].parent;
        let parent_identity = self.obj_ns.get(parent).map(|entry| entry.identity);
        self.obj_ns[index].name = [0; OBJ_NAME_CAP];
        self.obj_ns[index].name_len = 0;
        self.obj_ns[index].parent = OBJ_PARENT_ANONYMOUS;
        self.retire_directory_security_body(index, identity);
        if let Some(identity) = parent_identity {
            self.retire_directory_security_body(parent, identity)
        }
    }
}
