//! Rename on the mounted volume: the I/O Manager's target-directory CREATE and the source
//! File's `FileRenameInformation`.
//!
//! The I/O Manager opens the directory that will hold the new name with
//! `SL_OPEN_TARGET_DIRECTORY`, then sends the source File a SET_INFORMATION naming that target
//! File. A name without a path is a simple rename: no target File, and the walk for the new name
//! runs here. Policy across the installed and writable layers is `nt_fs`'s; this module only binds it
//! to the Files this backend opened.

use super::*;

/// What an `SL_OPEN_TARGET_DIRECTORY` CREATE learned about its name before opening the parent.
#[derive(Clone, Copy)]
pub(super) struct TargetDirectory {
    /// Length of the parent's volume-relative path within the captured name.
    pub(super) parent_len: usize,
    /// `FILE_EXISTS` or `FILE_DOES_NOT_EXIST` for the final component.
    pub(super) information: u32,
    /// The installed entry holding the final component, if any.
    installed_target: Option<nt_fs::FileMetadata>,
}

impl TargetDirectory {
    pub(super) fn rename_target(self) -> RenameTarget {
        RenameTarget { installed: self.installed_target }
    }
}

/// Retained on the parent File a rename names as its target. The installed layer is immutable,
/// so this fact stays true for the File's lifetime; the writable layer is consulted live.
#[derive(Clone, Copy)]
pub(super) struct RenameTarget {
    installed: Option<nt_fs::FileMetadata>,
}

/// What a rename knows about the name it gives.
struct NewName<'a> {
    /// The full name, from the volume's root.
    name: &'a [u16],
    /// The installed entry that already has it.
    installed: Option<nt_fs::FileMetadata>,
    /// The directory that will hold it exists in the writable layer.
    holder_in_overlay: bool,
    replace_if_exists: bool,
}

/// A simple rename that waits until the installed layer was searched for its new name.
pub(crate) struct CapturedRename {
    irp: IrpId,
    file: nt_io_manager::FileId,
    context: nt_fs::LayeredOpenContextId,
    name: Vec<u16>,
    pub(super) relative: Vec<u8>,
    replace_if_exists: bool,
}

fn copied<T: Copy>(items: &[T]) -> Result<Vec<T>, NtStatus> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(items.len()).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    copy.extend_from_slice(items);
    Ok(copy)
}

/// The folded path both layers look a full name up by.
fn relative_path<'a>(name: &[u16], output: &'a mut [u8; PATH_CAP]) -> Result<&'a [u8], NtStatus> {
    let name = name.strip_prefix(&[b'\\' as u16]).unwrap_or(name);
    let length = nt_fs::nt_file_relative_path_into(name, output).ok_or(NtStatus::OBJECT_NAME_INVALID)?;
    Ok(&output[..length])
}

fn completed(status: NtStatus) -> DispatchOutcome {
    DispatchOutcome::Completed { status, information: 0, file_context: None }
}

static PROFILE_HIVE_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
const PROFILE_HIVE_TRACE_CAP: u64 = 32;

/// A default or per-user profile hive (`ntuser.dat`, its `.bak`, its `.LOG`), by final component.
fn is_profile_hive_name(name: &[u16]) -> bool {
    const PREFIX: &[u8] = b"ntuser.";
    let leaf = name
        .rsplit(|unit| *unit == b'\\' as u16)
        .next()
        .unwrap_or(name);
    leaf.len() > PREFIX.len()
        && leaf.iter().zip(PREFIX).all(|(unit, byte)| {
            u8::try_from(*unit).is_ok_and(|unit| unit.eq_ignore_ascii_case(byte))
        })
}

pub(super) fn print_name(name: &[u16]) {
    for unit in name.iter().take(120) {
        crate::debug_put_char(u8::try_from(*unit).ok().filter(u8::is_ascii_graphic).unwrap_or(b'?'));
    }
}

/// One bounded line per terminal CREATE of a profile hive: the next boot's first question is
/// which of setup's file calls failed, and with what status.
pub(super) fn trace_profile_hive_create(
    name: &[u16],
    parameters: &nt_io_manager::CreateParameters,
    target_directory: bool,
    status: NtStatus,
    information: u64,
) {
    if !is_profile_hive_name(name)
        || PROFILE_HIVE_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= PROFILE_HIVE_TRACE_CAP
    {
        return;
    }
    crate::print_str(b"[profile-hive] create path=\"");
    print_name(name);
    crate::print_str(b"\" target-directory=");
    crate::print_u64(target_directory as u64);
    crate::print_str(b" access=");
    crate::print_hex(parameters.desired_access.bits());
    crate::print_str(b" disposition=");
    crate::print_u64(parameters.create_disposition as u64);
    crate::print_str(b" options=");
    crate::print_hex(parameters.create_options.bits());
    crate::print_str(b" status=");
    crate::print_hex(status.raw() as u32);
    crate::print_str(b" information=");
    crate::print_u64(information);
    crate::print_str(b"\n");
}

fn trace_profile_hive_rename(source: &[u16], target: &[u16], replace: bool, status: NtStatus) {
    if !(is_profile_hive_name(source) || is_profile_hive_name(target))
        || PROFILE_HIVE_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= PROFILE_HIVE_TRACE_CAP
    {
        return;
    }
    crate::print_str(b"[profile-hive] rename path=\"");
    print_name(source);
    crate::print_str(b"\" to=\"");
    print_name(target);
    crate::print_str(b"\" class=");
    crate::print_u64(nt_fs::FILE_RENAME_INFORMATION as u64);
    crate::print_str(b" replace=");
    crate::print_u64(replace as u64);
    crate::print_str(b" status=");
    crate::print_hex(status.raw() as u32);
    crate::print_str(b"\n");
}

impl MountedVolumeBackend {
    /// The installed directory that holds `relative`'s final component, read inline. Only the
    /// Boot route may call this; the native route learns it from its retained path walk.
    pub(super) fn boot_installed_parent(
        &self,
        relative: &[u8],
    ) -> Result<Option<FatOpenMetadata>, NtStatus> {
        let (parent, _) = nt_fs::rename_target_parent(relative).map_err(status)?;
        Ok(if parent.is_empty() {
            Some(crate::fs_loader::fat_root_metadata(&self.fs))
        } else {
            unsafe { fat_open_path_metadata_from(&self.fs, self.fs.root_cl, parent) }
        })
    }

    /// `SL_OPEN_TARGET_DIRECTORY`: open the directory that holds the name's final component and
    /// report whether that component exists. The File keeps the caller's full name, which is the
    /// new name the following rename gives its source.
    pub(super) fn create_target_directory(
        &mut self,
        file_id: u64,
        units: &[u16],
        relative: &[u8],
        installed_parent: Option<FatOpenMetadata>,
        installed_target: Option<FatOpenMetadata>,
        parameters: &nt_io_manager::CreateParameters,
        resident_only: bool,
    ) -> Result<CreateDecision, NtStatus> {
        let (parent, _) = nt_fs::rename_target_parent(relative).map_err(status)?;
        let query = |path: &[u8]| unsafe {
            if resident_only {
                crate::writable_fs::query_metadata_relative_if_mounted(path)
            } else {
                crate::writable_fs::query_metadata_relative(path)
            }
        };
        let overlay_parent = query(parent).map_err(status)?;
        let overlay_target = query(relative).map_err(status)?;
        let open = nt_fs::layered_target_directory_open(
            installed_parent.map(|entry| entry.metadata.is_directory),
            overlay_parent.map(|entry| entry.is_directory),
            installed_target.is_some(),
            overlay_target.is_some(),
        )
        .map_err(status)?;
        let target = TargetDirectory {
            parent_len: parent.len(),
            information: open.information,
            installed_target: installed_target.map(|entry| entry.metadata),
        };
        // The parent is an existing directory whatever disposition the rename's CREATE carried.
        let mut directory = *parameters;
        directory.create_disposition = nt_fs::FILE_OPEN;
        directory.create_options = nt_io_manager::CreateOptions::from_bits_retain(
            parameters.create_options.bits() | nt_fs::FILE_DIRECTORY_FILE,
        );
        let access = directory.desired_access.bits();
        let share = directory.share_access.bits();
        let opened = match open.backing {
            nt_fs::LayeredDirectoryOpenDecision::Installed => {
                let source = installed_parent.expect("target policy selected the installed parent");
                CreateDecision::Dispatch(self.create_installed_directory(
                    file_id, units, parent, source, access, share,
                    directory.create_options.bits(),
                )?)
            }
            nt_fs::LayeredDirectoryOpenDecision::Overlay => {
                if let Some(source) = installed_parent.filter(|source| source.metadata.is_directory) {
                    self.directories
                        .check_share(parent, source.metadata, access, share)
                        .map_err(status)?;
                }
                self.create_overlay(
                    file_id, units, parent,
                    OverlayCreateSpec {
                        installed: installed_parent,
                        is_directory: true,
                        ..OverlayCreateSpec::default()
                    },
                    &directory, resident_only,
                )?
            }
            nt_fs::LayeredDirectoryOpenDecision::CreateOverlay => {
                unreachable!("a target-directory open never creates its parent")
            }
        };
        Ok(self.publish_target_directory(opened, target))
    }

    /// Turn the parent directory's ordinary open into the target-directory result: the final
    /// component's existence as `Information`, and the rename facts on the published File.
    fn publish_target_directory(
        &mut self,
        opened: CreateDecision,
        target: TargetDirectory,
    ) -> CreateDecision {
        match opened {
            // The retained native CREATE publishes its File when its preparation completes.
            CreateDecision::Prepare(spec) => {
                CreateDecision::Prepare(OverlayCreateSpec { target: Some(target), ..spec })
            }
            CreateDecision::Dispatch(DispatchOutcome::Completed {
                status,
                file_context: Some(context),
                ..
            }) => {
                let index = context_index(nt_fs::LayeredOpenContextId::from_raw(context))
                    .expect("bounded layered table context index");
                self.bindings[index]
                    .as_mut()
                    .expect("a completed directory open published its binding")
                    .rename_target = Some(target.rename_target());
                CreateDecision::Dispatch(DispatchOutcome::Completed {
                    status,
                    information: u64::from(target.information),
                    file_context: Some(context),
                })
            }
            failed => failed,
        }
    }

    /// `FileRenameInformation` on a File this backend opened. A name with a path comes with the
    /// target File the I/O Manager opened with `SL_OPEN_TARGET_DIRECTORY`; a bare name is a
    /// simple rename, which stays in the source's directory and carries no target File.
    pub(super) fn rename(
        &mut self,
        ctx: DispatchContext<'_>,
        irp: &IrpProjection,
        context: nt_fs::LayeredOpenContextId,
        binding: MountedBinding,
        parameters: nt_io_manager::SetInformationParameters,
    ) -> Result<DispatchOutcome, NtStatus> {
        let nt_io_manager::SetInformationControl::ReplaceIfExists(replace_if_exists) =
            parameters.control
        else {
            return Err(NtStatus::INVALID_PARAMETER);
        };
        if binding.granted_access & (nt_fs::DELETE | 0x1000_0000) == 0 {
            return Err(NtStatus::ACCESS_DENIED);
        }
        let file = irp.file_id.ok_or(NtStatus::INVALID_PARAMETER)?;
        let Some(target_file) = parameters.target_file else {
            let payload = ctx
                .system_buffer
                .get(..parameters.length as usize)
                .ok_or(NtStatus::INVALID_PARAMETER)?;
            return self.simple_rename(irp, file, context, payload, replace_if_exists);
        };
        let (target_context, target) = self.opens.get_by_file_id(target_file.raw()).map_err(status)?;
        let target_binding = self.bindings[context_index(target_context).ok_or(NtStatus::INVALID_HANDLE)?]
            .filter(|binding| binding.context == target_context)
            .ok_or(NtStatus::INVALID_HANDLE)?;
        // Only a File opened as a rename's target directory names a new entry.
        let Some(rename_target) = target_binding.rename_target else {
            return Err(NtStatus::INVALID_PARAMETER);
        };
        let target_name = copied(target.name)?;
        self.rename_open(file, context, NewName {
            name: &target_name,
            installed: rename_target.installed,
            holder_in_overlay: target_binding.overlay_open,
            replace_if_exists,
        })
        .map(completed)
    }

    /// Look the new name up in the installed layer, which can take disk reads, then rename.
    fn simple_rename(
        &mut self,
        irp: &IrpProjection,
        file: nt_io_manager::FileId,
        context: nt_fs::LayeredOpenContextId,
        payload: &[u8],
        replace_if_exists: bool,
    ) -> Result<DispatchOutcome, NtStatus> {
        let request = nt_fs::parse_set_file_name_information(payload).map_err(status)?;
        let mut units = [0u16; PATH_CAP];
        let count = request.file_name.len() / 2;
        let new_name = units.get_mut(..count).ok_or(NtStatus::OBJECT_NAME_INVALID)?;
        for (unit, bytes) in new_name.iter_mut().zip(request.file_name.chunks_exact(2)) {
            *unit = u16::from_le_bytes([bytes[0], bytes[1]]);
        }
        let source = self.opens.get(context, file.raw()).map_err(status)?;
        let mut name = [0u16; PATH_CAP];
        let length = nt_fs::simple_rename_name_into(source.name, new_name, &mut name).map_err(status)?;
        let name = &name[..length];
        let mut relative = [0; PATH_CAP];
        let relative = relative_path(name, &mut relative)?;

        let mount = unsafe { crate::fs_loader::exec_fs_mount_identity() }
            .ok_or(NtStatus::DEVICE_NOT_READY)?;
        let boot_route = crate::fs_loader::exec_block_route_kind(mount)
            .ok_or(NtStatus::DEVICE_NOT_READY)? == nt_fs::BlockSourceKind::Boot;
        let volume_owned = crate::writable_fs::volume_owner::owns_volume();
        if boot_route && !volume_owned {
            let installed = unsafe { fat_open_path_metadata_from(&self.fs, self.fs.root_cl, relative) };
            return self.rename_open(file, context, NewName {
                name,
                installed: installed.map(|entry| entry.metadata),
                holder_in_overlay: true,
                replace_if_exists,
            })
            .map(completed);
        }
        let owner = LookupOwner::Rename(CapturedRename {
            irp: irp.irp_id,
            file,
            context,
            name: copied(name)?,
            relative: copied(relative)?,
            replace_if_exists,
        });
        let mut queue = self.pending_creates.borrow_mut();
        if boot_route {
            queue.capture_deferred_boot(irp.irp_id.raw(), mount.value(), owner)
        } else {
            let lookup = self.create_lookup(relative)?;
            queue.capture(irp.irp_id.raw(), mount.value(), owner, lookup)
        }
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        drop(queue);
        crate::service_sec_image::request_mounted_native_timer_rearm();
        Ok(DispatchOutcome::Pending)
    }

    /// A simple rename whose new name was looked up. The caller reserved its completion slot.
    pub(super) fn service_resolved_rename(&mut self, resolved: ResolvedCreate<LookupOwner>) -> usize {
        let LookupOwner::Rename(owner) = &resolved.payload else {
            unreachable!("the caller selected a rename");
        };
        // The journal may own the writable layer for a while; the rename waits for it.
        if unsafe { crate::writable_fs::prepared_overlay_resident() } == Ok(false) {
            self.restore_lookup(resolved);
            return 0;
        }
        let result = self.resolved_installed(resolved.result, &owner.relative).and_then(|installed| {
            self.rename_open(owner.file, owner.context, NewName {
                name: &owner.name,
                installed: installed.map(|entry| entry.metadata),
                holder_in_overlay: true,
                replace_if_exists: owner.replace_if_exists,
            })
        });
        let (Ok(status) | Err(status)) = result;
        self.create_completions.push(CompletedCreate {
            completion: DriverCompletion {
                irp_id: owner.irp, status, information: 0, file_context: None,
            },
            published: false,
        });
        1
    }

    /// Give the open `file` its new name and record where it now lives.
    fn rename_open(
        &mut self,
        file: nt_io_manager::FileId,
        context: nt_fs::LayeredOpenContextId,
        new_name: NewName<'_>,
    ) -> Result<NtStatus, NtStatus> {
        let source = self.opens.get(context, file.raw()).map_err(status)?;
        let source_name = copied(source.name)?;
        let source = source.source;
        let index = context_index(context).ok_or(NtStatus::INVALID_HANDLE)?;
        let binding = self.bindings[index]
            .filter(|binding| binding.context == context)
            .ok_or(NtStatus::INVALID_HANDLE)?;
        let overlay_source = match source {
            nt_fs::LayeredOpenSource::Overlay { file_id } if binding.overlay_open => Some(file_id),
            _ => None,
        };
        let result = self.rename_to(binding, overlay_source, &new_name);
        let (Ok(terminal) | Err(terminal)) = result;
        if terminal == NtStatus::SUCCESS {
            self.opens
                .rename(context, file.raw(), new_name.name)
                .expect("the renamed File's published context and a name of admitted length");
            // An installed entry of the new name is removed, unless it is the very one the File
            // hid before: then only the spelling changed.
            self.bindings[index]
                .as_mut()
                .expect("the renamed File's published binding")
                .installed_file_id = new_name.installed.map(|metadata| metadata.file_id)
                .filter(|installed| Some(*installed) == binding.installed_file_id);
        }
        trace_profile_hive_rename(
            &source_name, new_name.name, new_name.replace_if_exists, terminal,
        );
        result
    }

    fn rename_to(
        &mut self,
        binding: MountedBinding,
        overlay_source: Option<u64>,
        new_name: &NewName<'_>,
    ) -> Result<NtStatus, NtStatus> {
        let NewName { name: target_name, replace_if_exists, .. } = *new_name;
        let mut relative = [0; PATH_CAP];
        let relative = relative_path(target_name, &mut relative)?;
        let (parent, _) = nt_fs::rename_target_parent(relative).map_err(status)?;

        // A writable entry under the target name shadows the installed one; the writable
        // filesystem then decides collision, replacement and open handles for its own entry.
        let overlay_target =
            unsafe { crate::writable_fs::query_metadata_relative_if_mounted(relative) }
                .map_err(status)?;
        let installed_target = new_name.installed.filter(|_| overlay_target.is_none());
        nt_fs::layered_rename_decision(nt_fs::LayeredRename {
            source_in_overlay: overlay_source.is_some(),
            source_shadows_installed: binding.shadows_installed(),
            source_is_directory: binding.is_directory,
            installed_target: installed_target.map(|metadata| metadata.is_directory),
            installed_target_open: installed_target.is_some_and(|metadata| {
                self.shares.has_open_handle(relative, metadata)
                    || (!metadata.is_directory && !crate::mapped_file_checks::installed_files()
                        .free_for_delete(metadata.file_id))
            }),
            replace_if_exists,
        })
        .map_err(status)?;
        let overlay_source = overlay_source.expect("rename policy admitted a writable source");

        // The writable filesystem resolves the new name in its own tree, so a parent that so
        // far exists only in the installed layer is materialised there first. The target File
        // holds that installed directory open, which is the proof it exists.
        if !new_name.holder_in_overlay && !parent.is_empty() {
            unsafe { crate::writable_fs::ensure_installed_directory_relative(parent) }
                .map_err(status)?;
        }
        let mut name = Vec::new();
        name.try_reserve_exact(target_name.len() * 2)
            .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        for unit in target_name {
            name.extend_from_slice(&unit.to_le_bytes());
        }
        Ok(status(unsafe {
            crate::writable_fs::rename(
                overlay_source,
                nt_fs::FileRenameRoot::VolumeRoot,
                &name,
                replace_if_exists,
                // Also one that a writable file hid until now: this rename replaces both.
                new_name.installed.map(|metadata| metadata.file_id),
            )
        }))
    }
}
