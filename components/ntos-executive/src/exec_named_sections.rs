//! Named Section service entrypoints, and the names of image Sections (#753).
use super::named_objects::NamedObjectCreate;
use super::*;
use nt_security::{DuplicateSecurity, NamedObjectType};
use nt_user_host::ps_object_security::assign_named_object_security;

/// The name an image create asks for.
pub(super) enum ImageSectionName {
    /// OBJ_OPENIF opens the Section already named at this namespace index.
    Existing(usize),
    New(crate::section_metadata_work::ImageObjectName),
}

impl ExecNtHandler {
    pub(super) unsafe fn nt_open_section_service(
        &mut self,
        args: &[u64],
        previous_mode: nt_syscall::ProcessorMode,
    ) -> u32 {
        let _durable = allocator::enter_durable();
        if previous_mode != nt_syscall::ProcessorMode::KernelMode {
            if let Err(status) = self.probe_copy_scalar::<8>(args[0]) {
                return status;
            }
        }
        let captured = match self.capture_named_object_attributes(args[2]) {
            Ok(captured) => captured,
            Err(status) => return status,
        };
        let caller = match self.native_handle_caller(previous_mode) {
            Ok(caller) => caller,
            Err(status) => return status,
        };
        let desired_access = nt_ulong_arg(args[1]);
        let Some(path) = captured.path() else {
            return STATUS_OBJECT_NAME_INVALID;
        };
        let (root, path) = match self.native_directory_root_and_path(caller, captured.root, path) {
            Ok(value) => value,
            Err(status) => return status,
        };
        // Image and DATA Sections share the type but not their bodies. This lookup only chooses
        // the body's path; each path checks the name again before it opens anything.
        let ignores_case = named_objects::name_ignores_case(OBJ_KIND_SECTION, captured.attributes);
        let is_image = self.obj_resolve_authorized_case(path, root, true, ignores_case, |_| Ok(()))
            .ok().flatten()
            .is_some_and(|index| self.named_image_section(index).is_some());
        if !is_image {
            return self.open_data_section(&captured, caller, args[0], desired_access, false);
        }
        let opened = self.open_named_object(OBJ_KIND_SECTION, desired_access,
            captured.attributes, root, path, previous_mode);
        match opened.and_then(|(index, granted_access)| self.publish_image_section_handle(
            caller, index, captured.attributes, granted_access, args[0],
        )) {
            Ok(()) => 0,
            Err(status) => status,
        }
    }

    /// The image behind the Section named at namespace `index`; `None` for a DATA Section.
    fn named_image_section(
        &self,
        index: usize,
    ) -> Option<native_image_sections::NativeImageSectionId> {
        let entry = self.obj_ns.get(index).filter(|entry| entry.kind == OBJ_KIND_SECTION)?;
        native_image_sections::NativeImageSectionId::from_section_id(
            entry.payload as nt_process::SectionId,
        )
    }

    /// `ObInsertObject`'s name lookup and `SeAssignSecurity` for a new image Section, made before
    /// its file is read. `None` is an unnamed Section.
    pub(super) fn admit_image_section_name(
        &mut self,
        caller: nt_process::native_handle::NativeHandleCaller,
        captured: &CapturedNamedObjectAttributes,
    ) -> Result<Option<ImageSectionName>, u32> {
        let creator = match captured.security_descriptor {
            0 => None,
            address => Some(self.capture_named_creator_security_descriptor(address)?),
        };
        let Some(path) = captured.path() else { return Ok(None) };
        let (root, path) = self.native_directory_root_and_path(caller, captured.root, path)?;
        let name = match self.admit_named_object_create(caller, OBJ_KIND_SECTION,
            captured.attributes, root, path)? {
            NamedObjectCreate::Open(index) => return Ok(Some(ImageSectionName::Existing(index))),
            NamedObjectCreate::Insert(name) => name,
        };
        let _durable = allocator::enter_durable();
        let descriptor = assign_named_object_security(NamedObjectType::Section, &self.pm,
            &mut self.token_store, caller, creator.as_deref(), &name.parent_descriptor)?;
        Ok(Some(ImageSectionName::New(crate::section_metadata_work::ImageObjectName {
            parent: name.parent,
            parent_identity: self.obj_ns[name.parent].identity,
            leaf: name.leaf.to_vec(),
            ignores_case: name.ignores_case,
            descriptor,
        })))
    }

    /// An OBJ_OPENIF image create of the Section already named at `index`.
    pub(super) unsafe fn open_existing_section(
        &mut self,
        caller: nt_process::native_handle::NativeHandleCaller,
        index: usize,
        captured: &CapturedNamedObjectAttributes,
        desired_access: u32,
        out: u64,
    ) -> u32 {
        if self.named_image_section(index).is_none() {
            return self.open_data_section(captured, caller, out, desired_access, true);
        }
        let name = captured.path().unwrap_or(&[]);
        match self.authorize_named_object_open(caller, index, desired_access, name)
            .and_then(|granted_access| self.publish_image_section_handle(
                caller, index, captured.attributes, granted_access, out,
            )) {
            Ok(()) => 0x4000_0000, // STATUS_OBJECT_NAME_EXISTS
            Err(status) => status,
        }
    }

    /// Open the DATA Section `captured` names, or with `create` the existing one an OBJ_OPENIF
    /// create names.
    unsafe fn open_data_section(
        &mut self,
        captured: &CapturedNamedObjectAttributes,
        caller: nt_process::native_handle::NativeHandleCaller,
        out: u64,
        desired_access: u32,
        create: bool,
    ) -> u32 {
        let admission = match self.prepare_data_section_name(
            captured, caller, desired_access, create,
        ) {
            Ok(admission) => admission,
            Err(status) => return status,
        };
        let mut admission = Some(admission);
        let mut reserved = None;
        match crate::section_metadata_work::submit_local_data(
            self,
            caller,
            out,
            0,
            &mut reserved,
            &mut admission,
        ) {
            Ok(()) => 0x0000_0103,
            Err(status) => {
                self.release_data_section_admission(
                    admission.as_mut().expect("unsubmitted Section admission"),
                );
                status
            }
        }
    }

    /// Give `caller` a handle holding `granted_access` to the image Section named at `index`.
    unsafe fn publish_image_section_handle(
        &mut self,
        caller: nt_process::native_handle::NativeHandleCaller,
        index: usize,
        attributes: u32,
        granted_access: u32,
        out: u64,
    ) -> Result<(), u32> {
        let image = self.named_image_section(index).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let section_id = image.section_id();
        let had_handle = self
            .pm
            .handle_object_count(nt_process::HandleObject::Section(section_id))
            != 0;
        self.image_sections.ensure_handle_group(image)
            .map_err(image_section_create::map_image_error)?;
        let published = self.pm.reserve_native_section_handle(
            caller,
            attributes & (nt_process::native_handle::OBJ_KERNEL_HANDLE | 0x2),
        ).and_then(|mut publication| {
            let handle = publication.bind(&mut self.pm, section_id, granted_access)
                .and_then(|()| publication.publish(&mut self.pm));
            if handle.is_err() {
                publication.abort(&mut self.pm).expect("failed image open reservation");
            }
            handle
        });
        let handle = match published {
            Ok(handle) => handle,
            Err(status) => {
                if !had_handle {
                    self.image_sections
                        .close_handle_group(image)
                        .expect("unopened image group rollback");
                }
                return Err(status);
            }
        };
        // NtOpenSection keeps its committed handle and original status on late user faults.
        if let Err(nt_address_space::copy::MemoryCopyFailure::Retry(status)) =
            self.process_memory_write_checked(self.pi, out, &handle.to_le_bytes())
        {
            crate::provider_bugcheck::report(0xc4, [handle, out, u64::from(status), 94]);
        }
        Ok(())
    }

    /// The type and stored descriptor of an image Section; an unnamed one has none.
    pub(super) fn image_section_security(
        &self,
        image: native_image_sections::NativeImageSectionId,
    ) -> DuplicateSecurity<Result<&[u8], u32>> {
        let descriptor = self.obj_ns.iter().position(|entry| entry.is_live()
                && entry.kind == OBJ_KIND_SECTION
                && entry.payload == u64::from(image.section_id()))
            .and_then(|index| self.named_object_descriptor(index)
                .map(|(_, descriptor)| descriptor).transpose());
        DuplicateSecurity::Named(NamedObjectType::Section, descriptor)
    }
}
