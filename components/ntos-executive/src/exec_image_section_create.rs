//! Native image Section admission from an exact, retained routed FILE_OBJECT.

use super::named_objects::NewObjectName;
use super::*;
use crate::native_image_sections::{
    NativeImageContents, NativeImageError, NativeImageReservation, NativeImageSectionId,
    NativeImageSource,
};
use nt_memory_manager::data_section::STATUS_INVALID_FILE_FOR_SECTION;

const SEC_IMAGE: u32 = 0x0100_0000;
const STATUS_INVALID_IMAGE_FORMAT: u32 = 0xc000_007b;
const STATUS_OBJECT_NAME_COLLISION: u32 = 0xc000_0035;

pub(crate) struct RoutedImageAdmission {
    pub(crate) capture: crate::driver_launch::hosted_file_capture::Capture,
    pub(crate) metadata: nt_memory_manager::RoutedSectionMetadata,
    pub(crate) header: Vec<u8>,
    pub(crate) layout: Option<nt_pe_loader::PeLayout>,
    pub(crate) image_path: Vec<u8>,
    pub(crate) observation_target: Option<nt_exe_image::CapturedImageObservation>,
    pub(crate) registered_file: Option<nt_memory_manager::SectionFileIdentity>,
    pub(crate) name: Option<crate::section_metadata_work::ImageObjectName>,
}

enum ImageSourceAdmission<'a> {
    Routed {
        capture: Option<crate::driver_launch::hosted_file_capture::Capture>,
        path: Vec<u8>,
    },
    Local {
        backing: nt_memory_manager::GenericSectionBacking,
        file: &'a mut Option<crate::file_image_section::LocalImageFile>,
        path: Vec<u8>,
    },
}

#[must_use = "publish or abort the native image Section handle"]
pub(crate) struct ReservedNativeImageSection {
    publication: nt_process::NativeSectionHandlePublication,
    id: NativeImageSectionId,
    named: Option<(usize, u64)>,
}

impl ReservedNativeImageSection {
    pub(crate) fn value(&self) -> u64 {
        self.publication.value()
    }

    pub(crate) fn publish(&mut self, handler: &mut ExecNtHandler) -> Result<u64, u32> {
        let value = self.publication.publish(&mut handler.pm)?;
        let observation = handler
            .image_sections
            .source(self.id)
            .and_then(|source| source.observation_target);
        if let Some(proof) = observation {
            match proof.target().role {
                nt_exe_image::HostedProcessRole::InteractiveShellBootstrap => {
                    USERINIT_IMAGE_SECTIONS.fetch_add(1, Ordering::Relaxed);
                }
                nt_exe_image::HostedProcessRole::InteractiveShell => {
                    EXPLORER_IMAGE_SECTIONS.fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
        Ok(value)
    }

    pub(crate) fn abort(&mut self, handler: &mut ExecNtHandler) {
        if let Some((index, identity)) = self.named {
            assert_eq!(handler.obj_ns[index].identity, identity);
            handler.unlink_image_section_name(index, self.id);
        }
        assert_eq!(
            self.publication.abort(&mut handler.pm),
            Ok(Some(self.id.section_id())),
        );
        handler
            .image_sections
            .close_handle_group(self.id)
            .expect("unpublished image handle group");
    }
}

pub(crate) fn map_image_error(error: NativeImageError) -> u32 {
    match error {
        NativeImageError::InsufficientResources
        | NativeImageError::Authority(
            nt_memory_manager::image_section::ImageSectionError::InsufficientResources,
        ) => STATUS_INSUFFICIENT_RESOURCES,
        _ => STATUS_INVALID_IMAGE_FORMAT,
    }
}

fn validate_image_layout(pe: &nt_pe_loader::PeLayout, file_size: u64) -> Result<(), u32> {
    if !pe.headers().is_executable()
        || pe.size_of_image() == 0
        || u64::from(pe.headers().size_of_headers) > file_size
    {
        return Err(STATUS_INVALID_IMAGE_FORMAT);
    }
    pe.image_page_fill_plan(0, file_size)
        .map_err(|_| STATUS_INVALID_IMAGE_FORMAT)?;
    for section in pe.sections() {
        if section.size_of_raw_data != 0 {
            let raw_end = u64::from(section.pointer_to_raw_data)
                .checked_add(u64::from(section.size_of_raw_data))
                .ok_or(STATUS_INVALID_IMAGE_FORMAT)?;
            if raw_end > file_size {
                return Err(STATUS_INVALID_IMAGE_FORMAT);
            }
        }
        if section.virtual_size != 0 || section.size_of_raw_data != 0 {
            pe.image_page_fill_plan(section.virtual_address, file_size)
                .map_err(|_| STATUS_INVALID_IMAGE_FORMAT)?;
        }
    }
    Ok(())
}

impl ExecNtHandler {
    /// Remove the name of an image Section with its descriptor and its reference to the image.
    pub(super) fn unlink_image_section_name(&mut self, index: usize, image: NativeImageSectionId) {
        let entry = &mut self.obj_ns[index];
        assert_eq!(entry.payload, u64::from(image.section_id()));
        let (identity, parent) = (entry.identity, entry.parent);
        entry.unlink();
        self.drop_named_object_security(identity);
        self.image_sections.withdraw_permanent(image)
            .expect("a named image Section holds its name reference");
        if let Some(parent_identity) = self.obj_ns.get(parent).map(|entry| entry.identity) {
            self.retire_directory_security_body(parent, parent_identity);
        }
    }

    /// Forget the image kept for `file` once a file system let the file be written: the next
    /// Section reads what the file holds now.
    pub(crate) unsafe fn drop_outdated_image(&mut self, file: nt_memory_manager::SectionFileIdentity) {
        struct NoFurtherCache;
        impl nt_memory_manager::image_section::ImageSectionPurge for NoFurtherCache {
            fn purge_image(
                &mut self,
                _area: nt_memory_manager::image_section::ImageAreaId,
                _file: nt_memory_manager::SectionFileIdentity,
            ) -> Result<(), u32> {
                Ok(())
            }
        }
        if !mapped_file_checks::file_use().image_outdated(file) {
            return;
        }
        let Some(area) = self.image_sections.kept_area(file) else {
            return;
        };
        // A page that is still being given back keeps the image; the caller's reservation then
        // reports it.
        let Ok(Some(source)) = self.image_sections.flush_for_write(file, &mut NoFurtherCache) else {
            return;
        };
        if let Some(lease) = source.backing.routed_lease {
            crate::hosted_routed_image_capture::release(lease, area)
                .expect("a purged image's File capture");
        }
        if let Some(local) = source.local_file {
            local.release(self);
        }
    }

    /// Observe only the exact executable registration attached to this admitted File handle.
    pub(crate) fn capture_native_image_observation(
        &self,
        file_handle: u64,
    ) -> Option<nt_exe_image::CapturedImageObservation> {
        let ctx = self.loop_ctx?;
        unsafe {
            let table = &*ctx.exe_images;
            let slot = table.get(table.index_for_file(self.pi, file_handle)?)?;
            let target = slot.target?;
            (&*ctx.exe_image_catalog).capture_image_observation(target)
        }
    }

    pub(crate) unsafe fn reserve_native_image_section(
        &mut self,
        caller: nt_process::native_handle::NativeHandleCaller,
        desired_access: u32,
        attributes: u32,
        maximum_size: u64,
        page_protection: u32,
        allocation_attrs: u32,
        admission: RoutedImageAdmission,
    ) -> Result<ReservedNativeImageSection, u32> {
        if admission.metadata.is_directory {
            return Err(STATUS_INVALID_FILE_FOR_SECTION);
        }
        self.drop_outdated_image(admission.metadata.file);
        crate::driver_launch::record_section_file(
            admission.capture.file_id(), admission.metadata.file,
        )?;
        let mut image = self
            .image_sections
            .reserve(admission.metadata.file)
            .map_err(map_image_error)?;
        let contents = if admission.layout.is_some() {
            NativeImageContents::RetainedRouted
        } else {
            NativeImageContents::Snapshot(admission.header)
        };
        let result = self.reserve_image_section(
            caller,
            desired_access,
            attributes,
            maximum_size,
            page_protection,
            allocation_attrs,
            admission.metadata.file,
            admission.metadata.end_of_file,
            admission.layout,
            contents,
            admission.name,
            admission.observation_target,
            admission.registered_file,
            ImageSourceAdmission::Routed {
                capture: Some(admission.capture),
                path: admission.image_path,
            },
            &mut image,
        );
        if result.is_err() && image.is_pending() {
            self.image_sections
                .abort(&mut image)
                .expect("unpublished routed image reservation");
        }
        result
    }

    pub(crate) unsafe fn reserve_local_native_image_section(
        &mut self,
        caller: nt_process::native_handle::NativeHandleCaller,
        desired_access: u32,
        attributes: u32,
        maximum_size: u64,
        page_protection: u32,
        allocation_attrs: u32,
        backing: nt_memory_manager::GenericSectionBacking,
        layout: Option<nt_pe_loader::PeLayout>,
        contents: NativeImageContents,
        path: Vec<u8>,
        name: Option<crate::section_metadata_work::ImageObjectName>,
        observation_target: Option<nt_exe_image::CapturedImageObservation>,
        file: &mut Option<crate::file_image_section::LocalImageFile>,
        image: &mut NativeImageReservation,
    ) -> Result<ReservedNativeImageSection, u32> {
        let identity = backing.file.ok_or(STATUS_INVALID_HANDLE)?;
        self.reserve_image_section(
            caller,
            desired_access,
            attributes,
            maximum_size,
            page_protection,
            allocation_attrs,
            identity,
            backing.file_extent,
            layout,
            contents,
            name,
            observation_target,
            observation_target.map(|_| identity),
            ImageSourceAdmission::Local {
                backing,
                file,
                path,
            },
            image,
        )
    }

    unsafe fn reserve_image_section(
        &mut self,
        caller: nt_process::native_handle::NativeHandleCaller,
        desired_access: u32,
        attributes: u32,
        maximum_size: u64,
        page_protection: u32,
        allocation_attrs: u32,
        file_identity: nt_memory_manager::SectionFileIdentity,
        file_size: u64,
        layout: Option<nt_pe_loader::PeLayout>,
        contents: NativeImageContents,
        name: Option<crate::section_metadata_work::ImageObjectName>,
        observation_target: Option<nt_exe_image::CapturedImageObservation>,
        registered_file: Option<nt_memory_manager::SectionFileIdentity>,
        mut admission: ImageSourceAdmission<'_>,
        image: &mut NativeImageReservation,
    ) -> Result<ReservedNativeImageSection, u32> {
        if maximum_size != 0
            || !matches!(page_protection, 0x02 | 0x10 | 0x20)
            || allocation_attrs != SEC_IMAGE
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if file_size == 0 {
            return Err(STATUS_INVALID_FILE_FOR_SECTION);
        }
        if image.file() != file_identity {
            return Err(STATUS_INVALID_HANDLE);
        }
        let layout = if image.needs_source() {
            let layout = match layout {
                Some(layout) => layout,
                None => match &contents {
                    NativeImageContents::Snapshot(bytes) => nt_pe_loader::PeLayout::parse(bytes)
                        .map_err(nt_pe_loader::PeError::section_status)?,
                    NativeImageContents::RetainedDisk | NativeImageContents::RetainedRouted => {
                        return Err(STATUS_INVALID_IMAGE_FORMAT)
                    }
                },
            };
            validate_image_layout(&layout, file_size)?;
            Some(layout)
        } else {
            let cached = self
                .image_sections
                .cached_source_for_reservation(image, file_size)
                .map_err(map_image_error)?;
            validate_image_layout(&cached.layout, file_size)?;
            None
        };
        if let Some(ref name) = name {
            // The Directory admitted this name before the file was read.
            let Some(parent) = self.obj_ns.get(name.parent) else {
                return Err(STATUS_INVALID_HANDLE);
            };
            if parent.identity != name.parent_identity || parent.kind != OBJ_KIND_DIRECTORY {
                return Err(STATUS_INVALID_HANDLE);
            }
            if self.obj_child_case(name.parent, &name.leaf, name.ignores_case).is_some() {
                return Err(STATUS_OBJECT_NAME_COLLISION);
            }
        }
        let mut publication = self.pm.reserve_native_section_handle(
            caller,
            attributes & (nt_process::native_handle::OBJ_KERNEL_HANDLE | 0x2),
        )?;
        let mut source = None;
        let mut routed_lease = None;
        if image.needs_source() {
            let (backing, local_file, image_path) = match &mut admission {
                ImageSourceAdmission::Routed { capture, path } => {
                    let lease = match crate::hosted_routed_image_capture::reserve(
                        capture.take().expect("image File capture"),
                    ) {
                        Ok(lease) => lease,
                        Err(_capture) => {
                            publication
                                .abort(&mut self.pm)
                                .expect("unbound image handle reservation");
                            return Err(STATUS_INSUFFICIENT_RESOURCES);
                        }
                    };
                    routed_lease = Some(lease);
                    (
                        nt_memory_manager::GenericSectionBacking::routed(
                            lease,
                            file_identity,
                            file_size,
                        ),
                        None,
                        Some(core::mem::take(path)),
                    )
                }
                ImageSourceAdmission::Local {
                    backing,
                    file,
                    path,
                } => (*backing, file.take(), Some(core::mem::take(path))),
            };
            source = Some(NativeImageSource {
                backing,
                layout: layout.expect("new image layout validated before File transfer"),
                contents,
                local_file,
                image_path,
                observation_target,
                registered_file,
            });
        }
        let id = match self.image_sections.publish(image, &mut source) {
            Ok(id) => id,
            Err(error) => {
                if let ImageSourceAdmission::Local { file, .. } = &mut admission {
                    if let Some(source) = source.as_mut() {
                        **file = source.local_file.take();
                    }
                }
                if let Some(lease) = routed_lease {
                    crate::hosted_routed_image_capture::cancel_unbound(lease)
                        .expect("unbound image File capture");
                }
                publication
                    .abort(&mut self.pm)
                    .expect("unbound image handle reservation");
                return Err(map_image_error(error));
            }
        };
        if let Some(lease) = routed_lease {
            let area = self.image_sections.area(id).expect("published image area");
            assert!(crate::hosted_routed_image_capture::bind(lease, area));
        }
        let mut named = None;
        if let Some(name) = name {
            let permanent = attributes & OBJ_PERMANENT != 0;
            if let Err(error) = self.image_sections.make_permanent(id) {
                self.image_sections
                    .close_handle_group(id)
                    .expect("failed image name pin");
                publication
                    .abort(&mut self.pm)
                    .expect("unbound image handle reservation");
                return Err(map_image_error(error));
            }
            let place = NewObjectName {
                parent: name.parent,
                leaf: &name.leaf,
                ignores_case: name.ignores_case,
                parent_descriptor: Vec::new(),
            };
            let index = match self.publish_named_object(
                &place, OBJ_KIND_SECTION, permanent, name.descriptor,
            ) {
                Ok(index) => index,
                Err(status) => {
                    self.image_sections
                        .withdraw_permanent(id)
                        .expect("failed image name publication");
                    self.image_sections
                        .close_handle_group(id)
                        .expect("failed image name publication");
                    publication
                        .abort(&mut self.pm)
                        .expect("unbound image handle reservation");
                    return Err(status);
                }
            };
            self.obj_ns[index].payload = u64::from(id.section_id());
            named = Some((index, self.obj_ns[index].identity));
        }
        // ObInsertObject grants the creator its request without a check.
        let access = nt_security::NamedObjectType::Section.creator_access(desired_access);
        if let Err(status) = publication.bind(&mut self.pm, id.section_id(), access) {
            if let Some((index, _)) = named {
                self.unlink_image_section_name(index, id);
            }
            self.image_sections
                .close_handle_group(id)
                .expect("failed image handle binding");
            publication
                .abort(&mut self.pm)
                .expect("failed image handle binding reservation");
            return Err(status);
        }
        Ok(ReservedNativeImageSection {
            publication,
            id,
            named,
        })
    }
}
