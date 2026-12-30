//! The File behind an address: `MemoryMappedFilenameInformation`, `ProcessImageFileName` and
//! `NtAreMappedFilesTheSame`.

use super::*;
use nt_memory_manager::image_section::ImageViewRef;
use nt_memory_manager::mapped_files::{
    compare_mapped_files, AddressUse, MappedFileView, STATUS_INVALID_ADDRESS,
};
use nt_memory_manager::{SectionFileIdentity, SectionIdentity};

/// A File's name in two parts: its volume's Device name, and its path from that volume's root.
pub(super) struct MappedFileName {
    pub(super) device: Vec<u16>,
    pub(super) path: Vec<u16>,
}

/// Who holds the File a view maps.
enum FileOwner {
    Image(ImageViewRef),
    Data { index: usize, section: SectionIdentity },
    /// Loaded from the installed volume before any Section existed.
    Installed(Vec<u8>),
    /// No File was recorded for the view.
    Unrecorded,
}

struct MappedFile {
    base: u64,
    image: bool,
    owner: FileOwner,
}

enum Mapping {
    NoFile,
    File(MappedFile),
}

const SEPARATOR: u16 = b'\\' as u16;

fn wide_path(path: &[u8]) -> Vec<u16> {
    let text = alloc::string::String::from_utf8_lossy(path);
    let relative = text.trim_start_matches(['\\', '/']);
    core::iter::once(SEPARATOR)
        .chain(relative.encode_utf16().map(|unit| if unit == b'/' as u16 { SEPARATOR } else { unit }))
        .collect()
}

impl ExecNtHandler {
    /// NtAreMappedFilesTheSame(File1MappedAsAnImage, File2MappedAsFile).
    pub(super) unsafe fn nt_are_mapped_files_the_same(&self, args: &[u64]) -> u32 {
        let result = self.address_use(args[0]).and_then(|first| {
            compare_mapped_files(first, self.address_use(args[1])?)
        });
        result.map_or_else(|status| status, |()| 0)
    }

    unsafe fn address_use(&self, address: u64) -> Result<Option<AddressUse>, u32> {
        Ok(match self.mapping_at(self.pi, address)? {
            None => None,
            Some(Mapping::NoFile) => Some(AddressUse::NoFile),
            Some(Mapping::File(view)) => Some(AddressUse::File(MappedFileView {
                base: view.base,
                image: view.image,
                file: self.mapped_file_identity(&view.owner),
            })),
        })
    }

    /// The name of the File mapped at an address.
    pub(super) unsafe fn mapped_file_name(
        &self,
        pi: usize,
        address: u64,
    ) -> Result<MappedFileName, u32> {
        match self.mapping_at(pi, address)? {
            Some(Mapping::File(view)) => self.file_owner_name(&view.owner),
            None | Some(Mapping::NoFile) => Err(STATUS_INVALID_ADDRESS),
        }
    }

    /// The NT path of the File a live process was created from.
    pub(crate) unsafe fn process_image_path(&self, pid: nt_process::ProcessId) -> Option<Vec<u16>> {
        let owner = self.process_image_file_owner(self.pi_for_pid(pid)?);
        let mut name = self.file_owner_name(&owner).ok()?;
        name.device.append(&mut name.path);
        Some(name.device)
    }

    /// The NT name a process gets from the File of its image Section. `None` is a File that has
    /// no such name.
    pub(super) unsafe fn native_process_image_name(
        &self,
        view: ImageViewRef,
        out: &mut [u8; nt_exe_image::MAX_NT_IMAGE_PATH],
    ) -> Result<Option<(usize, nt_exe_image::HostedImageRoot)>, u32> {
        let name = self.file_owner_name(&FileOwner::Image(view))?;
        let installed = (name.device == installed_volume_name())
            .then_some(crate::installed_layout::ROOT);
        let utf8 = |units: &[u16]| alloc::string::String::from_utf16(units)
            .map_err(|_| nt_process::STATUS_INVALID_PARAMETER);
        Ok(nt_exe_image::image_name::process_image_name(
            installed, utf8(&name.device)?.as_bytes(), utf8(&name.path)?.as_bytes(), out,
        ))
    }

    /// The path of a live process's image below a drive letter.
    pub(crate) unsafe fn process_dos_image_path(
        &self,
        pid: nt_process::ProcessId,
    ) -> Option<Vec<u16>> {
        let process = self.pm.process(pid)?;
        let pi = self.pi_for_pid(pid);
        let root = pi.and_then(|pi| self.hosted_process_image(pi)).map(|image| image.image_root);
        let prefix = match root {
            Some(nt_exe_image::HostedImageRoot::Volume) => {
                let name = self.file_owner_name(&self.process_image_file_owner(pi?)).ok()?;
                let directory = self.obj_resolve(b"\\??", 0)?;
                let links = self.obj_ns.iter()
                    .filter(|entry| entry.is_live() && entry.parent == directory
                        && entry.kind == OBJ_KIND_SYMBOLIC_LINK)
                    .map(|entry| (entry.name(), entry.target()));
                return nt_exe_image::image_name::dos_drive_path(links, &name.device, &name.path);
            }
            Some(nt_exe_image::HostedImageRoot::SystemRoot) => crate::installed_layout::DOS_ROOT_PREFIX,
            Some(nt_exe_image::HostedImageRoot::System32) | None => {
                crate::installed_layout::DOS_SYSTEM32_PREFIX
            }
        };
        Some(prefix.iter().chain(process.image_file_name.as_bytes())
            .map(|&byte| u16::from(byte)).collect())
    }

    unsafe fn mapping_at(&self, pi: usize, address: u64) -> Result<Option<Mapping>, u32> {
        if address >= USER_ADDRESS_LIMIT {
            return Ok(None);
        }
        let page = address & !0xfff;
        if let Some(view) = self.native_image_view_for_page(pi, page)? {
            let owner = FileOwner::Image(view.view);
            return Ok(Some(Mapping::File(MappedFile { base: view.base, image: true, owner })));
        }
        let ctx = self.loop_ctx.ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        let sections = &*ctx.generic_sections;
        if let Some((index, view)) = sections.view_for_page(pi, page) {
            let section = sections.section(index).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
            let identity =
                sections.section_identity(index).ok_or(nt_process::STATUS_INVALID_HANDLE)?;
            if section.backing.file.is_none() {
                return Ok(Some(Mapping::NoFile));
            }
            let owner = FileOwner::Data { index, section: identity };
            return Ok(Some(Mapping::File(MappedFile { base: view.base, image: false, owner })));
        }
        if let Some(allocation) = process_committed_image_allocation(pi as u64, page) {
            let base = allocation.allocation_base;
            let main_image = self.pm_pid_for_pi(pi).and_then(|pid| self.pm.process_image_base(pid));
            let owner = if main_image == Some(base) {
                self.process_image_file_owner(pi)
            } else if base == ctx.nt_base {
                FileOwner::Installed(crate::installed_layout::NTDLL.to_vec())
            } else {
                FileOwner::Unrecorded
            };
            return Ok(Some(Mapping::File(MappedFile { base, image: true, owner })));
        }
        let information = self.query_memory_basic_information(pi, page)?;
        Ok((information.state != nt_address_space::MEM_FREE).then_some(Mapping::NoFile))
    }

    /// The Section File a process was created from, or the installed image it was booted from.
    unsafe fn process_image_file_owner(&self, pi: usize) -> FileOwner {
        const SYSTEM_ROOT: &[u8] = b"\\SystemRoot\\";
        let pid = self.pm_pid_for_pi(pi);
        let live = self.process_image_owners.iter()
            .find_map(|owner| owner.view_for_live_process(pid?));
        if let Some(view) = live {
            return FileOwner::Image(view);
        }
        let installed = self.hosted_process_image(pi)
            .and_then(|image| image.nt_image_path.strip_prefix(SYSTEM_ROOT));
        installed.map_or(FileOwner::Unrecorded, |path| {
            FileOwner::Installed([crate::installed_layout::ROOT_PREFIX, path].concat())
        })
    }

    unsafe fn mapped_file_identity(&self, owner: &FileOwner) -> Option<SectionFileIdentity> {
        match owner {
            FileOwner::Image(view) => self.image_sections.source_for_view(*view)?.backing.file,
            FileOwner::Data { index, .. } => {
                (&*self.loop_ctx?.generic_sections).section(*index)?.backing.file
            }
            FileOwner::Installed(_) | FileOwner::Unrecorded => None,
        }
    }

    unsafe fn file_owner_name(&self, owner: &FileOwner) -> Result<MappedFileName, u32> {
        const STATUS_FILE_INVALID: u32 = 0xC000_0098;
        const INVALID: u32 = nt_process::STATUS_INVALID_HANDLE;
        let routed = match owner {
            FileOwner::Image(view) => {
                let source = self.image_sections.source_for_view(*view).ok_or(INVALID)?;
                let Some(lease) = source.backing.routed_lease else {
                    return installed_name(source.image_path.as_deref().ok_or(STATUS_FILE_INVALID)?);
                };
                let (file_id, ..) =
                    crate::hosted_routed_image_capture::route(lease, view.area()).ok_or(INVALID)?;
                file_id
            }
            FileOwner::Data { index, section } => {
                let sections = &*self.loop_ctx.ok_or(INVALID)?.generic_sections;
                let backing = sections.section(*index).ok_or(INVALID)?.backing;
                if let Some(lease) = backing.routed_lease {
                    crate::hosted_routed_section_capture::route(lease, *section)
                        .ok_or(INVALID)?
                        .file_id
                } else if let Some(lease) = backing.local_lease {
                    let object = crate::local_section_file::bound_disk_object(lease, *section)
                        .ok_or(INVALID)?;
                    return installed_name(self.readonly_file_opens.get(object)?.volume_relative_path());
                } else {
                    return installed_name(
                        crate::writable_fs::opened_name(backing.overlay_file_id)?.as_bytes(),
                    );
                }
            }
            FileOwner::Installed(path) => return installed_name(path),
            FileOwner::Unrecorded => return Err(STATUS_FILE_INVALID),
        };
        let device = Self::routed_file_device_name(routed, None).ok_or(INVALID)?;
        let file = driver_launch::io_manager_mut()
            .file(nt_io_manager::FileId(routed))
            .ok_or(INVALID)?;
        let path = file.opened_path().map_err(|_| nt_address_space::STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(MappedFileName { device, path: path.as_units().to_vec() })
    }
}

/// The name of a file on the installed volume, under the Device that volume is mounted on.
fn installed_name(path: &[u8]) -> Result<MappedFileName, u32> {
    Ok(MappedFileName { device: installed_volume_name(), path: wide_path(path) })
}

fn installed_volume_name() -> Vec<u16> {
    crate::mounted_volume::exec_volume_device()
        .and_then(|id| {
            let io = driver_launch::io_manager_mut();
            Some(io.file_device_name(nt_io_manager::DeviceId(id))?.to_unicode_string().as_units().to_vec())
        })
        .unwrap_or_else(|| wide_path(crate::installed_layout::DEVICE_VOLUME))
}
