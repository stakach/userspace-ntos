//! The boot volume's questions to the memory manager: may a file be cut, written or deleted?
use nt_fs::FileSectionChecks;
use nt_memory_manager::file_section_use::{FileSectionUse, FlushFor};
use nt_memory_manager::{SectionFileIdentity, SectionMountId};

struct Shared(FileSectionUse);
// SAFETY: root runs one thread, and no borrow of the table outlives one of its methods.
unsafe impl Sync for Shared {}
static FILE_USE: Shared = Shared(FileSectionUse::new());

/// The table that every section owner keeps current.
pub(crate) fn file_use() -> &'static FileSectionUse {
    &FILE_USE.0
}

/// One layer of the boot volume. A section names its file by the layer's own mount when the
/// executive opened the file, and by the volume's device when a caller did.
struct Layer {
    own_mount: unsafe fn() -> Option<SectionMountId>,
    /// The layer's part of the index that `FileInternalInformation` reports.
    index_bits: u64,
}

impl Layer {
    fn all(&self, file_id: u64, allows: impl Fn(SectionFileIdentity) -> bool) -> bool {
        let own = unsafe { (self.own_mount)() }.map(|mount| SectionFileIdentity { mount, file_id });
        let routed = crate::mounted_volume::exec_volume_section_mount()
            .map(|mount| SectionFileIdentity { mount, file_id: self.index_bits | file_id });
        [own, routed].into_iter().flatten().all(allows)
    }
}

impl FileSectionChecks for Layer {
    fn can_be_truncated(&self, file_id: u64, size: u64) -> bool {
        self.all(file_id, |file| file_use().can_be_truncated(file, size))
    }
    fn image_free_for_write(&self, file_id: u64) -> bool {
        self.all(file_id, |file| file_use().flush_image(file, FlushFor::Write))
    }
    fn free_for_delete(&self, file_id: u64) -> bool {
        self.all(file_id, |file| file_use().flush_image(file, FlushFor::Delete))
    }
}

static WRITABLE: Layer = Layer {
    own_mount: crate::writable_fs::writable_mount_id,
    index_bits: nt_fs::OVERLAY_FILE_INDEX_BIT,
};
static INSTALLED: Layer = Layer { own_mount: crate::fs_loader::exec_fs_mount_identity, index_bits: 0 };

/// Files of the writable layer, by their stable node id.
pub(crate) fn writable_files() -> &'static dyn FileSectionChecks {
    &WRITABLE
}

/// Files of the installed layer. They never change, but a caller sees one file with one name:
/// what still maps the installed file protects the writable copy that takes its place.
pub(crate) fn installed_files() -> &'static dyn FileSectionChecks {
    &INSTALLED
}
