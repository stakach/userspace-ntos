//! Exact routed page source identity, and the services that wait for such a page.

use crate::exec_handler::native_image_view::NativeImageViewDescriptor;
use crate::ExecNtHandler;
use nt_address_space::FaultAccess;
use nt_memory_manager::{GenericSectionView, RoutedSectionLease, SectionIdentity};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RoutedPageInSource {
    Mapped {
        section: SectionIdentity,
        view: GenericSectionView,
        lease: RoutedSectionLease,
    },
    Image {
        view: NativeImageViewDescriptor,
        lease: RoutedSectionLease,
    },
}

/// A service that holds its own caller and is told when its page is mapped, or why it is not.
#[derive(Clone, Copy)]
pub(crate) enum PageInCoordinator {
    VmLock { token: u64, caller_pi: usize },
    VmCopy { token: u64, caller_pi: usize },
    FileModeInput {
        identity: nt_io_manager::PendingFileIoIdentity,
        irp_id: u64,
        token: u64,
    },
    /// win32k, called by a thread of `caller_pi`. No Reply is parked: win32k repeats its
    /// instruction.
    Provider { token: u64, caller_pi: usize },
}

impl PageInCoordinator {
    /// The process of the waiting caller; `target` is the one the page belongs to.
    pub(crate) fn caller_pi(self, target: usize) -> usize {
        match self {
            Self::VmLock { caller_pi, .. }
            | Self::VmCopy { caller_pi, .. }
            | Self::Provider { caller_pi, .. } => caller_pi,
            Self::FileModeInput { .. } => target,
        }
    }

    /// False when the coordinator does not know this page: the caller must retain its row.
    pub(crate) unsafe fn page_completed(
        self,
        pi: usize,
        page: u64,
        source: RoutedPageInSource,
        status: u32,
    ) -> bool {
        match self {
            Self::VmLock { token, .. } => {
                crate::vm_lock_pagein_work::page_completed(token, pi, page, source, status)
            }
            Self::VmCopy { token, .. } => {
                crate::vm_copy_work::page_completed(token, pi, page, source, status)
            }
            Self::FileModeInput { identity, irp_id, token } => {
                crate::service_sec_image::file_mode_input_page_completed(
                    identity, irp_id, token, pi, page, status,
                )
            }
            Self::Provider { token, .. } => {
                crate::service_sec_image::provider_view_pagein::page_completed(token, pi, page, status)
            }
        }
    }
}

/// Start reading a page of a view for `coordinator`. `None` when no driver has to read it.
pub(crate) unsafe fn submit(
    handler: &mut ExecNtHandler,
    coordinator: PageInCoordinator,
    pi: usize,
    page: u64,
    access: FaultAccess,
    reply: u64,
) -> Result<Option<RoutedPageInSource>, u32> {
    match handler.query_memory_basic_information(pi, page)?.type_ {
        nt_address_space::MEM_MAPPED => crate::section_pagein_work::submit_for(
            handler, coordinator, pi, page, access, reply,
        )
        .map(Some),
        nt_address_space::MEM_IMAGE => crate::native_image_pagein_work::submit_for(
            handler, coordinator, pi, page, access, reply,
        ),
        _ => Err(nt_address_space::STATUS_CONFLICTING_ADDRESSES),
    }
}
