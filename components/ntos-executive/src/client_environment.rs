//! Where the pages the executive makes for a new process are in that process.

use crate::*;
use nt_pe_loader::{Headers, IMAGE_FILE_MACHINE_I386};
use nt_wow64::teb::{TEB32_OFFSET, TEB_PAIR_BYTES};

/// Addresses in the process of what its programs find by address: the TEB of the thread it is
/// created with, the PEB, and the code-page tables the PEB names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClientEnvironment {
    pub(crate) main_teb: u64,
    pub(crate) peb: u64,
    /// The ANSI, OEM and case tables, [`NLS_TABLE_STRIDE`] apart.
    nls_tables: u64,
    /// The 32-bit PEB of a WOW64 process.
    pub(crate) peb32: Option<u32>,
    /// The [`ThreadWindow`]s of the threads after the first one.
    pub(crate) thread_windows: u64,
    /// Exclusive end of the addresses the system chooses for the process.
    pub(crate) automatic_limit: u64,
}

const NLS_TABLE_STRIDE: u64 = 0x2_0000;

impl ClientEnvironment {
    /// A process that runs the machine's own code.
    pub(crate) const NATIVE: Self = Self {
        main_teb: SMSS_TEB_VA,
        peb: SMSS_PEB_VA,
        nls_tables: nt_executive_layout::client::NLS_TABLES.base,
        peb32: None,
        thread_windows: nt_executive_layout::client::WORKER_LANES.base,
        automatic_limit: USER_ADDRESS_LIMIT,
    };

    /// A WOW64 process: whatever its 32-bit code reads is below 2 GB. The pages are in the last
    /// MiB before KUSER_SHARED_DATA's end, which CSRSS leaves alone when it chooses the address of
    /// its shared section. Every client maps that section at CSRSS's own address, directly below.
    /// The windows of further threads are below it, just above the 32-bit `ntdll`, where no system
    /// DLL asks to be.
    const WOW64: Self = Self {
        main_teb: 0x7ffd_b000,
        peb: 0x7ffd_e000,
        nls_tables: 0x7ff5_0000,
        peb32: Some(0x7ffd_f000),
        thread_windows: 0x7cc0_0000,
        automatic_limit: 0x7fff_0000,
    };

    pub(crate) fn for_image(headers: &Headers) -> Self {
        if headers.machine != IMAGE_FILE_MACHINE_I386 {
            Self::NATIVE
        } else if headers.is_large_address_aware() {
            Self { automatic_limit: 0xffff_0000, ..Self::WOW64 }
        } else {
            Self::WOW64
        }
    }

    /// The environment process `pi` was created with.
    pub(crate) unsafe fn of_process(pi: usize) -> Self {
        match process_vm_region_map(pi).map(|map| map.automatic_limit()) {
            None | Some(USER_ADDRESS_LIMIT) => Self::NATIVE,
            Some(automatic_limit) => Self { automatic_limit, ..Self::WOW64 },
        }
    }

    pub(crate) const fn main_teb32(self) -> Option<u64> {
        match self.peb32 {
            Some(_) => Some(self.main_teb + TEB32_OFFSET as u64),
            None => None,
        }
    }

    /// The ranges below 2 GB, first and end address, that the program itself cannot have.
    pub(crate) fn low_ranges(self) -> impl Iterator<Item = (u64, u64)> {
        let windows = (self.thread_windows, self.thread_windows + ThreadWindow::ALL_BYTES);
        self.peb32.map(|_| [windows, (self.nls_tables, KUSER_VA)]).into_iter().flatten()
    }

    pub(crate) const fn start_context(self) -> u64 {
        self.main_teb + nt_thread_start::START_CONTEXT_TEB_OFFSET
    }

    /// Where the system call stubs of `ntdll` look for the main thread's IPC buffer.
    pub(crate) const fn ipc_buffer(self) -> u64 {
        nt_syscall_abi::native_ipc_buffer_va(self.main_teb)
    }

    pub(crate) const fn ansi_table(self) -> u64 {
        self.nls_tables
    }

    pub(crate) const fn oem_table(self) -> u64 {
        self.nls_tables + NLS_TABLE_STRIDE
    }

    pub(crate) const fn case_table(self) -> u64 {
        self.nls_tables + 2 * NLS_TABLE_STRIDE
    }
}

const _: () = {
    let native = ClientEnvironment::NATIVE;
    assert!(native.ipc_buffer() == IPCBUF_VADDR);
    assert!(NLS_ANSI_FRAMES * 0x1000 <= NLS_TABLE_STRIDE);
    assert!(NLS_OEM_FRAMES * 0x1000 <= NLS_TABLE_STRIDE);
    assert!(NLS_CASE_FRAMES * 0x1000 <= NLS_TABLE_STRIDE);
    let wow64 = ClientEnvironment::WOW64;
    assert!(wow64.thread_windows % 0x20_0000 == 0);
    // Room for CSRSS's shared section, whose size the registry sets.
    const SHARED_SECTION_END: u64 = 0x7ff0_0000;
    const SHARED_SECTION_ROOM: u64 = 40 << 20;
    assert!(wow64.thread_windows + ThreadWindow::ALL_BYTES + SHARED_SECTION_ROOM <= SHARED_SECTION_END);
    assert!(SHARED_SECTION_END <= wow64.nls_tables);
    assert!(wow64.nls_tables / 0x20_0000 == KUSER_VA / 0x20_0000);
    assert!(wow64.case_table() + NLS_TABLE_STRIDE <= wow64.ipc_buffer());
    assert!(wow64.ipc_buffer() + 0x1000 <= wow64.main_teb);
    assert!(wow64.main_teb + TEB_PAIR_BYTES <= wow64.peb);
    assert!(matches!(wow64.peb32, Some(peb32) if peb32 as u64 == wow64.peb + 0x1000
        && peb32 as u64 + 0x1000 <= KUSER_VA));
};
