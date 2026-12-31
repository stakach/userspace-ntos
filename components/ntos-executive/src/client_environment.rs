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
        automatic_limit: USER_ADDRESS_LIMIT,
    };

    /// A WOW64 process: whatever its 32-bit code reads is below 2 GB. These pages share the last
    /// 2 MiB with KUSER_SHARED_DATA, above everything a 32-bit program asks for by address.
    const WOW64: Self = Self {
        main_teb: 0x7ffd_b000,
        peb: 0x7ffd_e000,
        nls_tables: 0x7ff5_0000,
        peb32: Some(0x7ffd_f000),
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

    pub(crate) const fn main_teb32(self) -> Option<u64> {
        match self.peb32 {
            Some(_) => Some(self.main_teb + TEB32_OFFSET as u64),
            None => None,
        }
    }

    /// The addresses, besides KUSER_SHARED_DATA, that the program itself cannot have.
    pub(crate) const fn low_pages(self) -> Option<(u64, u64)> {
        match self.peb32 {
            Some(_) => Some((self.nls_tables, KUSER_VA - self.nls_tables)),
            None => None,
        }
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
    assert!(wow64.nls_tables / 0x20_0000 == KUSER_VA / 0x20_0000);
    assert!(wow64.case_table() + NLS_TABLE_STRIDE <= wow64.ipc_buffer());
    assert!(wow64.ipc_buffer() + 0x1000 <= wow64.main_teb);
    assert!(wow64.main_teb + TEB_PAIR_BYTES <= wow64.peb);
    assert!(matches!(wow64.peb32, Some(peb32) if peb32 as u64 == wow64.peb + 0x1000
        && peb32 as u64 + 0x1000 <= KUSER_VA));
};
