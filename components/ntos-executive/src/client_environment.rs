//! Where the pages the executive makes for a new process are in that process.

use crate::*;

/// Addresses in the process of what its programs find by address: the TEB of the thread it is
/// created with, the PEB, and the code-page tables the PEB names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClientEnvironment {
    pub(crate) main_teb: u64,
    pub(crate) peb: u64,
    /// The ANSI, OEM and case tables, [`NLS_TABLE_STRIDE`] apart.
    nls_tables: u64,
}

const NLS_TABLE_STRIDE: u64 = 0x2_0000;

impl ClientEnvironment {
    /// A process that runs the machine's own code.
    pub(crate) const NATIVE: Self = Self {
        main_teb: SMSS_TEB_VA,
        peb: SMSS_PEB_VA,
        nls_tables: nt_executive_layout::client::NLS_TABLES.base,
    };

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
};
