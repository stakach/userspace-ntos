//! The addresses in a process that a thread after its first one gets: one of a fixed number of
//! equal windows, each with a stack, the IPC buffer, the TEBs and the start code.

use crate::*;

/// Window `slot` of a process, by its lowest address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ThreadWindow(u64);

const IPC_BUFFER: u64 = 0x1_0000;
const TEB: u64 = 0x2_0000;
const START_CODE: u64 = 0x3_0000;

impl ThreadWindow {
    /// What the windows of one process take together.
    pub(crate) const ALL_BYTES: u64 = TP_WORKER_SLOT_COUNT as u64 * TP_WORKER_EXEC_STRIDE;

    /// `windows` is where the process has its first one.
    pub(crate) const fn new(windows: u64, slot: usize) -> Self {
        Self(windows + slot as u64 * TP_WORKER_EXEC_STRIDE)
    }

    pub(crate) const fn stack_base(self) -> u64 {
        self.0
    }

    pub(crate) const fn stack_top(self) -> u64 {
        self.0 + TP_WORKER_STACK_FRAMES * 0x1000
    }

    /// The stack pointer of a thread that starts on the window's own stack.
    pub(crate) const fn context_rsp(self) -> u64 {
        ((self.stack_top() - 6 * 8) & !15) - 8
    }

    pub(crate) const fn ipc_buffer(self) -> u64 {
        self.0 + IPC_BUFFER
    }

    pub(crate) const fn teb(self) -> u64 {
        self.0 + TEB
    }

    pub(crate) const fn start_code(self) -> u64 {
        self.0 + START_CODE
    }

    /// The start code of the thread whose TEB is at `teb`.
    pub(crate) const fn start_code_of(teb: u64) -> u64 {
        teb + (START_CODE - TEB)
    }
}

const _: () = {
    let window = ThreadWindow::new(ClientEnvironment::NATIVE.thread_windows, 4);
    assert!(nt_syscall_abi::native_ipc_buffer_va(window.teb()) == window.ipc_buffer());
    assert!(ThreadMemoryLayout::new(
        window.stack_base(),
        TP_WORKER_STACK_FRAMES,
        window.ipc_buffer(),
        window.teb(),
        window.start_code(),
    )
    .is_some());
    assert!(window.context_rsp() & 15 == 8);
    assert!(window.context_rsp() >= window.stack_base() && window.context_rsp() < window.stack_top());
    assert!(START_CODE + 0x1000 <= TP_WORKER_EXEC_STRIDE);
};
