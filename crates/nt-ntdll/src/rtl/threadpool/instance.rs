//! `TP_CALLBACK_INSTANCE`: the per-callback record behind the `TpCallback*` exports.

/// Actions a callback asks to run after it (and its finalization callback) returns. Each slot
/// keeps its first setting, as in Wine's `TpCallback*OnCompletion`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CompletionActions {
    critical_section: usize,
    mutex: usize,
    semaphore: usize,
    semaphore_count: u32,
    event: usize,
    library: usize,
}

/// The native operations completion actions perform.
pub trait CompletionOps {
    fn leave_critical_section(&mut self, critical_section: usize);
    fn release_mutant(&mut self, mutant: usize) -> u32;
    fn release_semaphore(&mut self, semaphore: usize, count: u32) -> u32;
    fn set_event(&mut self, event: usize) -> u32;
    fn unload_dll(&mut self, module: usize);
}

impl CompletionActions {
    pub fn leave_critical_section(&mut self, critical_section: usize) {
        if self.critical_section == 0 {
            self.critical_section = critical_section;
        }
    }

    pub fn release_mutex(&mut self, mutex: usize) {
        if self.mutex == 0 {
            self.mutex = mutex;
        }
    }

    pub fn release_semaphore(&mut self, semaphore: usize, count: u32) {
        if self.semaphore == 0 {
            self.semaphore = semaphore;
            self.semaphore_count = count;
        }
    }

    pub fn set_event(&mut self, event: usize) {
        if self.event == 0 {
            self.event = event;
        }
    }

    pub fn unload_dll(&mut self, module: usize) {
        if self.library == 0 {
            self.library = module;
        }
    }

    /// Run the recorded actions in Wine's order. A failed mutex, semaphore or event release
    /// skips every later action.
    pub fn run(&self, ops: &mut impl CompletionOps) {
        if self.critical_section != 0 {
            ops.leave_critical_section(self.critical_section);
        }
        if self.mutex != 0 && ops.release_mutant(self.mutex) != 0 {
            return;
        }
        if self.semaphore != 0 && ops.release_semaphore(self.semaphore, self.semaphore_count) != 0 {
            return;
        }
        if self.event != 0 && ops.set_event(self.event) != 0 {
            return;
        }
        if self.library != 0 {
            ops.unload_dll(self.library);
        }
    }
}

/// One running callback. The worker owns it on its stack and hands its address to the callback
/// as the `TP_CALLBACK_INSTANCE`.
#[derive(Debug, Eq, PartialEq)]
pub struct Instance {
    pub(super) object: usize,
    pub(super) thread_id: u64,
    pub(super) associated: bool,
    pub(super) may_run_long: bool,
    pub actions: CompletionActions,
}

impl Instance {
    pub fn new(object: usize, thread_id: u64, may_run_long: bool) -> Self {
        Self {
            object,
            thread_id,
            associated: true,
            may_run_long,
            actions: CompletionActions::default(),
        }
    }

    pub fn object(&self) -> usize {
        self.object
    }

    pub fn associated(&self) -> bool {
        self.associated
    }
}
