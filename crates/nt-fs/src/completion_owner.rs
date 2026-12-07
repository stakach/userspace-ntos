//! Lifetime notice for overlay FILE_OBJECTs bound to an I/O completion port. The executive's
//! File-completion table owns the binding; this filesystem only reports when a bound object is
//! destroyed, and keeps its number out of reuse until the executive has released the binding.

use alloc::vec::Vec;

use super::*;

impl FileSystem {
    /// The executive bound this FILE_OBJECT (a port or notification modes): report its
    /// destruction through [`take_retired_completion_bindings`](Self::take_retired_completion_bindings).
    pub fn zw_bind_completion_owner(&mut self, handle: u64) -> Result<(), u32> {
        let index = self.checked_file_io_index(handle)?;
        self.handles[index]
            .as_mut()
            .ok_or(STATUS_INVALID_HANDLE)?
            .completion_bound = true;
        Ok(())
    }

    /// Bound FILE_OBJECTs destroyed since the last call. Their numbers become reusable now.
    pub fn take_retired_completion_bindings(&mut self) -> Vec<u64> {
        core::mem::take(&mut self.retired_completion_bindings)
    }

    /// Whether a new open must skip this number until its binding is released.
    pub(super) fn completion_number_retired(&self, index: usize) -> bool {
        self.retired_completion_bindings.contains(&(index as u64))
    }

    /// Destroy the FILE_OBJECT whose last reference just went.
    pub(super) fn free_file_object(&mut self, index: usize) {
        if self.handles[index]
            .take()
            .is_some_and(|object| object.completion_bound)
        {
            self.retired_completion_bindings.push(index as u64);
        }
    }
}

#[cfg(test)]
#[path = "completion_owner_tests.rs"]
mod tests;
