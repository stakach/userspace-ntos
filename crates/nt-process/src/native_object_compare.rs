//! `NtCompareObjects`: whether two handles name the same object.
//!
//! The comparison is as fine as [`HandleObject`]'s identities. A `RegistryKey` identity names the
//! key rather than one open of it, so two opens of one key compare equal, as they do in Wine.

use crate::native_handle::{NativeHandleCaller, NativeHandleScope};
use crate::{HandleObject, ProcessManager, STATUS_INVALID_HANDLE, STATUS_SUCCESS};

pub const STATUS_NOT_SAME_OBJECT: u32 = 0xC000_01AC;

impl ProcessManager {
    /// Both handles are referenced, the first one first, without requiring any access.
    pub fn compare_native_objects(
        &self,
        caller: NativeHandleCaller,
        first: u64,
        second: u64,
    ) -> u32 {
        let objects = self
            .native_object_identity(caller, first)
            .and_then(|first| Ok((first, self.native_object_identity(caller, second)?)));
        match objects {
            Ok((first, second)) if first == second => STATUS_SUCCESS,
            Ok(_) => STATUS_NOT_SAME_OBJECT,
            Err(status) => status,
        }
    }

    fn native_object_identity(
        &self,
        caller: NativeHandleCaller,
        value: u64,
    ) -> Result<HandleObject, u32> {
        let object = match self.decode_native_handle(caller, value)? {
            NativeHandleScope::CurrentProcess => HandleObject::Process(caller.effective_process()),
            NativeHandleScope::CurrentThread => {
                HandleObject::Thread(caller.original_thread().thread_id())
            }
            NativeHandleScope::Table { owner, handle, .. } => {
                self.lookup_handle(owner, handle).ok_or(STATUS_INVALID_HANDLE)?
            }
        };
        // A primary-token handle may be recorded by its process; the token is the object.
        Ok(match object {
            HandleObject::Token(pid) => self
                .process_primary_token(pid)
                .map_or(object, HandleObject::TokenObject),
            object => object,
        })
    }
}
