//! The handle classes of `NtQuerySystemInformation`, and the type of the object behind a handle.

use super::*;
use nt_object_manager::type_catalog::NativeObjectType;
use nt_object_manager::win32k_ob::{classify, ObKind};
use nt_process::{reserve_object::ReserveKind, HandleObject};
use nt_syscall::system_information::{encode_handle_list, SystemHandle};
use nt_syscall::STATUS_INFO_LENGTH_MISMATCH;

const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;

impl ExecNtHandler {
    /// `namespace_kind` is the kind of a handle's own namespace entry, if that is what it names.
    pub(super) fn native_object_type(
        &self,
        object: HandleObject,
        namespace_kind: Option<u8>,
    ) -> NativeObjectType {
        let named = match namespace_kind {
            Some(OBJ_KIND_DIRECTORY) => Some(NativeObjectType::Directory),
            Some(OBJ_KIND_SYMBOLIC_LINK) => Some(NativeObjectType::SymbolicLink),
            Some(OBJ_KIND_EVENT) => Some(NativeObjectType::Event),
            Some(OBJ_KIND_SEMAPHORE) => Some(NativeObjectType::Semaphore),
            Some(OBJ_KIND_MUTANT) => Some(NativeObjectType::Mutant),
            Some(OBJ_KIND_TIMER) => Some(NativeObjectType::Timer),
            Some(OBJ_KIND_IO_COMPLETION) => Some(NativeObjectType::IoCompletion),
            _ => None,
        };
        named.unwrap_or_else(|| Self::handle_object_type(object))
    }

    fn handle_object_type(object: HandleObject) -> NativeObjectType {
        match object {
            HandleObject::Process(_) => NativeObjectType::Process,
            HandleObject::Thread(_) => NativeObjectType::Thread,
            HandleObject::Section(_) => NativeObjectType::Section,
            HandleObject::Event(_) => NativeObjectType::Event,
            HandleObject::KeyedEvent(_) => NativeObjectType::KeyedEvent,
            HandleObject::Reserve { kind: ReserveKind::UserApc, .. } =>
                NativeObjectType::UserApcReserve,
            HandleObject::Reserve { kind: ReserveKind::IoCompletion, .. } =>
                NativeObjectType::IoCompletionReserve,
            HandleObject::File(_)
            | HandleObject::RoutedFile { .. }
            | HandleObject::DiskFile { .. }
            | HandleObject::OverlayFile(_) => NativeObjectType::File,
            HandleObject::IoCompletion(_) => NativeObjectType::IoCompletion,
            HandleObject::RegistryKey(_) => NativeObjectType::Key,
            HandleObject::ObjectDirectory(_) => NativeObjectType::Directory,
            HandleObject::DynamicObject { .. } => NativeObjectType::Object,
            HandleObject::UserObject(target) => match classify(target.object_type) {
                Some(ObKind::WindowStation) => NativeObjectType::WindowStation,
                Some(ObKind::Desktop) => NativeObjectType::Desktop,
                Some(ObKind::Other) | None => NativeObjectType::Object,
            },
            HandleObject::Token(_) | HandleObject::TokenObject(_) => NativeObjectType::Token,
            HandleObject::DebugObject(_) => NativeObjectType::DebugObject,
            HandleObject::Job(_) => NativeObjectType::Job,
            HandleObject::AlpcPort { .. } => NativeObjectType::AlpcPort,
            HandleObject::Opaque(tag) if tag & SEMAPHORE_HANDLE_TAG_MASK == SEMAPHORE_HANDLE_TAG =>
                NativeObjectType::Semaphore,
            HandleObject::Opaque(tag) if tag & MUTANT_HANDLE_TAG_MASK == MUTANT_HANDLE_TAG =>
                NativeObjectType::Mutant,
            HandleObject::Opaque(tag) if tag & TIMER_HANDLE_TAG_MASK == TIMER_HANDLE_TAG =>
                NativeObjectType::Timer,
            HandleObject::Opaque(tag)
                if tag & OBJECT_NAMESPACE_HANDLE_TAG_MASK == SYMBOLIC_LINK_HANDLE_TAG =>
                NativeObjectType::SymbolicLink,
            HandleObject::Opaque(_) => NativeObjectType::Object,
        }
    }

    /// The open objects of a type and their handles.
    pub(super) fn type_totals(&self, object_type: NativeObjectType) -> (u32, u32) {
        self.pm.handle_totals(|object| Self::handle_object_type(object) == object_type)
    }

    /// `OB_FLAG_PERMANENT`. The token store owns it for a token, the directory entry for any other
    /// named object.
    pub(super) fn query_object_is_permanent(
        &self,
        object: HandleObject,
        namespace_index: Option<usize>,
    ) -> bool {
        if let HandleObject::TokenObject(token) = object {
            return self.token_store.is_permanent(token) == Some(true);
        }
        self.query_object_namespace_index(object, namespace_index)
            .and_then(|index| self.obj_ns.get(index))
            .is_some_and(|entry| entry.permanent)
    }

    /// `SystemHandleInformation` and `SystemExtendedHandleInformation`.
    pub(super) unsafe fn query_handle_list(
        &mut self,
        class: u32,
        buffer: u64,
        length: usize,
        return_length: u64,
    ) -> u32 {
        let _transient = crate::allocator::enter_transient();
        let output = encode_handle_list(class, self.pm.listed_handles().map(|listed| SystemHandle {
            process_id: listed.process_id.into(),
            handle: listed.handle.into(),
            granted_access: listed.granted_access,
            attributes: listed.attributes,
            object_type_index: Self::handle_object_type(listed.object).index(),
        }));
        if return_length != 0 {
            self.xas_write_u32(return_length, output.len() as u32);
        }
        if output.len() > length {
            STATUS_INFO_LENGTH_MISMATCH
        } else if self.xas_try_write_buf(buffer, &output) {
            0
        } else {
            STATUS_ACCESS_VIOLATION
        }
    }
}
