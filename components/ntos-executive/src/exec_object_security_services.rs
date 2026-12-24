//! NtQuerySecurityObject and NtSetSecurityObject (ReactOS `ob/obsecure.c:807-981`).

use super::*;
use nt_process::native_handle::NativeHandleCaller;
use nt_process::HandleObject;

impl ExecNtHandler {
    /// NtQuerySecurityObject's reply: the length is always returned, the descriptor only when the
    /// caller's buffer holds all of it.
    pub(super) unsafe fn write_security_query(&mut self, args: &[u64], descriptor: &[u8]) -> u32 {
        const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
        const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
        let (buffer, buffer_length, result_length) =
            (args[2], nt_ulong_arg(args[3]) as usize, args[4]);
        if result_length == 0
            || !unsafe {
                self.xas_write_u32(result_length, descriptor.len().min(u32::MAX as usize) as u32)
            }
        {
            return STATUS_ACCESS_VIOLATION;
        }
        if buffer == 0 || buffer_length < descriptor.len() {
            return STATUS_BUFFER_TOO_SMALL;
        }
        if !unsafe { self.probe_user_output(buffer, descriptor.len()) }
            || !unsafe { self.xas_try_write_buf(buffer, descriptor) }
        {
            return STATUS_ACCESS_VIOLATION;
        }
        0
    }

    /// Reference `handle` for either service if its object's descriptor is stored by the
    /// executive. `None` leaves process, thread, directory, section, file, window station, desktop
    /// and key handles, and invalid ones, to their own paths.
    pub(super) fn stored_security_object(
        &self,
        caller: NativeHandleCaller,
        handle: u64,
        required_access: u32,
    ) -> Result<Option<HandleObject>, u32> {
        let Ok(target) = self.pm.inspect_native_close_target(caller, handle) else {
            return Ok(None);
        };
        let object = target.object();
        let stored = match object {
            HandleObject::Job(_)
            | HandleObject::Token(_)
            | HandleObject::TokenObject(_)
            | HandleObject::DebugObject(_)
            | HandleObject::KeyedEvent(_) => true,
            // DATA Sections have their own store.
            HandleObject::Section(section) =>
                native_image_sections::NativeImageSectionId::from_section_id(section).is_some(),
            _ => self.named_handle_target(object).is_some(),
        };
        if !stored {
            return Ok(None);
        }
        let granted = target.information().granted_access.unwrap_or(0);
        // ObReferenceObjectByHandle does not check a kernel-mode reference.
        if caller.mode() == nt_types::AccessMode::UserMode
            && granted & required_access != required_access
        {
            return Err(nt_security::STATUS_ACCESS_DENIED);
        }
        Ok(Some(object))
    }

    fn stored_object_descriptor(&self, object: HandleObject) -> Result<Option<&[u8]>, u32> {
        self.duplicate_security(object)
            .transpose()?
            .stored_descriptor()
            .ok_or(nt_process::STATUS_INVALID_HANDLE)
    }

    pub(super) fn query_stored_object_security(
        &self,
        object: HandleObject,
        security_information: u32,
    ) -> Result<Vec<u8>, u32> {
        nt_security::query_object_security(
            self.stored_object_descriptor(object)?,
            security_information,
        )
    }

    /// Capture the caller's descriptor, apply its selected components and replace the object's
    /// record.
    pub(super) fn set_stored_object_security(
        &mut self,
        object: HandleObject,
        security_information: u32,
        address: u64,
    ) -> Result<(), u32> {
        let modification = self.capture_user_security_descriptor(address)?;
        let _durable = allocator::enter_durable();
        let updated = nt_security::set_object_security(
            self.stored_object_descriptor(object)?,
            security_information,
            &modification,
        )?;
        let (records, identity) = match object {
            HandleObject::Job(job) => return self.pm.insert_job_security(job, updated),
            HandleObject::DebugObject(debug) => {
                return self.pm.insert_debug_object_security(debug, updated)
            }
            HandleObject::TokenObject(token) => {
                return self.token_store.insert_object_security(token, updated)
            }
            HandleObject::Token(pid) => {
                let token = self.pm.process_primary_token(pid)
                    .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
                return self.token_store.insert_object_security(token, updated);
            }
            HandleObject::KeyedEvent(identity) => (&mut self.keyed_event_security, identity),
            HandleObject::Section(_) => {
                let index = self.query_object_namespace_index(object, None)
                    .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
                (&mut self.named_object_security, self.obj_ns[index].identity)
            }
            _ => {
                let index = self.named_handle_target(object).and_then(|(_, index)| index)
                    .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
                (&mut self.named_object_security, self.obj_ns[index].identity)
            }
        };
        let (_, stored) = records.iter_mut().find(|(owned, _)| *owned == identity)
            .ok_or(nt_process::STATUS_INVALID_HANDLE)?;
        *stored = updated;
        Ok(())
    }
}
