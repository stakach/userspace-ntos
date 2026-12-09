//! `NtCreateDebugObject`: the Dbgk `DEBUG_OBJECT` creation service (`ntoskrnl/dbgk/dbgkobj.c`).

use super::*;

impl ExecNtHandler {
    /// NtCreateDebugObject(*DebugHandle[R10]=args[0], DesiredAccess, *OA[R8]=args[2], Flags).
    pub(super) unsafe fn nt_create_debug_object(&mut self, args: &[u64]) -> u32 {
        let out = args[0];
        if out == 0 {
            return 0xC000_0005; // STATUS_ACCESS_VIOLATION
        }
        if out & 7 != 0 {
            return 0x8000_0002; // STATUS_DATATYPE_MISALIGNMENT
        }
        if !self.probe_event_output(out, 8) {
            return 0xC000_0005;
        }
        let Some(pid) = self.pm_pid_for_pi(self.pi) else {
            return nt_process::STATUS_INVALID_HANDLE;
        };
        let flags = nt_ulong_arg(args[3]);
        let object = match self.pm.create_debug_object(flags) {
            Ok(object) => object,
            Err(status) => return status,
        };
        // DebugObject->EventsPresent: a REAL notification dispatcher object. This is an
        // internal dispatcher event, not an object-manager namespace entry, because no user
        // handle or named-open path exists for this KEVENT.
        let Some(index) = self.obj_create_internal_dispatcher_event(false, false) else {
            self.pm.destroy_debug_object(object);
            return 0xC000_009A; // STATUS_INSUFFICIENT_RESOURCES
        };
        if let Some(o) = self.pm.debug_object_mut(object) {
            o.host_event = index + 1;
        }
        let access = nt_process::dbgk::map_debug_object_access(nt_ulong_arg(args[1]));
        let Ok(handle) =
            self.insert_process_handle(pid, nt_process::HandleObject::DebugObject(object), access)
        else {
            self.pm.destroy_debug_object(object);
            return 0xC000_009A; // STATUS_INSUFFICIENT_RESOURCES
        };
        if !self.xas_write_u64(out, handle as u64) {
            let _ = self.pm.close_handle(pid, handle);
            self.pm.destroy_debug_object(object);
            return 0xC000_0005;
        }
        DBGK_OBJECTS_CREATED.fetch_add(1, Ordering::Relaxed);
        0
    }
}
