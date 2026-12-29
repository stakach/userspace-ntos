//! `NtQueryObject(ObjectNameInformation)` for objects named by their type's QueryName
//! procedure instead of the object header: a File (`IopQueryNameFile`) and a Key
//! (`CmpQueryKeyName`).

use super::*;
use nt_io_manager::file_object_name::{
    answer_file_object_name, FileObjectNameAnswer, FILE_OBJECT_NAME_SCRATCH_BYTES,
    OBJECT_NAME_INFORMATION_HEADER_BYTES,
};

const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC000_0004;
const STATUS_KEY_DELETED: u32 = 0xC000_017C;
const STATUS_NAME_TOO_LONG: u32 = 0xC000_0106;
const FILE_NAME_INFORMATION_CLASS: u64 = 9;

impl ExecNtHandler {
    /// The name of the Device a routed File was opened on, which is the volume's for a File of a
    /// mounted file system, as UTF-16 units; empty for an
    /// unnamed Device. `None` when the File or its Device is gone.
    pub(super) fn routed_file_device_name(file_id: u64, device_id: Option<u64>) -> Option<Vec<u16>> {
        let io = driver_launch::io_manager_mut();
        let file = io.file(nt_io_manager::FileId(file_id))?;
        if device_id.is_some_and(|device_id| file.device_id.raw() != device_id) {
            return None;
        }
        let name = io.device(file.device_id).and(io.file_device_name(file.device_id))
            .map(|path| path.to_unicode_string());
        let units = name.as_ref().map_or(&[][..], |name| name.as_units());
        let mut owned = Vec::new();
        owned.try_reserve_exact(units.len()).ok()?;
        owned.extend_from_slice(units);
        Some(owned)
    }

    /// Format a File's name from its Device and the terminal result of its FileNameInformation
    /// query, and publish the record and `ReturnLength` to the current process.
    pub(crate) unsafe fn publish_file_object_name(
        &mut self,
        file_id: u64,
        device_id: Option<u64>,
        query_status: u32,
        file_information: &[u8],
        query_information: u64,
        information: u64,
        length: u32,
        return_length: u64,
    ) -> u32 {
        let Some(device_name) = Self::routed_file_device_name(file_id, device_id) else {
            return STATUS_INVALID_HANDLE;
        };
        // A UNICODE_STRING name never needs more than this, whatever the caller offers.
        let capacity = (length as usize).min(OBJECT_NAME_INFORMATION_HEADER_BYTES + 0x1_0000);
        let mut record = match try_zeroed_transfer_buffer(capacity) {
            Ok(record) => record,
            Err(status) => return status,
        };
        let FileObjectNameAnswer { status, copy, return_length: reported } = answer_file_object_name(
            &device_name, query_status, file_information, query_information, information, length,
            &mut record,
        );
        if let Some(reported) = reported {
            if return_length != 0 && !self.xas_try_write_buf(return_length, &reported.to_le_bytes()) {
                return STATUS_ACCESS_VIOLATION;
            }
        }
        if copy != 0 && !self.xas_try_write_buf(information, &record[..copy]) {
            return STATUS_ACCESS_VIOLATION;
        }
        status
    }

    /// `IopQueryNameFile` for a routed File: IRP_MJ_QUERY_INFORMATION(FileNameInformation) on
    /// the File's own route, prefixed with its Device's name. A request the driver pends is
    /// kept by the pending File I/O owner, which formats the answer when it completes.
    pub(super) unsafe fn query_file_object_name(
        &mut self,
        handle: u64,
        information: u64,
        length: u32,
        return_length: u64,
    ) -> u32 {
        if (length as usize) < OBJECT_NAME_INFORMATION_HEADER_BYTES {
            let needed = OBJECT_NAME_INFORMATION_HEADER_BYTES as u32;
            if return_length != 0 && !self.xas_try_write_buf(return_length, &needed.to_le_bytes()) {
                return STATUS_ACCESS_VIOLATION;
            }
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if !self.probe_user_output(information, length as usize) {
            return STATUS_ACCESS_VIOLATION;
        }
        let capture = match self.capture_hosted_file_unless_local(handle) {
            Ok(Some(capture)) => capture,
            // An executive-local File has no Device object to name it by.
            Ok(None) => return STATUS_NOT_SUPPORTED,
            Err(status) => return status,
        };
        let mut file_information = match try_zeroed_transfer_buffer(FILE_OBJECT_NAME_SCRATCH_BYTES) {
            Ok(buffer) => buffer,
            Err(status) => return status,
        };
        let operation = nt_io_manager::PendingFileIoOperation::ObjectNameQuery(
            nt_io_manager::PendingObjectNameQuery {
                information_va: information,
                length,
                return_length_va: return_length,
            },
        );
        let answer = match self.query_routed_file(
            handle, &capture, FILE_NAME_INFORMATION_CLASS, &mut file_information, operation,
        ) {
            Ok(answer) => answer,
            Err(status) => return status,
        };
        let status = self.publish_file_object_name(
            capture.route.file_id, Some(capture.route.device_id), answer.status, &file_information,
            answer.information, information, length, return_length,
        );
        self.finish_routed_file_query(answer, status);
        status
    }

    /// `CmpQueryKeyName`: the key's full `\REGISTRY\...` path.
    pub(super) unsafe fn query_key_object_name(
        &mut self,
        target: KeyRef,
        information: u64,
        length: u32,
        return_length: u64,
    ) -> u32 {
        let Some(path) = self.registry_target_path(target) else {
            return STATUS_KEY_DELETED;
        };
        let name = nt_object_manager::name_query::key_object_name(&path).unwrap_or(path);
        let Some(record) =
            nt_object_manager::name_query::encode_object_name_information(&name, information)
        else {
            return STATUS_NAME_TOO_LONG;
        };
        if return_length != 0
            && !self.xas_try_write_buf(return_length, &(record.len() as u32).to_le_bytes())
        {
            return STATUS_ACCESS_VIOLATION;
        }
        if (length as usize) < record.len() {
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        if self.xas_try_write_buf(information, &record) {
            0
        } else {
            STATUS_ACCESS_VIOLATION
        }
    }
}
