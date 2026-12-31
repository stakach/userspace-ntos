//! The I/O status block of a 32-bit program's asynchronous request.
//!
//! `wow64.dll` calls with a 64-bit block of its own, which is gone when the call returns. Its first
//! word is the address of the program's block. The program reads only that one when the request
//! ends later, so the kernel must use it from the start.

use super::*;
use nt_address_space::status_block::StatusBlock;
use nt_syscall::status_block_argument::{asynchronous_status_block, Asynchronous};

const ARGUMENTS: usize = nt_syscall_abi::service_argument_tail::MAX_SERVICE_ARGUMENTS as usize;

impl ExecNtHandler {
    /// `args` with the 32-bit block in place, or `None` if the block is the native one.
    pub(super) unsafe fn with_32_bit_status_block(
        &mut self,
        service: NativeService,
        args: &[u64],
    ) -> Result<Option<[u64; ARGUMENTS]>, u32> {
        let Some((index, asynchronous)) = asynchronous_status_block(service) else {
            return Ok(None);
        };
        if args[index] == 0 || crate::ClientEnvironment::of_process(self.pi).peb32.is_none() {
            return Ok(None);
        }
        let ends_later = match asynchronous {
            Asynchronous::Argument(flag) => nt_boolean_arg(args[flag]),
            Asynchronous::File => self.is_asynchronous_file(args[0]),
        };
        if !ends_later {
            return Ok(None);
        }
        let address = self.capture_user_u64(args[index])?;
        let address = u32::try_from(address).map_err(|_| STATUS_ACCESS_VIOLATION)?;
        let mut changed = [0; ARGUMENTS];
        changed[..args.len()].copy_from_slice(args);
        changed[index] = StatusBlock::Compat(address).word();
        Ok(Some(changed))
    }

    /// The word that a pending request has for the block at `address`, which is how a caller of
    /// `NtCancelIoFileEx` names the request.
    pub(super) unsafe fn asynchronous_status_block_word(&self, address: u64) -> u64 {
        match u32::try_from(address) {
            Ok(address) if crate::ClientEnvironment::of_process(self.pi).peb32.is_some() => {
                StatusBlock::Compat(address).word()
            }
            _ => address,
        }
    }

    /// The service itself reports a handle that is no File.
    unsafe fn is_asynchronous_file(&self, handle: u64) -> bool {
        let object = self
            .pm_pid_for_pi(self.pi)
            .zip(nt_process::Handle::try_from(handle).ok())
            .and_then(|(pid, handle)| self.pm.lookup_handle(pid, handle));
        let mode = match object {
            Some(
                nt_process::HandleObject::File(file)
                | nt_process::HandleObject::RoutedFile { file_id: file, .. },
            ) => self.file_completion.io_mode(file),
            Some(nt_process::HandleObject::OverlayFile(file)) => {
                crate::writable_fs::file_io_mode(file)
            }
            Some(nt_process::HandleObject::DiskFile { object_id, .. }) => {
                return self.readonly_file_opens.get(object_id).is_ok_and(|open| {
                    open.create_options
                        & (nt_fs::FILE_SYNCHRONOUS_IO_ALERT | nt_fs::FILE_SYNCHRONOUS_IO_NONALERT)
                        == 0
                });
            }
            _ => return false,
        };
        mode.is_ok_and(|mode| !mode.is_synchronous())
    }
}
