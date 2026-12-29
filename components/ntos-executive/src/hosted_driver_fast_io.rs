//! The fast I/O routines that file systems take from the kernel: a read or write of a cached file
//! without an IRP. Each answers FALSE when the caller has to send one.

use super::hosted_driver_cache::{
    can_i_write, complete, copy_read_export, copy_write_export, existing, is_cached, stream_of,
    writes_through, zero_data, FILE_FLAGS,
};
use super::hosted_driver_cache_mdl as mdl;
use super::*;
use nt_cache_manager::driver_cache::CcFileSizes;
use nt_fsrtl::fast_io::{self, FastRead, FastWrite, FcbHeader};

const FILE_FS_CONTEXT: u64 = 0x18;
const FILE_CURRENT_BYTE_OFFSET: u64 = 0x68;
const FO_FILE_MODIFIED: u32 = 0x0000_1000;
const FO_FILE_SIZE_CHANGED: u32 = 0x0000_2000;
const FO_FILE_FAST_IO_READ: u32 = 0x0008_0000;
const DRIVER_OBJECT_FAST_IO_DISPATCH: u64 = 0x50;
const FAST_IO_CHECK_IF_POSSIBLE: u64 = 0x08;
const FSRTL_FAST_IO_TOP_LEVEL_IRP: u64 = 4;

/// What every routine is asked.
#[derive(Clone, Copy)]
struct Request {
    file: u64,
    offset: u64,
    length: u32,
    wait: bool,
    lock_key: u32,
    iosb: u64,
    device: u64,
}

impl Request {
    unsafe fn header(&self) -> *mut u8 {
        read_unaligned((self.file + FILE_FS_CONTEXT) as *const u64) as *mut u8
    }

    unsafe fn add_file_flags(&self, flags: u32) {
        let file_flags = &*((self.file + FILE_FLAGS) as *const AtomicU32);
        file_flags.fetch_or(flags, Ordering::Relaxed);
    }

    /// `FastIoCheckIfPossible` of the file system, when it wants to be asked.
    unsafe fn is_allowed(&self, header: &FcbHeader, offset: u64, read: bool, iosb: u64) -> bool {
        if !header.must_ask() {
            return true;
        }
        let driver = read_unaligned((self.device + 0x08) as *const u64);
        let table = read_unaligned((driver + DRIVER_OBJECT_FAST_IO_DISPATCH) as *const u64);
        if table == 0 {
            return false;
        }
        let check = read_unaligned((table + FAST_IO_CHECK_IF_POSSIBLE) as *const u64);
        let arguments = [
            self.file, offset, u64::from(self.length), 1, u64::from(self.lock_key),
            u64::from(read), iosb, self.device,
        ];
        check != 0 && call_hosted_pe(check, &arguments) as u8 != 0
    }

    /// `transfer` gets the bytes there are to read. A failed one is repeated as a request, which
    /// reports the failure.
    unsafe fn read(&self, transfer: impl FnOnce(u32) -> Result<bool, i32>) -> bool {
        if self.length == 0 {
            complete(self.iosb, STATUS_SUCCESS, 0);
            return true;
        }
        let start = read_unaligned(self.offset as *const i64);
        if start < 0 || start.checked_add(i64::from(self.length)).is_none() {
            complete(self.iosb, STATUS_INVALID_PARAMETER, 0);
            return false;
        }
        let resource = FcbHeader::read(self.header()).resource;
        hosted_driver_apc_region::enter_critical_region();
        if hosted_driver_resource::acquire_shared(resource, self.wait.into()) == 0 {
            hosted_driver_apc_region::leave_critical_region();
            return false;
        }
        let header = FcbHeader::read(self.header());
        let plan = match fast_io::plan_read(&header, is_cached(self.file), start, self.length) {
            FastRead::Copy(_) if !self.is_allowed(&header, self.offset, true, self.iosb) => {
                FastRead::Refused
            }
            plan => plan,
        };
        let done = match plan {
            FastRead::Refused => false,
            FastRead::EndOfFile => {
                complete(self.iosb, fast_io::STATUS_END_OF_FILE, 0);
                true
            }
            FastRead::Copy(length) => {
                let done = as_top_level(|| transfer(length)) == Ok(true);
                if done {
                    self.add_file_flags(FO_FILE_FAST_IO_READ);
                }
                done
            }
        };
        hosted_driver_resource::release(resource);
        hosted_driver_apc_region::leave_critical_region();
        done
    }

    /// `transfer` gets the address of the offset to write at.
    unsafe fn write(&self, transfer: impl FnOnce(u64) -> Result<bool, i32>) -> bool {
        let may_write = can_i_write(self.file, self.length, self.wait.into(), 0) != 0;
        if !may_write || writes_through(self.file) {
            return false;
        }
        if self.length == 0 {
            complete(self.iosb, STATUS_SUCCESS, 0);
            return true;
        }
        hosted_driver_apc_region::enter_critical_region();
        let resource = FcbHeader::read(self.header()).resource;
        let done = self.lock_for_write(resource) && {
            let done = self.write_locked(transfer);
            hosted_driver_resource::release(resource);
            done
        };
        hosted_driver_apc_region::leave_critical_region();
        done
    }

    /// A write inside the valid data shares the file; one that moves a size has it alone.
    unsafe fn lock_for_write(&self, resource: u64) -> bool {
        let start = read_unaligned(self.offset as *const i64);
        let is_inside = || FcbHeader::read(self.header()).write_is_inside(start, self.length);
        if is_inside() {
            if hosted_driver_resource::acquire_shared(resource, self.wait.into()) == 0 {
                return false;
            }
            if is_inside() {
                return true;
            }
            // The sizes changed before the lock was held.
            hosted_driver_resource::release(resource);
        }
        hosted_driver_resource::acquire_exclusive(resource, self.wait.into()) != 0
    }

    unsafe fn write_locked(&self, transfer: impl FnOnce(u64) -> Result<bool, i32>) -> bool {
        let start = read_unaligned(self.offset as *const i64);
        let header = FcbHeader::read(self.header());
        let cached = is_cached(self.file);
        let Some(plan) = fast_io::plan_write(&header, cached, start, self.length) else {
            return false;
        };
        let mut asked = [0_u64; 2];
        if !self.is_allowed(&header, &raw const plan.offset as u64, false, asked.as_mut_ptr() as u64) {
            return false;
        }
        if plan.extends {
            self.set_sizes(&header, plan.end, header.valid_data_length);
        }
        let done = as_top_level(|| {
            Ok(self.zero_the_hole(&plan)? && transfer(&raw const plan.offset as u64)?)
        }) == Ok(true);
        if !done {
            if plan.extends {
                self.set_sizes(&header, header.file_size, header.valid_data_length);
            }
            return false;
        }
        if plan.end > header.valid_data_length {
            self.store_sizes(&header, plan.end.max(header.file_size), plan.end);
        }
        let size_changed = if plan.extends { FO_FILE_SIZE_CHANGED } else { 0 };
        self.add_file_flags(FO_FILE_MODIFIED | size_changed);
        true
    }

    unsafe fn zero_the_hole(&self, plan: &FastWrite) -> Result<bool, i32> {
        plan.zero_from.map_or(Ok(true), |from| {
            zero_data(self.file, &raw const from as u64, &raw const plan.offset as u64, self.wait)
        })
    }

    /// Change the sizes in the file system's header and in the cache.
    unsafe fn set_sizes(&self, header: &FcbHeader, file_size: i64, valid_data_length: i64) {
        self.store_sizes(header, file_size, valid_data_length);
        let sizes = CcFileSizes {
            allocation_size: header.allocation_size,
            file_size,
            valid_data_length,
        };
        if let Some(cache) = existing() {
            cache.set_sizes(stream_of(self.file), sizes);
        }
    }

    /// Paging requests read the sizes under the second lock.
    unsafe fn store_sizes(&self, header: &FcbHeader, file_size: i64, valid_data_length: i64) {
        let paging = header.paging_io_resource;
        if paging != 0 {
            hosted_driver_resource::acquire_exclusive(paging, 1);
        }
        FcbHeader::store_sizes(self.header(), file_size, valid_data_length);
        if paging != 0 {
            hosted_driver_resource::release(paging);
        }
    }
}

/// The file system must not take the paging requests of `work` for requests of its own caller.
unsafe fn as_top_level(work: impl FnOnce() -> Result<bool, i32>) -> Result<bool, i32> {
    let outer = hosted_driver_top_level_irp::get();
    hosted_driver_top_level_irp::set(FSRTL_FAST_IO_TOP_LEVEL_IRP);
    let result = work();
    hosted_driver_top_level_irp::set(outer);
    result
}

/// `BOOLEAN FsRtlCopyRead(PFILE_OBJECT, PLARGE_INTEGER, ULONG Length, BOOLEAN Wait, ULONG LockKey,
/// PVOID Buffer, PIO_STATUS_BLOCK, PDEVICE_OBJECT)`.
unsafe extern "win64" fn copy_read(
    file: u64, offset: u64, length: u32, wait: u8, lock_key: u32, buffer: u64, iosb: u64,
    device: u64,
) -> u8 {
    let request = Request { file, offset, length, wait: wait != 0, lock_key, iosb, device };
    request.read(|length| {
        let copied = copy_read_export(file, offset, length, request.wait, buffer, iosb)?;
        if copied {
            let read = read_unaligned((iosb + 8) as *const u64) as i64;
            let end = read_unaligned(offset as *const i64) + read;
            write_unaligned((file + FILE_CURRENT_BYTE_OFFSET) as *mut i64, end);
        }
        Ok(copied)
    }).into()
}

/// `BOOLEAN FsRtlCopyWrite(PFILE_OBJECT, PLARGE_INTEGER, ULONG Length, BOOLEAN Wait,
/// ULONG LockKey, PVOID Buffer, PIO_STATUS_BLOCK, PDEVICE_OBJECT)`.
unsafe extern "win64" fn copy_write(
    file: u64, offset: u64, length: u32, wait: u8, lock_key: u32, buffer: u64, iosb: u64,
    device: u64,
) -> u8 {
    let request = Request { file, offset, length, wait: wait != 0, lock_key, iosb, device };
    request.write(|offset| {
        let copied = copy_write_export(file, offset, length, request.wait, buffer)?;
        if copied {
            complete(iosb, STATUS_SUCCESS, u64::from(length));
            let end = read_unaligned(offset as *const i64) + i64::from(length);
            write_unaligned((file + FILE_CURRENT_BYTE_OFFSET) as *mut i64, end);
        }
        Ok(copied)
    }).into()
}

/// `BOOLEAN FsRtlMdlReadDev(PFILE_OBJECT, PLARGE_INTEGER, ULONG Length, ULONG LockKey,
/// PMDL *MdlChain, PIO_STATUS_BLOCK, PDEVICE_OBJECT)`.
unsafe extern "win64" fn mdl_read(
    file: u64, offset: u64, length: u32, lock_key: u32, chain: u64, iosb: u64, device: u64,
) -> u8 {
    let request = Request { file, offset, length, wait: true, lock_key, iosb, device };
    request.read(|length| mdl::read(file, offset, length, chain, iosb).map(|()| true)).into()
}

/// `BOOLEAN FsRtlMdlReadCompleteDev(PFILE_OBJECT, PMDL, PDEVICE_OBJECT)`.
unsafe extern "win64" fn mdl_read_complete(file: u64, chain: u64, _device: u64) -> u8 {
    mdl::read_complete(file, chain);
    1
}

/// `BOOLEAN FsRtlPrepareMdlWriteDev(PFILE_OBJECT, PLARGE_INTEGER, ULONG Length, ULONG LockKey,
/// PMDL *MdlChain, PIO_STATUS_BLOCK, PDEVICE_OBJECT)`.
unsafe extern "win64" fn prepare_mdl_write(
    file: u64, offset: u64, length: u32, lock_key: u32, chain: u64, iosb: u64, device: u64,
) -> u8 {
    let request = Request { file, offset, length, wait: true, lock_key, iosb, device };
    request
        .write(|offset| mdl::prepare_write(file, offset, length, chain, iosb).map(|()| true))
        .into()
}

/// `BOOLEAN FsRtlMdlWriteCompleteDev(PFILE_OBJECT, PLARGE_INTEGER, PMDL, PDEVICE_OBJECT)`.
unsafe extern "win64" fn mdl_write_complete(
    file: u64, _offset: u64, chain: u64, _device: u64,
) -> u8 {
    // Writing through can fail, and only a request can report that.
    let done = !writes_through(file) && mdl::write_complete(file, chain).is_ok();
    done.into()
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("FsRtlCopyRead", copy_read as *const () as usize as u64);
    reg.bind("FsRtlCopyWrite", copy_write as *const () as usize as u64);
    reg.bind("FsRtlMdlReadDev", mdl_read as *const () as usize as u64);
    reg.bind("FsRtlMdlReadCompleteDev", mdl_read_complete as *const () as usize as u64);
    reg.bind("FsRtlPrepareMdlWriteDev", prepare_mdl_write as *const () as usize as u64);
    reg.bind("FsRtlMdlWriteCompleteDev", mdl_write_complete as *const () as usize as u64);
}
