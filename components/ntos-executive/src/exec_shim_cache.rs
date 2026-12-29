//! `NtApphelpCacheControl`: the images already checked for compatibility fixes.

use super::*;
use nt_shim_cache::{FileStamp, FormatError, ShimCache};

const KEY: &str =
    r"\Registry\Machine\System\CurrentControlSet\Control\Session Manager\AppCompatCache";
const VALUE: &str = "AppCompatCache";
const REG_BINARY: u32 = 3;
const STATUS_NOT_FOUND: u32 = 0xC000_0225;
const NO_FILE: u64 = u64::MAX;
const FILE_NETWORK_OPEN_INFORMATION_CLASS: u64 = 34;
const FILE_NETWORK_OPEN_INFORMATION_BYTES: usize = 56;

const LOOKUP: u32 = 0;
const REMOVE: u32 = 1;
const UPDATE: u32 = 2;
const FLUSH: u32 = 3;
const DUMP: u32 = 4;
const READ_REGISTRY: u32 = 0x100;
const WRITE_REGISTRY: u32 = 0x101;

pub(crate) struct ShimCacheOwner {
    state: ShimCacheState,
    /// The image that each thread asked about while the image's driver answers.
    waiting: alloc::collections::BTreeMap<u64, alloc::vec::Vec<u16>>,
}

impl ShimCacheOwner {
    pub(crate) const fn new() -> Self {
        Self { state: ShimCacheState::Unread, waiting: alloc::collections::BTreeMap::new() }
    }
}

/// The cache is read from the registry by the first call; without a valid value it stays off.
enum ShimCacheState {
    Unread,
    Off,
    On(ShimCache),
}

struct Subject {
    name: alloc::vec::Vec<u16>,
    file: u64,
}

fn read_registry() -> Result<Option<ShimCache>, u32> {
    let Some((value_type, data)) = query_system_hive_value(KEY, VALUE)? else {
        return Ok(None);
    };
    if value_type != nt_hive_core::RegistryValueType::Binary {
        return Ok(None);
    }
    let _durable = allocator::enter_durable();
    match ShimCache::decode(&data) {
        Ok(cache) => Ok(Some(cache)),
        Err(FormatError::Invalid) => Ok(None),
        Err(FormatError::OutOfMemory) => Err(STATUS_INSUFFICIENT_RESOURCES),
    }
}

impl ExecNtHandler {
    /// NtApphelpCacheControl(Service, *ServiceData).
    pub(super) unsafe fn nt_apphelp_cache_control(
        &mut self,
        args: &[u64],
        ctx: &NativeCallContext,
    ) -> u32 {
        match self.apphelp_cache_control(nt_ulong_arg(args[0]), args[1], ctx) {
            Ok(status) | Err(status) => status,
        }
    }

    fn shim_cache(&mut self) -> Result<&mut ShimCache, u32> {
        if matches!(self.shim_cache.state, ShimCacheState::Unread) {
            self.shim_cache.state = match read_registry()? {
                Some(cache) => ShimCacheState::On(cache),
                None => ShimCacheState::Off,
            };
        }
        match &mut self.shim_cache.state {
            ShimCacheState::On(cache) => Ok(cache),
            _ => Err(STATUS_INVALID_PARAMETER),
        }
    }

    unsafe fn apphelp_cache_control(
        &mut self,
        service: u32,
        data: u64,
        ctx: &NativeCallContext,
    ) -> Result<u32, u32> {
        self.shim_cache()?;
        match service {
            LOOKUP => {
                let subject = self.capture_shim_subject(data)?;
                if !self.shim_cache()?.contains(&subject.name) {
                    return Err(STATUS_NOT_FOUND);
                }
                if subject.file == NO_FILE {
                    return Ok(0);
                }
                let stamp = match self.shim_file_stamp(&subject, false) {
                    Err(STATUS_PENDING) => return Err(STATUS_PENDING),
                    stamp => stamp,
                };
                self.answer_shim_query(&subject.name, false, stamp)
            }
            REMOVE => {
                let subject = self.capture_shim_subject(data)?;
                let removed = self.shim_cache()?.remove(&subject.name);
                Ok(if removed { 0 } else { STATUS_NOT_FOUND })
            }
            UPDATE => {
                if ctx.previous_mode != nt_syscall::ProcessorMode::KernelMode
                    && !self.current_token_has_privilege(nt_security::SE_TCB)
                {
                    return Err(STATUS_ACCESS_DENIED);
                }
                let subject = self.capture_shim_subject(data)?;
                let stamp = if subject.file == NO_FILE {
                    FileStamp::default()
                } else {
                    self.shim_file_stamp(&subject, true)?
                };
                self.answer_shim_query(&subject.name, true, Ok(stamp))
            }
            FLUSH => {
                self.shim_cache()?.clear();
                Ok(0)
            }
            DUMP => {
                for entry in self.shim_cache()?.entries() {
                    print_str(b"[shim-cache] ");
                    print_sanitized_utf16_ascii(entry.name(), 128);
                    print_str(b" time=");
                    print_u64(entry.stamp().last_write_time as u64);
                    print_str(b" size=");
                    print_u64(entry.stamp().size as u64);
                    print_str(b"\n");
                }
                Ok(0)
            }
            READ_REGISTRY => {
                let read = read_registry()?;
                let cache = self.shim_cache()?;
                let found = read.is_some();
                *cache = read.unwrap_or_default();
                Ok(if found { 0 } else { STATUS_NOT_FOUND })
            }
            WRITE_REGISTRY => {
                let bytes = self.shim_cache()?.encode().map_err(|error| match error {
                    FormatError::Invalid => STATUS_INVALID_PARAMETER,
                    FormatError::OutOfMemory => STATUS_INSUFFICIENT_RESOURCES,
                })?;
                let stored = self.store_system_hive_value(KEY, VALUE, REG_BINARY, &bytes, None)?;
                Ok(if stored.is_some() { 0 } else { STATUS_PENDING })
            }
            _ => Err(STATUS_INVALID_PARAMETER),
        }
    }

    /// APPHELP_CACHE_SERVICE_LOOKUP: the image's `UNICODE_STRING` and a file handle.
    unsafe fn capture_shim_subject(&mut self, data: u64) -> Result<Subject, u32> {
        if data == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if data & 3 != 0 {
            return Err(STATUS_DATATYPE_MISALIGNMENT);
        }
        let mut lookup = [0u8; 24];
        self.process_memory_read_status(self.pi, data, &mut lookup)?;
        let length = usize::from(u16::from_le_bytes([lookup[0], lookup[1]]));
        let buffer = u64::from_le_bytes(lookup[8..16].try_into().unwrap());
        let file = u64::from_le_bytes(lookup[16..].try_into().unwrap());
        // The registry format needs room for a terminator.
        if length == 0 || length & 1 != 0 || length > usize::from(u16::MAX) - 3 || buffer == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut bytes = try_zeroed_transfer_buffer(length)?;
        self.process_memory_read_status(self.pi, buffer, &mut bytes)?;
        let mut name = alloc::vec::Vec::new();
        name.try_reserve_exact(length / 2)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        name.extend(
            bytes
                .chunks_exact(2)
                .map(|unit| u16::from_le_bytes([unit[0], unit[1]])),
        );
        Ok(Subject { name, file })
    }

    fn answer_shim_query(
        &mut self,
        name: &[u16],
        update: bool,
        stamp: Result<FileStamp, u32>,
    ) -> Result<u32, u32> {
        let cache = self.shim_cache()?;
        if update {
            let _durable = allocator::enter_durable();
            cache.update(name, stamp?).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            return Ok(0);
        }
        Ok(if cache.validate(name, stamp.ok()) { 0 } else { STATUS_NOT_FOUND })
    }

    /// The handle needs no particular access. When the file's driver takes its time the error is
    /// `STATUS_PENDING`, and [`Self::finish_shim_cache_query`] ends the call.
    unsafe fn shim_file_stamp(&mut self, subject: &Subject, update: bool) -> Result<FileStamp, u32> {
        let Some(capture) =
            self.capture_hosted_file_unless_local_with_access(subject.file, |_| true)?
        else {
            let metadata = self.local_file_query_state(subject.file, false)?.metadata;
            return Ok(FileStamp {
                last_write_time: metadata.last_write_time as i64,
                size: metadata.end_of_file as i64,
            });
        };
        let mut output = [0; FILE_NETWORK_OPEN_INFORMATION_BYTES];
        let operation = nt_io_manager::PendingFileIoOperation::ShimCacheQuery(
            nt_io_manager::PendingShimCacheQuery { update },
        );
        let asked = self.query_routed_file(
            subject.file, &capture, FILE_NETWORK_OPEN_INFORMATION_CLASS, &mut output, operation,
        );
        let answer = match asked {
            Ok(answer) => answer,
            Err(status) => {
                if status == STATUS_PENDING && self.pending_file_io_wait {
                    let _durable = allocator::enter_durable();
                    self.shim_cache.waiting.insert(self.current_tid, subject.name.clone());
                }
                return Err(status);
            }
        };
        let status = answer.status;
        self.finish_routed_file_query(answer, status);
        file_stamp(status, &output)
    }

    /// The thread is gone, or its request.
    pub(crate) fn forget_shim_cache_query(&mut self, tid: u64) {
        self.shim_cache.waiting.remove(&tid);
    }

    /// The driver answered the query of a call that [`Self::shim_file_stamp`] left waiting.
    pub(crate) fn finish_shim_cache_query(
        &mut self,
        tid: u64,
        query: nt_io_manager::PendingShimCacheQuery,
        status: u32,
        information: &[u8],
    ) -> u32 {
        let Some(name) = self.shim_cache.waiting.remove(&tid) else {
            return STATUS_INVALID_PARAMETER;
        };
        match self.answer_shim_query(&name, query.update, file_stamp(status, information)) {
            Ok(status) | Err(status) => status,
        }
    }
}

/// From a FILE_NETWORK_OPEN_INFORMATION.
fn file_stamp(status: u32, information: &[u8]) -> Result<FileStamp, u32> {
    if status & 0x8000_0000 != 0 {
        return Err(status);
    }
    let field = |at: usize| {
        let bytes = information.get(at..at + 8).ok_or(nt_fs::STATUS_DATA_ERROR)?;
        Ok::<i64, u32>(i64::from_le_bytes(bytes.try_into().expect("eight bytes")))
    };
    Ok(FileStamp { last_write_time: field(16)?, size: field(40)? })
}
