//! `NtApphelpCacheControl`: the images already checked for compatibility fixes.

use super::*;
use nt_shim_cache::{FileStamp, FormatError, ShimCache};

const KEY: &str =
    r"\Registry\Machine\System\CurrentControlSet\Control\Session Manager\AppCompatCache";
const VALUE: &str = "AppCompatCache";
const REG_BINARY: u32 = 3;
const STATUS_NOT_FOUND: u32 = 0xC000_0225;
const NO_FILE: u64 = u64::MAX;

const LOOKUP: u32 = 0;
const REMOVE: u32 = 1;
const UPDATE: u32 = 2;
const FLUSH: u32 = 3;
const DUMP: u32 = 4;
const READ_REGISTRY: u32 = 0x100;
const WRITE_REGISTRY: u32 = 0x101;

/// The cache is read from the registry by the first call; without a valid value it stays off.
pub(crate) enum ShimCacheState {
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
        if matches!(self.shim_cache, ShimCacheState::Unread) {
            self.shim_cache = match read_registry()? {
                Some(cache) => ShimCacheState::On(cache),
                None => ShimCacheState::Off,
            };
        }
        match &mut self.shim_cache {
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
                let known = self.shim_cache()?.contains(&subject.name);
                let found = known
                    && (subject.file == NO_FILE || {
                        let stamp = self.shim_file_stamp(subject.file).ok();
                        self.shim_cache()?.validate(&subject.name, stamp)
                    });
                Ok(if found { 0 } else { STATUS_NOT_FOUND })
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
                    self.shim_file_stamp(subject.file)?
                };
                let _durable = allocator::enter_durable();
                self.shim_cache()?
                    .update(&subject.name, stamp)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                Ok(0)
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

    /// The handle needs no particular access. A file that a hosted driver serves would need a
    /// request to that driver, which this service does not make.
    unsafe fn shim_file_stamp(&mut self, handle: u64) -> Result<FileStamp, u32> {
        if self
            .capture_hosted_file_unless_local_with_access(handle, |_| true)?
            .is_some()
        {
            return Err(STATUS_NOT_SUPPORTED);
        }
        let metadata = self.local_file_query_state(handle, false)?.metadata;
        Ok(FileStamp {
            last_write_time: metadata.last_write_time as i64,
            size: metadata.end_of_file as i64,
        })
    }
}
