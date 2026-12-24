//! `LdrResolveDelayLoadedAPI`: resolve one delay import when it is first called.
//!
//! The image carries an `IMAGE_DELAYLOAD_DESCRIPTOR` for each delay-loaded DLL. The first call
//! through one of its thunks loads the DLL, looks the function up and stores its address in the
//! import address table, so later calls go straight there. Ref Wine `dlls/ntdll/loader.c`.

/// `IMAGE_DELAYLOAD_DESCRIPTOR`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DelayLoadDescriptor {
    pub attributes: u32,
    pub dll_name_rva: u32,
    pub module_handle_rva: u32,
    pub import_address_table_rva: u32,
    pub import_name_table_rva: u32,
    pub bound_import_address_table_rva: u32,
    pub unload_information_table_rva: u32,
    pub time_date_stamp: u32,
}

/// The function an import names. `Name` addresses a NUL-terminated string in the image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelayImport {
    Ordinal(u16),
    Name(*const u8),
}

/// `DELAYLOAD_INFO`, which the image's failure hook receives.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelayLoadInfo {
    pub size: u32,
    pub descriptor: *const DelayLoadDescriptor,
    pub thunk: *mut u64,
    pub dll_name: *const u8,
    pub import_described_by_name: u32,
    /// The name's address or the ordinal.
    pub import: u64,
    pub module: u64,
    pub unused: u64,
    pub last_error: u32,
}

/// The loader calls a delay import needs. Failures are NTSTATUS values.
pub trait DelayLoadOps {
    /// `LdrLoadDll` for a NUL-terminated name.
    fn load(&mut self, dll_name: *const u8) -> Result<u64, u32>;
    /// `LdrGetProcedureAddress`.
    fn procedure(&mut self, module: u64, import: DelayImport) -> Result<u64, u32>;
}

const IMAGE_ORDINAL_FLAG64: u64 = 1 << 63;
/// `IMAGE_IMPORT_BY_NAME.Name` follows the 16-bit hint.
const IMPORT_NAME_OFFSET: usize = 2;

/// Resolve the import behind `thunk` and store its address there.
///
/// On failure the thunk keeps its value, so a later call tries again, and the answer describes
/// the failure for the image's hook.
///
/// # Safety
/// `descriptor` describes delay imports of the image mapped at `base`, and `thunk` is an entry of
/// its import address table. The module handle and the thunk must be writable.
pub unsafe fn resolve(
    ops: &mut impl DelayLoadOps,
    base: *mut u8,
    descriptor: *const DelayLoadDescriptor,
    thunk: *mut u64,
) -> Result<u64, DelayLoadInfo> {
    // SAFETY: the caller vouches for the descriptor and every table it locates.
    unsafe {
        let tables = descriptor.read_unaligned();
        let at = |rva: u32| base.add(rva as usize);
        let dll_name = at(tables.dll_name_rva).cast_const();
        let module_slot = at(tables.module_handle_rva).cast::<u64>();
        let offset = thunk as usize - at(tables.import_address_table_rva) as usize;
        let entry = at(tables.import_name_table_rva)
            .add(offset)
            .cast::<u64>()
            .read_unaligned();
        let import = if entry & IMAGE_ORDINAL_FLAG64 != 0 {
            DelayImport::Ordinal(entry as u16)
        } else {
            DelayImport::Name(base.add(entry as usize + IMPORT_NAME_OFFSET))
        };

        let resolved = (|| {
            if module_slot.read_unaligned() == 0 {
                module_slot.write_unaligned(ops.load(dll_name)?);
            }
            ops.procedure(module_slot.read_unaligned(), import)
        })();
        match resolved {
            Ok(address) => {
                thunk.write_unaligned(address);
                Ok(address)
            }
            Err(status) => Err(DelayLoadInfo {
                size: core::mem::size_of::<DelayLoadInfo>() as u32,
                descriptor,
                thunk,
                dll_name,
                import_described_by_name: u32::from(matches!(import, DelayImport::Name(_))),
                import: match import {
                    DelayImport::Ordinal(ordinal) => u64::from(ordinal),
                    DelayImport::Name(name) => name as u64,
                },
                module: module_slot.read_unaligned(),
                unused: 0,
                last_error: status,
            }),
        }
    }
}

#[cfg(test)]
#[path = "delay_load_tests.rs"]
mod tests;
