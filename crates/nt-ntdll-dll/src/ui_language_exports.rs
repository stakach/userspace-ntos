//! The preferred UI language exports. The rules are in [`nt_ntdll::rtl::ui_languages`]; this
//! module keeps the process's and the thread's lists and reads the installed ones.

extern crate alloc;

use alloc::vec::Vec;

use nt_nls::locale::LocaleTable;
use nt_ntdll::rtl::locale_name::Locales;
use nt_ntdll::rtl::ui_languages::{
    format_by_id, thread_format_by_id, thread_languages, InstalledLanguages, Sources,
    ThreadLanguages, TooSmall, UiLanguages, MUI_MACHINE_LANGUAGE_SETTINGS,
};
use nt_ntdll_layout::Teb;

use crate::locale_name_exports::NativeLocales;
use crate::process_lock::ProcessLock;

const STATUS_SUCCESS: u32 = 0;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_NO_MEMORY: u32 = 0xC000_0017;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;

static PROCESS_LANGUAGES: ProcessLock<UiLanguages> = ProcessLock::new(UiLanguages::EMPTY);

fn status_of(result: Result<(), u32>) -> u32 {
    result.err().unwrap_or(STATUS_SUCCESS)
}

/// The caller's multi-string without its last terminator; `None` for a null pointer.
///
/// # Safety
/// `list` is null or a terminated multi-string that outlives the slice.
unsafe fn multi_string<'a>(list: *const u16) -> Option<&'a [u16]> {
    if list.is_null() {
        return None;
    }
    // SAFETY: caller contract; reading stops at the terminator.
    unsafe {
        let mut length = 0;
        while *list.add(length) != 0 {
            while *list.add(length) != 0 {
                length += 1;
            }
            length += 1;
        }
        Some(core::slice::from_raw_parts(list, length))
    }
}

/// The caller's output parameters, checked before a list is gathered.
struct Output<'a> {
    count: *mut u32,
    buffer: Option<&'a mut [u16]>,
    size: *mut u32,
}

impl Output<'_> {
    /// # Safety
    /// `count` is null or writable, `size` null or a writable length, and `buffer` null or
    /// writable for `*size` units.
    unsafe fn new(count: *mut u32, buffer: *mut u16, size: *mut u32) -> Result<Self, u32> {
        // SAFETY: caller contract.
        unsafe {
            if size.is_null() || (buffer.is_null() && *size != 0) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let buffer = (!buffer.is_null())
                .then(|| core::slice::from_raw_parts_mut(buffer, *size as usize));
            Ok(Self {
                count,
                buffer,
                size,
            })
        }
    }

    fn write(self, table: LocaleTable, by_id: bool, languages: &UiLanguages) -> Result<(), u32> {
        let written = languages.write(table, by_id, self.buffer);
        // SAFETY: checked and promised in `new`.
        unsafe {
            match written {
                Ok(extent) => {
                    *self.size = extent.units;
                    if !self.count.is_null() {
                        *self.count = extent.count;
                    }
                    Ok(())
                }
                Err(TooSmall(units)) => {
                    *self.size = units;
                    Err(STATUS_BUFFER_TOO_SMALL)
                }
            }
        }
    }
}

/// The languages of a value under the current user's key, then the default one. A missing or
/// malformed value chooses nothing.
fn installed(
    table: LocaleTable,
    key: &str,
    value: &str,
    default: unsafe extern "win64" fn(u64) -> u64,
) -> InstalledLanguages {
    // SAFETY: the names are live for the call.
    let list: Vec<u16> = unsafe { crate::on_target::current_user_multi_string(key, value) };
    let chosen = UiLanguages::parse(table, false, &list).unwrap_or(UiLanguages::EMPTY);
    let mut all = chosen;
    let mut language = 0u16;
    // SAFETY: the output is a live LANGID.
    let status = unsafe { default((&mut language as *mut u16) as u64) };
    if status as i32 >= 0 {
        all.push_lcid(table, u32::from(language));
    }
    InstalledLanguages { chosen, all }
}

fn user_languages(table: LocaleTable) -> InstalledLanguages {
    let mut user = installed(
        table,
        "Control Panel\\Desktop",
        "PreferredUILanguages",
        nt_ntdll::trap_stubs::nt_query_default_ui_language,
    );
    if user.all.is_empty() {
        user.all = system_languages(table).all;
    }
    user
}

fn system_languages(table: LocaleTable) -> InstalledLanguages {
    installed(
        table,
        "Control Panel\\Desktop\\MuiCached",
        "MachinePreferredUILanguages",
        nt_ntdll::trap_stubs::nt_query_install_ui_language,
    )
}

/// The current thread's choice. `TEB.PreferredLanguages` owns a heap block or is 0.
unsafe fn current_thread_languages() -> ThreadLanguages {
    // SAFETY: only this module sets the field, always to a whole `ThreadLanguages`.
    unsafe {
        let teb = crate::exports::current_teb() as *const Teb;
        let stored = (*teb).preferred_languages as *const ThreadLanguages;
        stored.as_ref().copied().unwrap_or(ThreadLanguages::NONE)
    }
}

unsafe fn set_current_thread_languages(languages: ThreadLanguages) -> Result<(), u32> {
    // SAFETY: as above; the block is written before it is published.
    unsafe {
        let teb = crate::exports::current_teb() as *mut Teb;
        if languages == ThreadLanguages::NONE {
            free_thread_languages(teb as u64);
            return Ok(());
        }
        let mut stored = (*teb).preferred_languages as *mut ThreadLanguages;
        if stored.is_null() {
            stored = crate::process_heap_alloc(size_of::<ThreadLanguages>()).cast();
            if stored.is_null() {
                return Err(STATUS_NO_MEMORY);
            }
        }
        stored.write(languages);
        (*teb).preferred_languages = stored as u64;
    }
    Ok(())
}

/// Give back a thread's list when it ends or clears it.
///
/// # Safety
/// `teb` is the current thread's.
pub(crate) unsafe fn free_thread_languages(teb: u64) {
    // SAFETY: the field owns its block.
    unsafe {
        let field = &mut (*(teb as *mut Teb)).preferred_languages;
        let stored = core::mem::take(field) as *mut u8;
        if !stored.is_null() {
            crate::process_heap_free(stored);
        }
    }
}

/// `RtlSetProcessPreferredUILanguages(DWORD Flags, PCZZWSTR Languages, PULONG Count)`.
///
/// # Safety
/// `languages` is null or a terminated multi-string; `count` is null or writable.
#[export_name = "RtlSetProcessPreferredUILanguages"]
pub unsafe extern "system" fn rtl_set_process_preferred_ui_languages(
    flags: u32,
    languages: *const u16,
    count: *mut u32,
) -> u32 {
    status_of(format_by_id(flags, 0).and_then(|by_id| {
        // SAFETY: caller contract.
        let list = unsafe { multi_string(languages) }.unwrap_or(&[]);
        let parsed = UiLanguages::parse(NativeLocales.table()?, by_id, list)?;
        *PROCESS_LANGUAGES.lock() = parsed;
        // SAFETY: caller contract.
        unsafe { report_count(count, parsed.count_set()) };
        Ok(())
    }))
}

/// # Safety
/// `count` is null or writable.
unsafe fn report_count(count: *mut u32, found: Option<u32>) {
    if let (Some(found), false) = (found, count.is_null()) {
        // SAFETY: caller contract.
        unsafe { *count = found };
    }
}

/// `RtlGetProcessPreferredUILanguages(DWORD Flags, PULONG Count, PZZWSTR, PULONG Size)`.
///
/// # Safety
/// The outputs are null or writable; `buffer` for `*size` units.
#[export_name = "RtlGetProcessPreferredUILanguages"]
pub unsafe extern "system" fn rtl_get_process_preferred_ui_languages(
    flags: u32,
    count: *mut u32,
    buffer: *mut u16,
    size: *mut u32,
) -> u32 {
    status_of(format_by_id(flags, 0).and_then(|by_id| {
        // SAFETY: caller contract.
        let output = unsafe { Output::new(count, buffer, size) }?;
        let languages = *PROCESS_LANGUAGES.lock();
        output.write(NativeLocales.table()?, by_id, &languages)
    }))
}

/// `RtlSetThreadPreferredUILanguages(DWORD Flags, PCZZWSTR Languages, PULONG Count)`.
///
/// # Safety
/// `languages` is null or a terminated multi-string; `count` is null or writable.
#[export_name = "RtlSetThreadPreferredUILanguages"]
pub unsafe extern "system" fn rtl_set_thread_preferred_ui_languages(
    flags: u32,
    languages: *const u16,
    count: *mut u32,
) -> u32 {
    // SAFETY: caller contract.
    unsafe {
        status_of(NativeLocales.table().and_then(|table| {
            let list = multi_string(languages);
            let current = current_thread_languages();
            let (chosen, found) = current.set(table, flags, list, !count.is_null())?;
            set_current_thread_languages(chosen)?;
            report_count(count, found);
            Ok(())
        }))
    }
}

/// `RtlGetThreadPreferredUILanguages(DWORD Flags, PULONG Count, PZZWSTR, PULONG Size)`.
///
/// # Safety
/// The outputs are null or writable; `buffer` for `*size` units.
#[export_name = "RtlGetThreadPreferredUILanguages"]
pub unsafe extern "system" fn rtl_get_thread_preferred_ui_languages(
    flags: u32,
    count: *mut u32,
    buffer: *mut u16,
    size: *mut u32,
) -> u32 {
    status_of(thread_format_by_id(flags).and_then(|by_id| {
        // SAFETY: caller contract.
        let output = unsafe { Output::new(count, buffer, size) }?;
        let table = NativeLocales.table()?;
        let system_locale = table.by_lcid(NativeLocales.system_default()?);
        let sources = Sources {
            // SAFETY: the current thread's own list.
            thread: unsafe { current_thread_languages() },
            process: *PROCESS_LANGUAGES.lock(),
            user: user_languages(table),
            system: system_languages(table),
            ansi_code_page: system_locale
                .and_then(|entry| entry.locale.ansi_code_page())
                .unwrap_or(0),
        };
        output.write(table, by_id, &thread_languages(table, flags, &sources))
    }))
}

/// `RtlGetUserPreferredUILanguages(DWORD Flags, ULONG Reserved, PULONG Count, PZZWSTR, PULONG)`.
///
/// # Safety
/// The outputs are null or writable; `buffer` for `*size` units.
#[export_name = "RtlGetUserPreferredUILanguages"]
pub unsafe extern "system" fn rtl_get_user_preferred_ui_languages(
    flags: u32,
    _reserved: u32,
    count: *mut u32,
    buffer: *mut u16,
    size: *mut u32,
) -> u32 {
    status_of(format_by_id(flags, 0).and_then(|by_id| {
        // SAFETY: caller contract.
        let output = unsafe { Output::new(count, buffer, size) }?;
        let table = NativeLocales.table()?;
        output.write(table, by_id, &user_languages(table).all)
    }))
}

/// `RtlGetSystemPreferredUILanguages(DWORD Flags, ULONG Reserved, PULONG Count, PZZWSTR, PULONG)`.
///
/// # Safety
/// The outputs are null or writable; `buffer` for `*size` units.
#[export_name = "RtlGetSystemPreferredUILanguages"]
pub unsafe extern "system" fn rtl_get_system_preferred_ui_languages(
    flags: u32,
    _reserved: u32,
    count: *mut u32,
    buffer: *mut u16,
    size: *mut u32,
) -> u32 {
    let by_id = format_by_id(flags, MUI_MACHINE_LANGUAGE_SETTINGS);
    status_of(by_id.and_then(|by_id| {
        // SAFETY: caller contract.
        let output = unsafe { Output::new(count, buffer, size) }?;
        let table = NativeLocales.table()?;
        output.write(table, by_id, &system_languages(table).all)
    }))
}

/// Linker retention anchor; never called.
pub unsafe extern "C" fn ui_language_export_anchor() {
    core::hint::black_box([
        rtl_set_process_preferred_ui_languages as *const () as usize,
        rtl_get_process_preferred_ui_languages as *const () as usize,
        rtl_set_thread_preferred_ui_languages as *const () as usize,
        rtl_get_thread_preferred_ui_languages as *const () as usize,
        rtl_get_user_preferred_ui_languages as *const () as usize,
        rtl_get_system_preferred_ui_languages as *const () as usize,
    ]);
}
