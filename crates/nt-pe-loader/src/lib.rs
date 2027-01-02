//! # `nt-pe-loader` — checked PE image metadata and an x86_64 kernel-image loader
//!
//! Parse, validate, map, relocate, and list the imports of a Windows kernel-mode
//! PE image (a `.sys` driver), so a Driver Host can load it. **Every** access is
//! bounds-checked and every failure is a structured [`PeError`] — a malformed
//! image returns an error, never panics or executes (spec §7.2). `no_std` +
//! `alloc`, no `unsafe`. [`PeFile`] takes PE32+/x86_64 only. [`PeLayout`], the metadata of an
//! image Section, also takes PE32/i386: a 32-bit program's images are mapped like any other.

#![no_std]

extern crate alloc;

mod exports;
mod framework_binding;
mod headers;
mod image;
mod image_header_capture;
mod image_page_fill;
pub mod immutable_support_image;
mod imports;
mod layout;
pub mod load_failure;
mod mapped_relocations;
pub mod module_namespace;
mod relocation_snapshot;
mod relocs;
mod rva;
mod snapshot_capacity;
pub mod system_image_load_plan;
pub mod system_image_request;
pub mod system_module;

pub use exports::ExportedSymbol;
pub use framework_binding::{framework_bindings, FrameworkBinding};
pub use headers::{
    DataDirectory, Headers, Section, DIRECTORY_ENTRY_DELAY_IMPORT, DIRECTORY_ENTRY_EXPORT,
    DIRECTORY_ENTRY_RESOURCE, DIRECTORY_ENTRY_TLS, IMAGE_FILE_MACHINE_AMD64,
    IMAGE_FILE_MACHINE_I386,
};
pub use image::MappedImage;
pub use image_header_capture::{
    capture_image_layout, ImageHeaderCaptureError, ImageHeaderRead, IncrementalImageLayoutCapture,
};
pub use image_page_fill::{
    ImagePageFileSpan, ImagePageFillCapture, ImagePageFillPlan, ImagePageReadError, IMAGE_PAGE_SIZE,
};
pub use imports::{ImportRef, ImportedDll};
pub use layout::PeLayout;
pub use mapped_relocations::{plan_mapped_relocations, MappedRelocationPlan};
pub use relocation_snapshot::relocate_file_snapshot;
pub use relocs::{RelocKind, Relocation};
pub use snapshot_capacity::reserve_file_snapshot_capacity;

/// A valid `__security_cookie` (`/GS`) seed. MSVC's x64 `__security_check_cookie`
/// validates that the cookie's **top 16 bits are zero** (`rol rcx,0x10; test cx,0xffff`)
/// — the invariant `__security_init_cookie` guarantees by masking a generated cookie to
/// 48 bits. A seed with non-zero top bits (e.g. `0x1234_...`) makes every `/GS` epilogue
/// `__fastfail(2)`, but only on images whose codegen emits the high-bits check, so the
/// bug hides until a driver that has it runs. `GsDriverEntry` won't fix a non-default
/// seed (`__security_init_cookie` only generates when the value is still the CRT default).
pub const SECURITY_COOKIE_SEED: u64 = 0x0000_5678_9abc_def0;

/// The memory protection a mapped page should carry, for a W^X mapping.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Protection {
    /// Read-only data.
    ReadOnly,
    /// Writable data (never executable).
    ReadWrite,
    /// Executable code (read + execute, never writable).
    ReadExecute,
}

impl Protection {
    /// Classify a hosted PE section before translating to the target VSpace's page rights.
    pub fn from_section_characteristics(characteristics: u32) -> Self {
        if characteristics & headers::IMAGE_SCN_MEM_EXECUTE != 0 {
            Self::ReadExecute
        } else if characteristics & headers::IMAGE_SCN_MEM_WRITE != 0 {
            Self::ReadWrite
        } else {
            Self::ReadOnly
        }
    }

    /// True if a page with this protection must be writable.
    pub fn writable(self) -> bool {
        matches!(self, Protection::ReadWrite)
    }
    /// True if a page with this protection is executable.
    pub fn executable(self) -> bool {
        matches!(self, Protection::ReadExecute)
    }
}

/// The allocation protection a SEC_IMAGE page should expose through NT virtual
/// memory queries and fault planning.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ImageProtection {
    /// Headers, gaps, or shared read-only section data.
    ReadOnly,
    /// Shared writable image data.
    ReadWrite,
    /// Non-shared data, initially mapped read-only and made private on first write.
    WriteCopy,
    /// Executable code without read/write access in the section header.
    Execute,
    /// Executable code, readable but not writable.
    ExecuteRead,
    /// Shared executable+writable image data.
    ExecuteReadWrite,
    /// Non-shared executable code/data, initially executable-read and made private on first write.
    ExecuteWriteCopy,
}

/// Why a 4 KiB SEC_IMAGE page is expected to be written by the user-mode loader.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LoaderWritablePageState {
    /// No loader-written bytes were found on this page.
    Clean,
    /// The page contains one or more import address table slots.
    Iat,
    /// The page contains one or more relocation targets.
    Relocation,
    /// The page contains load-config security cookie storage.
    SecurityCookie,
    /// The page contains the TLS index word.
    TlsIndex,
}

impl ImageProtection {
    /// True if a page with this protection can be executed.
    pub fn executable(self) -> bool {
        matches!(
            self,
            ImageProtection::Execute
                | ImageProtection::ExecuteRead
                | ImageProtection::ExecuteReadWrite
                | ImageProtection::ExecuteWriteCopy
        )
    }

    /// True if writes should be handled through image copy-on-write.
    pub fn copy_on_write(self) -> bool {
        matches!(
            self,
            ImageProtection::WriteCopy | ImageProtection::ExecuteWriteCopy
        )
    }
}

/// A structured PE-loader error. No parse path panics; every failure is one of
/// these.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PeError {
    /// The file is empty.
    EmptyFile,
    /// A read ran past the end of the buffer.
    Truncated,
    /// The DOS `MZ` signature is missing, or the file is shorter than a DOS header.
    BadDosSignature,
    /// The DOS header points at no known signature, or outside the file: a DOS program.
    BadNtSignature,
    /// An `NE` program for 16-bit Windows.
    Win16Program,
    /// Another `NE` program, such as one for OS/2.
    NeProgram,
    /// The machine type is not one the caller takes.
    UnsupportedMachine(u16),
    /// An AMD64 image's optional header is not `PE32+`.
    NotPe32Plus(u16),
    /// An i386 image's optional header is not `PE32`.
    NotPe32(u16),
    /// An implausible section count.
    TooManySections(u16),
    /// A section's raw/virtual extents are out of bounds.
    SectionOutOfBounds,
    /// A section starts inside a page, so page-level SEC_IMAGE rights are ambiguous.
    UnsupportedImageAlignment(u32),
    /// Multiple image regions assign conflicting ownership to one SEC_IMAGE page.
    AmbiguousImagePage(u32),
    /// An RVA does not fall within any section.
    BadRva(u32),
    /// `SizeOfImage` is implausible / would overflow.
    BadImageSize,
    /// The import table is malformed.
    ImportTableInvalid,
    /// The base-relocation table is malformed.
    RelocationInvalid,
    /// A rebased mapped image explicitly stripped its relocation information.
    RelocationsStripped,
    /// A base-relocation type outside NT's ABSOLUTE/HIGH/LOW/HIGHLOW/DIR64 set.
    UnsupportedRelocation(u16),
    /// A relocation / IAT patch target is out of the mapped image.
    PatchOutOfBounds,
    /// A checked relocation plan could not reserve its owned storage.
    InsufficientResources,
}

impl PeError {
    /// What creating an image section from the file returns.
    pub const fn section_status(self) -> u32 {
        match self {
            Self::EmptyFile => 0xc000_0020, // STATUS_INVALID_FILE_FOR_SECTION
            Self::BadDosSignature => 0xc000_012f, // STATUS_INVALID_IMAGE_NOT_MZ
            Self::BadNtSignature => 0xc000_0130, // STATUS_INVALID_IMAGE_PROTECT
            Self::Win16Program => 0xc000_0131, // STATUS_INVALID_IMAGE_WIN_16
            Self::NeProgram => 0xc000_011b, // STATUS_INVALID_IMAGE_NE_FORMAT
            Self::InsufficientResources => 0xc000_009a, // STATUS_INSUFFICIENT_RESOURCES
            _ => 0xc000_007b,               // STATUS_INVALID_IMAGE_FORMAT
        }
    }
}

/// Which PE directory prevented a loader-writable page classification.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum LoaderWritablePageError {
    /// Import/IAT directory parsing failed.
    Import(PeError),
    /// Base-relocation directory parsing failed.
    Relocation(PeError),
    /// Load-config security-cookie parsing failed.
    LoadConfig(PeError),
    /// TLS directory parsing failed.
    Tls(PeError),
}

impl LoaderWritablePageError {
    /// The underlying PE parse error.
    pub fn pe_error(self) -> PeError {
        match self {
            LoaderWritablePageError::Import(err)
            | LoaderWritablePageError::Relocation(err)
            | LoaderWritablePageError::LoadConfig(err)
            | LoaderWritablePageError::Tls(err) => err,
        }
    }
}

// --- bounded readers (never panic) -----------------------------------------

pub(crate) fn u16_at(b: &[u8], off: usize) -> Result<u16, PeError> {
    let s = b.get(off..off.checked_add(2).ok_or(PeError::Truncated)?);
    s.map(|s| u16::from_le_bytes([s[0], s[1]]))
        .ok_or(PeError::Truncated)
}

pub(crate) fn u32_at(b: &[u8], off: usize) -> Result<u32, PeError> {
    let s = b.get(off..off.checked_add(4).ok_or(PeError::Truncated)?);
    s.map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(PeError::Truncated)
}

pub(crate) fn u64_at(b: &[u8], off: usize) -> Result<u64, PeError> {
    let s = b.get(off..off.checked_add(8).ok_or(PeError::Truncated)?);
    s.map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        .ok_or(PeError::Truncated)
}

pub(crate) fn bytes_at(b: &[u8], off: usize, len: usize) -> Result<&[u8], PeError> {
    let end = off.checked_add(len).ok_or(PeError::Truncated)?;
    b.get(off..end).ok_or(PeError::Truncated)
}

/// Return the checked byte offset of an image's NT headers.
pub fn image_nt_header_offset(image: &[u8]) -> Result<usize, PeError> {
    Ok(Headers::parse(image)?.nt_offset)
}

/// Resolve one PE data-directory entry to an offset in a mapped image or raw file.
///
/// `mapped_as_image` selects RVA-as-offset semantics for SEC_IMAGE mappings. Raw files use the
/// section table, except header RVAs which are already file offsets. The complete directory extent
/// must be present in `image`; malformed metadata never yields a pointer outside the supplied view.
pub fn image_directory_entry(
    image: &[u8],
    mapped_as_image: bool,
    directory: usize,
) -> Result<Option<(usize, u32)>, PeError> {
    let pe = PeLayout::parse(image)?;
    if directory >= pe.headers().number_of_rva_and_sizes as usize {
        return Ok(None);
    }
    let entry = pe.headers().data_directory(directory);
    if entry.virtual_address == 0 {
        return Ok(None);
    }
    let offset = if mapped_as_image || entry.virtual_address < pe.headers().size_of_headers {
        entry.virtual_address as usize
    } else {
        rva::rva_to_file_offset(pe.sections(), entry.virtual_address)?
    };
    bytes_at(image, offset, entry.size as usize)?;
    Ok(Some((offset, entry.size)))
}

/// A parsed (but not yet mapped) PE image, borrowing the raw file bytes.
pub struct PeFile<'a> {
    bytes: &'a [u8],
    layout: PeLayout,
}

impl core::fmt::Debug for PeFile<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PeFile")
            .field("entry_point_rva", &self.layout.headers.entry_point_rva)
            .field("image_base", &self.layout.headers.image_base)
            .field("size_of_image", &self.layout.headers.size_of_image)
            .field("sections", &self.layout.section_count)
            .finish()
    }
}

impl<'a> PeFile<'a> {
    /// Parse + validate the headers and section table of the AMD64 image `bytes`.
    pub fn parse(bytes: &'a [u8]) -> Result<PeFile<'a>, PeError> {
        let pe = Self::parse_program(bytes)?;
        if pe.layout.headers.machine != IMAGE_FILE_MACHINE_AMD64 {
            return Err(PeError::UnsupportedMachine(pe.layout.headers.machine));
        }
        Ok(pe)
    }

    /// Parse an image a process can be created from: AMD64, or i386 for WOW64.
    pub fn parse_program(bytes: &'a [u8]) -> Result<PeFile<'a>, PeError> {
        Ok(PeFile {
            bytes,
            layout: PeLayout::parse(bytes)?,
        })
    }

    pub fn layout(&self) -> &PeLayout {
        &self.layout
    }

    pub fn into_layout(self) -> PeLayout {
        self.layout
    }

    /// The raw file bytes.
    pub fn bytes(&self) -> &[u8] {
        self.bytes
    }
    pub fn headers(&self) -> &Headers {
        &self.layout.headers
    }
    pub fn sections(&self) -> &[Section] {
        &self.layout.sections[..self.layout.section_count]
    }
    /// The preferred load address from the optional header.
    pub fn image_base(&self) -> u64 {
        self.layout.headers.image_base
    }
    /// The virtual size of the mapped image.
    pub fn size_of_image(&self) -> u32 {
        self.layout.headers.size_of_image
    }
    /// Raw PE32+ `SizeOfStackReserve`, read from the checked optional header.
    /// No defaults, alignment, allocation limits or reserve/commit policy are applied.
    pub fn size_of_stack_reserve(&self) -> u64 {
        self.layout.headers.size_of_stack_reserve
    }
    /// Raw PE32+ `SizeOfStackCommit`, read from the checked optional header.
    /// This can be zero or exceed reserve; the stack allocator must validate its sizing policy.
    pub fn size_of_stack_commit(&self) -> u64 {
        self.layout.headers.size_of_stack_commit
    }
    /// The entry-point RVA (`DriverEntry`).
    pub fn entry_point_rva(&self) -> u32 {
        self.layout.headers.entry_point_rva
    }
    /// The image subsystem (IMAGE_SUBSYSTEM_*: 1=NATIVE, 2=WINDOWS_GUI, 3=WINDOWS_CUI, …).
    pub fn subsystem(&self) -> u16 {
        self.layout.headers.subsystem
    }
    /// The COFF debug-info pair `(PointerToSymbolTable, NumberOfSymbols)` — exactly what
    /// `DbgkMapViewOfSection` reads out of `RtlImageNtHeader(BaseOfDll)->FileHeader` and reports to
    /// a debugger as `DBGKM_LOAD_DLL.{DebugInfoFileOffset, DebugInfoSize}`.
    pub fn debug_info(&self) -> (u32, u32) {
        (
            self.layout.headers.pointer_to_symbol_table,
            self.layout.headers.number_of_symbols,
        )
    }

    /// The required subsystem version `(major, minor)`.
    pub fn subsystem_version(&self) -> (u16, u16) {
        (
            self.layout.headers.major_subsystem_version,
            self.layout.headers.minor_subsystem_version,
        )
    }

    /// Parse the import table (spec §7.2). Returns one [`ImportedDll`] per imported
    /// module with its named/ordinal functions + IAT slot RVAs.
    pub fn imports(&self) -> Result<alloc::vec::Vec<ImportedDll>, PeError> {
        imports::parse_imports(self.bytes, &self.layout.headers, self.sections())
    }

    /// Parse the export directory (spec §13.6). Returns the module's named exports with RVAs.
    pub fn exports(&self) -> Result<alloc::vec::Vec<ExportedSymbol>, PeError> {
        exports::parse_exports(self.bytes, &self.layout.headers, self.sections())
    }

    /// Look up one named export without allocating the complete export list.
    pub fn export_rva_by_name(&self, name: &str) -> Result<Option<u32>, PeError> {
        exports::export_rva_by_name(self.bytes, &self.layout.headers, self.sections(), name)
    }

    /// Read a NUL-terminated ASCII string at `rva` (via the section table). Used by the loader to
    /// read forwarder strings (`"TARGETDLL.func"`) out of the export directory.
    pub fn cstr_at_rva(&self, rva: u32) -> Result<alloc::string::String, PeError> {
        let raw = self.cstr_bytes_at_rva(rva)?;
        Ok(alloc::string::String::from_utf8_lossy(raw).into_owned())
    }

    /// Borrow a NUL-terminated byte string at `rva`, excluding the terminator. The returned slice
    /// points into the raw file and is followed by the validated NUL byte, which lets loader APIs
    /// pass the original ANSI import name to a callback without changing non-UTF-8 bytes.
    pub fn cstr_bytes_at_rva(&self, rva: u32) -> Result<&'a [u8], PeError> {
        if rva < self.layout.headers.size_of_headers {
            const MAX_NAME_LEN: usize = 512;
            let start = rva as usize;
            let header_end = (self.layout.headers.size_of_headers as usize).min(self.bytes.len());
            let bytes = self
                .bytes
                .get(start..header_end)
                .ok_or(PeError::Truncated)?;
            let end = bytes
                .iter()
                .take(MAX_NAME_LEN + 1)
                .position(|byte| *byte == 0)
                .ok_or(PeError::ImportTableInvalid)?;
            return Ok(&bytes[..end]);
        }
        rva::cstr_at_rva(self.bytes, self.sections(), rva)
    }

    /// True if the image has a TLS directory (data dir 9) — its TLS callbacks must run around
    /// `DLL_PROCESS_ATTACH`. The loader records this; invoking the callbacks is a live seam.
    pub fn has_tls_directory(&self) -> bool {
        let dir = self
            .layout
            .headers
            .data_directory(headers::DIRECTORY_ENTRY_TLS);
        dir.virtual_address != 0 && dir.size != 0
    }

    /// Read `len` raw file bytes at `rva` (via the section table), without materialising a full
    /// mapped image — enough to inspect an export's code (e.g. a syscall stub).
    pub fn bytes_at_rva(&self, rva: u32, len: usize) -> Option<&'a [u8]> {
        let offset = usize::try_from(self.layout.file_span_at_rva(
            rva,
            len,
            self.bytes.len() as u64,
        )?)
        .ok()?;
        self.bytes.get(offset..offset.checked_add(len)?)
    }

    /// Parse the base-relocation table (spec §7.2).
    pub fn relocations(&self) -> Result<alloc::vec::Vec<Relocation>, PeError> {
        relocs::parse_relocations(self.bytes, &self.layout.headers, self.sections())
    }

    /// The RVA of the image's `__security_cookie` (`/GS`), read from the load-config
    /// data directory's `SecurityCookie` VA. `None` if the image has no
    /// load config / cookie. The MSVC `GsDriverEntry` wrapper fastfails if this word
    /// is left 0, so a loader must seed it before calling `DriverEntry`.
    fn security_cookie_rva_checked_at_base(&self, image_base: u64) -> Result<Option<u32>, PeError> {
        let dir = self
            .headers()
            .data_directory(headers::DIRECTORY_ENTRY_LOAD_CONFIG);
        // `SecurityCookie` in `IMAGE_LOAD_CONFIG_DIRECTORY32` and `IMAGE_LOAD_CONFIG_DIRECTORY64`.
        let width = self.headers().address_bytes();
        let cookie_offset = if width == 4 { 60 } else { 88 };
        if dir.virtual_address == 0 || dir.size < cookie_offset + width {
            return Ok(None);
        }
        let cookie_field_rva = dir
            .virtual_address
            .checked_add(cookie_offset)
            .ok_or(PeError::Truncated)?;
        let cookie_va = rva::address_at_rva(self.bytes, self.sections(), cookie_field_rva, width)?;
        if cookie_va == 0 {
            return Ok(None);
        }
        image_va_to_rva(cookie_va, image_base, self.layout.headers.size_of_image)
    }

    fn security_cookie_rva_checked(&self) -> Result<Option<u32>, PeError> {
        self.security_cookie_rva_checked_at_base(self.layout.headers.image_base)
    }

    pub fn security_cookie_rva(&self) -> Option<u32> {
        self.security_cookie_rva_checked().ok().flatten()
    }

    /// The RVA of the TLS index word (`IMAGE_TLS_DIRECTORY.AddressOfIndex`) the user-mode loader
    /// writes while attaching this image. `Ok(None)` means there is no TLS directory or no index word.
    pub fn tls_index_rva(&self) -> Result<Option<u32>, PeError> {
        self.tls_index_rva_at_base(self.layout.headers.image_base)
    }

    /// The RVA of the TLS index word for image bytes whose absolute VA fields have already been
    /// relocated to `image_base`.
    ///
    /// The default [`PeFile::tls_index_rva`] is for raw file bytes. The executive also keeps
    /// in-place relocated SEC_IMAGE bytes around for demand faults; their TLS directory has been
    /// fixed up by base relocations even though this parsed [`PeFile`] still records the original
    /// preferred ImageBase. Those callers must pass the runtime image base here so TLS index pages
    /// remain private instead of being misclassified as malformed or clean.
    pub fn tls_index_rva_at_base(&self, image_base: u64) -> Result<Option<u32>, PeError> {
        let dir = self
            .layout
            .headers
            .data_directory(headers::DIRECTORY_ENTRY_TLS);
        if dir.virtual_address == 0 || dir.size == 0 {
            return Ok(None);
        }
        // IMAGE_TLS_DIRECTORY.AddressOfIndex is the third VA-sized field.
        let width = self.headers().address_bytes();
        if dir.size < 3 * width {
            return Err(PeError::Truncated);
        }
        let index_va = rva::address_at_rva(
            self.bytes,
            self.sections(),
            dir.virtual_address
                .checked_add(2 * width)
                .ok_or(PeError::Truncated)?,
            width,
        )?;
        if index_va == 0 {
            return Ok(None);
        }
        image_va_to_rva(index_va, image_base, self.layout.headers.size_of_image)
    }

    /// Classify whether the 4 KiB page containing `rva` carries bytes the loader is expected to
    /// write: import IAT slots, relocation targets, the load-config security cookie, or the TLS
    /// index.
    pub fn loader_writable_page_state(
        &self,
        rva: u32,
    ) -> Result<LoaderWritablePageState, LoaderWritablePageError> {
        self.loader_writable_page_state_at_base(rva, self.layout.headers.image_base)
    }

    /// Classify loader-written state for image bytes relocated in place to `image_base`.
    pub fn loader_writable_page_state_at_base(
        &self,
        rva: u32,
        image_base: u64,
    ) -> Result<LoaderWritablePageState, LoaderWritablePageError> {
        let page = rva & !0x0fffu32;
        if imports::page_has_iat_slot(self.bytes, &self.layout.headers, self.sections(), page)
            .map_err(LoaderWritablePageError::Import)?
        {
            return Ok(LoaderWritablePageState::Iat);
        }
        if relocs::page_has_relocation(self.bytes, &self.layout.headers, self.sections(), page)
            .map_err(LoaderWritablePageError::Relocation)?
        {
            return Ok(LoaderWritablePageState::Relocation);
        }
        if self
            .security_cookie_rva_checked_at_base(image_base)
            .map_err(LoaderWritablePageError::LoadConfig)?
            .is_some_and(|cookie| rva_range_intersects_page(cookie, 8, page))
        {
            return Ok(LoaderWritablePageState::SecurityCookie);
        }
        if self
            .tls_index_rva_at_base(image_base)
            .map_err(LoaderWritablePageError::Tls)?
            .is_some_and(|index| rva_range_intersects_page(index, 4, page))
        {
            return Ok(LoaderWritablePageState::TlsIndex);
        }
        Ok(LoaderWritablePageState::Clean)
    }

    /// True when the 4 KiB page containing `rva` carries bytes the loader is expected to write.
    ///
    /// SEC_IMAGE can safely share plain write-copy pages only when this returns `Ok(false)`. On any
    /// parse error, callers should keep the page private.
    pub fn page_has_loader_writable_state(&self, rva: u32) -> Result<bool, PeError> {
        self.page_has_loader_writable_state_at_base(rva, self.layout.headers.image_base)
    }

    /// True when the page contains loader-written state in image bytes relocated to `image_base`.
    pub fn page_has_loader_writable_state_at_base(
        &self,
        rva: u32,
        image_base: u64,
    ) -> Result<bool, PeError> {
        match self.loader_writable_page_state_at_base(rva, image_base) {
            Ok(LoaderWritablePageState::Clean) => Ok(false),
            Ok(_) => Ok(true),
            Err(err) => Err(err.pe_error()),
        }
    }

    /// Seed the image's `__security_cookie` at `code_vaddr + security_cookie_rva()` with
    /// a valid `/GS` cookie ([`SECURITY_COOKIE_SEED`]), the last step before calling
    /// `DriverEntry`. Returns `true` if the image had a cookie to seed. Centralizing this
    /// keeps the cookie's top-16-bits-zero invariant in one place — a hand-written seed
    /// with non-zero top bits fastfails only on the MSVC codegen that emits the high-bits
    /// check, so the drift is otherwise invisible.
    ///
    /// # Safety
    /// `code_vaddr` must be the base of the image's mapped, writable code region.
    pub unsafe fn seed_security_cookie(&self, code_vaddr: u64) -> bool {
        match self.security_cookie_rva() {
            Some(rva) => {
                core::ptr::write_unaligned(
                    (code_vaddr + rva as u64) as *mut u64,
                    SECURITY_COOKIE_SEED,
                );
                true
            }
            None => false,
        }
    }

    /// The memory protection a page at `rva` should get (from its section's
    /// characteristics) — the basis for a W^X mapping (executable code + read-only
    /// data are not writable; only writable data stays writable).
    pub fn protection_at(&self, rva: u32) -> Protection {
        for s in self.sections() {
            let start = s.virtual_address;
            let size = s.virtual_size.max(s.size_of_raw_data);
            if rva >= start && rva - start < size {
                return Protection::from_section_characteristics(s.characteristics);
            }
        }
        Protection::ReadOnly // headers / gaps
    }

    /// The NT SEC_IMAGE allocation protection for the page at `rva`.
    ///
    /// Unlike [`PeFile::protection_at`], SEC_IMAGE mappings give every
    /// non-shared section write-copy behavior: processes initially share image
    /// pages, then receive private pages when loader fixups or runtime writes
    /// touch them.
    pub fn image_protection_at(&self, rva: u32) -> ImageProtection {
        self.layout.image_protection_at(rva)
    }

    /// Plan one SEC_IMAGE page from raw file offsets without reading its payload.
    /// `file_size` is the authenticated backing File's current size, not the
    /// length of the header buffer passed to [`PeFile::parse`].
    pub fn image_page_fill_plan(
        &self,
        page_rva: u32,
        file_size: u64,
    ) -> Result<ImagePageFillPlan, PeError> {
        self.layout.image_page_fill_plan(page_rva, file_size)
    }

    /// Map the image into a fresh buffer at `load_base`, copying headers +
    /// sections and applying base relocations (spec §7.2, §9). The result is ready
    /// for import patching + execution.
    pub fn map(&self, load_base: u64) -> Result<MappedImage, PeError> {
        MappedImage::build(self, load_base)
    }
}

fn rva_range_intersects_page(rva: u32, len: u32, page_start: u32) -> bool {
    let Some(end) = rva.checked_add(len) else {
        return true;
    };
    let Some(page_end) = page_start.checked_add(0x1000) else {
        return true;
    };
    rva < page_end && end > page_start
}

fn image_va_to_rva(va: u64, image_base: u64, size_of_image: u32) -> Result<Option<u32>, PeError> {
    if va == 0 {
        return Ok(None);
    }
    let rva = va
        .checked_sub(image_base)
        .and_then(|rva| u32::try_from(rva).ok())
        .ok_or(PeError::PatchOutOfBounds)?;
    if rva >= size_of_image {
        return Err(PeError::PatchOutOfBounds);
    }
    Ok(Some(rva))
}
