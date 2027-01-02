//! DOS + PE/COFF + optional-header + section-table parsing (spec §7.2).

use crate::{u16_at, u32_at, u64_at, PeError};

pub const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D; // "MZ"
pub const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550; // "PE\0\0"
const IMAGE_OS2_SIGNATURE: u16 = 0x454E; // "NE"
const DOS_HEADER_SIZE: u64 = 0x40;
/// The signature and the file header.
const NT_FILE_HEADERS_SIZE: u64 = 24;
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010b;
pub const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020b;

pub const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
const IMAGE_FILE_LARGE_ADDRESS_AWARE: u16 = 0x0020;

/// Data-directory indices.
pub const DIRECTORY_ENTRY_EXPORT: usize = 0;
pub const DIRECTORY_ENTRY_IMPORT: usize = 1;
pub const DIRECTORY_ENTRY_RESOURCE: usize = 2;
pub const DIRECTORY_ENTRY_BASERELOC: usize = 5;
pub const DIRECTORY_ENTRY_TLS: usize = 9;
pub const DIRECTORY_ENTRY_LOAD_CONFIG: usize = 10;
pub const DIRECTORY_ENTRY_IAT: usize = 12;
pub const DIRECTORY_ENTRY_DELAY_IMPORT: usize = 13;

/// Section characteristics (subset).
pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
pub const IMAGE_SCN_MEM_SHARED: u32 = 0x1000_0000;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

pub(crate) const MAX_SECTIONS: usize = 96;

/// An `IMAGE_DATA_DIRECTORY` entry.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

/// Which optional header an image has. The fields from `SectionAlignment` up to
/// `DllCharacteristics` lie at the same offsets in both.
#[derive(Copy, Clone, PartialEq, Eq)]
enum OptionalHeaderKind {
    Pe32,
    Pe32Plus,
}

impl OptionalHeaderKind {
    fn of_machine(machine: u16, magic: u16) -> Result<Self, PeError> {
        match (machine, magic) {
            (IMAGE_FILE_MACHINE_I386, IMAGE_NT_OPTIONAL_HDR32_MAGIC) => Ok(Self::Pe32),
            (IMAGE_FILE_MACHINE_I386, _) => Err(PeError::NotPe32(magic)),
            (IMAGE_FILE_MACHINE_AMD64, IMAGE_NT_OPTIONAL_HDR64_MAGIC) => Ok(Self::Pe32Plus),
            (IMAGE_FILE_MACHINE_AMD64, _) => Err(PeError::NotPe32Plus(magic)),
            _ => Err(PeError::UnsupportedMachine(machine)),
        }
    }

    /// Bytes before the data directories.
    fn fixed_size(self) -> usize {
        match self {
            Self::Pe32 => 96,
            Self::Pe32Plus => 112,
        }
    }

    /// Read a field that is as wide as the image's addresses.
    fn address_at(self, b: &[u8], offset: usize) -> Result<u64, PeError> {
        match self {
            Self::Pe32 => u32_at(b, offset).map(u64::from),
            Self::Pe32Plus => u64_at(b, offset),
        }
    }
}

/// The validated PE headers of an i386 or AMD64 image.
#[derive(Clone, Debug)]
pub struct Headers {
    pub nt_offset: usize,
    pub machine: u16,
    pub number_of_sections: u16,
    /// `IMAGE_FILE_HEADER.PointerToSymbolTable` — the COFF symbol-table file offset. Reported to a
    /// debugger as `DBGKM_LOAD_DLL.DebugInfoFileOffset` (`DbgkMapViewOfSection`). `0` in every
    /// modern linker's output (COFF symbols are deprecated in favour of a PDB).
    pub pointer_to_symbol_table: u32,
    /// `IMAGE_FILE_HEADER.NumberOfSymbols` — reported as `DBGKM_LOAD_DLL.DebugInfoSize`.
    pub number_of_symbols: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
    pub magic: u16,
    pub size_of_code: u32,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    /// Raw SizeOfStackReserve; stack allocation policy is not applied by the parser.
    pub size_of_stack_reserve: u64,
    /// Raw SizeOfStackCommit; may require validation against reserve by the caller.
    pub size_of_stack_commit: u64,
    pub subsystem: u16,
    pub major_subsystem_version: u16,
    pub minor_subsystem_version: u16,
    pub number_of_rva_and_sizes: u32,
    pub data_directories: [DataDirectory; 16],
}

impl Headers {
    /// Parse + validate the DOS, NT, and optional headers of `b`.
    pub fn parse(b: &[u8]) -> Result<Headers, PeError> {
        let nt_offset = Self::capture_nt_offset(b, b.len() as u64)?;
        Self::parse_nt_window(b, nt_offset, nt_offset, b.len() as u64)
    }

    /// Where the DOS header at the start of `b` says the NT headers are in the file.
    pub(crate) fn capture_nt_offset(b: &[u8], file_size: u64) -> Result<usize, PeError> {
        if file_size == 0 {
            return Err(PeError::EmptyFile);
        }
        if file_size < DOS_HEADER_SIZE || u16_at(b, 0)? != IMAGE_DOS_SIGNATURE {
            return Err(PeError::BadDosSignature);
        }
        let nt_offset = u32_at(b, 0x3C)?;
        if u64::from(nt_offset) + NT_FILE_HEADERS_SIZE > file_size {
            return Err(PeError::BadNtSignature);
        }
        Ok(nt_offset as usize)
    }

    /// The error for a file whose NT headers, at `position` of the captured window, don't start
    /// with `PE\0\0`.
    fn other_signature(b: &[u8], position: usize, nt_offset: usize, file_size: u64) -> PeError {
        const TARGET_SYSTEM: usize = 0x36; // IMAGE_OS2_HEADER.ne_exetyp
        if u16_at(b, position) != Ok(IMAGE_OS2_SIGNATURE) {
            return PeError::BadNtSignature;
        }
        match b.get(position.saturating_add(TARGET_SYSTEM)) {
            Some(2) => PeError::Win16Program,
            Some(5) => PeError::BadNtSignature,
            Some(_) => PeError::NeProgram,
            // The window ends before the field: the file may not.
            None if ((nt_offset + TARGET_SYSTEM) as u64) < file_size => PeError::Truncated,
            None => PeError::NeProgram,
        }
    }

    /// `position` is relative to this captured window; `nt_offset` remains the real File offset.
    /// Declared optional padding must fit the authenticated File, but only decoded fields
    /// must be resident in the window. The section table has its own original offset.
    pub(crate) fn parse_nt_window(
        b: &[u8],
        position: usize,
        nt_offset: usize,
        file_size: u64,
    ) -> Result<Headers, PeError> {
        if u32_at(b, position)? != IMAGE_NT_SIGNATURE {
            return Err(Self::other_signature(b, position, nt_offset, file_size));
        }

        // File (COFF) header at nt_offset + 4.
        let fh = position.checked_add(4).ok_or(PeError::Truncated)?;
        let machine = u16_at(b, fh)?;
        if !matches!(machine, IMAGE_FILE_MACHINE_I386 | IMAGE_FILE_MACHINE_AMD64) {
            return Err(PeError::UnsupportedMachine(machine));
        }
        let number_of_sections = u16_at(b, fh + 2)?;
        if number_of_sections as usize > MAX_SECTIONS {
            return Err(PeError::TooManySections(number_of_sections));
        }
        // TimeDateStamp@fh+4; the two COFF debug-info fields a debugger is told about.
        let pointer_to_symbol_table = u32_at(b, fh + 8)?;
        let number_of_symbols = u32_at(b, fh + 12)?;
        let size_of_optional_header = u16_at(b, fh + 16)?;
        let characteristics = u16_at(b, fh + 18)?;

        // Optional header at fh + 20.
        let oh = fh.checked_add(20).ok_or(PeError::Truncated)?;
        let optional_size = size_of_optional_header as usize;
        let optional_end = nt_offset
            .checked_add(24)
            .and_then(|offset| offset.checked_add(optional_size))
            .ok_or(PeError::Truncated)?;
        if optional_end as u64 > file_size {
            return Err(PeError::Truncated);
        }
        if optional_size < 2 {
            return Err(PeError::Truncated);
        }
        let magic = u16_at(b, oh)?;
        let kind = OptionalHeaderKind::of_machine(machine, magic)?;
        let fixed_size = kind.fixed_size();
        if optional_size < fixed_size {
            return Err(PeError::Truncated);
        }
        let size_of_code = u32_at(b, oh + 4)?;
        let entry_point_rva = u32_at(b, oh + 16)?;
        let (image_base, stack_commit_offset) = match kind {
            OptionalHeaderKind::Pe32 => (u64::from(u32_at(b, oh + 28)?), 76),
            OptionalHeaderKind::Pe32Plus => (u64_at(b, oh + 24)?, 80),
        };
        let section_alignment = u32_at(b, oh + 32)?;
        let file_alignment = u32_at(b, oh + 36)?;
        let size_of_image = u32_at(b, oh + 56)?;
        let size_of_headers = u32_at(b, oh + 60)?;
        let subsystem = u16_at(b, oh + 68)?;
        let size_of_stack_reserve = kind.address_at(b, oh + 72)?;
        let size_of_stack_commit = kind.address_at(b, oh + stack_commit_offset)?;
        // MajorSubsystemVersion@oh+48, MinorSubsystemVersion@oh+50 (optional-header offsets 0x30/0x32).
        let major_subsystem_version = u16_at(b, oh + 48)?;
        let minor_subsystem_version = u16_at(b, oh + 50)?;
        let number_of_rva_and_sizes = u32_at(b, oh + fixed_size - 4)?;

        let mut data_directories = [DataDirectory::default(); 16];
        let count = (number_of_rva_and_sizes as usize).min(16);
        if fixed_size
            .checked_add(count.checked_mul(8).ok_or(PeError::Truncated)?)
            .is_none_or(|required| required > optional_size)
        {
            return Err(PeError::Truncated);
        }
        for (i, dir) in data_directories.iter_mut().enumerate().take(count) {
            let dd = oh + fixed_size + i * 8;
            *dir = DataDirectory {
                virtual_address: u32_at(b, dd)?,
                size: u32_at(b, dd + 4)?,
            };
        }

        Ok(Headers {
            nt_offset,
            machine,
            number_of_sections,
            pointer_to_symbol_table,
            number_of_symbols,
            size_of_optional_header,
            characteristics,
            magic,
            size_of_code,
            entry_point_rva,
            image_base,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            size_of_stack_reserve,
            size_of_stack_commit,
            subsystem,
            major_subsystem_version,
            minor_subsystem_version,
            number_of_rva_and_sizes,
            data_directories,
        })
    }

    /// The data directory at `index` (empty if out of range).
    pub fn data_directory(&self, index: usize) -> DataDirectory {
        self.data_directories
            .get(index)
            .copied()
            .unwrap_or_default()
    }

    /// How wide the image's own addresses are: thunks, load configuration, TLS directory.
    pub(crate) fn address_bytes(&self) -> u32 {
        if self.machine == IMAGE_FILE_MACHINE_I386 {
            4
        } else {
            8
        }
    }

    /// File offset of the section table (after the optional header).
    pub fn section_table_offset(&self) -> usize {
        self.nt_offset + 24 + self.size_of_optional_header as usize
    }

    /// `SECTION_IMAGE_INFORMATION.ImageContainsCode`, as Wine's `server/mapping.c` decides it.
    pub fn contains_code(&self) -> bool {
        self.size_of_code != 0 || self.entry_point_rva != 0 || self.section_alignment & 0xfff != 0
    }

    /// True if the program can use addresses above 2 GB. Only an i386 image can say no.
    pub fn is_large_address_aware(&self) -> bool {
        self.characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE != 0
    }

    /// True if the file is marked executable.
    pub fn is_executable(&self) -> bool {
        self.characteristics & IMAGE_FILE_EXECUTABLE_IMAGE != 0
    }
}

/// An `IMAGE_SECTION_HEADER` (40 bytes).
#[derive(Copy, Clone, Debug, Default)]
pub struct Section {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
}

impl Section {
    pub fn parse(b: &[u8], offset: usize) -> Result<Section, PeError> {
        let name_bytes = crate::bytes_at(b, offset, 8)?;
        let mut name = [0u8; 8];
        name.copy_from_slice(name_bytes);
        Ok(Section {
            name,
            virtual_size: u32_at(b, offset + 8)?,
            virtual_address: u32_at(b, offset + 12)?,
            size_of_raw_data: u32_at(b, offset + 16)?,
            pointer_to_raw_data: u32_at(b, offset + 20)?,
            characteristics: u32_at(b, offset + 36)?,
        })
    }

    /// The section name (trailing NULs trimmed).
    pub fn name_str(&self) -> &str {
        let end = self.name.iter().position(|&c| c == 0).unwrap_or(8);
        core::str::from_utf8(&self.name[..end]).unwrap_or("<?>")
    }

    pub fn is_executable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_EXECUTE != 0
    }
    pub fn is_readable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_READ != 0
    }
    pub fn is_writable(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_WRITE != 0
    }
    pub fn is_shared(&self) -> bool {
        self.characteristics & IMAGE_SCN_MEM_SHARED != 0
    }
    pub fn is_uninitialized(&self) -> bool {
        self.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0
    }
}
