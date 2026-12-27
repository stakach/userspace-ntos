//! Static proof of the hosted SEH linkage image. This does not prove native handler semantics.

use std::{env, fs, process::ExitCode};

use nt_pe_loader::{immutable_support_image, ExportedSymbol, PeFile};
use nt_unwind::{
    exception_images::BorrowedExceptionImage,
    exception_walk::{ExceptionFunction, ExceptionImageReader},
    unw_flag, UnwindInfoHeader,
};
use sha2::{Digest, Sha256};

const EXPORTS: [&str; 21] = [
    "SehCallFilter",
    "SehCallFinally",
    "SehExecuteHandlerForException",
    "SehExecuteHandlerForUnwind",
    "SehRaiseStatus",
    "SehResumeContext",
    "SehRaiseDispatch",
    "SehUnwindEx",
    "SehUnwindDispatch",
    "SehForeignCall2",
    "SehForeignCall16",
    "SehFaultEntry",
    "SehFaultDispatch",
    "SehRaiseAccessViolation",
    "SehUnwind",
    "SehProbeForWrite",
    "SehProbePaintMarker",
    "SehProbeForRead",
    "SehProbeAndLockPages",
    "SehLockPagesStep",
    "SehRaiseException",
];
// The entry clears EDX, which is no exception record, before it captures the flags.
const RAISE_PROLOGUE: [u8; 13] = [
    0xba, 0, 0, 0, 0, 0x9c, 0x48, 0x81, 0xec, 0xf0, 0x04, 0x00, 0x00,
];
const RAISE_CAPTURED_OFFSET: u32 = 5;
const RAISE_UNWIND_CODES: [u8; 6] = [13, 1, 0x9e, 0, 6, 2];
const RAISE_FUNCTION_LEN: u32 = 0x137;
const ACCESS_VIOLATION_FUNCTION_LEN: u32 = 10;
// mov rdx, rcx; mov ecx, [rcx]; jmp into SehRaiseStatus after its first instruction.
const RAISE_EXCEPTION_FUNCTION_LEN: u32 = 10;
const RESUME_PROLOGUE: [u8; 4] = [0x48, 0x83, 0xec, 0x08];
const RESUME_UNWIND_CODES: [u8; 2] = [4, 2];
const RESUME_TRANSFER: [u8; 11] = [
    0x48, 0x8d, 0x62, 0xe0, 0x5a, 0x9d, 0xc2, 0x08, 0, 0x0f, 0x0b,
];
const RESUME_FUNCTION_LEN: u32 = 0xb4;
const PROBE_FOR_WRITE_PROLOGUE: [u8; 4] = [0x48, 0x83, 0xec, 0x48];
const PROBE_FOR_WRITE_UNWIND_CODES: [u8; 2] = [4, 0x82];
const PROBE_FOR_READ_PROLOGUE: [u8; 4] = [0x48, 0x83, 0xec, 0x28];
const PROBE_FOR_READ_UNWIND_CODES: [u8; 2] = [4, 0x42];
// Reviewed no-touch wrapper and shared arithmetic validator. A changed digest
// requires disassembly review before accepting this source-built PE.
const PROBE_FOR_READ_CODE_SHA256: [u8; 32] = [
    0xf4, 0xbd, 0x10, 0xab, 0x37, 0xbb, 0xfb, 0x5c, 0x0b, 0x9d, 0xd6, 0x57, 0x7e, 0xcf, 0x6c, 0x4b,
    0xe9, 0x4b, 0x93, 0xab, 0xf6, 0x08, 0xe5, 0xf2, 0x06, 0x51, 0xee, 0x6c, 0x90, 0x03, 0xd4, 0x15,
];
const PROBE_FOR_READ_FUNCTION_LEN: usize = 27;
const PROBE_VALIDATE_CODE_SHA256: [u8; 32] = [
    0xbb, 0x39, 0xbc, 0x17, 0xe9, 0x66, 0x26, 0x8e, 0xe8, 0xa6, 0xd3, 0x9c, 0x68, 0xd5, 0xe0, 0x00,
    0xb8, 0xad, 0xae, 0x69, 0xe9, 0x79, 0xa7, 0xb2, 0xf7, 0x0c, 0xa5, 0xab, 0x6e, 0x03, 0x31, 0x69,
];
const PROBE_VALIDATE_FUNCTION_LEN: usize = 89;
// Reviewed x64 validation, first-byte page RMW, callback and PE-owned paint witness store.
const PROBE_FOR_WRITE_CODE_SHA256: [u8; 32] = [
    0xf6, 0x63, 0x3f, 0x4b, 0x99, 0xd7, 0x2b, 0xad, 0xc8, 0xc6, 0x3d, 0x4b, 0x16, 0x99, 0x62, 0x72,
    0xc2, 0x57, 0x25, 0x5a, 0xfa, 0x98, 0x99, 0x02, 0xf3, 0x60, 0xac, 0x8f, 0x04, 0x75, 0xed, 0x53,
];
struct ReviewedEntry {
    prologue: &'static [u8],
    unwind_codes: &'static [u8],
    length: usize,
    sha256: [u8; 32],
}
const PROBE_FOR_WRITE: ReviewedEntry = ReviewedEntry {
    prologue: &PROBE_FOR_WRITE_PROLOGUE,
    unwind_codes: &PROBE_FOR_WRITE_UNWIND_CODES,
    length: 175,
    sha256: PROBE_FOR_WRITE_CODE_SHA256,
};
// Reviewed step callback, page touches and raise of a refusal.
const PROBE_AND_LOCK_PAGES: ReviewedEntry = ReviewedEntry {
    prologue: &[0x53, 0x48, 0x83, 0xec, 0x40],
    unwind_codes: &[5, 0x72, 1, 0x30],
    length: 147,
    sha256: [
        0x6d, 0xe7, 0xb1, 0x42, 0x77, 0x5d, 0x49, 0x1c, 0x5f, 0x11, 0xe6, 0xa3, 0xc5, 0xc0, 0xec,
        0xa3, 0x81, 0x4f, 0x0c, 0x91, 0x38, 0xa0, 0xd0, 0x1c, 0xcc, 0xf4, 0xef, 0xff, 0x9b, 0x12,
        0x95, 0xda,
    ],
};
const RESUME_CODE_SHA256: [u8; 32] = [
    0x38, 0xe2, 0x78, 0xe1, 0xc3, 0x86, 0xb3, 0x2a, 0xa0, 0x9f, 0x0f, 0x1b, 0xcd, 0x1e, 0x70, 0x0b,
    0x7e, 0x34, 0x5c, 0xeb, 0x0b, 0x6e, 0x83, 0x21, 0xee, 0x67, 0x67, 0x1d, 0xd1, 0xb6, 0x65, 0xd6,
];
// Reviewed Win64 capture body, including all GPR stores, FXSAVE, selectors and the fail-closed
// dispatcher call. A changed digest requires disassembly review before native admission.
const RAISE_CODE_SHA256: [u8; 32] = [
    0xc8, 0xeb, 0x5d, 0xfa, 0x64, 0xd4, 0x19, 0x8f, 0x7c, 0x19, 0xbd, 0x0c, 0x2b, 0x6d, 0xaa, 0xfb,
    0xeb, 0x16, 0xcd, 0x19, 0x3b, 0xcf, 0x10, 0x3e, 0x44, 0x26, 0x1c, 0x35, 0xb4, 0xc0, 0xdd, 0x80,
];
const UNWIND_PROLOGUE: [u8; 8] = [0x9c, 0x48, 0x81, 0xec, 0x30, 0x05, 0x00, 0x00];
const UNWIND_UNWIND_CODES: [u8; 6] = [8, 1, 0xa6, 0, 1, 2];
// Reviewed Win64 six-argument capture, caller CONTEXT copy and fail-closed dispatch body.
const UNWIND_FUNCTION_LEN: u32 = 0x1a4;
const UNWIND_CODE_SHA256: [u8; 32] = [
    0xdb, 0xad, 0x50, 0x63, 0xd2, 0x09, 0x5f, 0x12, 0x0a, 0x7c, 0x8d, 0x70, 0xd1, 0x86, 0x15, 0x3c,
    0xb8, 0x47, 0x72, 0xad, 0x7d, 0x48, 0x54, 0xb3, 0x95, 0x11, 0x8c, 0x38, 0xd0, 0xcd, 0x34, 0x08,
];
const LEGACY_UNWIND_PREFIX: [u8; 26] = [
    0x48, 0x81, 0xec, 0x08, 0x05, 0x00, 0x00, // sub rsp,0x508
    0x48, 0x8d, 0x44, 0x24, 0x30, // lea rax,[rsp+0x30]
    0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+0x20],rax
    0x48, 0xc7, 0x44, 0x24, 0x28, 0, 0, 0, 0, // null history table
];
const LEGACY_UNWIND_CODES: [u8; 4] = [7, 1, 0xa1, 0];
const CALL_FRAME: [u8; 4] = [0x48, 0x83, 0xec, 0x28];
const UNWIND_ALLOC_40: [u8; 2] = [4, 0x42];
const EXECUTE_BODY: [u8; 15] = [
    0x4c, 0x89, 0x4c, 0x24, 0x20, // mov [rsp+32], r9
    0x41, 0xff, 0x51, 0x30, // call qword ptr [r9+48]
    0x90, // return site must be in the function body, not its epilogue
    0x48, 0x83, 0xc4, 0x28, 0xc3, // add rsp,40; ret
];
const FILTER_BODY: [u8; 22] = [
    0x4c, 0x89, 0x4c, 0x24, 0x20, // save dispatcher context R9 at [rsp+32]
    0x48, 0x89, 0xc8, // mov rax,rcx
    0x48, 0x89, 0xd1, // mov rcx,rdx
    0x4c, 0x89, 0xc2, // mov rdx,r8
    0xff, 0xd0, // call rax
    0x90, // keep callback return site out of the epilogue
    0x48, 0x83, 0xc4, 0x28, 0xc3, // add rsp,40; ret
];
const FINALLY_BODY: [u8; 21] = [
    0x4c, 0x89, 0x44, 0x24, 0x20, // save dispatcher context R8 at [rsp+32]
    0x48, 0x89, 0xc8, // mov rax,rcx
    0xb9, 1, 0, 0, 0, // mov ecx,1
    0xff, 0xd0, // call rax
    0x90, // keep callback return site out of the epilogue
    0x48, 0x83, 0xc4, 0x28, 0xc3, // add rsp,40; ret
];
const FOREIGN_CALL2_BODY: [u8; 17] = [
    0x48, 0x89, 0xc8, // mov rax,rcx (target)
    0x48, 0x89, 0xd1, // mov rcx,rdx (arg1)
    0x4c, 0x89, 0xc2, // mov rdx,r8 (arg2)
    0xff, 0xd0, // call rax
    0x90, // the return PC must precede the epilogue
    0x48, 0x83, 0xc4, 0x28, 0xc3, // add rsp,40; ret
];
const FOREIGN_CALL16_PROLOGUE: [u8; 7] = [0x48, 0x81, 0xec, 0x88, 0, 0, 0];
const FOREIGN_CALL16_UNWIND_CODES: [u8; 4] = [7, 1, 0x11, 0];
// Reviewed fixed-width Win64 callback call frame, argument bounds, and fail-closed guards.
const FOREIGN_CALL16_FUNCTION_LEN: u32 = 156;
const FOREIGN_CALL16_CODE_SHA256: [u8; 32] = [
    0x6e, 0x87, 0x20, 0x6b, 0x31, 0x6d, 0x89, 0x46, 0x78, 0xc9, 0x86, 0xee, 0x88, 0x6e, 0x3c, 0x41,
    0xed, 0x6d, 0xc2, 0xc5, 0xcc, 0xa7, 0xb0, 0x58, 0x89, 0x7b, 0xcd, 0x15, 0x77, 0xb1, 0x0d, 0x8c,
];
// The token-preserving Win64 fault entry, including both terminal UD2 paths.
const FAULT_ENTRY_FUNCTION_LEN: u32 = 20;
const FAULT_ENTRY_CODE_SHA256: [u8; 32] = [
    0xe5, 0xca, 0x12, 0xa7, 0x18, 0x80, 0x41, 0x0a, 0xb2, 0xa1, 0x7c, 0xb5, 0xd1, 0xc8, 0xb3, 0x7d,
    0x2f, 0xe1, 0xb0, 0x13, 0xfb, 0x1f, 0xb6, 0xa0, 0xd8, 0x68, 0xde, 0x09, 0xe8, 0x43, 0xb2, 0x99,
];
const NESTED_HANDLER: [u8; 32] = [
    0xb8, 1, 0, 0, 0, // ExceptionContinueSearch
    0xf7, 0x41, 4, 0x66, 0, 0, 0, // reject unwind/exit/target/collided flags
    0x75, 0x11, // skip the state update on those flags
    0x48, 0x8b, 0x42, 0x20, // DispatcherContext from establisher home slot
    0x48, 0x8b, 0x40, 0x18, // parent EstablisherFrame
    0x49, 0x89, 0x41, 0x18, // child EstablisherFrame
    0xb8, 2, 0, 0, 0, // ExceptionNestedException
    0xc3,
];
const COLLIDED_HANDLER: [u8; 88] = [
    0x48, 0x8b, 0x42, 0x20, // parent dispatcher from home slot
    0x4c, 0x8b, 0x10, 0x4d, 0x89, 0x11, // ControlPc
    0x4c, 0x8b, 0x50, 0x08, 0x4d, 0x89, 0x51, 0x08, // ImageBase
    0x4c, 0x8b, 0x50, 0x10, 0x4d, 0x89, 0x51, 0x10, // FunctionEntry
    0x4c, 0x8b, 0x50, 0x18, 0x4d, 0x89, 0x51, 0x18, // EstablisherFrame
    0x4c, 0x8b, 0x50, 0x20, 0x4d, 0x89, 0x51, 0x20, // TargetIp
    0x4c, 0x8b, 0x50, 0x28, 0x4d, 0x89, 0x51, 0x28, // ContextRecord
    0x4c, 0x8b, 0x50, 0x30, 0x4d, 0x89, 0x51, 0x30, // LanguageHandler
    0x4c, 0x8b, 0x50, 0x38, 0x4d, 0x89, 0x51, 0x38, // HandlerData
    0x4c, 0x8b, 0x50, 0x40, 0x4d, 0x89, 0x51, 0x40, // HistoryTable
    0x44, 0x8b, 0x50, 0x48, 0x45, 0x89, 0x51, 0x48, // ScopeIndex
    0xb8, 3, 0, 0, 0, 0xc3, // ExceptionCollidedUnwind
];

fn exact_exports(exports: &[ExportedSymbol]) -> bool {
    exports.len() == EXPORTS.len()
        && exports
            .iter()
            .all(|export| EXPORTS.contains(&export.name.as_str()))
        && EXPORTS
            .iter()
            .all(|name| exports.iter().filter(|export| export.name == *name).count() == 1)
}

fn frame_encoding_is_exact(bytes: &[u8], function_rva: u32, unwind_rva: u32) -> bool {
    let Some(function) = bytes.get(function_rva as usize..function_rva as usize + 4) else {
        return false;
    };
    let Some(unwind) = bytes.get(unwind_rva as usize + 4..unwind_rva as usize + 6) else {
        return false;
    };
    function == CALL_FRAME && unwind == UNWIND_ALLOC_40
}

fn body_is_exact(bytes: &[u8], function_rva: u32, expected: &[u8]) -> bool {
    let Some(body_start) = (function_rva as usize).checked_add(CALL_FRAME.len()) else {
        return false;
    };
    let Some(body_end) = body_start.checked_add(expected.len()) else {
        return false;
    };
    let Some(body) = bytes.get(body_start..body_end) else {
        return false;
    };
    body == expected
}

fn nested_handler_is_exact(bytes: &[u8], rva: u32) -> bool {
    let start = rva as usize;
    start
        .checked_add(NESTED_HANDLER.len())
        .and_then(|end| bytes.get(start..end))
        == Some(NESTED_HANDLER.as_slice())
}

fn collided_handler_is_exact(bytes: &[u8], rva: u32) -> bool {
    let start = rva as usize;
    start
        .checked_add(COLLIDED_HANDLER.len())
        .and_then(|end| bytes.get(start..end))
        == Some(COLLIDED_HANDLER.as_slice())
}

fn section_contains(section: &nt_pe_loader::Section, rva: u32, length: usize) -> bool {
    let start = u64::from(section.virtual_address);
    let end = start + u64::from(section.virtual_size.max(section.size_of_raw_data));
    let rva = u64::from(rva);
    rva >= start
        && rva
            .checked_add(length as u64)
            .is_some_and(|last| last <= end)
}

fn expected_flags(name: &str) -> u8 {
    match name {
        "SehCallFilter" | "SehExecuteHandlerForException" => unw_flag::EHANDLER,
        "SehCallFinally" | "SehExecuteHandlerForUnwind" => unw_flag::UHANDLER,
        _ => unreachable!("the export set was already checked"),
    }
}

fn expected_body(name: &str) -> &'static [u8] {
    match name {
        "SehCallFilter" => &FILTER_BODY,
        "SehCallFinally" => &FINALLY_BODY,
        "SehExecuteHandlerForException" | "SehExecuteHandlerForUnwind" => &EXECUTE_BODY,
        _ => unreachable!("the export set was already checked"),
    }
}

fn valid_unwind_header(header: UnwindInfoHeader, flags: u8) -> bool {
    header.version == 1
        && header.flags == flags
        && !header.is_chained()
        && header.size_of_prolog == 4
        && header.count_of_codes == 1
        && header.frame_register == 0
        && header.frame_offset == 0
}

fn raise_layout_is_exact(bytes: &[u8], begin: u32, end: u32, unwind: u32) -> bool {
    begin.checked_add(RAISE_FUNCTION_LEN) == Some(end)
        && bytes.get(begin as usize..begin as usize + RAISE_PROLOGUE.len())
            == Some(RAISE_PROLOGUE.as_slice())
        && bytes.get(unwind as usize + 4..unwind as usize + 10)
            == Some(RAISE_UNWIND_CODES.as_slice())
        && bytes.get(end as usize - 2..end as usize) == Some(&[0x0f, 0x0b])
}

fn raise_encoding_is_exact(bytes: &[u8], begin: u32, end: u32, unwind: u32) -> bool {
    let Some(code) = bytes.get(begin as usize..end as usize) else {
        return false;
    };
    raise_layout_is_exact(bytes, begin, end, unwind)
        && Sha256::digest(code).as_slice() == RAISE_CODE_SHA256
}

fn unwind_layout_is_exact(bytes: &[u8], begin: u32, end: u32, unwind: u32) -> bool {
    begin.checked_add(UNWIND_FUNCTION_LEN) == Some(end)
        && bytes.get(begin as usize..begin as usize + UNWIND_PROLOGUE.len())
            == Some(UNWIND_PROLOGUE.as_slice())
        && bytes.get(unwind as usize + 4..unwind as usize + 10)
            == Some(UNWIND_UNWIND_CODES.as_slice())
        && bytes.get(end as usize - 2..end as usize) == Some(&[0x0f, 0x0b])
}

fn unwind_encoding_is_exact(bytes: &[u8], begin: u32, end: u32, unwind: u32) -> bool {
    let Some(code) = bytes.get(begin as usize..end as usize) else {
        return false;
    };
    unwind_layout_is_exact(bytes, begin, end, unwind)
        && Sha256::digest(code).as_slice() == UNWIND_CODE_SHA256
}

fn raise_dispatch_slot_is_zero(bytes: &[u8], rva: u32) -> bool {
    rva & 7 == 0 && bytes.get(rva as usize..rva as usize + 8) == Some(&[0; 8])
}

fn resume_layout_is_exact(bytes: &[u8], begin: u32, end: u32, unwind: u32) -> bool {
    begin.checked_add(RESUME_FUNCTION_LEN) == Some(end)
        && bytes.get(begin as usize..begin as usize + RESUME_PROLOGUE.len())
            == Some(RESUME_PROLOGUE.as_slice())
        && bytes.get(unwind as usize + 4..unwind as usize + 6)
            == Some(RESUME_UNWIND_CODES.as_slice())
        && bytes.get(end as usize - RESUME_TRANSFER.len()..end as usize)
            == Some(RESUME_TRANSFER.as_slice())
}

fn resume_encoding_is_exact(bytes: &[u8], begin: u32, end: u32, unwind: u32) -> bool {
    let Some(code) = bytes.get(begin as usize..end as usize) else {
        return false;
    };
    resume_layout_is_exact(bytes, begin, end, unwind)
        && Sha256::digest(code).as_slice() == RESUME_CODE_SHA256
}

fn verify_raise_entry(
    pe: &PeFile<'_>,
    mapped: &nt_pe_loader::MappedImage,
    image: &BorrowedExceptionImage<'_>,
    export: &ExportedSymbol,
) -> Result<(), String> {
    let pc = mapped
        .load_base
        .checked_add(u64::from(export.rva))
        .ok_or("raise entry VA overflow")?;
    let function = match image.lookup_exception_function(pc) {
        Ok(ExceptionFunction::Function {
            image_base,
            function,
        }) if image_base == mapped.load_base && function.begin == export.rva => function,
        other => {
            return Err(format!(
                "raise entry lacks exact runtime function: {other:?}"
            ))
        }
    };
    let header: [u8; 4] = mapped
        .bytes
        .get(function.unwind_info as usize..function.unwind_info as usize + 4)
        .ok_or("raise entry unwind header outside image")?
        .try_into()
        .map_err(|_| "raise entry unwind header malformed")?;
    let header = UnwindInfoHeader::parse(&header);
    let function_len = function
        .end
        .checked_sub(function.begin)
        .ok_or("raise entry reversed")?;
    if header.version != 1
        || header.flags != 0
        || header.is_chained()
        || header.size_of_prolog != RAISE_PROLOGUE.len() as u8
        || header.frame_register != 0
        || header.count_of_codes != 3
        || !raise_encoding_is_exact(
            &mapped.bytes,
            function.begin,
            function.end,
            function.unwind_info,
        )
        || !pe.sections().iter().any(|section| {
            section.name_str() == ".text"
                && section_contains(section, export.rva, function_len as usize)
                && section.is_readable()
                && section.is_executable()
                && !section.is_writable()
        })
        || !pe.sections().iter().any(|section| {
            section_contains(section, function.unwind_info, 8)
                && section.is_readable()
                && !section.is_writable()
                && !section.is_executable()
        })
    {
        return Err("raise entry code or unwind metadata invalid".into());
    }
    println!(
        "{} RVA=0x{:x} unwind=0x{:x} flags={}",
        export.name, export.rva, function.unwind_info, header.flags
    );
    Ok(())
}

fn verify_access_violation_entry(
    pe: &PeFile<'_>,
    mapped: &nt_pe_loader::MappedImage,
    image: &BorrowedExceptionImage<'_>,
    export: &ExportedSymbol,
    raise_rva: u32,
) -> Result<(), String> {
    let pc = mapped
        .load_base
        .checked_add(u64::from(export.rva))
        .ok_or("access-violation entry VA overflow")?;
    let function = match image.lookup_exception_function(pc) {
        Ok(ExceptionFunction::Function {
            image_base,
            function,
        }) if image_base == mapped.load_base && function.begin == export.rva => function,
        other => {
            return Err(format!(
                "access-violation entry lacks exact runtime function: {other:?}"
            ))
        }
    };
    let header: [u8; 4] = mapped
        .bytes
        .get(function.unwind_info as usize..function.unwind_info as usize + 4)
        .ok_or("access-violation unwind header outside image")?
        .try_into()
        .map_err(|_| "access-violation unwind header malformed")?;
    let code = mapped
        .bytes
        .get(function.begin as usize..function.end as usize)
        .ok_or("access-violation body outside image")?;
    let branch_delta = code
        .get(6..10)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(i32::from_le_bytes)
        .ok_or("access-violation branch is missing")?;
    let target = i64::from(function.end) + i64::from(branch_delta);
    if function.end - function.begin != ACCESS_VIOLATION_FUNCTION_LEN
        || header != [1, 0, 0, 0]
        || code.get(..6) != Some(&[0xb9, 5, 0, 0, 0xc0, 0xe9][..])
        || target != i64::from(raise_rva)
        || !pe.sections().iter().any(|section| {
            section.name_str() == ".text"
                && section_contains(section, export.rva, code.len())
                && section.is_readable()
                && section.is_executable()
                && !section.is_writable()
        })
        || !pe.sections().iter().any(|section| {
            section_contains(section, function.unwind_info, 4)
                && section.is_readable()
                && !section.is_writable()
                && !section.is_executable()
        })
    {
        return Err("access-violation entry code or unwind metadata invalid".into());
    }
    println!(
        "{} RVA=0x{:x} unwind=0x{:x}",
        export.name, export.rva, function.unwind_info
    );
    Ok(())
}

fn verify_raise_exception_entry(
    pe: &PeFile<'_>,
    mapped: &nt_pe_loader::MappedImage,
    image: &BorrowedExceptionImage<'_>,
    export: &ExportedSymbol,
    raise_rva: u32,
) -> Result<(), String> {
    let pc = mapped
        .load_base
        .checked_add(u64::from(export.rva))
        .ok_or("raise-exception entry VA overflow")?;
    let function = match image.lookup_exception_function(pc) {
        Ok(ExceptionFunction::Function {
            image_base,
            function,
        }) if image_base == mapped.load_base && function.begin == export.rva => function,
        other => {
            return Err(format!(
                "raise-exception entry lacks exact runtime function: {other:?}"
            ))
        }
    };
    let header: [u8; 4] = mapped
        .bytes
        .get(function.unwind_info as usize..function.unwind_info as usize + 4)
        .ok_or("raise-exception unwind header outside image")?
        .try_into()
        .map_err(|_| "raise-exception unwind header malformed")?;
    let code = mapped
        .bytes
        .get(function.begin as usize..function.end as usize)
        .ok_or("raise-exception body outside image")?;
    let branch_delta = code
        .get(6..10)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .map(i32::from_le_bytes)
        .ok_or("raise-exception branch is missing")?;
    let target = i64::from(function.end) + i64::from(branch_delta);
    if function.end - function.begin != RAISE_EXCEPTION_FUNCTION_LEN
        || header != [1, 0, 0, 0]
        || code.get(..6) != Some(&[0x48, 0x89, 0xca, 0x8b, 0x09, 0xe9][..])
        || target != i64::from(raise_rva) + i64::from(RAISE_CAPTURED_OFFSET)
        || !pe.sections().iter().any(|section| {
            section.name_str() == ".text"
                && section_contains(section, export.rva, code.len())
                && section.is_readable()
                && section.is_executable()
                && !section.is_writable()
        })
        || !pe.sections().iter().any(|section| {
            section_contains(section, function.unwind_info, 4)
                && section.is_readable()
                && !section.is_writable()
                && !section.is_executable()
        })
    {
        return Err("raise-exception entry code or unwind metadata invalid".into());
    }
    println!(
        "{} RVA=0x{:x} unwind=0x{:x}",
        export.name, export.rva, function.unwind_info
    );
    Ok(())
}

fn verify_unwind_entry(
    pe: &PeFile<'_>,
    mapped: &nt_pe_loader::MappedImage,
    image: &BorrowedExceptionImage<'_>,
    export: &ExportedSymbol,
) -> Result<(), String> {
    let pc = mapped
        .load_base
        .checked_add(u64::from(export.rva))
        .ok_or("unwind entry VA overflow")?;
    let function = match image.lookup_exception_function(pc) {
        Ok(ExceptionFunction::Function {
            image_base,
            function,
        }) if image_base == mapped.load_base && function.begin == export.rva => function,
        other => {
            return Err(format!(
                "unwind entry lacks exact runtime function: {other:?}"
            ))
        }
    };
    let header: [u8; 4] = mapped
        .bytes
        .get(function.unwind_info as usize..function.unwind_info as usize + 4)
        .ok_or("unwind entry header outside image")?
        .try_into()
        .map_err(|_| "unwind entry header malformed")?;
    let header = UnwindInfoHeader::parse(&header);
    let function_len = function
        .end
        .checked_sub(function.begin)
        .ok_or("unwind entry reversed")?;
    if header.version != 1
        || header.flags != 0
        || header.is_chained()
        || header.size_of_prolog != UNWIND_PROLOGUE.len() as u8
        || header.frame_register != 0
        || header.count_of_codes != 3
        || !unwind_encoding_is_exact(
            &mapped.bytes,
            function.begin,
            function.end,
            function.unwind_info,
        )
        || !pe.sections().iter().any(|section| {
            section.name_str() == ".text"
                && section_contains(section, export.rva, function_len as usize)
                && section.is_readable()
                && section.is_executable()
                && !section.is_writable()
        })
        || !pe.sections().iter().any(|section| {
            section_contains(section, function.unwind_info, 10)
                && section.is_readable()
                && !section.is_writable()
                && !section.is_executable()
        })
    {
        return Err("unwind entry code or unwind metadata invalid".into());
    }
    println!(
        "{} RVA=0x{:x} unwind=0x{:x} flags={}",
        export.name, export.rva, function.unwind_info, header.flags
    );
    Ok(())
}

fn verify_legacy_unwind_entry(
    pe: &PeFile<'_>,
    mapped: &nt_pe_loader::MappedImage,
    image: &BorrowedExceptionImage<'_>,
    export: &ExportedSymbol,
    unwind_ex_rva: u32,
) -> Result<(), String> {
    let pc = mapped
        .load_base
        .checked_add(u64::from(export.rva))
        .ok_or("legacy unwind entry VA overflow")?;
    let function = match image.lookup_exception_function(pc) {
        Ok(ExceptionFunction::Function {
            image_base,
            function,
        }) if image_base == mapped.load_base && function.begin == export.rva => function,
        other => {
            return Err(format!(
                "legacy unwind lacks exact runtime function: {other:?}"
            ))
        }
    };
    let code = mapped
        .bytes
        .get(function.begin as usize..function.end as usize)
        .ok_or("legacy unwind code outside image")?;
    let header: [u8; 4] = mapped
        .bytes
        .get(function.unwind_info as usize..function.unwind_info as usize + 4)
        .ok_or("legacy unwind metadata outside image")?
        .try_into()
        .map_err(|_| "legacy unwind metadata malformed")?;
    let header = UnwindInfoHeader::parse(&header);
    let displacement = code
        .get(27..31)
        .and_then(|bytes| bytes.try_into().ok())
        .map(i32::from_le_bytes)
        .ok_or("legacy unwind call displacement missing")?;
    let call_end = export
        .rva
        .checked_add(31)
        .ok_or("legacy unwind call overflow")?;
    if header.version != 1
        || header.flags != 0
        || header.is_chained()
        || header.size_of_prolog != 7
        || header.frame_register != 0
        || header.count_of_codes != 2
        || mapped
            .bytes
            .get(function.unwind_info as usize + 4..function.unwind_info as usize + 8)
            != Some(LEGACY_UNWIND_CODES.as_slice())
        || code.len() != 33
        || code.get(..26) != Some(LEGACY_UNWIND_PREFIX.as_slice())
        || code[26] != 0xe8
        || code.get(31..) != Some(&[0x0f, 0x0b][..])
        || call_end.checked_add_signed(displacement) != Some(unwind_ex_rva)
        || !pe.sections().iter().any(|section| {
            section.name_str() == ".text"
                && section_contains(section, export.rva, code.len())
                && section.is_readable()
                && section.is_executable()
                && !section.is_writable()
        })
        || !pe.sections().iter().any(|section| {
            section_contains(section, function.unwind_info, 8)
                && section.is_readable()
                && !section.is_writable()
                && !section.is_executable()
        })
    {
        return Err("legacy unwind wrapper or metadata invalid".into());
    }
    println!(
        "{} RVA=0x{:x} unwind=0x{:x}",
        export.name, export.rva, function.unwind_info
    );
    Ok(())
}

fn verify_dispatch_slot(
    pe: &PeFile<'_>,
    mapped: &nt_pe_loader::MappedImage,
    export: &ExportedSymbol,
) -> Result<(), String> {
    if !raise_dispatch_slot_is_zero(&mapped.bytes, export.rva)
        || !pe.sections().iter().any(|section| {
            section.name_str() == ".rdata"
                && section_contains(section, export.rva, 8)
                && section.is_readable()
                && !section.is_writable()
                && !section.is_executable()
        })
    {
        return Err(format!("{} is not zeroed RO_NX data", export.name));
    }
    Ok(())
}

/// A leaf-like entry whose code was reviewed: its exact bytes, prologue and unwind record.
fn verify_reviewed_entry(
    pe: &PeFile<'_>,
    mapped: &nt_pe_loader::MappedImage,
    image: &BorrowedExceptionImage<'_>,
    export: &ExportedSymbol,
    reviewed: &ReviewedEntry,
) -> Result<(), String> {
    let pc = mapped
        .load_base
        .checked_add(u64::from(export.rva))
        .ok_or("reviewed entry VA overflow")?;
    let function = match image.lookup_exception_function(pc) {
        Ok(ExceptionFunction::Function {
            image_base,
            function,
        }) if image_base == mapped.load_base && function.begin == export.rva => function,
        other => {
            return Err(format!(
                "{} lacks exact runtime function: {other:?}",
                export.name
            ))
        }
    };
    let header_bytes: [u8; 4] = mapped
        .bytes
        .get(function.unwind_info as usize..function.unwind_info as usize + 4)
        .ok_or("reviewed entry: unwind header outside image")?
        .try_into()
        .map_err(|_| "reviewed entry: unwind header malformed")?;
    let header = UnwindInfoHeader::parse(&header_bytes);
    let function_len = function
        .end
        .checked_sub(function.begin)
        .ok_or("reviewed entry: runtime function reversed")? as usize;
    let code = mapped
        .bytes
        .get(function.begin as usize..function.end as usize)
        .ok_or("reviewed entry: body outside image")?;
    let digest = Sha256::digest(code);
    if header.version != 1
        || header.flags != 0
        || header.is_chained()
        || header.size_of_prolog != reviewed.prologue.len() as u8
        || usize::from(header.count_of_codes) * 2 != reviewed.unwind_codes.len()
        || header.frame_register != 0
        || header.frame_offset != 0
        || function_len != reviewed.length
        || digest.as_slice() != reviewed.sha256
        || mapped
            .bytes
            .get(export.rva as usize..export.rva as usize + reviewed.prologue.len())
            != Some(reviewed.prologue)
        || mapped.bytes.get(
            function.unwind_info as usize + 4
                ..function.unwind_info as usize + 4 + reviewed.unwind_codes.len(),
        ) != Some(reviewed.unwind_codes)
        || mapped
            .bytes
            .get(function.end as usize - 2..function.end as usize)
            != Some(&[0x0f, 0x0b][..])
        || !pe.sections().iter().any(|section| {
            section.name_str() == ".text"
                && section_contains(section, export.rva, function_len)
                && section.is_readable()
                && section.is_executable()
                && !section.is_writable()
        })
        || !pe.sections().iter().any(|section| {
            section_contains(section, function.unwind_info, 4)
                && section.is_readable()
                && !section.is_writable()
                && !section.is_executable()
        })
    {
        return Err(format!(
            "{} code or unwind metadata invalid: len={} sha256={digest:x}",
            export.name,
            code.len()
        ));
    }
    Ok(())
}

fn verify_probe_for_read_entry(
    pe: &PeFile<'_>,
    mapped: &nt_pe_loader::MappedImage,
    image: &BorrowedExceptionImage<'_>,
    export: &ExportedSymbol,
) -> Result<(), String> {
    let pc = mapped
        .load_base
        .checked_add(u64::from(export.rva))
        .ok_or("probe-for-read entry VA overflow")?;
    let function = match image.lookup_exception_function(pc) {
        Ok(ExceptionFunction::Function {
            image_base,
            function,
        }) if image_base == mapped.load_base && function.begin == export.rva => function,
        other => {
            return Err(format!(
                "SehProbeForRead lacks exact runtime function: {other:?}"
            ))
        }
    };
    let header_bytes: [u8; 4] = mapped
        .bytes
        .get(function.unwind_info as usize..function.unwind_info as usize + 4)
        .ok_or("SehProbeForRead unwind header outside image")?
        .try_into()
        .map_err(|_| "SehProbeForRead unwind header malformed")?;
    let header = UnwindInfoHeader::parse(&header_bytes);
    let function_len = function
        .end
        .checked_sub(function.begin)
        .ok_or("SehProbeForRead runtime function reversed")? as usize;
    let code = mapped
        .bytes
        .get(function.begin as usize..function.end as usize)
        .ok_or("SehProbeForRead body outside image")?;
    let digest = Sha256::digest(code);
    let helper_pc = mapped
        .load_base
        .checked_add(u64::from(function.end))
        .ok_or("probe validation helper VA overflow")?;
    let helper = match image.lookup_exception_function(helper_pc) {
        Ok(ExceptionFunction::Function {
            image_base,
            function: helper,
        }) if image_base == mapped.load_base && helper.begin == function.end => helper,
        other => {
            return Err(format!(
                "SehValidateUserProbe lacks exact runtime function: {other:?}"
            ))
        }
    };
    let helper_code = mapped
        .bytes
        .get(helper.begin as usize..helper.end as usize)
        .ok_or("SehValidateUserProbe body outside image")?;
    let helper_digest = Sha256::digest(helper_code);
    let helper_header_bytes: [u8; 4] = mapped
        .bytes
        .get(helper.unwind_info as usize..helper.unwind_info as usize + 4)
        .ok_or("SehValidateUserProbe unwind header outside image")?
        .try_into()
        .map_err(|_| "SehValidateUserProbe unwind header malformed")?;
    let helper_header = UnwindInfoHeader::parse(&helper_header_bytes);
    if code.get(4) != Some(&0xe8)
        || i32::from_le_bytes(
            code.get(5..9)
                .ok_or("SehProbeForRead helper call missing")?
                .try_into()
                .map_err(|_| "SehProbeForRead helper displacement malformed")?,
        ) != (helper.begin as i64 - (function.begin as i64 + 9)) as i32
        || helper_header.version != 1
        || helper_header.flags != 0
        || helper_header.is_chained()
        || helper_header.size_of_prolog != 0
        || helper_header.count_of_codes != 0
        || helper_header.frame_register != 0
        || helper_header.frame_offset != 0
        || helper_code.len() != PROBE_VALIDATE_FUNCTION_LEN
        || helper_digest.as_slice() != PROBE_VALIDATE_CODE_SHA256
        || !pe.sections().iter().any(|section| {
            section.name_str() == ".text"
                && section_contains(section, helper.begin, helper_code.len())
                && section.is_readable()
                && section.is_executable()
                && !section.is_writable()
        })
        || !pe.sections().iter().any(|section| {
            section_contains(section, helper.unwind_info, 4)
                && section.is_readable()
                && !section.is_writable()
                && !section.is_executable()
        })
    {
        return Err(format!(
            "SehValidateUserProbe code or unwind metadata invalid: len={} sha256={helper_digest:x}",
            helper_code.len()
        ));
    }
    if header.version != 1
        || header.flags != 0
        || header.is_chained()
        || header.size_of_prolog != PROBE_FOR_READ_PROLOGUE.len() as u8
        || header.count_of_codes != 1
        || header.frame_register != 0
        || header.frame_offset != 0
        || function_len != PROBE_FOR_READ_FUNCTION_LEN
        || digest.as_slice() != PROBE_FOR_READ_CODE_SHA256
        || mapped
            .bytes
            .get(export.rva as usize..export.rva as usize + 4)
            != Some(PROBE_FOR_READ_PROLOGUE.as_slice())
        || mapped
            .bytes
            .get(function.unwind_info as usize + 4..function.unwind_info as usize + 6)
            != Some(PROBE_FOR_READ_UNWIND_CODES.as_slice())
        || mapped
            .bytes
            .get(function.end as usize - 1..function.end as usize)
            != Some(&[0xc3][..])
        || !pe.sections().iter().any(|section| {
            section.name_str() == ".text"
                && section_contains(section, export.rva, function_len)
                && section.is_readable()
                && section.is_executable()
                && !section.is_writable()
        })
    {
        return Err(format!(
            "SehProbeForRead code or unwind metadata invalid: len={} sha256={digest:x}",
            code.len()
        ));
    }
    Ok(())
}

fn verify_fault_entry(
    pe: &PeFile<'_>,
    mapped: &nt_pe_loader::MappedImage,
    image: &BorrowedExceptionImage<'_>,
    export: &ExportedSymbol,
) -> Result<(), String> {
    let pc = mapped
        .load_base
        .checked_add(u64::from(export.rva))
        .ok_or("fault entry VA overflow")?;
    let function = match image.lookup_exception_function(pc) {
        Ok(ExceptionFunction::Function {
            image_base,
            function,
        }) if image_base == mapped.load_base && function.begin == export.rva => function,
        other => {
            return Err(format!(
                "fault entry lacks exact runtime function: {other:?}"
            ))
        }
    };
    let header: [u8; 4] = mapped
        .bytes
        .get(function.unwind_info as usize..function.unwind_info as usize + 4)
        .ok_or("fault entry unwind header outside image")?
        .try_into()
        .map_err(|_| "fault entry unwind header malformed")?;
    let header = UnwindInfoHeader::parse(&header);
    let code = mapped
        .bytes
        .get(function.begin as usize..function.end as usize)
        .ok_or("fault entry body outside image")?;
    let digest = Sha256::digest(code);
    if !valid_unwind_header(header, 0)
        || !frame_encoding_is_exact(&mapped.bytes, export.rva, function.unwind_info)
        || function.end - function.begin != FAULT_ENTRY_FUNCTION_LEN
        || code.get(code.len().saturating_sub(2)..) != Some(&[0x0f, 0x0b][..])
        || digest.as_slice() != FAULT_ENTRY_CODE_SHA256
        || !pe.sections().iter().any(|section| {
            section.name_str() == ".text"
                && section_contains(section, export.rva, code.len())
                && section.is_readable()
                && section.is_executable()
                && !section.is_writable()
        })
        || !pe.sections().iter().any(|section| {
            section_contains(section, function.unwind_info, 6)
                && section.is_readable()
                && !section.is_writable()
                && !section.is_executable()
        })
    {
        return Err(format!(
            "fault entry code or unwind metadata invalid: len={} sha256={digest:x}",
            code.len()
        ));
    }
    println!(
        "{} RVA=0x{:x} unwind=0x{:x} flags={}",
        export.name, export.rva, function.unwind_info, header.flags
    );
    Ok(())
}

fn verify_resume_entry(
    pe: &PeFile<'_>,
    mapped: &nt_pe_loader::MappedImage,
    image: &BorrowedExceptionImage<'_>,
    export: &ExportedSymbol,
) -> Result<(), String> {
    let pc = mapped
        .load_base
        .checked_add(u64::from(export.rva))
        .ok_or("resume entry VA overflow")?;
    let function = match image.lookup_exception_function(pc) {
        Ok(ExceptionFunction::Function {
            image_base,
            function,
        }) if image_base == mapped.load_base && function.begin == export.rva => function,
        other => {
            return Err(format!(
                "resume entry lacks exact runtime function: {other:?}"
            ))
        }
    };
    let header: [u8; 4] = mapped
        .bytes
        .get(function.unwind_info as usize..function.unwind_info as usize + 4)
        .ok_or("resume entry unwind header outside image")?
        .try_into()
        .map_err(|_| "resume entry unwind header malformed")?;
    let header = UnwindInfoHeader::parse(&header);
    let function_len = function
        .end
        .checked_sub(function.begin)
        .ok_or("resume entry reversed")?;
    if header.version != 1
        || header.flags != 0
        || header.is_chained()
        || header.size_of_prolog != RESUME_PROLOGUE.len() as u8
        || header.count_of_codes != 1
        || header.frame_register != 0
        || !resume_encoding_is_exact(
            &mapped.bytes,
            function.begin,
            function.end,
            function.unwind_info,
        )
        || !pe.sections().iter().any(|section| {
            section.name_str() == ".text"
                && section_contains(section, export.rva, function_len as usize)
                && section.is_readable()
                && section.is_executable()
                && !section.is_writable()
        })
        || !pe.sections().iter().any(|section| {
            section_contains(section, function.unwind_info, 8)
                && section.is_readable()
                && !section.is_writable()
                && !section.is_executable()
        })
    {
        return Err("resume entry code or unwind metadata invalid".into());
    }
    println!(
        "{} RVA=0x{:x} unwind=0x{:x} flags={}",
        export.name, export.rva, function.unwind_info, header.flags
    );
    Ok(())
}

fn verify_foreign_call2(
    pe: &PeFile<'_>,
    mapped: &nt_pe_loader::MappedImage,
    image: &BorrowedExceptionImage<'_>,
    export: &ExportedSymbol,
) -> Result<(), String> {
    let pc = mapped
        .load_base
        .checked_add(u64::from(export.rva))
        .ok_or("foreign callback VA overflow")?;
    let function = match image.lookup_exception_function(pc) {
        Ok(ExceptionFunction::Function {
            image_base,
            function,
        }) if image_base == mapped.load_base && function.begin == export.rva => function,
        other => {
            return Err(format!(
                "foreign callback lacks exact runtime function: {other:?}"
            ))
        }
    };
    let header: [u8; 4] = mapped
        .bytes
        .get(function.unwind_info as usize..function.unwind_info as usize + 4)
        .ok_or("foreign callback unwind header outside image")?
        .try_into()
        .map_err(|_| "foreign callback unwind header malformed")?;
    let header = UnwindInfoHeader::parse(&header);
    let function_len = function
        .end
        .checked_sub(function.begin)
        .ok_or("foreign callback reversed runtime function")? as usize;
    if !valid_unwind_header(header, 0)
        || !frame_encoding_is_exact(&mapped.bytes, export.rva, function.unwind_info)
        || function_len != CALL_FRAME.len() + FOREIGN_CALL2_BODY.len()
        || !body_is_exact(&mapped.bytes, export.rva, &FOREIGN_CALL2_BODY)
        || !pe.sections().iter().any(|section| {
            section.name_str() == ".text"
                && section_contains(section, export.rva, function_len)
                && section.is_readable()
                && section.is_executable()
                && !section.is_writable()
        })
        || !pe.sections().iter().any(|section| {
            section_contains(section, function.unwind_info, 6)
                && section.is_readable()
                && !section.is_writable()
                && !section.is_executable()
        })
    {
        return Err("foreign callback code or unwind metadata invalid".into());
    }
    println!(
        "{} RVA=0x{:x} unwind=0x{:x} flags={}",
        export.name, export.rva, function.unwind_info, header.flags
    );
    Ok(())
}

fn verify_foreign_call16(
    pe: &PeFile<'_>,
    mapped: &nt_pe_loader::MappedImage,
    image: &BorrowedExceptionImage<'_>,
    export: &ExportedSymbol,
) -> Result<(), String> {
    let pc = mapped
        .load_base
        .checked_add(u64::from(export.rva))
        .ok_or("foreign callback16 VA overflow")?;
    let function = match image.lookup_exception_function(pc) {
        Ok(ExceptionFunction::Function {
            image_base,
            function,
        }) if image_base == mapped.load_base && function.begin == export.rva => function,
        other => {
            return Err(format!(
                "foreign callback16 lacks exact runtime function: {other:?}"
            ))
        }
    };
    let header: [u8; 4] = mapped
        .bytes
        .get(function.unwind_info as usize..function.unwind_info as usize + 4)
        .ok_or("foreign callback16 unwind header outside image")?
        .try_into()
        .map_err(|_| "foreign callback16 unwind header malformed")?;
    let header = UnwindInfoHeader::parse(&header);
    let code = mapped
        .bytes
        .get(function.begin as usize..function.end as usize)
        .ok_or("foreign callback16 body outside image")?;
    let digest = Sha256::digest(code);
    if header.version != 1
        || header.flags != 0
        || header.is_chained()
        || header.size_of_prolog != FOREIGN_CALL16_PROLOGUE.len() as u8
        || header.count_of_codes != 2
        || header.frame_register != 0
        || header.frame_offset != 0
        || function.end - function.begin != FOREIGN_CALL16_FUNCTION_LEN
        || code.get(..FOREIGN_CALL16_PROLOGUE.len()) != Some(FOREIGN_CALL16_PROLOGUE.as_slice())
        || mapped
            .bytes
            .get(function.unwind_info as usize + 4..function.unwind_info as usize + 8)
            != Some(FOREIGN_CALL16_UNWIND_CODES.as_slice())
        || digest.as_slice() != FOREIGN_CALL16_CODE_SHA256
        || !pe.sections().iter().any(|section| {
            section.name_str() == ".text"
                && section_contains(section, export.rva, code.len())
                && section.is_readable()
                && section.is_executable()
                && !section.is_writable()
        })
        || !pe.sections().iter().any(|section| {
            section_contains(section, function.unwind_info, 8)
                && section.is_readable()
                && !section.is_writable()
                && !section.is_executable()
        })
    {
        return Err(format!(
            "foreign callback16 code or unwind metadata invalid: len={} sha256={digest:x}",
            code.len()
        ));
    }
    println!(
        "{} RVA=0x{:x} unwind=0x{:x} flags={}",
        export.name, export.rva, function.unwind_info, header.flags
    );
    Ok(())
}

fn verify(path: &str) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|error| format!("read {path}: {error}"))?;
    let pe = PeFile::parse(&bytes).map_err(|error| format!("PE parse: {error:?}"))?;
    immutable_support_image::validate(&pe)
        .map_err(|error| format!("support-image admission: {error:?}"))?;
    for name in [".text", ".pdata"] {
        if !pe
            .sections()
            .iter()
            .any(|section| section.name_str() == name)
        {
            return Err(format!("missing {name} section"));
        }
    }
    let exports = pe
        .exports()
        .map_err(|error| format!("exports: {error:?}"))?;
    if !exports
        .iter()
        .any(|export| export.name == "SehProbeForWrite")
    {
        return Err("missing SehProbeForWrite export in source-built PE".into());
    }
    if !exports
        .iter()
        .any(|export| export.name == "SehProbeForRead")
    {
        return Err("missing SehProbeForRead export in source-built PE".into());
    }
    if !exports
        .iter()
        .any(|export| export.name == "SehProbePaintMarker")
    {
        return Err("missing SehProbePaintMarker slot in source-built PE".into());
    }
    if !exact_exports(&exports) {
        return Err(format!("unexpected exports: {exports:?}"));
    }
    let raise_rva = exports
        .iter()
        .find(|export| export.name == "SehRaiseStatus")
        .ok_or("missing raise export")?
        .rva;
    let unwind_ex_rva = exports
        .iter()
        .find(|export| export.name == "SehUnwindEx")
        .ok_or("missing six-argument unwind export")?
        .rva;
    let mapped = pe
        .map(pe.image_base())
        .map_err(|error| format!("map: {error:?}"))?;
    let image = BorrowedExceptionImage::from_mapped_image(mapped.load_base, &mapped.bytes)
        .map_err(|error| format!("exception admission: {error:?}"))?;
    let mut nested_handler = None;
    let mut collided_handler = None;
    for export in exports {
        if export.name == "SehRaiseDispatch"
            || export.name == "SehUnwindDispatch"
            || export.name == "SehFaultDispatch"
            || export.name == "SehProbePaintMarker"
            || export.name == "SehLockPagesStep"
        {
            verify_dispatch_slot(&pe, &mapped, &export)?;
            continue;
        }
        if export.name == "SehRaiseStatus" {
            verify_raise_entry(&pe, &mapped, &image, &export)?;
            continue;
        }
        if export.name == "SehProbeForWrite" {
            verify_reviewed_entry(&pe, &mapped, &image, &export, &PROBE_FOR_WRITE)?;
            continue;
        }
        if export.name == "SehProbeAndLockPages" {
            verify_reviewed_entry(&pe, &mapped, &image, &export, &PROBE_AND_LOCK_PAGES)?;
            continue;
        }
        if export.name == "SehProbeForRead" {
            verify_probe_for_read_entry(&pe, &mapped, &image, &export)?;
            continue;
        }
        if export.name == "SehRaiseAccessViolation" {
            verify_access_violation_entry(&pe, &mapped, &image, &export, raise_rva)?;
            continue;
        }
        if export.name == "SehRaiseException" {
            verify_raise_exception_entry(&pe, &mapped, &image, &export, raise_rva)?;
            continue;
        }
        if export.name == "SehUnwindEx" {
            verify_unwind_entry(&pe, &mapped, &image, &export)?;
            continue;
        }
        if export.name == "SehUnwind" {
            verify_legacy_unwind_entry(&pe, &mapped, &image, &export, unwind_ex_rva)?;
            continue;
        }
        if export.name == "SehResumeContext" {
            verify_resume_entry(&pe, &mapped, &image, &export)?;
            continue;
        }
        if export.name == "SehFaultEntry" {
            verify_fault_entry(&pe, &mapped, &image, &export)?;
            continue;
        }
        if export.name == "SehForeignCall2" {
            verify_foreign_call2(&pe, &mapped, &image, &export)?;
            continue;
        }
        if export.name == "SehForeignCall16" {
            verify_foreign_call16(&pe, &mapped, &image, &export)?;
            continue;
        }
        let expected_flags = expected_flags(&export.name);
        let pc = mapped
            .load_base
            .checked_add(u64::from(export.rva))
            .ok_or_else(|| format!("{} VA overflow", export.name))?;
        let function = match image.lookup_exception_function(pc) {
            Ok(ExceptionFunction::Function {
                image_base,
                function,
            }) if image_base == mapped.load_base && function.begin == export.rva => function,
            other => {
                return Err(format!(
                    "{} lacks exact runtime function: {other:?}",
                    export.name
                ))
            }
        };
        let header_bytes: [u8; 4] = mapped
            .bytes
            .get(function.unwind_info as usize..function.unwind_info as usize + 4)
            .ok_or_else(|| format!("{} unwind header outside image", export.name))?
            .try_into()
            .map_err(|_| format!("{} invalid unwind header", export.name))?;
        let header = UnwindInfoHeader::parse(&header_bytes);
        let function_len = function
            .end
            .checked_sub(function.begin)
            .ok_or_else(|| format!("{} has reversed runtime function", export.name))?
            as usize;
        if !pe.sections().iter().any(|section| {
            section_contains(section, function.unwind_info, 12)
                && section.is_readable()
                && !section.is_writable()
                && !section.is_executable()
        }) {
            return Err(format!(
                "{} unwind metadata is not read-only NX",
                export.name
            ));
        }
        if !valid_unwind_header(header, expected_flags) {
            return Err(format!(
                "{} has unsupported linkage unwind header: {header:?}",
                export.name
            ));
        }
        if !frame_encoding_is_exact(&mapped.bytes, export.rva, function.unwind_info) {
            return Err(format!("{} prologue and unwind code disagree", export.name));
        }
        if !pe.sections().iter().any(|section| {
            section.name_str() == ".text"
                && section_contains(section, export.rva, function_len)
                && section.is_readable()
                && section.is_executable()
                && !section.is_writable()
        }) {
            return Err(format!("{} does not have an RX .text body", export.name));
        }
        let expected_body = expected_body(&export.name);
        if function_len != CALL_FRAME.len() + expected_body.len()
            || !body_is_exact(&mapped.bytes, export.rva, expected_body)
        {
            return Err(format!("{} has unexpected linkage code", export.name));
        }
        {
            let tail = (function.unwind_info as usize)
                .checked_add(header.tail_offset())
                .ok_or_else(|| format!("{} handler tail overflow", export.name))?;
            let handler_bytes = tail
                .checked_add(4)
                .and_then(|end| mapped.bytes.get(tail..end))
                .ok_or_else(|| format!("{} missing private handler RVA", export.name))?;
            let handler_rva = u32::from_le_bytes(
                handler_bytes
                    .try_into()
                    .map_err(|_| format!("{} has invalid private handler RVA", export.name))?,
            );
            let correct_code = if expected_flags == unw_flag::EHANDLER {
                nested_handler_is_exact(&mapped.bytes, handler_rva)
            } else {
                collided_handler_is_exact(&mapped.bytes, handler_rva)
            };
            let handler_len = if expected_flags == unw_flag::EHANDLER {
                NESTED_HANDLER.len()
            } else {
                COLLIDED_HANDLER.len()
            };
            if handler_rva == 0
                || !correct_code
                || !pe.sections().iter().any(|section| {
                    section.name_str() == ".text"
                        && section_contains(section, handler_rva, handler_len)
                        && section.is_readable()
                        && section.is_executable()
                        && !section.is_writable()
                })
                || (function.begin..function.end).contains(&handler_rva)
            {
                return Err(format!("{} has invalid private handler", export.name));
            }
            let shared_handler = if expected_flags == unw_flag::EHANDLER {
                &mut nested_handler
            } else {
                &mut collided_handler
            };
            if let Some(prior) = *shared_handler {
                if prior != handler_rva {
                    return Err(format!(
                        "{} does not share its private handler",
                        export.name
                    ));
                }
            } else {
                *shared_handler = Some(handler_rva);
            }
        }
        println!(
            "{} RVA=0x{:x} unwind=0x{:x} flags={}",
            export.name, export.rva, function.unwind_info, header.flags
        );
    }
    if nested_handler == collided_handler {
        return Err("nested and collided handler RVAs must differ".into());
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(path) = args.next() else {
        eprintln!("usage: seh-linkage-verify <nt-seh-linkage.dll>");
        return ExitCode::FAILURE;
    };
    if args.next().is_some() {
        eprintln!("expected exactly one image path");
        return ExitCode::FAILURE;
    }
    match verify(&path) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("SEH linkage verification failed: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn export(name: &str) -> ExportedSymbol {
        ExportedSymbol {
            name: name.into(),
            rva: 0x1000,
            ordinal: 1,
        }
    }

    #[test]
    fn export_set_rejects_duplicates_and_extra_names() {
        let all: Vec<_> = EXPORTS.iter().map(|name| export(name)).collect();
        assert!(exact_exports(&all));
        for index in 0..EXPORTS.len() {
            let mut missing = all.clone();
            missing.remove(index);
            assert!(!exact_exports(&missing));
        }
        let mut duplicate = all.clone();
        duplicate[3] = duplicate[2].clone();
        assert!(!exact_exports(&duplicate));
        let mut extra = all;
        extra[3] = export("Unexpected");
        assert!(!exact_exports(&extra));
    }

    #[test]
    fn frame_encoding_rejects_prologue_and_unwind_mutations() {
        let mut bytes = [0u8; 64];
        bytes[8..12].copy_from_slice(&[0x48, 0x83, 0xec, 0x28]);
        bytes[36..38].copy_from_slice(&[4, 0x42]);
        assert!(frame_encoding_is_exact(&bytes, 8, 32));
        for offset in [8, 9, 10, 11, 36, 37] {
            bytes[offset] ^= 1;
            assert!(!frame_encoding_is_exact(&bytes, 8, 32));
            bytes[offset] ^= 1;
        }
        assert!(!frame_encoding_is_exact(&bytes, 61, 32));
        assert!(!frame_encoding_is_exact(&bytes, 8, 63));
    }

    #[test]
    fn wrapper_bodies_reject_home_slot_call_and_return_site_mutations() {
        for body in [
            &FILTER_BODY[..],
            &FINALLY_BODY[..],
            &EXECUTE_BODY[..],
            &FOREIGN_CALL2_BODY[..],
        ] {
            let mut bytes = [0u8; 64];
            bytes[8..12].copy_from_slice(&CALL_FRAME);
            bytes[12..12 + body.len()].copy_from_slice(body);
            assert!(body_is_exact(&bytes, 8, body));
            for offset in 12..12 + body.len() {
                bytes[offset] ^= 1;
                assert!(!body_is_exact(&bytes, 8, body), "offset {offset}");
                bytes[offset] ^= 1;
            }
            assert!(!body_is_exact(&bytes, 63, body));
        }
    }

    #[test]
    fn foreign_callback_is_an_unhandled_call_frame() {
        let header = UnwindInfoHeader::parse(&[1, 4, 1, 0]);
        assert!(valid_unwind_header(header, 0));
        assert!(!valid_unwind_header(header, unw_flag::EHANDLER));
        let mut body = FOREIGN_CALL2_BODY;
        body[11] ^= 1;
        assert_ne!(body, FOREIGN_CALL2_BODY);
        assert_eq!(FOREIGN_CALL2_BODY[11], 0x90);
    }

    #[test]
    fn handler_flags_are_exact_and_mutations_fail() {
        for (name, flags) in [
            (EXPORTS[0], unw_flag::EHANDLER),
            (EXPORTS[1], unw_flag::UHANDLER),
            (EXPORTS[2], unw_flag::EHANDLER),
            (EXPORTS[3], unw_flag::UHANDLER),
        ] {
            assert_eq!(expected_flags(name), flags);
            let bytes = [(flags << 3) | 1, 4, 1, 0];
            assert!(valid_unwind_header(UnwindInfoHeader::parse(&bytes), flags));
            for replacement in [0, unw_flag::EHANDLER, unw_flag::UHANDLER, 3, 4] {
                if replacement != flags {
                    let mut mutated = bytes;
                    mutated[0] = (replacement << 3) | 1;
                    assert!(!valid_unwind_header(
                        UnwindInfoHeader::parse(&mutated),
                        flags
                    ));
                }
            }
        }
    }

    #[test]
    fn private_handler_opcode_mutations_fail() {
        let mut nested = NESTED_HANDLER.to_vec();
        assert!(nested_handler_is_exact(&nested, 0));
        for offset in 0..nested.len() {
            nested[offset] ^= 1;
            assert!(!nested_handler_is_exact(&nested, 0), "nested {offset}");
            nested[offset] ^= 1;
        }

        let mut collided = COLLIDED_HANDLER.to_vec();
        assert!(collided_handler_is_exact(&collided, 0));
        for offset in 0..collided.len() {
            collided[offset] ^= 1;
            assert!(
                !collided_handler_is_exact(&collided, 0),
                "collided {offset}"
            );
            collided[offset] ^= 1;
        }
    }

    #[test]
    fn raise_entry_and_dispatch_slot_reject_mutations() {
        let mut bytes = vec![0u8; 0x2200];
        bytes[0x1000..0x100d].copy_from_slice(&RAISE_PROLOGUE);
        bytes[0x1135..0x1137].copy_from_slice(&[0x0f, 0x0b]);
        bytes[0x2100..0x2106].copy_from_slice(&RAISE_UNWIND_CODES);
        assert!(raise_layout_is_exact(&bytes, 0x1000, 0x1137, 0x20fc));
        assert!(!raise_encoding_is_exact(&bytes, 0x1000, 0x1137, 0x20fc));
        assert!(raise_dispatch_slot_is_zero(&bytes, 0x2000));
        assert!(!raise_layout_is_exact(&bytes, 0x1000, 0x1138, 0x20fc));
        assert!(!raise_dispatch_slot_is_zero(&bytes, 0x2001));
        for offset in (0x1000..0x100d).chain(0x1135..0x1137).chain(0x2100..0x2106) {
            bytes[offset] ^= 1;
            assert!(!raise_layout_is_exact(&bytes, 0x1000, 0x1137, 0x20fc));
            bytes[offset] ^= 1;
        }
        bytes[0x2007] = 1;
        assert!(!raise_dispatch_slot_is_zero(&bytes, 0x2000));
    }

    #[test]
    fn unwind_entry_rejects_prologue_epilogue_and_unwind_mutations() {
        let mut bytes = vec![0u8; 0x2300];
        let begin = 0x1000;
        let end = begin + UNWIND_FUNCTION_LEN;
        let unwind = 0x2100;
        bytes[begin as usize..begin as usize + UNWIND_PROLOGUE.len()]
            .copy_from_slice(&UNWIND_PROLOGUE);
        bytes[end as usize - 2..end as usize].copy_from_slice(&[0x0f, 0x0b]);
        bytes[unwind as usize + 4..unwind as usize + 10].copy_from_slice(&UNWIND_UNWIND_CODES);
        assert!(unwind_layout_is_exact(&bytes, begin, end, unwind));
        assert!(!unwind_encoding_is_exact(&bytes, begin, end, unwind));
        assert!(!unwind_layout_is_exact(&bytes, begin, end + 1, unwind));
        for offset in (begin as usize..begin as usize + UNWIND_PROLOGUE.len())
            .chain(end as usize - 2..end as usize)
            .chain(unwind as usize + 4..unwind as usize + 10)
        {
            bytes[offset] ^= 1;
            assert!(!unwind_layout_is_exact(&bytes, begin, end, unwind));
            bytes[offset] ^= 1;
        }
    }

    #[test]
    fn resume_entry_rejects_unwind_and_transfer_mutations() {
        let mut bytes = vec![0u8; 0x2200];
        bytes[0x112a..0x112e].copy_from_slice(&RESUME_PROLOGUE);
        bytes[0x11d3..0x11de].copy_from_slice(&RESUME_TRANSFER);
        bytes[0x2120..0x2122].copy_from_slice(&RESUME_UNWIND_CODES);
        assert!(resume_layout_is_exact(&bytes, 0x112a, 0x11de, 0x211c));
        assert!(!resume_encoding_is_exact(&bytes, 0x112a, 0x11de, 0x211c));
        assert!(!resume_layout_is_exact(&bytes, 0x112a, 0x11df, 0x211c));
        for offset in (0x112a..0x112e).chain(0x11d3..0x11de).chain(0x2120..0x2122) {
            bytes[offset] ^= 1;
            assert!(!resume_layout_is_exact(&bytes, 0x112a, 0x11de, 0x211c));
            bytes[offset] ^= 1;
        }
    }
}
