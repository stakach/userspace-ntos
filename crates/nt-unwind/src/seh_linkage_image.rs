//! Admission of the per-instance SEH linkage PE before hosted driver imports are resolved.

use alloc::vec::Vec;

use crate::{
    exception_walk::{
        ExceptionFunction, ExceptionImageError, ExceptionImageReader, ExceptionWalk,
        FirstRaiseStep, SoftwareRaiseSite, SuspendedDispatch, WalkError,
    },
    raw_context::{RawContext, CONTEXT_AMD64_FULL_SEGMENTS},
    ExceptionRecord, StackReader, REG_RCX,
};
use nt_pe_loader::{
    immutable_support_image, DataDirectory, ExportedSymbol, MappedImage, PeFile, Section,
    DIRECTORY_ENTRY_EXPORT,
};

/// The exports besides those of [`RAISING_CALLS`].
const NAMES: [&str; 23] = [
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
    "SehRaisingCall",
    "SehRaisingCallStep",
];
/// The entries of [`NAMES`] that are data: a zeroed pointer that the loader fills.
const SLOTS: [usize; 6] = [6, 8, 12, 16, 19, 22];
const RAISE_LEN: u32 = 0x137;
const ACCESS_VIOLATION_LEN: u32 = 10;
const RESUME_LEN: u32 = 0xb4;
const RAISING_CALL_LEN: u64 = 10;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SehLinkageImageError {
    InvalidImage,
    Exports,
    Forwarder,
    SectionRights,
    DispatchSlot,
    AddressOverflow,
    ExceptionMetadata,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SehLinkageImage {
    pub image_base: u64,
    pub filter_va: u64,
    pub finally_va: u64,
    pub search_va: u64,
    pub unwind_va: u64,
    pub raise_va: u64,
    pub access_violation_va: u64,
    pub raise_exception_va: u64,
    pub probe_for_write_va: u64,
    pub probe_for_read_va: u64,
    pub probe_and_lock_pages_va: u64,
    /// The first entry of [`RAISING_CALLS`]; the others follow it closely.
    pub raising_calls_rva: u32,
    pub unwind_entry_va: u64,
    pub legacy_unwind_va: u64,
    pub foreign_call2_va: u64,
    pub foreign_call16_va: u64,
    pub fault_entry_va: u64,
    pub resume_va: u64,
    pub dispatch_slot_rva: u32,
    pub unwind_dispatch_slot_rva: u32,
    pub fault_dispatch_slot_rva: u32,
    pub probe_paint_marker_slot_rva: u32,
    pub lock_pages_step_slot_rva: u32,
    pub raising_call_step_slot_rva: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SehRaiseIngressError {
    ContextFlags,
    StatusShape,
    StatusMismatch,
    WrongEntry,
    Site(WalkError),
    Walk(WalkError),
}

/// The unmodelled native register state remains owned beside the one-shot walk continuation.
#[derive(Debug)]
pub struct SehRaiseFirstPass {
    pub captured: RawContext,
    pub step: FirstRaiseStep,
}

fn exact_function(
    result: Result<ExceptionFunction, ExceptionImageError>,
    pc: u64,
    image_base: u64,
) -> bool {
    let Some(expected_rva) = pc.checked_sub(image_base) else {
        return false;
    };
    matches!(result,
        Ok(ExceptionFunction::Function { image_base: found_base, function })
            if found_base == image_base && u64::from(function.begin) == expected_rva
    )
}

/// The kernel exports that raise or unwind. They are entries of the SEH image, not of the
/// component that loads it: a walk needs unwind data for the frame it starts in.
pub const KERNEL_EXPORTS: [&str; 12] = [
    "CcCopyRead",
    "CcCopyWrite",
    "CcInitializeCacheMap",
    "ExRaiseAccessViolation",
    "ExRaiseStatus",
    "IoCreateStreamFileObject",
    "MmProbeAndLockPages",
    "ProbeForRead",
    "ProbeForWrite",
    "RtlRaiseException",
    "RtlUnwind",
    "RtlUnwindEx",
];

/// The kernel exports that raise a failure of the component's step, which gets the place in this
/// list. The image has them in the same order, each as `Seh` and the name.
pub const RAISING_CALLS: [&str; 21] = [
    "CcCopyRead",
    "CcCopyWrite",
    "CcInitializeCacheMap",
    "IoCreateStreamFileObject",
    "CcMdlRead",
    "CcPrepareMdlWrite",
    "CcZeroData",
    "CcMdlWriteComplete",
    "CcMapData",
    "IoCreateStreamFileObjectLite",
    "FsRtlAllocatePoolWithTag",
    "FsRtlAddLargeMcbEntry",
    "FsRtlRemoveLargeMcbEntry",
    "CcPinRead",
    "CcPinMappedData",
    "CcPreparePinWrite",
    "CcCopyReadEx",
    "CcCopyWriteEx",
    "FsRtlAllocatePoolWithQuotaTag",
    "FsRtlPostStackOverflow",
    "FsRtlPostPagingFileStackOverflow",
];

/// The place in [`RAISING_CALLS`] of an export of the image.
pub fn raising_call_number(export: &str) -> Option<usize> {
    let name = export.strip_prefix("Seh")?;
    RAISING_CALLS.iter().position(|call| *call == name)
}

impl SehLinkageImage {
    fn raising_call_va(&self, number: usize) -> u64 {
        self.image_base + u64::from(self.raising_calls_rva) + number as u64 * RAISING_CALL_LEN
    }

    /// The address of one of [`KERNEL_EXPORTS`].
    pub fn kernel_export(&self, name: &str) -> Option<u64> {
        if let Some(number) = RAISING_CALLS.iter().position(|call| *call == name) {
            return Some(self.raising_call_va(number));
        }
        Some(match name {
            "ExRaiseStatus" => self.raise_va,
            "ExRaiseAccessViolation" => self.access_violation_va,
            "MmProbeAndLockPages" => self.probe_and_lock_pages_va,
            "ProbeForRead" => self.probe_for_read_va,
            "ProbeForWrite" => self.probe_for_write_va,
            "RtlRaiseException" => self.raise_exception_va,
            "RtlUnwindEx" => self.unwind_entry_va,
            "RtlUnwind" => self.legacy_unwind_va,
            _ => return None,
        })
    }

    /// End a walk at the frames that entered the component, and lead it out of each dispatch whose
    /// handler is still running.
    pub fn bound_walk(
        &self,
        walk: ExceptionWalk,
        suspended: Vec<SuspendedDispatch>,
    ) -> ExceptionWalk {
        let rva = |va: u64| (va - self.image_base) as u32;
        walk.with_foreign_boundary(self.image_base, rva(self.foreign_call2_va))
            .with_second_foreign_boundary(self.image_base, rva(self.foreign_call16_va))
            .with_suspended_dispatches(
                self.image_base,
                [self.filter_va, self.finally_va, self.search_va, self.unwind_va].map(rva),
                suspended,
            )
    }

    pub fn admit_first_pass(
        &self,
        raw: RawContext,
        exception: ExceptionRecord,
        stack_low: u64,
        stack_high: u64,
        image: &dyn ExceptionImageReader,
        stack: &dyn StackReader,
        frame_limit: usize,
        suspended: Vec<SuspendedDispatch>,
    ) -> Result<SehRaiseFirstPass, SehRaiseIngressError> {
        let site = self.admit_raise(&raw, u64::from(exception.code), stack_low, stack_high, image, stack)?;
        let walk = site
            .into_search(exception, frame_limit)
            .map_err(SehRaiseIngressError::Walk)?;
        let mut walk = self.bound_walk(walk, suspended);
        let step = loop {
            match walk.step(image, stack).map_err(SehRaiseIngressError::Walk)? {
                crate::exception_walk::WalkStep::Continue(next) => walk = next,
                crate::exception_walk::WalkStep::Invoke(handler) => {
                    break FirstRaiseStep::Invoke(handler)
                }
                crate::exception_walk::WalkStep::Complete(outcome) => {
                    break FirstRaiseStep::Complete(outcome)
                }
            }
        };
        Ok(SehRaiseFirstPass {
            captured: raw,
            step,
        })
    }

    /// Admit the first Call from the native raise entry without treating its component pointer
    /// as authority. The caller must first copy `raw` under the exact physical stack lease.
    pub fn admit_raise(
        &self,
        raw: &RawContext,
        status_word: u64,
        stack_low: u64,
        stack_high: u64,
        image: &dyn ExceptionImageReader,
        stack: &dyn StackReader,
    ) -> Result<SoftwareRaiseSite, SehRaiseIngressError> {
        if raw.context_flags() & CONTEXT_AMD64_FULL_SEGMENTS != CONTEXT_AMD64_FULL_SEGMENTS {
            return Err(SehRaiseIngressError::ContextFlags);
        }
        let status = u32::try_from(status_word).map_err(|_| SehRaiseIngressError::StatusShape)?;
        if raw.gpr(REG_RCX).expect("RCX is an ABI register") as u32 != status {
            return Err(SehRaiseIngressError::StatusMismatch);
        }
        if raw.rip() != self.raise_va {
            return Err(SehRaiseIngressError::WrongEntry);
        }
        SoftwareRaiseSite::admit(raw.to_context(), stack_low, stack_high, image, stack)
            .map_err(SehRaiseIngressError::Site)
    }

    /// Every callable entry PC must start a runtime-function row in this admitted image.
    pub fn validate_catalog(
        &self,
        catalog: &dyn ExceptionImageReader,
    ) -> Result<(), SehLinkageImageError> {
        let raising_calls = (0..RAISING_CALLS.len()).map(|number| self.raising_call_va(number));
        for pc in [
            self.filter_va,
            self.finally_va,
            self.search_va,
            self.unwind_va,
            self.raise_va,
            self.access_violation_va,
            self.raise_exception_va,
            self.probe_for_write_va,
            self.probe_for_read_va,
            self.probe_and_lock_pages_va,
            self.unwind_entry_va,
            self.legacy_unwind_va,
            self.foreign_call2_va,
            self.foreign_call16_va,
            self.fault_entry_va,
            self.resume_va,
        ]
        .into_iter()
        .chain(raising_calls)
        {
            if !exact_function(catalog.lookup_exception_function(pc), pc, self.image_base) {
                return Err(SehLinkageImageError::ExceptionMetadata);
            }
        }
        Ok(())
    }
}

fn section_covers(section: &Section, rva: u32, length: u32) -> bool {
    let Some(end) = rva.checked_add(length) else {
        return false;
    };
    let Some(section_end) = section
        .virtual_address
        .checked_add(section.virtual_size.max(section.size_of_raw_data))
    else {
        return false;
    };
    rva >= section.virtual_address && end <= section_end
}

fn placed_in_section(sections: &[Section], rva: u32, length: u32, executable: bool) -> bool {
    sections.iter().any(|section| {
        section_covers(section, rva, length)
            && section.is_readable()
            && section.is_executable() == executable
            && !section.is_writable()
            && !section.is_shared()
    })
}

fn checked_export_rvas(
    exports: &[ExportedSymbol],
    sections: &[Section],
    export_directory: DataDirectory,
) -> Result<([u32; NAMES.len()], u32), SehLinkageImageError> {
    // As many as there are names, none twice, so none is missing.
    if exports.len() != NAMES.len() + RAISING_CALLS.len() {
        return Err(SehLinkageImageError::Exports);
    }
    let directory_end = export_directory
        .virtual_address
        .checked_add(export_directory.size)
        .ok_or(SehLinkageImageError::Exports)?;
    let mut rvas = [0; NAMES.len()];
    let mut raising_calls = [0; RAISING_CALLS.len()];
    for export in exports {
        let index = NAMES
            .iter()
            .position(|name| *name == export.name.as_str());
        let earlier = match (index, raising_call_number(&export.name)) {
            (Some(index), _) => core::mem::replace(&mut rvas[index], export.rva),
            (None, Some(number)) => core::mem::replace(&mut raising_calls[number], export.rva),
            (None, None) => return Err(SehLinkageImageError::Exports),
        };
        if earlier != 0 || export.rva == 0 {
            return Err(SehLinkageImageError::Exports);
        }
        if export.rva >= export_directory.virtual_address && export.rva < directory_end {
            return Err(SehLinkageImageError::Forwarder);
        }
        let is_slot = index.is_some_and(|index| SLOTS.contains(&index));
        if !is_slot && !placed_in_section(sections, export.rva, 1, true) {
            return Err(SehLinkageImageError::SectionRights);
        }
    }
    let slots = SLOTS.map(|index| rvas[index]);
    let slots_are_valid = slots.iter().enumerate().all(|(index, slot)| {
        placed_in_section(sections, *slot, 8, false)
            && slot & 7 == 0
            && slots[..index].iter().all(|other| other.abs_diff(*slot) >= 8)
    });
    let raising_calls_follow = raising_calls
        .windows(2)
        .all(|pair| u64::from(pair[0]) + RAISING_CALL_LEN == u64::from(pair[1]));
    // The other code entries were checked above; the length of these is known.
    if !slots_are_valid
        || !raising_calls_follow
        || !placed_in_section(sections, rvas[4], RAISE_LEN, true)
        || !placed_in_section(sections, rvas[5], RESUME_LEN, true)
        || !placed_in_section(sections, rvas[13], ACCESS_VIOLATION_LEN, true)
    {
        return Err(SehLinkageImageError::SectionRights);
    }
    Ok((rvas, raising_calls[0]))
}

/// Admit the exact relocated instance. The dispatch slot must still be zero: the component
/// callback may be installed only after its physical lane and component VA are authenticated.
pub fn admit(
    pe: &PeFile<'_>,
    mapped: &MappedImage,
) -> Result<SehLinkageImage, SehLinkageImageError> {
    immutable_support_image::validate(pe).map_err(|_| SehLinkageImageError::InvalidImage)?;
    if mapped.bytes.len() != pe.size_of_image() as usize {
        return Err(SehLinkageImageError::InvalidImage);
    }
    let exports = pe.exports().map_err(|_| SehLinkageImageError::Exports)?;
    let ([filter, finally, search, unwind, raise, resume, slot, unwind_entry, unwind_slot, foreign_call2, foreign_call16, fault_entry, fault_slot, access_violation, legacy_unwind, probe_for_write, probe_paint_marker_slot, probe_for_read, probe_and_lock_pages, lock_pages_step_slot, raise_exception, _raising_call, raising_call_step_slot], raising_calls_rva) =
        checked_export_rvas(
            &exports,
            pe.sections(),
            pe.headers().data_directory(DIRECTORY_ENTRY_EXPORT),
        )?;
    let slots = [
        slot,
        unwind_slot,
        fault_slot,
        probe_paint_marker_slot,
        lock_pages_step_slot,
        raising_call_step_slot,
    ];
    if !slots.into_iter().all(|slot| {
        slot_is_zero(
            pe.bytes_at_rva(slot, 8),
            mapped.bytes.get(slot as usize..slot as usize + 8),
        )
    }) {
        return Err(SehLinkageImageError::DispatchSlot);
    }
    let raise_va = mapped
        .load_base
        .checked_add(u64::from(raise))
        .ok_or(SehLinkageImageError::AddressOverflow)?;
    let resume_va = mapped
        .load_base
        .checked_add(u64::from(resume))
        .ok_or(SehLinkageImageError::AddressOverflow)?;
    let unwind_entry_va = mapped
        .load_base
        .checked_add(u64::from(unwind_entry))
        .ok_or(SehLinkageImageError::AddressOverflow)?;
    let legacy_unwind_va = mapped
        .load_base
        .checked_add(u64::from(legacy_unwind))
        .ok_or(SehLinkageImageError::AddressOverflow)?;
    let foreign_call2_va = mapped
        .load_base
        .checked_add(u64::from(foreign_call2))
        .ok_or(SehLinkageImageError::AddressOverflow)?;
    let foreign_call16_va = mapped
        .load_base
        .checked_add(u64::from(foreign_call16))
        .ok_or(SehLinkageImageError::AddressOverflow)?;
    let fault_entry_va = mapped
        .load_base
        .checked_add(u64::from(fault_entry))
        .ok_or(SehLinkageImageError::AddressOverflow)?;
    Ok(SehLinkageImage {
        image_base: mapped.load_base,
        filter_va: mapped
            .load_base
            .checked_add(u64::from(filter))
            .ok_or(SehLinkageImageError::AddressOverflow)?,
        finally_va: mapped
            .load_base
            .checked_add(u64::from(finally))
            .ok_or(SehLinkageImageError::AddressOverflow)?,
        search_va: mapped
            .load_base
            .checked_add(u64::from(search))
            .ok_or(SehLinkageImageError::AddressOverflow)?,
        unwind_va: mapped
            .load_base
            .checked_add(u64::from(unwind))
            .ok_or(SehLinkageImageError::AddressOverflow)?,
        raise_va,
        access_violation_va: mapped
            .load_base
            .checked_add(u64::from(access_violation))
            .ok_or(SehLinkageImageError::AddressOverflow)?,
        raise_exception_va: mapped
            .load_base
            .checked_add(u64::from(raise_exception))
            .ok_or(SehLinkageImageError::AddressOverflow)?,
        probe_for_write_va: mapped
            .load_base
            .checked_add(u64::from(probe_for_write))
            .ok_or(SehLinkageImageError::AddressOverflow)?,
        probe_for_read_va: mapped
            .load_base
            .checked_add(u64::from(probe_for_read))
            .ok_or(SehLinkageImageError::AddressOverflow)?,
        probe_and_lock_pages_va: mapped
            .load_base
            .checked_add(u64::from(probe_and_lock_pages))
            .ok_or(SehLinkageImageError::AddressOverflow)?,
        raising_calls_rva,
        unwind_entry_va,
        legacy_unwind_va,
        foreign_call2_va,
        foreign_call16_va,
        fault_entry_va,
        resume_va,
        dispatch_slot_rva: slot,
        unwind_dispatch_slot_rva: unwind_slot,
        fault_dispatch_slot_rva: fault_slot,
        probe_paint_marker_slot_rva: probe_paint_marker_slot,
        lock_pages_step_slot_rva: lock_pages_step_slot,
        raising_call_step_slot_rva: raising_call_step_slot,
    })
}

fn slot_is_zero(source: Option<&[u8]>, mapped: Option<&[u8]>) -> bool {
    source == Some(&[0; 8]) && mapped == Some(&[0; 8])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ImageReader, RuntimeFunction};
    use alloc::{string::String, vec::Vec};
    use core::cell::Cell;
    const EXECUTE: u32 = 0x2000_0000;
    const READ: u32 = 0x4000_0000;
    const WRITE: u32 = 0x8000_0000;

    fn fixture() -> (Vec<ExportedSymbol>, [Section; 2], DataDirectory) {
        let rvas = [
            0x1200, 0x1300, 0x1400, 0x1500, 0x1000, 0x112a, 0x3000, 0x1600, 0x3008, 0x1700,
            0x1800,
            0x1900, 0x3010, 0x1a00, 0x1b00, 0x1c00, 0x3018, 0x1d00,
            0x1e00, 0x3020, 0x1f00, 0x1fc0, 0x3028,
        ];
        let raising = RAISING_CALLS.iter().map(|name| alloc::format!("Seh{name}"));
        let exports = NAMES
            .iter()
            .map(|name| String::from(*name))
            .zip(rvas)
            .chain(raising.zip((0x1f10..).step_by(10)))
            .map(|(name, rva)| ExportedSymbol {
                name,
                rva,
                ordinal: 1,
            })
            .collect();
        let sections = [
            Section {
                virtual_address: 0x1000,
                virtual_size: 0x1000,
                characteristics: READ | EXECUTE,
                ..Section::default()
            },
            Section {
                virtual_address: 0x3000,
                virtual_size: 0x1000,
                characteristics: READ,
                ..Section::default()
            },
        ];
        (
            exports,
            sections,
            DataDirectory {
                virtual_address: 0x3200,
                size: 0x100,
            },
        )
    }

    #[test]
    fn exact_exports_and_placements_are_required() {
        let (exports, sections, directory) = fixture();
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Ok((
                [0x1200, 0x1300, 0x1400, 0x1500, 0x1000, 0x112a, 0x3000, 0x1600, 0x3008, 0x1700, 0x1800, 0x1900, 0x3010, 0x1a00, 0x1b00, 0x1c00, 0x3018, 0x1d00, 0x1e00, 0x3020, 0x1f00, 0x1fc0, 0x3028],
                0x1f10,
            ))
        );
        let mut missing = exports.clone();
        missing.pop();
        assert_eq!(
            checked_export_rvas(&missing, &sections, directory),
            Err(SehLinkageImageError::Exports)
        );
        let mut duplicate = exports.clone();
        duplicate[6].name = duplicate[5].name.clone();
        assert_eq!(
            checked_export_rvas(&duplicate, &sections, directory),
            Err(SehLinkageImageError::Exports)
        );
        let mut forwarded = exports.clone();
        forwarded[4].rva = 0x3200;
        assert_eq!(
            checked_export_rvas(&forwarded, &sections, directory),
            Err(SehLinkageImageError::Forwarder)
        );
        let mut missing_unwind = exports.clone();
        missing_unwind[7].name = missing_unwind[5].name.clone();
        assert_eq!(
            checked_export_rvas(&missing_unwind, &sections, directory),
            Err(SehLinkageImageError::Exports)
        );
        let mut forwarded_unwind = exports.clone();
        forwarded_unwind[7].rva = 0x3200;
        assert_eq!(
            checked_export_rvas(&forwarded_unwind, &sections, directory),
            Err(SehLinkageImageError::Forwarder)
        );
        let mut missing_foreign = exports.clone();
        missing_foreign[9].name = missing_foreign[5].name.clone();
        assert_eq!(
            checked_export_rvas(&missing_foreign, &sections, directory),
            Err(SehLinkageImageError::Exports)
        );
        let mut missing_foreign16 = exports.clone();
        missing_foreign16[10].name = missing_foreign16[5].name.clone();
        assert_eq!(
            checked_export_rvas(&missing_foreign16, &sections, directory),
            Err(SehLinkageImageError::Exports)
        );
        let mut missing_fault_entry = exports.clone();
        missing_fault_entry[11].name = missing_fault_entry[5].name.clone();
        assert_eq!(
            checked_export_rvas(&missing_fault_entry, &sections, directory),
            Err(SehLinkageImageError::Exports)
        );
        let mut missing_fault_slot = exports.clone();
        missing_fault_slot[12].name = missing_fault_slot[6].name.clone();
        assert_eq!(
            checked_export_rvas(&missing_fault_slot, &sections, directory),
            Err(SehLinkageImageError::Exports)
        );
        let mut missing_access_violation = exports.clone();
        missing_access_violation[13].name = missing_access_violation[4].name.clone();
        assert_eq!(
            checked_export_rvas(&missing_access_violation, &sections, directory),
            Err(SehLinkageImageError::Exports)
        );
        let mut missing_legacy_unwind = exports.clone();
        missing_legacy_unwind[14].name = missing_legacy_unwind[7].name.clone();
        assert_eq!(
            checked_export_rvas(&missing_legacy_unwind, &sections, directory),
            Err(SehLinkageImageError::Exports)
        );
        let mut missing_probe = exports.clone();
        missing_probe[15].name = missing_probe[7].name.clone();
        assert_eq!(
            checked_export_rvas(&missing_probe, &sections, directory),
            Err(SehLinkageImageError::Exports)
        );
        let mut missing_marker_slot = exports.clone();
        missing_marker_slot[16].name = missing_marker_slot[6].name.clone();
        assert_eq!(
            checked_export_rvas(&missing_marker_slot, &sections, directory),
            Err(SehLinkageImageError::Exports)
        );
        let mut missing_read_probe = exports.clone();
        missing_read_probe[17].name = missing_read_probe[15].name.clone();
        assert_eq!(
            checked_export_rvas(&missing_read_probe, &sections, directory),
            Err(SehLinkageImageError::Exports)
        );
    }

    #[test]
    fn code_and_slot_rights_must_not_cross_sections() {
        let (mut exports, mut sections, directory) = fixture();
        exports[4].rva = 0x1fff;
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Err(SehLinkageImageError::SectionRights)
        );
        exports[4].rva = 0x1000;
        exports[6].rva = 0x1000;
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Err(SehLinkageImageError::SectionRights)
        );
        exports[6].rva = 0x3000;
        sections[1].characteristics |= WRITE;
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Err(SehLinkageImageError::SectionRights)
        );
        sections[1].characteristics &= !WRITE;
        exports[7].rva = 0x3000;
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Err(SehLinkageImageError::SectionRights)
        );
        exports[7].rva = 0x1600;
        exports[8].rva = 0x3001;
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Err(SehLinkageImageError::SectionRights)
        );
        exports[8].rva = 0x3000;
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Err(SehLinkageImageError::SectionRights)
        );
        exports[8].rva = 0x3008;
        exports[9].rva = 0x3000;
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Err(SehLinkageImageError::SectionRights)
        );
        exports[9].rva = 0x1700;
        exports[10].rva = 0x3000;
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Err(SehLinkageImageError::SectionRights)
        );
        exports[10].rva = 0x1800;
        exports[11].rva = 0x3000;
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Err(SehLinkageImageError::SectionRights)
        );
        exports[11].rva = 0x1900;
        exports[13].rva = 0x1fff;
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Err(SehLinkageImageError::SectionRights)
        );
        exports[13].rva = 0x1a00;
        exports[12].rva = 0x3001;
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Err(SehLinkageImageError::SectionRights)
        );
        exports[12].rva = 0x3010;
        exports[16].rva = 0x3010;
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Err(SehLinkageImageError::SectionRights)
        );
        exports[16].rva = 0x3001;
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Err(SehLinkageImageError::SectionRights)
        );
    }

    #[test]
    fn every_code_export_and_both_slot_views_are_checked() {
        let (mut exports, sections, directory) = fixture();
        exports[0].rva = 0x3000;
        assert_eq!(
            checked_export_rvas(&exports, &sections, directory),
            Err(SehLinkageImageError::SectionRights)
        );
        assert!(slot_is_zero(Some(&[0; 8]), Some(&[0; 8])));
        assert!(!slot_is_zero(None, Some(&[0; 8])));
        assert!(!slot_is_zero(Some(&[0; 8]), None));
        assert!(!slot_is_zero(
            Some(&[1, 0, 0, 0, 0, 0, 0, 0]),
            Some(&[0; 8])
        ));
        assert!(!slot_is_zero(
            Some(&[0; 8]),
            Some(&[1, 0, 0, 0, 0, 0, 0, 0])
        ));
    }

    #[test]
    fn exact_exception_function_requires_same_image_and_entry_start() {
        let function = RuntimeFunction {
            begin: 0x1000,
            end: 0x112a,
            unwind_info: 0x2000,
        };
        let exact = Ok(ExceptionFunction::Function {
            image_base: 0x4000,
            function,
        });
        assert!(exact_function(exact, 0x5000, 0x4000));
        assert!(!exact_function(exact, 0x5001, 0x4000));
        assert!(!exact_function(exact, 0x5000, 0x3000));
        assert!(!exact_function(Ok(ExceptionFunction::Leaf), 0x5000, 0x4000));
        assert!(!exact_function(
            Err(ExceptionImageError::UnknownImage),
            0x5000,
            0x4000
        ));
    }

    struct LinkageCatalog {
        invalid_pc: Option<u64>,
    }

    impl ImageReader for LinkageCatalog {
        fn lookup_function(&self, _pc: u64) -> Option<(u64, RuntimeFunction)> {
            None
        }

        fn read_u8(&self, _base: u64, _rva: u32) -> Option<u8> {
            None
        }
    }

    impl ExceptionImageReader for LinkageCatalog {
        fn lookup_exception_function(
            &self,
            pc: u64,
        ) -> Result<ExceptionFunction, ExceptionImageError> {
            if self.invalid_pc == Some(pc) {
                return Ok(ExceptionFunction::Leaf);
            }
            let begin = u32::try_from(
                pc.checked_sub(0x4000)
                    .ok_or(ExceptionImageError::UnknownImage)?,
            )
            .map_err(|_| ExceptionImageError::UnknownImage)?;
            Ok(ExceptionFunction::Function {
                image_base: 0x4000,
                function: RuntimeFunction {
                    begin,
                    end: begin + 8,
                    unwind_info: 0x2000,
                },
            })
        }
    }

    #[test]
    fn unwind_entry_requires_its_own_exact_admitted_function() {
        let linkage = raise_linkage();
        assert_eq!(
            linkage.validate_catalog(&LinkageCatalog { invalid_pc: None }),
            Ok(())
        );
        assert_eq!(
            linkage.validate_catalog(&LinkageCatalog {
                invalid_pc: Some(linkage.unwind_entry_va),
            }),
            Err(SehLinkageImageError::ExceptionMetadata)
        );
        assert_eq!(
            linkage.validate_catalog(&LinkageCatalog {
                invalid_pc: Some(linkage.access_violation_va),
            }),
            Err(SehLinkageImageError::ExceptionMetadata)
        );
        assert_eq!(
            linkage.validate_catalog(&LinkageCatalog {
                invalid_pc: Some(linkage.foreign_call2_va),
            }),
            Err(SehLinkageImageError::ExceptionMetadata)
        );
        assert_eq!(
            linkage.validate_catalog(&LinkageCatalog {
                invalid_pc: Some(linkage.foreign_call16_va),
            }),
            Err(SehLinkageImageError::ExceptionMetadata)
        );
        assert_eq!(
            linkage.validate_catalog(&LinkageCatalog {
                invalid_pc: Some(linkage.fault_entry_va),
            }),
            Err(SehLinkageImageError::ExceptionMetadata)
        );
        assert_eq!(
            linkage.validate_catalog(&LinkageCatalog {
                invalid_pc: Some(linkage.probe_for_write_va),
            }),
            Err(SehLinkageImageError::ExceptionMetadata)
        );
        assert_eq!(
            linkage.validate_catalog(&LinkageCatalog {
                invalid_pc: Some(linkage.probe_for_read_va),
            }),
            Err(SehLinkageImageError::ExceptionMetadata)
        );
    }

    struct RaiseFixture {
        caller: u64,
        reads: Cell<usize>,
    }

    impl ImageReader for RaiseFixture {
        fn lookup_function(&self, _pc: u64) -> Option<(u64, RuntimeFunction)> {
            None
        }

        fn read_u8(&self, _base: u64, _rva: u32) -> Option<u8> {
            None
        }
    }

    impl ExceptionImageReader for RaiseFixture {
        fn lookup_exception_function(
            &self,
            pc: u64,
        ) -> Result<ExceptionFunction, ExceptionImageError> {
            if pc == 0x5200 {
                Ok(ExceptionFunction::Leaf)
            } else {
                Err(ExceptionImageError::UnknownImage)
            }
        }
    }

    impl StackReader for RaiseFixture {
        fn read_u64(&self, address: u64) -> Option<u64> {
            self.reads.set(self.reads.get() + 1);
            matches!(address, 0x1008 | 0x1010).then_some(self.caller)
        }
    }

    fn raise_context() -> RawContext {
        let mut raw = RawContext::zeroed();
        raw.set_context_flags(CONTEXT_AMD64_FULL_SEGMENTS);
        raw.set_rip(0x5000);
        raw.set_rsp(0x1008);
        raw.set_gpr(REG_RCX, 0xc000_0022);
        raw
    }

    fn raise_linkage() -> SehLinkageImage {
        SehLinkageImage {
            image_base: 0x4000,
            filter_va: 0x5200,
            finally_va: 0x5300,
            search_va: 0x5400,
            unwind_va: 0x5500,
            raise_va: 0x5000,
            access_violation_va: 0x5a00,
            raise_exception_va: 0x5f00,
            probe_for_write_va: 0x5c00,
            probe_for_read_va: 0x5d00,
            probe_and_lock_pages_va: 0x5e00,
            raising_calls_rva: 0x2000,
            unwind_entry_va: 0x5600,
            legacy_unwind_va: 0x5b00,
            foreign_call2_va: 0x5700,
            foreign_call16_va: 0x5800,
            fault_entry_va: 0x5900,
            resume_va: 0x512a,
            dispatch_slot_rva: 0x3000,
            unwind_dispatch_slot_rva: 0x3008,
            fault_dispatch_slot_rva: 0x3010,
            probe_paint_marker_slot_rva: 0x3018,
            lock_pages_step_slot_rva: 0x3020,
            raising_call_step_slot_rva: 0x3028,
        }
    }

    /// An export that raises must be code of this image: the walk begins at its return address,
    /// and only an admitted image has unwind data for its own frame.
    #[test]
    fn exports_that_raise_or_unwind_are_entries_of_this_image() {
        let linkage = raise_linkage();
        for (name, address) in [
            ("ExRaiseStatus", linkage.raise_va),
            ("ExRaiseAccessViolation", linkage.access_violation_va),
            ("MmProbeAndLockPages", linkage.probe_and_lock_pages_va),
            ("ProbeForRead", linkage.probe_for_read_va),
            ("ProbeForWrite", linkage.probe_for_write_va),
            ("RtlRaiseException", linkage.raise_exception_va),
            ("RtlUnwindEx", linkage.unwind_entry_va),
            ("RtlUnwind", linkage.legacy_unwind_va),
            ("CcCopyRead", 0x6000),
            ("CcCopyWrite", 0x600a),
            ("CcInitializeCacheMap", 0x6014),
            ("IoCreateStreamFileObject", 0x601e),
        ] {
            assert_eq!(linkage.kernel_export(name), Some(address), "{name}");
        }
        assert!(KERNEL_EXPORTS.iter().all(|name| linkage.kernel_export(name).is_some()));
        assert_eq!(linkage.kernel_export("ExAllocatePool"), None);
        assert_eq!(linkage.kernel_export("probeforread"), None, "export names are exact");
    }

    #[test]
    fn native_raise_ingress_admits_owned_entry_and_exact_caller() {
        let fixture = RaiseFixture {
            caller: 0x5200,
            reads: Cell::new(0),
        };
        let site = raise_linkage()
            .admit_raise(
                &raise_context(),
                0xc000_0022,
                0x1000,
                0x1040,
                &fixture,
                &fixture,
            )
            .unwrap();
        assert!(site.into_search(ExceptionRecord::raised_status(0xc000_0022), 4).is_ok());
        assert_eq!(fixture.reads.get(), 1);
    }

    #[test]
    fn first_pass_retains_unmodelled_native_context_until_handler_or_terminal_outcome() {
        let fixture = RaiseFixture {
            caller: 0x5200,
            reads: Cell::new(0),
        };
        let mut raw = raise_context();
        raw.as_bytes_mut()[0x4a0] = 0x5a;
        let first = raise_linkage()
            .admit_first_pass(raw, ExceptionRecord::raised_status(0xc000_0022), 0x1000, 0x1018, &fixture, &fixture, 4, Vec::new())
            .unwrap();
        assert_eq!(first.captured.as_bytes()[0x4a0], 0x5a);
        assert!(matches!(
            first.step,
            FirstRaiseStep::Complete(crate::exception_walk::WalkOutcome::Unhandled { .. })
        ));
        assert_eq!(fixture.reads.get(), 2);
    }

    #[test]
    fn native_raise_ingress_rejects_shape_status_entry_and_caller() {
        let fixture = RaiseFixture {
            caller: 0x5200,
            reads: Cell::new(0),
        };
        let linkage = raise_linkage();
        let mut raw = raise_context();
        raw.set_context_flags(0);
        assert!(matches!(
            linkage.admit_raise(&raw, 0xc000_0022, 0x1000, 0x1040, &fixture, &fixture),
            Err(SehRaiseIngressError::ContextFlags)
        ));
        raw = raise_context();
        assert!(matches!(
            linkage.admit_raise(&raw, 0x1_c000_0022, 0x1000, 0x1040, &fixture, &fixture),
            Err(SehRaiseIngressError::StatusShape)
        ));
        assert!(matches!(
            linkage.admit_raise(&raw, 0xc000_0005, 0x1000, 0x1040, &fixture, &fixture),
            Err(SehRaiseIngressError::StatusMismatch)
        ));
        raw.set_rip(0x5001);
        assert!(matches!(
            linkage.admit_raise(&raw, 0xc000_0022, 0x1000, 0x1040, &fixture, &fixture),
            Err(SehRaiseIngressError::WrongEntry)
        ));
        assert_eq!(fixture.reads.get(), 0);
        let bad_caller = RaiseFixture {
            caller: 0x5fff,
            reads: Cell::new(0),
        };
        assert!(matches!(
            linkage.admit_raise(
                &raise_context(),
                0xc000_0022,
                0x1000,
                0x1040,
                &bad_caller,
                &bad_caller
            ),
            Err(SehRaiseIngressError::Site(WalkError::ImageLookup(
                ExceptionImageError::UnknownImage
            )))
        ));
    }
}
