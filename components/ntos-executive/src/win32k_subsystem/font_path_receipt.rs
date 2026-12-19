//! First few scoped observations at the registry, Unicode creation and file-open boundaries.
//! These are independent diagnostic observations, not cross-lane authority or a path repair.

use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_printf::record::RecordBuffer;

use super::font_path_receipt_fields::{
    font_set_filename, full_value_fields, is_fonts_registry_key, is_likely_font_set_name,
    is_likely_font_value, is_systemroot_fonts_path, sample_utf16_le, WIDE_SAMPLE_UNITS,
};
use super::{STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL_I32, WIN32K_REGISTRY_VALUE_CAP};
use crate::driver_launch::{
    driver_registry_handles::RegistryPublicationDispatch, DriverRegistryHandleSlot,
    DriverRegistryHandleTarget,
};

const LIMIT: u64 = 3;
// The actual win32k host maps its shared runtime image writable. Separate counters
// cap each observation without tracking a handle or a lane across a callout.
static ROOT_QUERY: AtomicU64 = AtomicU64::new(0);
static ROOT_ENUM: AtomicU64 = AtomicU64::new(0);
static ROOT_SET: AtomicU64 = AtomicU64::new(0);
static LOCAL_SET: AtomicU64 = AtomicU64::new(0);
static LOCAL_QUERY: AtomicU64 = AtomicU64::new(0);
static LOCAL_ENUM: AtomicU64 = AtomicU64::new(0);
static CREATE: AtomicU64 = AtomicU64::new(0);
static OPEN: AtomicU64 = AtomicU64::new(0);

type Record = RecordBuffer<4096>;

fn claim(counter: &AtomicU64) -> Option<u64> {
    counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
            (used < LIMIT).then_some(used + 1)
        })
        .ok()
        .map(|used| used + 1)
}

fn emit(record: &mut Record) {
    let _ = writeln!(record);
    sel4_rt::print_record(if record.overflowed() {
        b"[font-path-receipt] record-overflow\n"
    } else {
        record.bytes()
    });
}

fn first_nul(record: &mut Record, label: &str, offset: Option<usize>) {
    match offset {
        Some(index) => {
            let _ = write!(record, " {label}-first-nul-observed={index}");
        }
        None => {
            let _ = write!(record, " {label}-first-nul-observed=none");
        }
    }
}

fn utf16_units(record: &mut Record, label: &str, units: &[u16], total_units: usize) {
    let units = &units[..units.len().min(WIDE_SAMPLE_UNITS)];
    let _ = write!(
        record,
        " {label}-units={total_units} {label}-sample={}",
        units.len()
    );
    first_nul(record, label, units.iter().position(|&unit| unit == 0));
    let _ = write!(record, " {label}-hex=");
    for unit in units {
        let _ = write!(record, "{unit:04x},");
    }
}

fn utf16_bytes(record: &mut Record, label: &str, bytes: &[u8], total_bytes: usize) {
    let (sample, nul) = sample_utf16_le(bytes);
    let _ = write!(
        record,
        " {label}-bytes={total_bytes} {label}-sample={}",
        sample.len()
    );
    first_nul(record, label, nul);
    let _ = write!(record, " {label}-hex=");
    for pair in sample.chunks_exact(2) {
        let _ = write!(record, "{:04x},", u16::from_le_bytes([pair[0], pair[1]]));
    }
    if sample.len() < bytes.len() && sample.len() < WIDE_SAMPLE_UNITS * 2 {
        let _ = write!(record, "odd:{:02x}", bytes[sample.len()]);
    }
}

fn root_identity(record: &mut Record, dispatch: RegistryPublicationDispatch, handle: u64) {
    let route = dispatch.route();
    let peer = route.identity();
    let lane = dispatch.dispatch().lane();
    let _ = write!(record,
        " scope=root key=fonts handle=0x{handle:x} endpoint={} badge={} domain={}/{} executor={} lane={}/{} epoch={}",
        route.endpoint(), route.badge(), peer.domain, peer.domain_generation, peer.executor,
        lane.index, lane.generation, dispatch.dispatch().epoch());
}

/// Root observes the complete authenticated upload before handing its bytes to
/// the existing mutation owner. Completion of upload is not a commit result.
pub(crate) fn root_set_complete(
    deferred: bool,
    target: DriverRegistryHandleTarget,
    caller: nt_process::native_handle::NativeHandleCaller,
    token: u64,
    name: &str,
    ty: u32,
    data: &[u8],
) {
    if ROOT_SET.load(Ordering::Relaxed) >= LIMIT
        || ty != 1
        || !is_fonts_registry_key(target.path().as_str())
    {
        return;
    }
    let Some(ordinal) = claim(&ROOT_SET) else {
        return;
    };
    let mut record = Record::new();
    let thread = caller.original_thread();
    let route = if deferred { "deferred" } else { "inline" };
    let _ = write!(record,
        "[font-path-receipt] stage=set-upload-complete n={ordinal} scope=root key=fonts route={route} token={token} caller-tid={}/{} effective-pid={} type={ty} name-utf8-bytes={} name-utf8-hex=",
        thread.thread_id(), thread.generation(), caller.effective_process(), name.len());
    for &byte in name.as_bytes().iter().take(WIDE_SAMPLE_UNITS) {
        let _ = write!(record, "{byte:02x},");
    }
    if let Some(filename) = font_set_filename(data) {
        let _ = write!(record, " content=font-filename");
        utf16_bytes(&mut record, "data", filename, data.len());
    } else {
        let (sample, nul) = sample_utf16_le(data);
        let _ = write!(
            record, " content=metadata-only data-bytes={} data-sample={}",
            data.len(), sample.len(),
        );
        first_nul(&mut record, "data", nul);
    }
    emit(&mut record);
}

/// The component's actual returned status, independently qualified by the
/// already captured title. No inspection of the caller's data buffer.
pub(super) fn local_set_result(name: &[u8], ty: u64, data_size: u64, status: i32) {
    if LOCAL_SET.load(Ordering::Relaxed) >= LIMIT || !is_likely_font_set_name(ty, name) {
        return;
    }
    let Some(ordinal) = claim(&LOCAL_SET) else {
        return;
    };
    let mut record = Record::new();
    let _ = write!(record,
        "[font-path-receipt] stage=local-set-return n={ordinal} scope=component-truetype-candidate type={ty} data-bytes={data_size} status=0x{:08x} name-utf8-bytes={} name-utf8-hex=",
        status as u32, name.len());
    for &byte in name.iter().take(WIDE_SAMPLE_UNITS) {
        let _ = write!(record, "{byte:02x},");
    }
    emit(&mut record);
}

fn staging_size_status(required: usize) -> i32 {
    if required > WIN32K_REGISTRY_VALUE_CAP {
        STATUS_BUFFER_TOO_SMALL_I32
    } else {
        0
    }
}

pub(super) fn root_query(
    dispatch: RegistryPublicationDispatch,
    slot: &DriverRegistryHandleSlot,
    name: &str,
    result: &Result<(u32, alloc::vec::Vec<u8>), i32>,
) {
    if ROOT_QUERY.load(Ordering::Relaxed) >= LIMIT
        || !is_fonts_registry_key(slot.target.path().as_str())
    {
        return;
    }
    let Some(ordinal) = claim(&ROOT_QUERY) else {
        return;
    };
    let mut record = Record::new();
    let _ = write!(record, "[font-path-receipt] stage=query n={ordinal}");
    root_identity(&mut record, dispatch, slot.handle);
    let _ = write!(
        record,
        " name-lower-ascii-bytes={} name-lower-ascii-hex=",
        name.len()
    );
    for &byte in name.as_bytes().iter().take(WIDE_SAMPLE_UNITS) {
        let _ = write!(record, "{byte:02x},");
    }
    match result {
        Ok((ty, data)) => {
            let _ = write!(
                record,
                " owner-status=0x00000000 staging-size-status=0x{:08x} type={ty}",
                staging_size_status(data.len()) as u32
            );
            utf16_bytes(&mut record, "data", data, data.len());
        }
        Err(status) => {
            let _ = write!(
                record,
                " owner-status=0x{:08x} staging-size-status=not-attempted",
                *status as u32
            );
        }
    }
    emit(&mut record);
}

pub(super) fn root_enum(
    dispatch: RegistryPublicationDispatch,
    slot: &DriverRegistryHandleSlot,
    index: u32,
    class: u64,
    result: &Result<(alloc::vec::Vec<u8>, usize), i32>,
) {
    if ROOT_ENUM.load(Ordering::Relaxed) >= LIMIT
        || !is_fonts_registry_key(slot.target.path().as_str())
    {
        return;
    }
    let Some(ordinal) = claim(&ROOT_ENUM) else {
        return;
    };
    let mut record = Record::new();
    let _ = write!(
        record,
        "[font-path-receipt] stage=enumerate n={ordinal} index={index} class={class}"
    );
    root_identity(&mut record, dispatch, slot.handle);
    match result {
        Ok((bytes, minimum)) => {
            let _ = write!(
                record,
                " owner-status=0x00000000 staging-size-status=0x{:08x} required={} minimum={minimum}",
                staging_size_status(bytes.len()) as u32,
                bytes.len()
            );
            if let Some((ty, name, data)) = full_value_fields(class, bytes) {
                let _ = write!(record, " type={ty}");
                utf16_bytes(&mut record, "name", name, name.len());
                utf16_bytes(&mut record, "data", data, data.len());
            } else {
                let _ = write!(record, " fields=unavailable");
            }
        }
        Err(status) => {
            let _ = write!(
                record,
                " owner-status=0x{:08x} staging-size-status=not-attempted",
                *status as u32
            );
        }
    }
    emit(&mut record);
}

/// Observe the source representation that the existing copyout copied. Unlike
/// the root receipt, selection here is by the TrueType title shape, not a key
/// identity. A partial copy exposes only the returned prefix, never caller memory.
pub(super) fn local_copyout(query: bool, class: u64, bytes: &[u8], length: u64, status: i32) {
    let counter = if query { &LOCAL_QUERY } else { &LOCAL_ENUM };
    if counter.load(Ordering::Relaxed) >= LIMIT || (status != 0 && status != STATUS_BUFFER_OVERFLOW)
    {
        return;
    }
    let Some((ty, name, _)) = full_value_fields(class, bytes) else {
        return;
    };
    if !is_likely_font_value(ty, name) {
        return;
    }
    let Some(ordinal) = claim(counter) else {
        return;
    };
    // copy_registry_information has already checked the conversion and copied this extent.
    let Ok(length) = usize::try_from(length) else {
        return;
    };
    let copied = length.min(bytes.len());
    let (stage, source) = if query {
        ("local-query-copyout", "owned-copy-source")
    } else {
        // The enumeration slice is shared. This is an immediate source
        // observation after copyout, not a readback of the destination.
        ("local-enum-copyout", "shared-post-copy")
    };
    let mut record = Record::new();
    let _ = write!(record, "[font-path-receipt] stage={stage} n={ordinal} scope=component-truetype-candidate source={source} class={class} status=0x{:08x} required={} copied={copied}", status as u32, bytes.len());
    if let Some((ty, name, data)) = full_value_fields(class, &bytes[..copied]) {
        let _ = write!(record, " type={ty}");
        utf16_bytes(&mut record, "name", name, name.len());
        utf16_bytes(&mut record, "data", data, data.len());
    } else {
        let _ = write!(record, " fields=partial");
    }
    emit(&mut record);
}

/// Observe already-read source units. No inspection after the original scan or
/// copy. Only an exact SystemRoot Fonts candidate gets a diagnostic ordinal.
pub(super) struct CreateCapture {
    scan: [u16; WIDE_SAMPLE_UNITS],
    scan_len: usize,
    copy: [u8; WIDE_SAMPLE_UNITS * 2],
    copy_len: usize,
    ordinal: Option<u64>,
}

impl CreateCapture {
    pub(super) fn new() -> Option<Self> {
        (CREATE.load(Ordering::Relaxed) < LIMIT).then(|| Self {
            scan: [0; WIDE_SAMPLE_UNITS],
            scan_len: 0,
            copy: [0; WIDE_SAMPLE_UNITS * 2],
            copy_len: 0,
            ordinal: None,
        })
    }

    pub(super) fn scan_unit(&mut self, unit: u16) {
        if self.scan_len < self.scan.len() {
            self.scan[self.scan_len] = unit;
            self.scan_len += 1;
        }
    }

    pub(super) fn select(&mut self) -> bool {
        if is_systemroot_fonts_path(&self.scan[..self.scan_len]) {
            self.ordinal = claim(&CREATE);
        }
        self.ordinal.is_some()
    }

    pub(super) fn copy_byte(&mut self, byte: u8) {
        if self.copy_len < self.copy.len() {
            self.copy[self.copy_len] = byte;
            self.copy_len += 1;
        }
    }
}

pub(super) fn trace_create(
    capture: Option<&CreateCapture>,
    units: u64,
    nul_seen: bool,
    descriptor: Option<(u16, u16)>,
) {
    let Some(capture) = capture else {
        return;
    };
    let Some(ordinal) = capture.ordinal else {
        return;
    };
    let mut record = Record::new();
    let _ = write!(record, "[font-path-receipt] stage=create n={ordinal} scope=component-independent scan-count={units}");
    if nul_seen {
        let _ = write!(record, " scan-first-nul={units}");
    } else {
        let _ = write!(record, " scan-first-nul=limit");
    }
    utf16_units(
        &mut record,
        "source",
        &capture.scan[..capture.scan_len],
        units as usize,
    );
    match descriptor {
        Some((length, maximum)) => {
            let _ = write!(
                record,
                " status=1 length={length} maximum={maximum} terminator=written"
            );
            utf16_bytes(
                &mut record,
                "copy",
                &capture.copy[..capture.copy_len],
                units as usize * 2,
            );
        }
        None => {
            let _ = write!(record, " status=0 descriptor=unwritten");
        }
    }
    emit(&mut record);
}

pub(super) fn capture_open(name: &[u16]) -> Option<u64> {
    if OPEN.load(Ordering::Relaxed) >= LIMIT
        || !is_systemroot_fonts_path(&name[..name.len().min(WIDE_SAMPLE_UNITS)])
    {
        return None;
    }
    let ordinal = claim(&OPEN)?;
    let mut record = Record::new();
    let _ = write!(
        record,
        "[font-path-receipt] stage=open-captured n={ordinal} scope=component-independent"
    );
    utf16_units(&mut record, "path", name, name.len());
    emit(&mut record);
    Some(ordinal)
}

pub(super) fn finish_open(ordinal: Option<u64>, status: i32) {
    let Some(ordinal) = ordinal else {
        return;
    };
    let mut record = Record::new();
    let _ = write!(record, "[font-path-receipt] stage=open-return n={ordinal} scope=component-independent status=0x{:08x}", status as u32);
    emit(&mut record);
}
