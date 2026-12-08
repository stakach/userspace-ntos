//! Bounded receipts for a refused named-object capture or symbolic-link create (#731).
//!
//! SMSS once failed `NUL => \Device\Null` with STATUS_OBJECT_NAME_INVALID while its Call was
//! admitted under a parked AddDevice turn, and every 0xC0000033 return of these paths was
//! silent (#656 bit the same capture before). Each refusal site names itself here, with the
//! dispatched Call's wire words beside the admitted message's, so a run that reproduces shows
//! which check refused and on which arguments.

use super::*;
use core::sync::atomic::{AtomicU64, Ordering};

/// How the dispatched Call's argument words were sourced.
#[derive(Clone, Copy)]
pub(crate) enum ArgumentSource {
    Registers = 0,
    NativeRequest = 1,
    RetainedTransfer = 2,
}

/// The dispatched Call as root last built it: what a refusal receipt prints.
pub(crate) struct DispatchWitness<'a> {
    pub source: ArgumentSource,
    pub tid: u64,
    pub badge: u64,
    pub message: [u64; 5],
    pub request: Option<&'a nt_syscall_abi::NativeSyscallRequest>,
    pub arguments: &'a [u64],
    pub add_device_turn: bool,
    pub queued_turn: bool,
}

const WIRE_WORDS: usize = 6;
const ARGUMENTS: usize = 4;
// source, tid, badge, mi, m0..m3, wire info, wire length, wire words, arguments, turns.
const SLOTS: usize = 3 + 5 + 2 + WIRE_WORDS + ARGUMENTS + 1;
static DISPATCH: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];

/// Record the Call about to dispatch. Values only: nothing here grants or refuses.
pub(crate) fn record_dispatch(witness: DispatchWitness<'_>) {
    let mut slots = [0u64; SLOTS];
    slots[0] = witness.source as u64;
    slots[1] = witness.tid;
    slots[2] = witness.badge;
    slots[3..8].copy_from_slice(&witness.message);
    if let Some(request) = witness.request {
        slots[8] = request.wire_info();
        slots[9] = request.length() as u64;
        for (index, slot) in slots[10..10 + WIRE_WORDS].iter_mut().enumerate() {
            *slot = request.word(index).unwrap_or(0);
        }
    } else {
        slots[9] = u64::MAX;
    }
    for (slot, argument) in slots[16..16 + ARGUMENTS].iter_mut().zip(witness.arguments) {
        *slot = *argument;
    }
    slots[20] = u64::from(witness.add_device_turn) | u64::from(witness.queued_turn) << 1;
    for (slot, value) in DISPATCH.iter().zip(slots) {
        slot.store(value, Ordering::Relaxed);
    }
}

/// The refused check, and what it saw.
pub(crate) struct Refusal<'a> {
    pub site: &'a [u8],
    pub status: u32,
    pub pi: usize,
    pub root: u64,
    pub name_length: u64,
    pub name_maximum: u64,
    pub name_buffer: u64,
    pub target_length: u64,
    /// The first unit the check rejected, or u64::MAX.
    pub bad_unit: u64,
}

impl Refusal<'_> {
    pub(crate) const fn new(site: &[u8], status: u32, pi: usize) -> Refusal<'_> {
        Refusal {
            site, status, pi, root: 0, name_length: 0, name_maximum: 0, name_buffer: 0,
            target_length: 0, bad_unit: u64::MAX,
        }
    }
}

static CAPTURE_RECEIPTS: AtomicU64 = AtomicU64::new(0);
static SYMLINK_RECEIPTS: AtomicU64 = AtomicU64::new(0);
const RECEIPT_CAP: u64 = 16;

/// A refused OBJECT_ATTRIBUTES name capture: the first 16 of a boot.
pub(crate) fn named_object_capture_refused(refusal: Refusal<'_>) -> u32 {
    if CAPTURE_RECEIPTS.fetch_add(1, Ordering::Relaxed) < RECEIPT_CAP {
        print_refusal(b"[named-object-capture-refused] site=", &refusal);
    }
    refusal.status
}

/// A refused NtCreateSymbolicLinkObject: the first 16 of a boot.
pub(crate) fn symlink_create_refused(refusal: Refusal<'_>) -> u32 {
    if SYMLINK_RECEIPTS.fetch_add(1, Ordering::Relaxed) < RECEIPT_CAP {
        print_refusal(b"[symlink-create-refused] site=", &refusal);
    }
    refusal.status
}

fn print_refusal(prefix: &[u8], refusal: &Refusal<'_>) {
    let slot = |index: usize| DISPATCH[index].load(Ordering::Relaxed);
    print_str(prefix);
    print_str(refusal.site);
    print_str(b" status=");
    hex(u64::from(refusal.status));
    print_str(b" pi=");
    print_u64(refusal.pi as u64);
    print_str(b" tid=");
    print_u64(slot(1));
    print_str(b" oa-root=");
    hex(refusal.root);
    print_str(b" name-len/max/buffer=");
    print_u64(refusal.name_length);
    print_str(b"/");
    print_u64(refusal.name_maximum);
    print_str(b"/");
    hex(refusal.name_buffer);
    print_str(b" target-len=");
    print_u64(refusal.target_length);
    print_str(b" bad-unit=");
    hex(refusal.bad_unit);
    print_str(b" under-turn=");
    print_str(match slot(20) {
        0 => b"none",
        1 => b"add-device",
        2 => b"queued",
        _ => b"add-device+queued",
    });
    print_str(b" source=");
    print_str(match slot(0) {
        0 => b"registers",
        1 => b"native-request",
        _ => b"retained-transfer",
    });
    print_str(b" badge=");
    hex(slot(2));
    print_str(b" msg-mi/m0..m3=");
    words(&[slot(3), slot(4), slot(5), slot(6), slot(7)]);
    print_str(b" wire-info/len=");
    hex(slot(8));
    print_str(b"/");
    print_u64(slot(9));
    print_str(b" wire=");
    words(&[slot(10), slot(11), slot(12), slot(13), slot(14), slot(15)]);
    print_str(b" args=");
    words(&[slot(16), slot(17), slot(18), slot(19)]);
    print_str(b"\n");
}

fn words(values: &[u64]) {
    for (index, value) in values.iter().enumerate() {
        if index != 0 { print_str(b"/"); }
        hex(*value);
    }
}

fn hex(value: u64) {
    let mut digits = [0u8; 18];
    digits[0] = b'0';
    digits[1] = b'x';
    for (index, digit) in digits[2..].iter_mut().enumerate() {
        let nibble = (value >> ((15 - index) * 4)) & 0xf;
        *digit = b"0123456789abcdef"[nibble as usize];
    }
    print_str(&digits);
}
