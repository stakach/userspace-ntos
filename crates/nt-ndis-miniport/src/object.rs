//! Structures that start with an `NDIS_OBJECT_HEADER`.

use crate::{at, copy, get, get_u32, get_u64, put, zero, Domain, Refusal};

const HEADER_BYTES: u16 = 4;

/// How long the memory behind a pointer is.
#[derive(Clone, Copy)]
enum Length {
    Fixed(u16),
    /// A `ULONG` of the structure that holds the pointer.
    Field(u16),
    /// The target is itself an NDIS object.
    Header,
    /// The target is a `CM_PARTIAL_RESOURCE_LIST`.
    Resources,
    /// What it asks for is not done in this system, so there is no way to carry it.
    Unsupported,
}

struct Pointer {
    offset: u16,
    length: Length,
}

/// What one kind of structure looks like.
pub struct Shape {
    kind: u8,
    /// The bytes each revision has at least, first revision first.
    revisions: &'static [u16],
    /// All of the structure as the newest revision here has it.
    bytes: u16,
    pointers: &'static [Pointer],
}

impl Shape {
    /// `NDIS_MINIPORT_DRIVER_CHARACTERISTICS`. Its handlers are [`crate::DriverHandler`]s.
    pub const DRIVER: Self = Self {
        kind: 0x8A,
        revisions: &[136, 152, 160],
        bytes: 160,
        pointers: &[Pointer { offset: 16, length: Length::Unsupported }], // SetOptionsHandler
    };
    /// `NDIS_MINIPORT_INTERRUPT_CHARACTERISTICS`. Its handlers are [`crate::InterruptHandler`]s.
    pub const INTERRUPT: Self = Self {
        kind: 0x84,
        revisions: &[96],
        bytes: 96,
        pointers: &[],
    };
    /// `NDIS_SG_DMA_DESCRIPTION`.
    pub const SG_DMA: Self = Self {
        kind: 0x83,
        revisions: &[36, 48],
        bytes: 48,
        pointers: &[
            Pointer { offset: 16, length: Length::Unsupported }, // ProcessSGListHandler
            Pointer { offset: 24, length: Length::Unsupported }, // SharedMemAllocateCompleteHandler
        ],
    };
    /// `NDIS_STATUS_INDICATION`.
    pub const STATUS: Self = Self {
        kind: 0x98,
        revisions: &[112],
        bytes: 112,
        pointers: &[Pointer { offset: 48, length: Length::Field(56) }],
    };
    /// `NDIS_MINIPORT_INIT_PARAMETERS`.
    pub const INITIALIZE: Self = Self {
        kind: 0x81,
        revisions: &[64],
        bytes: 64,
        pointers: &[
            Pointer { offset: 8, length: Length::Resources },
            Pointer { offset: 48, length: Length::Header },
            Pointer { offset: 56, length: Length::Header },
        ],
    };
    /// `NDIS_MINIPORT_PAUSE_PARAMETERS`.
    pub const PAUSE: Self = Self {
        kind: 0x80,
        revisions: &[12],
        bytes: 12,
        pointers: &[],
    };
    /// `NDIS_MINIPORT_RESTART_PARAMETERS`.
    pub const RESTART: Self = Self {
        kind: 0x80,
        revisions: &[20],
        bytes: 24,
        pointers: &[Pointer { offset: 8, length: Length::Unsupported }],
    };
    /// `NET_DEVICE_PNP_EVENT`.
    pub const PNP_EVENT: Self = Self {
        kind: 0x80,
        revisions: &[44],
        bytes: 48,
        pointers: &[Pointer { offset: 16, length: Length::Field(24) }],
    };
    /// `NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES`.
    const REGISTRATION: Self = Self {
        kind: 0x9E,
        revisions: &[28, 28],
        bytes: 32,
        pointers: &[],
    };
    /// `NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES`.
    const GENERAL: Self = Self {
        kind: 0x9F,
        revisions: &[216, 224],
        bytes: 224,
        pointers: &[
            Pointer { offset: 72, length: Length::Fixed(16) }, // NDIS_PNP_CAPABILITIES
            Pointer { offset: 160, length: Length::Header },
            Pointer { offset: 200, length: Length::Field(208) },
            Pointer { offset: 216, length: Length::Header },
        ],
    };
    /// `NDIS_MINIPORT_ADAPTER_OFFLOAD_ATTRIBUTES`.
    const OFFLOAD: Self = Self {
        kind: 0xA0,
        revisions: &[40],
        bytes: 40,
        pointers: &[
            Pointer { offset: 8, length: Length::Header },
            Pointer { offset: 16, length: Length::Header },
            Pointer { offset: 24, length: Length::Header },
            Pointer { offset: 32, length: Length::Header },
        ],
    };
}

/// The adapter context in `NdisMSetMiniportAttributes`' attributes, when they are the ones that
/// have it.
pub fn adapter_context(source: &impl Domain, address: u64) -> Result<Option<u64>, Refusal> {
    let [kind, ..] = get::<4>(source, address)?;
    (kind == Shape::REGISTRATION.kind).then(|| get_u64(source, at(address, 8)?)).transpose()
}

/// The shape of what a driver passes to `NdisMSetMiniportAttributes`.
pub fn adapter_attributes(source: &impl Domain, address: u64) -> Result<&'static Shape, Refusal> {
    let [kind, ..] = get::<4>(source, address)?;
    [&Shape::REGISTRATION, &Shape::GENERAL, &Shape::OFFLOAD]
        .into_iter()
        .find(|shape| shape.kind == kind)
        .ok_or(Refusal::Unsupported)
}

struct Header {
    kind: u8,
    revision: u8,
    size: u16,
}

fn header(source: &impl Domain, address: u64) -> Result<Header, Refusal> {
    let [kind, revision, low, high] = get(source, address)?;
    let size = u16::from_le_bytes([low, high]);
    if size < HEADER_BYTES {
        return Err(Refusal::BadObject);
    }
    Ok(Header { kind, revision, size })
}

/// Space inside the room the caller set aside.
struct Room {
    next: u64,
    end: u64,
}

impl Room {
    fn take(&mut self, bytes: u64) -> Result<u64, Refusal> {
        let start = at(self.next, 7)? & !7;
        let end = at(start, bytes)?;
        if end > self.end {
            return Err(Refusal::NoRoom);
        }
        self.next = end;
        Ok(start)
    }
}

/// Copy the `shape` at `address` and all it points at to `to`, which is 8-byte aligned and has
/// `room` bytes. Returns how many were used.
///
/// The copy has every field the newest known revision has; those the source did not have are
/// zero. A newer source is presented as the newest known revision.
pub fn carry(
    shape: &Shape,
    source: &impl Domain,
    address: u64,
    target: &impl Domain,
    to: u64,
    room: u64,
) -> Result<u64, Refusal> {
    let mut header = header(source, address)?;
    if header.kind != shape.kind {
        return Err(Refusal::BadObject);
    }
    let known = shape.revisions.len() as u8;
    let newer = header.revision > known;
    header.revision = header.revision.min(known);
    let needed = match header.revision {
        0 => return Err(Refusal::BadRevision),
        revision => shape.revisions[usize::from(revision) - 1],
    };
    if header.size < needed {
        return Err(Refusal::BadObject);
    }
    header.size = if newer { needed } else { header.size.min(shape.bytes) };

    let mut space = Room { next: to, end: at(to, room)? };
    let object = space.take(shape.bytes.into())?;
    zero(target, object, shape.bytes.into())?;
    copy(source, address, target, object, header.size.into())?;
    let [low, high] = header.size.to_le_bytes();
    put(target, object, &[header.kind, header.revision, low, high])?;

    for pointer in shape.pointers {
        let slot = at(object, pointer.offset.into())?;
        let member = get_u64(target, slot)?;
        if member == 0 {
            continue;
        }
        let bytes = match pointer.length {
            Length::Fixed(bytes) => u64::from(bytes),
            Length::Field(offset) => get_u32(target, at(object, offset.into())?)?.into(),
            Length::Header => self::header(source, member)?.size.into(),
            Length::Resources => 8 + 20 * u64::from(get_u32(source, at(member, 4)?)?),
            Length::Unsupported => return Err(Refusal::Unsupported),
        };
        let place = if bytes == 0 { 0 } else { space.take(bytes)? };
        copy(source, member, target, place, bytes)?;
        put(target, slot, &place.to_le_bytes())?;
    }
    Ok(space.next - to)
}
