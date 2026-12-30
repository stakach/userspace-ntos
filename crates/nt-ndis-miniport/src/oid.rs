//! `NDIS_OID_REQUEST`: `ndis.sys` asks, the miniport answers in the same structure.

use crate::{at, copy, get, get_u32, get_u64, put, zero, Domain, Refusal};

const KIND: u8 = 0x96;
const REVISION_1_BYTES: u16 = 236;
const BYTES: u64 = 248;

const TYPE: u64 = 4;
const BUFFER: u64 = 40;
/// The length of a query's or set's buffer, and what a method request passes in.
const LENGTH: u64 = 48;
const WRITTEN: u64 = 52;
const NEEDED: u64 = 56;
const METHOD_OUTPUT_LENGTH: u64 = 52;
const METHOD_WRITTEN: u64 = 60;
const METHOD_READ: u64 = 64;
const METHOD_NEEDED: u64 = 68;
/// The miniport's to use while it holds the request.
const MINIPORT_RESERVED: u64 = 200;
const SUPPORTED_REVISION: u64 = 232;

const SET: u32 = 1;
const METHOD: u32 = 12;

struct Request {
    kind: u32,
    buffer: u64,
    /// How much of the buffer the miniport may read or write.
    capacity: u32,
}

fn request(memory: &impl Domain, address: u64) -> Result<Request, Refusal> {
    let kind = get_u32(memory, at(address, TYPE)?)?;
    let length = get_u32(memory, at(address, LENGTH)?)?;
    Ok(Request {
        kind,
        buffer: get_u64(memory, at(address, BUFFER)?)?,
        capacity: if kind == METHOD {
            length.max(get_u32(memory, at(address, METHOD_OUTPUT_LENGTH)?)?)
        } else {
            length
        },
    })
}

/// How much room [`carry_oid_request`] needs for the request at `address`.
pub fn oid_request_bytes(source: &impl Domain, address: u64) -> Result<u64, Refusal> {
    let Request { buffer, capacity, .. } = request(source, address)?;
    Ok(BYTES + if buffer == 0 { 0 } else { u64::from(capacity) })
}

/// Copy the request at `address` and its buffer to `to`, which has `room` bytes. Returns how many
/// were used.
///
/// What `ndis.sys` keeps in the request for itself stays behind.
pub fn carry_oid_request(
    source: &impl Domain,
    address: u64,
    target: &impl Domain,
    to: u64,
    room: u64,
) -> Result<u64, Refusal> {
    let [kind, revision, low, high] = get(source, address)?;
    let size = u16::from_le_bytes([low, high]);
    if kind != KIND || size < REVISION_1_BYTES {
        return Err(Refusal::BadObject);
    }
    if revision == 0 {
        return Err(Refusal::BadRevision);
    }
    let Request { buffer, capacity, .. } = request(source, address)?;
    let used = oid_request_bytes(source, address)?;
    if used > room {
        return Err(Refusal::NoRoom);
    }
    zero(target, to, BYTES)?;
    copy(source, address, target, to, u64::from(size).min(BYTES))?;
    zero(target, at(to, 72)?, MINIPORT_RESERVED - 72)?;
    zero(target, at(to, MINIPORT_RESERVED)?, SUPPORTED_REVISION - MINIPORT_RESERVED)?;
    if buffer != 0 {
        let place = at(to, BYTES)?;
        copy(source, buffer, target, place, capacity.into())?;
        put(target, at(to, BUFFER)?, &place.to_le_bytes())?;
    }
    Ok(used)
}

/// Copy the miniport's answer from the copy at `from` back into the request at `address`: the
/// counts it filled in and, unless this is a set request, the buffer.
///
/// The buffer and its length come from the original, so nothing the miniport did to its copy
/// moves the write.
pub fn finish_oid_request(
    miniport: &impl Domain,
    from: u64,
    ndis: &impl Domain,
    address: u64,
) -> Result<(), Refusal> {
    let Request { kind, buffer, capacity } = request(ndis, address)?;
    if kind != SET && buffer != 0 {
        copy(miniport, at(from, BYTES)?, ndis, buffer, capacity.into())?;
    }
    let counts: &[u64] = if kind == METHOD {
        &[METHOD_WRITTEN, METHOD_READ, METHOD_NEEDED]
    } else {
        &[WRITTEN, NEEDED]
    };
    for &count in counts {
        copy(miniport, at(from, count)?, ndis, at(address, count)?, 4)?;
    }
    copy(miniport, at(from, SUPPORTED_REVISION)?, ndis, at(address, SUPPORTED_REVISION)?, 1)
}
