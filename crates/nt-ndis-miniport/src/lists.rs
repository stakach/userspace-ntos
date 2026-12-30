//! `NET_BUFFER_LIST`: frames to send, and frames received.
//!
//! The copy of a list has one MDL for each `NET_BUFFER`, over all of its data. The owner of the
//! original keeps its private fields to itself; only the status comes back.

use crate::{at, copy, get_u32, get_u64, put, zero, Domain, Refusal};

pub const LIST_BYTES: u64 = 384;
pub const NET_BUFFER_BYTES: u64 = 176;
/// The most `NET_BUFFER`s in a list that this bridge carries.
pub const MAX_BUFFERS: usize = 32;
/// A buffer in more pieces than this has a damaged MDL chain.
const MAX_MDLS: usize = 256;

const NEXT: u64 = 0;
const FIRST_BUFFER: u64 = 8;
const NBL_FLAGS: u64 = 128;
const FLAGS: u64 = 136;
const STATUS: u64 = 140;
const INFO: u64 = 144;
/// The out-of-band slots that hold a value: checksum, large send, 802.1Q, cancel ID, frame type,
/// hash value and hash kind. The others hold pointers of their owner.
const INFO_VALUES: [u64; 7] = [0, 2, 4, 5, 7, 8, 9];

const CURRENT_MDL: u64 = 8;
const CURRENT_MDL_OFFSET: u64 = 16;
const DATA_LENGTH: u64 = 24;
const MDL_CHAIN: u64 = 32;

const MDL_BYTES: u64 = 48;
const MDL_MAPPED_TO_SYSTEM_VA: u16 = 1;
const MDL_SOURCE_IS_NONPAGED_POOL: u16 = 4;

/// Where the copy of one `NET_BUFFER` keeps its MDL and its data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BufferPlace {
    pub mdl: u64,
    pub data: u64,
}

/// The list after `list`, or zero.
pub fn next_list(memory: &impl Domain, list: u64) -> Result<u64, Refusal> {
    get_u64(memory, at(list, NEXT)?)
}

pub fn link_list(memory: &impl Domain, list: u64, next: u64) -> Result<(), Refusal> {
    put(memory, at(list, NEXT)?, &next.to_le_bytes())
}

/// Write the data length of each `NET_BUFFER` of `list` to `lengths` and return their number.
pub fn buffer_lengths(
    memory: &impl Domain,
    list: u64,
    lengths: &mut [u32; MAX_BUFFERS],
) -> Result<usize, Refusal> {
    let mut count = 0;
    let mut buffer = get_u64(memory, at(list, FIRST_BUFFER)?)?;
    while buffer != 0 {
        let slot = lengths.get_mut(count).ok_or(Refusal::NoRoom)?;
        *slot = get_u32(memory, at(buffer, DATA_LENGTH)?)?;
        count += 1;
        buffer = get_u64(memory, at(buffer, NEXT)?)?;
    }
    Ok(count)
}

/// Copy `list` to `to`, which has room for [`LIST_BYTES`] and then [`NET_BUFFER_BYTES`] for each
/// buffer. `places` has one entry per buffer, each with room for an MDL and the buffer's data.
///
/// The copy is not linked to another list.
pub fn carry_list(
    source: &impl Domain,
    list: u64,
    target: &impl Domain,
    to: u64,
    places: &[BufferPlace],
) -> Result<(), Refusal> {
    zero(target, to, LIST_BYTES + NET_BUFFER_BYTES * places.len() as u64)?;
    copy(source, at(list, NBL_FLAGS)?, target, at(to, NBL_FLAGS)?, 4)?;
    copy(source, at(list, FLAGS)?, target, at(to, FLAGS)?, 4)?;
    copy(source, at(list, STATUS)?, target, at(to, STATUS)?, 4)?;
    for slot in INFO_VALUES {
        let info = INFO + slot * 8;
        copy(source, at(list, info)?, target, at(to, info)?, 8)?;
    }

    let mut original = get_u64(source, at(list, FIRST_BUFFER)?)?;
    let mut link = at(to, FIRST_BUFFER)?;
    let mut buffer = at(to, LIST_BYTES)?;
    for place in places {
        if original == 0 {
            return Err(Refusal::BadObject);
        }
        let length = get_u32(source, at(original, DATA_LENGTH)?)?;
        gather(source, original, length, target, place.data)?;
        write_mdl(target, *place, length)?;
        put(target, at(buffer, CURRENT_MDL)?, &place.mdl.to_le_bytes())?;
        put(target, at(buffer, MDL_CHAIN)?, &place.mdl.to_le_bytes())?;
        put(target, at(buffer, DATA_LENGTH)?, &u64::from(length).to_le_bytes())?;
        put(target, link, &buffer.to_le_bytes())?;
        link = at(buffer, NEXT)?;
        buffer = at(buffer, NET_BUFFER_BYTES)?;
        original = get_u64(source, at(original, NEXT)?)?;
    }
    if original != 0 {
        return Err(Refusal::BadObject);
    }
    Ok(())
}

/// Copy the status the miniport gave the copy at `from` to `list`.
pub fn complete_list(
    miniport: &impl Domain,
    from: u64,
    ndis: &impl Domain,
    list: u64,
) -> Result<(), Refusal> {
    copy(miniport, at(from, STATUS)?, ndis, at(list, STATUS)?, 4)
}

/// Give `list` a status its miniport never saw.
pub fn fail_list(ndis: &impl Domain, list: u64, status: i32) -> Result<(), Refusal> {
    put(ndis, at(list, STATUS)?, &status.to_le_bytes())
}

/// The most an MDL over `length` bytes needs, wherever they start in their page.
pub const fn mdl_bytes(length: u32) -> u64 {
    let pages = (length as u64 + 0xFFF).div_ceil(0x1000);
    MDL_BYTES + 8 * if pages == 0 { 1 } else { pages }
}

/// Copy the used data of `buffer`, from its current MDL on, to `to`.
fn gather(
    source: &impl Domain,
    buffer: u64,
    length: u32,
    target: &impl Domain,
    to: u64,
) -> Result<(), Refusal> {
    let mut mdl = get_u64(source, at(buffer, CURRENT_MDL)?)?;
    let mut offset = get_u32(source, at(buffer, CURRENT_MDL_OFFSET)?)?;
    let mut done = 0;
    for _ in 0..MAX_MDLS {
        if done == length {
            return Ok(());
        }
        if mdl == 0 {
            return Err(Refusal::BadObject);
        }
        let flags = get_u32(source, at(mdl, 8)?)? >> 16;
        let bytes = get_u32(source, at(mdl, 40)?)?;
        // A buffer may start past a whole MDL.
        let part = bytes.saturating_sub(offset).min(length - done);
        if part != 0 {
            if flags as u16 & (MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL) == 0 {
                return Err(Refusal::Unsupported);
            }
            let data = at(get_u64(source, at(mdl, 24)?)?, offset.into())?;
            copy(source, data, target, at(to, done.into())?, part.into())?;
        }
        offset = offset.saturating_sub(bytes);
        done += part;
        mdl = get_u64(source, mdl)?;
    }
    if done == length { Ok(()) } else { Err(Refusal::BadObject) }
}

/// The MDL of nonpaged memory at `place.data`.
fn write_mdl(memory: &impl Domain, place: BufferPlace, length: u32) -> Result<(), Refusal> {
    let page_offset = place.data & 0xFFF;
    let pages = (page_offset + u64::from(length)).div_ceil(0x1000);
    let size = u16::try_from(MDL_BYTES + pages * 8).map_err(|_| Refusal::NoRoom)?;
    zero(memory, place.mdl, MDL_BYTES)?;
    put(memory, at(place.mdl, 8)?, &size.to_le_bytes())?;
    let flags = MDL_MAPPED_TO_SYSTEM_VA | MDL_SOURCE_IS_NONPAGED_POOL;
    put(memory, at(place.mdl, 10)?, &flags.to_le_bytes())?;
    put(memory, at(place.mdl, 24)?, &place.data.to_le_bytes())?;
    put(memory, at(place.mdl, 32)?, &(place.data - page_offset).to_le_bytes())?;
    put(memory, at(place.mdl, 40)?, &length.to_le_bytes())?;
    put(memory, at(place.mdl, 44)?, &(page_offset as u32).to_le_bytes())
}
