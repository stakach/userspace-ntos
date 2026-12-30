//! The structures an NDIS 6 miniport and `ndis.sys` hand each other.
//!
//! The two run in different address spaces. What one of them passes by pointer is copied into
//! memory of the other, with every pointer in it changed to where its target now is. The caller
//! decides where the copies live and for how long; this crate decides what is in them.
//!
//! Offsets and sizes are those of the Windows 10.0.28000 `ndis.h` for AMD64.
#![no_std]

extern crate alloc;

mod calls;
mod contexts;
mod handlers;
mod lists;
mod object;
mod oid;

pub use calls::Argument;
pub use contexts::{ContextKind, Contexts, Miniport};
pub use handlers::{DriverHandler, InterruptHandler};
pub use lists::{
    buffer_lengths, carry_list, complete_list, fail_list, link_list, mdl_bytes, next_list, BufferPlace,
    LIST_BYTES, MAX_BUFFERS, NET_BUFFER_BYTES,
};
pub use object::{adapter_attributes, adapter_context, carry, Shape};
pub use oid::{carry_oid_request, finish_oid_request, oid_request_bytes};

/// The memory of one address space.
pub trait Domain {
    /// Fill `into` from `address`. `false` when any of it cannot be read.
    fn read(&self, address: u64, into: &mut [u8]) -> bool;
    /// Store `from` at `address`. `false` when any of it cannot be written.
    fn write(&self, address: u64, from: &[u8]) -> bool;
}

/// Why a structure was not carried across.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// A pointer leads to memory its owner cannot use.
    BadAddress,
    /// The header names another structure, or a size smaller than its revision needs.
    BadObject,
    BadRevision,
    /// The structure asks for something this bridge does not do.
    Unsupported,
    /// It does not fit the memory set aside for the copy.
    NoRoom,
}

impl Refusal {
    /// The `NDIS_STATUS` that tells the caller.
    pub const fn status(self) -> i32 {
        (match self {
            Self::BadAddress => 0xC000_000Du32, // NDIS_STATUS_INVALID_PARAMETER
            Self::BadObject => 0xC001_0005,     // NDIS_STATUS_BAD_CHARACTERISTICS
            Self::BadRevision => 0xC001_0004,   // NDIS_STATUS_BAD_VERSION
            Self::Unsupported => 0xC000_00BB,   // NDIS_STATUS_NOT_SUPPORTED
            Self::NoRoom => 0xC000_009A,        // NDIS_STATUS_RESOURCES
        }) as i32
    }
}

fn get<const N: usize>(memory: &impl Domain, address: u64) -> Result<[u8; N], Refusal> {
    let mut bytes = [0; N];
    memory
        .read(address, &mut bytes)
        .then_some(bytes)
        .ok_or(Refusal::BadAddress)
}

fn get_u32(memory: &impl Domain, address: u64) -> Result<u32, Refusal> {
    get(memory, address).map(u32::from_le_bytes)
}

fn get_u64(memory: &impl Domain, address: u64) -> Result<u64, Refusal> {
    get(memory, address).map(u64::from_le_bytes)
}

fn put(memory: &impl Domain, address: u64, bytes: &[u8]) -> Result<(), Refusal> {
    memory
        .write(address, bytes)
        .then_some(())
        .ok_or(Refusal::BadAddress)
}

fn copy(
    source: &impl Domain,
    from: u64,
    target: &impl Domain,
    to: u64,
    length: u64,
) -> Result<(), Refusal> {
    let mut chunk = [0u8; 256];
    let mut done = 0;
    while done < length {
        let part = (length - done).min(chunk.len() as u64);
        let bytes = &mut chunk[..part as usize];
        if !source.read(at(from, done)?, bytes) || !target.write(at(to, done)?, bytes) {
            return Err(Refusal::BadAddress);
        }
        done += part;
    }
    Ok(())
}

fn zero(memory: &impl Domain, address: u64, length: u64) -> Result<(), Refusal> {
    let chunk = [0u8; 64];
    let mut done = 0;
    while done < length {
        let part = (length - done).min(chunk.len() as u64);
        put(memory, at(address, done)?, &chunk[..part as usize])?;
        done += part;
    }
    Ok(())
}

fn at(address: u64, offset: u64) -> Result<u64, Refusal> {
    address.checked_add(offset).ok_or(Refusal::BadAddress)
}
