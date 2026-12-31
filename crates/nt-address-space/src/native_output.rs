//! Native parameter capture and ordered output stores. The caller owns operation status and
//! decides whether a late output exception is reported; publication never rolls back VM state.

use crate::copy::{
    probe_write_scalar, probe_write_user_range, MemoryCopyFailure, WriteProbeMemory,
};
use crate::status_block::StatusBlock;

pub trait VmOutputMemory: WriteProbeMemory {
    fn write_bytes(&mut self, address: u64, bytes: &[u8]) -> Result<(), u32>;
}

pub use nt_io_completion::{file_create_output_plan, FileCreateOutputPlan};

/// Publish a finalized CREATE/OPEN result without changing the already committed handle owner.
/// The first output failure stops stores and preserves its exact origin and accepted prefix.
pub fn publish_file_create_result_checked(
    file_handle: u64,
    iosb: u64,
    handle: u64,
    status: u32,
    information: u64,
    mut write_bytes: impl FnMut(u64, &[u8]) -> Result<(), MemoryCopyFailure>,
) -> Result<(), MemoryCopyFailure> {
    match file_create_output_plan(status) {
        FileCreateOutputPlan::None => Ok(()),
        FileCreateOutputPlan::IoStatus => {
            publish_file_io_status_checked(iosb, status, information, write_bytes)
        }
        FileCreateOutputPlan::HandleAndIoStatus => {
            file_handle.checked_add(7)
                .ok_or(MemoryCopyFailure::UserFault(crate::STATUS_ACCESS_VIOLATION))?;
            write_bytes(file_handle, &handle.to_le_bytes())?;
            publish_file_io_status_checked(iosb, status, information, write_bytes)
        }
    }
}

/// Publish an IO_STATUS_BLOCK with Status as the final completion indicator. Information
/// precedes a release fence and the four-byte Status store; the union padding is untouched.
/// `iosb` is a [`StatusBlock`] word; a 32-bit block gets the low half of Information.
/// Address-space admission belongs to the memory backend. Overflow is rejected before any store,
/// and the first backend error stops publication without rolling back an accepted Information.
/// A caller retaining the immutable terminal result may retry this sequence after a store failure.
pub fn publish_file_io_status(
    memory: &mut impl VmOutputMemory,
    iosb: u64,
    status: u32,
    information: u64,
) -> Result<(), u32> {
    publish_file_io_status_checked(iosb, status, information, |address, bytes| {
        memory
            .write_bytes(address, bytes)
            .map_err(MemoryCopyFailure::Retry)
    })
    .map_err(MemoryCopyFailure::status)
}

/// Ordered publication with the backend's exact failure origin retained. Overflow is a user
/// address fault; an accepted Information store remains accepted if the Status store fails.
pub fn publish_file_io_status_checked(
    iosb: u64,
    status: u32,
    information: u64,
    mut write_bytes: impl FnMut(u64, &[u8]) -> Result<(), MemoryCopyFailure>,
) -> Result<(), MemoryCopyFailure> {
    let block = StatusBlock::from_word(iosb);
    let (address, half) = (block.address(), block.bytes() / 2);
    address
        .checked_add(block.bytes() - 1)
        .ok_or(MemoryCopyFailure::UserFault(crate::STATUS_ACCESS_VIOLATION))?;
    write_bytes(address + half, &information.to_le_bytes()[..half as usize])?;
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
    write_bytes(address, &status.to_le_bytes())
}

/// Admit file I/O before event reset or dispatch. The full (possibly unaligned) IOSB is captured
/// before its self-write; a read destination is probed only after that scalar succeeds.
pub fn probe_file_io_output(
    memory: &mut impl WriteProbeMemory,
    iosb: u64,
    read_buffer: Option<(u64, u64)>,
    user_limit: u64,
) -> Result<(), u32> {
    if iosb == 0 {
        return Err(crate::STATUS_ACCESS_VIOLATION);
    }
    match StatusBlock::from_word(iosb) {
        StatusBlock::Native(address) => probe_write_scalar::<16>(memory, address, user_limit)?,
        StatusBlock::Compat(address) => {
            probe_write_scalar::<8>(memory, u64::from(address), user_limit)?;
        }
    }
    if let Some((address, length)) = read_buffer {
        if address == 0 && length != 0 {
            return Err(crate::STATUS_ACCESS_VIOLATION);
        }
        probe_write_user_range(memory, address, length, user_limit)?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub struct VmRangeOutput {
    pub base_pointer: u64,
    pub size_pointer: u64,
}

fn read_u64(memory: &mut impl VmOutputMemory, address: u64) -> Result<u64, u32> {
    memory.read_scalar::<8>(address).map(u64::from_le_bytes)
}

impl VmRangeOutput {
    fn probe(
        self,
        memory: &mut impl VmOutputMemory,
        old_protection: Option<u64>,
        user_limit: u64,
    ) -> Result<(), u32> {
        probe_write_scalar::<8>(memory, self.base_pointer, user_limit)?;
        probe_write_scalar::<8>(memory, self.size_pointer, user_limit)?;
        if let Some(address) = old_protection {
            probe_write_scalar::<4>(memory, address, user_limit)?;
        }
        Ok(())
    }

    /// Probe all outputs before capturing either input. Scalar pointers may be unaligned.
    pub fn capture(
        self,
        memory: &mut impl VmOutputMemory,
        old_protection: Option<u64>,
        user_limit: u64,
    ) -> Result<(u64, u64), u32> {
        self.probe(memory, old_protection, user_limit)?;
        self.read(memory)
    }

    fn read(self, memory: &mut impl VmOutputMemory) -> Result<(u64, u64), u32> {
        Ok((
            read_u64(memory, self.base_pointer)?,
            read_u64(memory, self.size_pointer)?,
        ))
    }

    /// NT publishes size before base and exits the store sequence at its first exception.
    pub fn publish(
        self,
        memory: &mut impl VmOutputMemory,
        base: u64,
        size: u64,
    ) -> Result<(), u32> {
        memory.write_bytes(self.size_pointer, &size.to_le_bytes())?;
        memory.write_bytes(self.base_pointer, &base.to_le_bytes())
    }

    /// Protection may have changed the output pages themselves. Reprobe every scalar before
    /// publishing size, base, then OldProtect, without restoring the completed protection change.
    pub fn publish_protection(
        self,
        memory: &mut impl VmOutputMemory,
        base: u64,
        size: u64,
        old_protection: (u64, u32),
        user_limit: u64,
    ) -> Result<(), u32> {
        self.probe(memory, Some(old_protection.0), user_limit)?;
        self.publish(memory, base, size)?;
        memory.write_bytes(old_protection.0, &old_protection.1.to_le_bytes())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct VmFlushOutput {
    pub range: VmRangeOutput,
    pub iosb: u64,
}

impl VmFlushOutput {
    /// Probe the full IO_STATUS_BLOCK before capturing either range input.
    pub fn capture(
        self,
        memory: &mut impl VmOutputMemory,
        user_limit: u64,
    ) -> Result<(u64, u64), u32> {
        self.range.probe(memory, None, user_limit)?;
        probe_write_scalar::<16>(memory, self.iosb, user_limit)?;
        self.range.read(memory)
    }

    /// Completed writeback is retained even if an output faults. Stop the store sequence at that
    /// fault; never retry later fields or replace the operation's status.
    pub fn publish(
        self,
        memory: &mut impl VmOutputMemory,
        base: u64,
        size: u64,
        status: u32,
        information: u64,
    ) -> u32 {
        if self.range.publish(memory, base, size).is_ok() {
            let mut iosb = [0; 16];
            iosb[..4].copy_from_slice(&status.to_le_bytes());
            iosb[8..].copy_from_slice(&information.to_le_bytes());
            let _ = memory.write_bytes(self.iosb, &iosb);
        }
        status
    }
}

#[derive(Clone, Copy, Debug)]
pub struct VmBasicQueryOutput {
    pub information: u64,
    pub length: u64,
    pub return_length: u64,
}

impl VmBasicQueryOutput {
    /// Basic information validates its minimum length before probing the entire caller buffer.
    pub fn probe(self, memory: &mut impl VmOutputMemory, user_limit: u64) -> Result<(), u32> {
        if self.length < crate::MEMORY_BASIC_INFORMATION_X64_SIZE as u64 {
            return Err(0xC000_0004); // STATUS_INFO_LENGTH_MISMATCH
        }
        if self.information & 7 != 0 {
            return Err(0x8000_0002); // STATUS_DATATYPE_MISALIGNMENT
        }
        probe_write_user_range(memory, self.information, self.length, user_limit)?;
        if self.return_length != 0 {
            probe_write_scalar::<8>(memory, self.return_length, user_limit)?;
        }
        Ok(())
    }

    /// A failed information store is reported; a failed optional length store after a complete
    /// information result does not change success (NT5 queryvm's Found boundary).
    pub fn publish(
        self,
        memory: &mut impl VmOutputMemory,
        information: &[u8; crate::MEMORY_BASIC_INFORMATION_X64_SIZE],
    ) -> Result<(), u32> {
        memory.write_bytes(self.information, information)?;
        if self.return_length != 0 {
            let length = crate::MEMORY_BASIC_INFORMATION_X64_SIZE as u64;
            let _ = memory.write_bytes(self.return_length, &length.to_le_bytes());
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "native_output_tests.rs"]
mod tests;
