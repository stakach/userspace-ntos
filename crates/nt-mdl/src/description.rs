//! What a driver's MDL says about itself before the registry knows it.
//!
//! `IoAllocateMdl` only fills in a descriptor in the driver's own pool. The registry takes a row
//! for it when the driver first asks for something that needs one: to build it, to lock its
//! pages, to bind it as a partial MDL.

use crate::{
    mdl_allocation_size, MdlError, MdlKey, MdlRegistry, MDL_OFF_BYTE_COUNT, MDL_OFF_BYTE_OFFSET,
    MDL_OFF_FLAGS, MDL_OFF_SIZE, MDL_OFF_START_VA, MDL_PAGES_LOCKED, MDL_PARTIAL, MDL_SIZE,
};

/// The range of an MDL and the bytes its descriptor has for it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MdlDescription {
    pub virtual_address: u64,
    pub byte_count: u32,
    /// `MDL.Size`: the header and the PFN slots behind it.
    pub allocated_bytes: u16,
    /// Neither locked nor part of another MDL: the range is the one the driver wrote last.
    pub follows_header: bool,
}

impl MdlDescription {
    /// Read a descriptor's header. None when it has no room for the range it names. The caller
    /// checks that `allocated_bytes` lie inside the block that holds the descriptor.
    pub fn read(mdl: &[u8; MDL_SIZE]) -> Option<Self> {
        let at =
            |offset: u64| u32::from_le_bytes(core::array::from_fn(|i| mdl[offset as usize + i]));
        let start = u64::from(at(MDL_OFF_START_VA)) | u64::from(at(MDL_OFF_START_VA + 4)) << 32;
        let (offset, byte_count) = (at(MDL_OFF_BYTE_OFFSET), at(MDL_OFF_BYTE_COUNT));
        if start & 0xfff != 0 || offset > 0xfff {
            return None;
        }
        let virtual_address = start | u64::from(offset);
        let allocated_bytes = at(MDL_OFF_SIZE) as u16;
        let flags = at(MDL_OFF_FLAGS) as i16;
        let required = mdl_allocation_size(virtual_address, byte_count)?;
        (required <= allocated_bytes && allocated_bytes <= i16::MAX as u16).then_some(Self {
            virtual_address,
            byte_count,
            allocated_bytes,
            follows_header: flags & (MDL_PAGES_LOCKED | MDL_PARTIAL) == 0,
        })
    }
}

impl MdlRegistry {
    /// Make sure the MDL in pool block `storage_generation` has a row; true when the row is new
    /// or names another range now. A driver may keep one MDL and use `MmInitializeMdl` on it
    /// before each transfer. A row that is in use stays as it is, and so does one of locked pages
    /// or of a partial MDL, whatever the driver wrote into the descriptor.
    pub fn adopt(
        &mut self,
        key: MdlKey,
        storage_generation: u64,
        describe: impl FnOnce() -> Option<MdlDescription>,
    ) -> Result<bool, MdlError> {
        if let Some(row) = self
            .find_key(key)
            .filter(|row| row.storage_generation == storage_generation)
        {
            let known = (row.virtual_address, row.byte_count);
            return match describe()
                .filter(|new| new.follows_header && (new.virtual_address, new.byte_count) != known)
            {
                None => Ok(false),
                Some(new) => match self.describe_key(
                    key,
                    new.virtual_address,
                    new.byte_count,
                    Some(new.allocated_bytes),
                ) {
                    Ok(()) => Ok(true),
                    Err(MdlError::ActiveMappings | MdlError::ActiveReadLeases) => Ok(false),
                    Err(error) => Err(error),
                },
            };
        }
        let description = describe().ok_or(MdlError::InvalidDescriptor)?;
        let id = self.register(
            key,
            storage_generation,
            description.virtual_address,
            description.byte_count,
        )?;
        let row = self.find_mut(id).ok_or(MdlError::StaleId)?;
        row.allocated_bytes = Some(description.allocated_bytes);
        Ok(true)
    }
}
