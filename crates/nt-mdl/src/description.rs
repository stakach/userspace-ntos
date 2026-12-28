//! What a driver's MDL says about itself before the registry knows it.
//!
//! `IoAllocateMdl` only fills in a descriptor in the driver's own pool. The registry takes a row
//! for it when the driver first asks for something that needs one: to build it, to lock its
//! pages, to bind it as a partial MDL.

use crate::{
    mdl_allocation_size, MdlError, MdlKey, MdlRegistry, MDL_OFF_BYTE_COUNT, MDL_OFF_BYTE_OFFSET,
    MDL_OFF_SIZE, MDL_OFF_START_VA, MDL_SIZE,
};

/// The range of an MDL and the bytes its descriptor has for it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MdlDescription {
    pub virtual_address: u64,
    pub byte_count: u32,
    /// `MDL.Size`: the header and the PFN slots behind it.
    pub allocated_bytes: u16,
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
        let required = mdl_allocation_size(virtual_address, byte_count)?;
        (required <= allocated_bytes && allocated_bytes <= i16::MAX as u16).then_some(Self {
            virtual_address,
            byte_count,
            allocated_bytes,
        })
    }
}

impl MdlRegistry {
    /// Make sure the MDL in pool block `storage_generation` has a row; true when it is new.
    /// A row it already has stays as it is, whatever the driver wrote into the descriptor since.
    pub fn adopt(
        &mut self,
        key: MdlKey,
        storage_generation: u64,
        describe: impl FnOnce() -> Option<MdlDescription>,
    ) -> Result<bool, MdlError> {
        if self
            .find_key(key)
            .is_some_and(|row| row.storage_generation == storage_generation)
        {
            return Ok(false);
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
