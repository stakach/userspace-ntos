//! `NtQueryMultipleValueKey`: several values of one key in one consistent read.

use super::*;
use nt_config_abi::multiple_values::{
    MultipleValueLayout, ENTRY_BYTES, ENTRY_RESULT_OFFSET, MAXIMUM_VALUES,
};

impl ExecNtHandler {
    pub(super) unsafe fn nt_query_multiple_value_key(&mut self, args: &[u64]) -> u32 {
        match self.query_multiple_values(args) {
            Ok(status) | Err(status) => status,
        }
    }

    /// NtQueryMultipleValueKey(KeyHandle, *ValueEntries, EntryCount, ValueBuffer, *BufferLength,
    /// *RequiredBufferLength). Nothing is written until every value has been read.
    unsafe fn query_multiple_values(&mut self, args: &[u64]) -> Result<u32, u32> {
        const KEY_QUERY_VALUE: u32 = 0x0001;
        const STATUS_BUFFER_OVERFLOW: u32 = 0x8000_0005;
        let (entries, count, buffer) = (args[1], nt_ulong_arg(args[2]), args[3]);
        let (length_pointer, required_pointer) = (args[4], args[5]);

        let key = self.resolve_registry_key(args[0], KEY_QUERY_VALUE)?;
        if count > MAXIMUM_VALUES {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        }
        let _transient = allocator::enter_transient();
        let mut layout = MultipleValueLayout::new(self.capture_user_u32(length_pointer)?);
        let mut data = alloc::vec::Vec::new();
        let mut results = alloc::vec::Vec::new();
        for index in 0..u64::from(count) {
            let entry = entries
                .checked_add(index * ENTRY_BYTES)
                .ok_or(nt_address_space::STATUS_ACCESS_VIOLATION)?;
            let name = self.capture_user_u64(entry)?;
            let name = registry_value_key_name(&self.capture_registry_value_name(name)?);
            let result = self
                .registry_value_with_result(key, &name, |value_type, value| -> Result<_, u32> {
                    let length =
                        u32::try_from(value.len()).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                    let Some(offset) = layout.place(length).ok_or(STATUS_INSUFFICIENT_RESOURCES)?
                    else {
                        return Ok(None);
                    };
                    let end = offset as usize + value.len();
                    data.try_reserve(end - data.len())
                        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                    data.resize(offset as usize, 0);
                    data.extend_from_slice(value);
                    Ok(Some([length, offset, value_type]))
                })?
                .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)??;
            if let Some(result) = result {
                results.try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                results.push((entry + ENTRY_RESULT_OFFSET, result));
            }
        }

        if !data.is_empty() {
            self.process_memory_write_status(self.pi, buffer, &data)?;
        }
        for (address, result) in results {
            let mut bytes = [0; 12];
            for (field, value) in bytes.chunks_exact_mut(4).zip(result) {
                field.copy_from_slice(&value.to_le_bytes());
            }
            self.process_memory_write_status(self.pi, address, &bytes)?;
        }
        self.process_memory_write_status(self.pi, length_pointer, &layout.used().to_le_bytes())?;
        if required_pointer != 0 {
            let required = layout.required().to_le_bytes();
            self.process_memory_write_status(self.pi, required_pointer, &required)?;
        }
        Ok(if layout.overflowed() { STATUS_BUFFER_OVERFLOW } else { 0 })
    }
}
