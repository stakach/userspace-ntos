//! `NtQueryLicenseValue`: the product policy kept in the SYSTEM hive.

use super::*;

const PRODUCT_OPTIONS: &str = r"\Registry\Machine\System\CurrentControlSet\Control\ProductOptions";
const REG_BINARY: u32 = 3;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;

impl ExecNtHandler {
    /// NtQueryLicenseValue(*ValueName, *Type, Data, DataSize, *ResultDataSize). A buffer that is
    /// too small still learns the type and the size.
    pub(super) unsafe fn nt_query_license_value(&mut self, args: &[u64]) -> u32 {
        match self.query_license_value(args) {
            Ok(status) | Err(status) => status,
        }
    }

    unsafe fn query_license_value(&mut self, args: &[u64]) -> Result<u32, u32> {
        let (name, value_type, data) = (args[0], args[1], args[2]);
        let (capacity, result_length) = (nt_ulong_arg(args[3]) as usize, args[4]);
        if name == 0 || result_length == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let name = self.capture_registry_value_name(name)?;
        if name.is_empty() {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let _transient = allocator::enter_transient();
        let options = config_manager_query_system_hive_key(PRODUCT_OPTIONS)
            .map_err(|status| status as u32)?;
        let value = options
            .values
            .iter()
            .find(|value| value.name.eq_ignore_ascii_case("ProductPolicy"))
            .filter(|value| value.value_type == REG_BINARY)
            .and_then(|value| nt_config_abi::license_policy::license_value(&value.data, &name))
            .ok_or(STATUS_OBJECT_NAME_NOT_FOUND)?;
        let fits = value.data.len() <= capacity;
        if fits && !value.data.is_empty() {
            self.process_memory_write_status(self.pi, data, value.data)?;
        }
        if value_type != 0 {
            let bytes = value.value_type.to_le_bytes();
            self.process_memory_write_status(self.pi, value_type, &bytes)?;
        }
        let length = (value.data.len() as u32).to_le_bytes();
        self.process_memory_write_status(self.pi, result_length, &length)?;
        Ok(if fits { 0 } else { STATUS_BUFFER_TOO_SMALL })
    }
}
