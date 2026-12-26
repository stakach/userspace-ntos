//! The registry path `DllInitialize` receives.

const SERVICES: &str = "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\";

/// The service key named after an image: its file name up to the first dot, as
/// `MmCallDllInitialize` builds it.
pub fn dll_initialize_registry_path(image: &str) -> impl Iterator<Item = u16> + '_ {
    let service = image.split('.').next().unwrap_or(image);
    SERVICES.encode_utf16().chain(service.encode_utf16())
}

#[cfg(test)]
mod tests {
    use super::dll_initialize_registry_path;
    use alloc::string::String;
    use alloc::vec::Vec;

    fn path(image: &str) -> String {
        String::from_utf16(&dll_initialize_registry_path(image).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn the_service_is_the_file_name_up_to_its_first_dot() {
        let key = "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\";
        assert_eq!(path("wdfldr.sys"), String::from(key) + "wdfldr");
        assert_eq!(path("a.b.sys"), String::from(key) + "a");
        assert_eq!(path("noext"), String::from(key) + "noext");
    }
}
