//! The registry path of a driver's service, which its entry routines receive.

const SERVICES: &str = "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\";

/// The `RegistryPath` of `DriverEntry`.
pub fn driver_registry_path(service: &str) -> impl Iterator<Item = u16> + Clone + '_ {
    SERVICES.encode_utf16().chain(service.encode_utf16())
}

/// The path `DllInitialize` receives: the service named after the image, its file name up to the
/// first dot, as `MmCallDllInitialize` builds it.
pub fn dll_initialize_registry_path(image: &str) -> impl Iterator<Item = u16> + Clone + '_ {
    driver_registry_path(image.split('.').next().unwrap_or(image))
}

/// The service that a registry path of [`driver_registry_path`] names.
pub fn driver_service_of_registry_path(path: &str) -> Option<&str> {
    let (services, service) = path.split_at_checked(SERVICES.len())?;
    (services.eq_ignore_ascii_case(SERVICES) && !service.is_empty() && !service.contains('\\'))
        .then_some(service)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;
    use alloc::vec::Vec;

    const KEY: &str = "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\";

    fn text(path: impl Iterator<Item = u16>) -> String {
        String::from_utf16(&path.collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn the_service_is_the_file_name_up_to_its_first_dot() {
        assert_eq!(text(dll_initialize_registry_path("wdfldr.sys")), String::from(KEY) + "wdfldr");
        assert_eq!(text(dll_initialize_registry_path("a.b.sys")), String::from(KEY) + "a");
        assert_eq!(text(dll_initialize_registry_path("noext")), String::from(KEY) + "noext");
    }

    #[test]
    fn a_service_name_is_kept_whole_and_comes_back() {
        let path = text(driver_registry_path("My.Driver"));
        assert_eq!(path, String::from(KEY) + "My.Driver");
        assert_eq!(driver_service_of_registry_path(&path), Some("My.Driver"));
        let upper = KEY.to_ascii_uppercase() + "Wdf01000";
        assert_eq!(driver_service_of_registry_path(&upper), Some("Wdf01000"));
    }

    #[test]
    fn another_path_names_no_service() {
        for path in ["", "Wdf01000", KEY, &(String::from(KEY) + "a\\Parameters"), "\\Registry\\é"] {
            assert_eq!(driver_service_of_registry_path(path), None, "{path}");
        }
    }
}
