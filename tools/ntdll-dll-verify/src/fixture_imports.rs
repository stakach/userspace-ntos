//! Shared build-only PE gate for isolated native fixtures with actual DLL imports.
use nt_pe_loader::{
    module_namespace::{self, ImageExports, Symbol},
    ImportRef, PeFile,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, path::Path};

pub(crate) type ImportContract = BTreeSet<(&'static str, &'static str)>;

pub(crate) fn process_receipt_contract() -> ImportContract {
    [
        ("ntdll.dll", "NtDisplayString"),
        ("ntdll.dll", "NtQueryInformationProcess"),
        ("ntdll.dll", "NtTerminateProcess"),
    ]
    .into_iter()
    .collect()
}

pub(crate) fn registry_run_contract() -> ImportContract {
    let mut imports = process_receipt_contract();
    for name in ["NtCreateKey", "NtSetValueKey", "NtQueryValueKey", "NtClose"] {
        imports.insert(("ntdll.dll", name));
    }
    imports
}

pub(crate) fn class_output_contract() -> ImportContract {
    let mut imports = process_receipt_contract();
    imports.insert(("win32u.dll", "NtUserGetForegroundWindow"));
    imports.insert(("win32u.dll", "NtUserGetClassName"));
    imports
}

fn require(condition: bool, message: &str) -> Result<(), String> {
    condition.then_some(()).ok_or_else(|| message.to_owned())
}

struct ExactImports {
    expected: BTreeSet<(String, String)>,
    seen: BTreeSet<(String, String)>,
    slots: BTreeSet<u32>,
}

impl ExactImports {
    fn new(contract: &ImportContract) -> Self {
        Self {
            expected: contract
                .iter()
                .map(|(module, name)| (module.to_string(), name.to_string()))
                .collect(),
            seen: BTreeSet::new(),
            slots: BTreeSet::new(),
        }
    }

    fn admit(&mut self, module: &str, name: &str, slot: u32) -> Result<(), String> {
        let symbol = (module.to_owned(), name.to_owned());
        require(self.expected.contains(&symbol), "unexpected fixture import")?;
        require(self.seen.insert(symbol), "duplicate import")?;
        require(self.slots.insert(slot), "duplicate IAT slot")
    }

    fn finish(self) -> Result<(), String> {
        require(
            self.seen == self.expected,
            "fixture imports differ from exact declared contract",
        )
    }
}

pub(crate) fn verify_fixture(
    label: &str,
    exe_path: &Path,
    subsystem: u16,
    contract: &ImportContract,
    dll_paths: &[(&str, &Path)],
) -> Result<(), String> {
    let exe_bytes = std::fs::read(exe_path).map_err(|error| error.to_string())?;
    let exe = PeFile::parse(&exe_bytes).map_err(|error| format!("fixture: {error:?}"))?;
    require(
        exe.headers().machine == 0x8664 && exe.headers().magic == 0x20b,
        "AMD64 PE32+ fixture",
    )?;
    require(
        exe.headers().is_executable() && exe.headers().characteristics & 0x2000 == 0,
        "fixture must be an executable",
    )?;
    require(exe.subsystem() == subsystem, "incorrect subsystem")?;
    require(
        exe.subsystem_version() == (5, 2),
        "NT 5.2 subsystem contract",
    )?;
    require(
        exe.entry_point_rva() != 0
            && exe.protection_at(exe.entry_point_rva()).executable()
            && exe.bytes_at_rva(exe.entry_point_rva(), 1).is_some(),
        "file-backed executable entry",
    )?;
    require(!exe.has_tls_directory(), "unexpected fixture TLS startup")?;
    let delay = exe.headers().data_directory(13);
    require(
        delay.virtual_address == 0 && delay.size == 0,
        "unexpected delay imports",
    )?;
    require(
        exe.headers().characteristics & 1 == 0,
        "relocations must not be stripped",
    )?;

    let dll_bytes: Vec<_> = dll_paths
        .iter()
        .map(|(_, path)| std::fs::read(path).map_err(|error| error.to_string()))
        .collect::<Result<_, _>>()?;
    let dlls: Vec<_> = dll_bytes
        .iter()
        .map(|bytes| PeFile::parse(bytes).map_err(|error| format!("DLL: {error:?}")))
        .collect::<Result<_, _>>()?;
    let mut exports = Vec::new();
    let mut dependency_names = BTreeSet::new();
    for (index, dll) in dlls.iter().enumerate() {
        let name = dll_paths[index].0;
        require(
            dependency_names.insert(name),
            "duplicate actual DLL dependency",
        )?;
        require(
            dll.headers().machine == 0x8664
                && dll.headers().magic == 0x20b
                && dll.headers().characteristics & 0x2000 != 0,
            "actual import dependency must be AMD64 DLL",
        )?;
        let base = 0x5000_0000 + (index as u64) * 0x1000_0000;
        require(
            base != dll.image_base(),
            "actual DLL must map at nonpreferred base",
        )?;
        let mapped = dll
            .map(base)
            .map_err(|error| format!("actual DLL map: {error:?}"))?;
        exports.push(
            ImageExports::from_mapped(name, base, &mapped.bytes)
                .map_err(|error| format!("actual DLL exports: {error:?}"))?,
        );
    }

    let fixture_base = exe
        .image_base()
        .checked_add(0x20_0000)
        .ok_or("fixture base overflow")?;
    let mut mapped = exe
        .map(fixture_base)
        .map_err(|error| format!("fixture map: {error:?}"))?;
    let mut imports = ExactImports::new(contract);
    for library in exe
        .imports()
        .map_err(|error| format!("fixture imports: {error:?}"))?
    {
        let leaf = module_namespace::module_leaf(&library.name)
            .map_err(|error| format!("module: {error:?}"))?;
        require(
            dependency_names.contains(leaf.as_str()),
            "unexpected import library",
        )?;
        require(
            !library.functions.is_empty(),
            "empty fixture import library",
        )?;
        for import in library.functions {
            let ImportRef::ByName {
                name, iat_slot_rva, ..
            } = import
            else {
                return Err("ordinal fixture import".into());
            };
            imports.admit(&leaf, &name, iat_slot_rva)?;
            let address = module_namespace::resolve(&exports, &leaf, &Symbol::Name(name.clone()))
                .map_err(|error| format!("actual dependency {leaf}!{name}: {error:?}"))?;
            let (index, owner) = exports
                .iter()
                .enumerate()
                .find(|(_, image)| {
                    address >= image.base && address < image.base + u64::from(image.size)
                })
                .ok_or("resolved address lacks actual DLL owner")?;
            let rva = (address - owner.base) as u32;
            require(
                dlls[index].protection_at(rva).executable()
                    && dlls[index].bytes_at_rva(rva, 1).is_some(),
                "import must resolve to actual executable DLL code",
            )?;
            mapped
                .patch_iat(iat_slot_rva, address)
                .map_err(|error| format!("IAT: {error:?}"))?;
            require(
                mapped
                    .u64_at_rva(iat_slot_rva)
                    .map_err(|error| format!("IAT read: {error:?}"))?
                    == address,
                "IAT readback mismatch",
            )?;
        }
    }
    imports.finish()?;
    println!("PASS static {label} fixture: actual DLL resolution and nonpreferred IAT binding");
    println!("fixture SHA256 {:x}", Sha256::digest(&exe_bytes));
    for ((name, _), bytes) in dll_paths.iter().zip(&dll_bytes) {
        println!("{name} SHA256 {:x}", Sha256::digest(bytes));
    }
    println!("Guest execution, process cleanup and desktop acceptance have NOT been run.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_imports_reject_missing_extra_and_duplicate_bindings() {
        let expected = [
            ("ntdll.dll", "NtDisplayString"),
            ("win32u.dll", "NtGdiCombineTransform"),
        ]
        .into_iter()
        .collect();
        let mut missing = ExactImports::new(&expected);
        missing
            .admit("ntdll.dll", "NtDisplayString", 0x100)
            .unwrap();
        assert!(missing.finish().is_err());

        let mut extra = ExactImports::new(&expected);
        assert!(extra.admit("ntdll.dll", "NtClose", 0x100).is_err());

        let mut duplicate = ExactImports::new(&expected);
        duplicate
            .admit("ntdll.dll", "NtDisplayString", 0x100)
            .unwrap();
        assert!(duplicate
            .admit("ntdll.dll", "NtDisplayString", 0x108)
            .is_err());
        assert!(duplicate
            .admit("win32u.dll", "NtGdiCombineTransform", 0x100)
            .is_err());

        let mut valid = ExactImports::new(&expected);
        valid.admit("ntdll.dll", "NtDisplayString", 0x100).unwrap();
        valid
            .admit("win32u.dll", "NtGdiCombineTransform", 0x108)
            .unwrap();
        assert!(valid.finish().is_ok());
    }
}
