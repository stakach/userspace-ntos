//! `LdrSystemDllInitBlock` of the 64-bit `ntdll`, and its copy in the 32-bit one. The tests are in
//! the module; its crate does not build for the host.

#[path = "../../nt-ntdll-dll/src/loader_init_block.rs"]
#[allow(dead_code, non_upper_case_globals)]
mod loader_init_block;
