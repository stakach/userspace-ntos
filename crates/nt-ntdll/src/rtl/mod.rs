//! The `Rtl*` surface — real userspace library code that runs in-process (strings, conversion,
//! integers, time, GUID, path, status, random, bitmap, heap, sync primitives).
//!
//! The `Rtl*` functions are *not* syscall stubs; they are pure(-ish) library routines. Wherever an
//! impl already exists host-tested elsewhere we **re-export** it (`nt-compat-exports::rtl` for the
//! string core, `nt-kernel-exec::rtl_bitmap` for the bitmap primitives) rather than reimplement;
//! the rest is authored here as Category-A pure logic. The load-bearing subsystems — the heap
//! ([`crate::heap`]) and the critical-section / SRW sync primitives ([`crate::sync`]) — live in
//! their own top-level modules.
//!
//! Step 2b lands the bulk of the 244-entry `Rtl*` surface. See `ntdll_plan.md` for the categorised
//! coverage (A pure / A' CRT / B heap / C sync).

mod acl_builder;
pub mod activation;
pub mod activation_dependency;
pub mod activation_manifest;
pub mod activation_query;
pub mod activation_redirection;
pub mod activation_section;
pub mod activation_settings;
pub mod atom;
pub mod barrier;
pub use nt_compat_exports::avl_table;
pub mod bitmap;
pub mod caller_token;
pub use nt_rtl::{compression, dos8dot3, generic_table, splay};
pub mod convert;
pub mod counted_string;
pub mod current_object;
pub mod debug_buffer;
pub mod default_pipe_acl;
pub mod domain_name;
pub mod dynamic_function_table;
pub mod encode;
pub mod environment;
pub mod environment_block;
pub mod extended_context;
pub mod full_path;
pub use nt_unwind as exception;
pub mod ui_languages;
pub mod unwind_context;
pub mod fls;
pub mod guid;
pub mod image;
pub mod image_verify;
pub mod import_table_hash;
pub mod integer;
pub mod locale_name;
pub mod memory;
pub mod memstream;
pub mod message;
pub mod network;
pub mod normalization;
pub mod package_identity;
pub mod path;
pub mod pe_manifest;
pub mod pe_resource;
pub mod resource_module;
pub mod prefix;
pub mod private_object_security;
pub mod privilege;
pub mod privilege_removal;
pub mod process_launch;
pub mod process_params;
pub mod propvariant;
pub mod random;
pub mod rb_tree;
pub mod registry;
pub mod start_context;
pub mod resource;
pub mod rxact;
pub mod search_path;
pub mod secure_memory;
pub mod security;
pub mod security_grant;
pub mod status;
pub mod strings;
pub mod text_unicode;
pub mod threadpool;
pub mod time;
pub mod timezone;
pub mod token_information;
pub mod token_membership;
pub mod trace_database;
pub use nt_rtl::user_stack;
pub mod section_lock;
pub mod srw_lock;
pub mod vectored_handler;
pub mod version;
pub mod wow64_machines;
pub mod wait_address;

// Re-export the counted-string type at the `rtl` root (used across the surface).
pub use nt_compat_exports::rtl::UnicodeString;

// --- Proof-of-pattern thin wrappers (kept from Step 2a; now backed by the strings module) ------

/// `RtlInitUnicodeString`.
pub fn rtl_init_unicode_string(src: &[u16]) -> UnicodeString {
    strings::init_unicode_string(src)
}

/// `RtlCreateUnicodeString`.
pub fn rtl_create_unicode_string(src: &[u16]) -> UnicodeString {
    strings::create_unicode_string(src)
}

/// `RtlCompareMemory`.
pub fn rtl_compare_memory(a: &[u8], b: &[u8]) -> usize {
    nt_compat_exports::rtl::compare_memory(a, b)
}

/// `RtlCompareUnicodeString`.
pub fn rtl_compare_unicode_string(a: &[u16], b: &[u16], ci: bool) -> core::cmp::Ordering {
    strings::compare_unicode_string(a, b, ci)
}

/// `RtlEqualUnicodeString`.
pub fn rtl_equal_unicode_string(a: &[u16], b: &[u16], ci: bool) -> bool {
    strings::equal_unicode_string(a, b, ci)
}

/// `RtlUpcaseUnicodeChar`.
pub fn rtl_upcase_unicode_char(c: u16) -> u16 {
    strings::upcase_char(c)
}
