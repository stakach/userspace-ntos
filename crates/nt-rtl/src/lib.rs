//! Run-time library routines that both `ntdll` and the kernel export: they work on the
//! caller's data only, so the two sides share them.
#![no_std]

extern crate alloc;

pub mod compression;
pub mod dos8dot3;
pub mod generic_table;
pub mod random;
pub mod registry_query;
pub mod splay;
pub mod user_stack;
