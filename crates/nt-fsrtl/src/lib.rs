//! The part of the NT file system runtime library (`FsRtl`) that works on a driver's own
//! memory. The kernel exports add the pool, the locks and the driver's callbacks.
//!
//! The structures live where drivers put them, so every function takes raw pointers. A caller
//! passes valid pointers of the documented type and holds the documented lock.
#![no_std]
#![allow(clippy::missing_safety_doc)] // the module comment is the contract of every function

#[cfg(test)]
extern crate std;

pub mod byte_range;
pub mod ecp;
pub mod extent_map;
#[cfg(test)]
mod extent_map_tests;
pub mod fast_io;
pub mod file_lock;
pub mod file_name;
pub mod filter_context;
mod list;
mod locked_slot;
pub mod name_expression;
pub mod notify;
pub mod oplock;
pub mod sector_size;
pub mod tunnel;
pub mod volume_event;
pub use locked_slot::with_locked_slot;

pub const STATUS_SUCCESS: i32 = 0;
pub const STATUS_INVALID_PARAMETER: i32 = 0xC000_000D_u32 as i32;
pub const STATUS_INVALID_DEVICE_REQUEST: i32 = 0xC000_0010_u32 as i32;
pub const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009A_u32 as i32;
pub const STATUS_NOT_FOUND: i32 = 0xC000_0225_u32 as i32;
