//! # `nt-stack-diagnostics` — reading the executive's own stacks
//!
//! The executive image is built with frame pointers (`triplet.json`), so a frame's saved
//! `rbp` links to its caller's frame and the word above it is a return address. [`frame_walk`]
//! follows that chain within known stack and text bounds and can never read outside them.
//! [`root_stack`] locates the root boot stack and its guard page, and [`fault_record`] is the
//! one bounded line a root fault prints before the executive halts.
//! [`stack_room`] says whether optional work may still be nested on that stack.
#![no_std]

pub mod fault_record;
pub mod frame_walk;
pub mod root_stack;
pub mod stack_room;
