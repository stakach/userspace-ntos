//! # `nt-stack-diagnostics` — reading the executive's own stacks
//!
//! The executive image is built with frame pointers (`triplet.json`), so a frame's saved
//! `rbp` links to its caller's frame and the word above it is a return address. [`frame_walk`]
//! follows that chain within known stack and text bounds and can never read outside them.
#![no_std]

pub mod frame_walk;
