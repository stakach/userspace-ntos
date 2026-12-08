//! The bounded frame-pointer walk.
//!
//! A frame record is two words at the frame pointer: the caller's frame pointer, then the
//! return address into the caller. The walk only reads a record that lies wholly inside the
//! given stack. It ends at the first record that does not, at a return address outside the
//! image text, at a link that does not move up the stack, or when the output is full.

use core::ops::Range;

/// Why a walk ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WalkStop {
    /// The frame pointer is outside the stack, misaligned, or its record straddles the end.
    LeftStack,
    /// The record's return address is outside the image text, so it is not a frame.
    ReturnOutsideText,
    /// The saved link does not point higher up the stack: the chain ends or loops.
    NotAscending,
    /// Every output slot was filled; deeper callers were not read.
    Full,
}

/// The result of one walk: `len` return addresses were written, innermost first.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameWalk {
    pub len: usize,
    pub stop: WalkStop,
}

const RECORD: usize = 2 * core::mem::size_of::<usize>();

/// Walk the frame-pointer chain from `frame`, writing return addresses into `out`, innermost
/// first. A pointer that leaves the stack, or a register that never held a frame pointer,
/// ends the walk and cannot fault.
///
/// # Safety
/// Every word in `stack` must be readable.
pub unsafe fn walk_frame_pointers(
    mut frame: usize,
    stack: Range<usize>,
    text: Range<usize>,
    out: &mut [usize],
) -> FrameWalk {
    let mut len = 0;
    while len < out.len() {
        if frame < stack.start
            || !frame.is_multiple_of(core::mem::align_of::<usize>())
            || frame.checked_add(RECORD).is_none_or(|end| end > stack.end)
        {
            return FrameWalk {
                len,
                stop: WalkStop::LeftStack,
            };
        }
        // SAFETY: the record lies inside `stack`, checked above; the caller made it readable.
        let (next, ret) = unsafe {
            let record = frame as *const usize;
            (record.read_volatile(), record.add(1).read_volatile())
        };
        if !text.contains(&ret) {
            return FrameWalk {
                len,
                stop: WalkStop::ReturnOutsideText,
            };
        }
        out[len] = ret;
        len += 1;
        if next <= frame {
            return FrameWalk {
                len,
                stop: WalkStop::NotAscending,
            };
        }
        frame = next;
    }
    FrameWalk {
        len,
        stop: WalkStop::Full,
    }
}
