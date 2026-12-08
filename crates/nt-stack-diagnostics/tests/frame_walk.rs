//! The bounded walk names why it stopped and never reads outside the stack it was given.

use nt_stack_diagnostics::frame_walk::{walk_frame_pointers, FrameWalk, WalkStop};

const TEXT: core::ops::Range<usize> = 0x40_0000..0x80_0000;

struct Stack {
    words: Vec<usize>,
}

impl Stack {
    fn new(words: usize) -> Self {
        Self {
            words: vec![0; words],
        }
    }
    fn at(&self, word: usize) -> usize {
        self.words.as_ptr() as usize + word * 8
    }
    fn range(&self) -> core::ops::Range<usize> {
        self.at(0)..self.at(self.words.len())
    }
    fn record(&mut self, word: usize, next: usize, ret: usize) {
        self.words[word] = next;
        self.words[word + 1] = ret;
    }
    fn walk(&self, frame: usize, out: &mut [usize]) -> FrameWalk {
        // SAFETY: the range is this vector's own storage.
        unsafe { walk_frame_pointers(frame, self.range(), TEXT, out) }
    }
}

#[test]
fn a_chain_ends_where_its_outermost_link_stops_ascending() {
    let mut stack = Stack::new(64);
    let (b, c) = (stack.at(4), stack.at(20));
    stack.record(0, b, 0x40_1000);
    stack.record(4, c, 0x40_2000);
    stack.record(20, 0, 0x40_3000);
    let mut out = [0; 8];
    assert_eq!(
        stack.walk(stack.at(0), &mut out),
        FrameWalk {
            len: 3,
            stop: WalkStop::NotAscending
        }
    );
    assert_eq!(out[..4], [0x40_1000, 0x40_2000, 0x40_3000, 0]);
}

#[test]
fn a_full_output_says_deeper_callers_were_not_read() {
    let mut stack = Stack::new(256);
    for frame in 0..100 {
        let next = stack.at(2 * frame + 2);
        stack.record(2 * frame, next, 0x40_0000 + frame);
    }
    let mut out = [0; 64];
    assert_eq!(
        stack.walk(stack.at(0), &mut out),
        FrameWalk {
            len: 64,
            stop: WalkStop::Full
        }
    );
    assert_eq!(out[63], 0x40_0000 + 63);
}

#[test]
fn a_pointer_that_is_not_a_frame_in_the_stack_reads_nothing() {
    let stack = Stack::new(32);
    let range = stack.range();
    for start in [
        0,
        1,
        8,
        range.start - 8,
        range.start + 1,
        range.end - 8,
        range.end,
        usize::MAX - 7,
        usize::MAX,
    ] {
        let mut out = [0; 4];
        assert_eq!(
            stack.walk(start, &mut out),
            FrameWalk {
                len: 0,
                stop: WalkStop::LeftStack
            },
            "start={start:#x}"
        );
        assert_eq!(out, [0; 4]);
    }
}

#[test]
fn a_return_address_outside_the_text_is_not_a_frame() {
    let mut stack = Stack::new(32);
    let next = stack.at(4);
    stack.record(0, next, 0x90_0000);
    let mut out = [0; 4];
    assert_eq!(
        stack.walk(stack.at(0), &mut out),
        FrameWalk {
            len: 0,
            stop: WalkStop::ReturnOutsideText
        }
    );
}

#[test]
fn a_link_that_leaves_the_stack_stops_after_the_valid_frame() {
    let mut stack = Stack::new(32);
    let range = stack.range();
    for link in [range.end, range.end - 8, stack.at(5) + 4, usize::MAX] {
        stack.record(4, link, 0x40_1000);
        let mut out = [0; 4];
        assert_eq!(
            stack.walk(stack.at(4), &mut out),
            FrameWalk {
                len: 1,
                stop: WalkStop::LeftStack
            },
            "link={link:#x}"
        );
    }
}
