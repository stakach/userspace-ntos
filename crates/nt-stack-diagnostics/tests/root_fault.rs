//! The root fault record and the boot stack's guard classification (#703).

use nt_stack_diagnostics::fault_record::{
    RootFault, RootFaultRecord, RootRegisters, MAX_FRAMES, MAX_RECORD_BYTES,
};
use nt_stack_diagnostics::frame_walk::{FrameWalk, WalkStop};
use nt_stack_diagnostics::root_stack::{RootStack, StackSite, PAGE};

/// KVM 47996601776: the image ended at 0x100019b7368 and the root IPC buffer sat 256 stack
/// pages, two unmapped pages and nothing else above the rounded image end.
const IMAGE_END: u64 = 0x0000_0100_019b_7368;
const IPC_BUFFER: u64 = 0x0000_0100_019b_8000 + PAGE + 256 * PAGE + PAGE;

fn kvm_stack() -> RootStack {
    RootStack::from_boot(IMAGE_END, IPC_BUFFER).unwrap()
}

#[test]
fn the_kernel_placement_bounds_the_stack_and_its_guard() {
    let stack = kvm_stack();
    assert_eq!(stack.guard(), 0x0000_0100_019b_8000..0x0000_0100_019b_9000);
    assert_eq!(
        stack.stack(),
        0x0000_0100_019b_9000..0x0000_0100_019b_9000 + 256 * PAGE
    );
    // An image that ends on a page boundary has its guard at that boundary.
    let aligned = RootStack::from_boot(0x0000_0100_019b_8000, IPC_BUFFER).unwrap();
    assert_eq!(aligned.guard().start, 0x0000_0100_019b_8000);
}

#[test]
fn the_kvm_fault_address_is_on_the_guard_page() {
    let stack = kvm_stack();
    assert_eq!(stack.classify(0x0000_0100_019b_8518), StackSite::Guard);
    assert_eq!(stack.classify(0x0000_0100_019b_8000), StackSite::Guard);
    assert_eq!(stack.classify(0x0000_0100_019b_8fff), StackSite::Guard);
    assert_eq!(stack.classify(0x0000_0100_019b_9000), StackSite::Stack);
    assert_eq!(stack.classify(stack.stack().end - 8), StackSite::Stack);
    assert_eq!(stack.classify(stack.stack().end), StackSite::Outside);
    assert_eq!(
        stack.classify(0x0000_0100_019b_7368),
        StackSite::Outside,
        "the image's own .bss"
    );
    assert_eq!(
        stack.classify(0x0000_0100_1e00_0000),
        StackSite::Outside,
        "the heap"
    );
}

#[test]
fn a_boot_layout_without_room_for_a_stack_is_refused() {
    assert_eq!(
        RootStack::from_boot(IMAGE_END, IPC_BUFFER + 8),
        None,
        "unaligned IPC buffer"
    );
    assert_eq!(
        RootStack::from_boot(IMAGE_END, 0x0000_0100_019b_8000 + 2 * PAGE),
        None
    );
    assert_eq!(RootStack::from_boot(u64::MAX - 1, IPC_BUFFER), None);
    assert!(RootStack::from_boot(IMAGE_END, 0x0000_0100_019b_8000 + 3 * PAGE).is_some());
}

#[test]
fn a_vm_fault_message_decodes_by_its_label() {
    let info = (6 << 12) | 4;
    assert_eq!(
        RootFault::decode(
            info,
            [0x0000_0100_0085_d256, 0x0000_0100_019b_8518, 0, 6, 99]
        ),
        RootFault::Vm {
            ip: 0x0000_0100_0085_d256,
            address: 0x0000_0100_019b_8518,
            instruction: false,
            error: 6
        }
    );
    assert_eq!(
        RootFault::decode((3 << 12) | 5, [1, 2, 3, 13, 0x10]),
        RootFault::Exception {
            ip: 1,
            sp: 2,
            flags: 3,
            vector: 13,
            code: 0x10
        }
    );
    assert_eq!(
        RootFault::decode((2 << 12) | 1, [7, 0, 0, 0, 0]),
        RootFault::Other {
            label: 2,
            words: [7, 0, 0, 0]
        }
    );
}

#[test]
fn the_record_names_the_guard_and_the_chain_innermost_first() {
    let returns = [0x0000_0100_0081_2345usize, 0x0000_0100_009a_bcde];
    let record = RootFaultRecord {
        fault: RootFault::decode(
            (6 << 12) | 4,
            [0x0000_0100_0085_d256, 0x0000_0100_019b_8518, 0, 6, 0],
        ),
        registers: Some(RootRegisters {
            rip: 0x0000_0100_0085_d256,
            rsp: 0x0000_0100_019b_8518,
            rbp: 0x0000_0100_019c_9040,
        }),
        stack: kvm_stack(),
        walk: FrameWalk {
            len: 2,
            stop: WalkStop::NotAscending,
        },
        returns: &returns,
    };
    assert_eq!(
        record.to_string(),
        "[root-fault] kind=vm ip=0x1000085d256 cr2=0x100019b8518 err=0x6 fetch=0 cr2-site=guard \
         stack=0x100019b9000-0x10001ab9000 guard=0x100019b8000 rip=0x1000085d256 \
         rsp=0x100019b8518 rsp-site=guard rbp=0x100019c9040 frames=2 stop=chain-end \
         ret=0x10000812345,0x100009abcde\n"
    );
}

#[test]
fn unread_registers_print_no_chain() {
    let record = RootFaultRecord {
        fault: RootFault::decode((3 << 12) | 5, [1, 2, 3, 6, 0]),
        registers: None,
        stack: kvm_stack(),
        walk: FrameWalk {
            len: 0,
            stop: WalkStop::LeftStack,
        },
        returns: &[],
    };
    let line = record.to_string();
    assert!(line.starts_with("[root-fault] kind=exception vector=6 code=0x0 ip=0x1 sp=0x2"));
    assert!(line.ends_with(" registers=unread frames=0\n"));
}

#[test]
fn the_longest_record_is_one_line_within_its_bound() {
    let returns = [usize::MAX; MAX_FRAMES];
    let record = RootFaultRecord {
        fault: RootFault::Other {
            label: u64::MAX >> 12,
            words: [u64::MAX; 4],
        },
        registers: Some(RootRegisters {
            rip: u64::MAX,
            rsp: u64::MAX,
            rbp: u64::MAX,
        }),
        stack: RootStack::from_boot(u64::MAX - 0x10_0000, !(PAGE - 1)).unwrap(),
        walk: FrameWalk {
            len: MAX_FRAMES,
            stop: WalkStop::ReturnOutsideText,
        },
        returns: &returns,
    };
    let line = record.to_string();
    assert!(line.len() <= MAX_RECORD_BYTES, "{} bytes", line.len());
    assert_eq!(line.matches('\n').count(), 1);
    assert!(line.ends_with('\n'));
    // A walk can never print more than it carries.
    let short = RootFaultRecord {
        walk: FrameWalk {
            len: 99,
            stop: WalkStop::Full,
        },
        returns: &returns[..3],
        ..record
    };
    let line = short.to_string();
    assert_eq!(line.split_once(" ret=").unwrap().1.matches("0x").count(), 3);
}
