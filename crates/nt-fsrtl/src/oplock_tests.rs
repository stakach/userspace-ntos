use super::*;
use std::boxed::Box;

const HOLDER: u64 = 0x10;
const OTHER: u64 = 0x20;
const READ: Access = open(FILE_READ_DATA | SYNCHRONIZE, 7, 1);

const fn open(desired: u32, share: u32, disposition: u32) -> Access {
    Access::Open {
        desired,
        share,
        disposition,
        reserve_filter: false,
    }
}

struct Lock(Box<State>);

impl Lock {
    fn new() -> Self {
        let mut state = Box::<State>::new_uninit();
        unsafe { State::initialize(state.as_mut_ptr()) };
        Self(unsafe { state.assume_init() })
    }

    fn held(kind: Kind) -> Self {
        let mut lock = Self::new();
        assert!(unsafe { State::request(lock.at(), kind, 1, HOLDER) });
        lock
    }

    fn at(&mut self) -> *mut State {
        &raw mut *self.0
    }

    fn check(&mut self, access: Access, file: u64) -> Check {
        unsafe { State::check(self.at(), access, file, |_| true) }
    }

    fn wait(&mut self, irp: u64) {
        let entry = entry(irp, OTHER);
        unsafe {
            State::wait(self.at(), entry);
            (*entry).armed = true;
        }
    }

    fn released(&mut self) -> Option<u64> {
        unsafe { State::take_released(self.at(), |_| true).map(|entry| Box::from_raw(entry).irp) }
    }

    fn level_2(&mut self) -> Option<u64> {
        unsafe { State::take_level_2(self.at(), |_| true).map(|entry| Box::from_raw(entry).irp) }
    }
}

fn entry(irp: u64, file: u64) -> *mut Entry {
    Box::into_raw(Box::new(Entry::new(irp, file)))
}

const WAIT_LEVEL_2: Check = Check::Wait(Some((1, Left::Level2)));
const WAIT_NOTHING: Check = Check::Wait(Some((1, Left::Nothing)));

#[test]
fn requests_break_each_kind_as_documented() {
    use Check::Proceed;
    use Kind::{Batch, Filter, Level1};
    let attributes = open(
        FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
        0,
        5,
    );
    let reserving = Access::Open {
        desired: FILE_READ_ATTRIBUTES,
        share: 7,
        disposition: 1,
        reserve_filter: true,
    };
    let cases = [
        (attributes, [Proceed; 3]),
        (reserving, [WAIT_NOTHING; 3]),
        // Even an open that only reads needs what the holder has not written yet.
        (READ, [WAIT_LEVEL_2, WAIT_LEVEL_2, Proceed]),
        (
            open(FILE_READ_DATA, 0, 1),
            [WAIT_LEVEL_2, WAIT_LEVEL_2, WAIT_NOTHING],
        ),
        (open(2, 7, 1), [WAIT_LEVEL_2, WAIT_LEVEL_2, WAIT_NOTHING]),
        (open(FILE_READ_DATA, 7, FILE_OVERWRITE), [WAIT_NOTHING; 3]),
        (open(FILE_READ_DATA, 7, FILE_SUPERSEDE), [WAIT_NOTHING; 3]),
        (Access::Read, [WAIT_LEVEL_2, WAIT_LEVEL_2, Proceed]),
        (Access::Flush, [WAIT_LEVEL_2, WAIT_LEVEL_2, WAIT_NOTHING]),
        (Access::Write, [WAIT_NOTHING; 3]),
        (Access::ByteRangeLock, [WAIT_NOTHING, WAIT_NOTHING, Proceed]),
        (Access::Rename, [Proceed, WAIT_NOTHING, WAIT_NOTHING]),
    ];
    for (access, expected) in cases {
        for (kind, expected) in [Level1, Batch, Filter].into_iter().zip(expected) {
            assert_eq!(
                Lock::held(kind).check(access, OTHER),
                expected,
                "{access:?} {kind:?}"
            );
            assert_eq!(
                Lock::held(kind).check(access, HOLDER),
                Proceed,
                "{access:?} {kind:?}"
            );
        }
    }
}

#[test]
fn a_break_holds_the_others_until_it_is_acknowledged() {
    let mut lock = Lock::held(Kind::Batch);
    assert_eq!(lock.check(READ, OTHER), WAIT_LEVEL_2);
    lock.wait(2);
    // The holder is told once.
    assert_eq!(lock.check(Access::Write, OTHER), Check::Wait(None));
    lock.wait(3);
    assert_eq!(lock.released(), None);
    unsafe {
        assert!(State::is_breaking(lock.at()) && !State::is_fast_io_possible(lock.at()));
        assert!(!State::request(lock.at(), Kind::Filter, 9, OTHER));
        let answer = entry(4, HOLDER);
        assert_eq!(
            State::acknowledge(lock.at(), OTHER, answer),
            Acknowledged::Invalid
        );
        assert_eq!(
            State::acknowledge(lock.at(), HOLDER, answer),
            Acknowledged::Level2
        );
    }
    assert_eq!(
        [lock.released(), lock.released(), lock.released()],
        [Some(2), Some(3), None]
    );
    assert_eq!(lock.level_2(), Some(4));
    assert!(unsafe { State::is_idle(lock.at()) });
}

#[test]
fn a_request_goes_on_only_after_its_driver_let_it_go() {
    let mut lock = Lock::held(Kind::Level1);
    lock.check(READ, OTHER);
    let waiting = entry(2, OTHER);
    unsafe {
        State::wait(lock.at(), waiting);
        State::acknowledge(lock.at(), HOLDER, core::ptr::null_mut());
        assert_eq!(lock.released(), None);
        (*waiting).armed = true;
    }
    assert_eq!(lock.released(), Some(2));
}

#[test]
fn requests_are_read_from_their_stack_location() {
    let mut security = [0u8; 0x18];
    security[0x10..0x14].copy_from_slice(&0x0012_0089u32.to_le_bytes());
    let stack = |major: u8, longs: &[(usize, u32)]| {
        let mut stack = [0u8; 0x48];
        stack[0] = major;
        stack[8..16].copy_from_slice(&(security.as_ptr() as u64).to_le_bytes());
        for &(offset, value) in longs {
            stack[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        unsafe { Request::at(stack.as_ptr()) }
    };
    let plain = |access| {
        Some(Request {
            access,
            may_go_on: false,
        })
    };
    assert_eq!(
        stack(IRP_MJ_CREATE, &[(0x10, 0x0510_0100), (0x18, 0x0003_0080)]),
        Some(Request {
            access: Access::Open {
                desired: 0x0012_0089,
                share: 3,
                disposition: FILE_OVERWRITE_IF,
                reserve_filter: true,
            },
            may_go_on: true,
        })
    );
    assert_eq!(stack(IRP_MJ_READ, &[]), plain(Access::Read));
    assert_eq!(stack(IRP_MJ_WRITE, &[]), plain(Access::Write));
    assert_eq!(
        stack(IRP_MJ_LOCK_CONTROL, &[]),
        plain(Access::ByteRangeLock)
    );
    assert_eq!(stack(0x0d, &[(0x18, 0x0009_80c8)]), plain(Access::Write));
    assert_eq!(stack(0x0d, &[(0x18, 0x0009_0000)]), None);
    assert_eq!(stack(6, &[(0x10, 20)]), plain(Access::Write));
    assert_eq!(stack(6, &[(0x10, 20), (0x20, 0x100)]), None);
    assert_eq!(stack(6, &[(0x10, 10)]), plain(Access::Rename));
    assert_eq!(stack(6, &[(0x10, 4)]), None);
    assert_eq!(stack(5, &[]), None);
}

#[test]
fn only_locks_without_cached_writes_are_shared() {
    let request = |level: u32, flags: u32| {
        let longs = [0x000c_0001u32, level, flags];
        unsafe { CachingRequest::at(longs.as_ptr().cast()) }
    };
    for (level, shared) in [(1, true), (3, true), (5, false), (7, false), (0, false)] {
        assert_eq!(request(level, 1).is_shared(), shared, "{level}");
    }
    let answer = request(1, 2);
    assert!(!answer.asks() && !answer.is_shared());
}

#[test]
fn nothing_remains_when_the_break_or_the_holder_leaves_nothing() {
    for (access, answer) in [(Access::Write, true), (READ, false)] {
        let mut lock = Lock::held(Kind::Level1);
        assert!(matches!(lock.check(access, OTHER), Check::Wait(Some(_))));
        lock.wait(2);
        let own = if answer {
            entry(4, HOLDER)
        } else {
            core::ptr::null_mut()
        };
        unsafe {
            assert_eq!(
                State::acknowledge(lock.at(), HOLDER, own),
                Acknowledged::Done
            );
            assert_eq!(
                State::acknowledge(lock.at(), HOLDER, own),
                Acknowledged::Invalid
            );
            if answer {
                drop(Box::from_raw(own));
            }
        }
        assert_eq!((lock.released(), lock.level_2()), (Some(2), None));
    }
}

#[test]
fn a_batch_holder_that_closes_keeps_the_others_waiting_until_it_did() {
    let mut lock = Lock::held(Kind::Batch);
    lock.check(READ, OTHER);
    lock.wait(2);
    unsafe {
        assert_eq!(
            State::acknowledge_closing(lock.at(), HOLDER),
            Acknowledged::Done
        );
        assert_eq!((lock.released(), State::is_batch(lock.at())), (None, true));
        assert_eq!(State::close(lock.at(), OTHER, |_| true), None);
        assert_eq!(lock.released(), None);
        assert_eq!(State::close(lock.at(), HOLDER, |_| unreachable!()), None);
        assert_eq!(
            (lock.released(), State::is_batch(lock.at())),
            (Some(2), false)
        );
    }
    let mut lock = Lock::held(Kind::Level1);
    lock.check(READ, OTHER);
    lock.wait(2);
    unsafe { State::acknowledge_closing(lock.at(), HOLDER) };
    assert_eq!(lock.released(), Some(2));
}

#[test]
fn a_holder_that_closes_unasked_gets_its_request_back() {
    let mut lock = Lock::held(Kind::Filter);
    unsafe {
        assert!(State::is_fast_io_possible(lock.at()) && !State::is_breaking(lock.at()));
        assert_eq!(State::close(lock.at(), HOLDER, |irp| irp == 1), Some(1));
        assert!(State::is_idle(lock.at()));
    }
}

#[test]
fn a_cancelled_holder_ends_the_lock_and_frees_who_waited() {
    let mut lock = Lock::held(Kind::Level1);
    // Its cancel routine already has the request when the break comes.
    let check = unsafe { State::check(lock.at(), READ, OTHER, |_| false) };
    assert_eq!(check, Check::Wait(None));
    lock.wait(2);
    unsafe {
        assert_eq!(State::close(lock.at(), HOLDER, |_| false), None);
        assert!(!State::cancelled(lock.at(), 5));
        assert_eq!(lock.released(), None);
        assert!(State::cancelled(lock.at(), 1));
    }
    assert_eq!(lock.released(), Some(2));
}

#[test]
fn level_2_is_shared_and_ends_with_the_first_change() {
    let mut lock = Lock::new();
    for irp in [5, 6] {
        assert!(unsafe { State::request_level_2(lock.at(), entry(irp, irp)) });
    }
    assert!(!unsafe { State::is_fast_io_possible(lock.at()) });
    for access in [
        READ,
        open(2, 7, 1),
        Access::Read,
        Access::Flush,
        Access::Rename,
    ] {
        assert_eq!(lock.check(access, OTHER), Check::Proceed, "{access:?}");
    }
    // Also for the open that has it.
    for access in [
        Access::Write,
        Access::ByteRangeLock,
        open(1, 7, FILE_OVERWRITE_IF),
    ] {
        assert_eq!(lock.check(access, 5), Check::EndLevel2, "{access:?}");
    }
    // An exclusive lock replaces them.
    assert!(unsafe { State::request(lock.at(), Kind::Batch, 1, 5) });
    assert_eq!(
        [lock.level_2(), lock.level_2(), lock.level_2()],
        [Some(5), Some(6), None]
    );
    let refused = entry(7, OTHER);
    unsafe {
        assert!(!State::request_level_2(lock.at(), refused));
        drop(Box::from_raw(refused));
    }
}
