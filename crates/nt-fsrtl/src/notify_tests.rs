use super::*;
use std::boxed::Box;
use std::string::String;
use std::vec::Vec;

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// The names that a change has below a watched directory, as `(direct, directories)`.
fn below(watched: &str, tree: bool, full: &str, parent: Option<&str>) -> Option<(bool, String)> {
    let (watched, name) = (wide(watched), wide(full));
    let parent = parent.map(wide);
    let target = wide(&full[..=full.rfind('\\').unwrap()]).len();
    let change = Change {
        full_name: &name,
        target,
        stream: None,
        normalized_parent: parent.as_deref(),
    };
    change.below(&watched, tree).map(|below| {
        let units: Vec<u16> = Width::Unicode.units(below.directories.unwrap()).collect();
        (below.direct, String::from_utf16(&units).unwrap())
    })
}

#[test]
fn a_change_belongs_to_its_directory_and_to_the_trees_above_it() {
    let found = |direct, name: &str| Some((direct, String::from(name)));
    assert_eq!(below(r"\A", false, r"\A\f", None), found(true, ""));
    assert_eq!(below(r"\A", false, r"\A\B\f", None), None);
    assert_eq!(below(r"\A", true, r"\A\B\C\f", None), found(false, r"B\C"));
    assert_eq!(below(r"\A", true, r"\AB\f", None), None);
    assert_eq!(below(r"\A", true, r"\f", None), None);
    assert_eq!(below(r"\", false, r"\f", None), found(true, ""));
    assert_eq!(below(r"\", false, r"\A\f", None), None);
    assert_eq!(below(r"\", true, r"\A\B\f", None), found(false, r"A\B"));
    assert_eq!(below("", true, r"\A\f", None), None);
}

#[test]
fn a_normalized_parent_decides_and_the_real_name_is_reported() {
    assert_eq!(
        below(
            r"\LONGNAME",
            true,
            r"\LONGNA~1\Sub\f",
            Some(r"\LONGNAME\SUB")
        ),
        Some((false, String::from("Sub")))
    );
    assert_eq!(below(r"\LONGNAME", true, r"\LONGNA~1\f", None), None);
}

#[test]
fn records_are_chained_and_aligned() {
    let mut buffer = [0xCCu8; 64];
    let mut records = ChangeRecords::default();
    assert!(records.append(&mut buffer, 1, "a".encode_utf16()));
    assert_eq!(records.length(), 14);
    assert!(records.append(&mut buffer, 3, "bc".encode_utf16()));
    assert_eq!(records.length(), 32);
    assert_eq!(
        buffer[..16],
        [16, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, b'a', 0, 0, 0]
    );
    assert_eq!(
        buffer[16..32],
        [0, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, b'b', 0, b'c', 0]
    );
    let before = (records, buffer);
    assert!(!records.append(&mut buffer, 1, "0123456789a".encode_utf16()));
    assert_eq!((records, buffer), before);
}

struct Fixture {
    _name: Vec<u8>,
    _directory: Box<DirectoryName>,
    watch: Box<Watch>,
    block: Vec<u8>,
}

fn fixture(directory: Vec<u8>, capacity: u32) -> Fixture {
    let name = Box::new(DirectoryName {
        length: directory.len() as u16,
        maximum: directory.len() as u16,
        buffer: directory.as_ptr(),
    });
    let mut watch = Box::<Watch>::new_uninit();
    let watch = unsafe {
        Watch::initialize(
            watch.as_mut_ptr(),
            Registration {
                sync: 0,
                fs_context: 1,
                stream: 2,
                directory: &*name,
                tree: true,
                filter: 1,
                capacity,
                traverse: 0,
                report: 0,
                subject: 0,
            },
        );
        watch.assume_init()
    };
    Fixture {
        _name: directory,
        _directory: name,
        watch,
        block: std::vec![0; capacity as usize],
    }
}

impl Fixture {
    fn record(&mut self, action: u32, full: &[u8], target: usize, stream: Option<&[u8]>) {
        let change = Change {
            full_name: full,
            target,
            stream,
            normalized_parent: None,
        };
        let block = self.block.as_mut_ptr();
        unsafe {
            let watch = &raw mut *self.watch;
            let directory = DirectoryName::bytes((*watch).registration.directory);
            let below = change.below(directory, true).unwrap();
            Watch::record(watch, action, &change, below, |_| block);
        }
    }

    fn has_answer(&self) -> bool {
        unsafe { Watch::has_answer(&*self.watch) }
    }

    /// The names of the records, or the status without them.
    fn answer(&mut self, room: u32) -> Result<Vec<String>, i32> {
        let (answer, unused) = unsafe { Watch::answer(&mut *self.watch, room) };
        assert!(answer.block.is_null() || unused.is_null());
        if answer.block.is_null() {
            return Err(answer.status);
        }
        assert_eq!(answer.status, STATUS_SUCCESS);
        let bytes = &self.block[..answer.length];
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let (mut at, mut names) = (0, Vec::new());
        loop {
            let name = &bytes[at + 12..at + 12 + word(at + 8)];
            let units: Vec<u16> = Width::Unicode.units(name).collect();
            names.push(String::from_utf16(&units).unwrap());
            if word(at) == 0 {
                return Ok(names);
            }
            at += word(at);
        }
    }
}

#[test]
fn a_request_gets_all_changes_since_the_last_one() {
    let mut watch = fixture(wide(r"\A"), 256);
    assert!(!watch.has_answer());
    watch.record(1, &wide(r"\A\x"), 6, None);
    watch.record(3, &wide(r"\A\B\y"), 10, Some(&wide("s")));
    assert!(watch.has_answer());
    assert_eq!(
        watch.answer(256),
        Ok(std::vec!["x".into(), r"B\y:s".into()])
    );
    assert!(!watch.has_answer());
}

#[test]
fn a_rename_is_reported_once_both_names_are_known() {
    let mut watch = fixture(wide(r"\A"), 256);
    watch.record(FILE_ACTION_RENAMED_OLD_NAME, &wide(r"\A\x"), 6, None);
    assert!(!watch.has_answer());
    watch.record(5, &wide(r"\A\y"), 6, None);
    assert_eq!(watch.answer(256), Ok(std::vec!["x".into(), "y".into()]));
}

#[test]
fn lost_changes_tell_the_caller_to_list_the_directory() {
    // Too much for what is kept, too much for this request, and no buffer at all.
    let mut small = fixture(wide(r"\A"), 20);
    small.record(1, &wide(r"\A\x"), 6, None);
    small.record(1, &wide(r"\A\y"), 6, None);
    assert_eq!(small.answer(256), Err(STATUS_NOTIFY_ENUM_DIR));
    small.record(1, &wide(r"\A\z"), 6, None);
    assert_eq!(small.answer(256), Ok(std::vec!["z".into()]));
    small.record(1, &wide(r"\A\z"), 6, None);
    assert_eq!(small.answer(8), Err(STATUS_NOTIFY_ENUM_DIR));
    let mut none = fixture(wide(r"\A"), 0);
    none.record(1, &wide(r"\A\x"), 6, None);
    assert_eq!(none.answer(256), Err(STATUS_NOTIFY_ENUM_DIR));
}

#[test]
fn an_oem_name_is_reported_in_unicode_when_that_needs_no_code_page() {
    let mut watch = fixture(br"\A".to_vec(), 256);
    watch.record(1, br"\A\B\x", 5, None);
    assert_eq!(watch.answer(256), Ok(std::vec![r"B\x".into()]));
    watch.record(1, b"\\A\\\xE4", 3, None);
    assert_eq!(watch.answer(256), Err(STATUS_NOTIFY_ENUM_DIR));
}

#[test]
fn a_closed_watch_lives_until_its_last_cancelled_request_is_gone() {
    let mut list = ListEntry::UNLINKED;
    let mut requests = [ListEntry::UNLINKED, ListEntry::UNLINKED];
    let mut watch = fixture(wide(r"\A"), 256);
    unsafe {
        let (list, watch) = (&raw mut list, &raw mut *watch.watch);
        let first = (&raw mut requests).cast::<ListEntry>();
        let second = first.add(1);
        ListEntry::initialize_head(list);
        Watch::insert(list, watch);
        assert_eq!(
            Watch::find(list, |at| (*at).registration.fs_context == 1),
            Some(watch)
        );
        Watch::queue(watch, first);
        Watch::queue(watch, second);
        // The first request is being cancelled, so only the second can be taken.
        assert_eq!(Watch::take_request(watch, |at| at == second), Some(second));
        assert_eq!(Watch::take_request(watch, |at| at == second), None);
        assert!(!Watch::is_unused(watch));
        Watch::close(watch);
        assert_eq!(Watch::find(list, |_| true), None);
        assert!(!Watch::is_unused(watch));
        Watch::unlink(first);
        assert!(Watch::is_unused(watch));
    }
}
