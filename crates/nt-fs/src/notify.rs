//! Filesystem-owned directory change notification policy.
//!
//! The I/O Manager owns the pending IRP and its user-visible completion surfaces. An FSD owns the
//! watched namespace, change filters, relative names, buffering, and cleanup of requests attached
//! to a `FILE_OBJECT`. This module models that latter boundary without kernel or transport state.
//!
//! Each open directory has one watcher from its first request until its cleanup, and that request
//! sets the filter and the buffer size for all later ones. Changes collect in the watcher while no
//! request waits, so a caller that asks again after every result misses none
//! (`FsRtlNotifyFullReportChange`).

use alloc::collections::VecDeque;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::{
    STATUS_CANCELLED, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_HANDLE,
    STATUS_INVALID_PARAMETER, STATUS_NOTIFY_CLEANUP, STATUS_NOTIFY_ENUM_DIR, STATUS_SUCCESS,
};

pub const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x0000_0001;
pub const FILE_NOTIFY_CHANGE_DIR_NAME: u32 = 0x0000_0002;
pub const FILE_NOTIFY_CHANGE_ATTRIBUTES: u32 = 0x0000_0004;
pub const FILE_NOTIFY_CHANGE_SIZE: u32 = 0x0000_0008;
pub const FILE_NOTIFY_CHANGE_LAST_WRITE: u32 = 0x0000_0010;
pub const FILE_NOTIFY_CHANGE_LAST_ACCESS: u32 = 0x0000_0020;
pub const FILE_NOTIFY_CHANGE_CREATION: u32 = 0x0000_0040;
pub const FILE_NOTIFY_CHANGE_EA: u32 = 0x0000_0080;
pub const FILE_NOTIFY_CHANGE_SECURITY: u32 = 0x0000_0100;
pub const FILE_NOTIFY_CHANGE_STREAM_NAME: u32 = 0x0000_0200;
pub const FILE_NOTIFY_CHANGE_STREAM_SIZE: u32 = 0x0000_0400;
pub const FILE_NOTIFY_CHANGE_STREAM_WRITE: u32 = 0x0000_0800;
pub const FILE_NOTIFY_VALID_MASK: u32 = 0x0000_0fff;

pub const FILE_ACTION_ADDED: u32 = 0x0000_0001;
pub const FILE_ACTION_REMOVED: u32 = 0x0000_0002;
pub const FILE_ACTION_MODIFIED: u32 = 0x0000_0003;
pub const FILE_ACTION_RENAMED_OLD_NAME: u32 = 0x0000_0004;
pub const FILE_ACTION_RENAMED_NEW_NAME: u32 = 0x0000_0005;

const FILE_NOTIFY_INFORMATION_NAME_OFFSET: usize = 12;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DirectoryNotifyId(u64);

impl DirectoryNotifyId {
    pub const fn from_raw(raw: u64) -> Option<Self> {
        if raw == 0 {
            None
        } else {
            Some(Self(raw))
        }
    }

    pub const fn raw(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryChange<'a> {
    pub full_path: &'a str,
    pub filter: u32,
    pub action: u32,
}

/// The open File a watcher belongs to. The two kinds are numbered independently.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WatchOwner {
    /// A handle of this filesystem.
    Handle(u64),
    /// A File of a layered volume, which this filesystem does not hold open itself.
    LayeredFile(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct WaitingRequest<C> {
    id: DirectoryNotifyId,
    buffer_length: u32,
    context: C,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DirectoryWatcher<C> {
    owner: WatchOwner,
    directory: String,
    completion_filter: u32,
    watch_tree: bool,
    changes: ChangeBuffer,
    /// In arrival order. Empty while changes are kept.
    waiting: VecDeque<WaitingRequest<C>>,
}

/// `FILE_NOTIFY_INFORMATION` records that no request has taken yet.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ChangeBuffer {
    capacity: usize,
    bytes: Vec<u8>,
    last_record: usize,
    /// A change did not fit. The caller has to list the directory again.
    overflowed: bool,
}

impl ChangeBuffer {
    fn is_empty(&self) -> bool {
        self.bytes.is_empty() && !self.overflowed
    }

    fn append(&mut self, action: u32, name: &str) {
        if !self.overflowed && self.try_append(action, name).is_none() {
            self.bytes = Vec::new();
            self.overflowed = true;
        }
    }

    fn try_append(&mut self, action: u32, name: &str) -> Option<()> {
        let name_length = name.encode_utf16().count().checked_mul(2)?;
        let start = self.bytes.len().checked_next_multiple_of(4)?;
        let end = start.checked_add(FILE_NOTIFY_INFORMATION_NAME_OFFSET)?.checked_add(name_length)?;
        if end > self.capacity {
            return None;
        }
        self.bytes.try_reserve(end - self.bytes.len()).ok()?;
        if start != 0 {
            let link = ((start - self.last_record) as u32).to_le_bytes();
            self.bytes[self.last_record..self.last_record + 4].copy_from_slice(&link);
        }
        self.bytes.resize(start + 4, 0);
        self.bytes.extend_from_slice(&action.to_le_bytes());
        self.bytes.extend_from_slice(&(name_length as u32).to_le_bytes());
        self.bytes.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        self.last_record = start;
        Some(())
    }

    /// Everything kept so far, as the result of a request with room for `length` bytes.
    fn take(&mut self, length: u32) -> (u32, Vec<u8>) {
        let bytes = core::mem::take(&mut self.bytes);
        self.last_record = 0;
        if core::mem::take(&mut self.overflowed) || bytes.len() > length as usize {
            (STATUS_NOTIFY_ENUM_DIR, Vec::new())
        } else {
            (STATUS_SUCCESS, bytes)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryNotifyCompletion<C> {
    pub id: DirectoryNotifyId,
    pub context: C,
    pub status: u32,
    pub information: u32,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct DirectoryNotifyTable<C> {
    next_id: u64,
    watchers: Vec<DirectoryWatcher<C>>,
    completions: VecDeque<DirectoryNotifyCompletion<C>>,
}

impl<C> Default for DirectoryNotifyTable<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C> DirectoryNotifyTable<C> {
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            watchers: Vec::new(),
            completions: VecDeque::new(),
        }
    }

    pub fn pending_len(&self) -> usize {
        self.watchers.iter().map(|watcher| watcher.waiting.len()).sum()
    }

    pub fn register(
        &mut self,
        file_object: u64,
        directory: &str,
        completion_filter: u32,
        watch_tree: bool,
        buffer_length: u32,
        context: C,
    ) -> Result<DirectoryNotifyId, u32> {
        self.admit(
            WatchOwner::Handle(file_object), directory, completion_filter, watch_tree, buffer_length, context,
        )
    }

    /// Watch `directory` for a File this filesystem does not hold open itself. Its owner ends the
    /// request with [`Self::finish`], and the watcher with [`Self::cleanup_layered_file`].
    pub fn watch(
        &mut self,
        file: u64,
        directory: &str,
        completion_filter: u32,
        watch_tree: bool,
        buffer_length: u32,
        context: C,
    ) -> Result<DirectoryNotifyId, u32> {
        self.admit(
            WatchOwner::LayeredFile(file), directory, completion_filter, watch_tree, buffer_length,
            context,
        )
    }

    fn admit(
        &mut self,
        owner: WatchOwner,
        directory: &str,
        completion_filter: u32,
        watch_tree: bool,
        buffer_length: u32,
        context: C,
    ) -> Result<DirectoryNotifyId, u32> {
        if directory.is_empty()
            || !directory.starts_with('\\')
            || completion_filter == 0
            || completion_filter & !FILE_NOTIFY_VALID_MASK != 0
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let index = match self.watchers.iter().position(|watcher| watcher.owner == owner) {
            Some(index) => index,
            None => self.add_watcher(
                owner, directory, completion_filter, watch_tree, buffer_length,
            )?,
        };
        let watcher = &mut self.watchers[index];
        watcher.waiting.try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        self.completions.try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let id = DirectoryNotifyId(self.next_id.max(1));
        self.next_id = self.next_id.wrapping_add(1).max(1);
        watcher.waiting.push_back(WaitingRequest { id, buffer_length, context });
        self.deliver(index);
        Ok(id)
    }

    fn add_watcher(
        &mut self,
        owner: WatchOwner,
        directory: &str,
        completion_filter: u32,
        watch_tree: bool,
        buffer_length: u32,
    ) -> Result<usize, u32> {
        self.watchers.try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        let mut normalized = directory.to_string();
        while normalized.len() > 1 && normalized.ends_with('\\') {
            normalized.pop();
        }
        self.watchers.push(DirectoryWatcher {
            owner,
            directory: normalized,
            completion_filter,
            watch_tree,
            changes: ChangeBuffer {
                capacity: buffer_length as usize,
                bytes: Vec::new(),
                last_record: 0,
                overflowed: false,
            },
            waiting: VecDeque::new(),
        });
        Ok(self.watchers.len() - 1)
    }

    /// Give what a watcher has kept to its oldest request. Returns whether one took it.
    fn deliver(&mut self, index: usize) -> bool {
        let watcher = &mut self.watchers[index];
        if watcher.changes.is_empty() {
            return false;
        }
        let Some(request) = watcher.waiting.pop_front() else {
            return false;
        };
        let (status, bytes) = watcher.changes.take(request.buffer_length);
        self.completions.push_back(DirectoryNotifyCompletion {
            id: request.id,
            context: request.context,
            status,
            information: bytes.len() as u32,
            bytes,
        });
        true
    }

    pub fn cancel(&mut self, id: DirectoryNotifyId) -> bool {
        self.finish(id, STATUS_CANCELLED)
    }

    /// End one waiting request with `status`. False when it already has a result.
    pub fn finish(&mut self, id: DirectoryNotifyId, status: u32) -> bool {
        for watcher in &mut self.watchers {
            let waiting = watcher.waiting.iter().position(|request| request.id == id);
            if let Some(request) = waiting.and_then(|index| watcher.waiting.remove(index)) {
                self.completions.push_back(request.ended(status));
                return true;
            }
        }
        false
    }

    /// The handle is cleaned up: end its requests and drop the changes it never asked for.
    /// Returns how many requests ended.
    pub fn cleanup_file_object(&mut self, file_object: u64) -> usize {
        self.cleanup(WatchOwner::Handle(file_object))
    }

    /// The same for a File of a layered volume.
    pub fn cleanup_layered_file(&mut self, file: u64) -> usize {
        self.cleanup(WatchOwner::LayeredFile(file))
    }

    fn cleanup(&mut self, owner: WatchOwner) -> usize {
        let Some(index) = self.watchers.iter().position(|watcher| watcher.owner == owner) else {
            return 0;
        };
        let waiting = self.watchers.remove(index).waiting;
        let ended = waiting.len();
        self.completions
            .extend(waiting.into_iter().map(|request| request.ended(STATUS_NOTIFY_CLEANUP)));
        ended
    }

    pub fn report_change(&mut self, change: DirectoryChange<'_>) -> usize {
        self.report_changes(core::slice::from_ref(&change))
    }

    /// Report one atomic filesystem mutation. A rename supplies the old and new records together
    /// so a waiting request cannot observe half of the namespace transition. Returns how many
    /// requests got a result; a watcher without one keeps the change.
    pub fn report_changes(&mut self, changes: &[DirectoryChange<'_>]) -> usize {
        let mut completed = 0;
        for index in 0..self.watchers.len() {
            let watcher = &mut self.watchers[index];
            for change in changes {
                if change.filter & watcher.completion_filter == 0 {
                    continue;
                }
                if let Some(name) =
                    relative_name(&watcher.directory, change.full_path, watcher.watch_tree)
                {
                    watcher.changes.append(change.action, name);
                }
            }
            completed += usize::from(self.deliver(index));
        }
        completed
    }

    pub fn pop_completion(&mut self) -> Option<DirectoryNotifyCompletion<C>> {
        self.completions.pop_front()
    }

    pub fn completion(&self, id: DirectoryNotifyId) -> Option<&DirectoryNotifyCompletion<C>> {
        self.completions
            .iter()
            .find(|completion| completion.id == id)
    }
}

impl<C> WaitingRequest<C> {
    fn ended(self, status: u32) -> DirectoryNotifyCompletion<C> {
        DirectoryNotifyCompletion {
            id: self.id,
            context: self.context,
            status,
            information: 0,
            bytes: Vec::new(),
        }
    }
}

impl<C: PartialEq> DirectoryNotifyTable<C> {
    /// Inspect one retained terminal completion without consuming its bytes. Only an unknown
    /// nonzero identity returns None; a crossed request context or malformed result is an error.
    pub fn completion_exact(
        &self,
        id: DirectoryNotifyId,
        expected_context: &C,
    ) -> Result<Option<&DirectoryNotifyCompletion<C>>, u32> {
        if id.raw() == 0 {
            return Err(STATUS_INVALID_HANDLE);
        }
        let Some(completion) = self.completion(id) else {
            return Ok(None);
        };
        if &completion.context != expected_context {
            return Err(STATUS_INVALID_HANDLE);
        }
        if completion.status == 0x0000_0103 // STATUS_PENDING
            || completion.information as usize != completion.bytes.len()
            || (completion.status != STATUS_SUCCESS && completion.information != 0)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(Some(completion))
    }

    /// Take one terminal completion out of the table.
    pub fn take_completion(
        &mut self,
        id: DirectoryNotifyId,
        expected_context: &C,
    ) -> Result<Option<DirectoryNotifyCompletion<C>>, u32> {
        if self.completion_exact(id, expected_context)?.is_none() {
            return Ok(None);
        }
        let index = self.completions.iter().position(|completion| completion.id == id);
        Ok(index.and_then(|index| self.completions.remove(index)))
    }

    /// Copy an exact byte range while retaining the completion for further copies or retries.
    /// Invalid identity, result shape, or range leaves the entire destination unchanged.
    pub fn copy_completion_bytes(
        &self,
        id: DirectoryNotifyId,
        expected_context: &C,
        offset: usize,
        out: &mut [u8],
    ) -> Result<usize, u32> {
        let completion = self
            .completion_exact(id, expected_context)?
            .ok_or(STATUS_INVALID_HANDLE)?;
        let end = offset
            .checked_add(out.len())
            .ok_or(STATUS_INVALID_PARAMETER)?;
        let bytes = completion
            .bytes
            .get(offset..end)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        out.copy_from_slice(bytes);
        Ok(bytes.len())
    }

    /// Retire exactly one checked completion after its consumer has finished delivery. Errors
    /// retain the original record, and repeated acknowledgement cannot consume a later result.
    pub fn acknowledge_completion(
        &mut self,
        id: DirectoryNotifyId,
        expected_context: &C,
    ) -> Result<(), u32> {
        self.completion_exact(id, expected_context)?
            .ok_or(STATUS_INVALID_HANDLE)?;
        let index = self
            .completions
            .iter()
            .position(|completion| completion.id == id)
            .ok_or(STATUS_INVALID_HANDLE)?;
        self.completions.remove(index);
        Ok(())
    }
}

fn relative_name<'a>(directory: &str, full_path: &'a str, watch_tree: bool) -> Option<&'a str> {
    let suffix = if directory == "\\" {
        full_path.strip_prefix('\\')?
    } else {
        if !full_path
            .get(..directory.len())?
            .eq_ignore_ascii_case(directory)
        {
            return None;
        }
        full_path[directory.len()..].strip_prefix('\\')?
    };
    if suffix.is_empty() || (!watch_tree && suffix.contains('\\')) {
        None
    } else {
        Some(suffix)
    }
}

#[cfg(test)]
#[path = "notify_delivery/tests.rs"]
mod delivery_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn names(bytes: &[u8]) -> Vec<(u32, String)> {
        let mut result = Vec::new();
        let mut offset = 0;
        loop {
            let next = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            let action = u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap());
            let name_len =
                u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().unwrap()) as usize;
            let name = String::from_utf16(
                &bytes[offset + 12..offset + 12 + name_len]
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            result.push((action, name));
            if next == 0 {
                return result;
            }
            offset += next;
        }
    }

    #[test]
    fn direct_and_tree_watches_filter_relative_names() {
        let mut table = DirectoryNotifyTable::new();
        table
            .register(
                1,
                r"\Profiles",
                FILE_NOTIFY_CHANGE_FILE_NAME,
                false,
                256,
                10,
            )
            .unwrap();
        table
            .register(2, r"\Profiles", FILE_NOTIFY_CHANGE_FILE_NAME, true, 256, 20)
            .unwrap();
        assert_eq!(
            table.report_change(DirectoryChange {
                full_path: r"\Profiles\Alice\ntuser.dat",
                filter: FILE_NOTIFY_CHANGE_FILE_NAME,
                action: FILE_ACTION_ADDED,
            }),
            1
        );
        let completion = table.pop_completion().unwrap();
        assert_eq!(completion.context, 20);
        assert_eq!(
            names(&completion.bytes),
            vec![(FILE_ACTION_ADDED, "Alice\\ntuser.dat".into())]
        );
        assert_eq!(table.pending_len(), 1);
    }

    #[test]
    fn rename_pair_is_delivered_atomically() {
        let mut table = DirectoryNotifyTable::new();
        table
            .register(7, r"\Temp", FILE_NOTIFY_CHANGE_FILE_NAME, false, 256, 33)
            .unwrap();
        assert_eq!(
            table.report_changes(&[
                DirectoryChange {
                    full_path: r"\Temp\old.txt",
                    filter: FILE_NOTIFY_CHANGE_FILE_NAME,
                    action: FILE_ACTION_RENAMED_OLD_NAME,
                },
                DirectoryChange {
                    full_path: r"\Temp\new.txt",
                    filter: FILE_NOTIFY_CHANGE_FILE_NAME,
                    action: FILE_ACTION_RENAMED_NEW_NAME,
                },
            ]),
            1
        );
        let completion = table.pop_completion().unwrap();
        assert_eq!(completion.status, STATUS_SUCCESS);
        assert_eq!(
            names(&completion.bytes),
            vec![
                (FILE_ACTION_RENAMED_OLD_NAME, "old.txt".into()),
                (FILE_ACTION_RENAMED_NEW_NAME, "new.txt".into()),
            ]
        );
    }

    #[test]
    fn overflow_cleanup_and_cancel_are_terminal_one_shot_results() {
        let mut table = DirectoryNotifyTable::new();
        let overflow = table
            .register(1, r"\", FILE_NOTIFY_CHANGE_FILE_NAME, true, 12, 1)
            .unwrap();
        assert_eq!(
            table.report_change(DirectoryChange {
                full_path: r"\long-name",
                filter: FILE_NOTIFY_CHANGE_FILE_NAME,
                action: FILE_ACTION_ADDED,
            }),
            1
        );
        let completion = table.pop_completion().unwrap();
        assert_eq!(completion.id, overflow);
        assert_eq!(completion.status, STATUS_NOTIFY_ENUM_DIR);
        assert_eq!(completion.information, 0);

        let cancelled = table
            .register(2, r"\", FILE_NOTIFY_CHANGE_FILE_NAME, true, 64, 2)
            .unwrap();
        assert!(table.cancel(cancelled));
        assert_eq!(
            table.completion(cancelled).unwrap().status,
            STATUS_CANCELLED
        );
        table.acknowledge_completion(cancelled, &2).unwrap();

        table
            .register(3, r"\", FILE_NOTIFY_CHANGE_FILE_NAME, true, 64, 3)
            .unwrap();
        table
            .register(3, r"\", FILE_NOTIFY_CHANGE_FILE_NAME, true, 64, 4)
            .unwrap();
        assert_eq!(table.cleanup_file_object(3), 2);
        assert_eq!(
            table.pop_completion().unwrap().status,
            STATUS_NOTIFY_CLEANUP
        );
        assert_eq!(
            table.pop_completion().unwrap().status,
            STATUS_NOTIFY_CLEANUP
        );
    }

    #[test]
    fn registration_rejects_invalid_filters_and_paths() {
        let mut table = DirectoryNotifyTable::<u64>::new();
        assert_eq!(
            table.register(1, r"\Temp", 0, false, 64, 0),
            Err(STATUS_INVALID_PARAMETER)
        );
        assert_eq!(
            table.register(1, "Temp", FILE_NOTIFY_CHANGE_FILE_NAME, false, 64, 0),
            Err(STATUS_INVALID_PARAMETER)
        );
        assert_eq!(
            table.register(1, r"\Temp", 0x1000, false, 64, 0),
            Err(STATUS_INVALID_PARAMETER)
        );
    }

    #[test]
    fn a_layered_watch_ends_only_by_its_own_identity() {
        let mut table = DirectoryNotifyTable::new();
        let watch = table
            .watch(5, r"\Desktop", FILE_NOTIFY_CHANGE_FILE_NAME, false, 256, 9)
            .unwrap();
        // The layered File's number belongs to another namespace than this volume's handles.
        assert_eq!(table.cleanup_file_object(0), 0);
        assert!(table.finish(watch, STATUS_NOTIFY_CLEANUP));
        assert!(!table.finish(watch, STATUS_CANCELLED), "one result only");
        assert_eq!(
            table.completion(watch).unwrap().status,
            STATUS_NOTIFY_CLEANUP
        );
    }

    #[test]
    fn a_change_elsewhere_with_a_long_character_is_not_compared_mid_character() {
        let mut table = DirectoryNotifyTable::new();
        table
            .watch(5, r"\Temp", FILE_NOTIFY_CHANGE_FILE_NAME, true, 256, 9)
            .unwrap();
        // The watched path's length falls inside the three-byte character.
        let change = DirectoryChange {
            full_path: "\\abc\u{20ac}\\new.txt",
            filter: FILE_NOTIFY_CHANGE_FILE_NAME,
            action: FILE_ACTION_ADDED,
        };
        assert_eq!(table.report_change(change), 0);
    }

    const NAME: u32 = FILE_NOTIFY_CHANGE_FILE_NAME;

    fn added(path: &str) -> DirectoryChange<'_> {
        DirectoryChange { full_path: path, filter: NAME, action: FILE_ACTION_ADDED }
    }

    #[test]
    fn changes_between_two_requests_answer_the_second() {
        let mut table = DirectoryNotifyTable::new();
        table.watch(5, r"\Temp", NAME, false, 256, 1).unwrap();
        assert_eq!(table.report_change(added(r"\Temp\first")), 1);
        assert_eq!(names(&table.pop_completion().unwrap().bytes), vec![(1, "first".into())]);
        for path in [r"\Temp\odd", r"\Temp\second", r"\Other\x", r"\Temp\third"] {
            assert_eq!(table.report_change(added(path)), 0, "no request waits");
        }
        let second = table.watch(5, r"\Temp", NAME, false, 256, 2).unwrap();
        let completion = table.pop_completion().unwrap();
        assert_eq!((completion.id, completion.context, completion.status), (second, 2, STATUS_SUCCESS));
        assert_eq!(completion.information as usize, completion.bytes.len());
        assert_eq!(
            names(&completion.bytes),
            vec![(1, "odd".into()), (1, "second".into()), (1, "third".into())]
        );
        table.watch(5, r"\Temp", NAME, false, 256, 3).unwrap();
        assert_eq!((table.pending_len(), table.pop_completion()), (1, None), "each is told once");
    }

    #[test]
    fn a_full_buffer_asks_for_a_new_listing_once() {
        let mut table = DirectoryNotifyTable::new();
        table.watch(5, r"\", NAME, false, 32, 1).unwrap();
        table.report_change(added(r"\a"));
        table.pop_completion().unwrap();
        // 14 bytes, padded to 16, and 14 more fit. The third does not.
        for path in [r"\b", r"\c", r"\d"] {
            table.report_change(added(path));
        }
        table.watch(5, r"\", NAME, false, 32, 2).unwrap();
        let completion = table.pop_completion().unwrap();
        assert_eq!((completion.status, completion.information), (STATUS_NOTIFY_ENUM_DIR, 0));
        table.report_change(added(r"\e"));
        table.watch(5, r"\", NAME, false, 32, 3).unwrap();
        assert_eq!(names(&table.pop_completion().unwrap().bytes), vec![(1, "e".into())]);
        // A later request may be smaller than the first, which sized the buffer.
        table.report_change(added(r"\f"));
        table.watch(5, r"\", NAME, false, 13, 4).unwrap();
        assert_eq!(table.pop_completion().unwrap().status, STATUS_NOTIFY_ENUM_DIR);
    }

    #[test]
    fn the_first_request_sets_the_filter_and_one_change_answers_one_request() {
        let mut table = DirectoryNotifyTable::new();
        let first = table.watch(5, r"\", NAME, false, 64, 1).unwrap();
        let second = table.watch(5, r"\", FILE_NOTIFY_CHANGE_SIZE, false, 64, 2).unwrap();
        for expected in [first, second] {
            assert_eq!(table.report_change(added(r"\a")), 1);
            assert_eq!(table.pop_completion().unwrap().id, expected);
        }
    }

    #[test]
    fn a_closed_directory_keeps_nothing() {
        let mut table = DirectoryNotifyTable::new();
        table.watch(5, r"\", NAME, false, 64, 1).unwrap();
        table.register(5, r"\", NAME, false, 64, 2).unwrap();
        table.report_change(added(r"\a"));
        table.report_change(added(r"\b"));
        while table.pop_completion().is_some() {}
        assert_eq!(table.cleanup_layered_file(5), 0);
        // The same number names another open now; the handle of that number is not affected.
        table.watch(5, r"\", NAME, false, 64, 3).unwrap();
        assert_eq!(table.pop_completion(), None);
        table.register(5, r"\", NAME, false, 64, 4).unwrap();
        assert_eq!(names(&table.pop_completion().unwrap().bytes), vec![(1, "b".into())]);
    }
}
