//! The file cache of one driver domain: what `CcInitializeCacheMap`, `CcCopyRead`, `CcCopyWrite`,
//! `CcZeroData`, `CcMdlRead`, `CcPrepareMdlWrite`, `CcMapData`, `CcPinRead`, `CcFlushCache`,
//! `CcPurgeCacheSection`, `CcSetFileSizes` and `CcUninitializeCacheMap` do.
//!
//! A stream is keyed by its `SECTION_OBJECT_POINTERS`, which every file object of the stream
//! shares. Its data is held in views of [`VIEW_BYTES`]. Several threads of the driver use the
//! cache at once, and every transfer goes back into the file system, which may use the cache for
//! another stream meanwhile. So one lock covers the bookkeeping only; it is never held across a
//! transfer, a callback or a copy. Pages in transit are marked and others wait for them.
//!
//! Memory is bounded. A write that leaves more than half of the views with unwritten data writes
//! its stream out before it returns, so there is always a view that can be given to another range
//! or is about to be free. Data handed out in place holds at most a quarter of the views, and
//! together with pinned data at most three eighths.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::cell::UnsafeCell;

mod claims;
pub use claims::PinClaim;

pub const PAGE_BYTES: u64 = 4096;
pub const VIEW_PAGES: u32 = 16;
pub const VIEW_BYTES: u64 = PAGE_BYTES * VIEW_PAGES as u64;

pub const STATUS_INVALID_PARAMETER: i32 = 0xC000_000D_u32 as i32;
pub const STATUS_END_OF_FILE: i32 = 0xC000_0011_u32 as i32;
pub const STATUS_INSUFFICIENT_RESOURCES: i32 = 0xC000_009A_u32 as i32;

/// How often the unwritten data of a closed stream is offered to a file system that refuses it.
const CLOSED_WRITE_ATTEMPTS: u32 = 3;

/// `CC_FILE_SIZES`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CcFileSizes {
    pub allocation_size: i64,
    pub file_size: i64,
    /// `i64::MAX` when the file system does not keep a valid data length.
    pub valid_data_length: i64,
}

/// The `CACHE_MANAGER_CALLBACKS` of a stream and their context.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LazyWriteOwner {
    pub callbacks: u64,
    pub context: u64,
}

/// What a file system asks for one stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheAttributes {
    /// Read no more than what is asked for.
    pub no_read_ahead: bool,
    /// Unwritten data waits for a flush; the lazy writer leaves it alone.
    pub no_write_behind: bool,
}

/// A write that waits until the cache has room for it. The cache only calls its owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeferredWrite {
    pub routine: u64,
    pub contexts: [u64; 2],
    pub bytes: u64,
}

/// What [`DriverCache::purge`] did.
#[derive(Debug, PartialEq, Eq)]
pub struct Purged {
    /// Nothing of the range is cached any more. Data in somebody's hands stays.
    pub complete: bool,
    /// The file objects that lost their private cache map.
    pub files: Vec<u64>,
}

/// What the cache needs from the system around it.
pub trait CacheHost {
    fn lock(&self);
    fn unlock(&self);
    /// Give up the lock, sleep until `notify`, and take the lock again. May return early.
    fn wait(&self);
    fn notify(&self);
    /// `VIEW_BYTES` of page-aligned memory, or null. Called with the lock held.
    fn allocate_view(&self) -> *mut u8;
    /// # Safety
    /// `view` came from `allocate_view` and is no longer used.
    unsafe fn free_view(&self, view: *mut u8);
    /// Run `lazy_write` later, or as soon as possible. Called with the lock held.
    fn schedule(&self, soon: bool);
    /// The stream has a cache map: set `SharedCacheMap`. Called with the lock held.
    fn attach(&self, stream: u64);
    /// The stream has no cache map any more: clear `SharedCacheMap`. Called with the lock held.
    fn detach(&self, stream: u64);

    // The rest is called without the lock.

    /// A paging read. Returns the bytes before the end of the file.
    fn read(&self, file: u64, offset: u64, buffer: *mut u8, length: u32) -> Result<u32, i32>;
    fn write(&self, file: u64, offset: u64, buffer: *const u8, length: u32) -> Result<(), i32>;
    /// Tell the file system how far the file now holds data.
    fn advance_valid_data(&self, file: u64, valid_data_length: i64) -> Result<(), i32>;
    fn acquire_for_lazy_write(&self, owner: LazyWriteOwner) -> bool;
    fn release_from_lazy_write(&self, owner: LazyWriteOwner);
    /// Data that could not be written is dropped.
    fn lost_write(&self, file: u64, status: i32);
    /// There is room for the write now.
    fn post(&self, write: DeferredWrite);
    /// Give back the reference on `file` and signal the uninitialize events.
    fn closed(&self, file: u64, events: Vec<u64>);
}

struct View {
    index: u64,
    data: *mut u8,
    valid: u16,
    dirty: u16,
    /// Pages whose first contents are on their way in; nobody else may look at them.
    filling: u16,
    /// Pages being written out. They stay readable and may become dirty again.
    writing: u16,
    /// Copies and transfers that use `data`, and pieces of it in their users' hands.
    users: u32,
    pieces: u32,
    used: u64,
}

struct Stream {
    /// The file object transfers go through; the cache holds a reference on it.
    file: u64,
    owner: LazyWriteOwner,
    attributes: CacheAttributes,
    sizes: CcFileSizes,
    /// How far cached writes have reached.
    written_to: i64,
    /// The file objects with a private cache map.
    openers: Vec<u64>,
    /// Operations that need the stream to stay.
    active: u32,
    views: Vec<View>,
    events: Vec<u64>,
    /// A thread writes under the lazy write callbacks. File systems expect one at a time.
    lazy_writer: bool,
    failed_writes: u32,
}

/// Cached data that its user reaches in place, until [`DriverCache::release`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    pub data: *mut u8,
    pub length: u32,
}

/// The answer to [`DriverCache::map`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapping {
    InPlace(Piece),
    /// The range spans views, or enough of them are handed out. A copy has to do.
    Copy,
    WouldBlock,
}

/// Where a write takes its bytes from.
#[derive(Clone, Copy)]
enum Source {
    Bytes(*const u8),
    /// Pages of a mapped file, of which the last may end beyond the end of the file.
    Pages(*const u8),
    Zeros,
}

impl Stream {
    /// Whether the disk does not have all data yet. That includes data on its way there.
    fn has_unwritten(&self) -> bool {
        self.views.iter().any(|view| view.dirty | view.writing != 0)
    }

    /// Whether the lazy writer writes this stream's data. The last close asks for that too.
    fn is_lazily_written(&self) -> bool {
        (self.openers.is_empty() || !self.attributes.no_write_behind) && self.has_unwritten()
    }
}

struct State {
    streams: BTreeMap<u64, Box<Stream>>,
    claims: Vec<PinClaim>,
    deferred: VecDeque<DeferredWrite>,
    views: usize,
    /// Views with pieces in their users' hands.
    held_views: usize,
    dirty_views: usize,
    /// Flushes under way, also those that wait for their turn.
    flushes: usize,
    tick: u64,
}

pub struct DriverCache<H> {
    pub host: H,
    maximum_views: usize,
    state: UnsafeCell<State>,
}

// SAFETY: `state` is only reached with the host's lock held.
unsafe impl<H: Sync> Sync for DriverCache<H> {}
// SAFETY: the views are plain memory owned by the cache.
unsafe impl<H: Send> Send for DriverCache<H> {}

fn mask(first: u32, end: u32) -> u16 {
    (((1u32 << end) - 1) & !((1u32 << first) - 1)) as u16
}

/// The first unbroken run of set bits, as first and end page.
fn first_run(pages: u16) -> (u32, u32) {
    let first = pages.trailing_zeros();
    (first, first + (pages >> first).trailing_ones())
}

fn pages_up(bytes: u64) -> u64 {
    bytes.next_multiple_of(PAGE_BYTES)
}

/// How many views `length` bytes may touch, about.
fn views_of(length: u64) -> usize {
    (length / VIEW_BYTES) as usize + 1
}

/// The part of a byte range inside view `index`: its pages, whole or in part.
fn pages_in_view(index: u64, start: u64, end: u64) -> u16 {
    let base = index * VIEW_BYTES;
    let first = start.clamp(base, base + VIEW_BYTES) - base;
    let end = end.clamp(base, base + VIEW_BYTES) - base;
    if first >= end {
        return 0;
    }
    mask((first / PAGE_BYTES) as u32, end.div_ceil(PAGE_BYTES) as u32)
}

enum Ready {
    Yes,
    /// The lock was given up; look again.
    Again,
    WouldBlock,
}

enum WriteReady {
    /// The write may go on; these of its pages hold nothing yet.
    Fresh(u16),
    Again,
    WouldBlock,
}

impl State {
    fn stream(&mut self, key: u64) -> &mut Stream {
        self.streams.get_mut(&key).expect("an active stream stays")
    }

    fn view(&mut self, key: u64, index: u64) -> Option<&mut View> {
        self.stream(key)
            .views
            .iter_mut()
            .find(|view| view.index == index)
    }

    fn set_dirty(&mut self, key: u64, index: u64, dirty: u16) {
        let view = self.view(key, index).expect("a view in use stays");
        let (before, after) = (view.dirty != 0, dirty != 0);
        view.dirty = dirty;
        self.dirty_views = self.dirty_views + usize::from(after) - usize::from(before);
    }

    /// Whether `views`, given by number, can all have pieces while no more than `limit` do.
    fn may_hold(
        &mut self,
        key: u64,
        mut views: core::ops::RangeInclusive<u64>,
        limit: usize,
    ) -> bool {
        // The held ones cost nothing more.
        let free = limit.saturating_sub(self.held_views);
        let mut wanted = 0;
        views.all(|index| {
            wanted += usize::from(!self.view(key, index).is_some_and(|view| view.pieces != 0));
            wanted <= free
        })
    }
}

impl<H: CacheHost> DriverCache<H> {
    pub fn new(host: H, maximum_views: usize) -> Self {
        assert!(maximum_views >= 4);
        let state = State {
            streams: BTreeMap::new(),
            claims: Vec::new(),
            deferred: VecDeque::new(),
            views: 0,
            held_views: 0,
            dirty_views: 0,
            flushes: 0,
            tick: 0,
        };
        Self {
            host,
            maximum_views,
            state: UnsafeCell::new(state),
        }
    }

    /// The caller holds the lock and lets go of the borrow before it gives the lock up.
    #[allow(clippy::mut_from_ref)]
    unsafe fn state(&self) -> &mut State {
        &mut *self.state.get()
    }

    fn unlocked<R>(&self, work: impl FnOnce() -> R) -> R {
        self.host.unlock();
        let result = work();
        self.host.lock();
        result
    }

    /// Run `work` with the lock held on a stream that stays until it returns.
    fn with_stream<R>(&self, key: u64, work: impl FnOnce() -> R) -> Option<R> {
        self.host.lock();
        let result = self.with_stream_locked(key, work);
        self.host.unlock();
        result
    }

    fn with_stream_locked<R>(&self, key: u64, work: impl FnOnce() -> R) -> Option<R> {
        // SAFETY: the lock is held here and whenever `work` returns.
        unsafe {
            self.state().streams.get_mut(&key)?.active += 1;
            let result = work();
            self.state().stream(key).active -= 1;
            self.retire_if_closed(key);
            Some(result)
        }
    }

    /// `CcInitializeCacheMap`. `Ok(true)` when this made the cache map, which then owns the
    /// reference the caller took on `file`.
    pub fn open(
        &self,
        stream: u64,
        file: u64,
        sizes: CcFileSizes,
        owner: LazyWriteOwner,
    ) -> Result<bool, i32> {
        self.host.lock();
        // SAFETY: the lock is held.
        let state = unsafe { self.state() };
        let result = (|| {
            if let Some(known) = state.streams.get_mut(&stream) {
                if !known.openers.contains(&file) {
                    known
                        .openers
                        .try_reserve(1)
                        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                    known.openers.push(file);
                }
                return Ok(false);
            }
            let mut openers = Vec::new();
            openers
                .try_reserve(1)
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            openers.push(file);
            state.streams.insert(
                stream,
                Box::new(Stream {
                    file,
                    owner,
                    attributes: CacheAttributes::default(),
                    sizes,
                    written_to: 0,
                    openers,
                    active: 0,
                    views: Vec::new(),
                    events: Vec::new(),
                    lazy_writer: false,
                    failed_writes: 0,
                }),
            );
            self.host.attach(stream);
            Ok(true)
        })();
        self.host.unlock();
        result
    }

    /// `CcUninitializeCacheMap`: whether `file` had a private cache map. The last file object
    /// takes the cache with it, once its data is written; then `event` is signalled.
    pub fn close(&self, stream: u64, file: u64, truncate: Option<i64>, event: Option<u64>) -> bool {
        let closed = self.with_stream(stream, || {
            // SAFETY: the lock is held.
            let known = unsafe { self.state() }.stream(stream);
            let opened = known.openers.iter().position(|opener| *opener == file);
            if let Some(position) = opened {
                known.openers.swap_remove(position);
            }
            known.events.extend(event);
            if known.openers.is_empty() {
                if let Some(size) = truncate.filter(|size| *size < known.sizes.file_size) {
                    let sizes = CcFileSizes {
                        file_size: size,
                        ..known.sizes
                    };
                    self.resize(stream, sizes);
                }
                // SAFETY: the lock is held again.
                if unsafe { self.state() }
                    .stream(stream)
                    .views
                    .iter()
                    .any(|view| view.dirty != 0)
                {
                    self.host.schedule(true);
                }
            }
            opened.is_some()
        });
        if closed.is_none() {
            // Nothing is cached, so the stream is as closed as it can be.
            if let Some(event) = event {
                self.host.closed(0, Vec::from([event]));
            }
        }
        closed.unwrap_or(false)
    }

    /// The lock is held; it is given up and taken again when the stream goes.
    fn retire_if_closed(&self, key: u64) {
        // SAFETY: the lock is held, and nothing refers to a stream without openers or activity.
        unsafe {
            let state = self.state();
            let known = state.stream(key);
            let busy = |view: &View| view.dirty != 0 || view.users != 0;
            if !known.openers.is_empty() || known.active != 0 || known.views.iter().any(busy) {
                return;
            }
            let known = state.streams.remove(&key).expect("just found");
            state.views -= known.views.len();
            for view in &known.views {
                self.host.free_view(view.data);
            }
            self.host.detach(key);
            self.host.notify();
            self.unlocked(|| self.host.closed(known.file, known.events));
        }
    }

    /// `CcCopyRead`: the bytes copied, or `None` when that needs a wait and `wait` is false.
    ///
    /// # Safety
    /// `destination` is writable for `length` bytes.
    pub unsafe fn read(
        &self,
        stream: u64,
        offset: u64,
        destination: *mut u8,
        length: usize,
        wait: bool,
    ) -> Result<Option<usize>, i32> {
        self.copy_out(stream, offset, destination, length, wait)
            .unwrap_or(Err(STATUS_INVALID_PARAMETER))
    }

    /// `None` when the file is not cached.
    unsafe fn copy_out(
        &self,
        stream: u64,
        offset: u64,
        destination: *mut u8,
        length: usize,
        wait: bool,
    ) -> Option<Result<Option<usize>, i32>> {
        self.with_stream(stream, || {
            let size = self.state().stream(stream).sizes.file_size.max(0) as u64;
            let end = offset.saturating_add(length as u64).min(size);
            let mut at = offset;
            while at < end {
                let index = at / VIEW_BYTES;
                let stop = end.min((index + 1) * VIEW_BYTES);
                match self.ready(stream, index, pages_in_view(index, at, stop), wait)? {
                    Ready::Yes => {}
                    Ready::Again => continue,
                    Ready::WouldBlock => return Ok(None),
                }
                let source = self.enter(stream, index, 0).add((at % VIEW_BYTES) as usize);
                let target = destination.add((at - offset) as usize);
                self.unlocked(|| source.copy_to_nonoverlapping(target, (stop - at) as usize));
                self.leave(stream, index);
                at = stop;
            }
            Ok(Some(end.saturating_sub(offset) as usize))
        })
    }

    /// `CcCopyWrite`: whether the data is in the cache; false when that needs a wait and `wait`
    /// is false. The file system has set a file size that covers the range.
    ///
    /// # Safety
    /// `source` is readable for `length` bytes.
    pub unsafe fn write(
        &self,
        stream: u64,
        offset: u64,
        source: *const u8,
        length: usize,
        wait: bool,
        through: bool,
    ) -> Result<bool, i32> {
        let end = offset
            .checked_add(length as u64)
            .ok_or(STATUS_INVALID_PARAMETER)?;
        self.store(stream, offset, end, Source::Bytes(source), wait, through)
            .unwrap_or(Err(STATUS_INVALID_PARAMETER))
            .map(|stored| stored.is_some())
    }

    /// `CcZeroData` of a cached file: like a write of zeros. What lies beyond the end of the file
    /// is zero anyway.
    pub fn zero(
        &self,
        stream: u64,
        start: u64,
        end: u64,
        wait: bool,
        through: bool,
    ) -> Result<bool, i32> {
        // SAFETY: zeros are read from nowhere.
        unsafe { self.store(stream, start, end, Source::Zeros, wait, through) }
            .unwrap_or(Err(STATUS_INVALID_PARAMETER))
            .map(|stored| stored.is_some())
    }

    /// The bytes stored, or `Ok(None)` when that needs a wait and `wait` is false. `None` when the
    /// file is not cached.
    unsafe fn store(
        &self,
        stream: u64,
        offset: u64,
        end: u64,
        source: Source,
        wait: bool,
        through: bool,
    ) -> Option<Result<Option<usize>, i32>> {
        self.with_stream(stream, || {
            let size = self.state().stream(stream).sizes.file_size.max(0) as u64;
            let end = match source {
                Source::Zeros | Source::Pages(_) => end.min(size),
                Source::Bytes(_) if end > size => return Err(STATUS_INVALID_PARAMETER),
                Source::Bytes(_) => end,
            };
            let mut at = offset;
            while at < end {
                if !wait && self.state().dirty_views >= self.maximum_views / 2 {
                    return Ok(None);
                }
                let index = at / VIEW_BYTES;
                let stop = end.min((index + 1) * VIEW_BYTES);
                let fresh = match self.ready_for_write(stream, at, stop, wait)? {
                    WriteReady::Fresh(fresh) => fresh,
                    WriteReady::Again => continue,
                    WriteReady::WouldBlock => return Ok(None),
                };
                let pages = pages_in_view(index, at, stop);
                let view_data = self.enter(stream, index, fresh);
                self.unlocked(|| {
                    let last_page = mask((stop - 1) as u32 % VIEW_BYTES as u32 / 4096, 16);
                    if fresh & last_page != 0 {
                        // The rest of the last page lies beyond the end of the file.
                        let tail = pages_up(stop) - stop;
                        let from = (stop - index * VIEW_BYTES) as usize;
                        view_data.add(from).write_bytes(0, tail as usize);
                    }
                    let to = view_data.add((at % VIEW_BYTES) as usize);
                    let count = (stop - at) as usize;
                    match source {
                        Source::Bytes(source) | Source::Pages(source) => source
                            .add((at - offset) as usize)
                            .copy_to_nonoverlapping(to, count),
                        Source::Zeros => to.write_bytes(0, count),
                    }
                });
                let view = self.leave(stream, index);
                view.filling &= !fresh;
                view.valid |= pages;
                self.changed(stream, at, stop);
                if fresh != 0 {
                    self.host.notify();
                }
                self.limit_dirty(stream)?;
                at = stop;
            }
            if through {
                self.flush_range(stream, offset, end).0?;
            } else if offset < end {
                self.host.schedule(false);
            }
            Ok(Some(end.saturating_sub(offset) as usize))
        })
    }

    /// The Memory Manager reads pages of a mapped file. A cached file has its newest data here and
    /// not on the volume. `None` when the file is not cached: the file system answers.
    ///
    /// # Safety
    /// `destination` is writable for `length` bytes.
    pub unsafe fn page_in(
        &self,
        stream: u64,
        offset: u64,
        destination: *mut u8,
        length: usize,
    ) -> Option<Result<usize, i32>> {
        let read = self.copy_out(stream, offset, destination, length, true)?;
        Some(
            match read.map(|read| read.expect("a read that may wait ends")) {
                Ok(0) if length != 0 => Err(STATUS_END_OF_FILE),
                read => read,
            },
        )
    }

    /// The Memory Manager writes pages of a mapped file: they replace what is cached and reach the
    /// volume. A page may end beyond the end of the file; those bytes are not written.
    ///
    /// # Safety
    /// `source` is readable for `length` bytes.
    pub unsafe fn page_out(
        &self,
        stream: u64,
        offset: u64,
        source: *const u8,
        length: usize,
    ) -> Option<Result<usize, i32>> {
        let end = offset.saturating_add(length as u64);
        let stored = self.store(stream, offset, end, Source::Pages(source), true, true)?;
        Some(stored.map(|stored| stored.expect("a write that may wait ends")))
    }

    /// `CcMdlRead`: the data of a range in place, up to the end of the file. It stays where it is
    /// until every piece is given back.
    pub fn pieces_to_read(&self, stream: u64, offset: u64, length: u32) -> Result<Vec<Piece>, i32> {
        self.pieces(stream, offset, length, false)
    }

    /// `CcPrepareMdlWrite`: a range in place for the caller to fill. The file system has set a
    /// file size that covers it. Pages the range covers as a whole
    /// need not be read; they hold zeros or what the file holds.
    pub fn pieces_to_write(
        &self,
        stream: u64,
        offset: u64,
        length: u32,
    ) -> Result<Vec<Piece>, i32> {
        self.pieces(stream, offset, length, true)
    }

    fn pieces(
        &self,
        stream: u64,
        offset: u64,
        length: u32,
        write: bool,
    ) -> Result<Vec<Piece>, i32> {
        let mut pieces = Vec::new();
        let result = self.with_stream(stream, || {
            // SAFETY: the lock is held at every use.
            unsafe {
                let size = self.state().stream(stream).sizes.file_size.max(0) as u64;
                let mut end = offset
                    .checked_add(u64::from(length))
                    .ok_or(STATUS_INVALID_PARAMETER)?;
                if write && end > size {
                    return Err(STATUS_INVALID_PARAMETER);
                }
                end = end.min(size);
                if offset >= end {
                    return Ok(());
                }
                let (first, last) = (offset / VIEW_BYTES, (end - 1) / VIEW_BYTES);
                let limit = self.maximum_views / 4;
                if !self.state().may_hold(stream, first..=last, limit) {
                    return Err(STATUS_INSUFFICIENT_RESOURCES);
                }
                pieces
                    .try_reserve_exact((last - first + 1) as usize)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                let mut at = offset;
                while at < end {
                    let index = at / VIEW_BYTES;
                    let stop = end.min((index + 1) * VIEW_BYTES);
                    let fresh = if write {
                        self.ready_for_write(stream, at, stop, true)
                    } else {
                        self.ready(stream, index, pages_in_view(index, at, stop), true)
                            .map(|ready| match ready {
                                Ready::Yes => WriteReady::Fresh(0),
                                _ => WriteReady::Again,
                            })
                    };
                    let fresh = match fresh {
                        Ok(WriteReady::Fresh(fresh)) => fresh,
                        Ok(_) => continue,
                        Err(status) => return Err(status),
                    };
                    // Others may have taken theirs while the lock was given up.
                    if !self.state().may_hold(stream, index..=index, limit) {
                        return Err(STATUS_INSUFFICIENT_RESOURCES);
                    }
                    let data = self.hold(stream, index, fresh);
                    if fresh != 0 {
                        self.unlocked(|| {
                            for page in (0..VIEW_PAGES).filter(|page| fresh & (1 << page) != 0) {
                                data.add((u64::from(page) * PAGE_BYTES) as usize)
                                    .write_bytes(0, PAGE_BYTES as usize);
                            }
                        });
                        let view = self.state().view(stream, index).expect("in use");
                        view.filling &= !fresh;
                        view.valid |= fresh;
                        self.host.notify();
                    }
                    pieces.push(Piece {
                        data: data.add((at % VIEW_BYTES) as usize),
                        length: (stop - at) as u32,
                    });
                    at = stop;
                }
                Ok(())
            }
        });
        match result.unwrap_or(Err(STATUS_INVALID_PARAMETER)) {
            Ok(()) => Ok(pieces),
            Err(status) => {
                if !pieces.is_empty() {
                    self.release(stream, pieces, false, false)
                        .expect("clean pieces are not written");
                }
                Err(status)
            }
        }
    }

    /// `CcMapData`: one unbroken range to look at, until [`Self::release`]. It may reach to the
    /// end of the file's last page.
    pub fn map(&self, stream: u64, offset: u64, length: u32, wait: bool) -> Result<Mapping, i32> {
        self.in_place(stream, offset, length, wait, self.maximum_views / 4)
    }

    /// `CcPinRead`: one unbroken range to change in place, until [`Self::unpin`]. `None` when
    /// that needs a wait and `wait` is false. It must lie inside one view: a copy would not be
    /// what the others see.
    pub fn pin(
        &self,
        stream: u64,
        offset: u64,
        length: u32,
        wait: bool,
    ) -> Result<Option<Piece>, i32> {
        match self.in_place(stream, offset, length, wait, self.maximum_views * 3 / 8)? {
            Mapping::InPlace(piece) => Ok(Some(piece)),
            Mapping::WouldBlock => Ok(None),
            Mapping::Copy => Err(STATUS_INSUFFICIENT_RESOURCES),
        }
    }

    /// `CcSetDirtyPinnedData`: the user of a piece changes it, now or before it is given back.
    pub fn set_dirty(&self, stream: u64, piece: Piece) {
        self.with_stream(stream, || {
            // SAFETY: the lock is held.
            unsafe {
                let (start, end) = self.place(stream, piece);
                self.changed(stream, start, end);
            }
            self.host.schedule(false);
        });
    }

    /// `CcUnpinData`, and with `through` `CcUnpinRepinnedBcb`: a pinned piece is given back. A
    /// `dirty` one counts as changed until now, whatever was written of it before.
    pub fn unpin(&self, stream: u64, piece: Piece, dirty: bool, through: bool) -> Result<(), i32> {
        self.with_stream(stream, || {
            // SAFETY: the lock is held at every use.
            unsafe {
                let (start, end) = self.place(stream, piece);
                self.give_back(stream, start / VIEW_BYTES);
                if !dirty {
                    return Ok(());
                }
                self.changed(stream, start, end);
                if through {
                    return self.flush_range(stream, start, end).0;
                }
                // The caller may own what a write of other data needs, so the lazy writer does it.
                let many = self.state().dirty_views > self.maximum_views / 2;
                self.host.schedule(many);
                Ok(())
            }
        })
        .unwrap_or(Err(STATUS_INVALID_PARAMETER))
    }

    /// The file object a cached stream is paged through.
    pub fn file_of(&self, stream: u64) -> Option<u64> {
        self.host.lock();
        // SAFETY: the lock is held.
        let known = unsafe { self.state() }.streams.get(&stream);
        let file = known.map(|known| known.file);
        self.host.unlock();
        file
    }

    /// `CcIsThereDirtyData`: whether a file that `of` picks has data to write.
    pub fn has_unwritten(&self, of: impl Fn(u64) -> bool) -> bool {
        self.host.lock();
        // SAFETY: the lock is held.
        let streams = &unsafe { self.state() }.streams;
        let found = streams
            .values()
            .any(|known| known.has_unwritten() && of(known.file));
        self.host.unlock();
        found
    }

    fn in_place(
        &self,
        stream: u64,
        offset: u64,
        length: u32,
        wait: bool,
        limit: usize,
    ) -> Result<Mapping, i32> {
        self.with_stream(stream, || {
            // SAFETY: the lock is held at every use.
            unsafe {
                let size = self.state().stream(stream).sizes.file_size.max(0) as u64;
                let end = offset
                    .checked_add(u64::from(length))
                    .filter(|end| length != 0 && *end <= pages_up(size))
                    .ok_or(STATUS_INVALID_PARAMETER)?;
                let index = offset / VIEW_BYTES;
                loop {
                    let fits = self.state().may_hold(stream, index..=index, limit);
                    if !fits || index != (end - 1) / VIEW_BYTES {
                        return Ok(Mapping::Copy);
                    }
                    match self.ready(stream, index, pages_in_view(index, offset, end), wait)? {
                        Ready::Yes => break,
                        Ready::Again => {}
                        Ready::WouldBlock => return Ok(Mapping::WouldBlock),
                    }
                }
                let data = self.hold(stream, index, 0);
                Ok(Mapping::InPlace(Piece {
                    data: data.add((offset % VIEW_BYTES) as usize),
                    length,
                }))
            }
        })
        .unwrap_or(Err(STATUS_INVALID_PARAMETER))
    }

    /// `CcMdlReadComplete`, `CcUnpinData`, and with `written` `CcMdlWriteComplete`: the caller is done with
    /// pieces of `stream`. It takes them one after the other with the lock held.
    pub fn release(
        &self,
        stream: u64,
        pieces: impl IntoIterator<Item = Piece>,
        written: bool,
        through: bool,
    ) -> Result<(), i32> {
        self.with_stream(stream, || {
            // SAFETY: the lock is held at every use.
            unsafe {
                let mut range = (u64::MAX, 0_u64);
                for piece in pieces {
                    let (start, end) = self.place(stream, piece);
                    range = (range.0.min(start), range.1.max(end));
                    self.give_back(stream, start / VIEW_BYTES);
                    if written {
                        self.changed(stream, start, end);
                    }
                }
                if !written || range.1 == 0 {
                    return Ok(());
                }
                if through {
                    self.flush_range(stream, range.0, range.1).0?;
                } else {
                    self.host.schedule(false);
                }
                self.limit_dirty(stream)
            }
        })
        .unwrap_or(Err(STATUS_INVALID_PARAMETER))
    }

    /// `CcCanIWrite`: whether `length` more bytes may wait in the cache. A caller that can wait
    /// owns no file system resource, so it writes data out itself. A new write stands behind the
    /// deferred ones; one of those is `retrying`.
    pub fn can_write(&self, length: u64, wait: bool, retrying: bool) -> bool {
        let fits = || {
            self.host.lock();
            // SAFETY: the lock is held.
            let turn = retrying || unsafe { self.state() }.deferred.is_empty();
            let fits = turn && self.has_room(length, 0);
            self.host.unlock();
            fits
        };
        fits()
            || (wait && {
                self.lazy_write();
                fits()
            })
    }

    /// Whether the views of `length` bytes may become dirty besides `others`. The lock is held.
    fn has_room(&self, length: u64, others: usize) -> bool {
        // SAFETY: the lock is held.
        let dirty = unsafe { self.state() }.dirty_views.saturating_add(others);
        dirty == 0 || dirty.saturating_add(views_of(length)) <= self.maximum_views / 2
    }

    /// `CcDeferWrite`: call the owner of a write once it fits, a `retrying` one first.
    pub fn defer(&self, write: DeferredWrite, retrying: bool) {
        self.host.lock();
        // SAFETY: the lock is held.
        let deferred = &mut unsafe { self.state() }.deferred;
        let kept = deferred.try_reserve(1).is_ok();
        if kept && retrying {
            deferred.push_front(write);
        } else if kept {
            deferred.push_back(write);
        }
        self.host.schedule(true);
        self.host.unlock();
        if !kept {
            // Then it has to try again until there is room.
            self.host.post(write);
        }
    }

    /// Call the owners of the deferred writes that fit, all together.
    fn post_deferred(&self) {
        let mut others = 0;
        loop {
            self.host.lock();
            // SAFETY: the lock is held.
            let next = unsafe { self.state() }.deferred.front().copied();
            let next = next.filter(|write| self.has_room(write.bytes, others));
            if next.is_some() {
                // SAFETY: the lock is held.
                unsafe { self.state() }.deferred.pop_front();
            }
            self.host.unlock();
            let Some(write) = next else { return };
            others += views_of(write.bytes);
            self.host.post(write);
        }
    }

    /// `CcSetAdditionalCacheAttributes`.
    pub fn set_attributes(&self, stream: u64, attributes: CacheAttributes) {
        self.with_stream(stream, || {
            // SAFETY: the lock is held.
            unsafe { self.state() }.stream(stream).attributes = attributes;
        });
    }

    /// `MmPrefetchPages`: read a range that will be used soon, as long as that takes no view from
    /// anybody. `None` when the stream is not cached.
    pub fn prefetch(&self, stream: u64, offset: u64, length: u64) -> Option<Result<(), i32>> {
        self.with_stream(stream, || {
            // SAFETY: the lock is held at every use.
            unsafe {
                let size = self.state().stream(stream).sizes.file_size.max(0) as u64;
                let end = offset.saturating_add(length).min(pages_up(size));
                let mut at = offset;
                while at < end {
                    let index = at / VIEW_BYTES;
                    if self.state().view(stream, index).is_none()
                        && self.state().views >= self.maximum_views
                    {
                        break;
                    }
                    if let Ready::Yes =
                        self.ready(stream, index, pages_in_view(index, at, end), true)?
                    {
                        at = (index + 1) * VIEW_BYTES;
                    }
                }
                Ok(())
            }
        })
    }

    /// `CcMdlWriteAbort`: pieces that were to be filled are given back. What they hold is not
    /// the file's data, so it is read again when somebody wants it.
    pub fn abort(&self, stream: u64, pieces: impl IntoIterator<Item = Piece>) {
        self.with_stream(stream, || {
            for piece in pieces {
                // SAFETY: the lock is held.
                unsafe {
                    let (start, end) = self.place(stream, piece);
                    let index = start / VIEW_BYTES;
                    self.give_back(stream, index);
                    let view = self.state().view(stream, index).expect("just used");
                    if view.users == 0 {
                        view.valid &= !(pages_in_view(index, start, end) & !view.dirty);
                    }
                }
            }
        });
    }

    /// `CcFlushCache` of one stream, or of a range of it: the status and the bytes written.
    pub fn flush(&self, stream: u64, range: Option<(u64, u64)>) -> (Result<(), i32>, u64) {
        let (start, end) = match range {
            Some((offset, length)) => (offset, offset.saturating_add(length)),
            None => (0, u64::MAX),
        };
        self.with_stream(stream, || self.flush_range(stream, start, end))
            .unwrap_or((Ok(()), 0))
    }

    /// `CcSetFileSizes`.
    pub fn set_sizes(&self, stream: u64, sizes: CcFileSizes) {
        self.with_stream(stream, || self.resize(stream, sizes));
    }

    /// `CcPurgeCacheSection`: forget a range, or everything, without writing it. `uninitialize`
    /// also takes the private cache maps away.
    pub fn purge(&self, stream: u64, range: Option<(u64, u64)>, uninitialize: bool) -> Purged {
        let (start, end) = match range {
            Some((offset, length)) if length != 0 => (offset, offset.saturating_add(length)),
            Some((offset, _)) => (offset, u64::MAX),
            None => (0, u64::MAX),
        };
        self.with_stream(stream, || {
            // SAFETY: the lock is held.
            let known = unsafe { self.state() }.stream(stream);
            let held = |view: &View| view.pieces != 0 && pages_in_view(view.index, start, end) != 0;
            let complete = !known.views.iter().any(held);
            if complete {
                self.drop_pages(stream, start, end);
            }
            let files = if uninitialize {
                // SAFETY: the lock is held again.
                core::mem::take(&mut unsafe { self.state() }.stream(stream).openers)
            } else {
                Vec::new()
            };
            Purged { complete, files }
        })
        .unwrap_or(Purged {
            complete: true,
            files: Vec::new(),
        })
    }

    /// Write everything that waits, under each stream's lazy write callbacks, and let go of the
    /// closed streams. What another thread is writing lazily is written too when this returns.
    /// Returns whether data is left to write.
    pub fn lazy_write(&self) -> bool {
        self.host.lock();
        let mut after = 0;
        // SAFETY: the lock is held at every use.
        unsafe {
            loop {
                let waiting = |known: &Stream| {
                    known.openers.is_empty() || known.lazy_writer || known.is_lazily_written()
                };
                let next = self
                    .state()
                    .streams
                    .range(after..)
                    .find(|(_, known)| waiting(known));
                let Some(key) = next.map(|(key, _)| *key) else {
                    break;
                };
                self.with_stream_locked(key, || self.lazy_write_stream(key));
                let Some(next) = key.checked_add(1) else {
                    break;
                };
                after = next;
            }
            self.host.unlock();
            self.post_deferred();
            self.host.lock();
            let state = self.state();
            let left = !state.deferred.is_empty()
                || state
                    .streams
                    .values()
                    .any(|known| known.is_lazily_written());
            self.host.unlock();
            left
        }
    }

    /// Another thread's lazy write of the stream ends first.
    unsafe fn lazy_write_stream(&self, key: u64) {
        while core::mem::replace(&mut self.state().stream(key).lazy_writer, true) {
            self.host.wait();
        }
        self.lazy_write_alone(key);
        self.state().stream(key).lazy_writer = false;
        self.host.notify();
    }

    unsafe fn lazy_write_alone(&self, key: u64) {
        let owner = self.state().stream(key).owner;
        if !self.unlocked(|| self.host.acquire_for_lazy_write(owner)) {
            return;
        }
        let mut result = self.flush_range(key, 0, u64::MAX).0;
        let known = self.state().stream(key);
        let (file, reached) = (known.file, known.written_to.min(known.sizes.file_size));
        if result.is_ok() && reached > known.sizes.valid_data_length {
            result = self.unlocked(|| self.host.advance_valid_data(file, reached));
            if result.is_ok() {
                let known = self.state().stream(key);
                known.sizes.valid_data_length = known.sizes.valid_data_length.max(reached);
            }
        }
        self.unlocked(|| self.host.release_from_lazy_write(owner));
        let known = self.state().stream(key);
        match result {
            Ok(()) => known.failed_writes = 0,
            Err(status) if known.openers.is_empty() => {
                known.failed_writes += 1;
                if known.failed_writes >= CLOSED_WRITE_ATTEMPTS {
                    self.drop_pages(key, 0, u64::MAX);
                    self.unlocked(|| self.host.lost_write(file, status));
                }
            }
            Err(_) => {}
        }
    }

    // ---- With the lock held ----

    /// Make `pages` of a view hold the file's data.
    fn ready(&self, key: u64, index: u64, pages: u16, wait: bool) -> Result<Ready, i32> {
        // SAFETY: the lock is held; no borrow is kept across the calls that give it up.
        unsafe {
            if self.state().view(key, index).is_none() {
                return self.add_view(key, index, wait);
            }
            let state = self.state();
            let size = pages_up(state.stream(key).sizes.file_size.max(0) as u64);
            let view = state.view(key, index).expect("just found");
            let missing = pages & !view.valid;
            if missing == 0 {
                return Ok(Ready::Yes);
            }
            if !wait {
                return Ok(Ready::WouldBlock);
            }
            if missing & view.filling != 0 {
                self.host.wait();
                return Ok(Ready::Again);
            }
            // Read on to the end of the view or of the file: the next read is often there.
            let (first, _) = first_run(missing);
            let mut absent = !(view.valid | view.filling) & pages_in_view(index, 0, size);
            if state.stream(key).attributes.no_read_ahead {
                absent = 0;
            }
            let (_, end) = first_run((absent | missing) & mask(first, VIEW_PAGES));
            let run = mask(first, end);
            let data = self
                .enter(key, index, run)
                .add(first as usize * PAGE_BYTES as usize);
            let length = (end - first) * PAGE_BYTES as u32;
            let offset = index * VIEW_BYTES + u64::from(first) * PAGE_BYTES;
            let file = self.state().stream(key).file;
            let result = self.unlocked(|| {
                let held = match self.host.read(file, offset, data, length) {
                    Err(STATUS_END_OF_FILE) => 0,
                    other => other?.min(length),
                };
                data.add(held as usize)
                    .write_bytes(0, (length - held) as usize);
                Ok(())
            });
            let view = self.leave(key, index);
            view.filling &= !run;
            if result.is_ok() {
                view.valid |= run;
            }
            self.host.notify();
            result.map(|()| Ready::Again)
        }
    }

    /// Make the view of `at..stop` ready for a write. A page the write covers only in part keeps
    /// the rest of what the file holds.
    fn ready_for_write(&self, key: u64, at: u64, stop: u64, wait: bool) -> Result<WriteReady, i32> {
        let index = at / VIEW_BYTES;
        let pages = pages_in_view(index, at, stop);
        // SAFETY: the lock is held; no borrow is kept across the calls that give it up.
        unsafe {
            let size = self.state().stream(key).sizes.file_size.max(0) as u64;
            let mut kept = 0;
            if !at.is_multiple_of(PAGE_BYTES) {
                kept |= pages_in_view(index, at, at + 1);
            }
            if !stop.is_multiple_of(PAGE_BYTES) && stop < size {
                kept |= pages_in_view(index, stop - 1, stop);
            }
            match self.ready(key, index, kept, wait)? {
                Ready::Yes => {}
                Ready::Again => return Ok(WriteReady::Again),
                Ready::WouldBlock => return Ok(WriteReady::WouldBlock),
            }
            let view = self.state().view(key, index).expect("just made ready");
            if pages & view.filling == 0 {
                return Ok(WriteReady::Fresh(pages & !view.valid));
            }
            if !wait {
                return Ok(WriteReady::WouldBlock);
            }
            self.host.wait();
            Ok(WriteReady::Again)
        }
    }

    /// `start..end`, inside one view, holds data that the file does not have yet.
    unsafe fn changed(&self, key: u64, start: u64, end: u64) {
        let index = start / VIEW_BYTES;
        let view = self
            .state()
            .view(key, index)
            .expect("a view just used stays");
        // A page that was dropped meanwhile no longer holds data of the file.
        let dirty = view.dirty | (pages_in_view(index, start, end) & view.valid);
        self.state().set_dirty(key, index, dirty);
        let known = self.state().stream(key);
        known.written_to = known.written_to.max(end as i64);
    }

    /// The lock is still held after a view became dirty, so whenever another thread looks and
    /// finds too many unwritten views, this flush is under way and the thread can wait for it.
    fn limit_dirty(&self, key: u64) -> Result<(), i32> {
        // SAFETY: the lock is held.
        if unsafe { self.state() }.dirty_views > self.maximum_views / 2 {
            self.flush_range(key, 0, u64::MAX).0?;
        }
        Ok(())
    }

    fn add_view(&self, key: u64, index: u64, wait: bool) -> Result<Ready, i32> {
        // SAFETY: the lock is held.
        unsafe {
            if self.state().views < self.maximum_views {
                let known = self.state().stream(key);
                known
                    .views
                    .try_reserve(1)
                    .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
                let data = self.host.allocate_view();
                if !data.is_null() {
                    let (valid, dirty, filling, writing) = (0, 0, 0, 0);
                    let view = View {
                        index,
                        data,
                        valid,
                        dirty,
                        filling,
                        writing,
                        users: 0,
                        pieces: 0,
                        used: 0,
                    };
                    known.views.push(view);
                    self.state().views += 1;
                    return Ok(Ready::Again);
                }
            }
            if self.evict() {
                return Ok(Ready::Again);
            }
            let state = self.state();
            let mut views = state.streams.values().flat_map(|known| &known.views);
            if state.flushes == 0 && !views.any(|view| view.users != 0) {
                return Err(STATUS_INSUFFICIENT_RESOURCES);
            }
            if !wait {
                return Ok(Ready::WouldBlock);
            }
            self.host.wait();
            Ok(Ready::Again)
        }
    }

    /// Free the view that was not used for the longest time and has nothing to write.
    fn evict(&self) -> bool {
        // SAFETY: the lock is held.
        let state = unsafe { self.state() };
        let idle = |view: &View| view.dirty == 0 && view.users == 0;
        let oldest = state
            .streams
            .iter()
            .flat_map(|(key, known)| known.views.iter().map(move |view| (view, *key)))
            .filter(|(view, _)| idle(view))
            .min_by_key(|(view, _)| view.used)
            .map(|(view, key)| (key, view.index));
        let Some((key, index)) = oldest else {
            return false;
        };
        self.free_views(key, |view| view.index == index);
        true
    }

    fn free_views(&self, key: u64, which: impl Fn(&View) -> bool) {
        // SAFETY: the lock is held and the caller picks views nobody uses.
        unsafe {
            let views = &mut self.state().stream(key).views;
            let before = views.len();
            views.retain(|view| {
                let free = which(view);
                if free {
                    debug_assert!(view.users == 0 && view.dirty == 0);
                    self.host.free_view(view.data);
                }
                !free
            });
            let freed = before - views.len();
            self.state().views -= freed;
        }
    }

    /// Use a view's memory with the lock given up. `filling` is published to the others.
    unsafe fn enter(&self, key: u64, index: u64, filling: u16) -> *mut u8 {
        let state = self.state();
        state.tick += 1;
        let tick = state.tick;
        let view = state.view(key, index).expect("a view in use stays");
        view.users += 1;
        view.used = tick;
        view.filling |= filling;
        view.data
    }

    #[allow(clippy::mut_from_ref)]
    unsafe fn leave(&self, key: u64, index: u64) -> &mut View {
        let view = self.state().view(key, index).expect("a view in use stays");
        view.users -= 1;
        if view.users == 0 {
            self.host.notify();
        }
        view
    }

    /// `enter` for a piece that stays with its user until `give_back`.
    unsafe fn hold(&self, key: u64, index: u64, filling: u16) -> *mut u8 {
        let data = self.enter(key, index, filling);
        let state = self.state();
        let view = state.view(key, index).expect("a view in use stays");
        view.pieces += 1;
        let first = view.pieces == 1;
        state.held_views += usize::from(first);
        data
    }

    unsafe fn give_back(&self, key: u64, index: u64) {
        let view = self.leave(key, index);
        view.pieces -= 1;
        let last = view.pieces == 0;
        self.state().held_views -= usize::from(last);
    }

    /// Where in the file a piece lies.
    unsafe fn place(&self, key: u64, piece: Piece) -> (u64, u64) {
        let address = piece.data as u64;
        let holds =
            |view: &&View| (view.data as u64..view.data as u64 + VIEW_BYTES).contains(&address);
        let view = self.state().stream(key).views.iter().find(holds);
        let view = view.expect("a view in use stays");
        let start = view.index * VIEW_BYTES + (address - view.data as u64);
        (start, start + u64::from(piece.length))
    }

    /// Write the unwritten pages of a range and wait for those others are writing.
    fn flush_range(&self, key: u64, start: u64, end: u64) -> (Result<(), i32>, u64) {
        // SAFETY: the lock is held.
        unsafe { self.state() }.flushes += 1;
        let result = self.flush_pages(key, start, end);
        // SAFETY: the lock is held again.
        unsafe { self.state() }.flushes -= 1;
        // A thread that hoped for a view has to look again even if no write succeeded.
        self.host.notify();
        result
    }

    fn flush_pages(&self, key: u64, start: u64, end: u64) -> (Result<(), i32>, u64) {
        let mut result = Ok(());
        let mut written = 0;
        let mut cursor = start;
        // SAFETY: the lock is held; no borrow is kept across the calls that give it up.
        unsafe {
            loop {
                let known = self.state().stream(key);
                let file = known.file;
                let size = pages_up(known.sizes.file_size.max(0) as u64);
                let next = known
                    .views
                    .iter()
                    .map(|view| {
                        let left = pages_in_view(view.index, cursor, end);
                        (view.index, view.dirty & left, view.writing)
                    })
                    .filter(|(_, dirty, _)| *dirty != 0)
                    .min_by_key(|(index, ..)| *index);
                let Some((index, dirty, writing)) = next else {
                    let in_flight =
                        |view: &View| view.writing & pages_in_view(view.index, start, end) != 0;
                    if known.views.iter().any(in_flight) {
                        self.host.wait();
                        continue;
                    }
                    return (result, written);
                };
                let first = dirty.trailing_zeros();
                if writing & (1 << first) != 0 {
                    // Dirty again while the older contents are on their way out.
                    self.host.wait();
                    continue;
                }
                let (first, run_end) = first_run(dirty & !writing);
                let run = mask(first, run_end);
                let offset = index * VIEW_BYTES + u64::from(first) * PAGE_BYTES;
                let length = (run_end - first) * PAGE_BYTES as u32;
                debug_assert!(offset < size, "a resize drops the pages behind the end");
                let all = self.state().view(key, index).expect("just found").dirty;
                self.state().set_dirty(key, index, all & !run);
                let data = self
                    .enter(key, index, 0)
                    .add(first as usize * PAGE_BYTES as usize);
                self.state().view(key, index).expect("in use").writing |= run;
                let outcome = self.unlocked(|| self.host.write(file, offset, data, length));
                self.leave(key, index).writing &= !run;
                match outcome {
                    Ok(()) => written += u64::from(length),
                    Err(status) => {
                        let all = self.state().view(key, index).map_or(0, |view| view.dirty);
                        self.state().set_dirty(key, index, all | run);
                        result = result.and(Err(status));
                    }
                }
                cursor = offset + u64::from(length);
                self.host.notify();
            }
        }
    }

    fn resize(&self, key: u64, sizes: CcFileSizes) {
        // SAFETY: the lock is held.
        unsafe {
            let old = self.state().stream(key).sizes.file_size;
            if sizes.file_size < old {
                let size = sizes.file_size.max(0) as u64;
                self.drop_pages(key, pages_up(size), u64::MAX);
                if !size.is_multiple_of(PAGE_BYTES) {
                    self.settled(key, size, size + 1);
                    let known = self.state().stream(key);
                    let page = pages_in_view(size / VIEW_BYTES, size, size + 1);
                    let view = known
                        .views
                        .iter()
                        .find(|view| view.index == size / VIEW_BYTES);
                    if let Some(view) = view.filter(|view| view.valid & page != 0) {
                        // A later extension must not bring the old contents back.
                        let tail = (pages_up(size) - size) as usize;
                        view.data
                            .add((size % VIEW_BYTES) as usize)
                            .write_bytes(0, tail);
                    }
                }
            }
            let known = self.state().stream(key);
            known.written_to = known.written_to.min(sizes.file_size);
            known.sizes = sizes;
        }
    }

    /// Wait until nobody uses the views of a range.
    unsafe fn settled(&self, key: u64, start: u64, end: u64) {
        let busy = |view: &View| view.users != 0 && pages_in_view(view.index, start, end) != 0;
        while self.state().stream(key).views.iter().any(busy) {
            self.host.wait();
        }
    }

    /// Forget every page a range touches.
    fn drop_pages(&self, key: u64, start: u64, end: u64) {
        // SAFETY: the lock is held.
        unsafe {
            self.settled(key, start, end);
            for position in 0..self.state().stream(key).views.len() {
                let view = &mut self.state().stream(key).views[position];
                let pages = pages_in_view(view.index, start, end);
                view.valid &= !pages;
                let (index, dirty) = (view.index, view.dirty & !pages);
                self.state().set_dirty(key, index, dirty);
            }
            self.free_views(key, |view| view.valid == 0 && view.users == 0);
        }
    }
}

#[cfg(test)]
#[path = "driver_cache_tests.rs"]
mod tests;
