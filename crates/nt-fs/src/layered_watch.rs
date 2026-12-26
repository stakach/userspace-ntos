//! Directory change requests on Files a layered volume has open.
//!
//! Every change to a layered volume goes through its writable layer, so that layer's table is where
//! a watch waits, whichever layer holds the directory. The writable layer can be away while its
//! owner saves it. Starting and ending a watch therefore only record what is wanted, and
//! [`LayeredWatches::advance`] applies it once the volume is back.

use alloc::string::String;
use alloc::vec::Vec;

use crate::{DirectoryNotifyId, FileSystem, STATUS_CANCELLED, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_NOTIFY_CLEANUP};

/// What the caller of the request asked for.
pub struct WatchRequest {
    /// The directory from the root of the volume, with its leading backslash.
    pub directory: String,
    pub completion_filter: u32,
    pub watch_tree: bool,
    pub buffer_length: u32,
}

enum Phase {
    Starting(WatchRequest),
    Waiting(DirectoryNotifyId),
    Done { status: u32, bytes: Vec<u8>, published: bool },
}

struct Watch {
    irp: u64,
    file: u64,
    phase: Phase,
    ending: Option<u32>,
}

/// The requests of one volume, in arrival order.
#[derive(Default)]
pub struct LayeredWatches {
    rows: Vec<Watch>,
    /// Files that have asked for changes. The volume keeps later ones for each until its cleanup.
    files: Vec<WatchedFile>,
}

struct WatchedFile {
    file: u64,
    closed: bool,
}

impl LayeredWatches {
    pub const fn new() -> Self {
        Self { rows: Vec::new(), files: Vec::new() }
    }

    pub fn begin(&mut self, irp: u64, file: u64, request: WatchRequest) -> Result<(), u32> {
        self.rows.try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        if !self.files.iter().any(|watched| watched.file == file && !watched.closed) {
            self.files.try_reserve(1).map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
            self.files.push(WatchedFile { file, closed: false });
        }
        self.rows.push(Watch { irp, file, phase: Phase::Starting(request), ending: None });
        Ok(())
    }

    /// The File's last handle closed: its requests end with `STATUS_NOTIFY_CLEANUP`.
    pub fn cleanup_file(&mut self, file: u64) {
        for row in self.rows.iter_mut().filter(|row| row.file == file) {
            row.end(STATUS_NOTIFY_CLEANUP);
        }
        for watched in self.files.iter_mut().filter(|watched| watched.file == file) {
            watched.closed = true;
        }
    }

    /// False when `irp` is not a watch, or already has its result.
    pub fn cancel(&mut self, irp: u64) -> bool {
        self.rows.iter_mut().find(|row| row.irp == irp)
            .is_some_and(|row| row.end(STATUS_CANCELLED))
    }

    /// Whether a request needs the volume before it can finish, or a closed File has changes there.
    pub fn needs_volume(&self) -> bool {
        self.rows.iter().any(|row| !matches!(row.phase, Phase::Done { .. }))
            || self.files.iter().any(|watched| watched.closed)
    }

    /// Start, end and collect requests on the volume. Returns how many moved.
    pub fn advance(&mut self, volume: &mut FileSystem) -> usize {
        let moved = self.rows.iter_mut().map(|row| usize::from(row.advance(volume))).sum();
        // Its requests have their results now, so only unclaimed changes are left to drop.
        self.files.retain(|watched| {
            if watched.closed {
                volume.cleanup_directory_watch(watched.file);
            }
            !watched.closed
        });
        moved
    }

    /// The next result to report: the IRP, its status and its byte count. Each is given once.
    pub fn next_completion(&mut self) -> Option<(u64, u32, usize)> {
        self.rows.iter_mut().find_map(|row| match &mut row.phase {
            Phase::Done { status, bytes, published } if !*published => {
                *published = true;
                Some((row.irp, *status, bytes.len()))
            }
            _ => None,
        })
    }

    /// Copy a reported result's bytes from `offset`. `None` when `irp` has no reported result.
    pub fn copy(&self, irp: u64, offset: usize, output: &mut [u8]) -> Option<usize> {
        let bytes = self.rows.iter().find_map(|row| match &row.phase {
            Phase::Done { bytes, published: true, .. } if row.irp == irp => Some(bytes),
            _ => None,
        })?;
        let rest = bytes.get(offset..)?;
        let copied = rest.len().min(output.len());
        output[..copied].copy_from_slice(&rest[..copied]);
        Some(copied)
    }

    /// Forget a reported result. False when `irp` has none.
    pub fn acknowledge(&mut self, irp: u64) -> bool {
        let reported = self.rows.iter().position(|row| row.irp == irp
            && matches!(row.phase, Phase::Done { published: true, .. }));
        reported.map(|index| self.rows.remove(index)).is_some()
    }
}

impl Watch {
    fn end(&mut self, status: u32) -> bool {
        match self.phase {
            Phase::Starting(_) => self.phase = Phase::done(status, Vec::new()),
            Phase::Waiting(_) if self.ending.is_none() => self.ending = Some(status),
            _ => return false,
        }
        true
    }

    fn advance(&mut self, volume: &mut FileSystem) -> bool {
        match &self.phase {
            Phase::Starting(request) => {
                self.phase = match volume.watch_directory(self.file, &request.directory,
                    request.completion_filter, request.watch_tree, request.buffer_length, self.irp)
                {
                    Ok(id) => Phase::Waiting(id),
                    Err(status) => Phase::done(status, Vec::new()),
                };
                true
            }
            &Phase::Waiting(id) => {
                if let Some(status) = self.ending {
                    // A change that was reported first keeps its result.
                    volume.finish_directory_watch(id, status);
                }
                self.phase = match volume.take_directory_watch(id, self.irp) {
                    Ok(None) => return false,
                    Ok(Some(result)) => Phase::done(result.status, result.bytes),
                    Err(status) => Phase::done(status, Vec::new()),
                };
                true
            }
            Phase::Done { .. } => false,
        }
    }
}

impl Phase {
    fn done(status: u32, bytes: Vec<u8>) -> Self {
        Self::Done { status, bytes, published: false }
    }
}

#[cfg(test)]
#[path = "layered_watch/tests.rs"]
mod tests;
