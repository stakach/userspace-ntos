//! The search for the file system that recognizes a volume: the loop of `IopMountVolume`.
//!
//! The first open of a name on a volume with no file system asks every registered file system of
//! the volume's kind to mount it, in registration order, until one does. Opens that arrive while
//! the search runs wait for the same answer; one that arrives later starts a new search, since
//! the volume may have been formatted in between.
//!
//! A recognizer stands for a file system whose driver is not loaded. When it knows the volume it
//! answers `STATUS_FS_DRIVER_REQUIRED`, and is then told to load the driver
//! (`IopLoadFileSystemDriver`). That changes the set of file systems, so all are asked again.

use crate::{
    device_type_needs_vpb, DeviceId, DeviceType, FileSystemClass, HostedDevicePointerRegistration,
    IoManager,
};
use alloc::vec::Vec;
use nt_status::NtStatus;

/// One open's place in a search. It must be given back with [`VolumeMounts::leave`].
#[derive(Debug, Eq, PartialEq)]
#[must_use = "a waiter keeps the search's answer until it leaves"]
pub struct MountWaiter(u64);

enum State {
    /// Ask the next file system.
    Ready,
    /// Tell this recognizer to load its driver.
    Load(HostedDevicePointerRegistration),
    /// A file system was asked and has not answered.
    Asked,
    Settled(Result<(), NtStatus>),
}

struct Search {
    ticket: u64,
    volume: DeviceId,
    state: State,
    /// The file systems that did not recognize the volume, and when the list was what it is.
    refused: Vec<DeviceId>,
    operations: u64,
    last_refusal: NtStatus,
    waiters: usize,
}

#[derive(Default)]
pub struct VolumeMounts {
    searches: Vec<Search>,
    last_ticket: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MountRequest {
    /// `IRP_MN_MOUNT_VOLUME`.
    Mount,
    /// `IRP_MN_LOAD_FILE_SYSTEM`.
    LoadFileSystem,
}

/// What a file system is asked about `volume`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MountQuestion {
    pub ticket: u64,
    pub request: MountRequest,
    pub volume: DeviceId,
    pub file_system: HostedDevicePointerRegistration,
}

/// The kind of file system that `volume` can have.
pub(crate) fn file_system_class(volume: DeviceType) -> FileSystemClass {
    match volume {
        DeviceType::DISK | DeviceType::VIRTUAL_DISK => FileSystemClass::Disk,
        DeviceType::CD_ROM => FileSystemClass::CdRom,
        _ => FileSystemClass::Tape,
    }
}

impl VolumeMounts {
    /// Wait for the running search of `volume`, or start one.
    pub fn join(&mut self, volume: DeviceId) -> Result<MountWaiter, NtStatus> {
        if let Some(search) = self
            .searches
            .iter_mut()
            .find(|search| search.volume == volume && !matches!(search.state, State::Settled(_)))
        {
            search.waiters += 1;
            return Ok(MountWaiter(search.ticket));
        }
        self.searches
            .try_reserve(1)
            .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
        self.last_ticket += 1;
        self.searches.push(Search {
            ticket: self.last_ticket,
            volume,
            state: State::Ready,
            refused: Vec::new(),
            operations: 0,
            last_refusal: NtStatus::UNRECOGNIZED_VOLUME,
            waiters: 1,
        });
        Ok(MountWaiter(self.last_ticket))
    }

    /// The search's answer, once there is one.
    pub fn answer(&self, waiter: &MountWaiter) -> Option<Result<(), NtStatus>> {
        let search = self
            .searches
            .iter()
            .find(|search| search.ticket == waiter.0)?;
        match search.state {
            State::Settled(result) => Some(result),
            _ => None,
        }
    }

    /// The waiter is done with the search. A search nobody waits for ends when no file system
    /// has its question.
    pub fn leave(&mut self, waiter: MountWaiter) {
        if let Some(search) = self
            .searches
            .iter_mut()
            .find(|search| search.ticket == waiter.0)
        {
            search.waiters -= 1;
        }
        self.forget_finished();
    }

    fn forget_finished(&mut self) {
        self.searches
            .retain(|search| search.waiters != 0 || matches!(search.state, State::Asked));
    }

    /// Settle what needs no file system, and find the oldest question `can_ask` lets through.
    /// Nothing is recorded for the question: [`Self::asked`] does that when it was asked.
    pub fn next_question<P>(
        &mut self,
        io: &IoManager<P>,
        can_ask: impl Fn(HostedDevicePointerRegistration) -> bool,
    ) -> Option<MountQuestion> {
        for search in &mut self.searches {
            if !matches!(search.state, State::Ready | State::Load(_)) {
                continue;
            }
            let Some(volume) = io
                .device(search.volume)
                .filter(|volume| !volume.delete_pending)
            else {
                search.state = State::Settled(Err(NtStatus::NO_SUCH_DEVICE));
                continue;
            };
            if io.mounted_file_system(search.volume).is_some() {
                search.state = State::Settled(Ok(()));
                continue;
            }
            if let State::Load(file_system) = search.state {
                // A recognizer that went away has nothing to load.
                if io
                    .registered_file_system_pointers(file_system_class(volume.device_type))
                    .any(|pointer| pointer == file_system)
                {
                    if can_ask(file_system) {
                        return Some(MountQuestion {
                            ticket: search.ticket,
                            request: MountRequest::LoadFileSystem,
                            volume: search.volume,
                            file_system,
                        });
                    }
                    continue;
                }
                search.state = State::Ready;
            }
            // Another set of file systems: those that refused are asked again, as in NT.
            let operations = io.file_system_registration_operations();
            if search.operations != operations {
                search.operations = operations;
                search.refused.clear();
            }
            let class = file_system_class(volume.device_type);
            match io
                .registered_file_system_pointers(class)
                .find(|pointer| !search.refused.contains(&pointer.device_id()))
            {
                None => search.state = State::Settled(Err(search.last_refusal)),
                Some(file_system) if can_ask(file_system) => {
                    return Some(MountQuestion {
                        ticket: search.ticket,
                        request: MountRequest::Mount,
                        volume: search.volume,
                        file_system,
                    });
                }
                Some(_) => {}
            }
        }
        None
    }

    /// `question` was asked: no other file system is until it is answered.
    pub fn asked(&mut self, question: &MountQuestion) {
        if let Some(search) = self.search_mut(question) {
            search.state = State::Asked;
        }
    }

    /// The file system's answer. A device that failed as a whole ends the search; any other
    /// refusal leads to the next file system. Whether a driver could be loaded shows in the set of
    /// file systems, not in the answer.
    pub fn answered(&mut self, question: &MountQuestion, status: NtStatus) {
        let Some(search) = self.search_mut(question) else {
            return;
        };
        search.state = if question.request == MountRequest::LoadFileSystem {
            State::Ready
        } else if status.is_success() {
            State::Settled(Ok(()))
        } else if is_recognition_failure(status) {
            match search.refused.try_reserve(1) {
                Ok(()) => {
                    search.refused.push(question.file_system.device_id());
                    if status == NtStatus::FS_DRIVER_REQUIRED {
                        search.last_refusal = NtStatus::UNRECOGNIZED_VOLUME;
                        State::Load(question.file_system)
                    } else {
                        search.last_refusal = status;
                        State::Ready
                    }
                }
                Err(_) => State::Settled(Err(NtStatus::INSUFFICIENT_RESOURCES)),
            }
        } else {
            State::Settled(Err(status))
        };
        self.forget_finished();
    }

    fn search_mut(&mut self, question: &MountQuestion) -> Option<&mut Search> {
        self.searches
            .iter_mut()
            .find(|search| search.ticket == question.ticket)
    }
}

/// Whether another file system may still know the volume after this refusal.
fn is_recognition_failure(status: NtStatus) -> bool {
    status == NtStatus::UNRECOGNIZED_VOLUME
        || status == NtStatus::FS_DRIVER_REQUIRED
        || !status.is_total_device_failure()
}

impl<P> IoManager<P> {
    /// Whether a name that led to `device` has to wait for a file system to be mounted there.
    pub fn needs_mount(
        &self,
        device: DeviceId,
        remaining: &[u16],
        name_use: crate::volume_mount::DeviceNameUse,
    ) -> bool {
        self.device(device).is_some_and(|record| {
            device_type_needs_vpb(record.device_type.0)
                && !record.delete_pending
                && self.mounted_file_system(device).is_none()
        }) && !crate::volume_mount::names_device_itself(remaining, name_use)
    }
}

#[cfg(test)]
#[path = "volume_mount_search_tests.rs"]
mod tests;
