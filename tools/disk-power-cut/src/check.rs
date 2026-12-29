//! Recover the writable volume from the disk of every cut.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use nt_boot_volume::RecoveryError;
use nt_hive_core::{
    encode_log_record, try_encode_image, try_replay_log, Hive, HiveKind, HiveLogOp,
    RegistryValueType,
};

use crate::disk::settle;
use crate::{Choice, CutDisk, Recording, SECTOR};

/// What the next boot would find: the volume's files and the SYSTEM hive with its log replayed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State {
    generation: u64,
    volume: u64,
    system: u64,
}

#[derive(Debug)]
pub enum Failure {
    /// The volume cannot be recovered from this disk.
    Refused(RecoveryError),
    /// The SYSTEM hive cannot be composed from what was recovered.
    System(nt_hive_regf::BootSystemHiveComposeError),
    /// Recovery found something that was never there between two flushes.
    NeitherOldNorNew,
}

#[derive(Default)]
pub struct Report {
    pub flushes: usize,
    pub cuts: usize,
    /// Cuts that were found in the state of the flush before, and of the one after.
    pub old: usize,
    pub new: usize,
    /// Sectors written outside the reserved area, which this check knows nothing about.
    pub elsewhere: usize,
    /// The flush before the cut, what was kept, and what went wrong.
    pub failures: Vec<(usize, &'static str, Failure)>,
}

fn digest(bytes: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

/// The least that is a SYSTEM hive: one control set, and the choice of it. The boot lays the
/// generated configuration over what it recovered; laying this over it changes next to nothing.
pub fn smallest_system_hive() -> Vec<u8> {
    let mut hive = Hive::new(HiveKind::System);
    let changes = [
        HiveLogOp::CreateKey { path: "ControlSet001" },
        HiveLogOp::CreateKey { path: "Select" },
        HiveLogOp::SetValue {
            path: "Select",
            name: "Current",
            value_type: RegistryValueType::Dword,
            data: &1u32.to_le_bytes(),
        },
    ];
    let log: Vec<u8> =
        (1..).zip(&changes).flat_map(|(sequence, op)| encode_log_record(op, sequence)).collect();
    try_replay_log(&mut hive, &log, 0).expect("three changes in order");
    try_encode_image(&hive).expect("a small hive")
}

fn recover(disk: CutDisk<'_>, overlay: &[u8], system_hive: &str) -> Result<Option<State>, Failure> {
    let Some(found) = nt_boot_volume::recover(disk, system_hive).map_err(Failure::Refused)? else {
        return Ok(None);
    };
    let primary = found.system_primary.as_deref();
    let composed = match found.system_suffix {
        Some(suffix) => nt_hive_regf::compose_boot_system_hive_with_wal_suffix(
            None, primary, &found.system_log, overlay, suffix,
        ),
        None => nt_hive_regf::compose_boot_system_hive(None, primary, &found.system_log, overlay),
    }
    .map_err(Failure::System)?;
    let system = try_encode_image(&composed.hive).expect("a composed hive");
    let volume = found.fs.export_volume_snapshot().expect("a recovered volume");
    Ok(Some(State {
        generation: found.metadata.generation,
        volume: digest(&volume),
        system: digest(&system),
    }))
}

/// The ways to lose part of an epoch that are most likely to matter: its end, its beginning, all
/// but its last sector's worth, and sectors at random.
fn cuts(sectors: usize, random: usize, choice: &mut Choice) -> Vec<(&'static str, Vec<bool>)> {
    let kept = |keep: &dyn Fn(usize) -> bool| (0..sectors).map(keep).collect::<Vec<_>>();
    let mut cuts = vec![
        ("all but the last sector", kept(&|index| index + 1 < sectors)),
        ("only the last sector", kept(&|index| index + 1 == sectors)),
        ("the first half", kept(&|index| index < sectors / 2)),
    ];
    if sectors < 3 {
        cuts.truncate(sectors);
    }
    for _ in 0..random {
        cuts.push(("random sectors", (0..sectors).map(|_| choice.coin()).collect()));
    }
    cuts
}

/// `reserve` is the reserved area before the recording and starts at sector `start` of the disk.
/// `random` more cuts of each epoch keep sectors at random.
pub fn check(
    mut reserve: Vec<u8>,
    start: u64,
    recording: &Recording,
    system_hive: &str,
    random: usize,
) -> Report {
    let mut report = Report::default();
    let mut choice = Choice::new(recording.epochs.len() as u64);
    let end = start + (reserve.len() / SECTOR) as u64;
    let overlay = smallest_system_hive();
    let whole = "everything";
    let mut before = record(&mut report, 0, whole, recover(CutDisk::new(&reserve), &overlay, system_hive));
    for (flush, epoch) in recording.epochs.iter().enumerate() {
        report.flushes = flush;
        settle(&mut reserve, start, epoch, true);
        let ours: Vec<_> = epoch.sectors().filter(|(lba, _)| (start..end).contains(lba)).collect();
        if !ours.is_empty() {
            let disk = |keep: &dyn Fn(usize) -> bool| {
                let mut disk = CutDisk::new(&reserve);
                for (_, (lba, data)) in ours.iter().enumerate().filter(|(index, _)| keep(*index)) {
                    disk.put(lba - start, data);
                }
                disk
            };
            let after = record(&mut report, flush, whole, recover(disk(&|_| true), &overlay, system_hive));
            for (name, kept) in cuts(ours.len(), random, &mut choice) {
                report.cuts += 1;
                match recover(disk(&|index| kept[index]), &overlay, system_hive) {
                    Err(failure) => report.failures.push((flush, name, failure)),
                    Ok(state) if Some(state) == before => report.old += 1,
                    Ok(state) if Some(state) == after => report.new += 1,
                    Ok(_) => report.failures.push((flush, name, Failure::NeitherOldNorNew)),
                }
            }
            before = after;
        }
        report.elsewhere += settle(&mut reserve, start, epoch, false);
    }
    report
}

/// The state at a flush; `None` if it is no state at all, which is a failure of its own.
fn record(
    report: &mut Report,
    flush: usize,
    name: &'static str,
    found: Result<Option<State>, Failure>,
) -> Option<Option<State>> {
    found.map_err(|failure| report.failures.push((flush, name, failure))).ok()
}
