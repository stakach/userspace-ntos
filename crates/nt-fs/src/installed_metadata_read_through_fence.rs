//! Fail-closed eligibility for copied installed metadata on a native disk route.
//!
//! The Executive owns this fence in the same address space as its metadata cache. It must
//! authenticate the physical disk and classify the canonical SCSI request before invoking the
//! provider. A provider-local atomic would not protect Executive cache hits.

use core::sync::atomic::{AtomicBool, Ordering};

/// A nonempty, checked physical sector interval with an exclusive end.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PhysicalSectorRange {
    start: u64,
    end: u64,
}

impl PhysicalSectorRange {
    pub fn new(start: u64, sectors: u64) -> Option<Self> {
        if sectors == 0 { return None; }
        Some(Self { start, end: start.checked_add(sectors)? })
    }

    fn contains(self, other: Self) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

/// Classification of an authenticated SRB after its full CDB and transfer range are checked.
/// Any unsupported opcode, malformed range, or command with an uncertain effect is mutating.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PossibleScsiEffect {
    ProvenReadOnly,
    Write { lba: u64, sectors: u32 },
    PossiblyMutating,
}

/// `SRB_FLAGS_*` that say how a request is queued, moved and reported, never what the command does
/// to the medium: QUEUE_ACTION_ENABLE, DISABLE_SYNCH_TRANSFER, NO_QUEUE_FREEZE,
/// ADAPTER_CACHE_ENABLE and PORT_DRIVER_ALLOCSENSE. The class driver picks them by what the device
/// reports, such as tagged queuing.
const SRB_POLICY_FLAGS: u32 = 0x02 | 0x08 | 0x100 | 0x200 | 0x20_0000 | SRB_CLASS_FLAGS;
/// `SRB_CLASS_FLAGS_*` of classpnp.h: LOW_PRIORITY, PERSISTANT, PAGING and FREE_MDL. The class
/// driver keeps them in the request for itself.
const SRB_CLASS_FLAGS: u32 = 0xF000_0000;
/// What file systems ask a volume about its medium before they mount it. A driver that does not
/// know one, such as a hard disk's for those of a CD, refuses it. Whatever the lengths, each only
/// reports.
const MOUNT_QUERIES: [u32; 15] = [
    0x0002_4000, // IOCTL_CDROM_READ_TOC
    0x0002_4038, // IOCTL_CDROM_GET_LAST_SESSION
    0x0002_404c, // IOCTL_CDROM_GET_DRIVE_GEOMETRY
    0x0002_4054, // IOCTL_CDROM_READ_TOC_EX
    0x0002_4800, // IOCTL_CDROM_CHECK_VERIFY
    0x0004_1010, // IOCTL_SCSI_GET_CAPABILITIES
    0x0007_0024, // IOCTL_DISK_IS_WRITABLE
    0x0007_0048, // IOCTL_DISK_GET_PARTITION_INFO_EX
    0x0007_0050, // IOCTL_DISK_GET_DRIVE_LAYOUT_EX
    0x0007_4004, // IOCTL_DISK_GET_PARTITION_INFO
    0x0007_405c, // IOCTL_DISK_GET_LENGTH_INFO
    0x0007_4800, // IOCTL_DISK_CHECK_VERIFY
    0x002d_0800, // IOCTL_STORAGE_CHECK_VERIFY2
    0x002d_0c14, // IOCTL_STORAGE_GET_HOTPLUG_INFO
    0x002d_4800, // IOCTL_STORAGE_CHECK_VERIFY
];
/// What the disk driver answers from its own counters, without its medium.
const COUNTER_CONTROLS: [u32; 2] = [
    0x0007_0020, // IOCTL_DISK_PERFORMANCE
    0x0007_0060, // IOCTL_DISK_PERFORMANCE_OFF
];
const DATA_IN: u32 = 0x40;
const DATA_OUT: u32 = 0x80;

impl PossibleScsiEffect {
    /// Classify proven read-only external disk controls from their canonical request shapes.
    /// The caller must first authenticate the physical disk stack; other controls may mutate
    /// media even when their access bits appear read-only.
    pub fn from_disk_device_control(ioctl_code: u32, input_len: u32, output_len: u32) -> Self {
        const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002d_1400;
        const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002d_1080;
        const IOCTL_SCSI_GET_ADDRESS: u32 = 0x0004_1018;
        const IOCTL_STORAGE_PREDICT_FAILURE: u32 = 0x002d_1100;
        const IOCTL_DISK_GET_DRIVE_GEOMETRY: u32 = 0x0007_0000;
        const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00a0;
        if (ioctl_code == IOCTL_STORAGE_QUERY_PROPERTY && input_len >= 12 && output_len >= 8)
            || (ioctl_code == IOCTL_STORAGE_GET_DEVICE_NUMBER && input_len == 0 && output_len >= 12)
            || (ioctl_code == IOCTL_STORAGE_PREDICT_FAILURE && input_len == 0 && output_len >= 516)
            || (ioctl_code == IOCTL_SCSI_GET_ADDRESS && input_len == 0 && output_len >= 8)
            || (ioctl_code == IOCTL_DISK_GET_DRIVE_GEOMETRY && input_len == 0 && output_len >= 24)
            || (ioctl_code == IOCTL_DISK_GET_DRIVE_GEOMETRY_EX && input_len == 0 && output_len >= 40)
            || MOUNT_QUERIES.contains(&ioctl_code)
            || COUNTER_CONTROLS.contains(&ioctl_code)
        {
            Self::ProvenReadOnly
        } else {
            Self::PossiblyMutating
        }
    }

    /// Classify only the pointer-free legacy SRB/CDB encodings used by the native block route.
    /// The Executive must first authenticate the route and validate the canonical transfer
    /// buffers. Any unfamiliar command or malformed scalar is a possible media mutation.
    pub fn from_legacy_srb(srb: &[u8]) -> Self {
        const LEGACY_BYTES: usize = 0x58;
        if srb.len() != LEGACY_BYTES
            || u16::from_le_bytes([srb[0], srb[1]]) as usize != LEGACY_BYTES
        {
            return Self::PossiblyMutating;
        }
        if srb[2] == 1 { // SRB_FUNCTION_CLAIM_DEVICE
            let mut exact = [0; LEGACY_BYTES];
            exact[0..2].copy_from_slice(&(LEGACY_BYTES as u16).to_le_bytes());
            exact[2] = 1;
            return if srb == exact { Self::ProvenReadOnly }
                else { Self::PossiblyMutating };
        }
        if srb[2] != 0 { return Self::PossiblyMutating; } // SRB_FUNCTION_EXECUTE_SCSI
        let cdb_len = srb[0x0a];
        let direction = u32::from_le_bytes(srb[0x0c..0x10].try_into().unwrap())
            & !SRB_POLICY_FLAGS;
        let data_len = u32::from_le_bytes(srb[0x10..0x14].try_into().unwrap());
        let cdb: &[u8; 16] = srb[0x48..0x58].try_into().unwrap();
        match cdb[0] {
            0x00 if cdb_len == 6 && direction == 0 && data_len == 0 => {
                // TEST UNIT READY
                if *cdb == [0; 16] { Self::ProvenReadOnly } else { Self::PossiblyMutating }
            }
            0x12 if cdb_len == 6 => {
                // INQUIRY only reports standard/VPD properties. The receive buffer may exceed
                // the six-byte CDB allocation length.
                if direction == DATA_IN
                    && data_len != 0
                    && cdb[1] <= 1
                    && (cdb[1] == 1 || cdb[2] == 0)
                    && cdb[3] == 0
                    && cdb[4] != 0
                    && cdb[5..].iter().all(|byte| *byte == 0)
                { Self::ProvenReadOnly } else { Self::PossiblyMutating }
            }
            0x1a if cdb_len == 6 => {
                // MODE SENSE(6) returns mode-page data without changing media. The page
                // and subpage select reported data; the receive buffer must cover the
                // CDB allocation.
                if direction == DATA_IN
                    && cdb[1] & !0x08 == 0 // DBD; no reserved or LUN bits
                    && cdb[4] != 0
                    && data_len >= u32::from(cdb[4])
                    && cdb[5..].iter().all(|byte| *byte == 0)
                { Self::ProvenReadOnly } else { Self::PossiblyMutating }
            }
            0x28 | 0x2a if cdb_len == 10 => {
                let lba = u32::from_be_bytes(cdb[2..6].try_into().unwrap()) as u64;
                let sectors = u16::from_be_bytes(cdb[7..9].try_into().unwrap()) as u32;
                Self::checked_transfer(*cdb, direction, data_len, lba, sectors, false)
            }
            0x88 | 0x8a if cdb_len == 16 => {
                let lba = u64::from_be_bytes(cdb[2..10].try_into().unwrap());
                let sectors = u32::from_be_bytes(cdb[10..14].try_into().unwrap());
                Self::checked_transfer(*cdb, direction, data_len, lba, sectors, true)
            }
            0x25 if cdb_len == 10 && direction == DATA_IN && data_len == 8 => {
                // READ CAPACITY(10). PMI/LBA and control bytes must be zero.
                let mut expected = [0; 16];
                expected[0] = 0x25;
                if *cdb == expected { Self::ProvenReadOnly } else { Self::PossiblyMutating }
            }
            0x9e if cdb_len == 16 && direction == DATA_IN && data_len == 32 => {
                let mut expected = [0; 16];
                expected[0] = 0x9e;
                expected[1] = 0x10; // READ CAPACITY(16) service action
                expected[10..14].copy_from_slice(&32u32.to_be_bytes());
                if *cdb == expected { Self::ProvenReadOnly } else { Self::PossiblyMutating }
            }
            0x35 if cdb_len == 10 && direction == 0 && data_len == 0 => {
                let mut expected = [0; 16];
                expected[0] = 0x35; // SYNCHRONIZE CACHE(10)
                if *cdb == expected { Self::ProvenReadOnly } else { Self::PossiblyMutating }
            }
            _ => Self::PossiblyMutating,
        }
    }

    fn checked_transfer(
        cdb: [u8; 16], direction: u32, data_len: u32, lba: u64, sectors: u32,
        sixteen_byte: bool,
    ) -> Self {
        if sectors == 0
            || lba.checked_add(u64::from(sectors)).is_none()
            || u64::from(sectors).checked_mul(512) != Some(u64::from(data_len))
        {
            return Self::PossiblyMutating;
        }
        let write = matches!(cdb[0], 0x2a | 0x8a);
        if direction != if write { DATA_OUT } else { DATA_IN } {
            return Self::PossiblyMutating;
        }
        let mut expected = [0; 16];
        expected[0] = cdb[0];
        if sixteen_byte {
            expected[2..10].copy_from_slice(&lba.to_be_bytes());
            expected[10..14].copy_from_slice(&sectors.to_be_bytes());
        } else {
            expected[2..6].copy_from_slice(&(lba as u32).to_be_bytes());
            expected[7..9].copy_from_slice(&(sectors as u16).to_be_bytes());
        }
        if cdb != expected { return Self::PossiblyMutating; }
        if write { Self::Write { lba, sectors } } else { Self::ProvenReadOnly }
    }
}

/// One authoritative eligibility fence for an installed-volume metadata cache.
///
/// `D` is an authenticated physical disk identity; `R` includes mount and relation generation.
/// A same-disk possible mutation permanently disables read-through for this owner, even if its
/// provider later fails, times out, or retains an uncertain effect. The only write exception is
/// an exactly bounded request wholly inside a proven reserve disjoint from the installed range.
/// No method re-enables a poisoned owner; a new route needs a new cache and fence owner.
pub struct InstalledMetadataReadThroughFence<D: Eq, R: Eq> {
    disk: D,
    route: R,
    installed: PhysicalSectorRange,
    reserve: Option<PhysicalSectorRange>,
    poisoned: AtomicBool,
}

impl<D: Eq, R: Eq> InstalledMetadataReadThroughFence<D, R> {
    pub fn new(
        disk: D, route: R, installed: PhysicalSectorRange,
        reserve: Option<PhysicalSectorRange>,
    ) -> Option<Self> {
        if reserve.is_some_and(|reserve| reserve.overlaps(installed)) {
            return None;
        }
        Some(Self { disk, route, installed, reserve, poisoned: AtomicBool::new(false) })
    }

    /// Check the same authenticated disk and exact route generation before a cache hit.
    pub fn eligible(&self, disk: &D, route: &R) -> bool {
        disk == &self.disk && route == &self.route && !self.poisoned.load(Ordering::SeqCst)
    }

    pub fn poisoned(&self) -> bool {
        self.poisoned.load(Ordering::SeqCst)
    }

    /// Called in Executive memory before any provider entry, using a proven physical disk.
    /// The poison is irreversible across terminal failure, cancellation, or uncertain effects.
    pub fn before_effect(&self, disk: &D, effect: PossibleScsiEffect) {
        if disk != &self.disk { return; }
        let harmless = match effect {
            PossibleScsiEffect::ProvenReadOnly => true,
            PossibleScsiEffect::Write { lba, sectors } => {
                PhysicalSectorRange::new(lba, u64::from(sectors))
                    .is_some_and(|range| self.reserve.is_some_and(|reserve| reserve.contains(range))
                        && !range.overlaps(self.installed))
            }
            PossibleScsiEffect::PossiblyMutating => false,
        };
        if !harmless {
            self.poisoned.store(true, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::PossibleScsiEffect;

    /// File systems send these to every volume that they try, whatever kind of disk it is on.
    #[test]
    fn what_a_file_system_asks_before_a_mount_changes_nothing() {
        for (code, input, output) in [
            (0x0007_4800, 0, 4), (0x002d_4800, 0, 0), (0x002d_0800, 0, 0), (0x0002_4800, 0, 4),
            (0x0002_4054, 4, 1364), (0x0002_4038, 0, 12), (0x0002_4000, 0, 804),
            (0x0002_404c, 0, 24), (0x0004_1010, 0, 32), (0x0007_4004, 0, 32),
            (0x0007_0048, 0, 144), (0x0007_405c, 0, 8), (0x0007_0024, 0, 0),
            (0x002d_0c14, 0, 8), (0x0007_0050, 0, 1024),
        ] {
            assert_eq!(PossibleScsiEffect::from_disk_device_control(code, input, output),
                PossibleScsiEffect::ProvenReadOnly, "{code:#x}");
        }
        // Eject, set partition information, SCSI pass-through, trim.
        for code in [0x002d_4808, 0x0007_c008, 0x0007_c054, 0x0004_d004, 0x002d_9404] {
            assert_eq!(PossibleScsiEffect::from_disk_device_control(code, 0, 0),
                PossibleScsiEffect::PossiblyMutating, "{code:#x}");
        }
    }

    /// Task Manager reads the counters that the disk driver keeps, and stops them when it ends.
    #[test]
    fn the_counters_of_the_disk_driver_are_not_on_the_medium() {
        for (code, output) in [(0x0007_0020, 88), (0x0007_0060, 0)] {
            assert_eq!(PossibleScsiEffect::from_disk_device_control(code, 0, output),
                PossibleScsiEffect::ProvenReadOnly, "{code:#x}");
        }
        // IOCTL_DISK_COPY_DATA has the next function code.
        assert_eq!(PossibleScsiEffect::from_disk_device_control(0x0007_c064, 0, 0),
            PossibleScsiEffect::PossiblyMutating);
    }

    #[test]
    fn test_unit_ready_changes_nothing() {
        // TEST UNIT READY is six zero bytes and moves no data.
        let mut srb = [0u8; 0x58];
        srb[0..2].copy_from_slice(&0x58u16.to_le_bytes());
        srb[0x0a] = 6;
        srb[0x0c..0x10].copy_from_slice(&0x08u32.to_le_bytes());
        assert_eq!(PossibleScsiEffect::from_legacy_srb(&srb),
            PossibleScsiEffect::ProvenReadOnly);
        for (offset, value) in [(0x0a, 10), (0x0c, 0x48), (0x10, 1), (0x49, 1), (0x57, 1)] {
            let mut other = srb;
            other[offset] = value;
            assert_eq!(PossibleScsiEffect::from_legacy_srb(&other),
                PossibleScsiEffect::PossiblyMutating);
        }
    }

    #[test]
    fn the_class_drivers_own_notes_do_not_make_a_read_a_write() {
        // fastfat.sys asks a volume of the boot disk whether it is FAT, with paging reads.
        let mut srb = [0u8; 0x58];
        srb[0..2].copy_from_slice(&0x58u16.to_le_bytes());
        srb[0x0a] = 10;
        srb[0x10..0x14].copy_from_slice(&4096u32.to_le_bytes());
        srb[0x48] = 0x28;
        srb[0x4d] = 1;
        srb[0x50] = 8;
        for notes in [0, 0x1000_0000u32, 0x2000_0000, 0x4000_0000, 0x8000_0000] {
            srb[0x0c..0x10].copy_from_slice(&(0x20_0342 | notes).to_le_bytes());
            assert_eq!(PossibleScsiEffect::from_legacy_srb(&srb),
                PossibleScsiEffect::ProvenReadOnly, "{notes:#x}");
        }
        srb[0x0c..0x10].copy_from_slice(&0x4400_0342u32.to_le_bytes()); // unknown bit
        assert_eq!(PossibleScsiEffect::from_legacy_srb(&srb), PossibleScsiEffect::PossiblyMutating);
    }

    #[test]
    fn read_capacity_ten_with_native_policy_flags_preserves_metadata_read_through() {
        let mut srb = [0u8; 0x58];
        srb[0..2].copy_from_slice(&0x58u16.to_le_bytes());
        srb[0x0a] = 10;
        srb[0x0c..0x10].copy_from_slice(&0x20_0148u32.to_le_bytes());
        srb[0x10..0x14].copy_from_slice(&8u32.to_le_bytes());
        srb[0x48] = 0x25;
        assert_eq!(PossibleScsiEffect::from_legacy_srb(&srb),
            PossibleScsiEffect::ProvenReadOnly);

        let mut malformed = srb;
        malformed[0x0a] = 9;
        assert_eq!(PossibleScsiEffect::from_legacy_srb(&malformed),
            PossibleScsiEffect::PossiblyMutating);

        malformed = srb;
        malformed[0x0c..0x10].copy_from_slice(&0x20_0108u32.to_le_bytes()); // no DATA_IN
        assert_eq!(PossibleScsiEffect::from_legacy_srb(&malformed),
            PossibleScsiEffect::PossiblyMutating);

        malformed = srb;
        malformed[0x0c..0x10].copy_from_slice(&0x20_0149u32.to_le_bytes()); // unknown bit
        assert_eq!(PossibleScsiEffect::from_legacy_srb(&malformed),
            PossibleScsiEffect::PossiblyMutating);

        malformed = srb;
        malformed[0x10..0x14].copy_from_slice(&9u32.to_le_bytes());
        assert_eq!(PossibleScsiEffect::from_legacy_srb(&malformed),
            PossibleScsiEffect::PossiblyMutating);

        malformed = srb;
        malformed[0x49] = 1;
        assert_eq!(PossibleScsiEffect::from_legacy_srb(&malformed),
            PossibleScsiEffect::PossiblyMutating);
    }
}
