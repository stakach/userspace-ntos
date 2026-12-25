//! Whether a non-SYSTEM hive log can take its next WAL record without a new volume image.
//!
//! A replay starts from a published image and appends each record to the log at an exact length.
//! It therefore needs the image to hold the log, and the hive file it belongs to, as they were
//! when the record was written. It does not matter what else on the volume has changed.

use crate::{FileSystem, VolumeChangeMark};

/// What is known of a log since its last acknowledged record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HiveLogBaselineAuthority {
    Unpublished,
    /// The record is in the live WAL.
    AnchoredSuffix,
    /// The record is in a published image, which holds the volume as of this mark.
    FoldedSnapshot { image: VolumeChangeMark },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HiveLogBaselineMismatch;

/// The log file that the last acknowledged record left behind.
#[derive(Clone, Copy)]
pub struct AcknowledgedHiveLog<'a> {
    pub path: &'a str,
    pub file_id: u64,
    pub length: u64,
}

impl AcknowledgedHiveLog<'_> {
    fn is_current(&self, fs: &FileSystem) -> bool {
        fs.existing_file_id(self.path) == Some(self.file_id)
            && fs.file_len(self.path) == Some(self.length)
    }
}

impl HiveLogBaselineAuthority {
    /// The WAL was folded into the image that holds the volume as of `image`.
    pub fn after_durable_fold(
        self, fs: &FileSystem, log: AcknowledgedHiveLog<'_>, image: VolumeChangeMark,
    ) -> Self {
        match self {
            Self::AnchoredSuffix
                if log.is_current(fs) && fs.hive_log_unchanged_since(log.path, image) =>
                Self::FoldedSnapshot { image },
            // Later images hold the same log for as long as it is unchanged since the first.
            Self::FoldedSnapshot { .. } => self,
            _ => Self::Unpublished,
        }
    }

    /// Whether the next record can follow the last acknowledged one as it stands.
    pub fn continues(
        self, fs: &FileSystem, log: AcknowledgedHiveLog<'_>,
    ) -> Result<bool, HiveLogBaselineMismatch> {
        match self {
            Self::Unpublished => Ok(false),
            Self::AnchoredSuffix => {
                if fs.existing_file_id(log.path) != Some(log.file_id)
                    || fs.file_len(log.path).is_none_or(|length| length < log.length)
                {
                    return Err(HiveLogBaselineMismatch);
                }
                Ok(log.is_current(fs))
            }
            Self::FoldedSnapshot { image } =>
                Ok(log.is_current(fs) && fs.hive_log_unchanged_since(log.path, image)),
        }
    }
}

impl FileSystem {
    /// Whether the log exists, and an image of the volume as of `image` holds it and its hive
    /// file as they are now. The hive file may be missing in both.
    pub fn hive_log_unchanged_since(&self, log_path: &str, image: VolumeChangeMark) -> bool {
        log_path.strip_suffix(".LOG").is_some_and(|hive| {
            self.existing_file_id(log_path).is_some()
                && self.path_unchanged_since(log_path, image)
                && self.path_unchanged_since(hive, image)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MemFs, SnapshotPublicationState};

    const HIVE: &str = r"\??\C:\Config\SOFTWARE";
    const LOG: &str = r"\??\C:\Config\SOFTWARE.LOG";
    const OTHER: &str = r"\??\C:\Config\other.txt";

    fn fixture() -> (FileSystem, AcknowledgedHiveLog<'static>) {
        let mut fs = FileSystem::new(MemFs::new());
        assert!(fs.provision_file(HIVE, b"hive") && fs.provision_file(LOG, b"record"));
        assert!(fs.provision_file(OTHER, b"other"));
        let file_id = fs.existing_file_id(LOG).unwrap();
        (fs, AcknowledgedHiveLog { path: LOG, file_id, length: 6 })
    }

    fn folded(fs: &FileSystem, log: AcknowledgedHiveLog<'_>) -> HiveLogBaselineAuthority {
        HiveLogBaselineAuthority::AnchoredSuffix.after_durable_fold(fs, log, fs.change_mark())
    }

    #[test]
    fn a_folded_log_continues_although_other_files_change() {
        let (mut fs, log) = fixture();
        let baseline = folded(&fs, log);
        assert_eq!(baseline.continues(&fs, log), Ok(true));
        fs.append_file_by_path(OTHER, b"later");
        assert_eq!(baseline.continues(&fs, log), Ok(true));
        let next = baseline.after_durable_fold(&fs, log, fs.change_mark());
        assert_eq!(next.continues(&fs, log), Ok(true));
    }

    #[test]
    fn a_changed_log_or_hive_file_ends_a_folded_baseline() {
        for path in [LOG, HIVE] {
            let (mut fs, log) = fixture();
            let baseline = folded(&fs, log);
            fs.append_file_by_path(path, b"later");
            assert_eq!(baseline.continues(&fs, log), Ok(false), "{path}");
            // A later image holds the new bytes, but the old record is not known to end them.
            let next = baseline.after_durable_fold(&fs, log, fs.change_mark());
            assert_eq!(next.continues(&fs, log), Ok(false), "{path}");
        }
    }

    #[test]
    fn a_log_changed_after_the_capture_is_not_folded() {
        let (mut fs, log) = fixture();
        let image = fs.change_mark();
        let handle = fs.zw_create_file(HIVE, crate::FILE_WRITE_DATA, 0, 0, crate::FILE_OPEN,
            crate::FILE_NON_DIRECTORY_FILE).handle;
        assert_eq!(fs.replace_file_data_owned(handle, b"evih".to_vec()), crate::STATUS_SUCCESS);
        assert_eq!(HiveLogBaselineAuthority::AnchoredSuffix.after_durable_fold(&fs, log, image),
            HiveLogBaselineAuthority::Unpublished);
    }

    #[test]
    fn an_old_wal_suffix_keeps_its_identity_fail_closed() {
        let (mut fs, log) = fixture();
        let anchored = HiveLogBaselineAuthority::AnchoredSuffix;
        let other = AcknowledgedHiveLog { file_id: log.file_id + 100, ..log };
        assert_eq!(anchored.continues(&fs, other), Err(HiveLogBaselineMismatch));
        let longer = AcknowledgedHiveLog { length: log.length + 1, ..log };
        assert_eq!(anchored.continues(&fs, longer), Err(HiveLogBaselineMismatch));
        fs.append_file_by_path(LOG, b"later");
        assert_eq!(anchored.continues(&fs, log), Ok(false));
    }

    #[test]
    fn a_log_needs_a_published_image_that_holds_it() {
        let (mut fs, _) = fixture();
        let publication = SnapshotPublicationState::new();
        assert!(!fs.hive_log_unchanged_since(LOG, publication.published_image()));
        publication.mark_dirty();
        let mut capture = publication.begin_dirty_capture().unwrap().unwrap();
        capture.captured(fs.change_mark());
        assert!(!fs.hive_log_unchanged_since(LOG, publication.published_image()));
        capture.publish().unwrap();
        fs.append_file_by_path(OTHER, b"later");
        publication.mark_dirty();
        assert!(fs.hive_log_unchanged_since(LOG, publication.published_image()));
        // A capture in progress or one that failed takes nothing away.
        let mut failed = publication.begin_dirty_capture().unwrap().unwrap();
        failed.captured(fs.change_mark());
        drop(failed);
        fs.append_file_by_path(LOG, b"later");
        assert!(!fs.hive_log_unchanged_since(LOG, publication.published_image()));
        // An image whose place is unknown proves nothing.
        publication.begin_fold_capture().unwrap().publish().unwrap();
        assert!(!fs.hive_log_unchanged_since(LOG, publication.published_image()));
    }

    #[test]
    fn a_missing_log_always_needs_an_image() {
        let (fs, _) = fixture();
        assert!(!fs.hive_log_unchanged_since(r"\??\C:\Config\SAM.LOG", fs.change_mark()));
    }
}
