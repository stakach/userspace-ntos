//! The name of a moment in a live volume's history.

/// A point in the volume's order of changes. Take it together with the image it describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct VolumeChangeMark(u64);

impl VolumeChangeMark {
    pub const fn raw(self) -> u64 { self.0 }
    pub const fn from_raw(raw: u64) -> Self { Self(raw) }
}
