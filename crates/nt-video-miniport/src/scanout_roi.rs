//! Checked screen rectangle for a bounded, read-only framebuffer observation.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScanoutRoi {
    left: u64,
    top: u64,
    width: u64,
    height: u64,
    stride_pixels: u64,
}

pub const MAX_ROI_WIDTH: u64 = 256;
pub const MAX_ROI_HEIGHT: u64 = 48;

impl ScanoutRoi {
    pub const fn origin(self) -> (u64, u64) { (self.left, self.top) }
    pub const fn dimensions(self) -> (u64, u64) { (self.width, self.height) }
    pub fn pixel_offset(self, x: u64, y: u64) -> Option<usize> {
        if x >= self.width || y >= self.height { return None; }
        let pixel = self.top.checked_add(y)?.checked_mul(self.stride_pixels)?
            .checked_add(self.left)?.checked_add(x)?;
        usize::try_from(pixel).ok()
    }
}

/// Reject an invalid or oversized screen rectangle before any framebuffer pointer arithmetic.
pub fn checked_scanout_roi(
    rect: [i32; 4], screen_width: u64, screen_height: u64,
    stride_bytes: u64, mapped_bytes: u64,
) -> Option<ScanoutRoi> {
    let [left, top, right, bottom] = rect;
    if left < 0 || top < 0 || right <= left || bottom <= top
        || stride_bytes % 4 != 0 { return None; }
    let (left, top, right, bottom) =
        (left as u64, top as u64, right as u64, bottom as u64);
    let width = right - left;
    let height = bottom - top;
    if width > MAX_ROI_WIDTH || height > MAX_ROI_HEIGHT
        || right > screen_width || bottom > screen_height
        || screen_width.checked_mul(4)? > stride_bytes { return None; }
    let last_pixel_end = (bottom - 1).checked_mul(stride_bytes)?
        .checked_add(right.checked_mul(4)?)?;
    if last_pixel_end > mapped_bytes { return None; }
    Some(ScanoutRoi { left, top, width, height, stride_pixels: stride_bytes / 4 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn screen_rect_requires_a_mapped_bounded_scanout_span() {
        let valid = checked_scanout_roi([12, 678, 238, 708], 1024, 768, 4096, 4096 * 768)
            .expect("226x30 client rectangle fits the mapped mode");
        assert_eq!(valid.dimensions(), (226, 30));
        assert_eq!(valid.pixel_offset(225, 29), Some(707 * 1024 + 237));
        assert_eq!(valid.pixel_offset(226, 0), None);
        for rect in [[-1, 678, 238, 708], [12, 678, 269, 708],
                     [12, 678, 238, 727], [12, 678, 1025, 708]] {
            assert!(checked_scanout_roi(rect, 1024, 768, 4096, 4096 * 768).is_none());
        }
        assert!(checked_scanout_roi([12, 678, 238, 708], 1024, 768,
            u64::MAX - 3, u64::MAX).is_none());
        assert!(checked_scanout_roi([12, 678, 238, 708], 1024, 768,
            4096, 4096 * 707).is_none());
    }
}
