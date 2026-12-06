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
pub const SURFACE_SAMPLE_COUNT: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SurfaceProbePoint {
    pub logical_x: i32,
    pub logical_y: i32,
    pub roi_index: usize,
}

/// Choose a bounded set of logical DC points and their matching screen pixels.
/// The caller must independently prove that the DC origin is this ROI's origin.
pub fn checked_surface_probe_points(
    roi: ScanoutRoi, text_x: u64, text_width: u64,
) -> Option<[SurfaceProbePoint; SURFACE_SAMPLE_COUNT]> {
    if text_width == 0 || roi.height < 3
        || text_x.checked_add(text_width)? > roi.width { return None; }
    let mut points = [SurfaceProbePoint {
        logical_x: 0, logical_y: 0, roi_index: 0,
    }; SURFACE_SAMPLE_COUNT];
    for (index, point) in points.iter_mut().enumerate() {
        let column = index % 8;
        let x = text_x.checked_add(
            text_width.checked_mul((column * 2 + 1) as u64)? / 16)?;
        let y = if index < 8 { roi.height / 3 } else { roi.height * 2 / 3 };
        *point = SurfaceProbePoint {
            logical_x: i32::try_from(x).ok()?,
            logical_y: i32::try_from(y).ok()?,
            roi_index: usize::try_from(y.checked_mul(roi.width)?.checked_add(x)?).ok()?,
        };
        let _ = roi.pixel_offset(x, y)?;
    }
    Some(points)
}

/// COLORREF is 0x00BBGGRR; the 32-bit scanout word is 0x00RRGGBB.
pub fn colorref_matches_xrgb(colorref: u32, scanout: u32) -> bool {
    if colorref == u32::MAX { return false; }
    let xrgb = ((colorref & 0xff) << 16)
        | (colorref & 0xff00)
        | ((colorref >> 16) & 0xff);
    xrgb == (scanout & 0x00ff_ffff)
}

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

    #[test]
    fn surface_samples_cover_each_half_advance_inside_the_exact_client_roi() {
        let roi = checked_scanout_roi([19, 684, 208, 702], 1024, 768,
            4096, 4096 * 768).unwrap();
        let points = checked_surface_probe_points(roi, 0, 53).expect("bounded text span");
        assert_eq!(points.len(), SURFACE_SAMPLE_COUNT);
        assert_eq!(points[0], SurfaceProbePoint {
            logical_x: 3, logical_y: 6, roi_index: 6 * 189 + 3,
        });
        assert_eq!(points[15], SurfaceProbePoint {
            logical_x: 49, logical_y: 12, roi_index: 12 * 189 + 49,
        });
        assert_eq!(roi.pixel_offset(points[0].logical_x as u64,
            points[0].logical_y as u64), Some(690 * 1024 + 22));
        assert_eq!(roi.pixel_offset(points[15].logical_x as u64,
            points[15].logical_y as u64), Some(696 * 1024 + 68));
        assert!(points.iter().all(|point| point.logical_x >= 0
            && point.logical_x < 53 && point.logical_y >= 0 && point.logical_y < 18));
    }

    #[test]
    fn surface_samples_refuse_zero_or_out_of_bounds_text_spans() {
        let roi = checked_scanout_roi([19, 684, 208, 702], 1024, 768,
            4096, 4096 * 768).unwrap();
        for (x, width) in [(0, 0), (188, 2), (190, 1), (u64::MAX, 1)] {
            assert!(checked_surface_probe_points(roi, x, width).is_none());
        }
    }

    #[test]
    fn surface_colorref_matches_the_scanout_channel_order() {
        assert!(colorref_matches_xrgb(0x0000_00ff, 0xff_ff00_00));
        assert!(colorref_matches_xrgb(0x00ff_0000, 0xff_0000_ff));
        assert!(!colorref_matches_xrgb(u32::MAX, 0xffff_ffff));
    }
}
