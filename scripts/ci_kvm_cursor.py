"""Measure the guest cursor from two QMP framebuffer captures before clicking.

The comparison is restricted to a bounded region around the target. The first frame has the
cursor elsewhere; only pointer motion is allowed before the second frame. The
measured footprint lets the interaction gate reject a changed cursor shape
before treating its top-left pixel as the same hotspot.
"""

from dataclasses import dataclass
import hashlib
from pathlib import Path

try:
    from .ci_kvm_ppm import read_ppm
except ImportError:
    from ci_kvm_ppm import read_ppm

DIFFERENCE_THRESHOLD = 90
TARGET_TOLERANCE = 3
# Run 46031955425 measured a guest-accelerated cursor 76 pixels beyond the target.
# Keep the search local, but include a bounded overshoot before declaring it unmeasurable.
SEARCH_RADIUS = 128


@dataclass(frozen=True)
class CursorProof:
    position: tuple | None
    image_name: str
    image_sha256: str
    footprint: tuple | None = None
    achromatic_pixels: int = 0


def _measure_cursor_geometry(before, after, origin=(0, 0), search=None):
    """Return changed cursor position, dimensions, and achromatic-pixel count.

    ``origin`` maps a cropped recorded frame back to full-screen coordinates.
    Runtime captures use the full screen and a bounded ``search`` rectangle.
    """
    width, height, old = read_ppm(before)
    new_width, new_height, new = read_ppm(after)
    if (width, height) != (new_width, new_height):
        raise ValueError("cursor frame dimensions differ")
    left, top, right, bottom = search or (0, 0, width, height)
    if not (0 <= left < right <= width and 0 <= top < bottom <= height):
        raise ValueError("cursor search lies outside framebuffer")
    changed = []
    achromatic_pixels = 0
    for y in range(top, bottom):
        for x in range(left, right):
            offset = (y * width + x) * 3
            if sum(abs(old[offset + channel] - new[offset + channel])
                   for channel in range(3)) > DIFFERENCE_THRESHOLD:
                changed.append((x, y))
                pixel = new[offset:offset + 3]
                if max(pixel) - min(pixel) < 40:
                    achromatic_pixels += 1
    if len(changed) < 20:
        return None, None, 0
    min_x = min(x for x, _ in changed)
    min_y = min(y for _, y in changed)
    max_x = max(x for x, _ in changed)
    max_y = max(y for _, y in changed)
    if max_x - min_x > 32 or max_y - min_y > 40:
        return None, None, 0
    return ((min_x + origin[0], min_y + origin[1]),
            (max_x - min_x + 1, max_y - min_y + 1), achromatic_pixels)


def measure_cursor_hotspot(before, after, origin=(0, 0), search=None):
    """Return the top-left changed cursor pixel, or None.

    ``origin`` maps a cropped recorded frame back to full-screen coordinates.
    Runtime captures use the full screen and a bounded ``search`` rectangle.
    """
    position, _footprint, _achromatic_pixels = _measure_cursor_geometry(
        before, after, origin, search)
    return position


def cursor_is_at_target(position, target):
    """Accept only a measured cursor within a small target margin."""
    return (position is not None
            and abs(position[0] - target[0]) <= TARGET_TOLERANCE
            and abs(position[1] - target[1]) <= TARGET_TOLERANCE)


def prove_cursor_position(before, after, target):
    """Measure a cursor near a target and retain the original screenshot hash."""
    after = Path(after)
    width, height, _pixels = read_ppm(after)
    left = max(0, target[0] - SEARCH_RADIUS)
    top = max(0, target[1] - SEARCH_RADIUS)
    right = min(width, target[0] + SEARCH_RADIUS + 1)
    bottom = min(height, target[1] + SEARCH_RADIUS + 1)
    position, footprint, achromatic_pixels = _measure_cursor_geometry(
        before, after, search=(left, top, right, bottom))
    return CursorProof(position, after.name,
                       hashlib.sha256(after.read_bytes()).hexdigest(),
                       footprint, achromatic_pixels)
