"""Measure the guest cursor from two QMP framebuffer captures before clicking.

The comparison first uses a bounded region around the target. When the guest consumes
only part of the requested motion, a pinned neutral corner also bounds a narrow
search corridor. The measured footprint lets the interaction gate reject a changed
cursor shape before treating its top-left pixel as the same hotspot.
"""

from dataclasses import dataclass
import hashlib
import math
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
# The fallback covers a 65-pixel-wide strip along the known corner-to-target
# movement. Adjacent windows overlap enough to contain a full 11x21 arrow.
CORRIDOR_RADIUS = 32
CORRIDOR_STEP = 40
CORRIDOR_ARROW_FOOTPRINT = (11, 21)
CORRIDOR_ARROW_ACHROMATIC_PIXELS = 100
TEXT_IBEAM_DIFFERENCE_THRESHOLD = 30
TEXT_IBEAM_SEARCH_RADIUS = 24
TEXT_IBEAM_FOOTPRINT = (7, 16)
TEXT_IBEAM_CAP = frozenset((0, 1, 2, 4, 5, 6))


@dataclass(frozen=True)
class CursorProof:
    position: tuple | None
    image_name: str
    image_sha256: str
    footprint: tuple | None = None
    achromatic_pixels: int = 0


def _geometry_from_pixels(width, height, old, new, origin=(0, 0), search=None):
    """Measure changed geometry in one rectangle of an already-read frame pair."""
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


def _measure_cursor_geometry(before, after, origin=(0, 0), search=None):
    """Return changed cursor position, dimensions, and achromatic-pixel count.

    ``origin`` maps a cropped recorded frame back to full-screen coordinates.
    Runtime captures use the full screen and a bounded ``search`` rectangle.
    """
    width, height, old = read_ppm(before)
    new_width, new_height, new = read_ppm(after)
    if (width, height) != (new_width, new_height):
        raise ValueError("cursor frame dimensions differ")
    return _geometry_from_pixels(width, height, old, new, origin, search)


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


def _corridor_arrows(width, height, old, new, neutral, target):
    """Return every exact arrow candidate along the known movement corridor."""
    if not all(0 <= point[0] < width and 0 <= point[1] < height
               for point in (neutral, target)):
        raise ValueError("cursor corridor lies outside framebuffer")
    dx, dy = target[0] - neutral[0], target[1] - neutral[1]
    steps = math.ceil(max(abs(dx), abs(dy)) / CORRIDOR_STEP)
    candidates = {}
    # Skip the neutral corner: its disappearing cursor is not an acquired aim.
    for index in range(2, steps + 1):
        x = round(neutral[0] + dx * index / steps)
        y = round(neutral[1] + dy * index / steps)
        search = (max(0, x - CORRIDOR_RADIUS), max(0, y - CORRIDOR_RADIUS),
                  min(width, x + CORRIDOR_RADIUS + 1),
                  min(height, y + CORRIDOR_RADIUS + 1))
        position, footprint, achromatic = _geometry_from_pixels(
            width, height, old, new, search=search)
        if (footprint == CORRIDOR_ARROW_FOOTPRINT
                and achromatic >= CORRIDOR_ARROW_ACHROMATIC_PIXELS):
            candidates[position] = max(candidates.get(position, 0), achromatic)
    return candidates


def prove_cursor_position(before, after, target, neutral=None):
    """Measure the cursor near its target or known motion corridor and hash the frame."""
    after = Path(after)
    width, height, new = read_ppm(after)
    old_width, old_height, old = read_ppm(before)
    if (width, height) != (old_width, old_height):
        raise ValueError("cursor frame dimensions differ")
    left = max(0, target[0] - SEARCH_RADIUS)
    top = max(0, target[1] - SEARCH_RADIUS)
    right = min(width, target[0] + SEARCH_RADIUS + 1)
    bottom = min(height, target[1] + SEARCH_RADIUS + 1)
    position, footprint, achromatic_pixels = _geometry_from_pixels(
        width, height, old, new, search=(left, top, right, bottom))
    if neutral is not None:
        candidates = _corridor_arrows(
            width, height, old, new, neutral, target)
        # A target-local shape may be unrelated artwork while the actual arrow
        # is elsewhere on the path. Inspect both regions before accepting one.
        if (len(candidates) > 1
                or (position is not None and candidates
                    and (position not in candidates
                         or footprint != CORRIDOR_ARROW_FOOTPRINT))):
            position, footprint, achromatic_pixels = None, None, 0
        elif position is None and candidates:
            position, achromatic_pixels = next(iter(candidates.items()))
            footprint = CORRIDOR_ARROW_FOOTPRINT
    return CursorProof(position, after.name,
                       hashlib.sha256(after.read_bytes()).hexdigest(),
                       footprint, achromatic_pixels)


def _text_ibeam_mask(width, height, baseline, frame, target):
    """Find the narrow, achromatic text cursor in one bounded edit region."""
    left = max(0, target[0] - TEXT_IBEAM_SEARCH_RADIUS)
    top = max(0, target[1] - TEXT_IBEAM_SEARCH_RADIUS)
    right = min(width, target[0] + TEXT_IBEAM_SEARCH_RADIUS + 1)
    bottom = min(height, target[1] + TEXT_IBEAM_SEARCH_RADIUS + 1)
    changed = set()
    for y in range(top, bottom):
        for x in range(left, right):
            offset = (y * width + x) * 3
            if sum(abs(baseline[offset + channel] - frame[offset + channel])
                   for channel in range(3)) <= TEXT_IBEAM_DIFFERENCE_THRESHOLD:
                continue
            pixel = frame[offset:offset + 3]
            if max(pixel) - min(pixel) >= 40:
                return None
            changed.add((x, y))
    if not 30 <= len(changed) <= 45:
        return None
    x0 = min(x for x, _ in changed)
    y0 = min(y for _, y in changed)
    if (max(x for x, _ in changed) - x0 + 1,
            max(y for _, y in changed) - y0 + 1) != TEXT_IBEAM_FOOTPRINT:
        return None
    # A vertical stem and split caps distinguish the I-beam from a blinking
    # insertion caret and from an unrelated thin patch of Start menu artwork.
    required = ({(x0 + x, y0) for x in TEXT_IBEAM_CAP}
                | {(x0 + x, y0 + 15) for x in TEXT_IBEAM_CAP}
                | {(x0 + 3, y0 + y) for y in range(1, 15)})
    if not required <= changed:
        return None
    if not cursor_is_at_target((x0 + 3, y0 + 7), target):
        return None
    return changed


def _text_ibeam_target_mask(width, height, baseline, frame, target):
    """Match the exact dark I-beam at the target despite changing edit text.

    A search placeholder can redraw within the surrounding 49-pixel region.
    Requiring a changed vertical stem and split caps at the pointer location
    retains cursor proof without treating the whole edit as one shape.
    """
    for center_y in range(target[1] - TARGET_TOLERANCE,
                          target[1] + TARGET_TOLERANCE + 1):
        for center_x in range(target[0] - TARGET_TOLERANCE,
                              target[0] + TARGET_TOLERANCE + 1):
            x0, y0 = center_x - 3, center_y - 7
            if x0 < 0 or y0 < 0 or x0 + 7 > width or y0 + 16 > height:
                continue
            required = ({(x0 + x, y0) for x in TEXT_IBEAM_CAP}
                        | {(x0 + x, y0 + 15) for x in TEXT_IBEAM_CAP}
                        | {(x0 + 3, y0 + y) for y in range(1, 15)})
            for x, y in required:
                offset = (y * width + x) * 3
                old = baseline[offset:offset + 3]
                new = frame[offset:offset + 3]
                if (max(new) > 32 or max(new) - min(new) >= 40
                        or sum(abs(a - b) for a, b in zip(old, new)) < 60):
                    break
            else:
                return required
    return None


def prove_text_cursor_position(before, first, second, target):
    """Prove a stable I-beam in a text edit; generic arrow proof stays separate.

    Both settled aim frames must show the same narrow achromatic shape against
    the neutral pre-move frame. A blinking caret elsewhere in the Start edit is
    excluded by the target-local search. The caller owns the prior mouse motion.
    """
    before, first, second = map(Path, (before, first, second))
    width, height, old = read_ppm(before)
    first_width, first_height, first_pixels = read_ppm(first)
    second_width, second_height, second_pixels = read_ppm(second)
    if ((width, height) != (first_width, first_height)
            or (width, height) != (second_width, second_height)):
        raise ValueError("cursor frame dimensions differ")
    first_mask = _text_ibeam_mask(width, height, old, first_pixels, target)
    second_mask = _text_ibeam_mask(width, height, old, second_pixels, target)
    if first_mask is None or second_mask is None:
        first_mask = _text_ibeam_target_mask(width, height, old, first_pixels, target)
        second_mask = _text_ibeam_target_mask(width, height, old, second_pixels, target)
    position = None
    if first_mask is not None and first_mask == second_mask:
        x0 = min(x for x, _ in second_mask)
        y0 = min(y for _, y in second_mask)
        position = (x0 + 3, y0 + 7)
    return CursorProof(position, second.name,
                       hashlib.sha256(second.read_bytes()).hexdigest(),
                       TEXT_IBEAM_FOOTPRINT if position is not None else None,
                       len(second_mask) if position is not None else 0)
