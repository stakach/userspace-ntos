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
# A busy ring can be measured at the intended target while the old neutral
# arrow disappears elsewhere inside the wider correction search.
TARGET_BUSY_SEARCH_RADIUS = 64
BUSY_CURSOR_TARGET_RADIUS = 32
# The fallback covers a 65-pixel-wide strip along the known corner-to-target
# movement. Adjacent windows overlap enough to contain a full 11x21 arrow.
CORRIDOR_RADIUS = 32
CORRIDOR_STEP = 40
CORRIDOR_ARROW_FOOTPRINT = (11, 21)
CORRIDOR_ARROW_ACHROMATIC_PIXELS = 100
# KVM 46812112335 measured this arrow before the result-row hover repaint.
HOVER_ARROW_FOOTPRINT = (11, 20)
HOVER_ARROW_SEARCH_RADIUS = 24
# A low-contrast prior can authorize stability only across an unchanged local target.
LOW_CONTRAST_TARGET_RADIUS = 32
HOVER_ARROW_MIN_WHITE_INK = 30
HOVER_ARROW_MAX_WHITE_INK = 45
# The 37 white pixels of the pinned 11x20 pointing arrow (KVM 46812112335).
# Unlike a broad frame diff, this silhouette remains local when a result row repaints.
HOVER_ARROW_WHITE_INK = frozenset(
    [(x, y) for y in range(3, 10) for x in range(1, y - 1)]
    + [(x, 10) for x in range(1, 5)]
    + [(1, 11), (5, 12), (6, 14), (6, 15), (7, 17)]
)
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


def busy_cursor_near_target(position, footprint, achromatic_pixels, target):
    """Recognize a measured blue ring near a pointer target."""
    if position is None or footprint is None or achromatic_pixels != 0:
        return False
    width, height = footprint
    return (13 <= width <= 22 and 13 <= height <= 22
            and max(abs(axis - requested)
                    for axis, requested in zip(position, target))
            <= BUSY_CURSOR_TARGET_RADIUS)


def _new_white_ink(width, old, new, position, footprint):
    """Count white arrow pixels drawn in the current frame, not the old one."""
    x, y = position
    shape_width, shape_height = footprint
    return sum(old[(row * width + column) * 3:(row * width + column) * 3 + 3]
               != b"\xff\xff\xff"
               and new[(row * width + column) * 3:(row * width + column) * 3 + 3]
               == b"\xff\xff\xff"
               for row in range(y, y + shape_height)
               for column in range(x, x + shape_width))


def _corridor_arrows(width, height, old, new, neutral, target):
    """Return every exact arrow candidate along the known movement corridor."""
    if not all(0 <= point[0] < width and 0 <= point[1] < height
               for point in (neutral, target)):
        raise ValueError("cursor corridor lies outside framebuffer")
    dx, dy = target[0] - neutral[0], target[1] - neutral[1]
    steps = math.ceil(max(abs(dx), abs(dy)) / CORRIDOR_STEP)
    candidates = {}
    # The first window is one full step away from the neutral corner, so it
    # excludes the pinned cursor but admits a fully drawn near-corner arrow.
    for index in range(1, steps + 1):
        x = round(neutral[0] + dx * index / steps)
        y = round(neutral[1] + dy * index / steps)
        search = (max(0, x - CORRIDOR_RADIUS), max(0, y - CORRIDOR_RADIUS),
                  min(width, x + CORRIDOR_RADIUS + 1),
                  min(height, y + CORRIDOR_RADIUS + 1))
        position, footprint, achromatic = _geometry_from_pixels(
            width, height, old, new, search=search)
        if (footprint == CORRIDOR_ARROW_FOOTPRINT
                and achromatic >= CORRIDOR_ARROW_ACHROMATIC_PIXELS
                and _new_white_ink(width, old, new, position, footprint)
                >= HOVER_ARROW_MIN_WHITE_INK):
            candidates[position] = max(candidates.get(position, 0), achromatic)
    return candidates


def _hover_arrow_from_shape(width, height, old, new, target):
    """Find one newly drawn pointer even when hover repaints the whole result row.

    The white arrow silhouette is checked against the current frame, not inferred
    from the row's changed pixels. A stationary or ambiguous shape grants no proof.
    """
    position = _unique_white_arrow(width, height, new, target,
                                   HOVER_ARROW_FOOTPRINT,
                                   HOVER_ARROW_WHITE_INK, old=old)
    if position is None:
        return None
    x, y = position
    arrow_width, arrow_height = HOVER_ARROW_FOOTPRINT
    achromatic = 0
    for dy in range(arrow_height):
        for dx in range(arrow_width):
            offset = ((y + dy) * width + x + dx) * 3
            pixel = new[offset:offset + 3]
            if (max(pixel) - min(pixel) < 40
                    and sum(abs(old[offset + channel] - pixel[channel])
                            for channel in range(3)) > DIFFERENCE_THRESHOLD):
                achromatic += 1
    # A dark hover tile leaves much of the black outline unchanged from
    # neutral. Admit its exact newly drawn white silhouette only when the
    # repaint remains local to the target; a foreground scene change can draw
    # the same pixels without leaving the intended button available.
    if (achromatic < len(HOVER_ARROW_WHITE_INK)
            or (achromatic < CORRIDOR_ARROW_ACHROMATIC_PIXELS
                and not _local_hover_repaint(width, height, old, new, target,
                                             position))):
        return None
    return position, HOVER_ARROW_FOOTPRINT, achromatic


def _removed_old_arrow_box(width, height, old, new, changed, new_position):
    """Identify one vanished exact arrow; an ambiguous old shape masks nothing."""
    candidates = set()
    for x, y in changed:
        if not _white_at(old, width, x, y) or _white_at(new, width, x, y):
            continue
        # (1, 3) is the topmost white pixel in the pinned pointing silhouette.
        x0, y0 = x - 1, y - 3
        if not (0 <= x0 <= width - CORRIDOR_ARROW_FOOTPRINT[0]
                and 0 <= y0 <= height - CORRIDOR_ARROW_FOOTPRINT[1]):
            continue
        if (x0 < new_position[0] + HOVER_ARROW_FOOTPRINT[0]
                and new_position[0] < x0 + CORRIDOR_ARROW_FOOTPRINT[0]
                and y0 < new_position[1] + HOVER_ARROW_FOOTPRINT[1]
                and new_position[1] < y0 + CORRIDOR_ARROW_FOOTPRINT[1]):
            continue
        if not all(_white_at(old, width, x0 + dx, y0 + dy)
                   for dx, dy in HOVER_ARROW_WHITE_INK):
            continue
        lost = sum(not _white_at(new, width, x0 + dx, y0 + dy)
                   for dx, dy in HOVER_ARROW_WHITE_INK)
        if lost >= HOVER_ARROW_MIN_WHITE_INK:
            candidates.add((x0, y0))
            if len(candidates) > 1:
                return None
    if len(candidates) != 1:
        return None
    x0, y0 = next(iter(candidates))
    return (x0, y0, x0 + CORRIDOR_ARROW_FOOTPRINT[0],
            y0 + CORRIDOR_ARROW_FOOTPRINT[1])


def _local_hover_repaint(width, height, old, new, target, new_position):
    """Bound local repaint after excluding one authenticated old cursor removal."""
    left = max(0, target[0] - SEARCH_RADIUS)
    top = max(0, target[1] - SEARCH_RADIUS)
    right = min(width, target[0] + SEARCH_RADIUS + 1)
    bottom = min(height, target[1] + SEARCH_RADIUS + 1)
    changed = []
    for y in range(top, bottom):
        for x in range(left, right):
            offset = (y * width + x) * 3
            if sum(abs(old[offset + channel] - new[offset + channel])
                   for channel in range(3)) > DIFFERENCE_THRESHOLD:
                changed.append((x, y))
    if not changed:
        return False
    max_width = 2 * HOVER_ARROW_SEARCH_RADIUS + HOVER_ARROW_FOOTPRINT[0]
    max_height = 2 * HOVER_ARROW_SEARCH_RADIUS + HOVER_ARROW_FOOTPRINT[1]

    def bounded(points):
        if not points:
            return False
        return (max(x for x, _ in points) - min(x for x, _ in points) + 1 <= max_width
                and max(y for _, y in points) - min(y for _, y in points) + 1 <= max_height)
    if bounded(changed):
        return True
    old_box = _removed_old_arrow_box(width, height, old, new, changed, new_position)
    if old_box is None:
        return False
    x0, y0, x1, y1 = old_box
    remaining = [(x, y) for x, y in changed if not (x0 <= x < x1 and y0 <= y < y1)]
    return bounded(remaining)


def prove_cursor_position(before, after, target, neutral=None):
    """Measure the cursor near its target or known motion corridor and hash the frame."""
    after = Path(after)
    width, height, new = read_ppm(after)
    old_width, old_height, old = read_ppm(before)
    if (width, height) != (old_width, old_height):
        raise ValueError("cursor frame dimensions differ")
    position, footprint, achromatic_pixels = locate_cursor(
        width, height, old, new, target, neutral)
    return CursorProof(position, after.name,
                       hashlib.sha256(after.read_bytes()).hexdigest(),
                       footprint, achromatic_pixels)


def locate_cursor(width, height, old, new, target, neutral=None):
    """The cursor's (position, footprint, achromatic pixels) between two pixel buffers."""
    left = max(0, target[0] - SEARCH_RADIUS)
    top = max(0, target[1] - SEARCH_RADIUS)
    right = min(width, target[0] + SEARCH_RADIUS + 1)
    bottom = min(height, target[1] + SEARCH_RADIUS + 1)
    position, footprint, achromatic_pixels = _geometry_from_pixels(
        width, height, old, new, search=(left, top, right, bottom))
    if (position is not None and achromatic_pixels > 0
            and _new_white_ink(width, old, new, position, footprint)
            < HOVER_ARROW_MIN_WHITE_INK):
        # A disappeared neutral arrow also makes a compact achromatic diff.
        # Its white ink belonged to the old frame and cannot prove motion.
        position, footprint, achromatic_pixels = None, None, 0
    if (position is not None and achromatic_pixels > 0
            and footprint not in (CORRIDOR_ARROW_FOOTPRINT, HOVER_ARROW_FOOTPRINT)
            and cursor_is_at_target(position, target)):
        # The dark Start tile can hide one changed outline column while the
        # exact newly drawn white arrow remains visible. Authenticate that
        # silhouette and its local repaint before normalizing the footprint.
        arrow = _hover_arrow_from_shape(width, height, old, new, target)
        if (arrow is not None and cursor_is_at_target(arrow[0], target)
                and all(start <= changed and changed + changed_size <= start + size
                        for changed, changed_size, start, size in
                        zip(position, footprint, arrow[0], arrow[1]))):
            # Dark pixels at the tip/outline may match the baseline, shifting
            # the compact changed rectangle inside the exact arrow silhouette.
            position, footprint, achromatic_pixels = arrow
    if position is None:
        radius = TARGET_BUSY_SEARCH_RADIUS
        local = _geometry_from_pixels(width, height, old, new, search=(
            max(0, target[0] - radius), max(0, target[1] - radius),
            min(width, target[0] + radius + 1),
            min(height, target[1] + radius + 1)))
        if busy_cursor_near_target(*local, target):
            position, footprint, achromatic_pixels = local
    if position is None:
        arrow = _hover_arrow_from_shape(width, height, old, new, target)
        if arrow is not None:
            position, footprint, achromatic_pixels = arrow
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
    return position, footprint, achromatic_pixels


def prove_stable_hover_arrow(baseline, prior_aim, after, target, prior_proof):
    """Retain an already measured target arrow through a local hover repaint.

    A broad neutral-to-current difference can include a changed row or taskbar
    button and cease to be cursor-shaped. For a low-contrast prior, re-derive
    the exact newly drawn silhouette and demand an unchanged target-local
    image. A second matching white shape makes the result ambiguous.
    """
    after = Path(after)
    prior_aim = Path(prior_aim)
    digest = hashlib.sha256(after.read_bytes()).hexdigest()
    refused = CursorProof(None, after.name, digest)
    if prior_aim == after or not cursor_is_at_target(prior_proof.position, target):
        return refused
    evidence = _measured_hover_arrow_ink(baseline, prior_aim, prior_proof,
                                         stable_target=target)
    if evidence is None:
        return refused
    width, height, ink, _prior_white, prior = evidence
    new_width, new_height, current = read_ppm(after)
    if (width, height) != (new_width, new_height):
        raise ValueError("hover cursor frame dimensions differ")
    if prior_proof.achromatic_pixels < CORRIDOR_ARROW_ACHROMATIC_PIXELS:
        # The compact dark arrow is independently authenticated in the prior
        # frame. Do not use its white ink alone to justify clicking a changed
        # target. The current image must agree pixel-for-pixel around the
        # requested target (including the entire arrow), even when an unrelated
        # taskbar button or foreground window appeared elsewhere.
        radius = LOW_CONTRAST_TARGET_RADIUS
        left = max(0, target[0] - radius)
        right = min(width, target[0] + radius + 1)
        top = max(0, target[1] - radius)
        bottom = min(height, target[1] + radius + 1)
        if any(prior[(y * width + left) * 3:(y * width + right) * 3]
               != current[(y * width + left) * 3:(y * width + right) * 3]
               for y in range(top, bottom)):
            return refused
    x0, y0 = prior_proof.position
    arrow_width, arrow_height = HOVER_ARROW_FOOTPRINT
    if not all(_white_at(current, width, x0 + dx, y0 + dy) for dx, dy in ink):
        return refused

    left = max(0, x0 - HOVER_ARROW_SEARCH_RADIUS)
    top = max(0, y0 - HOVER_ARROW_SEARCH_RADIUS)
    right = min(width - arrow_width, x0 + HOVER_ARROW_SEARCH_RADIUS)
    bottom = min(height - arrow_height, y0 + HOVER_ARROW_SEARCH_RADIUS)
    for candidate_y in range(top, bottom + 1):
        for candidate_x in range(left, right + 1):
            if (candidate_x, candidate_y) == (x0, y0):
                continue
            if all(_white_at(current, width, candidate_x + dx, candidate_y + dy)
                   for dx, dy in ink):
                return refused
    return CursorProof(prior_proof.position, after.name, digest,
                       HOVER_ARROW_FOOTPRINT, len(ink))


def _white_at(frame, width, x, y):
    offset = (y * width + x) * 3
    return frame[offset:offset + 3] == b"\xff\xff\xff"


def _unique_white_arrow(width, height, frame, target, footprint, ink, old=None):
    """Find one exact white silhouette near the target; refuse an ambiguous match."""
    arrow_width, arrow_height = footprint
    left = max(0, target[0] - HOVER_ARROW_SEARCH_RADIUS)
    top = max(0, target[1] - HOVER_ARROW_SEARCH_RADIUS)
    right = min(width - arrow_width, target[0] + HOVER_ARROW_SEARCH_RADIUS)
    bottom = min(height - arrow_height, target[1] + HOVER_ARROW_SEARCH_RADIUS)
    found = None
    for y in range(top, bottom + 1):
        for x in range(left, right + 1):
            if not all(_white_at(frame, width, x + dx, y + dy)
                       and (old is None or not _white_at(old, width, x + dx, y + dy))
                       for dx, dy in ink):
                continue
            current_white = {(dx, dy)
                             for dy in range(arrow_height)
                             for dx in range(arrow_width)
                             if _white_at(frame, width, x + dx, y + dy)}
            if current_white != ink:
                continue
            if found is not None:
                return None
            found = (x, y)
    return found


def _measured_hover_arrow_ink(baseline, prior_aim, prior_proof, stable_target=None):
    """Recover ink from an independently measured prior arrow.

    A low-contrast receipt must re-prove its exact silhouette and local repaint.
    Only the stable-target path may use that receipt, never a moved correction.
    """
    prior_aim = Path(prior_aim)
    if (prior_proof.position is None
            or prior_proof.image_name != prior_aim.name
            or prior_proof.image_sha256 != hashlib.sha256(prior_aim.read_bytes()).hexdigest()
            or prior_proof.footprint != HOVER_ARROW_FOOTPRINT
            or (prior_proof.achromatic_pixels < CORRIDOR_ARROW_ACHROMATIC_PIXELS
                and stable_target is None)):
        return None
    width, height, neutral = read_ppm(baseline)
    old_width, old_height, prior = read_ppm(prior_aim)
    if (width, height) != (old_width, old_height):
        raise ValueError("hover cursor frame dimensions differ")
    x0, y0 = prior_proof.position
    arrow_width, arrow_height = HOVER_ARROW_FOOTPRINT
    if x0 < 0 or y0 < 0 or x0 + arrow_width > width or y0 + arrow_height > height:
        return None
    prior_white = {(dx, dy)
                   for dy in range(arrow_height)
                   for dx in range(arrow_width)
                   if _white_at(prior, width, x0 + dx, y0 + dy)}
    ink = {(dx, dy) for dx, dy in prior_white
           if not _white_at(neutral, width, x0 + dx, y0 + dy)}
    if not HOVER_ARROW_MIN_WHITE_INK <= len(ink) <= HOVER_ARROW_MAX_WHITE_INK:
        return None
    if prior_proof.achromatic_pixels < CORRIDOR_ARROW_ACHROMATIC_PIXELS:
        exact = _hover_arrow_from_shape(width, height, neutral, prior, stable_target)
        if exact != (prior_proof.position, prior_proof.footprint,
                     prior_proof.achromatic_pixels):
            return None
    return width, height, ink, prior_white, prior


def prove_moved_hover_arrow(baseline, prior_aim, after, target, prior_proof):
    """Locate one moved pointing arrow despite a local result-row repaint.

    The prior frame's hash and measured geometry establish the exact white
    shape. The returned position is where that shape occurs in ``after``;
    callers must independently decide whether it reached the requested target.
    """
    after = Path(after)
    prior_aim = Path(prior_aim)
    digest = hashlib.sha256(after.read_bytes()).hexdigest()
    refused = CursorProof(None, after.name, digest)
    if prior_aim == after:
        return refused
    evidence = _measured_hover_arrow_ink(baseline, prior_aim, prior_proof)
    if evidence is None:
        return refused
    width, height, ink, prior_white, _prior = evidence
    new_width, new_height, current = read_ppm(after)
    if (width, height) != (new_width, new_height):
        raise ValueError("hover cursor frame dimensions differ")
    position = _unique_white_arrow(width, height, current, target,
                                   HOVER_ARROW_FOOTPRINT, prior_white)
    if position is None or not all(_white_at(current, width,
                                             position[0] + dx, position[1] + dy)
                                   for dx, dy in ink):
        return refused
    return CursorProof(position, after.name, digest,
                       HOVER_ARROW_FOOTPRINT, len(ink))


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
