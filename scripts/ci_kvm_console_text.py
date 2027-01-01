"""Read a console's text exactly.

Consoles draw one font in fixed cells, so every character always has the same pixels. Optical
recognition guesses at them and depends on what shines through a window. Comparing the cells
with the font doesn't: the glyphs' bright pixels are the same in front of any background.
"""

import json
from pathlib import Path

CELL_WIDTH = 8
CELL_HEIGHT = 16
UNKNOWN = "\N{REPLACEMENT CHARACTER}"

# Text pixels are brighter than this in the green channel, which is the middle one of the three
# subpixels; the background stays below it.
_BRIGHT = 128
# The underscore is a thin gray line. It is told by its step from the row above.
_UNDERSCORE_ROW = 15
_UNDERSCORE_STEP = 40


def _mask(rows):
    return int("".join(f"{row:08b}" for row in rows), 2)


# A neighbor's glyph may reach into the edge of a cell.
_INSIDE = _mask([0] * 3 + [0b01111110] * 10 + [0] * 3)
_CURSOR = _mask([0] * 12 + [0xFF] * 4)


def _load_font():
    """Each character's pixels: 16 rows of 8, the left one in the highest bit."""
    path = Path(__file__).with_name("ci_kvm_console_font.json")
    return {int(pixels, 16): character
            for character, pixels in json.loads(path.read_text()).items()}


_FONT = _load_font()


def _character(cell, underlined):
    """Name the glyph that explains a cell, apart from pixels on its edge."""
    exact = _FONT.get(cell)
    if exact is not None:
        return exact
    if cell & _INSIDE == 0:
        return "_" if underlined else " "
    matches = [glyph for glyph in _FONT
               if glyph & ~cell == 0 and (cell & ~glyph) & _INSIDE == 0]
    if not matches:
        return UNKNOWN
    # One glyph can contain another, such as ":" the ".": the larger explains more.
    return _FONT[max(matches, key=int.bit_count)]


def read_cells(width, pixels, left, top, columns, rows):
    """Return the text of a grid of cells, one line for each row."""
    lines = []
    for row in range(rows):
        cells = [0] * columns
        for y in range(top + row * CELL_HEIGHT, top + (row + 1) * CELL_HEIGHT):
            start = (y * width + left) * 3 + 1
            greens = pixels[start:start + columns * CELL_WIDTH * 3:3]
            for column in range(columns):
                bits = 0
                for green in greens[column * CELL_WIDTH:(column + 1) * CELL_WIDTH]:
                    bits = bits << 1 | (green >= _BRIGHT)
                cells[column] = cells[column] << CELL_WIDTH | bits
        line = top + row * CELL_HEIGHT + _UNDERSCORE_ROW

        def underlined(column):
            x = left + column * CELL_WIDTH
            return all(pixels[(line * width + x + dx) * 3 + 1]
                       - pixels[((line - 1) * width + x + dx) * 3 + 1] >= _UNDERSCORE_STEP
                       for dx in range(CELL_WIDTH))

        lines.append("".join(
            _character(cell & ~_CURSOR if cell & _CURSOR == _CURSOR else cell, underlined(column))
            for column, cell in enumerate(cells)).rstrip())
    return "\n".join(lines).rstrip() + "\n"
