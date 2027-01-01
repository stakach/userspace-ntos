"""Read a console's text exactly.

Consoles draw one font in fixed cells, so every character always has the same pixels. Optical
recognition guesses at them and depends on what shines through a window. Comparing the cells
with the font doesn't: glass leaves the glyphs' bright pixels as they are and only lifts the dim
ones on their edges.
"""

import json
from pathlib import Path

CELL_WIDTH = 8
CELL_HEIGHT = 16
UNKNOWN = "\N{REPLACEMENT CHARACTER}"

# Text pixels are brighter than this in the green channel, which is the middle one of the three
# subpixels; the background stays below it. Over bright wallpaper, glass can lift a glyph's dim
# edge above it too, but not to the second level.
_BRIGHT = 128
_SURELY_BRIGHT = 165
# The text is white and each glyph has a pixel that shows it, even the thin "|". Where glass
# shows bright wallpaper, its blue shine passes the levels above, but has no such pixel.
_WHITE = 140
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
    font = {int(pixels, 16): character
            for character, pixels in json.loads(path.read_text()).items()}
    return font | {0: " "}


_FONT = _load_font()


def _character(bright, surely_bright):
    """Name the glyph that explains a cell best, or `UNKNOWN` if none or several do."""
    if bright in _FONT:
        return _FONT[bright]
    fits = sorted(((glyph ^ bright).bit_count(), character) for glyph, character in _FONT.items()
                  if glyph & ~bright == 0 and surely_bright & ~glyph & _INSIDE == 0)
    if not fits or len(fits) > 1 and fits[0][0] == fits[1][0]:
        return UNKNOWN
    return fits[0][1]


def read_cells(width, pixels, left, top, columns, rows):
    """Return the text of a grid of cells, one line for each row."""
    lines = []
    for row in range(rows):
        cells = [(0, 0)] * columns
        for y in range(top + row * CELL_HEIGHT, top + (row + 1) * CELL_HEIGHT):
            start = (y * width + left) * 3 + 1
            greens = pixels[start:start + columns * CELL_WIDTH * 3:3]
            for column in range(columns):
                bright, surely = cells[column]
                for green in greens[column * CELL_WIDTH:(column + 1) * CELL_WIDTH]:
                    bright = bright << 1 | (green >= _BRIGHT)
                    surely = surely << 1 | (green >= _SURELY_BRIGHT)
                cells[column] = bright, surely
        line = top + row * CELL_HEIGHT + _UNDERSCORE_ROW

        def underlined(column):
            x = left + column * CELL_WIDTH
            return all(pixels[(line * width + x + dx) * 3 + 1]
                       - pixels[((line - 1) * width + x + dx) * 3 + 1] >= _UNDERSCORE_STEP
                       for dx in range(CELL_WIDTH))

        def white(column):
            x = left + column * CELL_WIDTH
            return any(min(pixels[offset:offset + 3]) >= _WHITE
                       for y in range(line - _UNDERSCORE_ROW, line + 1)
                       for offset in range((y * width + x) * 3,
                                           (y * width + x + CELL_WIDTH) * 3, 3))

        text = ""
        for column, (bright, surely) in enumerate(cells):
            if bright and not white(column):
                bright = surely = 0
            if surely & _CURSOR == _CURSOR:
                bright, surely = bright & ~_CURSOR, surely & ~_CURSOR
            character = _character(bright, surely)
            text += "_" if character == " " and underlined(column) else character
        lines.append(text.rstrip())
    return "\n".join(lines).rstrip() + "\n"
