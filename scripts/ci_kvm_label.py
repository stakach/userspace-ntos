"""Find the label of a desktop or folder icon by its exact pixels.

Text recognition loses white labels over glass. The shell draws the same label with the same
pixels every time, only what shines through between the letters differs.
"""

# The adapter in the Network Connections folder, from KVM 53214136682 and 53219435524:
# "#" is bright, "+" is the smoothed edge of a letter and "." the background.
NETWORK_CONNECTION = (
    "................................................+.............",
    ".........++....+................................+.............",
    ".........++....+................................+.............",
    ".........+.+...+...+#...##.....+......+#+...+++.+..+..........",
    ".........+..+..+..#.....+......#..+..+...+..+...+.............",
    ".........+.....+..+...+.....+.++..+.........+...+++...........",
    ".........+...+.+..#+++......+.+.+...........+...+++...........",
    ".........+....#+..+..........#..+#...+...+..+...+..+..........",
    ".........+.....+...###...#...#...+....###...+...+.............",
    "..............................................................",
    "..............................................................",
    "..............................................................",
    "..............................................................",
    "..............................................................",
    "..............................................................",
    "..............................................................",
    "....++.......................................+................",
    "..#+++........................................................",
    ".+............................................................",
    ".+.......+#+...++#+...++#+....+#....+#+..##..+...+#+...++#+...",
    "........+...+..+...+..+...+..#.....+.....+...+..+...+..+...+..",
    "...............+...+..+...+..+...+...........+.........+...+..",
    ".+.............+...+..+...+..#+++............+.........+...+..",
    ".+......+...+..+...+..+...+..+.....+.........+..+...+..+...+..",
    "..+###...###...+...+..+...+...###...###...#..+...###...+...+..",
)
_BRIGHT, _EDGE = 180, 120
_BACKGROUND = 160


def shows_label(width, height, pixels, label):
    """Whether `label` is somewhere in the picture."""
    level = bytes(map(min, pixels[0::3], pixels[1::3], pixels[2::3]))
    cells = [(y * width + x, cell) for y, row in enumerate(label) for x, cell in enumerate(row)]
    bright = [offset for offset, cell in cells if cell == "#"]
    edge = [offset for offset, cell in cells if cell == "+"]
    background = [offset for offset, cell in cells if cell == "."]
    for top in range(height - len(label) + 1):
        for start in range(top * width, top * width + width - len(label[0]) + 1):
            if (level[start + bright[0]] > _BRIGHT
                    and all(level[start + offset] > _BRIGHT for offset in bright)
                    and all(level[start + offset] > _EDGE for offset in edge)
                    and all(level[start + offset] < _BACKGROUND for offset in background)):
                return True
    return False
