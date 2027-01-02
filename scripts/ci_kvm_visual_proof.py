"""Read a captured guest framebuffer for the command result required by the desktop gate."""

from dataclasses import dataclass, replace
import csv
from difflib import SequenceMatcher
import hashlib
import io
from pathlib import Path
import re
import subprocess

try:
    from .ci_kvm_ppm import crop_ppm, read_ppm
    from .ci_kvm_console_text import CELL_WIDTH, read_cells
    from .ci_kvm_cursor import HOVER_ARROW_FOOTPRINT, locate_cursor
    from .ci_kvm_label import NETWORK_CONNECTION, UNTITLED_NOTEPAD, shows_label
except ImportError:
    from ci_kvm_ppm import crop_ppm, read_ppm
    from ci_kvm_console_text import CELL_WIDTH, read_cells
    from ci_kvm_cursor import HOVER_ARROW_FOOTPRINT, locate_cursor
    from ci_kvm_label import NETWORK_CONNECTION, UNTITLED_NOTEPAD, shows_label


# `\w` counts the underscore as a letter; OCR reads a console's left edge as one.
OCR_PUNCT_PREFIX = r"[ \t]*(?:[^\w\s]|_){0,3}[ \t]*"
# The same edge below the last line reads as up to three marks; output has letters or digits.
OCR_PUNCT_TAIL = re.compile(r"\s*(?:(?:[^\w\s]|_){1,3}\s*)?")
COMMAND = re.compile(r"(?im)^" + OCR_PUNCT_PREFIX + r"[a-z]:\\[^\r\n>]*>[ \t]*ver[ \t]*$")
# A painted block cursor can OCR as one or two commas on an unreturned input
# line. prove_ver_input also checks the same frame's cursor pixels before
# accepting that punctuation; the completed-command gate requires the result.
VER_INPUT_COMMAND = re.compile(
    r"(?im)^" + OCR_PUNCT_PREFIX + r"[a-z]:\\[^\r\n>]*>[ \t]*ver(?P<cursor>,{0,2})[ \t]*$"
)
# Sparse full-frame OCR drops the narrow i in Microsoft, can read Windows as
# Wondows, and inserts spaces around version dots on the saved 7/7 frame.
# Keep the product words, version digits, brackets, and whole result line anchored.
RESULT = re.compile(r"(?im)^[ \t]*M(?:i)?crosoft W[io]ndows[ \t]*\[Version[ \t]+\d+(?:[ \t]*\.[ \t]*\d+)+\][ \t]*$")
ATTRIB_COMMAND = re.compile(
    r"(?im)^" + OCR_PUNCT_PREFIX +
    r"(?P<directory>[a-z]:\\[^\r\n>]*)>[ \t]*attrib[ \t]+(?P<name>[a-z0-9._-]+)[ \t]*$"
)
ATTRIB_RESULT = re.compile(
    r"(?im)^[ \t]*(?P<flags>[a-z \t]{0,24})[ \t]+(?P<path>[a-z]:\\[^\r\n]+?)[ \t]*$"
)
ATTRIB_RETURNED = re.compile(
    r"(?im)^" + OCR_PUNCT_PREFIX + r"(?P<directory>[a-z]:\\[^\r\n>]*)>,?[ \t]*$"
)
NEXT_PROMPT = re.compile(r"(?im)^" + OCR_PUNCT_PREFIX + r"[a-z]:\\[^\r\n>]*>")
NOTEPAD_STATUS = re.compile(
    r"(?i)\bline\s+\d+,\s*column\s+\d+\s+windows\s*\(CR\s*\+\s*LF\)\s*UTF-8\b")
READY_TITLE = re.compile(r"(?im)^[^\w\r\n]{0,3}Command Prompt[ \t]*$")
# OCR may split a word between any two letters of the console's font.
READY_BANNER = re.compile(r"(?im)\b" + r"[ \t]*".join(("L", "i", "b", "e", "r", "N", "T", r"\[", "V",
                                                       "e", "r", "s", "i", "o", "n", r"\d")))
# Sparse-text OCR may join up to three punctuation glyphs from adjacent desktop
# text to the prompt line, and read the block cursor as a trailing comma. Keep
# the drive-path token and line tail anchored so typed commands still fail.
READY_PROMPT = re.compile(r"(?im)^" + OCR_PUNCT_PREFIX + r"[a-z]:\\[^\r\n>]{1,128}>,?[ \t]*$")
# Sparse OCR may join the short word boundary in the painted All Programs row.
START_PROGRAMS = re.compile(r"(?im)^" + OCR_PUNCT_PREFIX + r"All[ \t]*Programs[ \t]*$")
START_SEARCH_BOX = re.compile(r"(?im)^" + OCR_PUNCT_PREFIX +
                              r"[Il]?Search programs and files[ \t]*$")
# Sparse OCR can read the shortcut's small icon as a numbered glyph ("2)").
# Keep the title anchored and limit that prefix so console text cannot pass.
SEARCH_RESULT_PREFIX = r"[ \t]*(?:[0-9]{1,2}[)\].][ \t]*)?[^\w\s]{0,3}[ \t]*"
SEARCH_COMMAND_PROMPT = re.compile(r"(?im)^" + SEARCH_RESULT_PREFIX + r"Command Prompt[ \t]*$")
# Sparse OCR may also join the painted Shut down word boundary.
SEARCH_MENU_SHUTDOWN = re.compile(r"(?im)^" + OCR_PUNCT_PREFIX + r"Shut[ \t]*down\.?[ \t]*$")
# The Start edit can move vertically as the panel's content changes. Its
# observed border, rather than a fixed screen row, owns click and text crops.
# On the pinned 1024x768 LiberNT desktop, focus draws a one-pixel insertion
# caret six through twenty-one rows below the edit's observed top border. It
# begins at x=19 when empty and moves with the query.
SEARCH_CARET_COLUMNS = range(19, 209)
# FileBasic regions are coordinates relative to the original console at
# (65, 65). _filebasic_console_crop moves them with the observed title.
CREATE_INPUT_CROP = (70, 216, 600, 243)
CREATE_PROMPT_CROP = (70, 250, 600, 274)
# On the second boot the persisted directory adds an error line, moving the
# returned prompt down. This original-pixel crop includes all three console rows.
CREATE_EXISTING_CROP = (70, 220, 480, 286)
# Command, exact directory header, count row and returned prompt in the pinned
# 1024x768 console. Boot 2's persisted-directory message shifts the prompt down.
# Whole-frame sparse OCR can read the zero as "@ File(s)".
DIRECTORY_LIST_CROP = (70, 246, 500, 435)
# The lower console rows in the pinned FileBasic frame show the attrib query,
# its result and the returned prompt. Sparse full-frame OCR can split `.txt`.
ATTRIB_READBACK_CROP = (68, 426, 520, 510)
# The command, child output, and returned prompt in the pinned 1024x768
# console. Full-frame sparse OCR can merge desktop glyphs into the prompt.
CHILD_COMPLETION_CROP = (68, 420, 500, 500)
# OCR may attach the next prompt's first typed glyph to the child's stdout row.
# The result is still distinguishable from the echoed `cmd /c echo` command.
CHILD_STDOUT_LINE = re.compile(
    r"(?im)^(?:" + OCR_PUNCT_PREFIX + r"[a-z]:\\[^\r\n>]*>[a-z]?)?CHILD_STDOUT_OK[ \t]*$"
)
CREATE_COMMAND = re.compile(
    r"(?im)^" + OCR_PUNCT_PREFIX +
    r"(?P<directory>[a-z]:\\[^\r\n>]{1,128})>md basicproof,{0,2}[ \t]*$"
)
CREATE_RETURNED = re.compile(
    r"(?im)^" + OCR_PUNCT_PREFIX +
    r"(?P<directory>[a-z]:\\[^\r\n>]{1,128})>,?[ \t]*$"
)
DIR_COMMAND = re.compile(
    r"(?im)^" + OCR_PUNCT_PREFIX +
    r"(?P<directory>[a-z]:\\[^\r\n>]*)>[ \t]*dir[ \t]+basicproof[ \t]*$"
)
DIR_HEADER = re.compile(r"(?im)^[ \t]*Directory of (?P<path>[a-z]:\\[^\r\n]+?)[ \t]*$")
DIR_TOTAL = re.compile(r"(?im)^[ \t]*\d+[ \t]+File\(s\)")
ATTRIB_HELP_TAIL = re.compile(
    r"(?im)^Type ATTRIB without a parameter to display the attributes of all files\.[ \t]*$"
)

# Starts on demand and imports another driver. Nothing in the image starts it.
DEMAND_DRIVER = "kbdhid"
LOOPBACK_ADDRESS = "127.0.0.1"
# QEMU's user network answers echo requests to its gateway itself.
GATEWAY_ADDRESS = "10.0.2.2"
# The same on the network of the second card.
SECOND_GATEWAY_ADDRESS = "10.0.3.2"
# Programs that once took the desktop with them when taskkill ended them.
KILLED_PROGRAMS = ("taskmgr11", "sndvol32", "eventvwr")
# The programs that the `programs` profile starts, one after the other, from two command lines.
PROGRAM_GROUPS = (
    ("notepad", "calc", "regedit", "taskmgr", "winmine", "charmap"),
    ("mspaint", "wordpad", "winver", "sol", "devmgmt", "msinfo32"),
)
# A name that the public name servers keep for such uses.
LOOKUP_NAME = "example.com"
# OCR can read the zero of `Lost 0 (0% loss)` as a letter or a symbol, but not as another digit.
DAYTIME = re.compile(
    r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r"\s+\d{1,2}\s+\d\d[:;.]\d\d[:;.]\d\d\s+20\d\d\b")
PING_NONE_LOST = re.compile(r"(?i)Sent *= *4[.,]? +Received *= *4[.,]? +Lost *=? *[0O@©] +\(")


@dataclass(frozen=True)
class VisualProof:
    passed: bool
    ocr_text: str = ""
    error: str = ""
    image_name: str = ""
    image_sha256: str = ""
    fatal: bool = False
    search_rect: tuple[int, int, int, int] | None = None


def contains_ver_result(text):
    """Require the typed command and its response in that order in one framebuffer."""
    command = COMMAND.search(text)
    return command is not None and RESULT.search(text, command.end()) is not None


def contains_ping(text, address):
    """Require a reply from `address` and statistics without a lost packet.

    OCR can move the address to a line of its own.
    """
    pattern = "[.,]".join(address.split("."))
    reply = re.search(rf"(?im)^[ \t]*Reply from\s+{pattern}[:;.]? +bytes=32\b", text)
    return reply is not None and PING_NONE_LOST.search(text, reply.end()) is not None


def contains_lookup(text, name):
    """Require the answer of `nslookup name`: the name and its address."""
    host = "[.,]".join(re.escape(part) for part in name.split("."))
    answer = re.search(rf"(?i)answer[:;.]?\s+Name[:;.]?\s+{host}\s+Address[:;.]?\s+"
                       r"\d{1,3}(?:[.,]\d{1,3}){3}\b", text)
    return answer is not None


def contains_daytime(text, address):
    """Require the line that the daytime service of `address` sent to telnet."""
    host = "[.,]".join(address.split("."))
    command = re.search(rf"(?i)telnet\s+{host}\s+13\b", text)
    return command is not None and DAYTIME.search(text, command.end()) is not None


def contains_running_driver(text, name):
    """Require the state that `sc query name` reports for a running driver.

    The pointer can cover any label, and nothing else that `sc` prints has this word.
    """
    service = re.search(rf"(?im)NAME[:;.]?\s+{re.escape(name)}\s*$", text)
    return service is not None and re.search(r"\bRUNNING\b", text[service.end():]) is not None


def _file_name(name):
    """Match a file name; text recognition can put a space after its dot."""
    return r"\.\s?".join(map(re.escape, name.split(".")))


def contains_file_text(text, name, content):
    """Require `content` below the command that types the file `name`."""
    command = re.search(rf"(?i)type\s+[a-z]:\s*\S?\s*{_file_name(name)}", text)
    words = r"(?i)" + r"\s+".join(map(re.escape, content.split()))
    return command is not None and re.search(words, text[command.end():]) is not None


def contains_program_text(text, program, line):
    """Require `line` below the command that runs `program`."""
    command = re.search(rf"(?i)[a-z]:\s*\S?\s*{_file_name(program)}", text)
    words = r"(?i)" + r"\s+".join(map(re.escape, line.split()))
    return command is not None and re.search(words, text[command.end():]) is not None


def contains_wow64_shell(text):
    """Require the answer of a 32-bit cmd.exe to `echo %processor_architecture% program`."""
    command = re.search(rf"(?i)syswow64\W{{1,3}}{_file_name('cmd.exe')}", text)
    return command is not None and re.search(r"(?i)\bx86\s+program\b", text[command.end():]) is not None


def contains_wow64_registry(text):
    """Require that a 32-bit reg.exe listed the values of the user's `Environment` key."""
    command = re.search(rf"(?i)syswow64\W{{1,3}}{_file_name('reg.exe')}", text)
    # The gaps between the columns and the underscores can be read as each other or as a dash.
    value = r"(?i)\bTEMP[\W_]+REG[\W_]{1,3}(EXPAND[\W_]{1,3})?SZ\b"
    return command is not None and re.search(value, text[command.end():]) is not None


def contains_listed_file(text, drive, name, size):
    """Require the file `name` with its size in the listing of `drive`'s root directory."""
    # The pointer can cover letters of "Directory". Only the heading has "of" before the drive.
    command = re.search(rf"(?i)\b\w+\s+of\s+{drive}:", text)
    # The gap between the columns can be read as an underscore.
    entry = rf"(?i)\b{size}[\s_]+{_file_name(name)}"
    return command is not None and re.search(entry, text[command.end():]) is not None


def contains_closed_programs(text, names):
    """Require that taskkill found each program and asked its windows to close.

    Only that message names a program together with its id. Text recognition can read the words
    before the name, which stand below each other in the console, in any order. It can lose the
    dot or the last letter of the name, and take an m for an n.
    """
    def program(name):
        return re.sub("[mn]", "[mn]", re.escape(name[:-4].lower()))

    return all(re.search(rf"(?i)\b{program(name)}\s?\.?\s?exe?\W+with\s+PID\s+\d+", text)
               for name in names)


def contains_process_list(text, names):
    """Require each process in tasklist's table, with its id and memory.

    Text recognition can put each cell on a line of its own, and the pointer can cover the end
    of a name.
    """
    return all(re.search(rf"(?i)^\W*{re.escape(name[:-4])}\s?\.\s?(?:exe?)?\s+\d+\s"
                         r"(?:[^\n,]*\s)?\d+,\d{3}\b", text, re.MULTILINE)
               for name in names)


def contains_run_dialog(text):
    """Require the prompt of Explorer's Run dialog."""
    return re.search(r"(?i)name\s+of\s+a\s+program", text) is not None


def contains_control_panel(text):
    """Require the category view of the Control Panel: its heading and most of its categories.

    The window draws its frame and heading first, and it can lose the last letters of a name.
    """
    categories = ("system and security", "user accounts and fam", "network and internet",
                  "appearance and person", "hardware and sound", "clock, language", "ease of access")
    words = " ".join(text.lower().split())
    return (re.search(r"adjust your computer\W?s settings", words) is not None and
            sum(category in words for category in categories) >= 5)


def contains_new_notepad(text):
    """Require a Notepad window: its title without a file, or its whole status bar.

    Text recognition can lose or misread a letter or two of the title. Through glass it can lose
    the title and the menu, but reads the status bar, which is opaque and like no other program's.
    """
    titled = any(SequenceMatcher(None, word.lower(), "untitled").ratio() > 0.85
                 for word in re.findall(r"(?i)(\w+)\s*\W\s*notepad\b", text))
    return titled or NOTEPAD_STATUS.search(text) is not None


def contains_notepad_text(text, line):
    """Require `line` in a Notepad window without a file, and not behind a console prompt."""
    words = r"(?im)^\W{0,3}" + r"\s+".join(map(re.escape, line.split()))
    return contains_new_notepad(text) and re.search(words, text) is not None


def contains_ver_input(text):
    """Require the last console input line to be an exact, unreturned `ver`."""
    title = READY_TITLE.search(text)
    return title is not None and _ver_input_line(text[title.end():]) is not None


def _ver_input_line(text):
    """Find only the final typed line in one console text region."""
    banner = READY_BANNER.search(text)
    if banner is None:
        return None
    commands = list(VER_INPUT_COMMAND.finditer(text, banner.end()))
    if not commands:
        return None
    return commands[-1] if OCR_PUNCT_TAIL.fullmatch(text, commands[-1].end()) else None


def readonly_attribute_path(text, name, *, readonly):
    """Return the exact visible path after a completed attrib query, or None."""
    if not re.fullmatch(r"[a-z0-9._-]+", name, re.IGNORECASE):
        return None
    # The saved checkpoint appends OCR from the original console crop after
    # full-frame OCR. Parse that crop as its own transcript: the annotation is
    # not guest text, and the full frame can merge or split console glyphs.
    _, marker, crop = text.rpartition("\nattrib crop: ")
    if marker:
        text = crop
    commands = [match for match in ATTRIB_COMMAND.finditer(text)
                if match.group("name").casefold() == name.casefold()]
    if not commands:
        return None
    command = commands[-1]
    directory = command.group("directory").rstrip("\\")
    expected_path = (directory + "\\" + name).casefold()
    tail = text[command.end():]
    returned = ATTRIB_RETURNED.search(tail)
    if (returned is None or
            returned.group("directory").rstrip("\\").casefold() != directory.casefold()):
        return None
    tail = tail[:returned.start()]
    for result in ATTRIB_RESULT.finditer(tail):
        if result.group("path").casefold() == expected_path:
            if ("r" in result.group("flags").casefold()) == readonly:
                return result.group("path")
            return None
    return None


def contains_readonly_attribute(text, name, *, readonly):
    """Match the last typed attrib query to its exact result in the same directory."""
    return readonly_attribute_path(text, name, readonly=readonly) is not None


def contains_ready_prompt(text):
    """Find a foreground Command Prompt title followed by a ready input prompt."""
    title = READY_TITLE.search(text)
    return title is not None and READY_PROMPT.search(text, title.end()) is not None


def contains_child_stdout_completion(text):
    """The child printed its marker and cmd returned to an empty input prompt."""
    marker = CHILD_STDOUT_LINE.search(text)
    return marker is not None and READY_PROMPT.search(text, marker.end()) is not None


def contains_basicproof_create_completion(text):
    """The exact mkdir command finished and returned to its empty input line."""
    commands = list(CREATE_COMMAND.finditer(text))
    if not commands:
        return False
    command = commands[-1]
    tail = text[command.end():]
    returned = CREATE_RETURNED.search(tail)
    if returned is None or returned.group("directory").casefold() != command.group("directory").casefold():
        return False
    return re.search(r"(?im)^\s*(?:Syntax error|A subdirectory or file .* already exists)",
                     tail[:returned.start()]) is None


def contains_persisted_basicproof_directory(text):
    """Require the exact existing-directory result and same-directory empty prompt."""
    commands = list(CREATE_COMMAND.finditer(text))
    if not commands:
        return False
    command = commands[-1]
    tail = text[command.end():]
    returned = CREATE_RETURNED.search(tail)
    if returned is None or returned.group("directory").casefold() != command.group("directory").casefold():
        return False
    lines = [line.strip() for line in tail[:returned.start()].splitlines() if line.strip()]
    return lines == ["A subdirectory or file basicproof already exists."]


def contains_basicproof_directory(text):
    """The requested directory was listed, not a missing parent entry."""
    commands = list(DIR_COMMAND.finditer(text))
    if not commands:
        return False
    command = commands[-1]
    expected = command.group("directory").rstrip("\\") + "\\basicproof"
    tail = text[command.end():]
    next_prompt = NEXT_PROMPT.search(tail)
    if next_prompt:
        tail = tail[:next_prompt.start()]
    if re.search(r"(?im)^[ \t]*File not found[ \t]*$", tail):
        return False
    return any(header.group("path").casefold() == expected.casefold() and
               DIR_TOTAL.search(tail, header.end()) is not None
               for header in DIR_HEADER.finditer(tail))


def contains_attrib_help_completion(text):
    """The help command reached its final line and returned to cmd."""
    tail = ATTRIB_HELP_TAIL.search(text)
    return tail is not None and READY_PROMPT.search(text, tail.end()) is not None


def contains_start_menu_search_box(text):
    """Require the visible Start menu before targeting its search field."""
    return START_PROGRAMS.search(text) is not None and START_SEARCH_BOX.search(text) is not None


def contains_search_focus_caret(width, height, pixels, *, origin=(0, 0),
                                search_rect=None):
    """Require the Start edit border and insertion caret, not pointer position."""
    left, origin_top = origin
    if search_rect is None:
        # Small recorded caret crops carry their original screen origin. Full
        # frames must prove their own currently visible edit before focus.
        search_rect = ((12, origin_top, 239, origin_top + 30) if origin != (0, 0)
                       else locate_start_search_edit(width, height, pixels))
    if search_rect is None:
        return False
    top = search_rect[1]
    rows = [y - origin_top for y in range(top + 6, top + 22)]
    anchors = ((12, top + 12), (13, top + 12),
               (17, top), (17, top + 2))
    if not (rows[0] >= 0 and rows[-1] < height
            and all(0 <= ax - left < width and 0 <= ay - origin_top < height
                    for ax, ay in anchors)):
        return False

    def pixel(column, row):
        offset = (row * width + column) * 3
        return pixels[offset:offset + 3]

    border = (pixel(12 - left, top + 12 - origin_top),
              pixel(17 - left, top - origin_top))
    interior = (pixel(13 - left, top + 12 - origin_top),
                pixel(17 - left, top + 2 - origin_top))
    if (any(not 65 <= min(rgb) <= max(rgb) <= 120 for rgb in border)
            or any(min(rgb) > 50 or max(rgb) > 80 for rgb in interior)):
        return False
    for column in SEARCH_CARET_COLUMNS:
        x = column - left
        if not 1 <= x < width - 1:
            continue
        bright = sum(min(pixel(x, row)) >= 170 for row in rows)
        left_dark = sum(min(pixel(x - 1, row)) <= 60 for row in rows)
        right_dark = sum(min(pixel(x + 1, row)) <= 60 for row in rows)
        if bright >= 14 and left_dark >= 14 and right_dark >= 14:
            return True
    return False


def contains_command_prompt_search_result(text):
    """Require a shortcut result in the Start menu, not an old console title."""
    return (SEARCH_COMMAND_PROMPT.search(text) is not None and
            SEARCH_MENU_SHUTDOWN.search(text) is not None)


def _prove_image(image, predicate, missing):
    """OCR the original PPM and retain its hash and transcript on every outcome."""
    image = Path(image)
    if not image.is_file():
        return VisualProof(False, error=f"screenshot absent: {image}",
                           image_name=image.name, fatal=True)
    try:
        frame = image.read_bytes()
        image_sha256 = hashlib.sha256(frame).hexdigest()
    except OSError as error:
        return VisualProof(False, error=f"cannot read screenshot: {error}",
                           image_name=image.name, fatal=True)
    try:
        result = subprocess.run(
            ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "11"],
            input=frame, capture_output=True, timeout=20, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return VisualProof(False, error=f"OCR unavailable: {error}",
                           image_name=image.name,
                           image_sha256=image_sha256, fatal=True)
    transcript = (result.stdout.decode("utf-8", errors="replace")
                  if isinstance(result.stdout, bytes) else result.stdout)
    stderr = (result.stderr.decode("utf-8", errors="replace")
              if isinstance(result.stderr, bytes) else result.stderr)
    if result.returncode != 0:
        return VisualProof(False, transcript,
                           f"OCR failed ({result.returncode}): {stderr.strip()}",
                           image.name, image_sha256, fatal=True)
    if not predicate(transcript):
        return VisualProof(False, transcript, missing,
                           image.name, image_sha256)
    return VisualProof(True, transcript, image_name=image.name,
                       image_sha256=image_sha256)


# The pinned console is 670x440 with 80 columns of 8 pixels. Its text begins below the title bar.
_CONSOLE_SIZE = (670, 440)
_CONSOLE_TEXT_WIDTH = 640
_CONSOLE_SEAM_WIDTH = 540  # Without the caption buttons, which can reach down to the text.
_CONSOLE_TEXT_ORIGIN = (8, 28)
_CONSOLE_CELLS = (80, 25)


def _console_text_origins(width, height, pixels):
    """Find where each console's text begins, by the seam between title bar and text area.

    The text area is black and the title bar above it dark gray. Seen through glass both are
    lighter by what lies behind them, and the step between them stays.
    """
    def begins(x, y):
        offset = (y * width + x) * 3
        return (0 <= x < width and all(
            12 <= above - below <= 50 for above, below in
            zip(pixels[offset:offset + 3],
                pixels[offset + width * 3:offset + width * 3 + 3])))

    def hidden(x, y):
        """Whether one character covers the seam here, with a whole cell of it on either side."""
        left = next((d for d in gap if begins(x - d, y)), None)
        right = next((d for d in gap if begins(x + d, y)), None)
        return (left is not None and right is not None and left + right <= gap.stop and
                all(begins(x - left - d, y) and begins(x + right + d, y)
                    for d in range(CELL_WIDTH)))

    origins = []
    stride = 16
    gap = range(1, CELL_WIDTH + 4)
    for y in range(height - 1):
        run = 0
        for x in range(0, width, stride):
            # A character of the first row can touch the title bar and hide the seam there.
            run = run + 1 if begins(x, y) or run and hidden(x, y) else 0
            if run < _CONSOLE_SEAM_WIDTH // stride:
                continue
            left = right = x - (run - 1) * stride
            while step := next((d for d in gap if begins(left - d, y)), 0):
                left -= step
            while step := next((d for d in gap if begins(right + d - 1, y)), 0):
                right += step
            bottom = y + 1 - _CONSOLE_TEXT_ORIGIN[1] + _CONSOLE_SIZE[1]
            # The taskbar's top edge is such a step too, but no console fits below it.
            if right - left <= _CONSOLE_TEXT_WIDTH and bottom <= height:
                # The top edge of a window is one as well: its own seam follows below it.
                origins = [(other, top) for other, top in origins
                           if abs(other - left) > _CONSOLE_TEXT_ORIGIN[0]
                           or y + 1 - top > _CONSOLE_TEXT_ORIGIN[1]]
                origins.append((left, y + 1))
            break
    return tuple(origins)


def _console_windows(width, height, pixels):
    """Return the visible part of each console window."""
    windows = []
    for left, top in _console_text_origins(width, height, pixels):
        left -= _CONSOLE_TEXT_ORIGIN[0]
        top -= _CONSOLE_TEXT_ORIGIN[1]
        windows.append((max(left, 0), max(top, 0), min(left + _CONSOLE_SIZE[0], width),
                        top + _CONSOLE_SIZE[1]))
    return tuple(windows)


def _consoles_of(image):
    return _console_windows(*read_ppm(image))


def _console_texts(image):
    """Read each console of a screenshot exactly."""
    width, height, pixels = read_ppm(image)
    columns, rows = _CONSOLE_CELLS
    return tuple(read_cells(width, pixels, left, top, columns, rows)
                 for left, top in _console_text_origins(width, height, pixels)
                 if left + columns * CELL_WIDTH <= width)


def _prove_exact_console(image, predicate):
    """Prove text from the one console's exact characters, or leave it to OCR with None."""
    image = Path(image)
    try:
        digest = hashlib.sha256(image.read_bytes()).hexdigest()
        if len(_consoles_of(image)) != 1:
            return None
        text, = _console_texts(image)
    except (OSError, ValueError):
        return None
    return (VisualProof(True, text, image_name=image.name, image_sha256=digest)
            if predicate(text) else None)


def _without_frame(windows):
    """Consoles without their frame and scroll bar, whose lines can be read as characters.

    The caption and the text stay.
    """
    return tuple((left + 6, top + 4, right - 24, bottom - 8)
                 for left, top, right, bottom in windows)


def _filebasic_console_crop(image, region):
    """Move a FileBasic region with the one visible Command Prompt window.

    The bottom of the historical attrib region extends five pixels past the
    inferred 440-pixel console. Clip only that edge, never include desktop or
    another window's pixels. Missing or ambiguous titles cannot authorize input.
    """
    consoles = _consoles_of(image)
    if len(consoles) != 1:
        raise ValueError(f"expected one visible console, found {len(consoles)}")
    console = consoles[0]
    left = console[0] + region[0] - 65
    top = console[1] + region[1] - 65
    right = console[0] + region[2] - 65
    raw_bottom = console[1] + region[3] - 65
    if raw_bottom > console[3] and (region != ATTRIB_READBACK_CROP
                                    or raw_bottom - console[3] > 5):
        raise ValueError("FileBasic crop extends beyond observed console")
    bottom = min(raw_bottom, console[3])
    if not (console[0] <= left < right <= console[2]
            and console[1] <= top < bottom <= console[3]):
        raise ValueError("FileBasic crop falls outside observed console")
    return left, top, right, bottom


def _pad_ppm_bottom(frame, rows):
    """Add blank OCR margin without reading pixels below the console window."""
    header = frame.split(b"\n", 3)
    if len(header) != 4 or header[0] != b"P6" or header[2] != b"255":
        raise ValueError("invalid cropped PPM for OCR padding")
    width, height = (int(value) for value in header[1].split())
    if len(header[3]) != width * height * 3:
        raise ValueError("invalid cropped PPM pixel data")
    return (f"P6\n{width} {height + rows}\n255\n".encode()
            + header[3] + b"\xff" * (width * rows * 3))


def _banner_and_prompt(text):
    """Find the shell's banner followed by an empty input line."""
    banner = READY_BANNER.search(text)
    return banner is not None and READY_PROMPT.search(text, banner.end()) is not None


def prove_ready_prompt(image):
    """Require a visible ready Command Prompt before any test command is typed."""
    proof = _prove_image(image, contains_ready_prompt,
                         "ready Command Prompt not visible")
    windows = () if proof.passed or proof.fatal else _consoles_of(image)
    if not windows:
        return proof
    transcript = proof.ocr_text
    exact = _prove_exact_console(image, _banner_and_prompt)
    exact = exact.ocr_text if exact is not None else ""
    for crop in (*windows, *_without_frame(windows)):
        try:
            frame = crop_ppm(image, *crop)
            result = subprocess.run(
                ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "6"],
                input=frame, capture_output=True, timeout=20, check=False,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            return VisualProof(False, transcript,
                               f"foreground OCR unavailable: {error}",
                               proof.image_name, proof.image_sha256, fatal=True)
        foreground = (result.stdout.decode("utf-8", errors="replace")
                      if isinstance(result.stdout, bytes) else result.stdout)
        transcript += f"\nforeground crop {crop}:\n" + foreground
        if result.returncode != 0:
            stderr = (result.stderr.decode("utf-8", errors="replace")
                      if isinstance(result.stderr, bytes) else result.stderr)
            return VisualProof(False, transcript,
                               f"foreground OCR failed ({result.returncode}): {stderr.strip()}",
                               proof.image_name, proof.image_sha256, fatal=True)
        title = re.search(r"(?i)\bCommand Prompt\b", foreground)
        if title and any(_banner_and_prompt(text)
                         for text in (foreground[title.end():], exact)):
            return VisualProof(True, transcript, image_name=proof.image_name,
                               image_sha256=proof.image_sha256)
    return VisualProof(False, transcript, proof.error,
                       proof.image_name, proof.image_sha256)


def _block_cursor_after_ver(image, crop, frame):
    """Accept cursor punctuation only when the same pixels contain a separate block cursor."""
    try:
        boxes = subprocess.run(
            ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "6", "tsv"],
            input=frame, capture_output=True, timeout=20, check=False,
        )
        if boxes.returncode != 0:
            return False
        width, height, pixels = read_ppm(image)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False
    rows = csv.DictReader(io.StringIO(boxes.stdout.decode("utf-8", errors="replace")),
                          delimiter="\t")
    for row in rows:
        if row.get("level") != "5":
            continue
        command = VER_INPUT_COMMAND.fullmatch((row.get("text") or "").strip())
        if command is None or not command.group("cursor"):
            continue
        try:
            left = crop[0] + int(row.get("left"))
            top = crop[1] + int(row.get("top"))
            right = left + int(row.get("width"))
            bottom = top + int(row.get("height"))
        except (TypeError, ValueError):
            continue
        cursor_left = right - 8
        if not (0 <= left < cursor_left < right <= width
                and 0 <= top < bottom - 5 < bottom <= height):
            continue
        # OCR versions disagree by one row on where the text box ends.
        if not any(all(min(pixels[(y * width + x) * 3:(y * width + x) * 3 + 3]) > 220
                       for y in range(cursor_bottom - 4, cursor_bottom)
                       for x in range(cursor_left, right))
                   for cursor_bottom in (bottom, bottom - 1)):
            continue
        try:
            line = crop_ppm(image, max(crop[0], left - 2), max(crop[1], top - 6),
                            cursor_left, min(crop[3], bottom + 8), scale=3)
            clipped = subprocess.run(
                ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "7"],
                input=line, capture_output=True, timeout=20, check=False,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired):
            continue
        if clipped.returncode == 0 and re.search(
                r"(?im)^" + OCR_PUNCT_PREFIX + r"[a-z]:\\[^\r\n>]*[>=]ver[ \t]*$",
                clipped.stdout.decode("utf-8", errors="replace")):
            return True
    return False


def prove_ver_input(image):
    """Inspect the current console pixels before allowing a Return key."""
    exact = _prove_exact_console(image, lambda text: _ver_input_line(text) is not None)
    if exact is not None:
        return exact
    proof = _prove_image(image, contains_ver_input,
                         "exact ver input line not visible")
    windows = () if proof.fatal else _consoles_of(image)
    if not windows:
        return VisualProof(False, proof.ocr_text, proof.error or "no console visible",
                           proof.image_name, proof.image_sha256, fatal=proof.fatal)
    transcript = proof.ocr_text
    for console in (*windows, *_without_frame(windows)):
        crop = (console[0], console[1], console[2],
                min(console[3], console[1] + 126))
        try:
            frame = crop_ppm(image, *crop)
            result = subprocess.run(
                ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "6"],
                input=frame, capture_output=True, timeout=20, check=False,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            return VisualProof(False, transcript,
                               f"ver input crop unavailable: {error}",
                               proof.image_name, proof.image_sha256, fatal=True)
        foreground = result.stdout.decode("utf-8", errors="replace")
        transcript += f"\nver input crop {crop}:\n" + foreground
        if result.returncode != 0:
            stderr = result.stderr.decode("utf-8", errors="replace")
            return VisualProof(False, transcript,
                               f"ver input crop OCR failed ({result.returncode}): {stderr.strip()}",
                               proof.image_name, proof.image_sha256, fatal=True)
        command = _ver_input_line(foreground)
        if command and (not command.group("cursor")
                        or _block_cursor_after_ver(image, crop, frame)):
            return VisualProof(True, transcript, image_name=proof.image_name,
                               image_sha256=proof.image_sha256)
    return VisualProof(False, transcript, "exact ver input line not visible in console crop",
                       proof.image_name, proof.image_sha256)


def prove_basicproof_create_input(image):
    """Verify the exact foreground line before sending its Return key."""
    exact = _prove_exact_console(
        image, lambda text: CREATE_COMMAND.fullmatch(text.rstrip().splitlines()[-1]) is not None)
    if exact is not None:
        return exact
    result = _prove_image(image,
                          lambda text: READY_TITLE.search(text) is not None
                          and CREATE_COMMAND.search(text) is not None
                          and not contains_basicproof_create_completion(text),
                          "exact md basicproof input line not visible")
    if not result.passed:
        return result
    try:
        line_frame = crop_ppm(image, *_filebasic_console_crop(image, CREATE_INPUT_CROP))
        line_ocr = subprocess.run(
            ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "7"],
            input=line_frame, capture_output=True, timeout=20, check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return VisualProof(False, result.ocr_text, f"create input OCR unavailable: {error}",
                           result.image_name, result.image_sha256, fatal=True)
    line = line_ocr.stdout.decode("utf-8", errors="replace").strip()
    transcript = result.ocr_text + "\ncreate input crop: " + line
    if line_ocr.returncode != 0:
        detail = line_ocr.stderr.decode("utf-8", errors="replace").strip()
        return VisualProof(False, transcript,
                           f"create input OCR failed ({line_ocr.returncode}): {detail}",
                           result.image_name, result.image_sha256, fatal=True)
    if re.fullmatch(r"(?i)[a-z]:\\[^\r\n>]{1,128}>md basicproof,{0,2}", line) is None:
        return VisualProof(False, transcript, "exact md basicproof input line not visible",
                           result.image_name, result.image_sha256)
    return VisualProof(True, transcript, image_name=result.image_name,
                       image_sha256=result.image_sha256)


def prove_basicproof_create_completion(image, *, expect_existing=False):
    """After Return, require a new empty prompt before another command."""
    exact = _prove_exact_console(
        image, contains_persisted_basicproof_directory if expect_existing
        else contains_basicproof_create_completion)
    if exact is not None:
        return exact
    result = _prove_image(image, contains_basicproof_create_completion,
                          "md basicproof did not return to an empty prompt")
    if result.fatal:
        return result
    if expect_existing:
        try:
            existing_frame = crop_ppm(image, *_filebasic_console_crop(image, CREATE_EXISTING_CROP))
            existing_ocr = subprocess.run(
                ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "6"],
                input=existing_frame, capture_output=True, timeout=20, check=False,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            return VisualProof(False, result.ocr_text, f"existing directory OCR unavailable: {error}",
                               result.image_name, result.image_sha256, fatal=True)
        existing = existing_ocr.stdout.decode("utf-8", errors="replace")
        transcript = result.ocr_text + "\nexisting directory crop: " + existing
        if existing_ocr.returncode != 0:
            detail = existing_ocr.stderr.decode("utf-8", errors="replace").strip()
            return VisualProof(False, transcript,
                               f"existing directory OCR failed ({existing_ocr.returncode}): {detail}",
                               result.image_name, result.image_sha256, fatal=True)
        passed = contains_persisted_basicproof_directory(existing)
        return VisualProof(passed, transcript,
                           "" if passed else "persisted basicproof directory not visible",
                           result.image_name, result.image_sha256)
    commands = list(CREATE_COMMAND.finditer(result.ocr_text))
    if not commands:
        return result
    command = commands[-1]
    if re.search(
        r"(?im)^\s*(?:Syntax error|A subdirectory or file .* already exists)",
        result.ocr_text[command.end():],
    ) is not None:
        return VisualProof(False, result.ocr_text, "md basicproof reported an error",
                           result.image_name, result.image_sha256)
    try:
        prompt_frame = crop_ppm(image, *_filebasic_console_crop(image, CREATE_PROMPT_CROP))
        prompt_ocr = subprocess.run(
            ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "7"],
            input=prompt_frame, capture_output=True, timeout=20, check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return VisualProof(False, result.ocr_text, f"create prompt OCR unavailable: {error}",
                           result.image_name, result.image_sha256, fatal=True)
    prompt = prompt_ocr.stdout.decode("utf-8", errors="replace").strip()
    transcript = result.ocr_text + "\ncreate prompt crop: " + prompt
    if prompt_ocr.returncode != 0:
        detail = prompt_ocr.stderr.decode("utf-8", errors="replace").strip()
        return VisualProof(False, transcript,
                           f"create prompt OCR failed ({prompt_ocr.returncode}): {detail}",
                           result.image_name, result.image_sha256, fatal=True)
    match = re.fullmatch(r"(?i)(?P<directory>[a-z]:\\[^\r\n>]{1,128})>,?", prompt)
    if match is None or match.group("directory").casefold() != command.group("directory").casefold():
        return VisualProof(False, transcript, "md basicproof did not return to an empty prompt",
                           result.image_name, result.image_sha256)
    return VisualProof(True, transcript, image_name=result.image_name,
                       image_sha256=result.image_sha256)


def prove_child_stdout_completion(image):
    exact = _prove_exact_console(image, contains_child_stdout_completion)
    if exact is not None:
        return exact
    result = _prove_image(image, contains_child_stdout_completion,
                          "child stdout marker and returned prompt not visible")
    if result.fatal:
        return result
    try:
        region = _filebasic_console_crop(image, CHILD_COMPLETION_CROP)
        if result.passed:
            return result
        completion_frame = crop_ppm(image, *region)
        completion_ocr = subprocess.run(
            ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "6"],
            input=completion_frame, capture_output=True, timeout=20, check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return VisualProof(False, result.ocr_text, f"child completion OCR unavailable: {error}",
                           result.image_name, result.image_sha256, fatal=True)
    completion = completion_ocr.stdout.decode("utf-8", errors="replace")
    transcript = result.ocr_text + "\nchild completion crop: " + completion
    if completion_ocr.returncode != 0:
        detail = completion_ocr.stderr.decode("utf-8", errors="replace").strip()
        return VisualProof(False, transcript,
                           f"child completion OCR failed ({completion_ocr.returncode}): {detail}",
                           result.image_name, result.image_sha256, fatal=True)
    if not contains_child_stdout_completion(completion):
        return VisualProof(False, transcript, result.error,
                           result.image_name, result.image_sha256)
    return VisualProof(True, transcript, image_name=result.image_name,
                       image_sha256=result.image_sha256)


def prove_basicproof_directory(image):
    exact = _prove_exact_console(
        image, lambda text: contains_basicproof_directory(text) and READY_PROMPT.search(text))
    if exact is not None:
        return exact
    result = _prove_image(image, contains_basicproof_directory,
                          "basicproof directory listing not visible")
    if result.fatal:
        return result
    try:
        region = _filebasic_console_crop(image, DIRECTORY_LIST_CROP)
        if result.passed:
            return result
        frame = crop_ppm(image, *region)
        ocr = subprocess.run(
            ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "6"],
            input=frame, capture_output=True, timeout=20, check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return VisualProof(False, result.ocr_text, f"directory crop OCR unavailable: {error}",
                           result.image_name, result.image_sha256, fatal=True)
    text = ocr.stdout.decode("utf-8", errors="replace")
    transcript = result.ocr_text + "\ndirectory crop: " + text
    if ocr.returncode != 0:
        detail = ocr.stderr.decode("utf-8", errors="replace").strip()
        return VisualProof(False, transcript,
                           f"directory crop OCR failed ({ocr.returncode}): {detail}",
                           result.image_name, result.image_sha256, fatal=True)
    if not contains_basicproof_directory(text) or READY_PROMPT.search(text) is None:
        return VisualProof(False, transcript, result.error,
                           result.image_name, result.image_sha256)
    return VisualProof(True, transcript, image_name=result.image_name,
                       image_sha256=result.image_sha256)


def prove_attrib_help_completion(image):
    exact = _prove_exact_console(image, contains_attrib_help_completion)
    return exact or _prove_image(image, contains_attrib_help_completion,
                                 "attrib help tail and returned prompt not visible")


# The compositor draws the Start menu as glass: what lies behind it shows through and tints
# every dark pixel. Each color then depends on the wallpaper, but the step from one part of the
# menu to the next stays about what it was in the opaque menu, and in the red channel exactly,
# because the pinned wallpaper has almost no red. The rules below therefore compare neighbors.
def _search_edit_fill(color, panel):
    """The edit is darker than the panel beside it."""
    return all(5 <= beside - inside <= 25 for beside, inside in zip(panel, color))


def _search_edit_border(color, panel):
    """The edit's border is brighter than the panel beside it."""
    return 30 <= color[0] - panel[0] <= 65 and min(color) >= 60


def _search_click_point_visible(width, height, pixels, search_rect):
    """Require edit fill at the click point, allowing its measured dark cursor.

    Missing fill alone does not identify an overlay: the whole menu may be absent.
    """
    if search_rect is None:
        return False
    top = search_rect[1]
    click_y = top + 12
    if width <= 105 or height <= click_y:
        return False

    def rgb(x, y):
        offset = (y * width + x) * 3
        return pixels[offset:offset + 3]

    panel = rgb(11, click_y)

    def edit_fill(color):
        return _search_edit_fill(color, panel)

    # At the edit's click row the recorded text cursor changes the center pixel to black,
    # while the neighboring edit fill remains RGB 30. An opaque window over
    # the intended click covers the neighboring pixels as well.
    return (edit_fill(rgb(95, click_y)) and edit_fill(rgb(105, click_y))
            and (edit_fill(rgb(100, click_y))
                 or max(rgb(100, click_y)) <= 8))


# Each pair of rows is farther apart than the pointer is high, so it cannot hide both.
_START_SEAM_ROWS = ((300, 340), (610, 650), (680, 718))


def _panels_meet(pixels, width, y):
    """The right Start panel is bluer than the left one."""
    red, green, blue = _step_right(pixels, width, 249, y)
    return abs(red) <= 4 and 5 <= green <= 25 and 12 <= blue <= 45


def _menu_ends(pixels, width, y):
    """The Start menu ends in a dark line."""
    red, green, blue = _step_right(pixels, width, 428, y)
    return -30 <= red <= -12 and green <= -12 and blue <= -12


def _step_right(pixels, width, x, y):
    offset = (y * width + x) * 3
    return tuple(after - before for before, after in
                 zip(pixels[offset:offset + 3], pixels[offset + 3:offset + 6]))


def _start_menu_panel_visible(width, height, pixels):
    """Require the seam between both Start panels and the menu's right edge."""
    return (width, height) == (1024, 768) and all(
        any(seam(pixels, width, y) for y in rows)
        for seam in (_panels_meet, _menu_ends) for rows in _START_SEAM_ROWS)


_SEARCH_EDIT_BORDER_X = (12, 50, 100, 160, 200, 238)
_SEARCH_EDIT_INTERIOR_BORDER_X = (50, 100, 160, 200)


def _search_edit_upper_visible(pixel, top):
    """The border and fill above the click row must belong to one visible edit."""
    border = ([(x, top) for x in _SEARCH_EDIT_BORDER_X]
              + [(x, top + dy) for x in (12, 238) for dy in (2, 12, 22)])
    interior = ((13, top + 2), (13, top + 12), (13, top + 22),
                (237, top + 2), (237, top + 12), (237, top + 22))

    def panel(x, y):
        """The panel next to a point of the edit."""
        return pixel(11, y) if x < 50 else pixel(239, y) if x > 200 else pixel(x, top - 1)

    return (all(_search_edit_border(pixel(x, y), panel(x, y)) for x, y in border)
            and all(_search_edit_fill(pixel(x, y), panel(x, y)) for x, y in interior))


def locate_start_search_edit(width, height, pixels, *, require_panel=True):
    """Find one clickable Start edit from its visible border, fill and panel.

    The top border was observed at y=678 and y=694 on the pinned desktop.
    A panel-colored row at the old click coordinate cannot authorize input.
    The taskbar may cover the lower border while leaving the click row exposed.
    """
    if require_panel and not _start_menu_panel_visible(width, height, pixels):
        return None

    def pixel(x, y):
        offset = (y * width + x) * 3
        return pixels[offset:offset + 3]

    def gray(x, y, low, high):
        rgb = pixel(x, y)
        return max(rgb) - min(rgb) <= 8 and low <= min(rgb) <= max(rgb) <= high

    def taskbar_clips_bottom(bottom):
        # The pinned taskbar draws one gray seam across the edit, menu and desktop,
        # followed by a darker body. Find that transition near the missing lower
        # border rather than accepting an arbitrary overlay over a partial edit.
        seam = height - 48
        return (bottom - 3 <= seam <= bottom
                and all(gray(x, seam, 25, 55)
                        and gray(x, seam + 1, 10, 25)
                        and gray(x, seam + 2, 10, 25)
                        for x in (100, 300, 500, 900)))

    matches = []
    for top in range(675, 701):
        bottom = top + 29
        rect = (12, top, 239, top + 30)
        if not (_search_edit_upper_visible(pixel, top)
                and _search_click_point_visible(width, height, pixels, rect)):
            continue
        complete = (all(_search_edit_border(pixel(x, bottom), pixel(x, bottom + 1))
                        for x in _SEARCH_EDIT_BORDER_X)
                    and all(_search_edit_border(pixel(x, top + 27), pixel(side, top + 27))
                            and _search_edit_fill(pixel(inside, top + 27),
                                                  pixel(side, top + 27))
                            for side, x, inside in ((11, 12, 13), (239, 238, 237))))
        clipped = (not complete and taskbar_clips_bottom(bottom)
                   and _contains_start_search_edit_surface(width, height, pixels, rect))
        if complete or clipped:
            matches.append(rect)
    return matches[0] if len(matches) == 1 else None


def _search_click_point_covered(width, height, pixels):
    """Identify a foreign colored surface over an otherwise visible edit click row."""
    if not _start_menu_panel_visible(width, height, pixels):
        return False

    def pixel(x, y):
        offset = (y * width + x) * 3
        return pixels[offset:offset + 3]

    def foreign_patch(y):
        left, right, panel = pixel(95, y), pixel(105, y), pixel(11, y)
        return (not any(_search_edit_fill(color, panel) for color in (left, right))
                and all(abs(a - b) <= 8 for a, b in zip(left, right)))

    for top in range(675, 701):
        rect = (12, top, 239, top + 30)
        if (_search_edit_upper_visible(pixel, top)
                and _contains_start_search_edit_surface(width, height, pixels, rect)
                and not _search_click_point_visible(width, height, pixels, rect)
                and foreign_patch(top + 12)):
            return True
    return False


def _search_query_crop(search_rect):
    top = search_rect[1]
    return (17, top + 5, 210, top + 24)


def _contains_start_search_edit_surface(width, height, pixels, search_rect):
    """Recognize placeholder ink and glyph inside the observed edit."""
    if search_rect is None:
        return False

    def pixel(x, y):
        offset = (y * width + x) * 3
        return pixels[offset:offset + 3]

    def bright_ink(left, top, right, bottom):
        return sum(110 <= min(pixel(x, y)) <= max(pixel(x, y)) <= 230
                   for y in range(top, bottom) for x in range(left, right))

    top = search_rect[1]
    # The pinned edit may show only its first two placeholder glyphs before
    # the rest paints. Its border, click row and panel are proved separately;
    # retain the search icon and anchored left ink as the surface witness.
    placeholder = (bright_ink(18, top + 5, 208, top + 23) >= 80
                   or bright_ink(18, top + 5, 70, top + 23) >= 45)
    return (placeholder
            and bright_ink(217, top + 5, 234, top + 24) >= 20)


def prove_start_menu_search_box(image):
    """Require the original frame to show the Start menu search control."""
    proof = _prove_image(image, contains_start_menu_search_box,
                         "Start menu search box not visible")
    if proof.fatal:
        return proof
    try:
        width, height, pixels = read_ppm(image)
    except (OSError, ValueError) as error:
        return VisualProof(False, proof.ocr_text,
                           f"Start screenshot pixels unavailable: {error}",
                           proof.image_name, proof.image_sha256, fatal=True)
    search_rect = locate_start_search_edit(width, height, pixels)
    if search_rect is None:
        error = ("Start search click point covered"
                 if _search_click_point_covered(width, height, pixels)
                 else "Start menu search box not visible")
        return VisualProof(False, proof.ocr_text, error,
                           proof.image_name, proof.image_sha256)
    if proof.passed:
        return VisualProof(True, proof.ocr_text, image_name=proof.image_name,
                           image_sha256=proof.image_sha256, search_rect=search_rect)
    surface = _contains_start_search_edit_surface(width, height, pixels, search_rect)
    if START_PROGRAMS.search(proof.ocr_text) is None:
        transcript = (proof.ocr_text + "\nsearch edit surface: visible"
                      if surface else proof.ocr_text)
        return VisualProof(surface, transcript, "" if surface else proof.error,
                           proof.image_name, proof.image_sha256,
                           search_rect=search_rect)
    try:
        frame = crop_ppm(image, *_search_query_crop(search_rect), scale=2)
        ocr = subprocess.run(
            ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "7"],
            input=frame, capture_output=True, timeout=20, check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return VisualProof(False, proof.ocr_text, f"search crop OCR unavailable: {error}",
                           proof.image_name, proof.image_sha256, fatal=True,
                           search_rect=search_rect)
    cropped = (ocr.stdout.decode("utf-8", errors="replace")
               if isinstance(ocr.stdout, bytes) else ocr.stdout)
    transcript = proof.ocr_text + "\nsearch crop: " + cropped
    if ocr.returncode != 0:
        detail = (ocr.stderr.decode("utf-8", errors="replace")
                  if isinstance(ocr.stderr, bytes) else ocr.stderr)
        return VisualProof(False, transcript, f"search crop OCR failed ({ocr.returncode}): {detail.strip()}",
                           proof.image_name, proof.image_sha256, fatal=True,
                           search_rect=search_rect)
    text_visible = START_SEARCH_BOX.search(cropped) is not None
    passed = text_visible or surface
    if surface and not text_visible:
        transcript += "\nsearch edit surface: visible"
    return VisualProof(passed, transcript, "" if passed else proof.error,
                       proof.image_name, proof.image_sha256, search_rect=search_rect)


def _desktop_wallpaper_pixel(rgb):
    red, green, blue = rgb
    return blue >= 75 and blue >= green + 25 and green >= red + 15


def prove_start_menu_dismissed(image):
    """Prove the pinned desktop is visible across both former Start panels.

    The startup console can open while the menu closes and then stays over the upper
    rows, so only the menu's own seams tell there whether it is gone.
    """
    image = Path(image)
    try:
        digest = hashlib.sha256(image.read_bytes()).hexdigest()
        width, height, pixels = read_ppm(image)
    except (OSError, ValueError) as error:
        return VisualProof(False, error=f"Start dismissal framebuffer unavailable: {error}",
                           image_name=image.name, fatal=True)
    if (width, height) != (1024, 768):
        return VisualProof(False, error="Start dismissal has no exact frame geometry",
                           image_name=image.name, image_sha256=digest, fatal=True)
    # What a part of the menu leaves on the screen ends in one of its seams.
    menu = any(sum(seam(pixels, width, y) for y in range(240, 720, 5)) >= 3
               for seam in (_panels_meet, _menu_ends))
    # Glass can have the wallpaper's color, an opaque window cannot.
    desktop = all(_desktop_wallpaper_pixel(pixels[(y * width + x) * 3:(y * width + x) * 3 + 3])
                  for y in (500, 600, 650, 706) for x in (150, 200, 300, 380))
    passed = desktop and not menu
    return VisualProof(passed, error="" if passed else "Start menu dismissal unproved",
                       image_name=image.name, image_sha256=digest)


def prove_foreground_console_cleared(before, expected_before_sha256, image):
    """Require fresh desktop pixels where the proved startup console was painted.

    These samples lie in the client area of every recorded console placement on
    the pinned 1024x768 LiberNT desktop. The caller separately requires the
    console title to be absent from the same new frame. A missing OCR title by
    itself is never a close receipt: the console can be partly painted or its
    foreground activation can hide Start before its title appears.
    """
    before, image = Path(before), Path(image)
    try:
        source = before.read_bytes()
        current = image.read_bytes()
        source_sha = hashlib.sha256(source).hexdigest()
        current_sha = hashlib.sha256(current).hexdigest()
        width, height, source_pixels = read_ppm(before)
        new_width, new_height, current_pixels = read_ppm(image)
    except (OSError, ValueError) as error:
        return VisualProof(False, error=f"console close framebuffer unavailable: {error}",
                           image_name=image.name, fatal=True)
    if (before == image or source_sha != expected_before_sha256
            or (width, height) != (1024, 768)
            or (new_width, new_height) != (width, height)):
        return VisualProof(False, error="console close has no exact source or frame geometry",
                           image_name=image.name, image_sha256=current_sha, fatal=True)

    windows = _console_windows(width, height, source_pixels)
    if not windows:
        return VisualProof(False, error="proved console title geometry unavailable",
                           image_name=image.name, image_sha256=current_sha, fatal=True)

    left, top = windows[0][:2]
    points = [(left + dx, top + dy) for dy in (19, 69, 169, 269) for dx in (457, 557)]
    passed = (not _console_windows(width, height, current_pixels)
              and all(_desktop_wallpaper_pixel(
                  current_pixels[(y * width + x) * 3:(y * width + x) * 3 + 3])
                  for x, y in points))
    return VisualProof(passed, error="" if passed else "console window still covers desktop",
                       image_name=image.name, image_sha256=current_sha)


def prove_foreground_console_present(image):
    """Check console geometry in the same frame as the caller's title OCR."""
    image = Path(image)
    try:
        digest = hashlib.sha256(image.read_bytes()).hexdigest()
        width, height, pixels = read_ppm(image)
    except (OSError, ValueError) as error:
        return VisualProof(False, error=f"console framebuffer unavailable: {error}",
                           image_name=image.name, fatal=True)
    passed = bool(_console_windows(width, height, pixels))
    return VisualProof(passed, error="" if passed else "console surface geometry unavailable",
                       image_name=image.name, image_sha256=digest)


def prove_search_focus(image):
    """Gate query input on an insertion caret in the captured Start search edit."""
    image = Path(image)
    try:
        frame = image.read_bytes()
        digest = hashlib.sha256(frame).hexdigest()
        width, height, pixels = read_ppm(image)
    except (OSError, ValueError) as error:
        return VisualProof(False, error=f"search focus framebuffer unavailable: {error}",
                           image_name=image.name, fatal=True)
    if (width, height) != (1024, 768):
        return VisualProof(False, error="unexpected search focus framebuffer dimensions",
                           image_name=image.name, image_sha256=digest, fatal=True)
    search_rect = locate_start_search_edit(width, height, pixels)
    focused = (search_rect is not None
               and contains_search_focus_caret(width, height, pixels,
                                               search_rect=search_rect))
    return VisualProof(focused, error="" if focused else "search insertion caret absent",
                       image_name=image.name, image_sha256=digest,
                       search_rect=search_rect)


def _single_masked_search_border_pixel(width, height, pixels, search_rect):
    """Locate one pointer-covered border sample on an already proven edit.

    The initial Start proof remains strict. This only preserves a previously
    identified control while its panel, click fill and every other border
    sample still agree. Text and caret belong to their later stage proofs;
    a covered click row or changed menu still refuses.
    """
    if (not _start_menu_panel_visible(width, height, pixels)
            or not _search_click_point_visible(width, height, pixels, search_rect)):
        return None

    def pixel(x, y):
        offset = (y * width + x) * 3
        return pixels[offset:offset + 3]

    top = search_rect[1]
    bottom = top + 29
    for side, border, inside in ((11, 12, 13), (239, 238, 237)):
        for dy in (2, 12, 22, 27):
            panel = pixel(side, top + dy)
            if (not _search_edit_border(pixel(border, top + dy), panel)
                    or not _search_edit_fill(pixel(inside, top + dy), panel)):
                return None
    missing = [(x, y) for y, panel in ((top, top - 1), (bottom, bottom + 1))
               for x in _SEARCH_EDIT_BORDER_X
               if not _search_edit_border(pixel(x, y), pixel(x, panel))]
    if len(missing) != 1 or missing[0][0] not in _SEARCH_EDIT_INTERIOR_BORDER_X:
        return None
    return missing[0]


def prove_same_start_search_surface(before, expected_before_sha256, image):
    """Require the same visible Start search panel as a proven focused frame."""
    before, image = Path(before), Path(image)
    try:
        before_bytes, after_bytes = before.read_bytes(), image.read_bytes()
        before_digest = hashlib.sha256(before_bytes).hexdigest()
        digest = hashlib.sha256(after_bytes).hexdigest()
        before_width, before_height, before_pixels = read_ppm(before)
        width, height, pixels = read_ppm(image)
    except (OSError, ValueError) as error:
        return VisualProof(False, error=f"search surface unavailable: {error}",
                           image_name=image.name, fatal=True)
    if (before_digest != expected_before_sha256 or
            (before_width, before_height) != (1024, 768) or
            (width, height) != (1024, 768)):
        return VisualProof(False, error="search surface frame identity or dimensions changed",
                           image_name=image.name, image_sha256=digest, fatal=True)
    before_rect = locate_start_search_edit(before_width, before_height, before_pixels)
    search_rect = locate_start_search_edit(width, height, pixels)
    if (before_rect is not None and search_rect is None
            and _single_masked_search_border_pixel(width, height, pixels,
                                                   before_rect) is not None):
        search_rect = before_rect
    same = before_rect is not None and search_rect == before_rect
    return VisualProof(same, error="" if same else "Start search panel changed or was covered",
                       image_name=image.name, image_sha256=digest,
                       search_rect=search_rect if same else None)


def _prove_exact_command_query(image, result, *, verified_search_rect=None):
    """Append exact edit-text OCR to an independently proven result frame."""
    try:
        width, height, pixels = read_ppm(image)
    except (OSError, ValueError) as error:
        return VisualProof(False, result.ocr_text,
                           f"search query framebuffer unavailable: {error}",
                           result.image_name, result.image_sha256, fatal=True)
    search_rect = (verified_search_rect if verified_search_rect is not None
                   else locate_start_search_edit(width, height, pixels))
    if search_rect is None:
        return VisualProof(False, result.ocr_text,
                           "search edit surface absent or covered",
                           result.image_name, result.image_sha256)
    try:
        query_frame = crop_ppm(image, *_search_query_crop(search_rect), scale=2)
        query = subprocess.run(
            ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "7"],
            input=query_frame, capture_output=True,
            timeout=20, check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return VisualProof(False, result.ocr_text, f"search query OCR unavailable: {error}",
                           result.image_name, result.image_sha256, fatal=True,
                           search_rect=search_rect)
    query_text = query.stdout.decode("utf-8", errors="replace").strip()
    transcript = result.ocr_text + "\nsearch query crop: " + query_text
    if query.returncode != 0:
        detail = query.stderr.decode("utf-8", errors="replace").strip()
        return VisualProof(False, transcript,
                           f"search query OCR failed ({query.returncode}): {detail}",
                           result.image_name, result.image_sha256, fatal=True,
                           search_rect=search_rect)
    if query_text.casefold() != "command":
        # The insertion caret beside the final `d` can join the 2x OCR as a
        # closing bracket. Confirm the same original pixels at a second scale;
        # never normalize or strip arbitrary punctuation from the observed text.
        try:
            larger_frame = crop_ppm(image, *_search_query_crop(search_rect), scale=3)
            larger = subprocess.run(
                ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "7"],
                input=larger_frame, capture_output=True,
                timeout=20, check=False,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            return VisualProof(False, transcript, f"search query 3x OCR unavailable: {error}",
                               result.image_name, result.image_sha256, fatal=True,
                               search_rect=search_rect)
        larger_text = larger.stdout.decode("utf-8", errors="replace").strip()
        transcript += "\nsearch query crop 3x: " + larger_text
        if larger.returncode != 0:
            detail = larger.stderr.decode("utf-8", errors="replace").strip()
            return VisualProof(False, transcript,
                               f"search query 3x OCR failed ({larger.returncode}): {detail}",
                               result.image_name, result.image_sha256, fatal=True,
                               search_rect=search_rect)
        if larger_text.casefold() != "command":
            return VisualProof(False, transcript, "exact command query not visible",
                               result.image_name, result.image_sha256,
                               search_rect=search_rect)
    return VisualProof(True, transcript, image_name=result.image_name,
                       image_sha256=result.image_sha256, search_rect=search_rect)


def _prove_search_result_row(image, result):
    """Read the first result alone, where the whole frame's words were misread."""
    if SEARCH_MENU_SHUTDOWN.search(result.ocr_text) is None:
        return result
    try:
        row = subprocess.run(
            ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "7"],
            input=crop_ppm(image, *_SEARCH_RESULT_TITLE, scale=2),
            capture_output=True, timeout=20, check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return VisualProof(False, result.ocr_text, f"search result OCR unavailable: {error}",
                           result.image_name, result.image_sha256, fatal=True)
    text = row.stdout.decode("utf-8", errors="replace")
    passed = row.returncode == 0 and SEARCH_COMMAND_PROMPT.search(text) is not None
    return VisualProof(passed, result.ocr_text + "\nsearch result crop: " + text,
                       "" if passed else result.error, result.image_name, result.image_sha256)


# The first result's row without its icon.
_SEARCH_RESULT_TITLE = (43, 241, 236, 263)


def prove_command_prompt_search_result(image):
    """Require the visible result and exact typed query in the original frame."""
    result = _prove_image(image, contains_command_prompt_search_result,
                          "Command Prompt search result not visible")
    if not result.passed and not result.fatal:
        result = _prove_search_result_row(image, result)
    return _prove_exact_command_query(image, result) if result.passed else result


# Pinned LiberNT theme: a Start menu row fades from the panel color to these.
_START_ROW_PANEL = (43, 43, 43)
_START_ROW_BORDER = (104, 141, 178)
_START_ROW_FILL = (64, 82, 100)


def _start_row_highlighted(border, fill):
    """Require one moment of the highlight's fade, past its middle, in every sample.

    Each sample is its color before and now. The border covers what is behind it. The fill is
    glass: all of it brightens alike, in green and blue less than an opaque fill would.
    """
    (_, _, start), (_, _, now) = border[0]
    if start >= _START_ROW_BORDER[2]:
        return False
    moment = (now - start) / (_START_ROW_BORDER[2] - start)
    if not 0.5 <= moment <= 1:
        return False

    def covered(before, after):
        return all(abs(value - (old + moment * (end - old))) <= 1
                   for value, old, end in zip(after, before, _START_ROW_BORDER))

    def brightened(before, after):
        red, green, blue = (moment * (end - panel)
                            for end, panel in zip(_START_ROW_FILL, _START_ROW_PANEL))
        change = [new - old for old, new in zip(before, after)]
        return (abs(change[0] - red) <= 1 and red < change[1] <= green + 1
                and change[1] < change[2] <= blue + 1)

    return (all(covered(*sample) for sample in border)
            and all(brightened(*sample) for sample in fill))


def prove_hovered_command_prompt_search_result(before, expected_before_sha256, image):
    """Prove a selected search row when the measured pointer covers its letters.

    The caller has already proven the result in `before`; this repeats that
    check against the exact supplied frame, then proves the current menu and
    selected row from pixels outside the pointer. It never repairs OCR text.
    """
    before, image = Path(before), Path(image)
    surface = prove_same_start_search_surface(before, expected_before_sha256, image)
    if not surface.passed:
        return surface
    prior = prove_command_prompt_search_result(before)
    if (not prior.passed or prior.image_sha256 != expected_before_sha256):
        return VisualProof(False, error="prior exact search result not proven",
                           image_name=image.name, image_sha256=surface.image_sha256,
                           fatal=prior.fatal)
    try:
        width, height, pixels = read_ppm(image)
        _, _, prior_pixels = read_ppm(before)
    except (OSError, ValueError) as error:
        return VisualProof(False, error=f"hovered result frame unavailable: {error}",
                           image_name=image.name, image_sha256=surface.image_sha256, fatal=True)
    if (width, height) != (1024, 768):
        return VisualProof(False, error="hovered result dimensions changed",
                           image_name=image.name, image_sha256=surface.image_sha256, fatal=True)

    def pixel(frame, x, y):
        offset = (y * width + x) * 3
        return frame[offset:offset + 3]

    # The selected row has a blue border and fill, possibly still fading in.
    # The pointer at (100,261) can cross the title, but not these anchors or
    # the Command Prompt icon. An unrelated foreground window fails this gate.
    border = ((7, 240), (243, 240), (7, 263), (243, 263))
    fill = ((10, 250), (15, 250), (200, 250), (242, 250))
    icon = ((25, 247), (28, 250), (30, 250), (33, 253), (36, 257))
    selected = (_start_row_highlighted(*(
        [(tuple(pixel(prior_pixels, x, y)), tuple(pixel(pixels, x, y))) for x, y in points]
        for points in (border, fill)))
                and all(pixel(pixels, x, y) == pixel(prior_pixels, x, y)
                        for x, y in icon))
    if not selected:
        return VisualProof(False, error="selected Command Prompt row not visible",
                           image_name=image.name, image_sha256=surface.image_sha256)
    selected_result = VisualProof(True, "selected Command Prompt row and icon visible",
                                  image_name=image.name, image_sha256=surface.image_sha256)
    return _prove_exact_command_query(image, selected_result)


def prove_pointer_masked_command_prompt_search_result(
        before, expected_before_sha256, image, prior_cursor, current_cursor):
    """Allow another aim sample when a measured arrow masks proven result text.

    This is only a transient aiming receipt. It does not prove the selected
    result or authorize a button press; the caller must reprove those later.
    """
    before, image = Path(before), Path(image)
    surface = prove_same_start_search_surface(before, expected_before_sha256, image)
    if not surface.passed:
        return surface
    prior = prove_command_prompt_search_result(before)
    if not prior.passed or prior.image_sha256 != expected_before_sha256:
        return VisualProof(False, error="prior exact search result not proven",
                           image_name=image.name, image_sha256=surface.image_sha256,
                           fatal=prior.fatal)
    if (prior_cursor is None or current_cursor is None
            or prior_cursor.image_name != before.name
            or prior_cursor.image_sha256 != expected_before_sha256
            or current_cursor.image_name != image.name
            or current_cursor.image_sha256 != surface.image_sha256
            or prior_cursor.position is None or current_cursor.position is None
            or prior_cursor.footprint is None or current_cursor.footprint is None
            or prior_cursor.achromatic_pixels < 30
            or current_cursor.achromatic_pixels < 30):
        return VisualProof(False, error="measured cursor/frame identity absent",
                           image_name=image.name, image_sha256=surface.image_sha256)
    for cursor in (prior_cursor, current_cursor):
        x, y = cursor.position
        width, height = cursor.footprint
        if (not 1 <= width <= 24 or not 1 <= height <= 32
                or not 65 <= x <= 190 or not 205 <= y <= 264):
            return VisualProof(False, error="cursor outside bounded result region",
                               image_name=image.name, image_sha256=surface.image_sha256)
    try:
        width, height, old = read_ppm(before)
        new_width, new_height, new = read_ppm(image)
    except (OSError, ValueError) as error:
        return VisualProof(False, error=f"result row unavailable: {error}",
                           image_name=image.name, image_sha256=surface.image_sha256,
                           fatal=True)
    if (width, height) != (1024, 768) or (new_width, new_height) != (1024, 768):
        return VisualProof(False, error="result row dimensions changed",
                           image_name=image.name, image_sha256=surface.image_sha256,
                           fatal=True)

    def under_arrow(x, y):
        return any((position[0] - 5 <= x < position[0] + footprint[0] + 5
                    and position[1] - 5 <= y < position[1] + footprint[1] + 5)
                   for position, footprint in ((prior_cursor.position, prior_cursor.footprint),
                                               (current_cursor.position,
                                                current_cursor.footprint)))

    # The pinned LiberNT result row is x=[7,244), y=[232,264). A missing row,
    # new foreground window, changed result, or hover highlight modifies pixels
    # outside these two measured cursor footprints and cannot use this receipt.
    obscured = False
    for y in range(232, 264):
        for x in range(7, 244):
            offset = (y * width + x) * 3
            if old[offset:offset + 3] == new[offset:offset + 3]:
                continue
            if not under_arrow(x, y):
                return VisualProof(False, error="result row changed outside measured arrows",
                                   image_name=image.name, image_sha256=surface.image_sha256)
            obscured = True
    if not obscured:
        return VisualProof(False, error="no measured result-text obstruction",
                           image_name=image.name, image_sha256=surface.image_sha256)
    masked = VisualProof(True, "measured pointer masks prior exact result",
                         image_name=image.name, image_sha256=surface.image_sha256)
    return _prove_exact_command_query(image, masked)


def _prove_console_text(image, predicate, name, missing):
    """Require text in the original PPM, or in its console window alone.

    Scattered-text recognition can return the words of a row in any order, or drop one, so the
    console's text is read row by row last.
    """
    exact = _prove_exact_console(image, predicate)
    if exact is not None:
        return exact
    proof = _prove_image(image, predicate, missing)
    windows = () if proof.passed or proof.fatal else _consoles_of(image)
    if not windows:
        return proof
    transcript = proof.ocr_text
    # The window crop can keep a strip of the desktop beside it, whose icon labels spoil the
    # first glyphs of a line. The console's own text area cannot.
    interiors = [(left + 8, top + 28, right - 24, bottom - 8)
                 for left, top, right, bottom in windows]
    readings = [(crop, "11") for crop in [*windows, *interiors]]
    readings += [(crop, "6") for crop in interiors]
    for crop, layout in readings:
        try:
            frame = crop_ppm(image, *crop)
            result = subprocess.run(
                ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", layout],
                input=frame, capture_output=True, timeout=20, check=False,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            return VisualProof(False, transcript, f"{name} crop OCR unavailable: {error}",
                               proof.image_name, proof.image_sha256, fatal=True)
        foreground = (result.stdout.decode("utf-8", errors="replace")
                      if isinstance(result.stdout, bytes) else result.stdout)
        transcript += f"\n{name} crop {crop}:\n" + foreground
        if result.returncode != 0:
            stderr = (result.stderr.decode("utf-8", errors="replace")
                      if isinstance(result.stderr, bytes) else result.stderr)
            return VisualProof(False, transcript,
                               f"{name} crop OCR failed ({result.returncode}): {stderr.strip()}",
                               proof.image_name, proof.image_sha256, fatal=True)
        if predicate(foreground):
            return VisualProof(True, transcript, image_name=proof.image_name,
                               image_sha256=proof.image_sha256)
    return VisualProof(False, transcript, proof.error,
                       proof.image_name, proof.image_sha256)


def prove_ver_result(image):
    """Require the typed command and its response in the final original PPM."""
    return _prove_console_text(image, contains_ver_result, "ver",
                               "typed ver and response not both visible")


def prove_ping(image, address):
    """Require four answered echo requests to `address`."""
    return _prove_console_text(image, lambda text: contains_ping(text, address), "ping",
                               f"answered ping of {address} not visible")


def prove_running_driver(image, name):
    """Require that the service controller finds the driver `name` running."""
    return _prove_console_text(image, lambda text: contains_running_driver(text, name), "driver",
                               f"running driver {name} not visible")


def prove_lookup(image, name):
    """Require a name server's answer about `name`."""
    return _prove_console_text(image, lambda text: contains_lookup(text, name), "lookup",
                               f"address of {name} not visible")


def prove_daytime(image, address):
    """Require the time that telnet received from `address`."""
    return _prove_console_text(image, lambda text: contains_daytime(text, address), "daytime",
                               f"time from {address} not visible")


def prove_listed_file(image, drive, name, size):
    """Require one file in a drive's directory listing, in the window or its own crop."""
    return _prove_console_text(image, lambda text: contains_listed_file(text, drive, name, size),
                               "listing", f"{name} not in the listing of {drive}:")


def prove_file_text(image, name, content):
    """Require the text of a file that `type` printed."""
    return _prove_console_text(image, lambda text: contains_file_text(text, name, content),
                               "file text", f"text of {name} not visible")


def prove_program_text(image, program, line):
    """Require a line that `program` printed."""
    return _prove_console_text(image, lambda text: contains_program_text(text, program, line),
                               "program text", f"line of {program} not visible: {line}")


def prove_wow64_registry(image):
    """Require the visible values of `HKEY_CURRENT_USER\\Environment` from a 32-bit program."""
    return _prove_console_text(image, contains_wow64_registry, "32-bit registry query",
                               "values from the 32-bit reg.exe not visible")


def prove_wow64_shell(image):
    """Require that a 32-bit cmd.exe runs in the console and answers."""
    return _prove_console_text(image, contains_wow64_shell, "32-bit shell",
                               "no answer of a 32-bit cmd.exe visible")


def _gear_colors(pixels):
    """Count the pixels that have a lit shade of the red, the green and the blue gear."""
    red = green = blue = 0
    for r, g, b in zip(pixels[0::3], pixels[1::3], pixels[2::3]):
        if r > 120:
            red += g < 60 and b < 40
        elif g > 110:
            green += r < 60 and g > 2 * b
        elif b > 130:
            blue += r < 110 and g < 110 and abs(r - g) < 12
    return red, green, blue


def prove_gears(image):
    """Require the three gears that glgears draws: about 16100 red, 3900 green and 3200 blue pixels.

    The desktop with its usual windows has up to 350 red and hardly any green. The dialog that
    chooses a color has 1300, 2100 and 1400.
    """
    image = Path(image)
    try:
        digest = hashlib.sha256(image.read_bytes()).hexdigest()
        _, _, pixels = read_ppm(image)
    except (OSError, ValueError) as error:
        return VisualProof(False, error=f"gears framebuffer unavailable: {error}",
                           image_name=image.name, fatal=True)
    counts = _gear_colors(pixels)
    passed = all(count >= least for count, least in zip(counts, (8000, 2000, 1600)))
    return VisualProof(passed, "gear pixels: red {} green {} blue {}".format(*counts),
                       "" if passed else "gears not visible",
                       image_name=image.name, image_sha256=digest)


def prove_closed_programs(image, names):
    """Require that every program showed a window that taskkill could ask to close."""
    return _prove_console_text(image, lambda text: contains_closed_programs(text, names),
                               "closed programs", f"not every window closed of {', '.join(names)}")


def prove_process_list(image, names):
    """Require the running processes `names` in tasklist's table."""
    return _prove_console_text(image, lambda text: contains_process_list(text, names),
                               "process list", f"not every process listed of {', '.join(names)}")


def prove_run_dialog(image):
    """Require that the Run dialog is on the screen."""
    return _prove_image(image, contains_run_dialog, "Run dialog not visible")


def prove_control_panel(image):
    """Require the Control Panel with its categories."""
    return _prove_image(image, contains_control_panel, "Control Panel categories not visible")


def prove_network_connections(image):
    """Require an adapter in the Network Connections folder."""
    image = Path(image)
    try:
        digest = hashlib.sha256(image.read_bytes()).hexdigest()
        passed = shows_label(*read_ppm(image), NETWORK_CONNECTION)
    except (OSError, ValueError) as error:
        return VisualProof(False, error=f"network folder framebuffer unavailable: {error}",
                           image_name=image.name, fatal=True)
    return VisualProof(passed, "Network Connection" if passed else "",
                       "" if passed else "adapter in Network Connections not visible",
                       image_name=image.name, image_sha256=digest)


def prove_new_notepad(image):
    """Require that a new Notepad window is on the screen, by its text or its caption's pixels."""
    proof = _prove_image(image, contains_new_notepad, "Notepad window not visible")
    if not proof.passed and not proof.fatal and shows_label(*read_ppm(image), UNTITLED_NOTEPAD):
        return replace(proof, passed=True, error="")
    return proof


def prove_notepad_text(image, line):
    """Require that a new Notepad window shows the typed `line`."""
    return _prove_image(image, lambda text: contains_notepad_text(text, line),
                        f"typed text not visible in Notepad: {line}")


def prove_readonly_attribute(image, name, *, readonly):
    """Require the captured attrib query and its exact before/after state."""
    state = "present" if readonly else "absent"
    exact = _prove_exact_console(
        image, lambda text: contains_readonly_attribute(text, name, readonly=readonly))
    if exact is not None:
        return exact
    result = _prove_image(image,
                          lambda text: contains_readonly_attribute(text, name, readonly=readonly),
                          f"exact {name} attrib readback with read-only {state} not visible")
    if result.fatal:
        return result
    try:
        region = _filebasic_console_crop(image, ATTRIB_READBACK_CROP)
        if result.passed:
            return result
        frame = crop_ppm(image, *region, scale=2)
        ocr = subprocess.run(
            ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "6"],
            input=frame, capture_output=True, timeout=20, check=False,
        )
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return VisualProof(False, result.ocr_text, f"attrib crop OCR unavailable: {error}",
                           result.image_name, result.image_sha256, fatal=True)
    text = ocr.stdout.decode("utf-8", errors="replace")
    if ocr.returncode != 0:
        detail = ocr.stderr.decode("utf-8", errors="replace").strip()
        return VisualProof(False, result.ocr_text,
                           f"attrib crop OCR failed ({ocr.returncode}): {detail}",
                           result.image_name, result.image_sha256, fatal=True)
    if not contains_readonly_attribute(text, name, readonly=readonly):
        try:
            # A blank margin stabilizes OCR on the lower prompt without
            # pulling desktop wallpaper pixels into the console proof.
            padded = subprocess.run(
                ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "6"],
                input=_pad_ppm_bottom(frame, 10), capture_output=True,
                timeout=20, check=False,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            return VisualProof(False, result.ocr_text,
                               f"attrib padded OCR unavailable: {error}",
                               result.image_name, result.image_sha256, fatal=True)
        if padded.returncode != 0:
            detail = padded.stderr.decode("utf-8", errors="replace").strip()
            return VisualProof(False, result.ocr_text,
                               f"attrib padded OCR failed ({padded.returncode}): {detail}",
                               result.image_name, result.image_sha256, fatal=True)
        text = padded.stdout.decode("utf-8", errors="replace")
    transcript = result.ocr_text + "\nattrib crop: " + text
    if not contains_readonly_attribute(text, name, readonly=readonly):
        return VisualProof(False, transcript, result.error,
                           result.image_name, result.image_sha256)
    return VisualProof(True, transcript, image_name=result.image_name,
                       image_sha256=result.image_sha256)
