"""Read a captured guest framebuffer for the command result required by the desktop gate."""

from dataclasses import dataclass
import csv
from difflib import SequenceMatcher
import hashlib
import io
from pathlib import Path
import re
import subprocess

try:
    from .ci_kvm_ppm import crop_ppm, read_ppm
    from .ci_kvm_cursor import HOVER_ARROW_FOOTPRINT, locate_cursor
except ImportError:
    from ci_kvm_ppm import crop_ppm, read_ppm
    from ci_kvm_cursor import HOVER_ARROW_FOOTPRINT, locate_cursor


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
READY_TITLE = re.compile(r"(?im)^[^\w\r\n]{0,3}Command Prompt[ \t]*$")
READY_BANNER = re.compile(r"(?im)\bLiberNT[ \t]*\[Version[ \t]+\d")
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
# Original pixels covering earlier foreground console positions. Sparse OCR of
# the full frame can mix desktop text with the new window. Each crop must
# independently show the title, banner and empty prompt.
READY_CONSOLE_CROPS = ((130, 130, 760, 610), (65, 65, 655, 525))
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
# A name that the public name servers keep for such uses.
# The programs that the `programs` profile starts, one after the other, from two command lines.
PROGRAM_GROUPS = (
    ("notepad", "calc", "regedit", "taskmgr", "winmine", "charmap"),
    ("mspaint", "wordpad", "winver", "sol", "devmgmt", "msinfo32"),
)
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


def contains_new_notepad(text):
    """Require the title of a Notepad window without a file.

    Text recognition can lose or misread a letter or two of it.
    """
    return any(SequenceMatcher(None, word.lower(), "untitled").ratio() > 0.85
               for word in re.findall(r"(?i)(\w+)\s*\W\s*notepad\b", text))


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
    if (any(not 75 <= min(rgb) <= max(rgb) <= 110 for rgb in border)
            or any(max(rgb) > 50 for rgb in interior)):
        return False
    for column in SEARCH_CARET_COLUMNS:
        x = column - left
        if not 1 <= x < width - 1:
            continue
        bright = sum(min(pixel(x, row)) >= 170 for row in rows)
        left_dark = sum(max(pixel(x - 1, row)) <= 60 for row in rows)
        right_dark = sum(max(pixel(x + 1, row)) <= 60 for row in rows)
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


def _title_anchored_console_crops(image):
    """Locate a moved console from its painted title, then OCR its own pixels."""
    width, height, _ = read_ppm(image)
    if width < 670 or height < 440:
        return ()
    try:
        result = subprocess.run(
            ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", "11", "tsv"],
            input=Path(image).read_bytes(), capture_output=True, timeout=20, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ()
    if result.returncode != 0:
        return ()
    rows = csv.DictReader(io.StringIO(result.stdout.decode("utf-8", errors="replace")),
                          delimiter="\t")
    lines = {}
    for row in rows:
        if row["level"] == "5":
            key = tuple(row[field] for field in ("page_num", "block_num", "par_num", "line_num"))
            lines.setdefault(key, []).append(row)
    crops = []
    for words in lines.values():
        for first, second in zip(words, words[1:]):
            if (re.fullmatch(r"\W*Command\W*", first["text"], re.IGNORECASE)
                    and re.fullmatch(r"\W*Prompt\W*", second["text"], re.IGNORECASE)):
                title_left = int(first["left"])
                title_right = int(second["left"]) + int(second["width"])
                title_top = min(int(first["top"]), int(second["top"]))
                # The pinned console is 670x440; its caption is centered. Move
                # the crop with the real caption instead of assuming a screen row.
                left = max(0, min((title_left + title_right) // 2 - 335, width - 670))
                top = max(0, min(title_top - 14, height - 440))
                crop = (left, top, left + 670, top + 440)
                if crop not in crops:
                    crops.append(crop)
    return tuple(crops)


def _filebasic_console_crop(image, region):
    """Move a FileBasic region with the one visible Command Prompt window.

    The bottom of the historical attrib region extends five pixels past the
    inferred 440-pixel console. Clip only that edge, never include desktop or
    another window's pixels. Missing or ambiguous titles cannot authorize input.
    """
    consoles = _title_anchored_console_crops(image)
    if len(consoles) != 1:
        raise ValueError(f"expected one foreground Command Prompt title, found {len(consoles)}")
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


def prove_ready_prompt(image):
    """Require a visible ready Command Prompt before any test command is typed."""
    proof = _prove_image(image, contains_ready_prompt,
                         "ready Command Prompt not visible")
    if proof.passed or proof.fatal or READY_TITLE.search(proof.ocr_text) is None:
        return proof
    transcript = proof.ocr_text
    def candidate_crops():
        yield from READY_CONSOLE_CROPS
        yield from _title_anchored_console_crops(image)

    for crop in candidate_crops():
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
        banner = READY_BANNER.search(foreground, title.end()) if title else None
        if banner and READY_PROMPT.search(foreground, banner.end()):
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
    proof = _prove_image(image, contains_ver_input,
                         "exact ver input line not visible")
    if proof.fatal or READY_TITLE.search(proof.ocr_text) is None:
        return proof
    transcript = proof.ocr_text
    crops = tuple(dict.fromkeys((*READY_CONSOLE_CROPS,
                                 *_title_anchored_console_crops(image))))
    for console in crops:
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
    return _prove_image(image, contains_attrib_help_completion,
                        "attrib help tail and returned prompt not visible")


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

    def edit_fill(color):
        return (max(color) - min(color) <= 8
                and 15 <= min(color) <= max(color) <= 55)

    # At the edit's click row the recorded text cursor changes the center pixel to black,
    # while the neighboring edit fill remains RGB 30. An opaque window over
    # the intended click covers the neighboring pixels as well.
    return (edit_fill(rgb(95, click_y)) and edit_fill(rgb(105, click_y))
            and (edit_fill(rgb(100, click_y))
                 or max(rgb(100, click_y)) <= 8))


_START_LEFT_PANEL_SAMPLES = ((5, 300), (100, 300), (245, 300),
                             (5, 650), (100, 650), (5, 718))
_START_RIGHT_PANEL_SAMPLES = ((250, 300), (300, 300), (425, 300),
                              (250, 650), (300, 650), (425, 650), (300, 718))


def _start_menu_panel_visible(width, height, pixels):
    """Require the pinned Start panel on both sides of the search control."""
    if (width, height) != (1024, 768):
        return False

    def pixel(x, y):
        offset = (y * width + x) * 3
        return pixels[offset:offset + 3]

    def gray(x, y, low, high):
        rgb = pixel(x, y)
        return max(rgb) - min(rgb) <= 8 and low <= min(rgb) <= max(rgb) <= high

    def panel_blue(x, y):
        red, green, blue = pixel(x, y)
        return (35 <= red <= 65 and 10 <= green - red <= 25
                and 10 <= blue - green <= 25)

    return (all(gray(x, y, 30, 60) for x, y in _START_LEFT_PANEL_SAMPLES)
            and all(panel_blue(x, y) for x, y in _START_RIGHT_PANEL_SAMPLES))


def _focus_neutral_panel_mask(before, after, width, height):
    """Recognize the one panel sample masked by the neutral pointer/hover.

    This is only used after a SHA-authenticated Start frame proved the full
    panel. All other panel samples must remain byte-for-byte unchanged; the
    edit and click point are checked separately before any input.
    """
    if (width, height) != (1024, 768):
        return False

    def rgb(pixels, x, y):
        offset = (y * width + x) * 3
        return tuple(pixels[offset:offset + 3])

    samples = _START_LEFT_PANEL_SAMPLES + _START_RIGHT_PANEL_SAMPLES
    changed = [(x, y) for x, y in samples
               if rgb(before, x, y) != rgb(after, x, y)]
    if changed == [(250, 650)]:
        shadow = rgb(after, 250, 650)
        if max(shadow) > 18 or max(shadow) - min(shadow) > 3:
            return False
        def bright_pointer_pixels(pixels):
            return sum(min(color := rgb(pixels, x, y)) >= 170
                       and max(color) - min(color) <= 12
                       for y in range(625, 660) for x in range(235, 265))
        return (bright_pointer_pixels(before) <= 5
                and bright_pointer_pixels(after) >= 30)
    if changed == [(100, 650)]:
        fill = [rgb(after, x, 650) for x in (20, 95, 100, 150, 200)]
        border = [rgb(after, x, y) for x in (20, 100, 200)
                  for y in (640, 669)]
        return (len(set(fill)) == 1 and 55 <= fill[0][0] <= 75
                and 75 <= fill[0][1] <= 95 and 95 <= fill[0][2] <= 115
                and len(set(border)) == 1 and 95 <= border[0][0] <= 115
                and 130 <= border[0][1] <= 150
                and 165 <= border[0][2] <= 185
                and all(rgb(before, x, y) == rgb(after, x, y)
                        for x in (20, 100, 200) for y in (636, 671)))
    return False


_SEARCH_EDIT_BORDER_X = (12, 50, 100, 160, 200, 238)
_SEARCH_EDIT_INTERIOR_BORDER_X = (50, 100, 160, 200)


def _search_edit_upper_visible(gray, top):
    """The border and fill above the click row must belong to one visible edit."""
    border = ([(x, top) for x in _SEARCH_EDIT_BORDER_X]
              + [(x, top + dy) for x in (12, 238) for dy in (2, 12, 22)])
    interior = ((13, top + 2), (13, top + 12), (13, top + 22),
                (237, top + 2), (237, top + 12), (237, top + 22))
    outside = ((11, top), (11, top + 12),
               (239, top), (239, top + 12), (100, top - 1))
    return (all(gray(x, y, 75, 115) for x, y in border)
            and all(gray(x, y, 15, 55) for x, y in interior)
            and all(gray(x, y, 30, 65) for x, y in outside))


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
        if not (_search_edit_upper_visible(gray, top)
                and _search_click_point_visible(width, height, pixels, rect)):
            continue
        complete = (all(gray(x, bottom, 75, 115)
                        for x in _SEARCH_EDIT_BORDER_X)
                    and all(gray(x, top + 27, 75, 115) for x in (12, 238))
                    and all(gray(x, top + 27, 15, 55) for x in (13, 237))
                    and gray(100, bottom + 1, 30, 65))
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

    def gray(x, y, low, high):
        rgb = pixel(x, y)
        return max(rgb) - min(rgb) <= 8 and low <= min(rgb) <= max(rgb) <= high

    def foreign_patch(y):
        left, right = pixel(95, y), pixel(105, y)
        return (max(left) - min(left) > 15
                and max(right) - min(right) > 15
                and all(abs(a - b) <= 8 for a, b in zip(left, right)))

    for top in range(675, 701):
        rect = (12, top, 239, top + 30)
        if (_search_edit_upper_visible(gray, top)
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

    def gray(x, y, low, high):
        rgb = pixel(x, y)
        return max(rgb) - min(rgb) <= 8 and low <= min(rgb) <= max(rgb) <= high

    def bright_ink(left, top, right, bottom):
        return sum(gray(x, y, 110, 230)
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
    rows. Its own client area there also shows that the menu is gone.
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
    # Interior desktop points avoid icon rows and cover both halves of every
    # observed menu position, including the clipped upper-menu failure.
    left, right = (150, 200), (300, 380)
    surface = _foreground_console_samples(width, pixels)
    console = surface is not None and _black_console_client(pixels, surface[1])

    def desktop_visible(y, columns):
        return all(_desktop_wallpaper_pixel(pixels[(y * width + x) * 3:(y * width + x) * 3 + 3])
                   for x in columns)

    def console_visible(y):
        # One of the two points in each panel may lie on a printed character.
        return console and all(any(_black_console_client(pixels, ((y * width + x) * 3,))
                                   for x in columns) for columns in (left, right))

    passed = (all(desktop_visible(y, left + right) for y in (500, 600, 650, 706))
              and all(desktop_visible(y, left + right) or console_visible(y)
                      for y in (300, 400)))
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

    surface = _foreground_console_samples(width, source_pixels)
    if surface is None:
        return VisualProof(False, error="proved console title geometry unavailable",
                           image_name=image.name, image_sha256=current_sha, fatal=True)

    title, client = surface
    passed = (_black_console_client(source_pixels, client)
              and all(_desktop_wallpaper_pixel(current_pixels[offset:offset + 3])
                      for offset in (*title, *client)))
    return VisualProof(passed, error="" if passed else "console window still covers desktop",
                       image_name=image.name, image_sha256=current_sha)


def _foreground_console_samples(width, pixels):
    """Return the desktop coordinates covered by the measured title and client."""
    def offset(x, y):
        return (y * width + x) * 3

    def title_pixel(x, y):
        rgb = pixels[offset(x, y):offset(x, y) + 3]
        return 20 <= min(rgb) <= max(rgb) <= 60 and max(rgb) - min(rgb) <= 8

    # The window manager chooses where the console opens, the top edge of the
    # screen included. Find its title before sampling the client relative to it.
    columns = (500, 600)
    title_rows = [y for y in range(200) if all(title_pixel(x, y) for x in columns)]
    if not title_rows:
        return None
    title_y = title_rows[len(title_rows) // 2]
    client = tuple(offset(x, title_y + dy) for dy in (50, 150, 250) for x in columns)
    return tuple(offset(x, title_y) for x in columns), client


def _black_console_client(pixels, offsets):
    return all(max(pixels[pos:pos + 3]) <= 16 for pos in offsets)


def prove_foreground_console_present(image):
    """Check console geometry in the same frame as the caller's title OCR."""
    image = Path(image)
    try:
        digest = hashlib.sha256(image.read_bytes()).hexdigest()
        width, height, pixels = read_ppm(image)
    except (OSError, ValueError) as error:
        return VisualProof(False, error=f"console framebuffer unavailable: {error}",
                           image_name=image.name, fatal=True)
    samples = _foreground_console_samples(width, pixels) if (width, height) == (1024, 768) else None
    passed = samples is not None and _black_console_client(pixels, samples[1])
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


def _search_surface_anchors(search_rect):
    """Stable panel and border pixels outside text, caret and pointer."""
    top = search_rect[1]
    return ((2, 650), (263, 690), (410, 690),
            (50, top), (200, top), (12, top + 12),
            (238, top + 12), (240, top + 12))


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

    def gray(x, y, low, high):
        offset = (y * width + x) * 3
        rgb = pixels[offset:offset + 3]
        return max(rgb) - min(rgb) <= 8 and low <= min(rgb) <= max(rgb) <= high

    top = search_rect[1]
    bottom = top + 29
    side_border = ((12, top + 2), (12, top + 12), (12, top + 22),
                   (238, top + 2), (238, top + 12), (238, top + 22),
                   (12, top + 27), (238, top + 27))
    interior = ((13, top + 2), (13, top + 12), (13, top + 22),
                (237, top + 2), (237, top + 12), (237, top + 22),
                (13, top + 27), (237, top + 27))
    outside = ((11, top), (11, top + 12), (239, top),
               (239, top + 12), (100, top - 1))
    if (not all(gray(x, y, 75, 115) for x, y in side_border)
            or not all(gray(x, y, 15, 55) for x, y in interior)
            or not all(gray(x, y, 30, 65) for x, y in outside)):
        return None
    missing = [(x, y) for y in (top, bottom) for x in _SEARCH_EDIT_BORDER_X
               if not gray(x, y, 75, 115)]
    if (len(missing) != 1 or missing[0][0] not in _SEARCH_EDIT_INTERIOR_BORDER_X
            or (missing[0] != (100, bottom) and not gray(100, bottom + 1, 30, 65))):
        return None
    return missing[0]


# Pinned Start panel area compared between frames.
_PANEL_TOP, _PANEL_WIDTH = 300, 430
_CARET_HEIGHT = 16


def _blinked_caret(width, old, new, rect):
    """The pixels of an insertion caret that blinked in the edit, if one did.

    Win32k draws a caret by inverting it: one unbroken column of the edit's
    font height in which every channel became its complement.
    """
    left, top, right, bottom = _search_query_crop(rect)
    inverted = [(x, y) for x in range(left, right) for y in range(top, bottom)
                if all(old[(y * width + x) * 3 + channel]
                       + new[(y * width + x) * 3 + channel] == 255
                       for channel in range(3))]
    if len(inverted) != _CARET_HEIGHT:
        return ()
    x, first = inverted[0]
    column = tuple((x, y) for y in range(first, first + _CARET_HEIGHT))
    return column if tuple(inverted) == column else ()


def _panel_change(width, old, new, rect):
    """The old frame with only the Start panel's changes above the taskbar.

    The pointer leaving the Start button repaints the taskbar, which is not
    part of the panel. Two repaints inside the text crop are left out too: a
    caret blink, and placeholder glyphs that finished painting, which are gray
    ink added over the plain edit fill. Colored, removed or replaced pixels
    stay visible to the caller.
    """
    panel = bytearray(old)
    for y in range(_PANEL_TOP, rect[3]):
        start, end = y * width * 3, (y * width + _PANEL_WIDTH) * 3
        panel[start:end] = new[start:end]
    left, top, right, bottom = _search_query_crop(rect)
    for y in range(top, bottom):
        for x in range(left, right):
            offset = (y * width + x) * 3
            fill, ink = old[offset:offset + 3], new[offset:offset + 3]
            if (fill != ink and max(fill) - min(fill) <= 8 and max(fill) <= 55
                    and max(ink) - min(ink) <= 8 and min(ink) >= min(fill)):
                panel[offset:offset + 3] = fill
    for x, y in _blinked_caret(width, old, new, rect):
        offset = (y * width + x) * 3
        panel[offset:offset + 3] = old[offset:offset + 3]
    return bytes(panel)


def _focus_neutral_left_edge_anchor_mask(width, height, old, new, rect):
    """Prove the lagging neutral arrow over the pinned left edge anchor.

    Both complete menu/edit locators already agree. Accept only the one
    changed surface anchor under an arrow measured in one of the two frames:
    it came to rest there, or it left. Every other sampled anchor and the rest
    of the visible panel must be unchanged, apart from a caret blink or
    placeholder text that finished painting.
    """
    anchor = (2, 650)

    def pixel(frame, x, y):
        offset = (y * width + x) * 3
        return frame[offset:offset + 3]

    changed = [point for point in _search_surface_anchors(rect)
               if pixel(old, *point) != pixel(new, *point)]
    if (changed != [anchor] or not _start_menu_panel_visible(width, height, old)
            or not _start_menu_panel_visible(width, height, new)):
        return None
    new = _panel_change(width, old, new, rect)
    if (_arrow_alone_covers(width, height, old, new, anchor, rect)
            or _arrow_alone_covers(width, height, new, old, anchor, rect)):
        return anchor
    return None


def _arrow_alone_covers(width, height, clear, covered, anchor, rect):
    """Whether an arrow over `anchor` is the panel's only change from `clear`."""
    position, footprint, achromatic_pixels = locate_cursor(
        width, height, clear, covered, anchor)
    if (footprint != HOVER_ARROW_FOOTPRINT or position is None
            or achromatic_pixels < 30):
        return False
    x, y = position
    arrow_width, arrow_height = footprint
    if not (x <= anchor[0] < x + arrow_width
            and y <= anchor[1] < y + arrow_height):
        return False
    # The measured arrow's shadow is a few pixels wider than its white/black
    # body. All remaining panel pixels, including the edit, must be
    # unchanged. Neither changed menu content nor a covered click is eligible.
    left, top = max(0, x - 5), max(_PANEL_TOP, y - 5)
    right, bottom = x + arrow_width + 5, y + arrow_height + 5
    if bottom >= rect[1]:
        return False
    for row in range(_PANEL_TOP, rect[3]):
        for lo, hi in (((0, left), (right, _PANEL_WIDTH)) if top <= row < bottom
                       else ((0, _PANEL_WIDTH),)):
            lo_offset = (row * width + lo) * 3
            hi_offset = (row * width + hi) * 3
            if clear[lo_offset:hi_offset] != covered[lo_offset:hi_offset]:
                return False
    return True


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
    masked = None
    if (before_rect is not None and search_rect is None
            and _focus_neutral_panel_mask(before_pixels, pixels, width, height)):
        candidate = locate_start_search_edit(width, height, pixels,
                                             require_panel=False)
        if (candidate == before_rect and
                _contains_start_search_edit_surface(width, height, pixels,
                                                    candidate)):
            search_rect = candidate
    if before_rect is not None and search_rect is None:
        masked = _single_masked_search_border_pixel(width, height, pixels, before_rect)
        if masked is not None:
            search_rect = before_rect
    if before_rect is not None and search_rect == before_rect and masked is None:
        masked = _focus_neutral_left_edge_anchor_mask(
            width, height, before_pixels, pixels, before_rect)
    same = before_rect is not None and search_rect == before_rect and all(
        before_pixels[(y * width + x) * 3:(y * width + x) * 3 + 3]
        == pixels[(y * width + x) * 3:(y * width + x) * 3 + 3]
        for x, y in _search_surface_anchors(before_rect) if (x, y) != masked
    )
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


def prove_command_prompt_search_result(image):
    """Require the visible result and exact typed query in the original frame."""
    result = _prove_image(image, contains_command_prompt_search_result,
                          "Command Prompt search result not visible")
    return _prove_exact_command_query(image, result) if result.passed else result


# Pinned LiberNT theme: a Start menu row fades from the panel color to these.
_START_ROW_PANEL = (43, 43, 43)
_START_ROW_BORDER = (104, 141, 178)
_START_ROW_FILL = (64, 82, 100)


def _start_row_highlighted(border, fill):
    """Require one moment of the highlight's fade, past its middle, in every sample."""
    if len(set(border)) != 1 or len(set(fill)) != 1:
        return False

    def matches(color, final, moment):
        return all(abs(value - (start + moment * (end - start))) <= 1
                   for value, start, end in zip(color, _START_ROW_PANEL, final))

    blue, end = _START_ROW_PANEL[2], _START_ROW_BORDER[2]
    moment = (border[0][2] - blue) / (end - blue)
    return (0.5 <= moment <= 1 and matches(border[0], _START_ROW_BORDER, moment)
            and matches(fill[0], _START_ROW_FILL, moment))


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
    selected = (_start_row_highlighted([tuple(pixel(pixels, x, y)) for x, y in border],
                                       [tuple(pixel(pixels, x, y)) for x, y in fill])
                and all(pixel(pixels, x, y) == pixel(prior_pixels, x, y)
                        for x, y in icon))
    if not selected:
        return VisualProof(False, error="selected Command Prompt row not visible",
                           image_name=image.name, image_sha256=surface.image_sha256)
    selected_result = VisualProof(True, "selected Command Prompt row and icon visible",
                                  image_name=image.name, image_sha256=surface.image_sha256)
    return _prove_exact_command_query(image, selected_result)


def _prove_result_panel_pointer_mask(before, expected_before_sha256, image, cursor):
    """Keep aiming when a measured arrow alone masks one panel sample.

    This is not a click receipt. The prior result row must be byte-identical,
    the search edit must remain complete, and the current query is re-read.
    """
    before, image = Path(before), Path(image)
    try:
        old_bytes, new_bytes = before.read_bytes(), image.read_bytes()
        old_width, old_height, old = read_ppm(before)
        width, height, new = read_ppm(image)
    except (OSError, ValueError) as error:
        return VisualProof(False, error=f"result panel pointer frame unavailable: {error}",
                           image_name=image.name, fatal=True)
    digest = hashlib.sha256(new_bytes).hexdigest()
    if (hashlib.sha256(old_bytes).hexdigest() != expected_before_sha256
            or (old_width, old_height) != (1024, 768)
            or (width, height) != (1024, 768)
            or cursor is None or cursor.image_name != image.name
            or cursor.image_sha256 != digest or cursor.position is None
            or cursor.footprint != (11, 20) or cursor.achromatic_pixels < 30):
        return VisualProof(False, error="result panel pointer identity absent",
                           image_name=image.name, image_sha256=digest)
    x, y = cursor.position
    if not (x <= 100 < x + cursor.footprint[0]
            and y <= 300 < y + cursor.footprint[1]):
        return VisualProof(False, error="panel sample outside measured arrow",
                           image_name=image.name, image_sha256=digest)
    prior_rect = locate_start_search_edit(old_width, old_height, old)
    current_rect = locate_start_search_edit(width, height, new, require_panel=False)
    if prior_rect is None or current_rect != prior_rect:
        return VisualProof(False, error="search edit changed under result pointer",
                           image_name=image.name, image_sha256=digest)

    def rgb(pixels, point):
        offset = (point[1] * width + point[0]) * 3
        return pixels[offset:offset + 3]

    panel = _START_LEFT_PANEL_SAMPLES + _START_RIGHT_PANEL_SAMPLES
    changed = [point for point in panel if rgb(old, point) != rgb(new, point)]
    if (changed != [(100, 300)]
            or any(rgb(old, point) != rgb(new, point)
                   for point in _search_surface_anchors(prior_rect))
            or any(old[(row * width + col) * 3:(row * width + col) * 3 + 3]
                   != new[(row * width + col) * 3:(row * width + col) * 3 + 3]
                   for row in range(232, 264) for col in range(7, 244))):
        return VisualProof(False, error="result or panel changed beyond measured arrow",
                           image_name=image.name, image_sha256=digest)
    prior = prove_command_prompt_search_result(before)
    if not prior.passed or prior.image_sha256 != expected_before_sha256:
        return VisualProof(False, error="prior exact result absent",
                           image_name=image.name, image_sha256=digest, fatal=prior.fatal)
    result = VisualProof(True, "measured arrow masks only one Start panel sample",
                         image_name=image.name, image_sha256=digest)
    return _prove_exact_command_query(image, result,
                                      verified_search_rect=current_rect)


def prove_pointer_masked_command_prompt_search_result(
        before, expected_before_sha256, image, prior_cursor, current_cursor):
    """Allow another aim sample when a measured arrow masks proven result text.

    This is only a transient aiming receipt. It does not prove the selected
    result or authorize a button press; the caller must reprove those later.
    """
    before, image = Path(before), Path(image)
    surface = prove_same_start_search_surface(before, expected_before_sha256, image)
    if not surface.passed:
        if surface.fatal:
            return surface
        return _prove_result_panel_pointer_mask(before, expected_before_sha256,
                                                image, current_cursor)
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
    proof = _prove_image(image, predicate, missing)
    if proof.passed or proof.fatal or READY_TITLE.search(proof.ocr_text) is None:
        return proof
    transcript = proof.ocr_text
    windows = _title_anchored_console_crops(image)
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


def prove_new_notepad(image):
    """Require that a new Notepad window is on the screen."""
    return _prove_image(image, contains_new_notepad, "Notepad window not visible")


def prove_notepad_text(image, line):
    """Require that a new Notepad window shows the typed `line`."""
    return _prove_image(image, lambda text: contains_notepad_text(text, line),
                        f"typed text not visible in Notepad: {line}")


def prove_readonly_attribute(image, name, *, readonly):
    """Require the captured attrib query and its exact before/after state."""
    state = "present" if readonly else "absent"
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
