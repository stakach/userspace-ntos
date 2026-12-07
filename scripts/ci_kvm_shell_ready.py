"""Visible Explorer shell readiness: the desktop interaction's start condition (#666).

The desktop seal fires before Explorer finishes starting up. In KVM 47830493355 the
desktop icons painted 50-80 s after the seal. The AppLauncher `cmd.exe` console
painted its title and its `APPLAUNCH_DONE` result later still. Input sent in that
window reaches a shell that is still busy. So a scripted interaction starts only
after two stable frames show the icon labels painted and the AppLauncher console
either absent or finished.
"""

import hashlib
from pathlib import Path
import re
import subprocess

try:
    from .ci_kvm_ppm import crop_ppm, read_ppm
    from .ci_kvm_visual_proof import VisualProof
except ImportError:
    from ci_kvm_ppm import crop_ppm, read_ppm
    from ci_kvm_visual_proof import VisualProof

SHELL_READY_SECONDS = 300  # bound from the seal; slower startup is a guest-latency failure
SHELL_READY_POLL_SECONDS = 5
# The bottom of Explorer's desktop icon column, and the AppLauncher console's fixed
# title and output rows at 1024x768.
SHELL_ICON_CROP = (0, 530, 90, 680)
SHELL_CONSOLE_TITLE_CROP = (48, 48, 632, 72)
SHELL_CONSOLE_BODY_CROP = (50, 70, 610, 130)
SHELL_ICON_LABELS = re.compile(r"(?s)Device\s*Manager.*DWM")
SHELL_CONSOLE_TITLE = re.compile(r"(?i)system32\\cmd\.exe")
SHELL_CONSOLE_OUTPUT = re.compile(r"APPLAUNCH")
SHELL_CONSOLE_DONE = re.compile(r"APPLAUNCH[ _]?DONE")
# Only the desktop above the taskbar must be still; its clock may tick. One
# cursor-sized change is tolerated.
SHELL_STABLE_ROWS = 720
SHELL_STABLE_MAX_CHANGE = (32, 40)


def _ocr(image, crop, psm):
    result = subprocess.run(
        ["tesseract", "stdin", "stdout", "-l", "eng", "--psm", str(psm)],
        input=crop_ppm(image, *crop), capture_output=True, timeout=20, check=False)
    if result.returncode != 0:
        raise OSError(f"OCR failed ({result.returncode}): "
                      + result.stderr.decode("utf-8", errors="replace").strip())
    return result.stdout.decode("utf-8", errors="replace")


def prove_shell_ready(image):
    """Require painted icon labels and no unfinished AppLauncher console in one frame."""
    image = Path(image)
    try:
        sha256 = hashlib.sha256(image.read_bytes()).hexdigest()
    except OSError as error:
        return VisualProof(False, error=f"cannot read screenshot: {error}",
                           image_name=image.name, fatal=True)
    try:
        icons = _ocr(image, SHELL_ICON_CROP, 6)
        title = _ocr(image, SHELL_CONSOLE_TITLE_CROP, 7)
        body = _ocr(image, SHELL_CONSOLE_BODY_CROP, 6)
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return VisualProof(False, error=f"shell OCR unavailable: {error}",
                           image_name=image.name, image_sha256=sha256, fatal=True)
    transcript = f"icons: {icons}\nconsole title: {title}\nconsole body: {body}"
    error = ""
    if SHELL_ICON_LABELS.search(icons) is None:
        error = "desktop icons not painted"
    elif ((SHELL_CONSOLE_TITLE.search(title) or SHELL_CONSOLE_OUTPUT.search(body))
          and SHELL_CONSOLE_DONE.search(body) is None):
        error = "AppLauncher console not finished"
    return VisualProof(not error, transcript, error, image.name, sha256)


def shell_frames_stable(before, after):
    """Two frames match above the taskbar, apart from at most one cursor-sized box."""
    width, height, previous = read_ppm(before)
    after_width, after_height, current = read_ppm(after)
    if (after_width, after_height) != (width, height):
        return False
    rows = min(height, SHELL_STABLE_ROWS)
    left = top = None
    right = bottom = -1
    for row in range(rows):
        start, end = row * width * 3, (row + 1) * width * 3
        if previous[start:end] == current[start:end]:
            continue
        columns = [column for column in range(width)
                   if previous[start + column * 3:start + column * 3 + 3]
                   != current[start + column * 3:start + column * 3 + 3]]
        top = row if top is None else top
        bottom = row
        left = columns[0] if left is None else min(left, columns[0])
        right = max(right, columns[-1])
    if top is None:
        return True
    return (right - left + 1 <= SHELL_STABLE_MAX_CHANGE[0]
            and bottom - top + 1 <= SHELL_STABLE_MAX_CHANGE[1])
