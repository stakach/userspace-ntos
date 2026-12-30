"""Scripted guest input for the KVM runner: parse a step list and drive it through QMP.

The q35 machine exposes only the i8042 PS/2 keyboard and mouse, which the guest drives
through i8042prt + kbdclass/mouclass. A PS/2 mouse is relative-only, so a pointer target
is reached by first pinning the cursor against the bottom-left corner of the screen and
then moving by small relative deltas from that known position. Guest pointer acceleration
can change the resulting position, so verified clicks use measured feedback.

Interaction is evidence, never a verdict: failures are recorded, not raised.
"""

from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import re
import time

try:
    from .ci_kvm_cursor import (CORRIDOR_ARROW_ACHROMATIC_PIXELS,
                                CORRIDOR_ARROW_FOOTPRINT, HOVER_ARROW_FOOTPRINT,
                                SEARCH_RADIUS, busy_cursor_near_target,
                                cursor_is_at_target, prove_moved_hover_arrow,
                                prove_stable_hover_arrow)
    from .ci_kvm_guest_end import GUEST_ENDS
except ImportError:
    from ci_kvm_cursor import (CORRIDOR_ARROW_ACHROMATIC_PIXELS,
                               CORRIDOR_ARROW_FOOTPRINT, HOVER_ARROW_FOOTPRINT,
                               SEARCH_RADIUS, busy_cursor_near_target,
                               cursor_is_at_target, prove_moved_hover_arrow,
                               prove_stable_hover_arrow)
    from ci_kvm_guest_end import GUEST_ENDS


DEFAULT_SCRIPT = Path(__file__).with_name("kvm_interaction_steps.json")
STEP_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")
QCODE = re.compile(r"[a-z0-9_]{1,20}")
POINTER_STEP = 4  # pixels per relative packet while aiming
PIN_STEP = 64  # pixels per relative packet while pinning; overshoot clamps at the edge
MOVE_PAUSE = 0.04  # slow enough that the guest never merges packets into accelerated moves
BUTTON_PAUSE = 0.06  # four of these stay well inside the 500 ms double-click time
POINTER_SETTLE = 0.3  # let the guest drain queued motion before a button changes state
CLICK_HOLD = 0.15  # a lone click holds long enough for the guest to read the press
KEY_PAUSE = 0.05
POINTER_ACTIONS = ("move", "click", "double_click")
# Replaces the disc in the guest's drive by another image beside the scripts' other files.
DISC_ACTION = "disc"
DISC_IMAGE = re.compile(r"[a-z0-9][a-z0-9-]*\.iso")
VERIFIED_POINTER_ACTION = "verified_click"
VERIFIED_TEXT_POINTER_ACTION = "verified_text_click"
CONDITIONAL_POINTER_ACTION = "verified_click_if_needed"
# A moving guest may emit many framebuffer frames before one physical correction
# has settled. Keep motion and observation budgets independent.
MAX_CURSOR_CORRECTIONS = 7
MAX_CURSOR_SETTLE_SECONDS = 30
MAX_CURSOR_SAMPLES = 48
MAX_CURSOR_CORRECTION = 12  # total requested movement on either axis before remeasuring
# A changing desktop can invalidate the neutral frame while a pointing arrow
# remains off target. Re-pin once, whatever repaints did before, and require fresh measurements before a press.
MAX_CURSOR_REBASELINES = 1
# At Start and at the first desktop click, each further repaint that settles to a new scene may re-pin again.
MAX_START_REPAINT_REBASELINES = 4
CURSOR_REBASELINE_MISSES = 3
# Explorer may show its animated busy ring at the desktop or Start target before
# the first arrow, or after a measured arrow. Extend only passive observation;
# no movement or button is allowed until two fresh arrow receipts recover.
BUSY_CURSOR_SETTLE_SECONDS = 180
BUSY_CURSOR_MAX_SAMPLES = 256
# A pinned corner and two stable arrow receipts can measure a consistently low
# guest gain. Only that mode sends larger staged movement, still remeasuring
# after every stage and bounding the predicted guest movement to 128 pixels.
LOW_GAIN_MIN = 0.1
LOW_GAIN_MAX = 0.5
LOW_GAIN_FIRST_CORRECTION = 256
LOW_GAIN_CORRECTION = 512
LOW_GAIN_PREDICTED_STEP = 128
LOW_GAIN_MAX_CORRECTIONS = 10
LOW_GAIN_SETTLE_SECONDS = 65
# Frame differencing can move a measured hotspot by one pixel while the cursor
# is stationary (KVM run 46141984183). Never treat that as calibration or reversal.
CURSOR_JITTER_PIXELS = 1
CURSOR_SHAPE_SETTLE = 0.8  # observe still frames while queued motion or busy artwork settles
MIN_CURSOR_ACHROMATIC_PIXELS = 8  # enough outline/fill pixels to reject blue busy animation
MAX_SEARCH_RESULT_REARMS = 1  # a scene change may invalidate the result once per boot
SEARCH_RESULT_REARM_PAUSE = 0.3
FOREGROUND_TRANSIENT_POLL_SECONDS = 2.0
FOREGROUND_TRANSIENT_SECONDS = 180.0
START_CONSOLE_TITLE = re.compile(
    # OCR can read the drive root as CAWindows or CA\Windows.
    r"(?im)^[^\w\r\n]{0,3}[a-z](?::?\\|A\\?)Windows\\system32\\cmd\.exe[ \t]*$"
)
# The Start search caret blinks. Sample the neutral, pre-click framebuffer for
# a short finite interval before attempting a cursor measurement over its edit.
SEARCH_FOCUS_PRECHECK_SAMPLES = 5
SEARCH_FOCUS_PRECHECK_PAUSE = 0.6
SEARCH_EDIT_OCCLUSION_SAMPLES = 8
POLL_SCHEDULING_SLACK = 1.0  # the bounded boot loop polls at most once per second
FOCUS_OBSERVER_READY_SECONDS = 300  # RunOnce startup precedes the observer's Run-key launch
CHAR_QCODES = {" ": "spc", "\n": "ret", "\t": "tab", ".": "dot", ",": "comma",
               "-": "minus", "=": "equal", "/": "slash", "\\": "backslash",
               ";": "semicolon", "'": "apostrophe"}
SHIFTED_CHAR_QCODES = {":": "semicolon", "_": "minus", "+": "equal", "?": "slash",
                       ">": "dot", "<": "comma",
                       '"': "apostrophe", "|": "backslash",
                       "%": "5", "&": "7", "(": "9", ")": "0", "@": "2"}


@dataclass(frozen=True)
class Step:
    name: str
    actions: tuple
    wait_seconds: float
    readiness_poll_seconds: float | None = None


@dataclass(frozen=True)
class Script:
    screen: tuple
    settle_seconds: float
    steps: tuple
    # "seal" starts on the desktop seal; "idle" waits until the sealed guest first goes idle,
    # which is after Explorer's RunOnce work and its desktop window exist.
    arm: str = "seal"
    # How the guest itself ends the boot after the last step; None leaves it running.
    end: str | None = None


ARM_MODES = ("seal", "idle")


def _seconds(value, field):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 600:
        raise ValueError(f"{field} must be a number of seconds from 0 to 600")
    return float(value)


def _point(value, screen, field):
    if (not isinstance(value, list) or len(value) != 2
            or any(isinstance(axis, bool) or not isinstance(axis, int) for axis in value)
            or not (0 <= value[0] < screen[0] and 0 <= value[1] < screen[1])):
        raise ValueError(f"{field} must be an on-screen [x, y] pixel")
    return tuple(value)


def text_chords(text):
    """Translate text to the qcode chords a US keyboard layout types it with."""
    chords = []
    for char in text:
        if "a" <= char <= "z" or "0" <= char <= "9":
            chords.append((char,))
        elif "A" <= char <= "Z":
            chords.append(("shift", char.lower()))
        elif char in CHAR_QCODES:
            chords.append((CHAR_QCODES[char],))
        elif char in SHIFTED_CHAR_QCODES:
            chords.append(("shift", SHIFTED_CHAR_QCODES[char]))
        else:
            raise ValueError(f"no key mapping for character {char!r}")
    return tuple(chords)


def _action(value, screen, field):
    if not isinstance(value, dict) or len(value) != 1:
        raise ValueError(f"{field} must be an object with exactly one action")
    (kind, argument), = value.items()
    if kind in (*POINTER_ACTIONS, VERIFIED_POINTER_ACTION,
                VERIFIED_TEXT_POINTER_ACTION, CONDITIONAL_POINTER_ACTION):
        return kind, _point(argument, screen, f"{field}.{kind}")
    if kind == "key":
        if (not isinstance(argument, list) or not argument
                or not all(isinstance(code, str) and QCODE.fullmatch(code) for code in argument)):
            raise ValueError(f"{field}.key must be a non-empty list of QEMU qcodes")
        return kind, tuple(argument)
    if kind == "type":
        if not isinstance(argument, str) or not argument:
            raise ValueError(f"{field}.type must be non-empty text")
        text_chords(argument)
        return kind, argument
    if kind == DISC_ACTION:
        if not isinstance(argument, str) or not DISC_IMAGE.fullmatch(argument):
            raise ValueError(f"{field}.{DISC_ACTION} must be the file name of an .iso image")
        return kind, argument
    raise ValueError(f"{field} has unknown action {kind!r}")


def parse_script(document):
    """Validate a step document completely before the guest boots."""
    if (not isinstance(document, dict)
            or set(document) - {"screen", "settle_seconds", "steps", "arm", "end"}):
        raise ValueError("script must be an object with screen, settle_seconds, steps, arm and end")
    arm = document.get("arm", "seal")
    if arm not in ARM_MODES:
        raise ValueError(f"arm must be one of {', '.join(ARM_MODES)}")
    end = document.get("end")
    if end is not None and end not in GUEST_ENDS:
        raise ValueError(f"end must be one of {', '.join(GUEST_ENDS)}")
    screen = document.get("screen")
    if (not isinstance(screen, list) or len(screen) != 2
            or any(isinstance(axis, bool) or not isinstance(axis, int) or not 1 <= axis <= 8192
                   for axis in screen)):
        raise ValueError("screen must be [width, height] in pixels")
    screen = tuple(screen)
    settle = _seconds(document.get("settle_seconds"), "settle_seconds")
    raw_steps = document.get("steps")
    if not isinstance(raw_steps, list) or not raw_steps:
        raise ValueError("steps must be a non-empty list")
    steps, names = [], set()
    for index, raw in enumerate(raw_steps, 1):
        field = f"steps[{index}]"
        if not isinstance(raw, dict) or set(raw) - {"name", "actions", "wait_seconds",
                                                    "readiness_poll_seconds"}:
            raise ValueError(f"{field} must be an object with name, actions and wait_seconds")
        name = raw.get("name")
        if not isinstance(name, str) or not STEP_NAME.fullmatch(name) or name in names:
            raise ValueError(f"{field}.name must be a unique lowercase-hyphenated name")
        names.add(name)
        actions = raw.get("actions")
        if not isinstance(actions, list):
            raise ValueError(f"{field}.actions must be a list")
        parsed_actions = tuple(_action(action, screen, f"{field}.actions[{number}]")
                               for number, action in enumerate(actions, 1))
        wait = _seconds(raw.get("wait_seconds"), f"{field}.wait_seconds")
        poll = None
        if "readiness_poll_seconds" in raw:
            poll = _seconds(raw["readiness_poll_seconds"],
                            f"{field}.readiness_poll_seconds")
            if not 1 <= poll <= wait:
                raise ValueError(f"{field}.readiness_poll_seconds must be >= 1 and <= wait_seconds")
        if (any(action[0] == CONDITIONAL_POINTER_ACTION for action in parsed_actions)
                and poll is None):
            raise ValueError(f"{field} conditional click requires a readiness poll")
        if (any(action[0] == VERIFIED_TEXT_POINTER_ACTION for action in parsed_actions)
                and poll is None):
            raise ValueError(f"{field} verified text click requires a readiness poll")
        steps.append(Step(name, parsed_actions, wait, poll))
    return Script(screen, settle, tuple(steps), arm, end)


def load_script(path):
    return parse_script(json.loads(Path(path).read_text()))


def relative_deltas(dx, dy, max_step):
    """Split a move into packets no larger than max_step on either axis, summing exactly."""
    count = max(1, -(-max(abs(dx), abs(dy)) // max_step))
    deltas, sent_x, sent_y = [], 0, 0
    for index in range(1, count + 1):
        x, y = round(dx * index / count), round(dy * index / count)
        if x != sent_x or y != sent_y:
            deltas.append((x - sent_x, y - sent_y))
        sent_x, sent_y = x, y
    return deltas


def _rel(dx, dy):
    events = [{"type": "rel", "data": {"axis": "x", "value": dx}}] if dx else []
    if dy:
        events.append({"type": "rel", "data": {"axis": "y", "value": dy}})
    return events


def _button(down):
    return [{"type": "btn", "data": {"down": down, "button": "left"}}]


def _key(code, down):
    return {"type": "key", "data": {"down": down, "key": {"type": "qcode", "data": code}}}


def pointer_batches(point, screen):
    """Pin the cursor at (0, height-1), then aim at point with small relative packets."""
    width, height = screen
    batches = [(_rel(dx, dy), MOVE_PAUSE)
               for dx, dy in relative_deltas(-2 * width, 2 * height, PIN_STEP)]
    batches += [(_rel(dx, dy), MOVE_PAUSE)
                for dx, dy in relative_deltas(point[0], point[1] - (height - 1), POINTER_STEP)]
    return batches


def neutral_batches(neutral, screen):
    """Reach a neutral point; the top-left corner is pinned without a bottom-left route."""
    width, height = screen
    if neutral == (0, 0):
        return [(_rel(dx, dy), MOVE_PAUSE)
                for dx, dy in relative_deltas(-2 * width, -2 * height, PIN_STEP)]
    return pointer_batches(neutral, screen)


def click_target_reached(step, position, target):
    """Accept a measured Start click inside its central icon, even off center.

    The pinned desktop's Start icon contains this 17-by-19-pixel interior.
    Other controls retain the strict three-pixel target check because their
    clickable region is not established by this Start-button evidence.
    """
    if cursor_is_at_target(position, target):
        return True
    return (step.name == "start-menu" and position is not None
            and abs(position[0] - target[0]) <= 8
            and abs(position[1] - target[1]) <= 9)


def neutral_cursor_point(target, screen):
    """Choose a visible point outside the target probe, close to a pin corner."""
    width, height = screen
    # The old opposite-corner choice sent 256 four-pixel packets merely to
    # reach a neutral Start frame. The guest consumed those packets after QMP
    # had already acknowledged the next aim. Keep the arrow visible and avoid
    # an unnecessary screen-width motion train.
    inset = (min(16, width - 1), max(0, height - 22))
    margin = SEARCH_RADIUS + 41
    if max(abs(inset[0] - target[0]), abs(inset[1] - target[1])) >= margin:
        return inset
    # The bottom-left pin route crosses this target's probe. A guest whose
    # drawn pointer lags consumed packets can still show the cursor on that
    # route at the neutral capture (KVM 47779513615). The top-left pin corner
    # is reached by clamping alone; from a cursor outside the probe, a lagging
    # or scaled route toward it never enters the probe.
    if max(target) >= margin:
        return (0, 0)
    vertical = -64 if target[1] >= 64 else 64
    for point in ((target[0] + margin, target[1] + vertical),
                  (target[0] - margin, target[1] + vertical),
                  (target[0], target[1] - margin),
                  (target[0], target[1] + margin)):
        if (0 <= point[0] <= width - 11 and 0 <= point[1] <= height - 21):
            return point
    raise RuntimeError("frame too small to isolate the cursor before a verified click")


def chord_batches(codes):
    """Press a chord in order and release it in reverse."""
    return ([([_key(code, True)], KEY_PAUSE) for code in codes]
            + [([_key(code, False)], KEY_PAUSE) for code in reversed(codes)])


def action_batches(action, screen):
    """Expand one parsed action into (QMP input events, pause seconds) batches."""
    kind, argument = action
    if kind in (VERIFIED_POINTER_ACTION, VERIFIED_TEXT_POINTER_ACTION,
                CONDITIONAL_POINTER_ACTION):
        raise ValueError("verified click needs a framebuffer checkpoint")
    if kind in POINTER_ACTIONS:
        batches = pointer_batches(argument, screen)
        clicks = {"move": 0, "click": 1, "double_click": 2}[kind]
        if clicks and batches:
            # QEMU's PS/2 mouse merges unread packets, keeping only the latest button
            # state, so a press sent behind undrained motion can be lost.
            events, _pause = batches[-1]
            batches[-1] = (events, POINTER_SETTLE)
        hold = CLICK_HOLD if clicks == 1 else BUTTON_PAUSE
        for _ in range(clicks):
            batches += [(_button(True), hold), (_button(False), BUTTON_PAUSE)]
        return batches
    if kind == "key":
        return chord_batches(argument)
    return [batch for chord in text_chords(argument) for batch in chord_batches(chord)]


def relative_pointer_batches(dx, dy):
    """Correct a measured guest cursor without resetting it to an assumed origin."""
    batches = [(_rel(x, y), MOVE_PAUSE)
               for x, y in relative_deltas(dx, dy, POINTER_STEP)]
    if batches:
        events, _pause = batches[-1]
        batches[-1] = events, POINTER_SETTLE
    return batches


def bounded_cursor_correction(position, target, gain=1,
                              max_correction=MAX_CURSOR_CORRECTION,
                              max_observed=None):
    """Request one small correction, then require a new measured position.

    ``gain`` comes from the previous requested and observed correction. The cap
    keeps an unknown or changing guest acceleration from causing a large jump.
    """
    delta = ((target[0] - position[0]) / gain,
             (target[1] - position[1]) / gain)
    limit = max_correction
    if max_observed is not None:
        limit = min(limit, max_observed / gain)
    scale = min(1, limit / max(abs(delta[0]), abs(delta[1])))
    correction = tuple(round(axis * scale) for axis in delta)
    if correction == (0, 0):
        raise RuntimeError("guest cursor movement too coarse to correct safely")
    return correction


def measured_low_gain(neutral, target, position, footprint, achromatic_pixels):
    """Trust a low initial gain only when two axes agree on one pointing arrow."""
    if (footprint != CORRIDOR_ARROW_FOOTPRINT
            or achromatic_pixels < CORRIDOR_ARROW_ACHROMATIC_PIXELS):
        return None
    requested = tuple(end - start for start, end in zip(neutral, target))
    observed = tuple(end - start for start, end in zip(neutral, position))
    if any(axis == 0 for axis in requested):
        return None
    ratios = tuple(moved / sent for sent, moved in zip(requested, observed))
    gain = sum(ratios) / 2
    if (not LOW_GAIN_MIN <= gain <= LOW_GAIN_MAX
            or abs(ratios[0] - ratios[1]) > max(0.03, gain * 0.2)):
        return None
    return gain


def held_click_batches():
    return [(_button(True), CLICK_HOLD), (_button(False), BUTTON_PAUSE)]


def screenshot_name(index, step):
    return f"native-kvm-interact-{index:02d}-{step.name}.ppm"


class InteractionRunner:
    """Advance a script from the boot loop without blocking it across step waits.

    perform(batches) sends input over QMP; capture(name) writes a framebuffer file.
    While the runner is in progress the boot loop holds its idle stop, so a guest that
    is quiet between steps is not classified stationary before the script finishes.
    """

    def __init__(self, script, perform, capture, log_path, clock=time.monotonic,
                 checks=None, cursor_probe=None, serial_offset=None, text_cursor_probe=None,
                 search_surface=None, search_hover=None, search_pointer_masked=None,
                 focus_observer_ready=None, command_prompt_click_receiver=None,
                 start_dispatch_receiver=None, start_menu_pending=None, change_disc=None):
        self.script = script
        self.change_disc = change_disc
        self.perform = perform
        self.capture = capture
        self.log_path = Path(log_path)
        self.clock = clock
        self.armed_at = None
        self.index = 0
        self.acted = False
        self.next_at = None
        self.step_started_at = None
        self.step_deadline = None
        self.poll_attempt = 0
        self.failures = 0
        self.checks = checks or {}
        self.checkpoints = {}
        self.cursor_probe = cursor_probe
        self.text_cursor_probe = text_cursor_probe
        self.search_surface = search_surface
        self.search_hover = search_hover
        self.search_pointer_masked = search_pointer_masked
        self.focus_observer_ready = focus_observer_ready
        self.focus_observer_wait_since = None
        self.focus_observer_admitted = False
        self.search_result_reference = None
        self.search_result_reference_cursor = None
        self._last_search_result_proof = None
        self.hover_result_active = False
        self.pointer_masked_active = False
        self.serial_offset = serial_offset
        self.start_dispatch_receiver = start_dispatch_receiver
        self._start_click = None
        self.start_menu_pending = start_menu_pending
        self._start_click_from = None
        self.command_prompt_click_receiver = command_prompt_click_receiver
        self._command_prompt_click = None
        self._command_prompt_retry_deadline = None
        self.cursor_receipts = []
        self.last_capture = None
        self.halted = False
        self.last_failure = None
        self.search_result_rearms = 0
        self.start_attempts = 0
        self.capture_generation = 0
        self._search_focus_precheck = None
        self._search_focus_click_skipped = False
        self._search_focus_absent = 0
        self._search_focus_retry_deadline = None
        self._pending_foreground_transient = None
        self._pending_start_dismissal = None
        self._foreground_transient_used = False
        self._foreground_transient_probes = 0
        self.query_focus_absent = 0
        self._rearmed = False

    @property
    def armed(self):
        return self.armed_at is not None

    @property
    def finished(self):
        return self.halted or self.index >= len(self.script.steps)

    @property
    def in_progress(self):
        return self.armed and not self.finished

    def loop_pause(self, now, longest):
        """How long the boot loop may sleep: a probe that is due sooner is not rounded up."""
        if not self.in_progress or self.halted or not now < self.next_at < now + longest:
            return longest
        return self.next_at - now

    def arm(self, now):
        if not self.armed:
            self.armed_at = now
            self.next_at = now + self.script.settle_seconds
            self._record({"event": "armed", "settle_seconds": self.script.settle_seconds})

    def advance(self, now):
        """Run every phase that is due; return the names of screenshots attempted."""
        shots = []
        while self.in_progress and now >= self.next_at:
            step = self.script.steps[self.index]
            if self._command_prompt_retry_expired():
                self._fail(step, "readiness",
                           RuntimeError("Command Prompt recovery exceeded original deadline"))
                self.halted = True
                break
            if self._pending_foreground_transient is not None:
                shot = self._probe_pending_foreground_transient(step)
                if shot is not None:
                    shots.append(shot)
                break
            if self._pending_start_dismissal is not None:
                shot = self._probe_pending_start_dismissal(step)
                if shot is not None:
                    shots.append(shot)
                break
            if not self.acted:
                if (self.focus_observer_ready is not None
                        and step.name == "start-menu"
                        and not self.focus_observer_admitted):
                    try:
                        ready_pid = self.focus_observer_ready()
                    except (OSError, ValueError) as error:
                        self._fail(step, "focus observer", error)
                        self.halted = True
                        break
                    if ready_pid is None:
                        if self.focus_observer_wait_since is None:
                            self.focus_observer_wait_since = now
                        if now - self.focus_observer_wait_since >= FOCUS_OBSERVER_READY_SECONDS:
                            self._fail(step, "focus observer",
                                       RuntimeError("focus observer READY absent before Start input"))
                            self.halted = True
                            break
                        self.next_at = now + 1.0
                        break
                    if isinstance(ready_pid, bool) or not isinstance(ready_pid, int) or ready_pid <= 0:
                        self._fail(step, "focus observer", ValueError("invalid READY process identity"))
                        self.halted = True
                        break
                    self.focus_observer_admitted = True
                    self._record({"event": "focus-observer-ready", "step": self.index + 1,
                                  "name": step.name, "pid": ready_pid})
                if (step.readiness_poll_seconds is not None
                        and step.name not in self.checks):
                    self._fail(step, "readiness", RuntimeError("polled step has no visual check"))
                    self.halted = True
                    break
                if (step.name in ("start-menu", "search-focus")
                        and self._search_focus_retry_deadline is not None
                        and self.clock() >= self._search_focus_retry_deadline):
                    self._fail(step, "readiness",
                               RuntimeError("search focus retry exceeded original deadline"))
                    self.halted = True
                    break
                prior_failures = self.failures
                self._act(step)
                if self._rearmed:
                    self._rearmed = False
                    break
                if self.halted or (step.readiness_poll_seconds is not None
                                   and self.failures != prior_failures):
                    self.halted = True
                    break
                self.acted = True
                acted_at = self.clock()
                self.step_started_at = acted_at
                self.step_deadline = acted_at + step.wait_seconds
                if self._command_prompt_retry_deadline is not None:
                    self.step_deadline = min(self.step_deadline, self._command_prompt_retry_deadline)
                if (step.name in ("start-menu", "search-focus")
                        and self._search_focus_retry_deadline is not None):
                    self.step_deadline = min(self.step_deadline,
                                             self._search_focus_retry_deadline)
                if acted_at > self.step_deadline:
                    reason = ("search focus retry exceeded original deadline"
                              if self._search_focus_retry_deadline is not None
                              else "Start retry exceeded original deadline")
                    self._fail(step, "readiness", RuntimeError(reason))
                    self.halted = True
                    break
                self.poll_attempt = 0
                self.next_at = (min(self.step_deadline, acted_at + step.readiness_poll_seconds)
                                if step.readiness_poll_seconds is not None
                                else self.step_deadline)
                now = self.clock()
                continue
            polling = step.readiness_poll_seconds is not None
            if polling and self.clock() > self.step_deadline + POLL_SCHEDULING_SLACK:
                self._fail(step, "readiness", RuntimeError("visual readiness deadline expired"))
                self.halted = True
                break
            if polling:
                self.poll_attempt += 1
            name = self._step_capture_prefix(step) + ".ppm"
            if polling:
                name = name.removesuffix(".ppm") + f"-probe-{self.poll_attempt:02d}.ppm"
            shots.append(name)
            captured = False
            try:
                self.capture(name)
                frame_at = self.clock()
                observed_through = (self._serial_position()
                                    if step.name == "command-prompt" or (
                                        step.name == "start-menu" and self._start_click is not None)
                                    else None)
                captured = True
                self.last_capture = name
                self._record({"event": "screenshot", "step": self.index + 1,
                              "name": step.name, "file": name})
            except (OSError, RuntimeError, ValueError, KeyError) as error:
                self.last_capture = None
                self._fail(step, "screenshot", error)
            if step.name in self.checks:
                if not captured:
                    self.halted = True
                else:
                    try:
                        proof = self.checks[step.name](name)
                        completed_at = self.clock()
                        if (polling and proof.passed
                                and (proof.image_name != name or not proof.image_sha256.strip())):
                            proof = replace(proof, passed=False, fatal=True,
                                            error="visual readiness proof does not identify the captured frame")
                        if (polling and frame_at > self.step_deadline
                                + POLL_SCHEDULING_SLACK):
                            proof = replace(proof, passed=False,
                                            error="visual frame captured after deadline")
                        self.checkpoints[step.name] = proof
                        receipt = {"event": "checkpoint", "step": self.index + 1,
                                   "name": step.name, "passed": proof.passed,
                                   "error": proof.error, "ocr_text": proof.ocr_text,
                                   "image_sha256": proof.image_sha256}
                        if polling:
                            receipt.update(attempt=self.poll_attempt,
                                           ready_after_seconds=round(
                                               frame_at - self.step_started_at, 2),
                                           file=name)
                        self._record(receipt)
                        if not proof.passed:
                            if step.name == "command-prompt-search" and not proof.fatal:
                                self._observe_query_focus(name, proof.image_sha256)
                                if (START_CONSOLE_TITLE.search(proof.ocr_text) is not None
                                        and self._begin_foreground_transient(
                                            name, proof.image_sha256)):
                                    self._rearmed = False
                                    break
                            if self._rearm_after_startup_console(
                                    step, name, proof, completed_at, observed_through):
                                self._rearmed = False
                                break
                            if self._rearm_lost_start(step, name, proof, completed_at):
                                self._rearmed = False
                                break
                            if step.name == "start-menu" and self._start_click is not None:
                                self._credit_start_dispatch(name, proof, frame_at, observed_through)
                                completed_at = self.clock()
                            if self._rearm_foreground_console_search_focus(
                                    step, name, proof, completed_at):
                                self._rearmed = False
                                break
                            if self._rearm_skipped_search_focus(
                                    step, name, proof, completed_at):
                                self._rearmed = False
                                break
                            if (not polling or proof.fatal
                                    or completed_at >= self.step_deadline):
                                if not self._rearm_lost_search_focus(step, name, proof):
                                    self.failures += 1
                                    self.halted = True
                                else:
                                    self._rearmed = False
                                    break
                            else:
                                interval = min(8, step.readiness_poll_seconds
                                               * 2 ** (self.poll_attempt - 1))
                                if (step.name == "search-focus"
                                        and self._search_focus_click_skipped
                                        and self._search_focus_absent == 1):
                                    # A focused edit's caret can be off in one
                                    # frame. Do not sample the same blink phase
                                    # again before deciding to rearm it.
                                    interval = min(interval, SEARCH_FOCUS_PRECHECK_PAUSE)
                                self.next_at = min(self.step_deadline, completed_at + interval)
                                now = completed_at
                                continue
                    except (OSError, RuntimeError, ValueError, KeyError) as error:
                        self._fail(step, "checkpoint", error)
                        self.halted = True
            if self.halted:
                break
            if step.name == "search-focus":
                self._search_focus_retry_deadline = None
            if step.name == "command-prompt":
                self._command_prompt_retry_deadline = None
            self.index += 1
            self.acted = False
            now = self.clock()
            self.next_at = now
        return shots

    def _act(self, step):
        if step.name == "start-menu":
            self.start_attempts += 1
            self._start_click = None
            self._start_click_from = None
        if step.name == "command-prompt":
            self._command_prompt_click = None
        for number, action in enumerate(step.actions, 1):
            try:
                if action[0] in (VERIFIED_POINTER_ACTION, VERIFIED_TEXT_POINTER_ACTION,
                                 CONDITIONAL_POINTER_ACTION):
                    button_sent = self._verified_click(
                        step, action[1], skip_if_ready=action[0] in (
                            CONDITIONAL_POINTER_ACTION, VERIFIED_TEXT_POINTER_ACTION),
                        text_edit=action[0] == VERIFIED_TEXT_POINTER_ACTION)
                    if self._rearmed:
                        return
                    if self.halted:
                        return
                    if step.name == "search-focus":
                        self._search_focus_click_skipped = button_sent is False
                    entry = {"event": "action", "step": self.index + 1,
                             "name": step.name, "action": number,
                             "kind": action[0], "argument": list(action[1]),
                             "button_sent": button_sent}
                    if step.name == "start-menu" and self._start_click is not None:
                        start, end, _position, _remaining = self._start_click
                        entry.update(button_serial_start=start, button_serial_end=end)
                    if step.name == "command-prompt" and self._command_prompt_click is not None:
                        start, end, _position = self._command_prompt_click
                        entry.update(button_serial_start=start, button_serial_end=end)
                    self._record(entry)
                    continue
                if action[0] == DISC_ACTION:
                    self.change_disc(action[1])
                    self._record({"event": "action", "step": self.index + 1, "name": step.name,
                                  "action": number, "kind": action[0], "argument": action[1]})
                    continue
                batches = action_batches(action, self.script.screen)
                if self._command_prompt_retry_expired(sum(pause for _events, pause in batches)):
                    raise RuntimeError("Command Prompt recovery exceeded original deadline")
                self.perform(batches)
                self._record({"event": "action", "step": self.index + 1, "name": step.name,
                              "action": number, "kind": action[0],
                              "argument": list(action[1]) if action[0] != "type" else action[1]})
            except (OSError, RuntimeError, ValueError, KeyError) as error:
                self._fail(step, f"action {number} {action[0]}", error)
                # A QMP acknowledgement with no class receipt has uncertain effect.
                # No later action or screenshot may treat that input as complete.
                self.halted = True
                return

    def _search_result_visible(self, frame, *, allow_hover=False, cursor=None):
        check = self.checks.get("command-prompt-search")
        if check is None:
            raise RuntimeError("verified result click has no search-result check")
        proof = check(frame)
        self._require_exact_target_frame(proof, frame, "search-result")
        self.hover_result_active = False
        self.pointer_masked_active = False
        if (not proof.passed and not proof.fatal and allow_hover
                and self.search_hover is not None and self.search_result_reference is not None):
            previous, digest = self.search_result_reference
            hovered = self.search_hover(previous, digest, frame)
            if (hovered.image_name != frame or not hovered.image_sha256.strip()
                    or hovered.image_sha256 != proof.image_sha256):
                raise RuntimeError("hovered search proof does not identify the captured frame")
            if hovered.fatal:
                raise RuntimeError(hovered.error or "hovered search proof failed")
            if hovered.passed:
                proof = hovered
                self.hover_result_active = True
        if (not proof.passed and not proof.fatal and allow_hover
                and self.search_pointer_masked is not None
                and self.search_result_reference is not None
                and cursor is not None):
            previous, digest = self.search_result_reference
            masked = self.search_pointer_masked(
                previous, digest, frame, self.search_result_reference_cursor, cursor)
            if (masked.image_name != frame or not masked.image_sha256.strip()
                    or masked.image_sha256 != proof.image_sha256):
                raise RuntimeError("pointer-masked search proof does not identify the captured frame")
            if masked.fatal:
                raise RuntimeError(masked.error or "pointer-masked search proof failed")
            if masked.passed:
                proof = masked
                self.pointer_masked_active = True
        if proof.passed and not self.hover_result_active and not self.pointer_masked_active:
            self.search_result_reference = (frame, proof.image_sha256)
            self.search_result_reference_cursor = cursor
        self._record({"event": "target-visibility", "step": self.index + 1,
                      "file": frame, "passed": proof.passed and not self.pointer_masked_active,
                      "image_sha256": proof.image_sha256,
                      "error": ("pointer masks result glyphs" if self.pointer_masked_active
                                else proof.error),
                      "hovered": self.hover_result_active,
                      "pointer_masked": self.pointer_masked_active})
        if proof.fatal:
            raise RuntimeError(proof.error or "search-result proof failed")
        self._last_search_result_proof = proof
        return proof.passed

    @staticmethod
    def _require_exact_target_frame(proof, frame, target):
        if proof.image_name != frame or not proof.image_sha256.strip():
            raise RuntimeError(f"{target} proof has no exact frame identity")

    def _search_edit_visible(self, frame, baseline=None):
        expected_rect = baseline[2] if baseline is not None else None
        if baseline is None:
            # The Start step already authenticated an exact frame and edit.
            # A neutral pointer may mask one unrelated panel sample while the
            # same edit remains clickable. Recheck that prior surface instead
            # of repeating the strict initial menu discovery.
            prior = self.checkpoints.get("start-menu")
            if (prior is not None and prior.passed and prior.search_rect is not None
                    and self.search_surface is not None):
                if not prior.image_name or not prior.image_sha256.strip():
                    raise RuntimeError("verified search edit click has no exact Start frame")
                proof = self.search_surface(prior.image_name,
                                            prior.image_sha256, frame)
                expected_rect = prior.search_rect
            else:
                check = self.checks.get("start-menu")
                if check is None:
                    raise RuntimeError("verified search edit click has no Start-menu check")
                proof = check(frame)
        else:
            if self.search_surface is None:
                raise RuntimeError("verified search edit click has no surface check")
            previous, digest, _rect = baseline
            proof = self.search_surface(previous, digest, frame)
        self._require_exact_target_frame(proof, frame, "search-edit")
        if proof.passed and proof.search_rect is None:
            raise RuntimeError("search-edit proof has no pixel geometry")
        same_rect = expected_rect is None or proof.search_rect == expected_rect
        visible = proof.passed and same_rect
        moved = proof.passed and not same_rect
        error = "search edit geometry changed" if moved else proof.error
        self._record({"event": "target-visibility", "step": self.index + 1,
                      "target": "search-edit", "file": frame,
                      "passed": visible, "image_sha256": proof.image_sha256,
                      "search_rect": list(proof.search_rect) if proof.search_rect else None,
                      "error": error})
        if proof.fatal:
            raise RuntimeError(proof.error or "search-edit proof failed")
        return visible, proof.image_sha256, proof.search_rect

    def _settle_search_edit_reflow(self, frame, prefix, deadline, *, expected_sha256=None):
        """Reprove the recorded 16-pixel Start reflow before aiming at its edit."""
        prior = self.checkpoints.get("start-menu")
        check = self.checks.get("start-menu")
        if (prior is None or not prior.passed or prior.search_rect is None
                or check is None
                or self.clock() + SEARCH_FOCUS_PRECHECK_PAUSE >= deadline):
            return None
        current = check(frame)
        self._require_exact_target_frame(current, frame, "search edit reflow")
        if expected_sha256 is not None and current.image_sha256 != expected_sha256:
            raise RuntimeError("search edit reflow proof changed captured frame")
        if current.fatal:
            raise RuntimeError(current.error or "search edit reflow proof failed")
        old_rect, new_rect = prior.search_rect, current.search_rect
        if (not current.passed or new_rect is None
                or new_rect != (old_rect[0], old_rect[1] - 16,
                                old_rect[2], old_rect[3] - 16)
                or self.clock() + SEARCH_FOCUS_PRECHECK_PAUSE >= deadline):
            return None
        self.perform([([], SEARCH_FOCUS_PRECHECK_PAUSE)])
        settled_frame = f"{prefix}-reflow-settled.ppm"
        self.capture(settled_frame)
        settled = check(settled_frame)
        self._require_exact_target_frame(settled, settled_frame,
                                         "settled search edit")
        if settled.fatal:
            raise RuntimeError(settled.error or "settled search edit proof failed")
        if (not settled.passed or settled.search_rect != new_rect
                or self.clock() >= deadline):
            return None
        self.checkpoints["start-menu"] = settled
        self._record({"event": "search-edit-reflow", "step": self.index + 1,
                      "before": prior.image_name, "before_sha256": prior.image_sha256,
                      "neutral": frame, "neutral_sha256": current.image_sha256,
                      "settled": settled_frame,
                      "settled_sha256": settled.image_sha256,
                      "search_rect": list(new_rect)})
        return settled_frame, settled.image_sha256, new_rect

    def _rearm_command_prompt_search(self, frame):
        result = self._last_search_result_proof
        if result is not None and result.image_name == frame:
            self._require_exact_target_frame(result, frame, "search-result")
            if (not result.passed and not result.fatal
                    and START_CONSOLE_TITLE.search(result.ocr_text) is not None):
                if self._begin_foreground_transient(frame, result.image_sha256,
                                                    allow_visible_edit=True):
                    return
                raise RuntimeError("titled foreground console lacks exact wait proof")
        self._rearm_search_sequence(frame, "start-menu",
                                    "search result occluded before measured click",
                                    close_menu=True)

    def _settle_occluded_search_edit(self, frame, digest, prior, prefix):
        """Give a newly covered edit time to resolve before sending Escape."""
        menu = self.checks["start-menu"]
        for attempt in range(SEARCH_EDIT_OCCLUSION_SAMPLES + 1):
            proof = menu(frame)
            self._require_exact_target_frame(proof, frame, "occluded search edit")
            if proof.fatal or proof.image_sha256 != digest:
                raise RuntimeError(proof.error or "occluded search edit proof changed frame")
            if START_CONSOLE_TITLE.search(proof.ocr_text) is not None:
                if self._begin_foreground_transient(frame, digest):
                    return None
                raise RuntimeError("titled foreground console lacks exact wait proof")
            if (proof.search_rect is not None or attempt == SEARCH_EDIT_OCCLUSION_SAMPLES
                    or (self._search_focus_retry_deadline is not None
                        and self.clock() + FOREGROUND_TRANSIENT_POLL_SECONDS
                        >= self._search_focus_retry_deadline)):
                break
            self.perform([([], FOREGROUND_TRANSIENT_POLL_SECONDS)])
            frame = f"{prefix}-occlusion-probe-{attempt + 1:02d}.ppm"
            self.capture(frame)
            visible, digest, _rect = self._search_edit_visible(frame, prior)
            if visible:
                return frame
        self._rearm_search_edit(frame)
        return None

    def _rearm_search_edit(self, frame):
        menu = self.checks.get("start-menu")
        if menu is not None:
            proof = menu(frame)
            self._require_exact_target_frame(proof, frame, "search-edit foreground")
            if START_CONSOLE_TITLE.search(proof.ocr_text) is not None:
                if self._begin_foreground_transient(frame, proof.image_sha256):
                    return
                raise RuntimeError("titled foreground console lacks exact wait proof")
        self._rearm_search_sequence(frame, "start-menu",
                                    "search edit occluded before measured click",
                                    close_menu=True)

    def _rearm_skipped_search_focus(self, step, frame, proof, completed_at):
        """Repair only a skipped focus click after two failed caret observations."""
        if (step.name != "search-focus" or not self._search_focus_click_skipped
                or proof.fatal or self._search_focus_precheck is None):
            return False
        if proof.image_name != frame or not proof.image_sha256.strip():
            raise RuntimeError("search focus failure has no exact frame identity")
        self._search_focus_absent += 1
        if self._search_focus_absent < 2:
            return False  # One absent caret can be its normal blink phase.
        prior_frame, prior_sha, prior_rect = self._search_focus_precheck
        if prior_rect is None or self.search_surface is None:
            return False
        surface = self.search_surface(prior_frame, prior_sha, frame)
        if (surface.fatal or surface.image_name != frame
                or surface.image_sha256 != proof.image_sha256):
            raise RuntimeError("search focus surface proof changed captured frame")
        same_edit = surface.passed and surface.search_rect == prior_rect
        deadline = (self.step_deadline if self._search_focus_retry_deadline is None
                    else min(self.step_deadline, self._search_focus_retry_deadline))
        reflow = None
        start = self.checkpoints.get("start-menu")
        if (not same_edit and start is not None and start.search_rect == prior_rect
                and proof.search_rect == (prior_rect[0], prior_rect[1] - 16,
                                          prior_rect[2], prior_rect[3] - 16)):
            # The menu can finish its known move after a skipped focus click.
            # Confirm the shifted edit exactly as before aiming, retaining Start.
            reflow = self._settle_search_edit_reflow(
                frame, f"{self._step_capture_prefix(step)}-postskip", deadline,
                expected_sha256=proof.image_sha256)
            if reflow is not None:
                frame = reflow[0]
                same_edit = True
        if same_edit and self._search_focus_retry_deadline is not None:
            return False  # The one retry on this edit has already run.
        if self.search_result_rearms >= MAX_SEARCH_RESULT_REARMS:
            # A console rearm can exhaust the recovery budget while this edit
            # is still visible. Keep polling for its caret under the existing
            # deadline without pressing any button or key.
            if same_edit:
                return False
            raise RuntimeError("search focus lost after bounded rearm")
        if max(completed_at, self.clock()) + SEARCH_RESULT_REARM_PAUSE >= deadline:
            raise RuntimeError("search focus retry exceeded original deadline")
        self._search_focus_retry_deadline = deadline
        if same_edit:
            self._record({"event": "rearm", "step": self.index + 1,
                          "from": step.name, "to": step.name, "file": frame,
                          "reason": ("search caret absent after verified edit reflow"
                                     if reflow is not None else "search caret absent on unchanged edit")})
            self._restart_at(self.index, frame,
                             ("search-focus", "command-prompt-search", "command-prompt"))
        else:
            self._rearm_search_sequence(frame, "start-menu",
                                        "search edit occluded after skipped focus click",
                                        close_menu=True)
        return True

    def _rearm_foreground_console_search_focus(self, step, frame, proof, completed_at):
        """Wait for a proved temporary foreground console to clear without input."""
        if (step.name != "search-focus" or proof.passed or proof.fatal
                or proof.error != "search insertion caret absent"
                or proof.search_rect is not None):
            return False
        self._require_exact_target_frame(proof, frame, "search-focus")
        menu = self.checks.get("start-menu")
        if menu is None:
            return False
        menu_proof = menu(frame)
        self._require_exact_target_frame(menu_proof, frame, "search-focus foreground")
        if menu_proof.image_sha256 != proof.image_sha256:
            raise RuntimeError("search-focus foreground changed captured frame")
        # A console can cover Start for longer than this step waits before its title is
        # painted. Its measured frame and black client name it just as well.
        untitled = START_CONSOLE_TITLE.search(menu_proof.ocr_text) is None
        if untitled and not self._console_surface_present(frame, proof.image_sha256):
            return False
        if self._begin_foreground_transient(frame, proof.image_sha256, untitled=untitled):
            return True
        raise RuntimeError("foreground console lacks exact wait proof")

    def _probe_pending_foreground_transient(self, step):
        """Poll exact fresh frames; do not send input while startup owns foreground."""
        source_frame, source_sha, deadline, source_index = self._pending_foreground_transient
        if self.index != source_index:
            self._fail(step, "foreground transient", RuntimeError("foreground wait step changed"))
            self.halted = True
            return None
        if self.clock() > deadline + POLL_SCHEDULING_SLACK:
            self._fail(step, "foreground transient", RuntimeError("foreground console exceeded 180-second wait"))
            self.halted = True
            return None
        self._foreground_transient_probes += 1
        frame = (f"native-kvm-interact-{self.index + 1:02d}-{step.name}-"
                 f"foreground-wait-probe-{self._foreground_transient_probes:02d}.ppm")
        try:
            observed_through = (self._serial_position()
                                if self._start_click_from is not None else None)
            self.capture(frame)
            captured_at = self.clock()
            self.last_capture = frame
            self._record({"event": "screenshot", "step": self.index + 1,
                          "name": "foreground-wait", "file": frame})
            if captured_at > deadline + POLL_SCHEDULING_SLACK:
                raise RuntimeError("foreground frame captured after wait deadline")
            cleared = self.checks["foreground-console-cleared"](
                source_frame, source_sha, frame)
            menu = self.checks["start-menu"](frame)
            self._require_exact_target_frame(cleared, frame, "foreground-clearance")
            self._require_exact_target_frame(menu, frame, "foreground-clearance Start")
            if cleared.image_sha256 != menu.image_sha256:
                raise RuntimeError("foreground checks changed captured frame")
            if cleared.fatal or menu.fatal:
                raise RuntimeError(cleared.error or menu.error or "foreground clearance proof failed")
            if step.name == "command-prompt" and self.acted:
                # APPLAUNCH's console may remain behind the newly opened
                # requested shell. The exact ready prompt is stronger proof
                # than clearing every pixel of that older window.
                ready = self.checks[step.name](frame)
                self._require_exact_target_frame(ready, frame, "requested shell")
                if ready.image_sha256 != cleared.image_sha256:
                    raise RuntimeError("requested shell proof changed captured frame")
                if ready.fatal:
                    raise RuntimeError(ready.error or "requested shell proof failed")
                if ready.passed and ready.image_sha256 != source_sha:
                    self.checkpoints[step.name] = ready
                    self._record({"event": "foreground-target-ready", "step": self.index + 1,
                                  "file": frame, "image_sha256": ready.image_sha256,
                                  "source_sha256": source_sha})
                    self._record({"event": "checkpoint", "step": self.index + 1,
                                  "name": step.name, "passed": True, "error": "",
                                  "ocr_text": ready.ocr_text,
                                  "image_sha256": ready.image_sha256,
                                  "attempt": self._foreground_transient_probes,
                                  "ready_after_seconds": round(captured_at - self.step_started_at, 2),
                                  "file": frame})
                    self._pending_foreground_transient = None
                    self._search_focus_retry_deadline = None
                    self._command_prompt_retry_deadline = None
                    self.index += 1
                    self.acted = False
                    self.next_at = captured_at
                    return frame
            title_present = START_CONSOLE_TITLE.search(menu.ocr_text) is not None
            console_gone = cleared.passed and not title_present
            menu_ready = (step.name == "start-menu" and self.acted
                          and len(step.actions) == 1
                          and step.actions[0][0] == VERIFIED_POINTER_ACTION
                          and menu.passed and menu.search_rect is not None
                          and menu.image_sha256 != source_sha)
            # The already-clicked Start menu can cover a persistent background
            # console. Its exact pixel search edit admits only the next measured
            # focus click; text still waits for that step's fresh caret proof.
            # A menu that Explorer is still opening would be closed by another click.
            menu_pending = (console_gone and not menu.passed and step.name == "start-menu"
                            and self.acted and observed_through is not None
                            and captured_at < deadline
                            and self.start_menu_pending(self._start_click_from, observed_through))
            passed = (console_gone and not menu_pending) or menu_ready
            self._record({"event": "foreground-transient", "step": self.index + 1,
                          "file": frame, "image_sha256": cleared.image_sha256,
                          "passed": passed, "console_title_present": title_present,
                          "desktop_pixels_clear": cleared.passed,
                          "start_search_edit_visible": menu_ready,
                          "start_menu_pending": menu_pending,
                          "deadline_remaining_seconds": round(deadline - captured_at, 2)})
            if passed and captured_at <= deadline:
                self._pending_foreground_transient = None
                self._search_focus_retry_deadline = None
                if menu.passed:
                    self.checkpoints["start-menu"] = menu
                if menu.passed and step.name == "start-menu":
                    next_step = self.index + 1
                    if (next_step >= len(self.script.steps)
                            or self.script.steps[next_step].name != "search-focus"):
                        raise RuntimeError("cleared Start menu has no search-focus step")
                    self._record({"event": "checkpoint", "step": self.index + 1,
                                  "name": "start-menu", "passed": True,
                                  "error": "", "ocr_text": menu.ocr_text,
                                  "image_sha256": menu.image_sha256, "file": frame})
                    self.search_result_rearms += 1
                    self._record({"event": "rearm", "step": self.index + 1,
                                  "from": "start-menu", "to": "search-focus", "file": frame,
                                  "reason": ("Start search edit proved over background console"
                                             if menu_ready else
                                             "foreground startup console visually cleared")})
                    self._restart_at(next_step, frame,
                                     ("search-focus", "command-prompt-search",
                                      "command-prompt"))
                else:
                    self._rearm_search_sequence(
                        frame, "search-focus" if menu.passed else "start-menu",
                        "foreground startup console visually cleared", close_menu=False,
                        foreground_clearance=True)
                self._rearmed = False  # this pending branch already stops advance
            elif captured_at >= deadline:
                raise RuntimeError("foreground console remained through 180-second wait")
            else:
                self.next_at = min(deadline, captured_at + FOREGROUND_TRANSIENT_POLL_SECONDS)
        except (OSError, RuntimeError, ValueError, KeyError) as error:
            self._fail(step, "foreground transient", error)
            self.halted = True
        return frame

    def _console_surface_present(self, frame, expected_sha):
        """Whether the exact frame shows a console window, by its pixels."""
        check = self.checks.get("foreground-console-present")
        if check is None:
            return False
        present = check(frame)
        self._require_exact_target_frame(present, frame, "console surface")
        if present.image_sha256 != expected_sha:
            raise RuntimeError("console surface proof changed captured frame")
        return present.passed and not present.fatal

    def _begin_foreground_transient(self, frame, expected_sha, *, allow_visible_edit=False,
                                    original_deadline=None, untitled=False):
        """Admit one exact console frame to a bounded, input-free startup wait.

        `untitled` says that the caller proved the console by its pixels, not its title.
        """
        check = self.checks.get("start-menu")
        if check is None:
            return False
        menu = check(frame)
        self._require_exact_target_frame(menu, frame, "foreground-console")
        if menu.image_sha256 != expected_sha:
            raise RuntimeError("foreground-console proof changed captured frame")
        if menu.fatal or (not untitled
                          and START_CONSOLE_TITLE.search(menu.ocr_text) is None):
            return False
        if menu.passed and menu.search_rect is not None and allow_visible_edit:
            # The result proof failed, but Start can still be painted over part
            # of a startup console. Confirm that window before waiting.
            if not self._console_surface_present(frame, expected_sha):
                return False
        elif (menu.passed or menu.search_rect is not None
              or menu.error not in ("Start search click point covered",
                                    "Start menu search box not visible")):
            return False
        if self._pending_foreground_transient is not None:
            raise RuntimeError("foreground console wait already active")
        if self._foreground_transient_used:
            raise RuntimeError("second foreground console takeover after bounded wait")
        if "foreground-console-cleared" not in self.checks:
            raise RuntimeError("foreground console has no visual clearance check")
        deadline = self.clock() + FOREGROUND_TRANSIENT_SECONDS
        if original_deadline is not None:
            deadline = min(deadline, original_deadline)
        if self.clock() >= deadline:
            return False
        self._record({"event": "foreground-console", "step": self.index + 1,
                      "file": frame, "image_sha256": menu.image_sha256,
                      "ocr_text": menu.ocr_text, "wait_deadline": deadline})
        self._foreground_transient_used = True
        self._pending_foreground_transient = (frame, menu.image_sha256,
                                              deadline, self.index)
        self._foreground_transient_probes = 0
        self.next_at = min(deadline, self.clock() + FOREGROUND_TRANSIENT_POLL_SECONDS)
        self._rearmed = True
        return True

    def _probe_pending_start_dismissal(self, step):
        """Observe a fresh, positively cleared desktop before sending Start again."""
        deadline, attempt = self._pending_start_dismissal
        if step.name != "start-menu" or self.clock() >= deadline:
            self._fail(step, "Start dismissal",
                       RuntimeError("Start dismissal exceeded original deadline"))
            self.halted = True
            return None
        frame = f"{self._step_capture_prefix(step)}-dismissal-{attempt:02d}.ppm"
        try:
            self.capture(frame)
            self._record({"event": "screenshot", "step": self.index + 1,
                          "name": "start-menu-dismissal", "file": frame})
            proof = self.checks["start-menu-dismissed"](frame)
            self._require_exact_target_frame(proof, frame, "Start dismissal")
            if proof.fatal:
                raise RuntimeError(proof.error or "Start dismissal proof failed")
            completed_at = self.clock()
            if completed_at >= deadline:
                raise RuntimeError("Start dismissal exceeded original deadline")
            self._record({"event": "start-menu-dismissal", "step": self.index + 1,
                          "file": frame, "image_sha256": proof.image_sha256,
                          "passed": proof.passed, "error": proof.error})
            if proof.passed:
                self._pending_start_dismissal = None
                self.last_capture = frame
                self.next_at = completed_at
            else:
                self._pending_start_dismissal = (deadline, attempt + 1)
                self.next_at = min(deadline, completed_at + FOREGROUND_TRANSIENT_POLL_SECONDS)
        except (OSError, RuntimeError, ValueError, KeyError) as error:
            self._fail(step, "Start dismissal", error)
            self.halted = True
        return frame

    def _rearm_search_sequence(self, frame, restart_at, reason, *, close_menu,
                               foreground_clearance=False):
        # Only the single independently proved console clearance can follow
        # a generic scene rearm made before that console painted its title.
        if not foreground_clearance and self.search_result_rearms >= MAX_SEARCH_RESULT_REARMS:
            raise RuntimeError("search target disappeared after bounded rearm")
        start = next((index for index, step in enumerate(self.script.steps)
                      if step.name == restart_at), None)
        if start is None or start > self.index:
            raise RuntimeError(f"search result has no earlier {restart_at} step to rearm")
        if close_menu:
            if restart_at != "start-menu" or "start-menu-dismissed" not in self.checks:
                raise RuntimeError("Start rearm has no visual dismissal check")
            step = self.script.steps[self.index]
            current_deadline = self.step_deadline if self.acted else None
            deadlines = [value for value in (current_deadline,
                                             self._search_focus_retry_deadline,
                                             self._command_prompt_retry_deadline)
                         if value is not None]
            # A step that has not acted yet hands its own time and that of the steps
            # to repeat to the second try. There is only one.
            repeated = self.script.steps[start:self.index + 1]
            deadline = (min(deadlines) if deadlines
                        else self.clock() + sum(entry.wait_seconds for entry in repeated))
            # The menu's first Escape only clears a typed query; the next one closes it.
            query_typed = step.name in ("command-prompt", "command-prompt-search")
            escape = chord_batches(("esc",)) * (2 if query_typed else 1)
            if self.clock() + sum(pause for _events, pause in escape) >= deadline:
                raise RuntimeError("Start dismissal exceeded original deadline")
            if step.name in ("command-prompt", "command-prompt-search"):
                self._command_prompt_retry_deadline = deadline
            else:
                self._search_focus_retry_deadline = deadline
            # Escape is not repeated. A fresh image must prove that the old menu
            # was dismissed before another Start click can enter the queue.
            self.perform(escape)
            self._pending_start_dismissal = (deadline, 1)
        self.search_result_rearms += 1
        self._record({"event": "rearm", "step": self.index + 1,
                      "from": self.script.steps[self.index].name,
                      "to": self.script.steps[start].name, "file": frame,
                      "reason": reason})
        stale = ("start-menu", "search-focus", "command-prompt-search", "command-prompt")
        if restart_at == "search-focus":
            stale = stale[1:]
        self._restart_at(start, frame, stale)

    def _restart_at(self, start, frame, stale):
        """Reset only the invalidated visual gates before repeating a measured action."""
        self.capture_generation += 1
        for name in stale:
            self.checkpoints.pop(name, None)
        self.query_focus_absent = 0
        self._search_focus_precheck = None
        self._search_focus_click_skipped = False
        self._search_focus_absent = 0
        self.search_result_reference = None
        self.search_result_reference_cursor = None
        self._last_search_result_proof = None
        self.hover_result_active = False
        self.pointer_masked_active = False
        self.index = start
        self.acted = False
        self.step_started_at = None
        self.step_deadline = None
        self.poll_attempt = 0
        # A rearmed verified Start click needs a prior captured frame. The
        # pointer path takes a fresh neutral frame after moving, so this
        # failed Start frame is only the proof that rearm began from observation.
        self.last_capture = frame
        self.next_at = self.clock() + SEARCH_RESULT_REARM_PAUSE
        self._rearmed = True

    def _step_capture_prefix(self, step):
        prefix = screenshot_name(self.index + 1, step).removesuffix(".ppm")
        if self.capture_generation:
            prefix += f"-rearm-{self.capture_generation}"
        if step.name == "start-menu" and self.start_attempts > 1:
            prefix += f"-start-attempt-{self.start_attempts}"
        return prefix

    def _rearm_after_startup_console(self, step, frame, proof, completed_at, observed_through):
        if (step.name != "command-prompt" or proof.fatal
                or completed_at >= self.step_deadline
                or self._foreground_transient_used
                or self.command_prompt_click_receiver is None or self._command_prompt_click is None
                or START_CONSOLE_TITLE.search(proof.ocr_text) is None):
            return False
        check = self.checks.get("foreground-console-present")
        if check is None:
            return False
        self._require_exact_target_frame(proof, frame, "startup console output")
        surface = check(frame)
        self._require_exact_target_frame(surface, frame, "startup console surface")
        if surface.fatal or surface.image_sha256 != proof.image_sha256:
            raise RuntimeError(surface.error or "startup console surface changed captured frame")
        if not surface.passed:
            return False
        if observed_through is None:
            return False
        click_start, click_end, position = self._command_prompt_click
        receipt = self.command_prompt_click_receiver(click_start, click_end, observed_through, position)
        if receipt is None or not self._begin_foreground_transient(
                frame, proof.image_sha256, original_deadline=self.step_deadline):
            return False
        self._command_prompt_retry_deadline = self.step_deadline
        self._record({"event": "startup-conhost-click", "step": self.index + 1,
                      "file": frame, "image_sha256": proof.image_sha256, "receipt": receipt})
        return True

    def _credit_start_dispatch(self, frame, proof, frame_at, observed_through):
        """Move unused aim time to visual polling once, only on measured guest delay."""
        if (observed_through is None or proof.fatal or proof.image_name != frame
                or not proof.image_sha256.strip() or self.clock() >= self.step_deadline):
            return
        start, end, position, remaining = self._start_click
        receipt = self.start_dispatch_receiver(start, end, observed_through, position)
        if receipt is None or self.clock() >= self.step_deadline:
            return
        # A dispatch is neither visual evidence nor permission to click again.
        # Charge only time already observed when the frame was captured, excluding OCR.
        self._start_click = None
        delay = receipt["delay_ms"]
        if type(delay) is not int or delay <= 0:
            return
        credit = min(remaining, frame_at - self.step_started_at, delay / 1000)
        if credit > 0:
            self.step_deadline += credit
            self._record({"event": "start-dispatch", "step": self.index + 1,
                          "file": frame, "image_sha256": proof.image_sha256,
                          "observed_through": observed_through, "credit_seconds": credit,
                          "receipt": receipt})

    def _rearm_lost_start(self, step, frame, proof, completed_at):
        if (step.name != "start-menu" or len(step.actions) != 1
                or step.actions[0][0] != VERIFIED_POINTER_ACTION
                or proof.passed or proof.fatal
                or proof.error not in ("Start search click point covered",
                                       "Start menu search box not visible")
                or proof.image_name != frame or not proof.image_sha256.strip()
                or START_CONSOLE_TITLE.search(proof.ocr_text) is None):
            return False
        if proof.search_rect is not None:
            # Start is open over the console and still painting: look again within this step.
            return False
        if self._begin_foreground_transient(frame, proof.image_sha256):
            return True
        raise RuntimeError("titled foreground console lacks exact wait proof")

    def _observe_query_focus(self, frame, query_digest):
        check = self.checks.get("search-focus")
        if check is None:
            return
        proof = check(frame)
        if (proof.fatal or proof.image_name != frame or not proof.image_sha256.strip()
                or proof.image_sha256 != query_digest):
            raise RuntimeError("query focus proof does not identify the captured frame")
        self.query_focus_absent = self.query_focus_absent + 1 if not proof.passed else 0
        self._record({"event": "query-focus", "step": self.index + 1,
                      "file": frame, "passed": proof.passed,
                      "image_sha256": proof.image_sha256})

    def _rearm_lost_search_focus(self, step, frame, query_proof):
        if (step.name != "command-prompt-search" or self.query_focus_absent < 2
                or self.search_result_rearms >= MAX_SEARCH_RESULT_REARMS):
            return False
        focused = self.checkpoints.get("search-focus")
        if self.search_surface is None or focused is None or not focused.passed:
            return False
        menu = self.search_surface(focused.image_name, focused.image_sha256, frame)
        if (menu.fatal or menu.image_name != frame or not menu.image_sha256.strip()
                or menu.image_sha256 != query_proof.image_sha256):
            raise RuntimeError("search menu proof does not identify the captured frame")
        self._record({"event": "query-menu", "step": self.index + 1,
                      "file": frame, "passed": menu.passed,
                      "image_sha256": menu.image_sha256})
        if not menu.passed:
            return False
        # The query was never visibly entered and the Start menu remains open.
        # Repeat only the measured focus click and exact-query checkpoints; no
        # launcher click or acceptance result is inferred from the prior input.
        self._rearm_search_sequence(frame, "search-focus",
                                    "search focus lost after query input", close_menu=False)
        return True

    def _late_start_menu_ready(self, step, frame):
        """Whether an earlier Start click's menu opened while this retry was aiming.

        Start is a toggle, so another click would close that menu. The ordinary
        readiness capture must still prove the menu before the script moves on.
        """
        check = self.checks.get("start-menu")
        if step.name != "start-menu" or self.start_attempts == 1 or check is None:
            return False
        proof = check(frame)
        if not proof.passed:
            return False
        self._require_exact_target_frame(proof, frame, "late Start menu")
        self._record({"event": "late-start-menu", "step": self.index + 1,
                      "file": frame, "image_sha256": proof.image_sha256})
        return True

    def _verified_click(self, step, target, *, skip_if_ready=False, text_edit=False,
                        _rebaseline=0, _arrows_lost=0, _cursor_started_at=None,
                        _cursor_budget=None, _samples_used=0, _settled_sha=None,
                        _busy_wait=False):
        if self.last_capture is None or self.cursor_probe is None:
            raise RuntimeError("verified click requires a prior framebuffer and cursor probe")
        if text_edit and self.text_cursor_probe is None:
            raise RuntimeError("verified text click requires a text cursor probe")
        if (_cursor_started_at is not None
                and self.clock() >= _cursor_started_at + _cursor_budget):
            raise RuntimeError("guest cursor did not settle within bounded time")
        # The prior frame can contain the old cursor inside the target's search region
        # (Start button and search edit are close together). Move without clicking and
        # capture a baseline with the old cursor safely outside that region.
        neutral = neutral_cursor_point(target, self.script.screen)
        travel_started_at = self.clock()
        self.perform(neutral_batches(neutral, self.script.screen))
        travel_seconds = self.clock() - travel_started_at
        prefix = self._step_capture_prefix(step)
        if _rebaseline:
            prefix = f"{prefix}-rebaseline-{_rebaseline}"
        baseline = prefix + "-neutral.ppm"
        self.capture(baseline)
        if step.name == "command-prompt":
            self.search_result_reference = None
            self.search_result_reference_cursor = None
        if step.name == "command-prompt" and not self._search_result_visible(baseline):
            self._rearm_command_prompt_search(baseline)
            return None
        search_edit_baseline = None
        if step.name == "search-focus":
            # Geometry is checked before the click and its visual readiness deadline.
            reflow_deadline = self.clock() + step.wait_seconds
            if self._search_focus_retry_deadline is not None:
                reflow_deadline = min(reflow_deadline, self._search_focus_retry_deadline)
            visible, digest, rect = self._search_edit_visible(baseline)
            if not visible:
                reflow = self._settle_search_edit_reflow(baseline, prefix, reflow_deadline)
                if reflow is None:
                    self._rearm_search_edit(baseline)
                    return None
                baseline, digest, rect = reflow
            search_edit_baseline = (baseline, digest, rect)
            if text_edit:
                left, top, right, bottom = rect
                if not (left + 4 <= target[0] < right - 4
                        and top + 12 < bottom - 4):
                    raise RuntimeError("search edit has no safe click point")
                target = (target[0], top + 12)
        if skip_if_ready:
            if step.name not in self.checks:
                raise RuntimeError("conditional click requires a visual readiness check")
            # The Start menu may already have focused its edit. Its exact
            # insertion caret is stronger evidence than an unmeasurable I-beam
            # over placeholder glyphs. A negative blink is not proof of focus
            # loss, so retry observation briefly before the one-click path.
            for attempt in range(1, SEARCH_FOCUS_PRECHECK_SAMPLES + 1):
                if attempt > 1:
                    self.perform([([], SEARCH_FOCUS_PRECHECK_PAUSE)])
                    baseline = f"{prefix}-focus-precheck-{attempt}.ppm"
                    self.capture(baseline)
                if search_edit_baseline is not None and attempt > 1:
                    visible, digest, rect = self._search_edit_visible(
                        baseline, search_edit_baseline)
                    if not visible:
                        if rect is not None:
                            self._rearm_search_edit(baseline)
                            return None
                        baseline = self._settle_occluded_search_edit(
                            baseline, digest, search_edit_baseline, prefix)
                        if baseline is None:
                            return None
                proof = self.checks[step.name](baseline)
                if proof.fatal:
                    raise RuntimeError(proof.error or "search focus precheck failed")
                if (proof.passed and (proof.image_name != baseline
                                      or not proof.image_sha256.strip())):
                    raise RuntimeError("search focus precheck has no exact frame identity")
                self._record({"event": "focus-precheck", "step": self.index + 1,
                              "attempt": attempt, "passed": proof.passed,
                              "file": baseline, "image_sha256": proof.image_sha256})
                if proof.passed:
                    # The ordinary post-step readiness capture must still
                    # prove focus again before the query can be typed.
                    if step.name == "search-focus":
                        self._search_focus_precheck = (
                            baseline, proof.image_sha256, proof.search_rect)
                    return False
        self._record({"event": "cursor-baseline", "step": self.index + 1,
                      "requested": list(neutral), "file": baseline})
        if (_cursor_started_at is not None
                and self.clock() >= _cursor_started_at + travel_seconds + _cursor_budget):
            raise RuntimeError("guest cursor did not settle within bounded time")
        travel_started_at = self.clock()
        self.perform(pointer_batches(target, self.script.screen))
        travel_seconds += self.clock() - travel_started_at
        # The bound is for the guest to settle, not for our own paced route. One across the
        # screen takes nearly all of it.
        aim_started_at = (self.clock() if _cursor_started_at is None
                          else _cursor_started_at + travel_seconds)
        settle_budget = (_cursor_budget if _cursor_budget is not None
                         else MAX_CURSOR_SETTLE_SECONDS)
        corrections = 0
        stationary_corrections = 0
        candidate = None
        calibration = None
        reference_footprint = None
        low_gain = None
        busy_wait = _busy_wait
        previous_aim = None
        measured_arrow = None
        allow_start_gap = False
        last_off_target = None
        missing_after_off_target = 0
        initial_nulls = 0
        previous_null_sha = None
        result_missed = False
        for attempt in range(1, BUSY_CURSOR_MAX_SAMPLES + 1):
            total_samples = _samples_used + attempt
            if total_samples > BUSY_CURSOR_MAX_SAMPLES or (
                    total_samples > MAX_CURSOR_SAMPLES and not busy_wait):
                raise RuntimeError("guest cursor did not settle within bounded samples")
            if self.clock() > aim_started_at + settle_budget:
                raise RuntimeError("guest cursor did not settle within bounded time")
            name = f"{prefix}-aim-{attempt}.ppm"
            self.capture(name)
            proof = self.cursor_probe(baseline, name, target)
            if step.name == "command-prompt" and not self._search_result_visible(
                    name, allow_hover=True, cursor=proof):
                # One frame can catch the row while its highlight is painted. A result that is
                # gone, or covered, is so in the next frame too.
                if not result_missed:
                    result_missed = True
                    self.perform([([], CURSOR_SHAPE_SETTLE)])
                    continue
                self._rearm_command_prompt_search(name)
                return None
            result_missed = False
            if search_edit_baseline is not None:
                visible, _digest, _rect = self._search_edit_visible(name, search_edit_baseline)
                if not visible:
                    self._rearm_search_edit(name)
                    return None
            hover_arrow = False
            if (not text_edit and proof.position is None and measured_arrow is not None
                    and (step.name != "start-menu"
                         or (proof.footprint is None and proof.achromatic_pixels == 0))):
                prior_name, prior_proof = measured_arrow
                hover_proof = prove_stable_hover_arrow(
                    baseline, prior_name, name, target, prior_proof)
                if hover_proof.position is not None:
                    proof = hover_proof
                    hover_arrow = True
                elif step.name == "command-prompt" and self.hover_result_active:
                    moved = prove_moved_hover_arrow(
                        baseline, prior_name, name, target, prior_proof)
                    if moved.position is not None:
                        proof = moved
                        hover_arrow = True
            text_proof = (self.text_cursor_probe(baseline, previous_aim, name, target)
                          if text_edit and previous_aim is not None else None)
            previous_aim = name
            text_verified = text_proof is not None and text_proof.position is not None
            if text_verified:
                proof = text_proof
            # The recorded arrow has an achromatic outline/fill, while every
            # measured blue busy-animation frame has none. A black I-beam also
            # supplies achromatic ink. Footprint dimensions alone cannot tell
            # a tall busy frame from a pointing cursor.
            pointing = (proof.position is not None and proof.footprint is not None
                        and proof.achromatic_pixels >= MIN_CURSOR_ACHROMATIC_PIXELS)
            if (pointing and not hover_arrow
                    and proof.footprint == HOVER_ARROW_FOOTPRINT):
                measured_arrow = (name, proof)
                allow_start_gap = (step.name == "start-menu" and not busy_wait
                                   and corrections == 0 and proof.position == target
                                   and proof.achromatic_pixels < CORRIDOR_ARROW_ACHROMATIC_PIXELS)
            elif (allow_start_gap and proof.position is None and proof.footprint is None
                  and proof.achromatic_pixels == 0):
                # Keep only the original template through one Start repaint.
                # The null sample still clears stability below. Hover matches
                # must authenticate each new frame and never renew this allowance.
                allow_start_gap = False
            elif not pointing or (step.name == "start-menu"
                                  and proof.footprint != HOVER_ARROW_FOOTPRINT):
                measured_arrow = None
                allow_start_gap = False
            stable = (pointing and (text_verified
                      or (candidate is not None
                          and candidate[1] == proof.footprint
                          and all(abs(new - old) <= CURSOR_JITTER_PIXELS
                                  for old, new in zip(candidate[0], proof.position)))))
            shape_changed = (reference_footprint is not None
                             and proof.footprint != reference_footprint)
            if (not busy_wait and (reference_footprint == CORRIDOR_ARROW_FOOTPRINT
                                   or (reference_footprint is None
                                       and step.name in ("desktop-pointer", "start-menu")))
                    and not pointing and busy_cursor_near_target(
                        proof.position, proof.footprint, proof.achromatic_pixels, target)):
                busy_wait = True
                # A rebaseline keeps the original aim start, so the first
                # busy frame of either epoch grants the same total bound.
                settle_budget = max(settle_budget, BUSY_CURSOR_SETTLE_SECONDS)
                candidate = None
                calibration = None
                # The last correction may land while the arrow is unmeasurable.
                # Admit one fresh bounded correction epoch after busy recovery;
                # busy_wait prevents a second reset under the same deadline.
                corrections = 0
                stationary_corrections = 0
            receipt = {"event": "cursor-aim", "step": self.index + 1,
                       "attempt": attempt, "target": list(target),
                       "position": list(proof.position) if proof.position else None,
                       "footprint": list(proof.footprint) if proof.footprint else None,
                       "achromatic_pixels": proof.achromatic_pixels,
                       "baseline_file": baseline,
                       "file": proof.image_name, "image_sha256": proof.image_sha256}
            if proof.footprint is not None and not pointing:
                receipt["non_pointing_shape"] = True
            if shape_changed:
                receipt["shape_changed"] = True
            if hover_arrow:
                receipt["hover_arrow"] = True
            if busy_wait and not pointing:
                receipt["busy_wait"] = True
                # No movement can be calibrated across an interval where the
                # guest cursor was not a measurable pointing arrow.
                calibration = None
            if stable and shape_changed:
                receipt["shape_adopted"] = True
            self.cursor_receipts.append(receipt)
            self._record(receipt)
            if pointing:
                last_off_target = (proof.image_name, proof.image_sha256,
                                   proof.position, proof.footprint) if not click_target_reached(
                                       step, proof.position, target) else None
                missing_after_off_target = 0
            elif (not busy_wait and proof.position is None and proof.footprint is None
                  and last_off_target is not None):
                missing_after_off_target += 1
                if (missing_after_off_target >= CURSOR_REBASELINE_MISSES
                        and _arrows_lost < MAX_CURSOR_REBASELINES):
                    measured_file, measured_sha, measured_position, measured_footprint = last_off_target
                    self._record({"event": "cursor-rebaseline", "step": self.index + 1,
                                  "prior_baseline_file": baseline,
                                  "last_measured_file": measured_file,
                                  "last_measured_sha256": measured_sha,
                                  "last_measured_position": list(measured_position),
                                  "last_measured_footprint": list(measured_footprint),
                                  "missing_frames": missing_after_off_target})
                    return self._verified_click(
                        step, target, skip_if_ready=skip_if_ready,
                        text_edit=text_edit, _rebaseline=_rebaseline + 1,
                        _arrows_lost=_arrows_lost + 1,
                        _cursor_started_at=aim_started_at,
                        _cursor_budget=settle_budget,
                        _samples_used=total_samples)
            else:
                last_off_target = None
                missing_after_off_target = 0
            # The initial arrow can be lost if the console repaints between
            # the neutral capture and the first aim, or while the busy ring
            # stood in for it. Require three null proofs
            # and two byte-identical, independently identified frames before
            # another neutral recapture, and never spend two on one settled scene.
            # Nothing in the old frames can authorize a correction or button.
            if (step.name in ("desktop-pointer", "start-menu")
                    and _rebaseline < MAX_START_REPAINT_REBASELINES
                    and corrections == 0
                    and proof.position is None and proof.footprint is None):
                try:
                    current_sha = hashlib.sha256(
                        (self.log_path.parent / name).read_bytes()).hexdigest()
                except OSError:
                    current_sha = None
                if (current_sha is not None and proof.image_name == name
                        and proof.image_sha256 == current_sha):
                    initial_nulls += 1
                    if (initial_nulls >= CURSOR_REBASELINE_MISSES
                            and previous_null_sha == current_sha
                            and (_rebaseline == 0
                                 or (_settled_sha is not None
                                     and _settled_sha != current_sha))):
                        self._record({"event": "cursor-rebaseline", "step": self.index + 1,
                                      "prior_baseline_file": baseline,
                                      "stable_frame_file": name,
                                      "stable_frame_sha256": current_sha,
                                      "missing_frames": initial_nulls,
                                      "reason": "initial cursor unmeasurable after repaint"})
                        return self._verified_click(
                            step, target, skip_if_ready=skip_if_ready,
                            text_edit=text_edit, _rebaseline=_rebaseline + 1,
                            _arrows_lost=_arrows_lost,
                            _cursor_started_at=aim_started_at,
                            _cursor_budget=settle_budget,
                            _samples_used=total_samples,
                            _settled_sha=current_sha,
                            _busy_wait=busy_wait)
                    previous_null_sha = current_sha
                else:
                    initial_nulls = 0
                    previous_null_sha = None
            else:
                initial_nulls = 0
                previous_null_sha = None
            # One frame of another shape may be an arrow the guest had half painted.
            # Like the click, the refusal needs the shape twice.
            if busy_wait and stable and not text_verified:
                if reference_footprint is not None:
                    recovered_shapes = (reference_footprint,)
                elif step.name == "start-menu":
                    recovered_shapes = (CORRIDOR_ARROW_FOOTPRINT, HOVER_ARROW_FOOTPRINT)
                else:
                    recovered_shapes = (CORRIDOR_ARROW_FOOTPRINT,)
                if proof.footprint not in recovered_shapes:
                    raise RuntimeError("busy cursor recovered with a different pointing shape")
            if not pointing or not stable:
                # A QMP movement ACK is not proof that the guest consumed every
                # PS/2 packet. Wait for two same-shape, still pointing frames;
                # spinner animation and queued motion use time, not corrections.
                candidate = (proof.position, proof.footprint) if pointing else None
                self.perform([([], CURSOR_SHAPE_SETTLE)])
                continue
            candidate = (proof.position, proof.footprint)
            if (corrections == 0 and reference_footprint is None
                    and low_gain is None):
                low_gain = measured_low_gain(neutral, target, proof.position,
                                             proof.footprint, proof.achromatic_pixels)
                if low_gain is not None and _cursor_started_at is None:
                    settle_budget = max(settle_budget, LOW_GAIN_SETTLE_SECONDS)
            if low_gain is not None and shape_changed and not text_verified:
                raise RuntimeError("low-gain cursor shape changed before click")
            if shape_changed:
                calibration = None
                stationary_corrections = 0
            reference_footprint = proof.footprint
            gain = low_gain if low_gain is not None else 1
            if calibration is not None:
                previous_position, previous_footprint, previous_correction = calibration
                if previous_footprint == proof.footprint:
                    movement = (proof.position[0] - previous_position[0],
                                proof.position[1] - previous_position[1])
                    if any(sent * observed < 0 and abs(observed) > CURSOR_JITTER_PIXELS
                           for sent, observed in zip(previous_correction, movement)):
                        raise RuntimeError("guest cursor moved opposite the correction")
                    requested = sum(axis * axis for axis in previous_correction)
                    observed = sum(sent * moved for sent, moved
                                   in zip(previous_correction, movement))
                    if low_gain is None:
                        if max(map(abs, movement)) <= CURSOR_JITTER_PIXELS:
                            stationary_corrections += 1
                            if stationary_corrections >= 2:
                                raise RuntimeError(
                                    "guest cursor made no visible progress after two corrections")
                        else:
                            stationary_corrections = 0
                    if low_gain is not None:
                        if (max(map(abs, movement)) <= CURSOR_JITTER_PIXELS
                                or observed <= 0):
                            raise RuntimeError("low-gain cursor made no progress")
                        axis_gains = [moved / sent for sent, moved
                                      in zip(previous_correction, movement)
                                      if abs(sent) >= 8]
                        if (any(axis_gain <= 0 for axis_gain in axis_gains)
                                or (len(axis_gains) == 2
                                    and abs(axis_gains[0] - axis_gains[1])
                                    > max(0.05, low_gain * 0.3))):
                            raise RuntimeError("low-gain cursor movement disagrees by axis")
                    if observed > 0 and max(map(abs, movement)) > CURSOR_JITTER_PIXELS:
                        gain = observed / requested
                        if low_gain is not None:
                            if not 0.05 <= gain <= 0.75:
                                raise RuntimeError("low-gain cursor response changed unexpectedly")
                            low_gain = gain
                calibration = None
            if self.clock() > aim_started_at + settle_budget:
                raise RuntimeError("guest cursor did not settle within bounded time")
            if click_target_reached(step, proof.position, target):
                if step.name == "command-prompt" and self.pointer_masked_active:
                    # A measured arrow can temporarily cover the result glyphs.
                    # Continue observing under the same bound; only a fresh
                    # selected-row or exact OCR proof may authorize the click.
                    self.perform([([], CURSOR_SHAPE_SETTLE)])
                    continue
                if (step.name in ("start-menu", "search-focus")
                        and self._search_focus_retry_deadline is not None
                        and self.clock() + CLICK_HOLD + BUTTON_PAUSE
                        > self._search_focus_retry_deadline):
                    raise RuntimeError("search focus retry pointer settled after original deadline")
                if self._command_prompt_retry_expired(CLICK_HOLD + BUTTON_PAUSE):
                    raise RuntimeError("Command Prompt recovery exceeded original deadline")
                if self._late_start_menu_ready(step, name):
                    return False
                track_start = (step.name == "start-menu" and self.start_attempts == 1
                               and self.start_dispatch_receiver is not None
                               and step.readiness_poll_seconds is not None
                               and len(step.actions) == 1
                               and step.actions[0][0] == VERIFIED_POINTER_ACTION
                               and self._command_prompt_retry_deadline is None
                               and self._search_focus_retry_deadline is None)
                track_prompt = (step.name == "command-prompt"
                                and self.command_prompt_click_receiver is not None)
                click_start = self._serial_position() if track_start or track_prompt else None
                if step.name == "start-menu" and self.start_menu_pending is not None:
                    self._start_click_from = self._serial_position()
                if track_start:
                    remaining = BUSY_CURSOR_SETTLE_SECONDS - (self.clock() - aim_started_at)
                self.perform(held_click_batches())
                click_end = self._serial_position() if click_start is not None else None
                if track_start and click_end is not None and remaining > 0:
                    self._start_click = (click_start, click_end, proof.position, remaining)
                if track_prompt and click_end is not None:
                    self._command_prompt_click = (click_start, click_end, proof.position)
                if step.name == "command-prompt":
                    # A newly proved target click owns its own visual result wait.
                    self._command_prompt_retry_deadline = None
                return True
            correction_limit = (LOW_GAIN_MAX_CORRECTIONS if low_gain is not None
                                else MAX_CURSOR_CORRECTIONS)
            if corrections == correction_limit:
                raise RuntimeError("guest cursor missed target after bounded correction")
            if low_gain is None:
                correction = bounded_cursor_correction(proof.position, target, gain)
            else:
                stage_limit = (LOW_GAIN_FIRST_CORRECTION if corrections == 0
                               else LOW_GAIN_CORRECTION)
                correction = bounded_cursor_correction(
                    proof.position, target, gain, stage_limit, LOW_GAIN_PREDICTED_STEP)
            self.perform(relative_pointer_batches(*correction))
            corrections += 1
            if low_gain is not None:
                self._record({"event": "cursor-low-gain-correction",
                              "step": self.index + 1, "correction": corrections,
                              "requested": list(correction), "measured_gain": round(gain, 4)})
            calibration = (proof.position, proof.footprint, correction)
            candidate = None
        raise RuntimeError("guest cursor did not settle within bounded samples")

    def _fail(self, step, what, error):
        self.failures += 1
        self.last_failure = {"step": self.index + 1, "name": step.name,
                             "what": what, "error": str(error)}
        self._record({"event": "error", "step": self.index + 1, "name": step.name,
                      "what": what, "error": str(error)})

    def summary(self):
        return (f"{self.index}/{len(self.script.steps)} interaction steps completed, "
                f"{self.failures} input/capture/checkpoint errors")

    def _command_prompt_retry_expired(self, delay=0):
        return (self._command_prompt_retry_deadline is not None
                and self.clock() + delay >= self._command_prompt_retry_deadline)

    def _serial_position(self):
        try:
            return self.serial_offset() if self.serial_offset is not None else None
        except OSError:
            return None

    def _record(self, entry):
        entry = {"elapsed_seconds": round(self.clock() - (self.armed_at or 0), 2), **entry}
        if self.serial_offset is not None:
            entry["serial_bytes"] = self._serial_position()
        try:
            with self.log_path.open("a") as log:
                log.write(json.dumps(entry) + "\n")
        except OSError:
            pass
