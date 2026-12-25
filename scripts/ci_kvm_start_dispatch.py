"""Guest log evidence of a Start request: its queue delay, and whether its menu is still opening."""

import re

if __package__:
    from .ci_kvm_click_evidence import _snapshot_lines, click_snapshot
else:
    from ci_kvm_click_evidence import _snapshot_lines, click_snapshot


_SELECTED = ("[user-callback-mouse-route] phase=selected "
             "dispatch/callback/pi/pid/pgen/tid/badge/hwnd/owner-known/owner-pi/msg/wparam/lparam=")
_RETURNED = ("[user-callback-mouse-route] phase=returned "
             "dispatch/callback/pi/pid/pgen/tid/hwnd/msg/result/status=")
_REQUEST = "[start-menu-phase] request pi/pgen/tid/tgen/badge/hwnd/dispatch/now-100ns="
_POSITION = ("[start-menu-phase] position pi/pgen/tid/tgen/source-hwnd/positioned-hwnd/"
             "request-dispatch/position-dispatch/request-100ns/position-100ns/elapsed-ms=")


def _record(line, prefix, count):
    fields = line.removeprefix(prefix).split("/")
    if (not line.startswith(prefix) or len(fields) != count
            or not all(re.fullmatch(r"0x[0-9a-fA-F]{1,16}|[0-9]{1,20}", f) for f in fields)):
        return None
    return tuple(int(f, 16 if f.startswith("0x") else 10) for f in fields)


def start_menu_pending(log_path, click_start, observed_through):
    """Whether Explorer took this click's Start request and has not positioned its menu yet."""
    requested = None
    positioned = set()
    for _, line in _snapshot_lines(log_path, click_start, observed_through) or ():
        if (request := _record(line, _REQUEST, 8)) is not None:
            requested = request[6]
        elif (position := _record(line, _POSITION, 11)) is not None:
            positioned.add(position[6])
    return requested is not None and requested not in positioned


def prove_start_dispatch(log_path, click_start, click_end, observed_through, position):
    """Join the click, WM_MOUSEACTIVATE, published button MSG and Start request.

    The activated child receives the button. Its activation wParam identifies
    the top-level tray that receives the menu request. A prior desktop click
    may publish its own unrelated messages after this click.
    """
    snapshot = click_snapshot(log_path, click_start, click_end, observed_through, position)
    if snapshot is None:
        return None
    lines, _, reads, messages = snapshot
    downs = [msg for msg in messages if msg["message"] == 0x201
             and (msg["x"], msg["y"]) == tuple(position)]
    if len(downs) != 1:
        return None
    down = downs[0]
    if down["wparam"] != 1 or not down["hwnd"] or not down["time"]:
        return None

    selected = returned = request = None
    for offset, line in lines:
        if offset < click_start:
            continue
        if line.startswith("[start-menu-phase] request"):
            values = _record(line, _REQUEST, 8)
            if request or not values or not all(values):
                return None
            request = offset, values
        elif line.startswith("[user-callback-mouse-route]"):
            selection = line.startswith(_SELECTED)
            values = _record(line, _SELECTED, 13) if selection else _record(line, _RETURNED, 10)
            if not values:
                return None
            if values[0] != down["dispatch"]:
                continue
            if selection:
                if selected:
                    return None
                selected = offset, values
            else:
                if returned:
                    return None
                returned = offset, values

    if not (selected and returned and request
            and reads[0][0] < selected[0] < returned[0] < down["offset"] < request[0]):
        return None
    dispatch, callback, pi, pid, pgen, tid, badge, hwnd, known, owner, msg, tray, hit = selected[1]
    if (not all((callback, pid, dispatch))
            or (pi, tid, badge, hwnd) != (down["pi"], down["tid"], down["badge"], down["hwnd"])
            or (known, owner, msg, hit) != (1, pi, 0x21, 0x02010001)
            or returned[1] != (dispatch, callback, pi, pid, pgen, tid, hwnd, msg, 1, 0)):
        return None
    rpi, generation, thread, tgen, rbadge, source, child, now = request[1]
    if (rpi, generation, thread, rbadge, source) != (pi, pgen, tid, badge, tray) or child <= dispatch:
        return None
    # MSG.time is a DWORD tick count. Never infer a wrapped interval.
    ticks = now // 10000
    if not down["time"] < ticks <= 0xffffffff:
        return None
    return {"delay_ms": ticks - down["time"], "dispatch": child,
            "down_dispatch": dispatch, "callback": callback, "pi": pi, "pid": pid,
            "pgen": pgen, "tid": tid, "tgen": tgen, "badge": badge,
            "hwnd": hwnd, "tray": tray, "request_offset": request[0]}
