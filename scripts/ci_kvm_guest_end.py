"""Tell an end the guest asked for from one it fell into.

A stopped QEMU looks the same after a triple fault, a requested reset and a power off. The
kernel's own log shows what was asked for, and that the registry and the volumes were written
first. A guest whose power goes cannot log that, so QEMU's trace has to show the request.
"""

import re
import time

# `Script.end` of a profile whose last step ends the guest.
GUEST_RESTART = "guest-restart"
GUEST_POWER_OFF = "guest-power-off"
LOG_SETTLE_SECONDS = 10  # the log ring is drained on the host, behind the stopped guest
# QEMU logs a shutdown request to its stderr, or to its `-D` file when it has one. A reset,
# wanted or not, takes another path.
POWER_OFF_TRACE_ARGUMENTS = ("-trace", "enable=qemu_system_shutdown_request")
_POWER_OFF_TRACE = re.compile(rb"(?:^|[\r\n])[^\r\n]*\bqemu_system_shutdown_request reason=6\b")
HOST_LOG_TAIL_BYTES = 1 << 20  # the request is QEMU's last act; an interrupt trace can be huge
_STATUS_OK = rb"status=(?:0x){1,2}0+\r?\n"


def _records(*events):
    return tuple(re.compile(rb"(?:^|[\r\n])\[shutdown\] " + event + rb" " + _STATUS_OK)
                 for event in events)


_WRITTEN = (rb"registry-flushed value=0", rb"volumes-flushed value=0", rb"power-devices value=\d+")
_SEQUENCES = {
    GUEST_RESTART: _records(rb"requested value=1", *_WRITTEN, rb"stop value=1"),
    # A halt switches the power off too, unless the machine cannot.
    GUEST_POWER_OFF: _records(rb"requested value=[02]", *_WRITTEN),
}
GUEST_ENDS = tuple(_SEQUENCES)


def orderly_end(end, serial, host_log=b""):
    """Whether the logs show a whole requested `end`, in order."""
    offset = 0
    for record in _SEQUENCES[end]:
        match = record.search(serial, offset)
        if match is None:
            return False
        offset = match.end() - 1  # a record may start at the newline that ended the last one
    return end != GUEST_POWER_OFF or _POWER_OFF_TRACE.search(host_log) is not None


def host_log(*paths):
    """The ends of the files QEMU may have logged to, one after the other."""
    logs = []
    for path in paths:
        if path.is_file():
            with path.open("rb") as stream:
                size = stream.seek(0, 2)
                stream.seek(max(0, size - HOST_LOG_TAIL_BYTES))
                logs.append(stream.read())
    return b"\n".join(logs)


def await_orderly_end(end, read_serial, read_host_log, clock=time.monotonic, sleep=time.sleep):
    """`orderly_end` of a stopped guest whose last log lines may still be on their way."""
    deadline = clock() + LOG_SETTLE_SECONDS
    while not orderly_end(end, read_serial(), read_host_log()):
        if clock() >= deadline:
            return False
        sleep(0.5)
    return True
