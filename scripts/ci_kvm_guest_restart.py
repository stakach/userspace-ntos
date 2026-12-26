"""Tell a restart the guest asked for from one it fell into.

QEMU reports a triple fault and a requested reset alike. The kernel's own log separates them:
before it resets the machine it records that the registry and the volumes were written.
"""

import re
import time

# `Script.end` of a profile whose last step restarts the guest.
GUEST_RESTART = "guest-restart"
LOG_SETTLE_SECONDS = 10  # the log ring is drained on the host, behind the stopped guest
_STATUS_OK = rb"status=(?:0x){1,2}0+\r?\n"
_SEQUENCE = tuple(re.compile(rb"(?:^|[\r\n])\[shutdown\] " + event + rb" " + _STATUS_OK)
                  for event in (rb"requested value=1", rb"registry-flushed value=0",
                                rb"volumes-flushed value=0", rb"stop value=1"))


def orderly_restart(serial):
    """Whether the log shows a whole requested restart, in order."""
    offset = 0
    for record in _SEQUENCE:
        match = record.search(serial, offset)
        if match is None:
            return False
        offset = match.end() - 1  # a record may start at the newline that ended the last one
    return True


def await_orderly_restart(read_serial, clock=time.monotonic, sleep=time.sleep):
    """`orderly_restart` of a stopped guest whose last log lines may still be on their way."""
    deadline = clock() + LOG_SETTLE_SECONDS
    while not orderly_restart(read_serial()):
        if clock() >= deadline:
            return False
        sleep(0.5)
    return True
