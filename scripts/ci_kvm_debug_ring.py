"""Copy the kernel's debug output from a ring in guest memory into the serial log.

A kernel built with `debug-ring` announces the ring once on its debug port and then writes no
more to the port, where every byte costs a VM exit. QEMU backs guest memory with a shared file,
so this process reads the ring without stopping the guest. The layout is in rust-micro's
`debug_ring.rs`: a count of all bytes ever written, and one page later the bytes.

Each copy also records when it ran and where the log ended, so a pause in the log can be found
and placed in time.
"""

import mmap
import re
import threading
import time

HEADER_BYTES = 4096
ANNOUNCEMENT = re.compile(rb"^\[debug-ring\] paddr=0x([0-9a-f]{16}) bytes=([0-9]+)\n", re.M)
POLL_SECONDS = 0.05
# q35 maps guest memory from file offset zero up to here at the least.
LOW_MEMORY_END = 2 << 30


def guest_memory_arguments(path, size):
    """The QEMU arguments that keep all guest memory in the file `path`.

    QEMU aligns a file mapping to the file system's page size. Huge pages need 2 MiB.
    """
    return ["-object",
            f"memory-backend-file,id=guest-memory,size={size},mem-path={path},share=on,align=2M",
            "-machine", "memory-backend=guest-memory"]


class DebugRingLog:
    """Append ring output to `output`, the descriptor that QEMU's port output also goes to."""

    def __init__(self, memory_path, log_path, output, times, clock=time.monotonic):
        self.memory_path, self.log_path, self.output = memory_path, log_path, output
        self.times, self.clock, self.started = times, clock, clock()
        self.memory = None
        self.base = self.size = self.copied = self.lost = 0
        self.error = None
        self.stopping = threading.Event()
        self.thread = threading.Thread(target=self._run, name="debug-ring", daemon=True)

    def _find(self):
        found = ANNOUNCEMENT.search(self.log_path.read_bytes())
        if found is None:
            return False
        base, size = int(found[1], 16), int(found[2])
        if base + HEADER_BYTES + size > LOW_MEMORY_END:
            raise ValueError(f"address {base:#x} is not in low memory")
        with self.memory_path.open("rb") as file:
            self.memory = mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ)
        if base + HEADER_BYTES + size > len(self.memory):
            raise ValueError(f"address {base:#x} is outside guest memory")
        self.base, self.size = base, size
        return True

    def _written(self):
        return int.from_bytes(self.memory[self.base:self.base + 8], "little")

    def copy(self):
        """Append everything written since the last call."""
        if self.memory is None and not self._find():
            return
        written = self._written()
        if written == self.copied:
            return
        start = max(self.copied, written - self.size)
        first = self.base + HEADER_BYTES
        at, count = start % self.size, written - start
        tail = min(count, self.size - at)
        data = (self.memory[first + at:first + at + tail]
                + self.memory[first:first + count - tail])
        # Bytes the guest replaced while they were being copied are lost too.
        kept = min(max(start, self._written() - self.size), written)
        self.lost += kept - self.copied
        self.output.write(data[kept - start:])
        self.output.flush()
        self.times.write(f"{self.clock() - self.started:.2f} {self.output.tell()}\n")
        self.times.flush()
        self.copied = written

    def _run(self):
        try:
            while not self.stopping.wait(POLL_SECONDS):
                self.copy()
        except (OSError, ValueError) as error:
            self.error = str(error)

    def start(self):
        self.thread.start()

    def stop(self):
        """Copy the rest once the guest no longer runs."""
        self.stopping.set()
        self.thread.join()
        if self.error is None:
            try:
                self.copy()
            except (OSError, ValueError) as error:
                self.error = str(error)

    def failure(self):
        """Why the log is not the guest's whole output, or None."""
        if self.error is not None:
            return f"guest debug ring is unreadable: {self.error}"
        if self.memory is None:
            return "guest debug ring was never announced"
        if self.lost:
            return f"guest debug ring lost {self.lost} bytes"
        return None

    def close(self):
        if self.memory is not None:
            self.memory.close()
