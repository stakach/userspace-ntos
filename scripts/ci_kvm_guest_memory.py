"""Read the guest's memory during a boot, and keep it after one whose interaction went wrong.

QEMU maps that memory from a file, so another process can read it without stopping the guest. A
rare failure leaves its cause in guest memory only, and once QEMU has stopped the file holds the
guest exactly as it was.
"""

from array import array
import mmap
from pathlib import Path
import subprocess

GUEST_MEMORY = Path("/dev/shm/native-kvm-guest-memory")
# q35 puts memory above the device hole when the guest has this much, and then 2 GiB below it.
SPLIT_MEMORY = 0xb0000000
LOW_MEMORY_END = 2 << 30
HIGH_MEMORY_START = 4 << 30
PAGE = 4096
# Physical address bits of a page table entry.
FRAME = 0xffffffffff000
PRESENT, LARGE = 1, 0x80
# Compressing 3 GiB takes seconds. More than this means that the runner is in trouble.
COMPRESSION_SECONDS = 300


def file_offset(physical, size):
    """Where the guest's physical address is in a memory file of `size` bytes, or None."""
    low = LOW_MEMORY_END if size >= SPLIT_MEMORY else size
    if physical < low:
        return physical
    offset = physical - HIGH_MEMORY_START + low
    return offset if low <= offset < size else None


class GuestMemory:
    """Guest memory by virtual address, through the guest's own page tables."""

    def __init__(self, memory):
        self.memory = memory

    @classmethod
    def open(cls, path):
        with path.open("rb") as file:
            return cls(mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ))

    def _translate(self, space, address):
        """The file offset of `address` in the address space whose top table is `space`."""
        table = space & FRAME
        for shift in (39, 30, 21, 12):
            at = file_offset(table + 8 * (address >> shift & 511), len(self.memory))
            if at is None:
                return None
            entry = int.from_bytes(self.memory[at:at + 8], "little")
            if not entry & PRESENT:
                return None
            table = entry & FRAME
            if shift in (30, 21) and entry & LARGE:
                break
        inside = (1 << shift) - 1
        return file_offset(table & ~inside | address & inside, len(self.memory))

    def read(self, space, address, limit):
        """The bytes from `address` up, at most `limit`, to the first page not mapped."""
        data, end = bytearray(), address + limit
        while address < end and (at := self._translate(space, address)) is not None:
            count = min(PAGE - address % PAGE, end - address)
            data += self.memory[at:at + count]
            address += count
        return bytes(data)

    def words(self, space, address, limit):
        """The same in words of eight bytes."""
        data = self.read(space, address, limit)
        return array("Q", data[:len(data) & ~7])


def interaction_failed(interaction, steps):
    """Whether a requested interaction ended without completing all of its steps."""
    return interaction is not None and (interaction.failures > 0 or interaction.index < steps)


def save_guest_memory(memory, destination, run=subprocess.run):
    """Compress `memory` into `destination`. A failure is reported, but does not change the verdict."""
    destination.unlink(missing_ok=True)
    try:
        run(["zstd", "-q", "-T0", "-3", str(memory), "-o", str(destination)],
            check=True, timeout=COMPRESSION_SECONDS)
    except (OSError, subprocess.SubprocessError) as error:
        destination.unlink(missing_ok=True)
        print(f"Guest memory not kept: {error}", flush=True)
        return False
    print(f"Guest memory kept: {destination.name}, {destination.stat().st_size >> 20} MiB", flush=True)
    return True
