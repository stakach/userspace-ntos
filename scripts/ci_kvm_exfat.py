"""Put files on an exFAT volume image, and read them, without a mount.

The layout is that of Microsoft's exFAT specification. `mkfs.exfat` makes the volume.
"""

import struct

ENTRY = 32
BITMAP, FILE, STREAM, NAME = 0x81, 0x85, 0xC0, 0xC1
NO_FAT_CHAIN = 0x02
ALLOCATION_POSSIBLE = 0x01
END_OF_CHAIN = 0xFFFFFFFF
NAME_UNITS = 15
# 2026-12-28 02:00:00 UTC
WRITTEN = (2026 - 1980) << 25 | 12 << 21 | 28 << 16 | 2 << 11
UTC = 0x80


def _rotate(total, byte):
    return ((total << 15 | total >> 1) + byte) & 0xFFFF


def set_checksum(entries):
    total = 0
    for index, byte in enumerate(entries):
        if index not in (2, 3):  # the checksum itself
            total = _rotate(total, byte)
    return total


def name_hash(name):
    total = 0
    for byte in name.upper().encode("utf-16-le"):
        total = _rotate(total, byte)
    return total


def file_entries(name, cluster, size):
    """The directory entries of a file whose clusters follow each other."""
    units = name.encode("utf-16-le")
    count = -(-len(name) // NAME_UNITS)
    entries = bytearray(struct.pack(
        "<BBHHHIIIBBBBB7x", FILE, 1 + count, 0, 0x20, 0, WRITTEN, WRITTEN, WRITTEN,
        0, 0, UTC, UTC, UTC))
    entries += struct.pack("<BBxBHHQ4xIQ", STREAM, ALLOCATION_POSSIBLE | NO_FAT_CHAIN,
                           len(name), name_hash(name), 0, size, cluster, size)
    for index in range(count):
        part = units[index * NAME_UNITS * 2:(index + 1) * NAME_UNITS * 2]
        entries += struct.pack("<BB30s", NAME, 0, part)
    struct.pack_into("<H", entries, 2, set_checksum(entries))
    return bytes(entries)


class Volume:
    def __init__(self, image, start=0):
        """`image` is a binary file; the volume begins at byte `start`."""
        self.image, self.start = image, start
        boot = self._read(0, 512)
        if boot[3:11] != b"EXFAT   ":
            raise ValueError("not an exFAT volume")
        fat, _, heap, self.clusters, self.root = struct.unpack_from("<5I", boot, 80)
        self.sector = 1 << boot[108]
        self.cluster = self.sector << boot[109]
        self.fat, self.heap = fat * self.sector, heap * self.sector

    def _read(self, offset, size):
        self.image.seek(self.start + offset)
        return self.image.read(size)

    def _write(self, offset, data):
        self.image.seek(self.start + offset)
        self.image.write(data)

    def _at(self, cluster):
        if not 2 <= cluster < self.clusters + 2:
            raise ValueError(f"cluster {cluster} is outside the volume")
        return self.heap + (cluster - 2) * self.cluster

    def _chain(self, cluster):
        for _ in range(self.clusters):
            yield cluster
            cluster, = struct.unpack("<I", self._read(self.fat + cluster * 4, 4))
            if cluster == END_OF_CHAIN:
                return
        raise ValueError("a cluster chain has no end")

    def _root_entries(self):
        """Each entry of the root directory with its place."""
        for cluster in self._chain(self.root):
            data = self._read(self._at(cluster), self.cluster)
            for offset in range(0, self.cluster, ENTRY):
                yield self._at(cluster) + offset, data[offset:offset + ENTRY]

    def read_file(self, name):
        """The contents of a file in the root directory; `None` when it is not there."""
        entries = [entry for _, entry in self._root_entries()]
        for index, entry in enumerate(entries):
            if entry[0] != FILE:
                continue
            whole = b"".join(entries[index:index + 1 + entry[1]])
            stream, names = whole[ENTRY:2 * ENTRY], whole[2 * ENTRY:]
            units = b"".join(names[at + 2:at + ENTRY] for at in range(0, len(names), ENTRY))
            found = units[:stream[3] * 2].decode("utf-16-le")
            if found.upper() != name.upper():
                continue
            if struct.unpack_from("<H", whole, 2)[0] != set_checksum(whole):
                raise ValueError(f"the entries of {name} have a wrong checksum")
            valid, first, size = struct.unpack_from("<Q4xIQ", stream, 8)
            if size == 0:
                return b""
            count = -(-size // self.cluster)
            clusters = (range(first, first + count) if stream[1] & NO_FAT_CHAIN
                        else self._chain(first))
            data = b"".join(self._read(self._at(at), self.cluster) for at in clusters)
            return data[:valid] + bytes(size - valid)
        return None

    def add_file(self, name, data):
        """Add a file that is not there yet to the root directory."""
        count = -(-len(data) // self.cluster)
        bitmap_at = next(self._at(struct.unpack_from("<I", entry, 20)[0])
                         for _, entry in self._root_entries() if entry[0] == BITMAP)
        bitmap = bytearray(self._read(bitmap_at, (self.clusters + 7) // 8))
        used = lambda bit: bitmap[bit // 8] >> bit % 8 & 1
        first = next(at for at in range(self.clusters - count)
                     if not any(used(bit) for bit in range(at, at + count)))
        for bit in range(first, first + count):
            bitmap[bit // 8] |= 1 << bit % 8
        entries = file_entries(name, first + 2, len(data))
        end = next(at for at, entry in self._root_entries() if entry[0] == 0)
        if (end - self.heap) % self.cluster + len(entries) > self.cluster:
            raise ValueError("the root directory is full")
        self._write(self._at(first + 2), data)
        self._write(bitmap_at, bitmap)
        self._write(end, entries)
