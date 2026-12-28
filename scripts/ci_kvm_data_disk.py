#!/usr/bin/env python3
"""Make a second disk for the guest: one NTFS partition that holds one text file."""

import argparse
import struct
import subprocess
import tempfile
from pathlib import Path

SECTOR = 512
PARTITION_START = 2048
PARTITION_SECTORS = 64 * 1024 * 1024 // SECTOR
DISK_SIGNATURE = 0x4E54_4653
NTFS_PARTITION_TYPE = 0x07
PROOF_FILE = "proof.txt"
PROOF_TEXT = "This line was read from an NTFS volume"
PROOF_FILE_SIZE = len(PROOF_TEXT) + len("\r\n")


def partition_table(start, sectors):
    """An MBR with a signature and one NTFS partition."""
    sector = bytearray(SECTOR)
    struct.pack_into("<I", sector, 0x1B8, DISK_SIGNATURE)
    beyond_chs = bytes((0xFE, 0xFF, 0xFF))
    sector[0x1BE:0x1CE] = struct.pack(
        "<B3sB3sII", 0, beyond_chs, NTFS_PARTITION_TYPE, beyond_chs, start, sectors)
    sector[0x1FE:0x200] = b"\x55\xAA"
    return bytes(sector)


def make_disk(path):
    with tempfile.TemporaryDirectory() as directory:
        volume = Path(directory) / "volume.img"
        with volume.open("wb") as image:
            image.truncate(PARTITION_SECTORS * SECTOR)
        subprocess.run(["mkntfs", "--force", "--quick", "--quiet", "--label", "PROOF",
                        "--sector-size", str(SECTOR), "--partition-start", str(PARTITION_START),
                        "--heads", "255", "--sectors-per-track", "63", str(volume)], check=True)
        text = Path(directory) / PROOF_FILE
        text.write_bytes(f"{PROOF_TEXT}\r\n".encode("ascii"))
        subprocess.run(["ntfscp", "--force", "--quiet", str(volume), str(text), PROOF_FILE],
                       check=True)
        with path.open("wb") as disk:
            disk.write(partition_table(PARTITION_START, PARTITION_SECTORS))
            disk.seek(PARTITION_START * SECTOR)
            disk.write(volume.read_bytes())


def qemu_arguments(path):
    """Attach the disk behind the boot disk on the controller that `run_specs.sh` names."""
    return ["-drive", f"format=raw,file={path},if=none,id=datadisk",
            "-device", "ide-hd,drive=datadisk,bus=ahci0.1"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    make_disk(parser.parse_args().path)


if __name__ == "__main__":
    main()
