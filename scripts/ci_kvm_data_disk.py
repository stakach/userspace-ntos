#!/usr/bin/env python3
"""Make a second disk for the guest: one partition that holds one text file."""

import argparse
import struct
import subprocess
import tempfile
from pathlib import Path

try:
    from .ci_kvm_exfat import Volume
except ImportError:
    from ci_kvm_exfat import Volume

SECTOR = 512
PARTITION_START = 2048
PARTITION_SECTORS = 64 * 1024 * 1024 // SECTOR
DISK_SIGNATURE = 0x4E54_4653
# Both NTFS and exFAT.
PARTITION_TYPE = 0x07
PROOF_FILE = "proof.txt"
PROOF_TEXT = "This line was read from the second disk"
PROOF_FILE_SIZE = len(PROOF_TEXT) + len("\r\n")
# What the guest writes with `echo`.
WRITTEN_FILE = "written.txt"
WRITTEN_TEXT = "This line was written by the guest"


def partition_table(start, sectors):
    """An MBR with a signature and one partition."""
    sector = bytearray(SECTOR)
    struct.pack_into("<I", sector, 0x1B8, DISK_SIGNATURE)
    beyond_chs = bytes((0xFE, 0xFF, 0xFF))
    sector[0x1BE:0x1CE] = struct.pack(
        "<B3sB3sII", 0, beyond_chs, PARTITION_TYPE, beyond_chs, start, sectors)
    sector[0x1FE:0x200] = b"\x55\xAA"
    return bytes(sector)


def format_ntfs(volume, proof):
    subprocess.run(["mkntfs", "--force", "--quick", "--quiet", "--label", "PROOF",
                    "--sector-size", str(SECTOR), "--partition-start", str(PARTITION_START),
                    "--heads", "255", "--sectors-per-track", "63", str(volume)], check=True)
    with tempfile.NamedTemporaryFile() as text:
        text.write(proof)
        text.flush()
        subprocess.run(["ntfscp", "--force", "--quiet", str(volume), text.name, PROOF_FILE],
                       check=True)


def format_exfat(volume, proof):
    subprocess.run(["mkfs.exfat", "--volume-label=PROOF", str(volume)], check=True)
    with volume.open("r+b") as image:
        Volume(image).add_file(PROOF_FILE, proof)
    subprocess.run(["fsck.exfat", "--repair-no", str(volume)], check=True)


FORMATS = {"ntfs": format_ntfs, "exfat": format_exfat}


def make_disk(path, file_system):
    with tempfile.TemporaryDirectory() as directory:
        volume = Path(directory) / "volume.img"
        with volume.open("wb") as image:
            image.truncate(PARTITION_SECTORS * SECTOR)
        FORMATS[file_system](volume, f"{PROOF_TEXT}\r\n".encode("ascii"))
        with path.open("wb") as disk:
            disk.write(partition_table(PARTITION_START, PARTITION_SECTORS))
            disk.seek(PARTITION_START * SECTOR)
            disk.write(volume.read_bytes())


def check_written(path):
    """Read what the guest wrote to an exFAT disk, with the guest gone."""
    with path.open("rb") as disk:
        volume = Volume(disk, PARTITION_START * SECTOR)
        expected = {PROOF_FILE: PROOF_TEXT, WRITTEN_FILE: WRITTEN_TEXT}
        for name, text in expected.items():
            found = volume.read_file(name)
            if found != f"{text}\r\n".encode("ascii"):
                raise SystemExit(f"{name} on the data disk holds {found!r}")
            print(f"{name} on the data disk is complete")


def qemu_arguments(path):
    """Attach the disk behind the boot disk on the controller that `run_specs.sh` names."""
    return ["-drive", f"format=raw,file={path},if=none,id=datadisk",
            "-device", "ide-hd,drive=datadisk,bus=ahci0.1"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file-system", choices=FORMATS, default="ntfs")
    parser.add_argument("--check-written", action="store_true",
                        help="check the files on the disk instead of making it")
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    if args.check_written:
        check_written(args.path)
    else:
        make_disk(args.path, args.file_system)


if __name__ == "__main__":
    main()
