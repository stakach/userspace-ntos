#!/usr/bin/env python3
"""Make a second disk or a disc for the guest: it holds one text file, a disc also a program."""

import argparse
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

try:
    from .ci_kvm_exfat import Volume
    from .ci_kvm_ext2 import Ext2Volume
    from .ci_kvm_fat import FatVolume
    from .ci_kvm_qmp_control import DISC_DRIVE
except ImportError:
    from ci_kvm_exfat import Volume
    from ci_kvm_ext2 import Ext2Volume
    from ci_kvm_fat import FatVolume
    from ci_kvm_qmp_control import DISC_DRIVE

SECTOR = 512
PARTITION_START = 2048
PARTITION_SECTORS = 64 * 1024 * 1024 // SECTOR
DISK_SIGNATURE = 0x4E54_4653
# NTFS and exFAT share one; FAT32 with LBA has its own.
PARTITION_TYPES = {"ntfs": 0x07, "exfat": 0x07, "fat": 0x0C, "ext2": 0x83}
PROOF_FILE = "proof.txt"
PROOF_TEXT = "This line was read from the second disk"
PROOF_FILE_SIZE = len(PROOF_TEXT) + len("\r\n")
DRIVE_EVENTS = ("ide_atapi_cmd_packet", "ide_atapi_cmd_error", "ahci_reset_port")
# The disc that replaces the first one while the guest runs.
SECOND_DISC_FILE = "changed.txt"
SECOND_DISC_TEXT = "This line was read after the disc was changed"
SECOND_DISC_FILE_SIZE = len(SECOND_DISC_TEXT) + len("\r\n")
# The program of tests/native/filter_probe and what it prints when all is well.
FILTER_PROBE = "filter_probe.exe"
FILTER_PROBE_TEXT = "The filter stopped datagrams and streams"
# What the guest writes with `echo`.
WRITTEN_FILE = "written.txt"
WRITTEN_TEXT = "This line was written by the guest"
# The guest copies this one with reads and writes that name no position, a few hundred bytes at a
# time, so each has to go on where the last one ended. With its last line end it is a whole number
# of sectors: the image's exfat.sys writes a last part of a sector from a 4 KiB block it read
# before the sectors in front were written, and so puts the old contents back over them.
LONG_FILE = "long.txt"
LONG_TEXT = "\r\n".join(
    f"This is line {line:03} of the long file".ljust(62, ".") for line in range(1, 33))
COPIED_FILE = "copied-under-a-long-name.txt"
# A program the guest runs from the boot disk and then from its own copy on this disk. Its size is
# a whole number of sectors too.
PROGRAM_FILE = "hostname.exe"
PROGRAM_OUTPUT = "here.txt"
COPIED_PROGRAM_OUTPUT = "there.txt"
PROGRAM_COMMANDS = (
    f"copy c:\\windows\\system32\\{PROGRAM_FILE} d:\\",
    f"c:\\windows\\system32\\{PROGRAM_FILE}>d:\\{PROGRAM_OUTPUT}",
    f"d:\\{PROGRAM_FILE}>d:\\{COPIED_PROGRAM_OUTPUT}",
)


def partition_table(partition_type, start, sectors):
    """An MBR with a signature and one partition."""
    sector = bytearray(SECTOR)
    struct.pack_into("<I", sector, 0x1B8, DISK_SIGNATURE)
    beyond_chs = bytes((0xFE, 0xFF, 0xFF))
    sector[0x1BE:0x1CE] = struct.pack(
        "<B3sB3sII", 0, beyond_chs, partition_type, beyond_chs, start, sectors)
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
        files = Volume(image)
        files.add_file(PROOF_FILE, proof)
        files.add_file(LONG_FILE, f"{LONG_TEXT}\r\n".encode("ascii"))
    subprocess.run(["fsck.exfat", "--repair-no", str(volume)], check=True)


def format_fat(volume, proof):
    files = FatVolume(volume)
    files.format(PARTITION_START)
    files.add_file(PROOF_FILE, proof)
    files.add_file(LONG_FILE, f"{LONG_TEXT}\r\n".encode("ascii"))
    files.check()


def format_ext2(volume, proof):
    files = Ext2Volume(volume)
    files.format({PROOF_FILE: proof, LONG_FILE: f"{LONG_TEXT}\r\n".encode("ascii")})
    files.check()


FORMATS = {"ntfs": format_ntfs, "exfat": format_exfat, "fat": format_fat, "ext2": format_ext2}
# Volumes that a tool of their own can read and check.
CHECKED_VOLUMES = {"fat": FatVolume, "ext2": Ext2Volume}


def make_disk(path, file_system):
    with tempfile.TemporaryDirectory() as directory:
        volume = Path(directory) / "volume.img"
        with volume.open("wb") as image:
            image.truncate(PARTITION_SECTORS * SECTOR)
        FORMATS[file_system](volume, f"{PROOF_TEXT}\r\n".encode("ascii"))
        with path.open("wb") as disk:
            disk.write(partition_table(
                PARTITION_TYPES[file_system], PARTITION_START, PARTITION_SECTORS))
            disk.seek(PARTITION_START * SECTOR)
            disk.write(volume.read_bytes())


def make_disc(path, label="PROOF", name=PROOF_FILE, text=PROOF_TEXT, program=None):
    """An ISO 9660 disc with Joliet names, which keep their case."""
    with tempfile.TemporaryDirectory() as directory:
        (Path(directory) / name).write_bytes(f"{text}\r\n".encode("ascii"))
        if program is not None:
            shutil.copyfile(program, Path(directory) / program.name)
        path.unlink(missing_ok=True)
        subprocess.run(["xorriso", "-as", "mkisofs", "-quiet", "-J", "-V", label,
                        "-o", str(path), directory], check=True)


def make_udf_disc(path):
    """A UDF disc. It has an ISO 9660 side too, but the file is hidden there."""
    with tempfile.TemporaryDirectory() as directory:
        (Path(directory) / PROOF_FILE).write_bytes(f"{PROOF_TEXT}\r\n".encode("ascii"))
        subprocess.run(["genisoimage", "-quiet", "-udf", "-V", "PROOF",
                        "-hide", PROOF_FILE, "-o", str(path), directory], check=True)


def describe_difference(found, expected):
    """What is wrong with a file's contents; empty when nothing is."""
    if found is None:
        return "is missing"
    if len(found) != len(expected):
        return f"holds {len(found)} bytes and not {len(expected)}: {found[:2000]!r}"
    wrong = [at for at, pair in enumerate(zip(found, expected)) if pair[0] != pair[1]]
    if not wrong:
        return ""
    first, last = wrong[0], wrong[-1]
    return (f"is wrong in {len(wrong)} of {len(found)} bytes, from {first} to {last}: "
            f"{found[first:last + 1][:2000]!r}")


def check_program(volume):
    """The program printed the same from this disk as from the boot disk."""
    expected = volume.read_file(PROGRAM_OUTPUT)
    if not expected or not expected.strip():
        raise SystemExit(f"{PROGRAM_FILE} on the boot disk printed {expected!r}")
    difference = describe_difference(volume.read_file(COPIED_PROGRAM_OUTPUT), expected)
    if difference:
        raise SystemExit(f"what {PROGRAM_FILE} on the data disk printed {difference}")
    print(f"{PROGRAM_FILE} on the data disk printed {expected.strip()!r}")


def check_files(volume):
    """Every file the guest read or wrote is there and complete."""
    expected = {PROOF_FILE: PROOF_TEXT, WRITTEN_FILE: WRITTEN_TEXT, LONG_FILE: LONG_TEXT,
                COPIED_FILE: LONG_TEXT}
    for name, text in expected.items():
        found = volume.read_file(name)
        difference = describe_difference(found, f"{text}\r\n".encode("ascii"))
        if difference:
            raise SystemExit(f"{name} on the data disk {difference}")
        print(f"{name} on the data disk is complete")
    check_program(volume)


def check_written(path, file_system):
    """Read what the guest wrote to the disk, with the guest gone."""
    if file_system in CHECKED_VOLUMES:
        volume = CHECKED_VOLUMES[file_system](path, PARTITION_START * SECTOR)
        check_files(volume)
        volume.check()
    else:
        with path.open("rb") as disk:
            check_files(Volume(disk, PARTITION_START * SECTOR))


def qemu_arguments(path):
    """Attach it behind the boot disk on the controller that `run_specs.sh` names."""
    if Path(path).suffix == ".iso":
        return ["-drive", f"format=raw,file={path},if=none,id=datadisk,media=cdrom,readonly=on",
                "-device", f"ide-cd,drive=datadisk,bus=ahci0.1,id={DISC_DRIVE}",
                # What the drive is asked and what it refuses, in QEMU's log with the time.
                "-msg", "timestamp=on",
                *(part for event in DRIVE_EVENTS for part in ("-trace", event))]
    return ["-drive", f"format=raw,file={path},if=none,id=datadisk",
            "-device", "ide-hd,drive=datadisk,bus=ahci0.1"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file-system", choices=[*FORMATS, "disc", "second-disc", "udf"], default="ntfs")
    parser.add_argument("--check-written", action="store_true",
                        help="check the files on the disk instead of making it")
    parser.add_argument("--program", type=Path, help="put this file on the disc too")
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    if args.check_written:
        check_written(args.path, args.file_system)
    elif args.file_system == "disc":
        make_disc(args.path, program=args.program)
    elif args.file_system == "udf":
        make_udf_disc(args.path)
    elif args.file_system == "second-disc":
        make_disc(args.path, "CHANGED", SECOND_DISC_FILE, SECOND_DISC_TEXT)
    else:
        make_disk(args.path, args.file_system)


if __name__ == "__main__":
    main()
