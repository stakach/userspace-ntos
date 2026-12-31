"""An ext2 volume of the guest's data disk, made and read with e2fsprogs."""

import subprocess
import tempfile
from pathlib import Path


class Ext2Volume:
    """The volume that starts at byte `start` of the file `path`."""

    def __init__(self, path, start=0):
        self.name = f"{path}?offset={start}" if start else str(path)

    def format(self, files):
        """`files` are the contents by name."""
        with tempfile.TemporaryDirectory() as directory:
            for name, contents in files.items():
                (Path(directory) / name).write_bytes(contents)
            subprocess.run(["mke2fs", "-q", "-t", "ext2", "-L", "PROOF", "-d", directory,
                            self.name], check=True)

    def read_file(self, name):
        """The contents, or None when there is no such file. `debugfs` never fails."""
        found = subprocess.run(["debugfs", "-R", f"cat /{name}", self.name],
                               check=True, capture_output=True)
        return None if b"File not found" in found.stderr else found.stdout

    def check(self):
        """`e2fsck` finds nothing to repair."""
        subprocess.run(["e2fsck", "-f", "-n", self.name], check=True)
