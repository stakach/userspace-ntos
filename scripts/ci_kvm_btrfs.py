"""A btrfs volume of the guest's data disk, made and read with btrfs-progs."""

import shutil
import subprocess
import tempfile
from pathlib import Path


class BtrfsVolume:
    """The volume that starts at byte `start` of the file `path` and ends with it."""

    def __init__(self, path, start=0):
        self.path = Path(path)
        self.start = start
        self.restored = None

    def format(self, files):
        """`files` are the contents by name. One copy of the metadata fits the small volume."""
        with tempfile.TemporaryDirectory() as directory:
            for name, contents in files.items():
                (Path(directory) / name).write_bytes(contents)
            subprocess.run(["mkfs.btrfs", "-q", "-L", "PROOF", "-m", "single", "-d", "single",
                            "--rootdir", directory, str(self.path)], check=True)

    def _alone(self, directory):
        """The volume in a file of its own: the tools take no offset."""
        if not self.start:
            return self.path
        alone = Path(directory) / "volume.img"
        with self.path.open("rb") as disk, alone.open("wb") as volume:
            disk.seek(self.start)
            shutil.copyfileobj(disk, volume)
        return alone

    def read_file(self, name):
        """The contents, or None when there is no such file. All files are read at once."""
        if self.restored is None:
            with tempfile.TemporaryDirectory() as directory:
                files = Path(directory) / "files"
                files.mkdir()
                subprocess.run(["btrfs", "restore", str(self._alone(directory)), str(files)],
                               check=True, stdout=subprocess.DEVNULL)
                self.restored = {file.name: file.read_bytes()
                                 for file in files.iterdir() if file.is_file()}
        return self.restored.get(name)

    def check(self):
        """`btrfs check` finds nothing to repair, also in the checksums of the data."""
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(["btrfs", "check", "--readonly", "--check-data-csum",
                            str(self._alone(directory))], check=True)
