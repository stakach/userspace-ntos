"""A FAT32 volume of the guest's data disk, made and read with dosfstools and mtools."""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

# mtools compares a partition's geometry with a drive table that an image does not have.
ENVIRONMENT = {**os.environ, "MTOOLS_SKIP_CHECK": "1"}


class FatVolume:
    """The volume that starts at byte `start` of the file `path`."""

    def __init__(self, path, start=0):
        self.path, self.start = Path(path), start

    def _mtools(self, tool, *arguments, **options):
        return subprocess.run([tool, "-i", f"{self.path}@@{self.start}", *arguments],
                              env=ENVIRONMENT, **options)

    def format(self, hidden_sectors):
        """One sector per cluster: FAT32 needs 65525 clusters, and the volume is small."""
        subprocess.run(["mkfs.fat", "-F", "32", "-s", "1", "-h", str(hidden_sectors),
                        "-n", "PROOF", str(self.path)], check=True)

    def add_file(self, name, contents):
        with tempfile.NamedTemporaryFile() as source:
            source.write(contents)
            source.flush()
            self._mtools("mcopy", source.name, f"::/{name}", check=True)

    def read_file(self, name):
        """The contents, or None when there is no such file."""
        if self._mtools("mdir", "-b", f"::/{name}", capture_output=True).returncode:
            return None
        return self._mtools("mtype", f"::/{name}", check=True, capture_output=True).stdout

    def check(self):
        """`fsck.fat` finds nothing to repair. It takes only a volume in a file of its own."""
        with tempfile.NamedTemporaryFile() as volume:
            with self.path.open("rb") as image:
                image.seek(self.start)
                shutil.copyfileobj(image, volume)
            volume.flush()
            subprocess.run(["fsck.fat", "-n", "-v", volume.name], check=True)
