"""Keep the guest's memory after a boot whose scripted interaction went wrong.

A rare failure leaves its cause in guest memory only. QEMU maps that memory from a file, so once
QEMU has stopped the file holds the guest exactly as it was.
"""

import subprocess

# Compressing 3 GiB takes seconds. More than this means that the runner is in trouble.
COMPRESSION_SECONDS = 300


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
