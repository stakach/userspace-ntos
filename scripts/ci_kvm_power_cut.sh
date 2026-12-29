#!/usr/bin/env bash
# Recover the writable volume from every power cut in a recorded boot, then put the disk that one
# of them left in place of the boot disk.
#
# usage: ci_kvm_power_cut.sh <disk before the boot> <recorded writes> <boot disk> <report>
set -euo pipefail
before=$1 writes=$2 disk=$3 report=$4
system='\??\C:\Windows\System32\Config\SYSTEM'
cargo build --release --locked -p disk-power-cut
tool=target/release/disk-power-cut

status=0
"$tool" check "$before" "$writes" "$system" 2>&1 | tee "$report" || status=1

# Enough to run the check again elsewhere: the partition table and the reserved area at the end.
kept=native-kvm-disk-reserve.img
cp --sparse=always "$before" "$kept"
hole=$(($(stat -c %s "$kept") - (160 << 20) - (1 << 20)))
if [ "$hole" -gt 0 ]; then fallocate --punch-hole --offset $((1 << 20)) --length "$hole" "$kept"; fi
zstd -q -f --rm "$kept"
zstd -q -f "$writes"

"$tool" tear "$before" "$writes" 2>&1 | tee -a "$report"
mv -f "$before" "$disk"
exit "$status"
