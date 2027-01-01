#!/usr/bin/env bash
# Once a second: how often the guest left guest mode, and why (not for merging).
set -u
K=/sys/kernel/debug/kvm; T=/sys/kernel/tracing
[ -d $T/events ] || mount -t tracefs none $T
mountpoint -q /sys/kernel/debug || mount -t debugfs none /sys/kernel/debug
echo "# thp $(cat /sys/kernel/mm/transparent_hugepage/enabled) defrag $(cat /sys/kernel/mm/transparent_hugepage/defrag)"
grep -m1 '^vmx flags' /proc/cpuinfo | sed 's/^/# /'
grep -m1 '^flags' /proc/cpuinfo | sed 's/^/# /'
for p in /sys/module/kvm_intel/parameters/* /sys/module/kvm_amd/parameters/* /sys/module/kvm/parameters/*; do [ -r "$p" ] && echo "# $p $(cat "$p" | tr '\0' ' ')"; done
echo 'hist:keys=exit_reason' > $T/events/kvm/kvm_exit/trigger; echo "# trigger $?"
echo 'hist:keys=rw,port' > $T/events/kvm/kvm_pio/trigger
echo 'hist:keys=ecx,write' > $T/events/kvm/kvm_msr/trigger
cat $T/events/kvm/kvm_exit/format | grep print | sed 's/^/# /'
while :; do
  echo "== $(date +%s.%N)"
  for f in exits io_exits halt_exits irq_exits tlb_flush remote_tlb_flush pages_4k pages_2m nested_run mmio_exits request_irq_exits signal_exits; do
    [ -r $K/$f ] && echo "$f $(cat $K/$f)"
  done
  grep '{' $T/events/kvm/kvm_exit/hist | tr -s ' '
  q=$(pgrep -f -o 'qemu-system-x86_64 ') && grep -h 'AnonHuge\|^Rss\|ShmemPmd\|FilePmd' /proc/$q/smaps_rollup | tr -s ' '
  if [ $((SECONDS % 30)) -lt 1 ]; then for e in kvm_pio kvm_msr; do echo "-- $e"; grep '{' $T/events/kvm/$e/hist | tr -s ' ' | sort -t: -k4 | tail -12; done; fi
  sleep 1
done
