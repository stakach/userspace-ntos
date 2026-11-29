"""Host observation times for authenticated boot phases retain serial provenance."""

import unittest

from scripts.ci_kvm_smoke import BootProgressWatchdog


BOOT = b"boot: reading Simpleboot memory map\n"
SCM = (b'[named-event] #15 pi=9 badge=31 tid=132 op=set status=0x0x00000000 '
       b'handle=0x0x0000000000000034 existed=1 root=19 '
       b'root_path="\\BaseNamedObjects" request="svcctrlstartevent_a3752dx" '
       b'object=174 path="\\BaseNamedObjects\\svcctrlstartevent_a3752dx" '
       b'kind=notification signaled=1\n')
CHILD = (b'[pnp-install-batch] child-pid/gen/file/ordinal/total='
         b'384/13/0x0000150000000145/1/1 server-file=0x00000300000000f1 '
         b'device="HTREE\\ROOT\\0." owner-pid/gen=164/6 at_100ns=7264990180\n')
TERMINAL = (b'[pnp-install-batch] child-terminal '
            b'pid/gen/server-file/client-file/status='
            b'384/13/0x00000300000000f1/0x0000150000000145/0x0x00000000 '
            b'at_100ns=7307166637\n')
USERINIT = (b'[pm-dynamic] allocated hosted process pi=17 pid=376 parent=104 '
            b'image=userinit.exe token=40 inherited pgen=12 at_100ns=6708417273\n')
EXPLORER = (b'[pm-dynamic] allocated hosted process pi=24 pid=612 parent=376 '
            b'image=explorer.exe token=57 inherited pgen=21 at_100ns=7505432363\n')
SEAL = b'[quiesce] Explorer runtime paint milestones complete; boot-progress epoch sealed\n'


class BootPhaseTimingTests(unittest.TestCase):
    def test_split_lines_have_exact_offsets_and_observation_times(self):
        watchdog = BootProgressWatchdog(started=10)
        stream = BOOT + SCM + CHILD + TERMINAL + USERINIT + EXPLORER + SEAL
        cuts = [len(BOOT) + 11, len(BOOT + SCM) - 3,
                len(BOOT + SCM + CHILD + TERMINAL + USERINIT) + 23, len(stream)]
        offset = 0
        receipts = []
        for at, end in enumerate(cuts, start=20):
            watchdog.observe_serial(stream[offset:end], at, start_offset=offset)
            receipts.extend(watchdog.take_phase_receipts())
            offset = end
        self.assertEqual([r['phase'] for r in receipts], [
            'scm-event', 'installer-child-birth', 'installer-child-terminal',
            'userinit-spawn', 'explorer-spawn', 'desktop-seal',
        ])
        expected = []
        offset = len(BOOT)
        for line in (SCM, CHILD, TERMINAL, USERINIT, EXPLORER, SEAL):
            expected.append((offset, offset + len(line)))
            offset += len(line)
        self.assertEqual([(r['serial_start_offset'], r['serial_end_offset'])
                          for r in receipts], expected)
        self.assertEqual([r['serial_start_offset'] for r in receipts],
                         sorted(r['serial_start_offset'] for r in receipts))
        self.assertEqual([r['observed_monotonic_seconds'] for r in receipts],
                         sorted(r['observed_monotonic_seconds'] for r in receipts))
        self.assertEqual(receipts[0]['observed_monotonic_seconds'], 22)
        self.assertEqual(receipts[0]['elapsed_seconds'], 12)
        self.assertEqual(receipts[-1]['observed_monotonic_seconds'], 23)

    def test_duplicate_or_unsuccessful_lines_are_not_receipted(self):
        watchdog = BootProgressWatchdog(started=0)
        stream = (BOOT + b'trace: ' + SCM + SCM + SCM
                  + TERMINAL.replace(b'0x0x00000000', b'0x0xc0000001')
                  + TERMINAL + TERMINAL + SEAL + SEAL)
        watchdog.observe_serial(stream, 5, start_offset=0)
        self.assertEqual([r['phase'] for r in watchdog.take_phase_receipts()], [
            'scm-event', 'installer-child-terminal', 'desktop-seal'])
        self.assertEqual(watchdog.take_phase_receipts(), [])


if __name__ == '__main__':
    unittest.main()
