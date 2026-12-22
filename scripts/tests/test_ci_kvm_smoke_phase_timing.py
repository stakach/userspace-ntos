"""Host observation times for authenticated boot phases retain serial provenance."""

import unittest

from scripts.ci_kvm_smoke import BootProgressWatchdog, DESKTOP_EPOCH_SEALED_RECORD
from scripts.ci_kvm_verdict import DESKTOP_SEALED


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
        self.assertEqual([r['guest_monotonic_100ns'] for r in receipts], [
            None, 7264990180, 7307166637, 6708417273, 7505432363, None,
        ])

    def test_timestamp_does_not_change_existing_seal_verdict_or_detector(self):
        timed = SEAL.rstrip(b'\n') + b' at_100ns=8501000000\n'
        malformed_clock = SEAL.rstrip(b'\n') + b' at_100ns=-1\n'
        invalid_seal = timed.replace(b'epoch sealed', b'epoch incomplete')
        for pattern in (DESKTOP_SEALED, DESKTOP_EPOCH_SEALED_RECORD):
            self.assertIsNotNone(pattern.search(SEAL))
            self.assertIsNotNone(pattern.search(timed))
            self.assertIsNotNone(pattern.search(malformed_clock),
                                 "existing seal gating only uses the published seal prefix")
            self.assertIsNone(pattern.search(invalid_seal))

    def test_timed_scm_and_seal_keep_exact_identity_and_host_observation(self):
        watchdog = BootProgressWatchdog(started=10)
        scm = SCM.rstrip(b'\n') + b' at_100ns=6123000000\n'
        seal = SEAL.rstrip(b'\n') + b' at_100ns=8501000000\n'
        stream = BOOT + scm + seal
        cut = len(BOOT + scm) - 5
        watchdog.observe_serial(stream[:cut], 20, start_offset=0)
        self.assertEqual(watchdog.take_phase_receipts(), [])
        watchdog.observe_serial(stream[cut:], 30, start_offset=cut)
        receipts = watchdog.take_phase_receipts()
        self.assertEqual([r['phase'] for r in receipts], ['scm-event', 'desktop-seal'])
        self.assertEqual([r['identity'] for r in receipts], [['9', '174'], []])
        self.assertEqual([r['guest_monotonic_100ns'] for r in receipts],
                         [6123000000, 8501000000])
        self.assertEqual([r['observed_monotonic_seconds'] for r in receipts], [30, 30])
        self.assertEqual([r['elapsed_seconds'] for r in receipts], [20, 20])
        self.assertEqual([(r['serial_start_offset'], r['serial_end_offset']) for r in receipts],
                         [(len(BOOT), len(BOOT + scm)), (len(BOOT + scm), len(stream))])
        self.assertEqual(watchdog.last_progress, 20,
                         "phase timing alone must not extend the watchdog")
        duplicate = scm.replace(b'6123000000', b'6124000000') + seal + SCM + SEAL
        watchdog.observe_serial(duplicate, 50, start_offset=len(stream))
        self.assertEqual(watchdog.take_phase_receipts(), [])
        self.assertEqual(watchdog.last_progress, 20)

    def test_malformed_optional_timestamps_do_not_authenticate_new_phase_records(self):
        watchdog = BootProgressWatchdog(started=0)
        invalid = (SCM.rstrip(b'\n') + b' at_100ns=-1\n'
                   + SCM.rstrip(b'\n') + b' at_100ns=11junk\n'
                   + SEAL.rstrip(b'\n') + b' at_100ns=12 at_100ns=13\n'
                   + b'prefix ' + SEAL.rstrip(b'\n') + b' at_100ns=14\n')
        watchdog.observe_serial(BOOT + invalid, 5, start_offset=0)
        self.assertEqual(watchdog.take_phase_receipts(), [])
        watchdog.observe_serial(SCM + SEAL, 6, start_offset=len(BOOT + invalid))
        receipts = watchdog.take_phase_receipts()
        self.assertEqual([r['phase'] for r in receipts], ['scm-event', 'desktop-seal'])
        self.assertEqual([r['guest_monotonic_100ns'] for r in receipts], [None, None])

    def test_guest_clock_outside_u64_is_unknown_without_losing_existing_phase(self):
        watchdog = BootProgressWatchdog(started=0)
        excessive = CHILD.replace(b'7264990180', b'18446744073709551616')
        watchdog.observe_serial(BOOT + excessive, 7, start_offset=0)
        receipts = watchdog.take_phase_receipts()
        self.assertEqual([r['phase'] for r in receipts], ['installer-child-birth'])
        self.assertEqual(receipts[0]['guest_monotonic_100ns'], None)
        self.assertEqual(receipts[0]['observed_monotonic_seconds'], 7)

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
