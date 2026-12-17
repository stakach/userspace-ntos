"""FileBasic proof needs exact native settlement, not just visible attrib output."""

import unittest

from scripts.ci_kvm_filebasic_receipts import prove_filebasic_receipts

TARGET = r"\Users\User\basicproof.txt"


def proof(serial):
    return prove_filebasic_receipts(serial, expected_path=TARGET)


def event(stage, *, file=81, stable=100, slot=3, generation=7, irp=101,
          attrs=None, status=0):
    line = (f"[file-set-owner] stage={stage} table=2 slot={slot} "
            f"generation={generation} irp={irp} pi=4 tid=5 "
            f"status={status} file={file}")
    if attrs is not None:
        line += f" stable={stable} attrs={attrs}"
    return (line + "\n").encode()


def sequence(*, attrs, irp, file=81, stable=100, status=0):
    return b"".join(event(stage, file=file, stable=stable, irp=irp,
                          attrs=attrs if stage == "basic-terminal" else None,
                          status=status)
                    for stage in ("basic-terminal", "reply", "file-released", "retired"))


def mounted(stage, *, attrs, irp, file, stable=100, status=0,
            context=77, mount=3, overlay_mount=4, overlay_file=55):
    return (f"[mounted-basic-owner] stage={stage} irp={irp} file={file} "
            f"context={context} mount={mount} overlay_mount={overlay_mount} "
            f"overlay_file={overlay_file} "
            f"status={status} stable={stable} attrs={attrs}\n").encode()


def mounted_sequence(*, attrs, irp, file, stable=100, status=0, path=TARGET,
                     exact=1, include_target=True):
    target = mounted_target(irp=irp, file=file, path=path, exact=exact) if include_target else b""
    return (target
            + mounted("terminal", attrs=attrs, irp=irp, file=file, stable=stable, status=status)
            + event("reply", irp=irp, file=file, status=status)
            + mounted("ack", attrs=attrs, irp=irp, file=file, stable=stable, status=status)
            + event("retired", irp=irp, file=file, status=status))


def mounted_target(*, irp, file, path, exact=1, context=77, mount=3,
                   overlay_mount=4, overlay_file=55):
    # The mounted open table retains this full volume-relative name beside the
    # canonical File/context, so the receipt must bind to the SET identity.
    return (f'[mounted-basic-target] stage=park irp={irp} file={file} '
            f'context={context} mount={mount} overlay_mount={overlay_mount} '
            f'overlay_file={overlay_file} '
            f'exact={exact} path="{path}"\n').encode()


class FileBasicReceiptTests(unittest.TestCase):
    def test_rejects_local_pair_when_mounted_set_has_no_ack(self):
        clear = sequence(attrs=16, irp=101, file=81)
        set_ = sequence(attrs=17, irp=102, file=82)
        mounted_without_ack = (mounted("terminal", attrs=17, irp=102, file=82)
                               + event("reply", irp=102, file=82)
                               + event("retired", irp=102, file=82))
        self.assertFalse(proof(clear + set_ + mounted_without_ack).passed)

    def test_mounted_pair_must_name_exact_target_on_both_operations(self):
        other = r"\Users\User\other.txt"
        for names in ((other, other), (TARGET, other), (other, TARGET),
                      (r"\Users\Other\basicproof.txt", TARGET),
                      (TARGET, r"\Users\User\basicproof.txt2")):
            with self.subTest(names=names):
                serial = (mounted_sequence(attrs=16, irp=101, file=81, path=names[0])
                          + mounted_sequence(attrs=17, irp=102, file=82, path=names[1]))
                self.assertFalse(proof(serial).passed)

        for serial in (
            mounted_sequence(attrs=16, irp=101, file=81, include_target=False)
            + mounted_sequence(attrs=17, irp=102, file=82),
            mounted_sequence(attrs=16, irp=101, file=81, exact=0)
            + mounted_sequence(attrs=17, irp=102, file=82),
            mounted_target(irp=101, file=82, path=TARGET)
            + mounted_sequence(attrs=16, irp=101, file=81, include_target=False)
            + mounted_sequence(attrs=17, irp=102, file=82),
            mounted_target(irp=101, file=81, path=other)
            + mounted_sequence(attrs=16, irp=101, file=81)
            + mounted_sequence(attrs=17, irp=102, file=82),
            mounted_sequence(attrs=16, irp=101, file=81,
                             path='\\Users\\User\\bad"name.txt')
            + mounted_sequence(attrs=17, irp=102, file=82),
        ):
            with self.subTest(serial=serial):
                self.assertFalse(proof(serial).passed)

        for change in ({"irp": 103}, {"file": 83}, {"context": 78},
                       {"mount": 5}, {"overlay_mount": 5},
                       {"overlay_file": 56}):
            fields = dict(irp=101, file=81, path=TARGET)
            fields.update(change)
            with self.subTest(change=change):
                serial = (mounted_target(**fields)
                          + mounted_sequence(attrs=16, irp=101, file=81,
                                             include_target=False)
                          + mounted_sequence(attrs=17, irp=102, file=82))
                self.assertFalse(proof(serial).passed)

        serial = (mounted_sequence(attrs=16, irp=101, file=81)
                  + mounted_sequence(attrs=17, irp=102, file=82))
        self.assertTrue(proof(serial).passed)

        # The mounted open table retains the caller's device-relative spelling;
        # CREATE does not promise an initial backslash on the File name.
        relative = TARGET.removeprefix("\\").lower()
        self.assertTrue(proof(
            mounted_sequence(attrs=16, irp=101, file=81, path=relative)
            + mounted_sequence(attrs=17, irp=102, file=82, path=relative)).passed)

    def test_rejects_duplicate_receipt_after_owner_retirement(self):
        clear = mounted_sequence(attrs=16, irp=101, file=81)
        set_ = mounted_sequence(attrs=17, irp=102, file=82)
        for duplicate in (
            mounted_target(irp=101, file=81, path=TARGET),
            mounted("terminal", attrs=16, irp=101, file=81),
        ):
            with self.subTest(duplicate=duplicate):
                self.assertFalse(proof(clear + duplicate + set_).passed)

    def test_accepts_mounted_basic_only_after_provider_and_delivery_both_settle(self):
        clear = mounted_sequence(attrs=16, irp=101, file=81)
        set_ = mounted_sequence(attrs=17, irp=102, file=82)
        self.assertTrue(proof(clear + set_).passed)
        for omitted in (b"[mounted-basic-owner] stage=ack", b"[file-set-owner] stage=retired"):
            with self.subTest(omitted=omitted):
                self.assertFalse(proof(
                    clear + b"\n".join(line for line in set_.splitlines()
                                        if not line.startswith(omitted)) + b"\n").passed)
        self.assertFalse(proof(
            clear + mounted_sequence(attrs=17, irp=102, file=82, stable=101)).passed)

    def test_rejects_local_clear_then_set_even_with_exact_owner_stages(self):
        serial = sequence(attrs=16, irp=101, file=81) + sequence(attrs=17, irp=102, file=82)
        self.assertFalse(proof(serial).passed)

    def test_rejects_missing_or_crossed_owner_stages(self):
        clear = mounted_sequence(attrs=16, irp=101, file=81)
        set_prefix = (mounted_target(irp=102, file=82, path=TARGET)
                      + mounted("terminal", attrs=17, irp=102, file=82))
        ack = mounted("ack", attrs=17, irp=102, file=82)
        for tail in (
            b"",
            event("reply", irp=102, file=82) + event("retired", irp=102, file=82),
            event("reply", irp=103, file=82) + ack
            + event("retired", irp=102, file=82),
            event("reply", irp=102, file=82, generation=8) + ack
            + event("retired", irp=102, file=82),
            event("reply", irp=102, file=82, status=5) + ack
            + event("retired", irp=102, file=82),
            event("reply", irp=102, file=82) + ack
            + event("retired", irp=102, file=82, generation=8),
        ):
            with self.subTest(tail=tail):
                self.assertFalse(proof(clear + set_prefix + tail).passed)

    def test_rejects_crossed_mounted_ack_identity(self):
        clear = mounted_sequence(attrs=16, irp=101, file=81)
        set_prefix = (mounted_target(irp=102, file=82, path=TARGET)
                      + mounted("terminal", attrs=17, irp=102, file=82)
                      + event("reply", irp=102, file=82))
        for change in ({"irp": 103}, {"file": 83}, {"context": 78},
                       {"mount": 5}, {"overlay_mount": 5},
                       {"overlay_file": 56}, {"stable": 101},
                       {"attrs": 16}, {"status": 5}):
            fields = dict(attrs=17, irp=102, file=82)
            fields.update(change)
            with self.subTest(change=change):
                serial = (clear + set_prefix + mounted("ack", **fields)
                          + event("retired", irp=102, file=82))
                self.assertFalse(proof(serial).passed)

    def test_rejects_different_files_reversed_order_or_no_attribute_change(self):
        for serial in (
            mounted_sequence(attrs=16, irp=101, file=81, stable=100)
            + mounted_sequence(attrs=17, irp=102, file=82, stable=101),
            mounted_sequence(attrs=17, irp=101, file=81)
            + mounted_sequence(attrs=16, irp=102, file=82),
            mounted_sequence(attrs=0, irp=101, file=81)
            + mounted_sequence(attrs=17, irp=102, file=82),
            mounted_sequence(attrs=17, irp=101, file=81)
            + mounted_sequence(attrs=17, irp=102, file=82),
            mounted_sequence(attrs=16, irp=101, file=81, status=5)
            + mounted_sequence(attrs=17, irp=102, file=82),
        ):
            with self.subTest(serial=serial):
                self.assertFalse(proof(serial).passed)

    def test_ignores_unrelated_set_receipts_but_needs_mounted_terminal(self):
        unrelated = event("reply", irp=8) + event("file-released", irp=8)
        clear = mounted_sequence(attrs=16, irp=101, file=81)
        set_ = mounted_sequence(attrs=17, irp=102, file=82)
        self.assertTrue(proof(unrelated + clear + set_).passed)
        missing_terminal = b"\n".join(
            line for line in set_.splitlines()
            if not line.startswith(b"[mounted-basic-owner] stage=terminal")) + b"\n"
        self.assertFalse(proof(unrelated + clear + missing_terminal).passed)


if __name__ == "__main__":
    unittest.main()
