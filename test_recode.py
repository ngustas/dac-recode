"""Hardware-free tests using synthetic A0 images."""

import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

api = runpy.run_path(str(Path(__file__).with_name("dac-recode.py")))


def sample(serial):
    data = bytearray(256)
    data[0], data[2], data[8], data[12], data[18] = 3, 33, 4, 103, 3
    data[68:84] = serial.ljust(16)
    data[192:196] = b"TEST"
    data[63] = sum(data[:63]) % 256
    data[95] = sum(data[64:95]) % 256
    return bytes(data)


class RepairTests(unittest.TestCase):
    def test_serial_and_checksum(self):
        for serial in ("A", "1234567890123456"):
            self.assertEqual(
                api["build"](sample(b"OLD"), serial), sample(serial.encode())
            )

    def test_invalid_input(self):
        for serial in ("", "x" * 17, " abc", "é"):
            with self.assertRaises(RuntimeError):
                api["build"](sample(b"OLD"), serial)
        bad = bytearray(sample(b"OLD"))
        bad[20] ^= 1
        with self.assertRaises(RuntimeError):
            api["build"](bad, "NEW")

    def test_preview_and_mismatched_confirmation(self):
        main = api["main"]
        argv = [
            "dac-recode.py",
            "--source",
            "test0",
            "--target",
            "test1",
            "--serial",
            "NEW",
        ]

        def dump(name):
            return sample(b"DONOR" if name == "test0" else b"OLD")

        with (
            patch.dict(main.__globals__, dump=dump, flash=self.fail),
            patch("sys.argv", argv),
            patch("builtins.print"),
        ):
            main()
            argv.extend(["--write", "WRONG"])
            with self.assertRaisesRegex(RuntimeError, "Current serial mismatch"):
                main()

    def test_rollback_after_partial_write(self):
        original = sample(b"OLD")
        memory = bytearray(original)
        target = sample(b"NEW")

        def change(i, src, dst):
            memory[i] = dst[i]
            if dst == target and i == 69:
                raise OSError("simulated failure")

        def check(expected):
            self.assertEqual(memory, expected)

        with self.assertRaisesRegex(RuntimeError, "original restored and verified"):
            api["program"](original, target, change, check)
        check(original)
