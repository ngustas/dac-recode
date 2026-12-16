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
    def test_vendor_prompt(self):
        import getpass

        with patch("getpass.getpass", return_value="01aB02Cd"):
            self.assertEqual(api["prompt_password"](), bytes.fromhex("01 ab 02 cd"))
        for bad in ("", "1234567", "123456789", "1234567g"):
            with (
                patch("getpass.getpass", return_value=bad),
                self.assertRaises(RuntimeError),
            ):
                api["prompt_password"]()
        with (
            patch("getpass.getpass", side_effect=getpass.GetPassWarning),
            self.assertRaisesRegex(RuntimeError, "Secure terminal"),
        ):
            api["prompt_password"]()

    def test_vendor_transfer(self):
        events = []
        key = bytearray(range(4))
        api["authenticate"](
            key,
            lambda: events.append("start"),
            events.append,
            lambda: events.append("stop"),
        )
        self.assertEqual(events, ["start", 162, 123, 0, 1, 2, 3, "stop"])
        self.assertEqual(key, bytes(4))

    def test_vendor_failure_no_retry(self):
        events = []
        key = bytearray(range(4))

        def send(value):
            events.append(value)
            if len(events) == 3:
                raise RuntimeError("sensitive")

        with self.assertRaisesRegex(RuntimeError, "^Vendor password transfer failed$"):
            api["authenticate"](key, lambda: None, send, lambda: events.append("stop"))
        self.assertEqual(events, [162, 123, 0, "stop"])
        self.assertEqual(key, bytes(4))

    def test_module_password(self):
        self.assertEqual(
            api["module_password"](b"BN-CKM-SP-SR".ljust(16)),
            bytes.fromhex("9BB03DFA"),
        )
        self.assertIsNone(api["module_password"](b"SFBR-7702SDZ-CS5".ljust(16)))

    def test_serial_confirmed(self):
        current = b"ABC123".ljust(16)
        self.assertTrue(api["serial_confirmed"]("auto", current))
        self.assertTrue(api["serial_confirmed"]("ABC123", current))
        self.assertFalse(api["serial_confirmed"]("WRONG", current))
        self.assertFalse(api["serial_confirmed"](None, current))

    def test_swfw_semaphore(self):
        swsm, gssr = api["SWSM"], api["GSSR"]

        class Regs:
            def __init__(self, sync=0, fw_gate=True):
                self.r = {swsm: 0, gssr: sync}
                self.fw_gate = fw_gate

            def rd(self, off):
                value = self.r[off]
                if off == swsm:
                    self.r[off] |= 1  # SMBI test-and-set on read
                return value

            def wr(self, off, value):
                if off == swsm and not self.fw_gate:
                    value &= ~2  # firmware refuses SWESMBI
                self.r[off] = value

        free = Regs()
        api["swfw"](free.rd, free.wr, 4, True)
        self.assertEqual(free.r[gssr], 4)
        api["swfw"](free.rd, free.wr, 4, False)
        self.assertEqual(free.r, {swsm: 0, gssr: 0})
        stale = Regs(sync=0x80000004)
        api["swfw"](stale.rd, stale.wr, 4, True, timeout=0.05)
        self.assertEqual(stale.r[gssr], 0x80000004)
        api["swfw"](stale.rd, stale.wr, 4, False)
        self.assertEqual(stale.r[gssr], 0x80000000)
        for regs, error in (
            (Regs(sync=4 << 5), "I2C busy"),
            (Regs(fw_gate=False), "firmware busy"),
        ):
            with self.assertRaisesRegex(RuntimeError, error):
                api["swfw"](regs.rd, regs.wr, 4, True, timeout=0.05)
            self.assertFalse(regs.r[swsm] & 3)

    def test_security_block(self):
        import hashlib
        import zlib

        img = bytearray(512)
        img[0x62] = 5
        img[20:36] = b"CISCO-AVAGO".ljust(16)
        img[68:84] = b"SERIAL-A".ljust(16)
        keys = [None] * 64
        keys[5] = bytes(range(16))
        blk = api["security_block"](img, keys)
        md5 = hashlib.md5(
            bytes([5])
            + bytes(img[20:36])
            + bytes(img[68:84])
            + bytes(b ^ 0xFF for b in keys[5])
        ).digest()
        body = bytes([0, 0, 5]) + md5 + bytes(9)
        self.assertEqual(len(blk), 32)
        self.assertEqual(
            blk, body + (zlib.crc32(body) & 0xFFFFFFFF).to_bytes(4, "little")
        )
        self.assertRaises(RuntimeError, api["security_block"], img, [None] * 64)
        img[0x62] = 64  # vendor id must be 0-63
        self.assertRaises(RuntimeError, api["security_block"], img, keys)

    def test_rebuilt_security_self_test(self):
        donor = bytearray(512)
        donor[0x62] = 7
        donor[20:36] = b"CISCO-AVAGO".ljust(16)
        donor[68:84] = b"DONOR-SN".ljust(16)
        keys = [None] * 64
        keys[7] = bytes(range(16, 32))
        donor[96:128] = api["security_block"](donor, keys)  # genuine block
        target = bytearray(donor)
        target[68:84] = b"TARGET-SN".ljust(16)
        out = api["rebuilt_security"](donor, target, keys)
        self.assertEqual(out, api["security_block"](target, keys))
        wrong = list(keys)
        wrong[7] = bytes(16)
        with self.assertRaisesRegex(RuntimeError, "self-test"):
            api["rebuilt_security"](donor, target, wrong)

    def test_restore_rejects_bad_image(self):
        import argparse
        import os
        import tempfile

        paths = []

        def args_for(data):
            fd, p = tempfile.mkstemp(suffix=".bin")
            os.write(fd, data)
            os.close(fd)
            paths.append(p)
            return argparse.Namespace(
                restore=Path(p), target="nicX", write=None, vendor_password=False
            )

        try:
            with self.assertRaisesRegex(RuntimeError, "256 or 512"):
                api["restore"](args_for(b"\x00" * 100))
            bad = bytearray(512)
            bad[63] = 1
            with self.assertRaisesRegex(RuntimeError, "checksum"):
                api["restore"](args_for(bytes(bad)))
        finally:
            for p in paths:
                os.unlink(p)

    def test_vendor_flag_requires_optical_write(self):
        for extra in (
            ["--optical", "--target", "nic6"],
            ["--target", "nic6", "--write", "OLD"],
            ["--optical", "--input", "old.bin"],
        ):
            with (
                patch(
                    "sys.argv",
                    ["script", "--source", "nic7", "--vendor-password", *extra],
                ),
                patch("sys.stderr"),
                self.assertRaises(SystemExit),
            ):
                api["main"]()

    def test_optical_preservation(self):
        def optic(sn):
            data = bytearray(sample(sn)) + bytearray(256)
            data[2], data[3], data[8], data[92] = 7, 16, 0, 104
            data[60:62] = bytes.fromhex("0352")
            data[256:351] = bytes([sn[0]]) * 95
            for start, end in [(0, 63), (64, 95), (256, 351)]:
                data[end] = sum(data[start:end]) % 256
            return data

        donor, original = optic(b"DONOR"), optic(b"TARGET")
        donor[20:25] = b"CISCO"
        donor[63] = sum(donor[:63]) % 256
        donor[448:464] = b"SFP-10G-SR".ljust(16)
        donor[504] = 255
        result = api["optical_image"](donor, original)
        self.assertEqual(result[64:96], original[64:96])
        self.assertEqual(result[128:384], original[128:384])
        self.assertEqual(result[480:], original[480:])
        self.assertEqual(result[448:464], donor[448:464])
        self.assertEqual(result[63], sum(result[:63]) % 256)
        original[270] ^= 1
        with self.assertRaises(RuntimeError):
            api["optical_image"](donor, original)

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
