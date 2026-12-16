#!/usr/bin/env python3
"""Copy one matching passive SFP DAC end and set its 1-16 character ASCII serial.
Python 3.9+. Live reads use Linux ethtool. Writes require root on x86_64 Linux
and a down, unused Intel 82599 (8086:10fb, ixgbe) port.
Use matching cable types, lengths, speeds and end roles. The entire 256-byte
A0 image is copied, including date and proprietary IDs. Only the standard
serial and checksums are rebuilt. Never swap modules during a write.

  python3 dac-recode.py --source enp4s0f0 --save-source donor.bin
  python3 dac-recode.py --source donor.bin --target enp4s0f1 --serial NEW-1
  sudo python3 dac-recode.py --source donor.bin --target enp4s0f1 --serial NEW-1 --write OLD-1
  python3 dac-recode.py --source donor.bin --input old.bin --serial NEW-1 --output new.bin
"""

import argparse
import ctypes
import hashlib
import mmap
import os
import pathlib
import re
import signal
import subprocess
import tempfile
import time


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def interface(name):
    require(
        re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", name),
        "Invalid interface name",
    )
    return pathlib.Path("/sys/class/net") / name


def dump(name):
    interface(name)
    data = subprocess.check_output(["ethtool", "-m", name, "raw", "on"], timeout=10)
    require(len(data) in (256, 512), "Expected a complete SFP EEPROM dump")
    return data[:256]


def validate(data, label):
    require(len(data) == 256, f"{label}: expected 256 A0 bytes")
    require(
        data[0] == 3 and data[2] == 0x21 and data[8] & 0x0C == 4,
        f"{label}: expected passive SFP copper DAC",
    )
    require(
        sum(data[:63]) % 256 == data[63] and sum(data[64:95]) % 256 == data[95],
        f"{label}: invalid standard checksum",
    )


def build(donor, serial):
    validate(donor, "Donor")
    require(
        1 <= len(serial) <= 16
        and serial.isascii()
        and serial.isprintable()
        and serial.strip() == serial,
        "Use 1-16 printable ASCII characters without outer spaces",
    )
    image = bytearray(donor)
    image[68:84] = serial.encode("ascii").ljust(16)
    image[63] = sum(image[:63]) % 256
    image[95] = sum(image[64:95]) % 256
    validate(image, "Result")
    return bytes(image)


def describe(label, data):
    print(
        label,
        "vendor",
        data[20:36].strip(),
        "PN",
        data[40:56].strip(),
        "serial",
        data[68:84].rstrip(b" \0"),
        "length (m)",
        data[18],
        "SHA256",
        digest(data),
    )


def save(path, data):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    require(path.read_bytes() == data, f"Verification failed for {path}")
    print("Saved", path, flush=True)


def program(ref, target, change, check):
    order = [i for i in range(256) if i not in (63, 95)] + [63, 95]
    done = []
    try:
        for i in order:
            if ref[i] == target[i]:
                continue
            done.append(i)
            change(i, ref, target)
        check(target)
    except BaseException as error:
        for i in reversed(done):
            for _ in range(3):
                try:
                    change(i, target, ref)
                    break
                except (OSError, RuntimeError):
                    time.sleep(0.05)
        try:
            check(ref)
        except Exception as failure:
            raise RuntimeError(
                f"Write failed ({error}), restoration UNVERIFIED. Retain backup."
            ) from failure
        raise RuntimeError(
            f"Write failed ({error}), original restored and verified"
        ) from error


def flash(name, ref, target):
    import fcntl

    port = interface(name)
    p = (port / "device").resolve()
    require(
        os.geteuid() == 0 and os.uname().machine == "x86_64",
        "Requires Linux x86_64 root",
    )
    require(
        re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[01]", p.name)
        and (p / "power/runtime_status").read_text().strip() == "active"
        and (p / "vendor").read_text().strip() == "0x8086"
        and (p / "device").read_text().strip() == "0x10fb"
        and (p / "driver").resolve().name == "ixgbe",
        "Wrong adapter",
    )
    require(
        not int((port / "flags").read_text(), 16) & 1
        and not list(port.glob("upper*"))
        and not list(p.glob("virtfn*")),
        "Port in use",
    )
    with open(f"/run/lock/dac-{p.name}.lock", "a") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(
            dump(name) == ref and (port / "device").resolve() == p, "Module changed"
        )
        folder = pathlib.Path(tempfile.mkdtemp(prefix="dac-repair-", dir="/root"))
        save(folder / "original.bin", ref)
        save(folder / "planned.bin", target)
        print("Backup directory", folder, flush=True)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        # Intel 82599 BAR0 I2CCTL. A0h only. Coordinate access via SWSM and GSSR.
        fd = os.open(p / "resource0", os.O_RDWR | os.O_SYNC)
        m = mmap.mmap(fd, 0x11000, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
        os.close(fd)

        def reg():
            return ctypes.c_uint32.from_buffer(m, 40).value

        def line(c, d):
            ctypes.c_uint32.from_buffer(m, 40).value = (
                (reg() & ~10) | (c << 1) | (d << 3)
            )
            reg()
            end = time.perf_counter_ns() + 5000
            while time.perf_counter_ns() < end:
                pass
            if c and not reg() & 1:
                raise RuntimeError("clock held low")

        def start():
            line((reg() >> 1) & 1, 1)
            line(1, 1)
            line(1, 0)
            line(0, 0)

        def stop():
            line(0, 0)
            line(1, 0)
            line(1, 1)

        def bit(d):
            line(0, d)
            line(1, d)
            v = (reg() >> 2) & 1
            line(0, d)
            return v

        def send(v):
            for i in reversed(range(8)):
                bit((v >> i) & 1)
            if bit(1):
                raise RuntimeError("no ACK " + hex(v))

        def read(offset, n):
            require(reg() == 15, "I2C bus not idle")
            try:
                start()
                send(160)
                send(offset)
                start()
                send(161)
                out = bytearray()
                for j in range(n):
                    v = 0
                    for _ in range(8):
                        v = v * 2 + bit(1)
                    out.append(v)
                    bit(int(j == n - 1))
                return bytes(out)
            finally:
                stop()

        def rd(off):
            return ctypes.c_uint32.from_buffer(m, off).value

        def wr(off, v):
            ctypes.c_uint32.from_buffer(m, off).value = v
            rd(8)

        mask = 4 if rd(8) & 4 else 2

        def lock(take):
            for _ in range(200):
                if not rd(0x10140) & 1:
                    break
                time.sleep(0.0001)
            else:
                raise RuntimeError("busy")
            try:
                wr(0x10140, rd(0x10140) | 2)
                if not rd(0x10140) & 2:
                    raise RuntimeError("firmware busy")
                g = rd(0x10160)
                if take and g & (mask | mask << 5):
                    raise RuntimeError("I2C busy")
                wr(0x10160, g | mask if take else g & ~mask)
            finally:
                wr(0x10140, rd(0x10140) & ~3)

        def fetch(i):
            lock(True)
            try:
                return read(i, 16)
            finally:
                lock(False)

        def put(off, v):
            require(reg() == 15, "I2C bus not idle")
            try:
                start()
                send(160)
                send(off)
                send(v)
            finally:
                stop()
                time.sleep(0.035)

        def change(i, src, dst):
            lock(True)
            try:
                v = read(i, 1)[0]
                if v == dst[i]:
                    return
                require(v == src[i], f"Unexpected byte at {i}")
                put(i, dst[i])
                if read(i, 1)[0] != dst[i]:
                    raise RuntimeError("readback mismatch " + str(i))
            finally:
                lock(False)

        def check(img):
            time.sleep(0.1)
            require(
                b"".join(fetch(i) for i in range(0, 256, 16)) == img,
                "Direct read mismatch",
            )
            require(dump(name) == img, "ethtool mismatch")

        try:
            check(ref)
            program(ref, target, change, check)
        finally:
            m.close()
        print("Verified all 256 bytes", digest(target))
        save(folder / "recoded.bin", target)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--source", required=True, help="Donor interface or 256-byte binary dump"
    )
    parser.add_argument(
        "--save-source", type=pathlib.Path, help="Save the donor before swapping cables"
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--target", help="Live destination interface")
    mode.add_argument("--input", type=pathlib.Path, help="Offline destination dump")
    parser.add_argument("--serial", help="New serial for this end")
    parser.add_argument(
        "--output", type=pathlib.Path, help="Save the planned 256-byte image"
    )
    parser.add_argument(
        "--write",
        metavar="CURRENT_SERIAL",
        help="Program the live target only if its existing serial matches",
    )
    args = parser.parse_args()
    if args.write is not None and not args.target:
        parser.error("--write requires --target")
    if not args.serial and (
        args.target or args.input or args.output or args.serial is not None
    ):
        parser.error("Specify --serial")
    path = pathlib.Path(args.source)
    if path.is_file():
        donor = path.read_bytes()
    else:
        require(
            args.target != args.source,
            "Save the donor to a file before reusing its port",
        )
        donor = dump(args.source)
        require(dump(args.source) == donor, "Donor changed between reads")
    validate(donor, "Donor")
    describe("Donor", donor)
    if args.save_source:
        save(args.save_source, donor)
    if not args.serial:
        return
    target = build(donor, args.serial)
    require(target != donor, "New serial must differ from donor serial")
    describe("Planned", target)
    print("Vendor-specific data and date copied unchanged.")
    if args.output:
        save(args.output, target)
    if not (args.input or args.target):
        return
    ref = args.input.read_bytes() if args.input else dump(args.target)
    validate(ref, "Destination")
    describe("Destination", ref)
    if ref == target:
        print("Already matches. No write.")
        return
    require(
        ref[12] == donor[12] and ref[18] == donor[18] and ref[12] and ref[18],
        "Cable speed or length differs or is unknown",
    )
    print(sum(x != y for x, y in zip(ref, target)), "bytes would change")
    if args.write is None:
        print("Preview only. No EEPROM write.")
        return
    require(
        args.write
        and args.write.isascii()
        and args.write.encode() == ref[68:84].rstrip(b" \0"),
        "Current serial mismatch",
    )
    require(ref != donor, "Destination matches donor. Check the cable and port.")
    flash(args.target, ref, target)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        raise SystemExit(str(exc)) from None
