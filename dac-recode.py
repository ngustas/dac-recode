#!/usr/bin/env python3
"""Recode a passive DAC or apply a Cisco 10G-SR optical profile.
Python 3.9+. Live reads use Linux ethtool. Writes require root on x86_64 Linux
and a down, unused Intel 82599 (8086:10fb, ixgbe) port.
For DACs use matching cable types, lengths, speeds and end roles. The entire 256-byte
A0 image is copied, including date and proprietary IDs. Only the standard
serial and checksums are rebuilt. Never swap modules during a write.

  python3 dac-recode.py --source enp4s0f0 --save-source donor.bin
  python3 dac-recode.py --source donor.bin --target enp4s0f1 --serial NEW-1
  sudo python3 dac-recode.py --source donor.bin --target enp4s0f1 --serial NEW-1 --write OLD-1
  python3 dac-recode.py --optical --source enp4s0f1 --target enp4s0f0
  python3 dac-recode.py --source donor.bin --input old.bin --serial NEW-1 --output new.bin
  sudo python3 dac-recode.py --restore original.bin --target enp4s0f1 --write auto
"""

import argparse
import ctypes
import getpass
import hashlib
import json
import mmap
import os
import pathlib
import re
import signal
import subprocess
import tempfile
import time
import warnings
import zlib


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


def snapshot(name):
    interface(name)
    data = subprocess.check_output(["ethtool", "-m", name, "raw", "on"], timeout=10)
    require(len(data) in (256, 512), "Expected a complete SFP EEPROM dump")
    return data


def dump(name):
    return snapshot(name)[:256]


# Absolute offsets: A0 followed by A2. Only copy two Cisco inventory
# records from A2 user memory. Never write A2 diagnostics or controls.
OPTICAL_FIELDS = ((3, 12), (20, 36), (40, 60), (96, 128), (384, 416), (448, 480))
OPTICAL_ALLOWED = {63} | {i for a, b in OPTICAL_FIELDS for i in range(a, b)}


def stable(image):
    # Live telemetry, alarms and volatile registers vary between reads.
    return image[:352] + image[383:]


# Optional local file of up to 64 vendor keys for the Cisco identification
# block at A0 96-127. Proprietary: keep it out of the repo (see .gitignore).
SECURITY_KEYS = pathlib.Path(__file__).with_name("cisco-security-keys.json")


def load_security_keys():
    # {"keys": {"<vendor id 0-63>": "<32 hex>"}}. Absent -> None, and the
    # donor's block is copied verbatim (so a kept target serial mismatches).
    try:
        raw = json.loads(SECURITY_KEYS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    table = [None] * 64
    for vid, value in raw.get("keys", {}).items():
        i = int(vid)
        require(
            0 <= i < 64 and re.fullmatch(r"[0-9A-Fa-f]{32}", value or ""),
            f"Bad security key entry {vid}",
        )
        table[i] = bytes.fromhex(value)
    return table


def security_block(image, keys):
    # Rebuild the 32-byte A0 96-127 identification block for this image's own
    # identity. MD5 over vendor id (0x62), vendor name (20-35), serial (68-83)
    # and the bit-inverted per-vendor key, laid out as 00 00 <vid> <md5> then
    # 9 zero bytes, with a zlib CRC-32 (little-endian) appended over those 28.
    vid = image[0x62]
    require(
        vid < len(keys) and keys[vid] is not None,
        f"No security key for vendor id {vid}",
    )
    key = keys[vid]
    require(len(key) == 16, "Security key must be 16 bytes")
    digest = hashlib.md5(
        bytes([vid])
        + bytes(image[20:36])
        + bytes(image[68:84])
        + bytes(b ^ 0xFF for b in key)
    ).digest()
    body = bytes([0, 0, vid]) + digest + bytes(9)
    return body + (zlib.crc32(body) & 0xFFFFFFFF).to_bytes(4, "little")


def rebuilt_security(donor, target, keys):
    # Only rebuild the target block once we can reproduce the genuine donor's
    # own block exactly, which proves the key for this vendor id is correct.
    if security_block(donor, keys) != bytes(donor[96:128]):
        raise RuntimeError(
            "Cisco security self-test failed: the donor's own identification "
            "block did not reproduce (wrong key for its vendor id)"
        )
    return security_block(target, keys)


def optical_image(donor, ref, keys=None):
    for data in (donor, ref):
        require(
            len(data) == 512
            and data[0] == 3
            and data[2] == 7
            and data[3] & 16
            and data[12] == 103
            and data[60:62] == bytes.fromhex("0352")
            and data[92] & 64
            and data[383] in (0, 1),
            "Expected 850 nm 10G-SR LC with diagnostics and user page",
        )
        for start, end in [(0, 63), (64, 95), (256, 351)]:
            require(sum(data[start:end]) % 256 == data[end], "Invalid optical checksum")
    require(
        donor[20:36].startswith(b"CISCO")
        and donor[448:464].strip() == b"SFP-10G-SR"
        and donor[37:40] == ref[37:40],
        "Expected matching OUI and Cisco SR donor",
    )
    require(donor[68:84] != ref[68:84], "Same serial on source and target")
    result = bytearray(ref)
    for a, b in OPTICAL_FIELDS:
        result[a:b] = donor[a:b]
    if keys is not None:
        result[96:128] = rebuilt_security(donor, result, keys)
    result[63] = sum(result[:63]) % 256
    return bytes(result)


def optical(args):
    require(args.serial is None, "Optical mode preserves the target serial")
    path = pathlib.Path(args.source)
    donor = path.read_bytes() if path.is_file() else snapshot(args.source)
    if not path.is_file():
        require(stable(snapshot(args.source)) == stable(donor), "Donor changed")
    if args.save_source:
        save(args.save_source, donor)
    if not (args.target or args.input):
        require(args.save_source and not args.output, "Specify --target or --input")
        return
    ref = args.input.read_bytes() if args.input else snapshot(args.target)
    keys = load_security_keys()
    target = optical_image(donor, ref, keys)
    if keys is None:
        print(
            "No cisco-security-keys.json: donor identification block copied as-is"
            " (the GBIC id check will mismatch the preserved target serial)."
        )
    else:
        print("Rebuilt the Cisco identification block for the target serial.")
    for label, data in [("Donor", donor), ("Destination", ref), ("Planned", target)]:
        print(label, data[20:36], data[40:56], data[68:84], data[448:464])
    if args.output:
        save(args.output, target)
    print(sum(x != y for x, y in zip(ref, target)), "changed bytes")
    if ref == target or args.write is None:
        return
    require(serial_confirmed(args.write, ref[68:84]), "Current serial mismatch")
    flash(
        args.target,
        ref,
        target,
        vendor_password=args.vendor_password,
        auth_pn=args.auth_pn.encode("ascii") if args.auth_pn else None,
    )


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
    order = [i for i in range(len(ref)) if i not in (63, 95)] + [63, 95]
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


def prompt_password():
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            value = getpass.getpass("Vendor password (8 hex digits in wire order): ")
        except (getpass.GetPassWarning, EOFError, OSError):
            raise RuntimeError("Secure terminal required") from None
    require(re.fullmatch(r"[0-9A-Fa-f]{8}", value), "Expected exactly 8 hex digits")
    return bytearray.fromhex(value)


def authenticate(key, start, send, stop):
    # Only for modules whose vendor specifies one four-byte A2 transaction.
    try:
        try:
            start()
            send(0xA2)
            send(123)
            for value in key:
                send(value)
        finally:
            stop()
    except (RuntimeError, OSError):
        raise RuntimeError("Vendor password transfer failed") from None
    finally:
        key[:] = bytes(len(key))
    time.sleep(0.035)


VENDOR_PASSWORDS = pathlib.Path(__file__).with_name("vendor-passwords.json")


def module_password(pn):
    # Stored four-byte A2 123-126 password for a target whose part number
    # (A0 bytes 40-55) matches a listed module's "pn" in vendor-passwords.json.
    # Returns bytes in wire order, or None when unmatched or the file is absent.
    name = bytes(pn).rstrip(b" \x00").decode("ascii", "replace")
    try:
        catalog = json.loads(VENDOR_PASSWORDS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    for entry in catalog.get("modules", []):
        if entry.get("pn") == name and entry.get("password"):
            value = entry["password"]
            require(
                re.fullmatch(r"[0-9A-Fa-f]{8}", value),
                f"Invalid stored password for {name}",
            )
            return bytes.fromhex(value)
    return None


def serial_confirmed(write, current):
    # current: live target bytes 68-84. "auto" confirms with the module's own
    # serial; any other value must match it exactly.
    if write == "auto":
        return True
    return bool(
        write and write.isascii() and write.encode() == current.rstrip(b" \x00")
    )


SWSM, GSSR = 0x10140, 0x10160  # 82599 software semaphore and SW_FW_SYNC


def swfw(rd, wr, mask, take, timeout=2.0):
    # Take or release this port's SW_FW_SYNC PHY/I2C bit as ixgbe's
    # acquire/release_swfw_sync do. Reading SWSM test-and-sets SMBI. A holder
    # is waited out; a software bit still set after the timeout is stale (for
    # example left by an interrupted write) and is reclaimed, as the kernel
    # does. A firmware-held bit is never overridden.
    deadline = time.monotonic() + timeout
    while True:
        expired = time.monotonic() >= deadline
        for _ in range(200):
            if not rd(SWSM) & 1:
                break
            time.sleep(0.0001)
        else:
            if expired:
                raise RuntimeError("busy")
            time.sleep(0.005)
            continue
        wr(SWSM, rd(SWSM) | 2)
        try:
            if rd(SWSM) & 2:
                g = rd(GSSR)
                held = take and g & (mask | mask << 5)
                if not held or (expired and not g & mask << 5):
                    wr(GSSR, g | mask if take else g & ~mask)
                    return
                if expired:
                    raise RuntimeError("I2C busy")
            elif expired:
                raise RuntimeError("firmware busy")
        finally:
            wr(SWSM, rd(SWSM) & ~3)
        time.sleep(0.005)


def restore(args):
    # Recovery: write a known-good image to a live target without the profile
    # build, so a half-written module (invalid checksum) can be rewritten.
    require(args.target, "--restore requires a live --target")
    image = args.restore.read_bytes()
    require(len(image) in (256, 512), "Restore image must be 256 or 512 bytes")
    spans = [(0, 63), (64, 95)] + ([(256, 351)] if len(image) == 512 else [])
    for a, b in spans:
        require(sum(image[a:b]) % 256 == image[b], "Restore image checksum invalid")
    ref = snapshot(args.target)
    require(len(ref) == len(image), "Module and image size differ")
    optics = len(image) == 512
    if optics:
        # Overlay only the allowlisted identity fields onto the live image, so
        # volatile telemetry and other protected bytes stay as the module has
        # them (flash rejects any non-allowlisted change), then fix the A0 sum.
        planned = bytearray(ref)
        for i in OPTICAL_ALLOWED:
            planned[i] = image[i]
        planned[63] = sum(planned[:63]) % 256
        target = bytes(planned)
    else:
        target = image
    for label, data in (("Target", ref), ("Restore image", image)):
        print(
            label,
            bytes(data[20:36]).strip(),
            bytes(data[40:56]).strip(),
            bytes(data[68:84]).strip(),
        )
    persistent = [i for i in range(len(target)) if ref[i] != target[i]]
    print(len(persistent), "bytes will be written")
    if args.write is None:
        print("Preview only. No EEPROM write. Add --write auto to restore.")
        return
    require(serial_confirmed(args.write, ref[68:84]), "Current serial mismatch")
    flash(
        args.target,
        ref,
        target,
        vendor_password=args.vendor_password,
        auth_pn=image[40:56],
    )


def flash(name, ref, target, *, vendor_password=False, auth_pn=None):
    import fcntl

    optics = len(ref) == 512
    require(optics or not vendor_password, "Password requires optical mode")
    require(len(ref) == len(target) and len(ref) in (256, 512), "Image size mismatch")
    if optics:
        require(
            all(
                i in OPTICAL_ALLOWED or a == b
                for i, (a, b) in enumerate(zip(ref, target))
            ),
            "Protected field change",
        )

    def matches(img):
        return stable(snapshot(name)) == stable(img) if optics else dump(name) == img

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
        require(matches(ref) and (port / "device").resolve() == p, "Module changed")
        folder = pathlib.Path(tempfile.mkdtemp(prefix="dac-repair-", dir="/root"))
        save(folder / "original.bin", ref)
        save(folder / "planned.bin", target)
        print("Backup directory", folder, flush=True)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        # Intel 82599 BAR0 I2CCTL. A0h and selected A2h user bytes. Coordinate access via SWSM and GSSR.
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
                raise RuntimeError("I2C byte not acknowledged")

        def read(offset, n):
            require(reg() == 15, "I2C bus not idle")
            try:
                start()
                send(162 if offset >= 256 else 160)
                send(offset % 256)
                start()
                send(163 if offset >= 256 else 161)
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
            swfw(rd, wr, mask, take)

        def fetch(i):
            lock(True)
            try:
                return read(i, 16)
            finally:
                lock(False)

        def put(off, v):
            require(
                off in OPTICAL_ALLOWED if optics else 0 <= off < 256, "Protected offset"
            )
            require(reg() == 15, "I2C bus not idle")
            try:
                start()
                send(162 if off >= 256 else 160)
                send(off % 256)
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
                all(
                    fetch(i) == img[i : i + 16]
                    for i in range(0, len(img), 16)
                    if i not in (352, 368)
                ),
                "Direct read mismatch",
            )
            require(matches(img), "ethtool mismatch")

        used_password = False
        try:
            check(ref)
            if vendor_password:
                key = prompt_password()
            elif optics:
                stored = module_password(auth_pn if auth_pn is not None else ref[40:56])
                key = bytearray(stored) if stored is not None else None
            else:
                key = None
            if key is not None:
                used_password = True
                try:
                    check(ref)
                    lock(True)
                    try:
                        require(reg() == 15, "I2C bus not idle")
                        authenticate(key, start, send, stop)
                    finally:
                        lock(False)
                finally:
                    key[:] = bytes(len(key))
                check(ref)
            program(ref, target, change, check)
        finally:
            m.close()
        print("Verified static EEPROM data. Planned SHA256", digest(target))
        result = snapshot(name) if optics else target
        if used_password:
            # Never persist a possible password echo from the session.
            result = result[:379] + ref[379:383] + result[383:]
        save(folder / "recoded.bin", result)


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--source",
        help="Donor interface or 256-byte binary dump (required unless --restore)",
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
        help="Program the live target: pass its current serial, or 'auto' to confirm "
        "with the serial read from the module",
    )
    parser.add_argument(
        "--restore",
        type=pathlib.Path,
        metavar="IMAGE.bin",
        help="Recovery: write a known-good 256/512-byte image to --target, bypassing "
        "profile validation (allowlisted fields, checksums last, authenticated)",
    )
    parser.add_argument(
        "--optical",
        action="store_true",
        help="Cisco 10G-SR profile, preserve target serial and diagnostics (512-byte dumps)",
    )
    parser.add_argument(
        "--vendor-password",
        action="store_true",
        help="Force a manual A2 123-126 password prompt, overriding auto-detection "
        "(optical writes only)",
    )
    parser.add_argument(
        "--auth-pn",
        metavar="PART_NUMBER",
        help="Look up the vendor password by this part number instead of the live "
        "module's, to re-authenticate a module recoded away from its original PN",
    )
    args = parser.parse_args()
    if args.vendor_password and not (
        (args.optical or args.restore) and args.target and args.write
    ):
        parser.error(
            "--vendor-password requires --optical/--restore, --target and --write"
        )
    if args.auth_pn and not (args.optical and args.target):
        parser.error("--auth-pn requires --optical and --target")
    if args.write is not None and not args.target:
        parser.error("--write requires --target")
    if args.restore:
        if args.source or args.optical or args.serial or args.input or args.output:
            parser.error("--restore uses only --target and --write")
        return restore(args)
    if not args.source:
        parser.error("--source is required")
    if args.optical:
        return optical(args)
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
    require(serial_confirmed(args.write, ref[68:84]), "Current serial mismatch")
    require(ref != donor, "Destination matches donor. Check the cable and port.")
    flash(args.target, ref, target)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        raise SystemExit(str(exc)) from None
