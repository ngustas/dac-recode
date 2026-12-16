#!/usr/bin/env python3
"""Watch one or more interfaces and exit on the first module change.

Fingerprints each port by its EEPROM serial (A0 68-83), self-baselining at
launch. Fires on any change from that baseline: a port going empty, a port
gaining a module, or a port's module being swapped for a different one (so a
fast hot-swap that never reads 'empty' between polls is still caught).
Prints one event line then exits: "CHANGED <port> <present|empty>".
Optical recoding preserves the serial, so converting a module in place does
not trip a freshly-relaunched watcher.

Usage: wait-module.py [iface ...]   (defaults to nic6 nic7)
Drives repeated conversions: wait, read the inserted module, recode, re-run.
"""
import subprocess
import sys
import time

PORTS = tuple(sys.argv[1:]) or ("nic6", "nic7")


def fingerprint(port):
    try:
        d = subprocess.check_output(
            ["ethtool", "-m", port, "raw", "on"], stderr=subprocess.DEVNULL
        )
        return d[68:84].hex() if len(d) >= 84 else "short"
    except (subprocess.SubprocessError, OSError):
        return "empty"


base = {p: fingerprint(p) for p in PORTS}
while True:
    for p in PORTS:
        cur = fingerprint(p)
        if cur != base[p]:
            print(f"CHANGED {p} {'empty' if cur == 'empty' else 'present'}", flush=True)
            sys.exit(0)
    time.sleep(2)
