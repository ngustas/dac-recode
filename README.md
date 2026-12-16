# dac-recode

Copy a passive SFP+ direct-attach copper (DAC) cable profile with a new serial number, or apply a Cisco 10G-SR optical profile while preserving the target optic's serial and calibration. The Python script can build images offline, read modules with Linux `ethtool`, or write through an Intel 82599 port.

## Before you start

- Python 3.9+ with no third-party packages. Live reads need Linux and `ethtool`.
- Writes require root on x86-64 Linux, an Intel 82599 (`8086:10fb`) using `ixgbe`, and access to PCI BAR0. Use a spare, administratively down port with no upper interfaces or virtual functions.
- Match the physical cable model, length, speed and **end role**. The two ends may use different compatibility profiles. The script checks passive SFP identification, standard checksums, length and nominal rate. It cannot establish electrical compatibility.
- The entire 256-byte A0 image is copied, including the donor's date and proprietary identifiers. Only the standard serial and checksums are rebuilt. Use a unique serial of 1–16 printable ASCII characters with no leading or trailing spaces.

## Single-port DAC workflow

Replace the interface and example serials below. Insert the known-good end and save it first.

```sh
sudo python3 dac-recode.py --source enp4s0f1 --save-source donor.bin
```

Swap in the corresponding target end. Preview the proposed changes and check the destination serial.

```sh
sudo python3 dac-recode.py --source donor.bin --target enp4s0f1 --serial NEW-1
```

To program the target, supply its **current** serial after `--write`. Keep the cable seated and avoid other NIC operations until verification finishes.

```sh
sudo python3 dac-recode.py --source donor.bin --target enp4s0f1 --serial NEW-1 --write OLD-1
```

With two ports, replace `donor.bin` with the donor interface name. Only the target uses the direct PCI programming path.

The script saves original and planned images under `/root/dac-repair-*/`, writes changed bytes with checksums last, then checks all 256 bytes via I²C and ethtool. It attempts rollback on errors. Power loss, hardware failure or write protection can prevent recovery. Keep the backup and test switch recognition and link performance separately.

## Experimental optical mode

Use `--optical` for matching 850 nm LC 10G-SR modules with a Cisco SR donor, matching OUI, and 512-byte dumps. Omit `--serial`. The target retains its serial, date, reach, diagnostic settings, calibration and thresholds. Only A0 bytes 3–11, 20–35, 40–59, 63 and 96–127 and A2 user bytes 128–159 and 192–223 are eligible for changes. Proprietary donor IDs may be duplicated or fail validation with a different serial.

```sh
python3 dac-recode.py --optical --source donor.bin --input original.bin --output planned.bin
sudo python3 dac-recode.py --optical --source enp4s0f1 --target enp4s0f0
```

The live command previews only. Adding `--write CURRENT_SERIAL` requests programming. Never flash the whole 512-byte file with a raw programmer. Live telemetry and control registers are included in the dump.

**Hardware test** — One Blade Network BN-CKM-SP-SR revision 01 ignored unauthenticated writes. After password entry on an Intel X520, all 111 planned changes matched the Cisco-Avago SFBR-7702SDZ-CS5 donor profile. All three checksums passed, and the target serial, calibration and diagnostic thresholds were unchanged. Persistence after a power cycle, switch acceptance and link performance remain unverified.

### Vendor-authorized optical writes

Some optical modules reject writes until a single four-byte password transaction at A2 bytes 123–126, with access lasting through programming and rollback. [SFF-8472 section 10.2](https://members.snia.org/document/dl/25916#page=51) leaves these locations vendor-specific; confirm the procedure for your module with its vendor.

Known module passwords live in [`vendor-passwords.json`](vendor-passwords.json), in `11223344` wire order. On an optical `--write`, the script reads the live target's part number (A0 bytes 40–55); when it matches a module's `pn` there, it auto-sends that `password` with no flag or prompt. A `BN-CKM-SP-SR` target, for example, authenticates with `9BB03DFA` automatically. Root, the correct 82599 port, serial confirmation and readback are still required.

Pass `--write auto` to confirm with the serial the module already carries (preserved, not changed) rather than typing it. A detected module then rewrites with no prompts at all:

```sh
sudo python3 dac-recode.py --optical --source cisco-donor.bin --target nic6 --write auto
```

Add `--vendor-password` to force a manual hidden prompt instead of auto-detection — for a module not listed, or to override the stored value. Enter eight hex digits in transmission order; never put the password on the command line.

The script sends the password once after backup and revalidation. Acknowledgment does not prove authorization. Data writes still require readback and use the same optical allowlist. The final dump uses pre-authentication values for the password field. Follow the vendor's instructions to end the session. There is no automatic relock.

### Cisco identification block

A genuine Cisco optic carries a 32-byte signature at A0 bytes 96–127 that binds the module's vendor id (byte 98), vendor name and serial to a per-vendor secret. A recoded module that keeps its own serial fails this check, which a Catalyst logs as `%GBIC_SECURITY_CRYPT-4-ID_MISMATCH` (severity 4, non-blocking).

If a local `cisco-security-keys.json` sits next to the script, optical mode rebuilds this block for the target's own serial so the signature is valid. The file maps each `0`–`63` vendor id to its 16-byte key as 32 hex characters:

```json
{ "keys": { "6": "00112233445566778899aabbccddeeff" } }
```

The keys are proprietary and are not included here; the file is gitignored. Before rewriting any target the script reproduces the donor's own block byte for byte as a self-test and aborts if it cannot, so a wrong or missing key never writes a bad signature. Without the file the donor's block is copied verbatim and the mismatch warning remains.

A module already recoded away from its original vendor no longer matches a stored password by its live part number, so auto-authentication finds nothing. Pass `--auth-pn` with the module's **original** part number to look up the password anyway:

```sh
sudo python3 dac-recode.py --optical --source cisco-donor.bin --target nic6 --auth-pn BN-CKM-SP-SR --write auto
```

### Recovering a half-written module

If a write is interrupted, the module is left with an invalid checksum and the normal commands refuse to read it (`Invalid optical checksum`). Each write saves the pre-write image under `/root/dac-repair-*/original.bin`. Restore it with `--restore`, which skips the profile build, rewrites only allowlisted fields with the checksum last, and re-authenticates from the image's own identity (so a scrambled part-number field still unlocks):

```sh
sudo python3 dac-recode.py --restore /root/dac-repair-XXXX/original.bin --target nic7 --write auto
```

Omit `--write` for a preview. Keep the port administratively down and the switch-side cable unplugged during recovery, so the driver's SFP polling does not contend for the I²C bus and interrupt the write.

### Watching for modules

`wait-module.py` polls one or more interfaces and exits on the first change — a module inserted, removed, or swapped for a different one. It fingerprints each port by serial, so a fast hot-swap that never reads empty between polls is still caught. It takes the interfaces to watch as arguments (default `nic6 nic7`) and prints one `CHANGED <iface> <present|empty>` line. Use it to drive repeated optical conversions: wait, read the inserted module, recode it, then re-run.

```sh
python3 wait-module.py nic6 nic7
```

## Offline use

```sh
python3 dac-recode.py --source donor.bin --input original.bin --serial NEW-1 --output planned.bin
python3 -m unittest -v
```

Tests use synthetic images and simulated writes. The original repair was verified with an Intel 82599 and a Cisco Catalyst 9300 inventory read. Other adapters and cable combinations have not been validated.

## References

- [Linux ixgbe I²C implementation](https://github.com/torvalds/linux/blob/v7.0/drivers/net/ethernet/intel/ixgbe/ixgbe_phy.c)
- [x520-sfp-flash](https://github.com/dcmc/x520-sfp-flash) for prior work on direct 82599 I²C access
