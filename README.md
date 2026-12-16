# dac-recode

Copy a known-good passive SFP+ direct-attach copper (DAC) cable end, assign a new serial number, and verify the result. The Python script can build images offline, read modules with Linux `ethtool`, or write through an Intel 82599 port.

## Before you start

- Python 3.9+ with no third-party packages. Live reads need Linux and `ethtool`.
- Writes require root on x86-64 Linux, an Intel 82599 (`8086:10fb`) using `ixgbe`, and access to PCI BAR0. Use a spare, administratively down port with no upper interfaces or virtual functions.
- Match the physical cable model, length, speed and **end role**. The two ends may use different compatibility profiles. The script checks passive SFP identification, standard checksums, length and nominal rate. It cannot establish electrical compatibility.
- The entire 256-byte A0 image is copied, including the donor's date and proprietary identifiers. Only the standard serial and checksums are rebuilt. Use a unique serial of 1–16 printable ASCII characters with no leading or trailing spaces.

## Single-port workflow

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

## Offline use

```sh
python3 dac-recode.py --source donor.bin --input original.bin --serial NEW-1 --output planned.bin
python3 -m unittest -v
```

Tests use synthetic images and simulated writes. The original repair was verified with an Intel 82599 and a Cisco Catalyst 9300 inventory read. Other adapters and cable combinations have not been validated.

## References

- [Linux ixgbe I²C implementation](https://github.com/torvalds/linux/blob/v7.0/drivers/net/ethernet/intel/ixgbe/ixgbe_phy.c)
- [x520-sfp-flash](https://github.com/dcmc/x520-sfp-flash) for prior work on direct 82599 I²C access
