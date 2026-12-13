#!/usr/bin/env python3
"""Reads a controller's pairing label over USB and turns it into a QR code.

The label is what the app scans to pair: "GG1:<UID>:<pairing code>". The
code never travels over Bluetooth and the controller only prints it when
asked over the serial port, so run this with the controller plugged in:

    ~/.platformio/penv/bin/python scripts/pairing_label.py /dev/cu.usbserial-XXXX

It prints the label and, when a QR library is available (`qrcode` or
`segno`), writes <UID>_pairing_label.png next to this script. Whoever holds
that label can pair the controller: print it, stick it on the device and
don't keep copies around.
"""

import argparse
import pathlib
import re
import sys
import time

LABEL = re.compile(r"PAIRING_LABEL (GG1:[0-9A-F]{12}:[A-Z2-7]{26})\s*$")


def read_label(port: str, baud: int, timeout: float) -> str:
    try:
        import serial
    except ImportError:
        sys.exit("pyserial not found: run this with PlatformIO's Python "
                 "(~/.platformio/penv/bin/python).")

    with serial.Serial(port, baud, timeout=0.5) as connection:
        # Opening the port resets most ESP32 boards: let it boot, then ask.
        deadline = time.monotonic() + timeout
        next_request = time.monotonic() + 2.5
        while time.monotonic() < deadline:
            if time.monotonic() >= next_request:
                connection.write(b"pairing-code\n")
                next_request = time.monotonic() + 3.0
            line = connection.readline().decode("ascii", errors="replace")
            if line.startswith("PAIRING_LABEL_ERROR"):
                sys.exit("The controller could not produce its pairing code: " + line.strip())
            match = LABEL.search(line)
            if match:
                return match.group(1)
    sys.exit("No answer from the controller. Is this the right port, and is "
             "the firmware one that supports `pairing-code`?")


def write_qr(label: str, path: pathlib.Path) -> bool:
    try:
        import qrcode

        qrcode.make(label).save(path)
        return True
    except ImportError:
        pass
    try:
        import segno

        segno.make(label, error="m").save(str(path), scale=8, border=4)
        return True
    except ImportError:
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("port", help="serial port of the controller, e.g. /dev/cu.usbserial-01E7DFA4")
    parser.add_argument("--baud", type=int, default=115200)
    parser.add_argument("--timeout", type=float, default=20.0, help="seconds to wait for the controller")
    parser.add_argument("--out", type=pathlib.Path, help="where to write the QR image (PNG)")
    args = parser.parse_args()

    label = read_label(args.port, args.baud, args.timeout)
    uid = label.split(":")[1]
    print(label)

    out = args.out or pathlib.Path(__file__).resolve().parent / f"{uid}_pairing_label.png"
    if write_qr(label, out):
        print(f"QR code written to {out}", file=sys.stderr)
    else:
        print("No QR library found (pip install qrcode[pil] or segno). To make the "
              "QR code another way, encode exactly the line above as text, e.g.:\n"
              f"  qrencode -o {uid}_pairing_label.png '{label}'", file=sys.stderr)


if __name__ == "__main__":
    main()
