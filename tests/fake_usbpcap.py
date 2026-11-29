#!/usr/bin/env python3
import os
import struct
import sys
import time

args = sys.argv[1:]
if "--extcap-interfaces" in args:
    print("extcap {version=1.5.4.0}{help=https://desowin.org/usbpcap/}")
    print("interface {value=\\\\.\\USBPcap1}{display=USBPcap1}")
    print("interface {value=\\\\.\\USBPcap2}{display=USBPcap2}")
    sys.exit(0)
if "--extcap-config" in args:
    iface = args[args.index("--extcap-interface") + 1]
    print("arg {number=0}{call=--snaplen}{display=Snapshot length}{type=selector}")
    print("arg {number=99}{call=--devices}{display=Attached USB Devices}{tooltip=Select individual devices to capture from}{type=multicheck}")
    if iface.endswith("1"):
        print("value {arg=99}{value=1}{display=[1] Generic USB Hub}{enabled=true}")
        print("value {arg=99}{value=3}{display=[3] USB-Eingabegerät}{enabled=true}{parent=1}")
        print("value {arg=99}{value=3_1}{display=HID-konforme Maus}{enabled=false}{parent=3}")
        print("value {arg=99}{value=5}{display=[5] USB-Verbundgerät}{enabled=true}{parent=1}")
        print("value {arg=99}{value=5_1}{display=Serielles USB-Gerät (COM7)}{enabled=false}{parent=5}")
    else:
        print("value {arg=99}{value=2}{display=[2] USB-Massenspeichergerät}{enabled=true}")
    sys.exit(0)
src = os.environ.get("FAKE_PCAP")
data = open(src, "rb").read()
out = sys.stdout.buffer
out.write(data[:24])
out.flush()
pos = 24
while pos < len(data):
    incl = struct.unpack("<I", data[pos + 8:pos + 12])[0]
    out.write(data[pos:pos + 16 + incl])
    out.flush()
    pos += 16 + incl
    time.sleep(0.01)
while True:
    time.sleep(1)
