import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from usblens.probe import DemoBackend, known
from usblens.probe.serialprobe import QUERIES, SerialSession, interpret


def test_demo_describe_relay():
    b = DemoBackend()
    devs = b.list_devices()
    info = b.describe(devs[0]["id"])
    assert info["known"]["kind"] == known.HID_RELAY and info["known"]["channels"] == 2
    assert info["product"] == "USBRelay2"
    hid = info["interfaces"][0]["hid"]
    assert any(f["type"] == "feature" for f in hid["fields"])
    b.feature_set("x", bytes.fromhex("00FF02"))
    st = known.parse_relay_status(b.feature_get("x", 0, 9), 2)
    assert st["serial"] == "ABCDE" and st["relays"] == [False, True]


def test_serial_queries_demo():
    b = DemoBackend()
    got = []
    s = SerialSession("COM7", 9600, got.append, b.serial_port("COM7"))
    s.open()
    resp, _ = s.query(b"M115\n", 1.0)
    s.close()
    assert interpret(resp).startswith("Marlin-Firmware")
    assert QUERIES[0]["id"] == "listen"
    assert interpret(b"FA00014074000;") == "Frequenz 14,074000 MHz"
