import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from usblens.decoders.base import crc16_modbus
from usblens.pcap import PcapStream
from usblens.session import Session

from sample import Gen

def build(path):
    g = Gen(path)
    bus = 1
    mouse = 4
    dev = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0200, 0, 0, 0, 8, 0x046D, 0xC52B, 0x1200, 1, 2, 0, 1)
    rd = bytes.fromhex("05010902a1010901a1000509190129051500250195057501810295017503810105010930093115812581750895028106c0c0")
    cfg = bytes([9, 2, 34, 0, 1, 1, 0, 0xA0, 50, 9, 4, 0, 0, 1, 3, 1, 2, 0, 9, 0x21, 0x11, 1, 0, 1, 0x22, len(rd), 0, 7, 5, 0x81, 3, 4, 0, 10])
    g.control_in(bus, mouse, 0x80, 6, 0x0100, 0, 18, dev)
    g.control_in(bus, mouse, 0x80, 6, 0x0200, 0, len(cfg), cfg)
    g.control_in(bus, mouse, 0x81, 6, 0x2200, 0, len(rd), rd)
    g.bulk_in(bus, mouse, 0x81, bytes([0x01, 0x05, 0xFE]), xfer=1)

    kb = 6
    kcfg = bytes([9, 2, 25, 0, 1, 1, 0, 0xA0, 50, 9, 4, 0, 0, 1, 3, 1, 1, 0, 7, 5, 0x81, 3, 8, 0, 10])
    g.control_in(bus, kb, 0x80, 6, 0x0200, 0, len(kcfg), kcfg)
    g.bulk_in(bus, kb, 0x81, bytes([0x02, 0, 0x0B, 0, 0, 0, 0, 0]), xfer=1)

    st = 8
    scfg = bytes([9, 2, 32, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 2, 8, 6, 0x50, 0, 7, 5, 0x81, 2, 64, 0, 0, 7, 5, 0x02, 2, 64, 0, 0])
    g.control_in(bus, st, 0x80, 6, 0x0200, 0, len(scfg), scfg)
    cbw = struct.pack("<IIIBBB", 0x43425355, 7, 36, 0x80, 0, 6) + bytes([0x12, 0, 0, 0, 36, 0]) + bytes(10)
    g.bulk_out(bus, st, 0x02, cbw)
    inq = bytes([0, 0x80, 4, 2, 31, 0, 0, 0]) + b"SanDisk " + b"Cruzer Blade    " + b"1.00"
    g.bulk_in(bus, st, 0x81, inq)
    g.bulk_in(bus, st, 0x81, struct.pack("<IIIB", 0x53425355, 7, 0, 0))
    cbw = struct.pack("<IIIBBB", 0x43425355, 8, 4096, 0x80, 0, 10) + bytes([0x28, 0, 0, 0, 0x08, 0, 0, 0, 8, 0]) + bytes(6)
    g.bulk_out(bus, st, 0x02, cbw)

    ser = 9
    sdev = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0200, 0, 0, 0, 8, 0x0403, 0x6001, 0x0600, 1, 2, 3, 1)
    g.control_in(bus, ser, 0x80, 6, 0x0100, 0, 18, sdev)
    g.control_out(bus, ser, 0x40, 0x03, 0x4138, 0)
    g.control_out(bus, ser, 0x40, 0x04, 0x0008, 0)
    req = bytes([1, 3, 0, 0, 0, 2])
    req += struct.pack("<H", crc16_modbus(req))
    g.bulk_out(bus, ser, 0x02, req)
    resp = bytes([1, 3, 4, 0, 0x2A, 0x01, 0x00])
    resp += struct.pack("<H", crc16_modbus(resp))
    g.bulk_in(bus, ser, 0x81, b"\x01\x60" + resp)
    g.w.close()


def test_decoders():
    path = os.path.join(tempfile.mkdtemp(), "d.pcap")
    build(path)
    s = Session(tempfile.mkdtemp())
    for ts, lt, d in PcapStream().feed(open(path, "rb").read()):
        s.add_record(ts, lt, d)
    sums = [p.summary for p in s.packets]
    joined = "\n".join(sums)
    print(joined)
    assert any("Taste 1" in x and "X=5" in x and "Y=-2" in x for x in sums)
    assert any("Tastatur: Shift + H" in x for x in sums)
    assert any("INQUIRY-Daten: SanDisk Cruzer Blade 1.00" in x for x in sums)
    assert any("CSW OK" in x for x in sums)
    assert any("READ(10) LBA 2.048, 8 Blöcke" in x for x in sums)
    assert any("FTDI Baudrate ≈ 9.600 Bd" in x for x in sums)
    assert any("FTDI Datenformat 8N1" in x for x in sums)
    assert any("Modbus RTU Slave 1: Read Holding Registers ab 0, Anzahl 2" in x for x in sums)
    assert any("Read Holding Registers → 42, 256" in x for x in sums)
    assert s.protocols.get("HID") and s.protocols.get("SCSI") and s.protocols.get("Modbus")
