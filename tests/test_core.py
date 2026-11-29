import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from usblens.capture import parse_devices, parse_interfaces
from usblens.pcap import PcapStream
from usblens.session import Session

from sample import build


def load(data, chunk=997):
    s = Session(tempfile.mkdtemp())
    ps = PcapStream()
    for i in range(0, len(data), chunk):
        for ts, lt, d in ps.feed(data[i:i + chunk]):
            s.add_record(ts, lt, d)
    return s


def sample_bytes():
    path = os.path.join(tempfile.mkdtemp(), "s.pcap")
    build(path)
    with open(path, "rb") as fh:
        return fh.read()


def to_pcapng(pcap):
    def block(t, body):
        body += b"\0" * ((4 - len(body) % 4) % 4)
        ln = len(body) + 12
        return struct.pack("<II", t, ln) + body + struct.pack("<I", ln)

    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", 249, 0, 65535) + struct.pack("<HHB3x", 9, 1, 9) + struct.pack("<HH", 0, 0))
    pos = 24
    while pos < len(pcap):
        sec, usec, incl, orig = struct.unpack("<IIII", pcap[pos:pos + 16])
        data = pcap[pos + 16:pos + 16 + incl]
        ts = sec * 10**9 + usec * 1000
        out += block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, incl, orig) + data)
        pos += 16 + incl
    return out


def test_pcap_decoding():
    s = load(sample_bytes())
    assert len(s.packets) == 264
    dev = s.devices["1.5"]
    assert dev.vid == 0x2E8A and dev.label() == "Pico CAT Bridge"
    assert dev.interfaces == {0: 0x02, 1: 0x0A}
    assert "115200 Baud, 8N1" in s.packets[16].summary
    assert "DTR=1 RTS=1" in s.packets[18].summary
    assert s.packets[17].pair == 16 and s.packets[16].pair == 17
    assert s.export_stream("out", "1.5", 2).startswith(b"ID;FA;MD;IF;")
    assert s.packets[-1].summary.endswith("CANCELED")
    assert s.devices["1.3"].label() == "USB Optical Mouse"


def test_pcapng_matches_pcap():
    raw = sample_bytes()
    a = load(raw)
    b = load(to_pcapng(raw), chunk=313)
    assert len(a.packets) == len(b.packets)
    assert all(abs(x.ts - y.ts) < 1e-6 and x.payload == y.payload for x, y in zip(a.packets, b.packets))


def test_extcap_parsing():
    ifs = parse_interfaces("extcap {version=1.5}\ninterface {value=\\\\.\\USBPcap1}{display=USBPcap1}\n")
    assert ifs == [{"id": "\\\\.\\USBPcap1", "name": "USBPcap1"}]
    cfg = (
        "arg {number=99}{call=--devices}{display=Attached USB Devices}{type=multicheck}\n"
        "value {arg=99}{value=1}{display=[1] Hub}{enabled=true}\n"
        "value {arg=99}{value=4}{display=[4] Serial}{enabled=true}{parent=1}\n"
        "value {arg=99}{value=4_1}{display=COM3}{enabled=false}{parent=4}\n"
    )
    roots = parse_devices(cfg)
    assert roots[0]["address"] == 1
    assert roots[0]["children"][0]["label"] == "Serial"
    assert roots[0]["children"][0]["children"][0]["address"] is None


def test_challenge_response_not_on_normal_device():
    from usblens.analysis import challenge_response
    s = load(sample_bytes())
    for dk in s.devices:
        r = challenge_response(s, dk)
        assert r["detected"] is False, (dk, r["signals"])
