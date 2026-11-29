import struct
import sys

sys.path.insert(0, __file__.rsplit("/", 2)[0])

from usblens.pcap import PcapWriter


class Gen:
    def __init__(self, path):
        self.w = PcapWriter(path)
        self.t = 1763324000.0
        self.irp = 0xFFFF8F0A12340000

    def rec(self, irp, info, bus, dev, ep, xfer, data=b"", func=9, status=0, stage=None, dt=0.0004):
        self.t += dt
        hlen = 27 + (1 if xfer == 2 else 0)
        hdr = struct.pack("<HQIHBHHBBI", hlen, irp, status, func, info, bus, dev, ep, xfer, len(data))
        if xfer == 2:
            hdr += bytes([stage])
        self.w.write(self.t, hdr + data)

    def next_irp(self):
        self.irp += 0x40
        return self.irp

    def control_in(self, bus, dev, bm, req, val, idx, length, reply, status=0):
        irp = self.next_irp()
        setup = struct.pack("<BBHHH", bm, req, val, idx, length)
        self.rec(irp, 0, bus, dev, 0x80, 2, setup, func=0x08 if bm & 0x60 else 0x0B, stage=0)
        self.rec(irp, 1, bus, dev, 0x80, 2, reply, func=0x08, stage=3, status=status, dt=0.0006)

    def control_out(self, bus, dev, bm, req, val, idx, payload=b""):
        irp = self.next_irp()
        setup = struct.pack("<BBHHH", bm, req, val, idx, len(payload))
        self.rec(irp, 0, bus, dev, 0x00, 2, setup + payload, func=0x08, stage=0)
        self.rec(irp, 1, bus, dev, 0x00, 2, b"", func=0x08, stage=3, dt=0.0005)

    def bulk_out(self, bus, dev, ep, data):
        irp = self.next_irp()
        self.rec(irp, 0, bus, dev, ep, 3, data)
        self.rec(irp, 1, bus, dev, ep, 3, b"", dt=0.0002)

    def bulk_in(self, bus, dev, ep, data, wait=0.004, xfer=3, status=0):
        irp = self.next_irp()
        self.rec(irp, 0, bus, dev, ep, xfer, b"")
        self.rec(irp, 1, bus, dev, ep, xfer, data, dt=wait, status=status)


def strdesc(s):
    b = s.encode("utf-16-le")
    return bytes([len(b) + 2, 3]) + b


def build(path):
    g = Gen(path)
    bus, dev = 1, 5
    dev_desc = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0200, 0xEF, 0x02, 0x01, 64, 0x2E8A, 0x000A, 0x0100, 1, 2, 3, 1)
    cfg = bytes([9, 2, 0, 0, 2, 1, 0, 0x80, 50])
    iad = bytes([8, 0x0B, 0, 2, 0x02, 0x02, 0x01, 0])
    if0 = bytes([9, 4, 0, 0, 1, 0x02, 0x02, 0x01, 0])
    cs = bytes([5, 0x24, 0x00, 0x10, 0x01]) + bytes([4, 0x24, 0x02, 0x02])
    ep_int = bytes([7, 5, 0x83, 3, 16, 0, 16])
    if1 = bytes([9, 4, 1, 0, 2, 0x0A, 0, 0, 0])
    ep_out = bytes([7, 5, 0x02, 2, 64, 0, 0])
    ep_in = bytes([7, 5, 0x81, 2, 64, 0, 0])
    body = cfg + iad + if0 + cs + ep_int + if1 + ep_out + ep_in
    body = body[:2] + struct.pack("<H", len(body)) + body[4:]

    g.control_in(bus, dev, 0x80, 6, 0x0100, 0, 18, dev_desc)
    g.control_in(bus, dev, 0x80, 6, 0x0200, 0, 9, body[:9])
    g.control_in(bus, dev, 0x80, 6, 0x0200, 0, len(body), body)
    g.control_in(bus, dev, 0x80, 6, 0x0300, 0, 255, bytes([4, 3, 0x07, 0x04]))
    g.control_in(bus, dev, 0x80, 6, 0x0301, 0x0407, 255, strdesc("Raspberry Pi"))
    g.control_in(bus, dev, 0x80, 6, 0x0302, 0x0407, 255, strdesc("Pico CAT Bridge"))
    g.control_in(bus, dev, 0x80, 6, 0x0303, 0x0407, 255, strdesc("E6614C311B4D2F21"))
    g.control_out(bus, dev, 0x00, 9, 1, 0)
    g.control_out(bus, dev, 0x21, 0x20, 0, 0, struct.pack("<IBBB", 115200, 0, 0, 8))
    g.control_out(bus, dev, 0x21, 0x22, 3, 0)
    g.control_in(bus, dev, 0xA1, 0x21, 0, 0, 7, struct.pack("<IBBB", 115200, 0, 0, 8))

    hid = 3
    hid_dev = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0200, 0, 0, 0, 8, 0x046D, 0xC077, 0x7200, 1, 2, 0, 1)
    g.control_in(bus, hid, 0x80, 6, 0x0100, 0, 18, hid_dev)
    hcfg = bytes([9, 2, 34, 0, 1, 1, 0, 0xA0, 50, 9, 4, 0, 0, 1, 3, 1, 2, 0, 9, 0x21, 0x11, 1, 0, 1, 0x22, 52, 0, 7, 5, 0x81, 3, 4, 0, 10])
    g.control_in(bus, hid, 0x80, 6, 0x0200, 0, len(hcfg), hcfg)
    g.control_in(bus, hid, 0x80, 6, 0x0302, 0x0409, 255, strdesc("USB Optical Mouse"))
    g.control_out(bus, hid, 0x21, 0x0A, 0, 0)

    cmds = [
        (b"ID;", b"ID024;"), (b"FA;", b"FA00014074000;"), (b"MD;", b"MD2;"), (b"IF;", b"IF00014074000      000000022000000080 ;"),
        (b"FA00014074500;", None), (b"FA;", b"FA00014074500;"), (b"SM0;", b"SM00012;"), (b"PC;", b"PC050;"),
    ]
    for k in range(6):
        for c, r in cmds:
            g.bulk_out(bus, dev, 0x02, c)
            if r:
                g.bulk_in(bus, dev, 0x81, r, wait=0.003 + 0.001 * (k % 3))
            if k % 2 == 0:
                g.bulk_in(bus, hid, 0x81, bytes([0, (k * 3) & 0xFF, 0xFE, 0]), wait=0.008, xfer=1)
        g.t += 0.25
    g.bulk_in(bus, dev, 0x83, bytes([0xA1, 0x20, 0, 0, 0, 0, 2, 0, 0x03, 0]), xfer=1)
    g.bulk_out(bus, dev, 0x02, bytes(range(0x00, 0x30)))
    g.bulk_in(bus, dev, 0x81, b"", status=0xC0010000)
    g.w.close()


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else "sample.pcap")
