import struct

LINKTYPE_USBPCAP = 249


class PcapError(Exception):
    pass


class PcapStream:
    def __init__(self):
        self._buf = bytearray()
        self._format = None
        self._endian = "<"
        self._nano = False
        self._linktype = None
        self._interfaces = []

    @property
    def linktype(self):
        return self._linktype

    def feed(self, data):
        self._buf.extend(data)
        out = []
        while True:
            rec = self._next()
            if rec is None:
                break
            if rec is not False:
                out.append(rec)
        return out

    def _next(self):
        buf = self._buf
        if self._format is None:
            if len(buf) < 4:
                return None
            magic = bytes(buf[:4])
            if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
                self._format, self._endian = "pcap", "<"
                self._nano = magic == b"\x4d\x3c\xb2\xa1"
            elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
                self._format, self._endian = "pcap", ">"
                self._nano = magic == b"\xa1\xb2\x3c\x4d"
            elif magic == b"\x0a\x0d\x0d\x0a":
                self._format = "pcapng"
            else:
                raise PcapError("Unbekanntes Dateiformat")
            if self._format == "pcap":
                if len(buf) < 24:
                    self._format = None
                    return None
                self._linktype = struct.unpack(self._endian + "I", buf[20:24])[0] & 0x0FFFFFFF
                del buf[:24]
            return False
        if self._format == "pcap":
            return self._next_pcap()
        return self._next_pcapng()

    def _next_pcap(self):
        buf = self._buf
        if len(buf) < 16:
            return None
        sec, frac, incl, _orig = struct.unpack(self._endian + "IIII", buf[:16])
        if incl > 0x4000000:
            raise PcapError("Beschädigter Datensatz")
        if len(buf) < 16 + incl:
            return None
        data = bytes(buf[16:16 + incl])
        del buf[:16 + incl]
        ts = sec + frac / (1e9 if self._nano else 1e6)
        return ts, self._linktype, data

    def _next_pcapng(self):
        buf = self._buf
        if len(buf) < 12:
            return None
        btype = bytes(buf[:4])
        if btype == b"\x0a\x0d\x0d\x0a":
            bom = bytes(buf[8:12])
            if bom == b"\x4d\x3c\x2b\x1a":
                self._endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                self._endian = ">"
            else:
                raise PcapError("Ungültiger pcapng-Header")
            self._interfaces = []
        e = self._endian
        btype_n, blen = struct.unpack(e + "II", buf[:8])
        if blen < 12 or blen > 0x4000000:
            raise PcapError("Beschädigter pcapng-Block")
        if len(buf) < blen:
            return None
        body = bytes(buf[8:blen - 4])
        del buf[:blen]
        if btype_n == 1:
            linktype = struct.unpack(e + "H", body[:2])[0]
            resol = 1e-6
            opts = body[8:]
            while len(opts) >= 4:
                code, olen = struct.unpack(e + "HH", opts[:4])
                if code == 0:
                    break
                val = opts[4:4 + olen]
                if code == 9 and olen >= 1:
                    v = val[0]
                    resol = 2 ** -(v & 0x7F) if v & 0x80 else 10 ** -v
                opts = opts[4 + ((olen + 3) & ~3):]
            self._interfaces.append((linktype, resol))
            if self._linktype is None:
                self._linktype = linktype
            return False
        if btype_n == 6:
            iface, hi, lo, caplen, _orig = struct.unpack(e + "IIIII", body[:20])
            linktype, resol = self._interfaces[iface] if iface < len(self._interfaces) else (self._linktype, 1e-6)
            data = body[20:20 + caplen]
            ts = ((hi << 32) | lo) * resol
            return ts, linktype, data
        if btype_n == 3:
            olen = struct.unpack(e + "I", body[:4])[0]
            linktype, _ = self._interfaces[0] if self._interfaces else (self._linktype, 1e-6)
            return 0.0, linktype, body[4:4 + olen]
        return False


class PcapWriter:
    def __init__(self, path, linktype=LINKTYPE_USBPCAP, snaplen=65535):
        self._fh = open(path, "wb")
        self._fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, linktype))
        self.path = path

    def write(self, ts, data):
        sec = int(ts)
        usec = int(round((ts - sec) * 1e6))
        if usec >= 1000000:
            sec += 1
            usec -= 1000000
        self._fh.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
        self._fh.write(data)

    def flush(self):
        self._fh.flush()

    def close(self):
        try:
            self._fh.close()
        except OSError:
            pass
