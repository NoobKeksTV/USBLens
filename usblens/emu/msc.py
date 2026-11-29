import os
import struct

CBW_SIG = 0x43425355
CSW_SIG = 0x53425355


class MscTarget:
    def __init__(self, cfg):
        self.block = 512
        self.readonly = bool(cfg.get("readonly"))
        self.vendor = (cfg.get("vendor") or "USB Lens")[:8]
        self.product = (cfg.get("product") or "Virtueller Stick")[:16]
        self.revision = (cfg.get("revision") or "1.00")[:4]
        path = (cfg.get("image") or "").strip().strip('"')
        self.fh = None
        self.ram = None
        self.source = "RAM"
        if path:
            if not os.path.isfile(path):
                raise ValueError(f"Image-Datei nicht gefunden: {path}")
            self.fh = open(path, "rb" if self.readonly else "r+b")
            self.fh.seek(0, 2)
            size = self.fh.tell()
            self.source = path
        else:
            size = max(1, int(cfg.get("sizeMB") or 64)) * 1024 * 1024
            self.ram = bytearray(size)
        self.blocks = size // self.block
        self.sense = (6, 0x28, 0)
        self.write = None

    def close(self):
        if self.fh:
            try:
                self.fh.close()
            except OSError:
                pass
            self.fh = None

    def _read(self, lba, n):
        off, ln = lba * self.block, n * self.block
        if self.ram is not None:
            return bytes(self.ram[off:off + ln])
        self.fh.seek(off)
        return self.fh.read(ln).ljust(ln, b"\0")

    def _write(self, lba, data):
        off = lba * self.block
        if self.ram is not None:
            self.ram[off:off + len(data)] = data
        else:
            self.fh.seek(off)
            self.fh.write(data)
            self.fh.flush()

    @staticmethod
    def csw(tag, residue, status):
        return struct.pack("<IIIB", CSW_SIG, tag, residue, status)

    def fail(self, tag, dlen, key, asc, ascq=0, is_in=False):
        self.sense = (key, asc, ascq)
        res = [self.csw(tag, dlen, 1)]
        if is_in and dlen:
            res.insert(0, None)
        return res

    def out(self, data):
        if self.write is not None:
            w = self.write
            w["buf"] += data
            if len(w["buf"]) < w["len"]:
                return []
            payload = bytes(w["buf"][:w["len"]])
            self.write = None
            if not w["n"]:
                return [self.csw(w["tag"], 0, 1 if w.get("fail") else 0)]
            if self.readonly:
                return self.fail(w["tag"], 0, 7, 0x27)
            self._write(w["lba"], payload[:w["n"] * self.block])
            return [self.csw(w["tag"], 0, 0)]
        if len(data) < 31 or struct.unpack_from("<I", data)[0] != CBW_SIG:
            return []
        tag, dlen, flags, lun, cblen = struct.unpack_from("<IIBBB", data, 4)
        cb = data[15:31]
        op = cb[0]
        is_in = bool(flags & 0x80)

        def reply(payload):
            payload = payload[:dlen]
            res = [payload] if payload else []
            res.append(self.csw(tag, dlen - len(payload), 0))
            return res

        if op == 0x00:
            return [self.csw(tag, dlen, 0)]
        if op == 0x03:
            k, a, q = self.sense
            self.sense = (0, 0, 0)
            return reply(bytes([0x70, 0, k, 0, 0, 0, 0, 10, 0, 0, 0, 0, a, q, 0, 0, 0, 0]))
        if op == 0x12:
            if cb[1] & 1:
                if cb[2] == 0x00:
                    return reply(bytes([0, 0, 0, 2, 0x00, 0x80]))
                if cb[2] == 0x80:
                    sn = b"USBLENS0001"
                    return reply(bytes([0, 0x80, 0, len(sn)]) + sn)
                return self.fail(tag, dlen, 5, 0x24, is_in=is_in)
            inq = bytes([0x00, 0x80, 0x04, 0x02, 31, 0, 0, 0]) + self.vendor.encode().ljust(8)[:8] + self.product.encode().ljust(16)[:16] + self.revision.encode().ljust(4)[:4]
            return reply(inq)
        if op == 0x25:
            return reply(struct.pack(">II", self.blocks - 1, self.block))
        if op == 0x9E and cb[1] & 0x1F == 0x10:
            return reply(struct.pack(">QI", self.blocks - 1, self.block) + bytes(20))
        if op == 0x23:
            return reply(bytes([0, 0, 0, 8]) + struct.pack(">I", self.blocks) + bytes([2]) + self.block.to_bytes(3, "big"))
        if op == 0x1A:
            return reply(bytes([3, 0, 0x80 if self.readonly else 0, 0]))
        if op == 0x5A:
            return reply(bytes([0, 6, 0, 0x80 if self.readonly else 0, 0, 0, 0, 0]))
        if op in (0x1B, 0x1E, 0x35, 0x2F, 0x15, 0x55):
            if not is_in and dlen and op in (0x15, 0x55):
                self.write = {"tag": tag, "len": dlen, "buf": bytearray(), "lba": 0, "n": 0}
                return []
            return [self.csw(tag, dlen, 0)]
        if op in (0x28, 0xA8, 0x88):
            if op == 0x28:
                lba, n = struct.unpack_from(">IH", cb, 2)[0], struct.unpack_from(">H", cb, 7)[0]
            elif op == 0xA8:
                lba, n = struct.unpack_from(">I", cb, 2)[0], struct.unpack_from(">I", cb, 6)[0]
            else:
                lba, n = struct.unpack_from(">QI", cb, 2)
            if lba + n > self.blocks:
                return self.fail(tag, dlen, 5, 0x21, is_in=is_in)
            return reply(self._read(lba, n))
        if op in (0x2A, 0xAA, 0x8A):
            if op == 0x2A:
                lba, n = struct.unpack_from(">I", cb, 2)[0], struct.unpack_from(">H", cb, 7)[0]
            elif op == 0xAA:
                lba, n = struct.unpack_from(">I", cb, 2)[0], struct.unpack_from(">I", cb, 6)[0]
            else:
                lba, n = struct.unpack_from(">QI", cb, 2)
            if lba + n > self.blocks:
                self.write = {"tag": tag, "len": dlen, "buf": bytearray(), "lba": 0, "n": 0, "fail": True}
                self.sense = (5, 0x21, 0)
                return [] if dlen else [self.csw(tag, 0, 1)]
            if dlen == 0:
                return [self.csw(tag, 0, 0)]
            self.write = {"tag": tag, "len": dlen, "buf": bytearray(), "lba": lba, "n": n}
            return []
        if op == 0xA0:
            return reply(struct.pack(">I", 8) + bytes(4) + bytes(8))
        if not is_in and dlen:
            self.write = {"tag": tag, "len": dlen, "buf": bytearray(), "lba": 0, "n": 0, "fail": True}
            self.sense = (5, 0x20, 0)
            return []
        return self.fail(tag, dlen, 5, 0x20, is_in=is_in)
