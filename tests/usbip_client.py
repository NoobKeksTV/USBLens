import asyncio
import struct


class Client:
    def __init__(self, reader, writer):
        self.r = reader
        self.w = writer
        self.seq = 0
        self.waiting = {}
        self.task = None

    @classmethod
    async def devlist(cls, port):
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(struct.pack(">HHI", 0x0111, 0x8005, 0))
        hdr = await r.readexactly(12)
        _, code, status, n = struct.unpack(">HHII", hdr)
        devs = []
        for _ in range(n):
            d = await r.readexactly(312)
            nif = d[311]
            ifs = await r.readexactly(4 * nif)
            devs.append((d, ifs))
        w.close()
        return devs

    @classmethod
    async def attach(cls, port, busid="1-1"):
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(struct.pack(">HHI", 0x0111, 0x8003, 0) + busid.encode().ljust(32, b"\0"))
        hdr = await r.readexactly(8)
        _, code, status = struct.unpack(">HHI", hdr)
        if status != 0:
            w.close()
            return None, None
        dev = await r.readexactly(312)
        c = cls(r, w)
        c.task = asyncio.create_task(c._reader())
        return c, dev

    async def _reader(self):
        try:
            while True:
                hdr = await self.r.readexactly(48)
                cmd, seq = struct.unpack(">II", hdr[:8])
                if cmd == 3:
                    status, n = struct.unpack(">ii", hdr[20:28])
                    fut, is_in = self.waiting.pop(seq)
                    data = await self.r.readexactly(n) if is_in and n > 0 else b""
                    fut.set_result((status, data if is_in else n))
                elif cmd == 4:
                    status = struct.unpack(">i", hdr[20:24])[0]
                    fut, _ = self.waiting.pop(seq)
                    fut.set_result(status)
        except (asyncio.IncompleteReadError, ConnectionError):
            for fut, _ in self.waiting.values():
                if not fut.done():
                    fut.set_exception(ConnectionError())

    def submit(self, ep, is_in, length=0, data=b"", setup=bytes(8)):
        self.seq += 1
        fut = asyncio.get_running_loop().create_future()
        self.waiting[self.seq] = (fut, is_in)
        buflen = length if is_in else len(data)
        msg = struct.pack(">IIIII", 1, self.seq, 0x10002, 1 if is_in else 0, ep) + struct.pack(">IiiiI", 0, buflen, 0, -1, 0) + setup
        self.w.write(msg + (b"" if is_in else data))
        return self.seq, fut

    async def control(self, bm, req, wv, wi, wl, data=b""):
        setup = struct.pack("<BBHHH", bm, req, wv, wi, wl if bm & 0x80 else len(data))
        _, fut = self.submit(0, bool(bm & 0x80), wl, data, setup)
        return await fut

    def unlink(self, target):
        self.seq += 1
        fut = asyncio.get_running_loop().create_future()
        self.waiting[self.seq] = (fut, False)
        self.w.write(struct.pack(">IIIII", 2, self.seq, 0x10002, 0, 0) + struct.pack(">I", target) + bytes(24))
        return fut

    def close(self):
        self.w.close()
