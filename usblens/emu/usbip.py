import asyncio
import struct

from .device import ECONNRESET, EPIPE, Urb

VERSION = 0x0111
OP_REQ_DEVLIST = 0x8005
OP_REP_DEVLIST = 0x0005
OP_REQ_IMPORT = 0x8003
OP_REP_IMPORT = 0x0003
CMD_SUBMIT = 1
CMD_UNLINK = 2
RET_SUBMIT = 3
RET_UNLINK = 4

BUSID = "1-1"
BUSNUM = 1
DEVNUM = 2


def device_struct(dev):
    d = dev.device_desc
    vid, pid, bcd = struct.unpack("<HHH", d[8:14])
    path = b"/sys/devices/usblens/" + BUSID.encode()
    cfg = dev.configs[0]
    n_if = cfg[4] if len(cfg) >= 5 else len(dev.interfaces)
    return (
        path.ljust(256, b"\0") + BUSID.encode().ljust(32, b"\0")
        + struct.pack(">III", BUSNUM, DEVNUM, dev.speed)
        + struct.pack(">HHH", vid, pid, bcd)
        + bytes([d[4], d[5], d[6], dev.config_value or 0, d[17], n_if])
    )


class UsbipServer:
    def __init__(self, manager, host="127.0.0.1", port=3240):
        self.manager = manager
        self.host = host
        self.port = port
        self.server = None
        self.conn = None

    async def start(self):
        self.server = await asyncio.start_server(self.handle, self.host, self.port)

    async def stop(self):
        if self.conn:
            try:
                self.conn.close()
            except Exception:
                pass
        if self.server:
            self.server.close()
            try:
                await asyncio.wait_for(self.server.wait_closed(), 2)
            except asyncio.TimeoutError:
                pass
        self.server = None

    async def handle(self, reader, writer):
        peer = writer.get_extra_info("peername")
        try:
            while True:
                hdr = await reader.readexactly(8)
                ver, code, _status = struct.unpack(">HHI", hdr)
                if code == OP_REQ_DEVLIST:
                    dev = self.manager.device
                    if dev is None or self.conn is not None:
                        writer.write(struct.pack(">HHII", VERSION, OP_REP_DEVLIST, 0, 0))
                    else:
                        body = device_struct(dev)
                        for c, s, p in dev.interfaces:
                            body += bytes([c, s, p, 0])
                        writer.write(struct.pack(">HHII", VERSION, OP_REP_DEVLIST, 0, 1) + body)
                    await writer.drain()
                    break
                if code == OP_REQ_IMPORT:
                    busid = (await reader.readexactly(32)).split(b"\0", 1)[0].decode(errors="replace")
                    dev = self.manager.device
                    if dev is None or busid != BUSID or self.conn is not None:
                        writer.write(struct.pack(">HHI", VERSION, OP_REP_IMPORT, 1))
                        await writer.drain()
                        break
                    writer.write(struct.pack(">HHI", VERSION, OP_REP_IMPORT, 0) + device_struct(dev))
                    await writer.drain()
                    self.conn = writer
                    self.manager.on_connect(peer)
                    try:
                        await self.urb_loop(dev, reader, writer)
                    finally:
                        self.conn = None
                        dev.complete = None
                        dev.pending.clear()
                        self.manager.on_disconnect()
                    break
                break
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def urb_loop(self, dev, reader, writer):
        log = self.manager.log

        def send_submit(seq, status, data, npk, actual=None):
            n = len(data) if actual is None else actual
            msg = struct.pack(">IIIII", RET_SUBMIT, seq, 0, 0, 0) + struct.pack(">iiiii", status, n, 0, npk, 0) + bytes(8)
            writer.write(msg + data)

        def complete(urb, status, data):
            if urb.cancelled:
                return
            send_submit(urb.seq, status, data, urb.npk)
            log.complete(urb.seq, urb.ep | 0x80, dev.ep_type(urb.ep | 0x80), status, data, None)

        dev.complete = complete
        while True:
            hdr = await reader.readexactly(48)
            cmd, seq, devid, direction, ep = struct.unpack(">IIIII", hdr[:20])
            if cmd == CMD_SUBMIT:
                flags, buflen, start_frame, npk, interval = struct.unpack(">IiiiI", hdr[20:40])
                setup = hdr[40:48]
                data = b""
                if direction == 0 and buflen > 0:
                    data = await reader.readexactly(buflen)
                iso = npk if npk not in (-1, 0) and npk > 0 else 0
                if iso:
                    await reader.readexactly(iso * 16)
                    send_submit(seq, EPIPE, b"", npk, 0)
                    continue
                if ep == 0:
                    is_in = bool(setup[0] & 0x80)
                    log.submit(seq, 0x80 if is_in else 0x00, 2, setup, data)
                    dev.hold = True
                    try:
                        status, resp, note = dev.handle_control(setup, data)
                    finally:
                        dev.hold = False
                    if not is_in:
                        resp_len = len(data) if status == 0 else 0
                        send_submit(seq, status, b"", npk, resp_len)
                        log.complete(seq, 0x00, 2, status, b"", note)
                    else:
                        resp = resp[:max(0, buflen)]
                        send_submit(seq, status, resp if status == 0 else b"", npk)
                        log.complete(seq, 0x80, 2, status, resp, note)
                    dev.release()
                elif direction == 0:
                    addr = ep & 0x0F
                    xt = dev.ep_type(addr)
                    log.submit(seq, addr, xt, None, data)
                    dev.hold = True
                    try:
                        note = dev.handle_out(addr, data)
                        send_submit(seq, 0, b"", npk, len(data))
                        log.complete(seq, addr, xt, 0, b"", note)
                    finally:
                        dev.release()
                else:
                    addr = (ep & 0x0F) | 0x80
                    log.submit(seq, addr, dev.ep_type(addr), None, b"")
                    dev.submit_in(Urb(seq, addr, max(0, buflen), npk))
                await writer.drain()
            elif cmd == CMD_UNLINK:
                target = struct.unpack(">I", hdr[20:24])[0]
                ok = dev.cancel(target)
                status = ECONNRESET if ok else 0
                writer.write(struct.pack(">IIIII", RET_UNLINK, seq, 0, 0, 0) + struct.pack(">i", status) + bytes(24))
                if ok:
                    log.cancelled(target)
                await writer.drain()
            else:
                raise ConnectionError(f"Unbekanntes USB/IP-Kommando {cmd}")
