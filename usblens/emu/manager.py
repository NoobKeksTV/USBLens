import asyncio
import os
import re
import shutil
import struct
import time

from ..capture import CREATE_NO_WINDOW, IS_WINDOWS
from .device import VirtualDevice
from .export import BuildJob
from .profiles import ProfileStore, build
from .rules import render
from .usbip import BUSID, UsbipServer

VBUS = 0
VDEV = 1
IRP_BASE = 0xEE00000000000000

USBIP_CANDIDATES = [
    r"C:\Program Files\USBip\usbip.exe",
    r"C:\Program Files\usbip-win2\usbip.exe",
    r"C:\Program Files (x86)\USBip\usbip.exe",
]

STATUS_MAP = {0: 0, -32: 0xC0000004, -104: 0xC0010000}


def find_usbip():
    env = os.environ.get("USBIP_CMD")
    if env and os.path.isfile(env):
        return env
    for c in USBIP_CANDIDATES:
        if os.path.isfile(c):
            return c
    return shutil.which("usbip.exe") or (shutil.which("usbip") if IS_WINDOWS else None)


class Logger:
    def __init__(self, manager):
        self.m = manager
        self.req = {}

    def _rec(self, seq, info, ep, xfer, status, stage, data, func):
        hdr = struct.pack("<HQIHBHHBBI", 27 + (1 if xfer == 2 else 0), IRP_BASE + seq, STATUS_MAP.get(status, 0xC0000400 if status else 0),
                          func, info, VBUS, VDEV, ep, xfer, len(data))
        if xfer == 2:
            hdr += bytes([stage])
        return hdr + data

    def submit(self, seq, ep, xfer, setup, data):
        func = 0x0008 if xfer == 2 else 0x0009
        if setup is not None and setup[0] & 0x60 == 0 and setup[1] == 6:
            func = 0x000B
        self.req[seq] = (ep, xfer, func)
        payload = (setup or b"") + data
        self.m.record(self._rec(seq, 0, ep, xfer, 0, 0, payload, func))

    def complete(self, seq, ep, xfer, status, data, note):
        ep0, xfer0, func = self.req.pop(seq, (ep, xfer, 0x0008 if xfer == 2 else 0x0009))
        self.m.record(self._rec(seq, 1, ep0, xfer0, status, 3, data, func), note)

    def cancelled(self, seq):
        ep0, xfer0, func = self.req.pop(seq, (0x80, 3, 0x0009))
        self.m.record(self._rec(seq, 1, ep0, xfer0, -104, 3, b"", func), "Vom Host abgebrochen")


class EmuManager:
    def __init__(self, app, root):
        self.app = app
        self.store = ProfileStore(os.path.join(root, "Profile"))
        self.device = None
        self.profile = None
        self.server = None
        self.client = None
        self.port = 3240
        self.error = None
        self.attached_port = None
        self.attach_output = ""
        self.log = Logger(self)
        self.dirty = False
        self.started_at = None
        self.build = BuildJob()
        self.act_out = []
        self.logging = True
        self.export_root = os.path.join(root, "Export")

    def changed(self):
        self.dirty = True

    def activity(self, e):
        self.act_out.append(e)
        if len(self.act_out) > 2000:
            del self.act_out[:1000]

    def record(self, raw, note=None):
        if not self.logging:
            return
        s = self.app.session
        if self.profile and self.device:
            s.hint_device(VBUS, VDEV, (self.profile.get("product") or self.profile.get("name") or "Gerät") + " (virtuell)")
            dev = s.devices.get(f"{VBUS}.{VDEV}")
            if dev is not None:
                dev.virtual = True
        s.add_record(time.time(), 249, raw, note)

    def status(self):
        dev = self.device
        return {
            "running": self.server is not None,
            "profileId": self.profile.get("id") if self.profile else None,
            "profileName": self.profile.get("name") if self.profile else None,
            "port": self.port,
            "busid": BUSID,
            "client": self.client,
            "configured": bool(dev and dev.config_value),
            "usbip": find_usbip(),
            "attachedPort": self.attached_port,
            "attachOutput": self.attach_output,
            "error": self.error,
            "hits": dict(dev.hits) if dev else {},
            "unmatched": list(dev.unmatched)[::-1] if dev else [],
            "queued": dev.queue_sizes() if dev else {},
            "startedAt": self.started_at,
            "lineCoding": dev.line_coding.hex() if dev else None,
            "controlLines": dev.control_lines if dev else 0,
            "build": self.build.status(),
            "stats": dict(dev.stats) if dev else None,
        }

    async def start(self, profile_id, port=None):
        await self.stop()
        self.error = None
        profile = self.store.get(profile_id)
        built = build(profile)
        self.profile = profile
        self.device = VirtualDevice(built, profile, self)
        self.port = port or self.port
        self.server = UsbipServer(self, "127.0.0.1", self.port)
        try:
            await self.server.start()
        except OSError as ex:
            self.server = None
            self.device.shutdown()
            self.device = None
            self.profile = None
            raise RuntimeError(f"Port {self.port} ist belegt oder nicht verfügbar ({ex}). Läuft bereits ein anderer USB/IP-Server?")
        self.device.restart_periodic()
        self.logging = True
        self.started_at = time.time()
        self.changed()

    async def stop(self):
        if self.attached_port is not None:
            await self.detach()
        if self.server:
            await self.server.stop()
        if self.device:
            self.device.shutdown()
        self.server = None
        self.device = None
        self.profile = None
        self.client = None
        self.started_at = None
        self.changed()

    def reload(self, profile):
        if self.profile and self.device and profile.get("id") == self.profile.get("id"):
            self.profile = profile
            try:
                self.device.apply(profile)
                self.error = None
            except (ValueError, OSError) as ex:
                self.error = str(ex)
            self.changed()
            return True
        return False

    def on_connect(self, peer):
        self.client = f"{peer[0]}:{peer[1]}" if peer else "verbunden"
        self.changed()

    def on_disconnect(self):
        self.client = None
        if self.device:
            self.device.config_value = 0
        self.changed()

    def send(self, fmt, data, ep):
        if not self.device:
            raise RuntimeError("Der Emulator läuft nicht.")
        payload = render(fmt, data, None, self.device.encoding)
        if not payload:
            raise ValueError("Keine Daten")
        target = int(ep) if ep not in (None, "") else self.device.default_in()
        if target is None:
            raise ValueError("Das Gerät hat keinen IN-Endpunkt")
        self.device.enqueue(target, payload)
        return len(payload)

    async def _run(self, args, timeout=30):
        kw = {"creationflags": CREATE_NO_WINDOW} if IS_WINDOWS else {}
        proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
                                                    stdin=asyncio.subprocess.DEVNULL, **kw)
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout)
        except asyncio.TimeoutError:
            proc.kill()
            raise RuntimeError("usbip.exe antwortet nicht")
        return proc.returncode, out.decode("utf-8", "replace").strip()

    async def attach(self):
        exe = find_usbip()
        if not exe:
            raise RuntimeError("usbip-win2 wurde nicht gefunden.")
        if not self.server:
            raise RuntimeError("Der Emulator läuft nicht.")
        args = [exe, "attach", "-r", "127.0.0.1", "-b", BUSID]
        if self.port != 3240:
            args[2:2] = ["--tcp-port", str(self.port)]
        code, out = await self._run(args)
        self.attach_output = out
        m = re.search(r"port\D*(\d+)", out, re.I)
        if code == 0:
            self.attached_port = int(m.group(1)) if m else -1
            self.error = None
        else:
            self.error = out or f"usbip attach fehlgeschlagen (Exitcode {code})"
        self.changed()
        return code == 0

    async def detach(self):
        exe = find_usbip()
        port = self.attached_port
        self.attached_port = None
        if exe and port is not None and port >= 0:
            try:
                await self._run([exe, "detach", "-p", str(port)], 15)
            except RuntimeError:
                pass
        self.changed()
