import argparse
import asyncio
import os
import re
import shutil
import struct
import subprocess
import sys
import time

from .builder import build
from .device import VirtualDevice
from .usbip import BUSID, UsbipServer

PROFILE = None

USBIP_PATHS = [
    r"C:\Program Files\USBip\usbip.exe",
    r"C:\Program Files\usbip-win2\usbip.exe",
    r"C:\Program Files (x86)\USBip\usbip.exe",
]

C_RESET = "\033[0m"
C_DIM = "\033[90m"
C_OUT = "\033[96m"
C_IN = "\033[93m"
C_OK = "\033[92m"
C_ERR = "\033[91m"
C_BOLD = "\033[1m"


def enable_ansi():
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(mode)):
            k.SetConsoleMode(h, mode.value | 0x0004)
            return True
    except Exception:
        pass
    return False


def set_title(text):
    if sys.platform == "win32":
        try:
            import ctypes
            ctypes.windll.kernel32.SetConsoleTitleW(text)
        except Exception:
            pass


def find_usbip():
    env = os.environ.get("USBIP_CMD")
    if env and os.path.isfile(env):
        return env
    for p in USBIP_PATHS:
        if os.path.isfile(p):
            return p
    return shutil.which("usbip.exe") or shutil.which("usbip")


def preview(data, enc):
    if not data:
        return ""
    try:
        s = data.decode(enc)
        if sum(1 for c in s if c.isprintable() or c in "\r\n\t") / max(1, len(s)) >= 0.85:
            s = s.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
            s = "".join(c if c.isprintable() else "·" for c in s)
            return '"' + (s[:90] + "…" if len(s) > 90 else s) + '"'
    except (UnicodeDecodeError, LookupError):
        pass
    h = data[:32].hex(" ").upper()
    return h + (" …" if len(data) > 32 else "")


class Console:
    def __init__(self, color, verbose):
        self.color = color
        self.verbose = verbose

    def c(self, code, text):
        return f"{code}{text}{C_RESET}" if self.color else text

    def line(self, text):
        stamp = time.strftime("%H:%M:%S")
        print(f"{self.c(C_DIM, stamp)}  {text}", flush=True)


class Log:
    def __init__(self, runner):
        self.r = runner
        self.req = {}

    def submit(self, seq, ep, xfer, setup, data):
        self.req[seq] = (ep, xfer, setup, data)

    def complete(self, seq, ep, xfer, status, data, note):
        ep0, xfer0, setup, req = self.req.pop(seq, (ep, xfer, None, b""))
        con = self.r.console
        enc = self.r.device.encoding if self.r.device else "utf-8"
        rule = ""
        if note:
            rule = "  " + con.c(C_OK if note.startswith("Regel") else C_ERR if "Keine" in note else C_DIM, note)
        if xfer0 == 2:
            if not con.verbose and not note:
                return
            bm, rq, wv, wi, wl = struct.unpack("<BBHHH", setup) if setup else (0, 0, 0, 0, 0)
            if not con.verbose and (bm >> 5) & 3 == 0:
                return
            txt = f"CTRL {bm:02X}/{rq:02X} wValue {wv:04X} wIndex {wi:04X}"
            if req:
                txt += " " + con.c(C_OUT, "→ " + preview(req, enc))
            if data:
                txt += " " + con.c(C_IN, "← " + preview(data, enc))
            if status:
                txt += " " + con.c(C_ERR, "STALL")
            con.line(txt + rule)
            return
        if ep0 & 0x80:
            if data:
                con.line(con.c(C_IN, f"← EP{ep0 & 0x0F} IN  {preview(data, enc)}"))
            elif status and con.verbose:
                con.line(con.c(C_ERR, f"← EP{ep0 & 0x0F} IN  Status {status}"))
        elif req:
            con.line(con.c(C_OUT, f"→ EP{ep0 & 0x0F} OUT {preview(req, enc)}") + rule)

    def cancelled(self, seq):
        self.req.pop(seq, None)


class Runner:
    def __init__(self, profile, args):
        self.profile = profile
        self.args = args
        self.console = Console(enable_ansi() and not args.no_color, args.verbose)
        self.device = None
        self.log = Log(self)
        self.server = None
        self.attached_port = None
        self.client = None

    def changed(self):
        pass

    def on_connect(self, peer):
        self.client = peer
        self.console.line(self.console.c(C_OK, "Windows hat das Gerät übernommen.") + self.console.c(C_DIM, f"  ({peer[0]}:{peer[1]})" if peer else ""))

    def on_disconnect(self):
        self.client = None
        if self.device:
            self.device.config_value = 0
        self.console.line(self.console.c(C_DIM, "Verbindung zu Windows getrennt."))

    def run_usbip(self, args, timeout=30):
        kw = {"creationflags": 0x08000000} if sys.platform == "win32" else {}
        try:
            r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, **kw)
            return r.returncode, (r.stdout + r.stderr).strip()
        except (OSError, subprocess.TimeoutExpired) as ex:
            return -1, str(ex)

    async def attach(self):
        exe = find_usbip()
        con = self.console
        if not exe:
            con.line(con.c(C_ERR, "usbip-win2 wurde nicht gefunden.") + " Installation: github.com/vadimgrn/usbip-win2 → Releases.")
            con.line(f"Manuell verbinden: usbip attach -r 127.0.0.1 -b {BUSID}")
            return
        args = [exe, "attach", "-r", "127.0.0.1", "-b", BUSID]
        if self.args.port != 3240:
            args[2:2] = ["--tcp-port", str(self.args.port)]
        code, out = await asyncio.get_running_loop().run_in_executor(None, self.run_usbip, args)
        if code == 0:
            m = re.search(r"port\D*(\d+)", out, re.I)
            self.attached_port = int(m.group(1)) if m else -1
            con.line(con.c(C_OK, "Gerät eingesteckt.") + (con.c(C_DIM, f"  (usbip-Port {self.attached_port})") if m else ""))
        else:
            con.line(con.c(C_ERR, "Einstecken fehlgeschlagen: ") + (out or f"Exitcode {code}"))
            con.line("Tipp: Programm als Administrator starten oder usbip-win2 neu installieren.")

    def detach(self):
        exe = find_usbip()
        if exe and self.attached_port is not None and self.attached_port >= 0:
            self.run_usbip([exe, "detach", "-p", str(self.attached_port)], 15)
        self.attached_port = None

    async def main(self):
        p = self.profile
        if self.args.image is not None:
            p.setdefault("settings", {}).setdefault("msc", {})["image"] = self.args.image
        msc = (p.get("settings") or {}).get("msc") or {}
        img = msc.get("image")
        if msc.get("enabled") and img and not os.path.isabs(img):
            base = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else sys.argv[0]))
            msc["image"] = os.path.join(base, img)
        built = build(p)
        self.device = VirtualDevice(built, p, self)
        self.server = UsbipServer(self, "127.0.0.1", self.args.port)
        con = self.console
        try:
            await self.server.start()
        except OSError as ex:
            con.line(con.c(C_ERR, f"Port {self.args.port} ist belegt ({ex})."))
            return 1
        self.device.restart_periodic()
        name = p.get("product") or p.get("name") or "Gerät"
        vid, pid = int(p.get("vid", 0)), int(p.get("pid", 0))
        set_title(f"{p.get('name') or name} – virtuelles USB-Gerät")
        print()
        print("  " + con.c(C_BOLD, p.get("name") or name))
        print("  " + con.c(C_DIM, f"{p.get('manufacturer') or ''} {name} · {vid:04X}:{pid:04X} · {len(p.get('rules') or [])} Regeln").replace("  ", " "))
        print("  " + con.c(C_DIM, f"USB/IP-Server 127.0.0.1:{self.args.port} · Bus-ID {BUSID} · Beenden mit Strg+C"))
        print()
        if not self.args.no_attach:
            await self.attach()
        try:
            while True:
                await asyncio.sleep(3600)
        except asyncio.CancelledError:
            pass
        return 0

    async def shutdown(self):
        if self.attached_port is not None:
            await asyncio.get_running_loop().run_in_executor(None, self.detach)
        if self.server:
            await self.server.stop()
        if self.device:
            self.device.shutdown()


def main(profile=None):
    profile = profile or PROFILE
    ap = argparse.ArgumentParser(description=f"{profile.get('name', 'Virtuelles Gerät')} – virtuelles USB-Gerät")
    ap.add_argument("--port", type=int, default=3240, help="TCP-Port des USB/IP-Servers")
    ap.add_argument("--no-attach", action="store_true", help="Nicht automatisch mit usbip-win2 verbinden")
    ap.add_argument("--image", help="Image-Datei für den Massenspeicher")
    ap.add_argument("-v", "--verbose", action="store_true", help="Alle Anfragen anzeigen")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args()
    runner = Runner(profile, args)
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    task = loop.create_task(runner.main())
    code = 0
    try:
        code = loop.run_until_complete(task) or 0
    except KeyboardInterrupt:
        runner.console.line("Wird beendet …")
        task.cancel()
        try:
            loop.run_until_complete(task)
        except (asyncio.CancelledError, Exception):
            pass
    finally:
        try:
            loop.run_until_complete(runner.shutdown())
        except Exception:
            pass
        loop.close()
    if code and sys.platform == "win32" and getattr(sys, "frozen", False):
        input("Enter zum Schließen …")
    sys.exit(code)
