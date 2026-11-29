import asyncio
import os
import re
import shutil
import sys

from .pcap import PcapError, PcapStream

IS_WINDOWS = sys.platform == "win32"
CREATE_NO_WINDOW = 0x08000000

CANDIDATES = [
    r"C:\Program Files\USBPcap\USBPcapCMD.exe",
    r"C:\Program Files\Wireshark\extcap\USBPcapCMD.exe",
    r"C:\Program Files\Wireshark\extcap\wireshark\USBPcapCMD.exe",
    r"C:\Program Files (x86)\USBPcap\USBPcapCMD.exe",
]

TOKEN = re.compile(r"\{([a-zA-Z_]+)=((?:[^{}\\]|\\.)*)\}")


def find_usbpcap(override=None):
    if override and os.path.isfile(override):
        return override
    env = os.environ.get("USBPCAP_CMD")
    if env and os.path.isfile(env):
        return env
    for c in CANDIDATES:
        if os.path.isfile(c):
            return c
    return shutil.which("USBPcapCMD.exe") or shutil.which("USBPcapCMD")


def is_admin():
    if not IS_WINDOWS:
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _kwargs():
    return {"creationflags": CREATE_NO_WINDOW} if IS_WINDOWS else {}


async def _run(cmd, timeout=10):
    proc = await asyncio.create_subprocess_exec(
        *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        stdin=asyncio.subprocess.DEVNULL, **_kwargs()
    )
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except asyncio.TimeoutError:
        proc.kill()
        raise
    return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


def _parse_line(line):
    head = line.split(" ", 1)[0]
    return head, {k: v.replace("\\}", "}").replace("\\{", "{") for k, v in TOKEN.findall(line)}


def parse_interfaces(text):
    res = []
    for line in text.splitlines():
        head, kv = _parse_line(line.strip())
        if head == "interface" and "value" in kv:
            res.append({"id": kv["value"], "name": kv.get("display", kv["value"])})
    return res


def parse_devices(text):
    args = {}
    values = []
    for line in text.splitlines():
        head, kv = _parse_line(line.strip())
        if head == "arg":
            args[kv.get("number")] = kv
        elif head == "value":
            values.append(kv)
    dev_arg = next((n for n, a in args.items() if a.get("call") == "--devices"), None)
    nodes = []
    for v in values:
        if dev_arg is not None and v.get("arg") != dev_arg:
            continue
        val = v.get("value", "")
        disp = v.get("display", val)
        m = re.match(r"\s*\[(\d+)\]\s*(.*)", disp)
        address = int(val) if val.isdigit() else (int(m.group(1)) if m else None)
        label = m.group(2) if m else disp
        nodes.append({
            "value": val,
            "address": address,
            "label": label.strip() or disp,
            "parent": v.get("parent"),
            "enabled": v.get("enabled", "true").lower() != "false",
        })
    by_value = {n["value"]: n for n in nodes}
    roots = []
    for n in nodes:
        n["children"] = []
    for n in nodes:
        par = by_value.get(n["parent"]) if n["parent"] else None
        if par is not None:
            par["children"].append(n)
        else:
            roots.append(n)
    return roots


async def list_interfaces(exe):
    code, out, err = await _run([exe, "--extcap-interfaces"])
    ifaces = parse_interfaces(out)
    if not ifaces:
        ifaces = [{"id": f"\\\\.\\USBPcap{i}", "name": f"USBPcap{i}"} for i in range(1, 9)]

    async def load(iface):
        try:
            c, o, e = await _run([exe, "--extcap-interface", iface["id"], "--extcap-config"])
            iface["devices"] = parse_devices(o)
            iface["error"] = None if c == 0 or iface["devices"] else (e.strip() or f"Exitcode {c}")
        except Exception as ex:
            iface["devices"] = []
            iface["error"] = str(ex)
        return iface

    res = await asyncio.gather(*(load(i) for i in ifaces))
    return [i for i in res if i["devices"] or not i.get("error")] or res


class CaptureProcess:
    def __init__(self, exe, iface, devices, inject, snaplen, on_record, on_exit):
        self.exe = exe
        self.iface = iface
        self.devices = devices
        self.inject = inject
        self.snaplen = snaplen
        self.on_record = on_record
        self.on_exit = on_exit
        self.proc = None
        self.task = None
        self.stderr = ""
        self.stopping = False

    def command(self, inject):
        cmd = [self.exe, "-d", self.iface, "-o", "-", "-s", str(self.snaplen), "-b", str(8 * 1024 * 1024)]
        if self.devices:
            cmd += ["--devices", ",".join(str(d) for d in self.devices)]
        else:
            cmd += ["-A"]
        if inject:
            cmd += ["--inject-descriptors"]
        return cmd

    async def start(self):
        await self._spawn(self.inject)
        self.task = asyncio.create_task(self._pump())

    async def _spawn(self, inject):
        self.proc = await asyncio.create_subprocess_exec(
            *self.command(inject), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.PIPE, **_kwargs()
        )
        asyncio.create_task(self._drain_err(self.proc))

    async def _drain_err(self, proc):
        try:
            while True:
                chunk = await proc.stderr.read(4096)
                if not chunk:
                    break
                self.stderr = (self.stderr + chunk.decode("utf-8", "replace"))[-4000:]
        except Exception:
            pass

    async def _pump(self):
        retried = False
        while True:
            parser = PcapStream()
            got = 0
            error = None
            try:
                while True:
                    chunk = await self.proc.stdout.read(65536)
                    if not chunk:
                        break
                    got += len(chunk)
                    for ts, lt, data in parser.feed(chunk):
                        self.on_record(self.iface, ts, lt, data)
            except PcapError as ex:
                error = str(ex)
            except Exception as ex:
                error = str(ex)
            code = await self.proc.wait()
            if not self.stopping and not retried and self.inject and got == 0 and code != 0:
                retried = True
                self.inject = False
                self.stderr = ""
                await self._spawn(False)
                continue
            break
        if not self.stopping and error is None and code not in (0, None):
            error = self.stderr.strip() or f"USBPcapCMD beendet (Exitcode {code})"
        self.on_exit(self, None if self.stopping else error)

    async def stop(self):
        self.stopping = True
        if self.proc and self.proc.returncode is None:
            try:
                self.proc.terminate()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(self.proc.wait(), 3)
            except asyncio.TimeoutError:
                self.proc.kill()
        if self.task:
            try:
                await asyncio.wait_for(self.task, 3)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                pass
