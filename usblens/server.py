import asyncio
import json
import os
import re
import shutil
import sys
import threading
import time
from datetime import datetime

from aiohttp import WSMsgType, web

from . import __version__
from . import probe as probe_mod
from . import usb
from .analysis import analyze
from .capture import CaptureProcess, find_usbpcap, is_admin, list_interfaces
from .decoders import hid as hiddec
from .emu import export as emu_exporter
from .emu import profiles as emu_profiles
from .emu.manager import EmuManager, find_usbip
from .emu.rules import Rule, parse_hex, parse_text, render
from .pcap import PcapError, PcapStream
from .probe.serialprobe import DEFAULT_QUERIES, QUERIES, SerialSession, interpret
from .session import Session


def resource_dir():
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return os.path.join(base, "usblens", "web")
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")


def default_capture_dir():
    root = os.environ.get("USBLENS_DATA")
    if root:
        return root
    if sys.platform == "win32":
        return os.path.join(os.path.expanduser("~"), "Documents", "USB Lens")
    return os.path.join(os.path.expanduser("~"), "usblens")


def bus_of(iface_id):
    m = re.search(r"(\d+)\s*$", iface_id)
    return int(m.group(1)) if m else None


class Probe:
    def __init__(self, app):
        self.app = app
        self._backend = None
        self.loaded = False
        self.rds = {}
        self.readers = {}
        self.serials = {}
        self.events = []
        self.cap_stop = None
        self.cap_running = False
        self._sig = None
        self._sig_init = False

    def usb_signature(self):
        b = self.backend
        fn = getattr(b, "signature", None)
        if not fn:
            return None
        try:
            return fn()
        except Exception:
            return None

    def poll_change(self):
        sig = self.usb_signature()
        if sig is None:
            return None
        if not self._sig_init:
            self._sig_init = True
            self._sig = sig
            return None
        if sig != self._sig:
            self._sig = sig
            return True
        return False

    @property
    def backend(self):
        if not self.loaded:
            self.loaded = True
            self._backend = probe_mod.get_backend()
        return self._backend

    def emit(self, e):
        e["t"] = time.time()
        self.events.append(e)
        if len(self.events) > 5000:
            del self.events[:2500]

    def decode(self, path, kind, data):
        rd = self.rds.get(path)
        if rd is None or not data:
            return None
        try:
            res = rd.decode(kind, data)
        except Exception:
            return None
        if res is None:
            return None
        rid, values, pressed = res
        parts = []
        if pressed:
            parts.append(" + ".join(pressed))
        vend = [v for n, v, vendor in values if vendor]
        for n, v, vendor in values:
            if not vendor:
                parts.append(f"{n}={v}")
        if vend and not parts:
            parts.append("Vendor-Daten: " + " ".join(f"{v:02X}" if 0 <= v < 256 else str(v) for v in vend[:32]))
        return (f"Report {rid}: " if rd.has_ids else "") + ("  ".join(parts) or "keine Werte")

    async def stop_all(self):
        for r in list(self.readers.values()):
            try:
                r.stop()
            except Exception:
                pass
        self.readers.clear()
        for s in list(self.serials.values()):
            s.close()
        self.serials.clear()


class App:
    def __init__(self, capture_dir=None, usbpcap=None):
        self.session = Session(capture_dir or default_capture_dir())
        self.usbpcap_override = usbpcap
        self.clients = set()
        self.captures = []
        self.capturing = False
        self.last_error = None
        self.interfaces_cache = []
        self.started_at = None
        self._flush_task = None
        self.emu = EmuManager(self, self.session.capture_dir)
        self.probe = Probe(self)

    @property
    def exe(self):
        return find_usbpcap(self.usbpcap_override)

    def env(self):
        return {
            "version": __version__,
            "platform": sys.platform,
            "usbpcap": self.exe,
            "admin": is_admin(),
            "captureDir": self.session.capture_dir,
            "usbip": find_usbip(),
        }

    def status(self):
        return {
            **self.session.state(),
            "capturing": self.capturing,
            "error": self.last_error,
            "startedAt": self.started_at,
            "targets": [{"iface": c.iface, "devices": c.devices} for c in self.captures],
            "emuLogging": bool(self.emu.server is not None and self.emu.logging),
            "emuRunning": self.emu.server is not None,
            "emuStartedAt": datetime.fromtimestamp(self.emu.started_at).isoformat(timespec="seconds") if self.emu.started_at else None,
        }

    async def broadcast(self, msg):
        if not self.clients:
            return
        data = json.dumps(msg, ensure_ascii=False, separators=(",", ":"))
        dead = []
        for ws in list(self.clients):
            try:
                await ws.send_str(data)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)

    async def flush_loop(self):
        tick = 0
        while True:
            await asyncio.sleep(0.12)
            tick += 1
            items = self.session.take_outbox()
            if items:
                for i in range(0, len(items), 5000):
                    await self.broadcast({"type": "packets", "generation": self.session.generation, "items": items[i:i + 5000]})
            if self.session.devices_dirty:
                self.session.devices_dirty = False
                await self.broadcast({"type": "devices", "items": self.session.device_list()})
            if items or tick % 8 == 0:
                await self.broadcast({"type": "status", **self.status()})
            if self.probe.events:
                evs, self.probe.events = self.probe.events, []
                await self.broadcast({"type": "probe", "items": evs})
            if self.emu.act_out:
                acts, self.emu.act_out = self.emu.act_out, []
                dev = self.emu.device
                await self.broadcast({"type": "emuact", "items": acts, "stats": dict(dev.stats) if dev else None})
            if self.emu.dirty and (tick % 3 == 0 or not items):
                self.emu.dirty = False
                await self.broadcast({"type": "emu", **self.emu.status()})
            if tick % 16 == 0:
                self.session.flush()
            if tick % 20 == 0:
                try:
                    changed = self.probe.poll_change()
                except Exception:
                    changed = None
                if changed:
                    await self.broadcast({"type": "sourceschanged"})

    def on_record(self, iface, ts, lt, data):
        self.session.add_record(ts, lt, data)
        if self.session.full and self.capturing:
            self.last_error = "Speichergrenze erreicht – Aufzeichnung wurde angehalten."
            asyncio.get_event_loop().create_task(self.stop_capture())

    def on_exit(self, proc, error):
        if proc in self.captures:
            self.captures.remove(proc)
        if error:
            self.last_error = error
        if not self.captures and self.capturing:
            self.capturing = False
            self.session.flush()
            asyncio.get_event_loop().create_task(self.broadcast({"type": "status", **self.status()}))

    async def start_capture(self, targets, inject, snaplen):
        exe = self.exe
        if not exe:
            raise web.HTTPBadRequest(text="USBPcap wurde nicht gefunden.")
        if self.capturing:
            await self.stop_capture()
        self.session.reset()
        self.last_error = None
        self.session.open_writer("capture")
        self._apply_hints()
        self.capturing = True
        self.started_at = datetime.now().isoformat(timespec="seconds")
        for t in targets:
            cp = CaptureProcess(exe, t["iface"], t.get("devices") or [], inject, snaplen, self.on_record, self.on_exit)
            self.captures.append(cp)
            try:
                await cp.start()
            except Exception as ex:
                self.captures.remove(cp)
                self.last_error = f"Start fehlgeschlagen: {ex}"
        if not self.captures:
            self.capturing = False
        await self.broadcast({"type": "reset", "generation": self.session.generation})
        await self.broadcast({"type": "status", **self.status()})

    async def stop_capture(self):
        caps = list(self.captures)
        self.capturing = False
        for c in caps:
            await c.stop()
        self.captures = []
        self.session.flush()
        await self.broadcast({"type": "status", **self.status()})

    def _apply_hints(self):
        def walk(bus, nodes):
            for n in nodes:
                if n.get("address") is not None and n.get("label"):
                    self.session.hint_device(bus, n["address"], n["label"])
                walk(bus, n.get("children", []))
        for iface in self.interfaces_cache:
            bus = bus_of(iface["id"])
            if bus is not None:
                walk(bus, iface.get("devices", []))

    async def import_bytes(self, name, chunks):
        if self.capturing:
            await self.stop_capture()
        self.session.reset()
        self.last_error = None
        self.session.source = name
        self.started_at = None
        await self.broadcast({"type": "reset", "generation": self.session.generation})
        parser = PcapStream()
        try:
            async for chunk in chunks:
                for ts, lt, data in parser.feed(chunk):
                    self.session.add_record(ts, lt, data)
        except PcapError as ex:
            self.last_error = f"Import fehlgeschlagen: {ex}"
        if self.session.skipped and not self.session.packets:
            self.last_error = "Die Datei enthält keine USBPcap-Daten (Linktyp 249)."
        await self.broadcast({"type": "status", **self.status()})


def build_app(state: App):
    routes = web.RouteTableDef()
    webdir = resource_dir()

    @routes.get("/")
    async def index(_):
        return web.FileResponse(os.path.join(webdir, "index.html"), headers={"Cache-Control": "no-store"})

    @routes.get("/api/env")
    async def env(_):
        return web.json_response(state.env())

    @routes.get("/api/interfaces")
    async def interfaces(_):
        exe = state.exe
        if not exe:
            return web.json_response({"interfaces": [], "error": "USBPcap wurde nicht gefunden."})
        try:
            res = await list_interfaces(exe)
        except Exception as ex:
            return web.json_response({"interfaces": [], "error": str(ex)})
        state.interfaces_cache = res
        return web.json_response({"interfaces": res, "error": None})

    @routes.post("/api/capture/start")
    async def start(req):
        body = await req.json()
        targets = body.get("targets") or []
        if not targets:
            raise web.HTTPBadRequest(text="Keine Geräte ausgewählt.")
        await state.start_capture(targets, bool(body.get("injectDescriptors", True)), int(body.get("snaplen", 65535)))
        return web.json_response(state.status())

    @routes.post("/api/capture/stop")
    async def stop(_):
        await state.stop_capture()
        return web.json_response(state.status())

    @routes.post("/api/clear")
    async def clear(_):
        if state.capturing:
            raise web.HTTPConflict(text="Während der Aufzeichnung nicht möglich.")
        state.session.reset()
        state.last_error = None
        state.started_at = None
        await state.broadcast({"type": "reset", "generation": state.session.generation})
        await state.broadcast({"type": "devices", "items": []})
        return web.json_response(state.status())

    @routes.post("/api/import")
    async def do_import(req):
        reader = await req.multipart()
        field = await reader.next()
        if field is None:
            raise web.HTTPBadRequest(text="Keine Datei.")
        name = field.filename or "import.pcap"

        async def chunks():
            while True:
                c = await field.read_chunk(1 << 20)
                if not c:
                    break
                yield c

        await state.import_bytes(name, chunks())
        return web.json_response(state.status())

    @routes.get("/api/status")
    async def status(_):
        return web.json_response(state.status())

    @routes.get("/api/devices")
    async def devices(_):
        return web.json_response(state.session.device_list())

    @routes.get("/api/packets")
    async def packets(req):
        start = int(req.query.get("from", 0))
        s = state.session
        items = [s.brief(p) for p in s.packets[start:start + 50000]]
        return web.json_response({"generation": s.generation, "items": items, "total": len(s.packets)})

    @routes.get(r"/api/packet/{i:\d+}")
    async def packet(req):
        i = int(req.match_info["i"])
        if i >= len(state.session.packets):
            raise web.HTTPNotFound()
        return web.json_response(state.session.detail(i))

    def filt(req):
        dev = req.query.get("dev") or None
        ep = req.query.get("ep")
        return dev, (int(ep) if ep not in (None, "") else None)

    @routes.get("/api/conversation")
    async def conversation(req):
        dev, ep = filt(req)
        ctrl = req.query.get("control") == "1"
        return web.json_response({"items": state.session.conversation(dev, ep, ctrl)})

    @routes.get("/api/analyze")
    async def do_analyze(req):
        dev, ep = filt(req)
        if not dev:
            raise web.HTTPBadRequest(text="Kein Gerät gewählt.")
        term = req.query.get("term") or ""
        try:
            tb = parse_text(term) if term else b""
        except ValueError:
            tb = b""
        return web.json_response(analyze(state.session, dev, ep, tb))

    @routes.get("/api/endpoints")
    async def endpoints(_):
        return web.json_response({"items": state.session.endpoint_stats()})

    @routes.get("/api/export/{kind}")
    async def export(req):
        kind = req.match_info["kind"]
        dev, ep = filt(req)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        s = state.session
        if kind == "pcap":
            s.flush()
            path = s.writer.path if s.writer else None
            if not path or not os.path.isfile(path):
                raise web.HTTPNotFound(text="Keine pcap-Datei vorhanden.")
            return web.FileResponse(path, headers={"Content-Disposition": f'attachment; filename="{os.path.basename(path)}"'})
        if kind == "csv":
            body, ctype, ext = s.export_csv(dev, ep), "text/csv", "csv"
        elif kind == "json":
            body, ctype, ext = s.export_json(dev, ep), "application/json", "json"
        elif kind == "txt":
            body, ctype, ext = s.export_text(dev, ep, req.query.get("enc") or None, req.query.get("control") == "1"), "text/plain", "txt"
        elif kind in ("in", "out"):
            body, ctype, ext = s.export_stream(kind, dev, ep), "application/octet-stream", f"{kind}.bin"
        else:
            raise web.HTTPNotFound()
        return web.Response(body=body, content_type=ctype, headers={
            "Content-Disposition": f'attachment; filename="usblens_{stamp}.{ext}"'
        })

    @routes.post("/api/reveal")
    async def reveal(_):
        path = state.session.capture_dir
        if sys.platform == "win32":
            os.startfile(path)
        return web.json_response({"path": path})

    emu = state.emu

    def prof_payload(p):
        return {"profile": p, "summary": emu_profiles.summary(p)}

    def load_profile(pid):
        try:
            return emu.store.get(pid)
        except (KeyError, OSError):
            raise web.HTTPNotFound(text="Profil nicht gefunden.")

    @routes.get("/api/emu/status")
    async def emu_status(_):
        return web.json_response(emu.status())

    @routes.get("/api/emu/activity")
    async def emu_activity(_):
        dev = emu.device
        return web.json_response({"items": list(dev.activity) if dev else [], "stats": dict(dev.stats) if dev else None,
                                  "profileId": emu.profile.get("id") if emu.profile else None})

    @routes.post("/api/emu/activity/clear")
    async def emu_activity_clear(_):
        if emu.device:
            emu.device.activity.clear()
            emu.device.unmatched.clear()
            emu.device.stats = {"total": 0, "rule": 0, "partial": 0, "auto": 0, "unmatched": 0}
            emu.changed()
        return web.json_response({"ok": True})

    @routes.get("/api/emu/profiles")
    async def emu_list(_):
        return web.json_response({"items": emu.store.list()})

    @routes.post("/api/emu/profiles")
    async def emu_create(req):
        body = await req.json()
        try:
            if body.get("clone"):
                p = emu_profiles.clone(state.session, body["clone"])
            elif body.get("profile"):
                p = emu_profiles.normalize(dict(body["profile"]))
                p.pop("id", None)
                emu_profiles.build(p)
            else:
                p = emu_profiles.template(body.get("template", "cdc"))
        except (ValueError, KeyError) as ex:
            raise web.HTTPBadRequest(text=str(ex))
        p = emu.store.save(p)
        return web.json_response(prof_payload(p))

    @routes.get(r"/api/emu/profiles/{pid}")
    async def emu_get(req):
        return web.json_response(prof_payload(load_profile(req.match_info["pid"])))

    @routes.put(r"/api/emu/profiles/{pid}")
    async def emu_put(req):
        pid = req.match_info["pid"]
        load_profile(pid)
        p = await req.json()
        p["id"] = pid
        p = emu.store.save(emu_profiles.normalize(p))
        emu.reload(p)
        return web.json_response(prof_payload(p))

    @routes.delete(r"/api/emu/profiles/{pid}")
    async def emu_delete(req):
        pid = req.match_info["pid"]
        if emu.profile and emu.profile.get("id") == pid:
            await emu.stop()
        try:
            emu.store.delete(pid)
        except (KeyError, OSError):
            raise web.HTTPNotFound()
        return web.json_response({"ok": True})

    @routes.get(r"/api/emu/profiles/{pid}/export")
    async def emu_export(req):
        p = load_profile(req.match_info["pid"])
        name = re.sub(r"[^\w\- ]+", "_", p.get("name") or "profil").strip() or "profil"
        return web.Response(body=json.dumps(p, ensure_ascii=False, indent=1).encode("utf-8"), content_type="application/json",
                            headers={"Content-Disposition": f'attachment; filename="{name}.usblens.json"'})

    @routes.post(r"/api/emu/profiles/{pid}/build")
    async def emu_build(req):
        p = load_profile(req.match_info["pid"])
        if emu.build.state == "running":
            raise web.HTTPConflict(text="Es läuft bereits ein Export.")
        emu.build.state = "running"
        emu.build.task = asyncio.create_task(emu.build.run(emu.export_root, p, emu.changed))
        emu.changed()
        return web.json_response(emu.status())

    @routes.get(r"/api/emu/profiles/{pid}/standalone.zip")
    async def emu_zip(req):
        p = load_profile(req.match_info["pid"])
        body, stem = emu_exporter.export_zip(p)
        return web.Response(body=body, content_type="application/zip", headers={"Content-Disposition": f'attachment; filename="{stem}.zip"'})

    @routes.post("/api/emu/reveal-export")
    async def emu_reveal(_):
        path = emu.build.path or emu.export_root
        os.makedirs(path, exist_ok=True)
        if sys.platform == "win32":
            os.startfile(path)
        return web.json_response({"path": path})

    @routes.post("/api/emu/start")
    async def emu_start(req):
        body = await req.json()
        if not state.capturing:
            state.session.reset()
            state.last_error = None
            state.started_at = None
            state.session.open_writer("emulator")
            await state.broadcast({"type": "reset", "generation": state.session.generation})
            await state.broadcast({"type": "devices", "items": []})
        try:
            await emu.start(body["id"])
        except (KeyError, OSError):
            raise web.HTTPNotFound(text="Profil nicht gefunden.")
        except (RuntimeError, ValueError) as ex:
            raise web.HTTPBadRequest(text=str(ex))
        if body.get("attach") and find_usbip():
            try:
                await emu.attach()
            except RuntimeError as ex:
                emu.error = str(ex)
        await state.broadcast({"type": "status", **state.status()})
        return web.json_response(emu.status())

    @routes.post("/api/emu/logging")
    async def emu_logging(req):
        body = await req.json()
        on = bool(body.get("on"))
        if on and emu.server is not None and not state.session.writer:
            state.session.open_writer("emulator")
        emu.logging = on and emu.server is not None
        emu.changed()
        await state.broadcast({"type": "status", **state.status()})
        return web.json_response(state.status())

    @routes.post("/api/emu/stop")
    async def emu_stop(_):
        await emu.stop()
        state.session.flush()
        await state.broadcast({"type": "status", **state.status()})
        return web.json_response(emu.status())

    @routes.post("/api/emu/attach")
    async def emu_attach(_):
        try:
            await emu.attach()
        except RuntimeError as ex:
            raise web.HTTPBadRequest(text=str(ex))
        return web.json_response(emu.status())

    @routes.post("/api/emu/detach")
    async def emu_detach(_):
        await emu.detach()
        return web.json_response(emu.status())

    @routes.post("/api/emu/send")
    async def emu_send(req):
        body = await req.json()
        try:
            n = emu.send(body.get("format", "text"), body.get("data", ""), body.get("ep"))
        except (RuntimeError, ValueError) as ex:
            raise web.HTTPBadRequest(text=str(ex))
        return web.json_response({"bytes": n})

    @routes.post("/api/emu/test")
    async def emu_test(req):
        body = await req.json()
        p = load_profile(body["id"]) if body.get("id") else None
        if body.get("profile"):
            p = body["profile"]
        if p is None:
            raise web.HTTPBadRequest(text="Kein Profil.")
        st = emu_profiles.normalize(dict(p))["settings"]
        enc = st.get("encoding") or "utf-8"
        try:
            data = render(body.get("format", "text"), body.get("data", ""), None, enc)
        except ValueError as ex:
            raise web.HTTPBadRequest(text=str(ex))
        ep = body.get("ep")
        ep = int(ep) if ep not in (None, "") else None
        term = parse_text(st["terminator"], enc) if st.get("terminator") else b""
        msgs = []
        if term:
            buf = data
            while True:
                k = buf.find(term)
                if k < 0:
                    break
                msgs.append(buf[:k + len(term)])
                buf = buf[k + len(term):]
            rest = buf
        else:
            msgs = [data]
            rest = b""
        rules = [Rule(r, enc) for r in p.get("rules") or []]
        results = []
        for msg in msgs:
            hit = None
            for r in rules:
                m = r.match_data(ep if ep is not None else (r.ep if r.ep is not None else 0), msg) if r.kind == "data" else None
                if m is not None:
                    try:
                        resp = r.response(m, msg)
                    except ValueError:
                        resp = b""
                    hit = {"rule": r.id, "name": r.name, "response": resp.hex(), "delay": r.delay}
                    break
            results.append({"request": msg.hex(), "match": hit})
        return web.json_response({"results": results, "rest": rest.hex(), "errors": {r.id: r.error for r in rules if r.error}})

    pr = state.probe

    async def blocking(fn, *a):
        return await asyncio.get_running_loop().run_in_executor(None, fn, *a)

    def need_backend():
        b = pr.backend
        if b is None:
            raise web.HTTPBadRequest(text="Die Geräteabfrage ist nur unter Windows verfügbar.")
        return b

    @routes.get("/api/probe/devices")
    async def probe_devices(_):
        b = pr.backend
        if b is None:
            return web.json_response({"available": False, "devices": [], "reason": "Die Geräteabfrage nutzt Windows-Schnittstellen und ist nur unter Windows verfügbar."})
        try:
            devs = await blocking(b.list_devices)
        except Exception as ex:
            return web.json_response({"available": True, "devices": [], "error": str(ex)})
        for d in devs:
            d["vendor"] = usb.vendor_name(d["vid"])
        return web.json_response({"available": True, "backend": b.name, "devices": devs})

    @routes.get("/api/probe/describe")
    async def probe_describe(req):
        b = need_backend()
        try:
            info = await blocking(b.describe, req.query.get("id", ""))
        except KeyError as ex:
            raise web.HTTPNotFound(text=str(ex))
        except Exception as ex:
            raise web.HTTPBadRequest(text=f"Abfrage fehlgeschlagen: {ex}")
        for h in info.get("hid", []):
            for i in info.get("interfaces", []):
                if i["number"] == h.get("interface") and i.get("hid", {}).get("hex"):
                    try:
                        pr.rds[h["path"]] = hiddec.ReportDescriptor(bytes.fromhex(i["hid"]["hex"]))
                    except Exception:
                        pass
        return web.json_response(info)

    async def hid_call(fn, *a):
        try:
            return await blocking(fn, *a)
        except Exception as ex:
            raise web.HTTPBadRequest(text=str(ex))

    @routes.post("/api/probe/hid/{op}")
    async def probe_hid(req):
        b = need_backend()
        op = req.match_info["op"]
        body = await req.json()
        path = body.get("path", "")
        if op == "feature-get":
            data = await hid_call(b.feature_get, path, int(body.get("reportId", 0)), int(body.get("length", 9)))
            pr.emit({"kind": "hid", "dir": "in", "what": "Feature", "path": path, "hex": data.hex(), "decoded": pr.decode(path, "feature", data)})
            return web.json_response({"hex": data.hex(), "decoded": pr.decode(path, "feature", data)})
        if op == "input-get":
            data = await hid_call(b.input_get, path, int(body.get("reportId", 0)), int(body.get("length", 9)))
            pr.emit({"kind": "hid", "dir": "in", "what": "Input", "path": path, "hex": data.hex(), "decoded": pr.decode(path, "input", data)})
            return web.json_response({"hex": data.hex(), "decoded": pr.decode(path, "input", data)})
        if op in ("feature-set", "output"):
            try:
                data = parse_hex(body.get("data", ""))
            except ValueError as ex:
                raise web.HTTPBadRequest(text=str(ex))
            length = int(body.get("length") or 0)
            if length and len(data) < length:
                data = data + bytes(length - len(data))
            await hid_call(b.feature_set if op == "feature-set" else b.output_write, path, data)
            pr.emit({"kind": "hid", "dir": "out", "what": "Feature" if op == "feature-set" else "Output", "path": path, "hex": data.hex()})
            return web.json_response({"ok": True, "hex": data.hex()})
        if op == "listen":
            on = bool(body.get("on"))
            r = pr.readers.pop(path, None)
            if r:
                r.stop()
            if on:
                loop = asyncio.get_running_loop()

                def cb(data, path=path):
                    loop.call_soon_threadsafe(pr.emit, {"kind": "hid", "dir": "in", "what": "Input", "path": path, "hex": data.hex(), "decoded": pr.decode(path, "input", data)})
                r = b.reader(path, int(body.get("length", 9)), cb)
                try:
                    await blocking(r.start)
                except Exception as ex:
                    raise web.HTTPBadRequest(text=f"Mitlesen nicht möglich: {ex}")
                pr.readers[path] = r
            return web.json_response({"listening": sorted(pr.readers)})
        raise web.HTTPNotFound()

    @routes.get("/api/probe/serial/queries")
    async def probe_queries(_):
        return web.json_response({"items": QUERIES, "defaults": DEFAULT_QUERIES})

    @routes.post("/api/probe/serial/{op}")
    async def probe_serial(req):
        b = need_backend()
        op = req.match_info["op"]
        body = await req.json()
        port = body.get("port", "")
        sess = pr.serials.get(port)
        if op == "open":
            if sess:
                sess.close()
            loop = asyncio.get_running_loop()

            def cb(data, port=port):
                loop.call_soon_threadsafe(pr.emit, {"kind": "serial", "dir": "in", "port": port, "hex": data.hex()})
            sess = SerialSession(port, int(body.get("baud", 9600)), cb, b.serial_port(port))
            try:
                await blocking(sess.open)
            except Exception as ex:
                raise web.HTTPBadRequest(text=f"{port} lässt sich nicht öffnen: {ex}")
            pr.serials[port] = sess
            return web.json_response({"open": True})
        if op == "close":
            if sess:
                sess.close()
                pr.serials.pop(port, None)
            return web.json_response({"open": False})
        if sess is None:
            raise web.HTTPBadRequest(text="Port ist nicht geöffnet.")
        if op == "send":
            try:
                data = render(body.get("format", "text"), body.get("data", ""), None, "utf-8", b"", {})
            except ValueError as ex:
                raise web.HTTPBadRequest(text=str(ex))
            await blocking(sess.write, data)
            pr.emit({"kind": "serial", "dir": "out", "port": port, "hex": data.hex()})
            return web.json_response({"bytes": len(data)})
        if op == "lines":
            await blocking(sess.set_lines, body.get("dtr"), body.get("rts"))
            return web.json_response({"ok": True})
        if op == "run":
            ids = body.get("ids") or DEFAULT_QUERIES
            results = []
            for q in QUERIES:
                if q["id"] not in ids:
                    continue
                data = render(q["fmt"], q["data"], None, "utf-8", b"", {})
                if data:
                    pr.emit({"kind": "serial", "dir": "out", "port": port, "hex": data.hex(), "label": q["label"]})
                resp, took = await blocking(sess.query, data, q.get("wait", 0.8))
                results.append({"id": q["id"], "label": q["label"], "group": q["group"], "request": data.hex(), "response": resp.hex(),
                                "ms": round(took * 1000), "interpretation": interpret(resp)})
            return web.json_response({"results": results})
        raise web.HTTPNotFound()

    @routes.get("/api/probe/storage")
    async def probe_storage(_):
        b = pr.backend
        if b is None or not hasattr(b, "storage_volumes"):
            return web.json_response({"available": False, "volumes": []})
        try:
            vols = await blocking(b.storage_volumes)
        except Exception as ex:
            return web.json_response({"available": True, "volumes": [], "error": str(ex)})
        return web.json_response({"available": True, "volumes": vols})

    @routes.post("/api/probe/capacity/{op}")
    async def probe_capacity(req):
        from . import fakecap
        op = req.match_info["op"]
        body = await req.json()
        path = os.path.expandvars(os.path.expanduser(body.get("path", "")))
        if op == "free":
            if not path or not os.path.isdir(path):
                raise web.HTTPBadRequest(text="Kein gültiger Ordner.")
            du = shutil.disk_usage(path)
            return web.json_response({"total": du.total, "free": du.free, "used": du.used})
        if op == "stop":
            if pr.cap_stop:
                pr.cap_stop.set()
            return web.json_response({"stopping": True})
        if op == "cap":
            b = pr.backend
            if b is None or not hasattr(b, "cap_to_real_size"):
                raise web.HTTPBadRequest(text="Kappen ist nur unter Windows verfügbar.")
            if not path or not os.path.isdir(path):
                raise web.HTTPBadRequest(text="Kein gültiges Laufwerk.")
            size = int(body.get("sizeBytes") or 0)
            if size < 1024 * 1024:
                raise web.HTTPBadRequest(text="Zielgröße fehlt oder ist zu klein.")
            res = await blocking(b.cap_to_real_size, path, size)
            return web.json_response(res)
        if op == "start":
            if pr.cap_running:
                raise web.HTTPConflict(text="Es läuft bereits ein Test.")
            if not path or not os.path.isdir(path):
                raise web.HTTPBadRequest(text="Kein gültiger Ordner.")
            if not os.access(path, os.W_OK):
                raise web.HTTPBadRequest(text="Ordner ist nicht beschreibbar.")
            limit = int(body.get("limitMB") or 0) * 1024 * 1024 or None
            mode = body.get("mode") if body.get("mode") in ("fast", "raw") else "thorough"
            ckpt = max(1, int(body.get("checkpointGB") or 16)) * 1024 * 1024 * 1024
            if mode == "raw" and not hasattr(pr.backend or object(), "raw_capacity"):
                raise web.HTTPBadRequest(text="Der rohe Modus ist nur unter Windows verfügbar.")
            loop = asyncio.get_running_loop()
            pr.cap_stop = threading.Event()
            pr.cap_running = True

            def prog(phase, done, total):
                loop.call_soon_threadsafe(lambda: state.clients and asyncio.ensure_future(
                    state.broadcast({"type": "capacity", "phase": phase, "done": done, "total": total})))

            def work():
                try:
                    if mode == "raw":
                        return pr.backend.raw_capacity(path, limit, progress=prog, stop=pr.cap_stop.is_set)
                    return fakecap.run(path, limit, mode=mode, checkpoint_bytes=ckpt, progress=prog, stop=pr.cap_stop.is_set)
                except Exception as ex:
                    return {"error": str(ex)}

            async def driver():
                res = await blocking(work)
                pr.cap_running = False
                pr.cap_stop = None
                await state.broadcast({"type": "capacity", "phase": "done", "result": res})

            asyncio.ensure_future(driver())
            return web.json_response({"started": True})
        raise web.HTTPNotFound()

    @routes.get("/api/probe/mptool")
    async def probe_mptool(req):
        import webbrowser

        def h4(v):
            try:
                return "%04X" % (int(v) & 0xFFFF)
            except (TypeError, ValueError):
                return ""

        vid = h4(req.query.get("vid"))
        pid = h4(req.query.get("pid"))
        if not vid:
            raise web.HTTPBadRequest(text="Keine Vendor-ID.")
        url = "https://flashboot.ru/iflash/saved/?vid=" + vid + ("&pid=" + pid if pid else "")
        opened = False
        try:
            opened = bool(webbrowser.open(url))
        except Exception:
            opened = False
        return web.json_response({"url": url, "opened": opened})

    @routes.get("/ws")
    async def ws_handler(req):
        ws = web.WebSocketResponse(heartbeat=20, max_msg_size=0)
        await ws.prepare(req)
        state.clients.add(ws)
        await ws.send_str(json.dumps({"type": "hello", "env": state.env(), "status": state.status(),
                                      "devices": state.session.device_list(), "emu": state.emu.status()}, ensure_ascii=False))
        try:
            async for msg in ws:
                if msg.type == WSMsgType.ERROR:
                    break
        finally:
            state.clients.discard(ws)
        return ws

    app = web.Application(client_max_size=1 << 31)
    app.add_routes(routes)
    app.router.add_static("/assets", webdir, show_index=False)

    async def on_startup(_):
        state._flush_task = asyncio.create_task(state.flush_loop())

    async def on_cleanup(_):
        await state.probe.stop_all()
        await state.emu.stop()
        if state.capturing:
            await state.stop_capture()
        if state._flush_task:
            state._flush_task.cancel()
        state.session.flush()

    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app
