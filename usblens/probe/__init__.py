import os
import struct
import sys
import threading
import time

from .. import usb
from ..decoders import hid as hiddec
from . import known

IS_WINDOWS = sys.platform == "win32"


def _setup(dtype, idx=0, windex=0):
    return {"bmRequestType": 0x80, "direction": "in", "type": "Standard", "recipient": "Device", "bRequest": 6,
            "wValue": (dtype << 8) | idx, "wIndex": windex, "wLength": 0}


def _walk(cfg):
    i = 0
    while i + 2 <= len(cfg):
        ln = cfg[i]
        if ln < 2:
            break
        yield cfg[i + 1], cfg[i:i + ln]
        i += ln


def interfaces_of(cfg):
    out = []
    cur = None
    for t, d in _walk(cfg):
        if t == 4 and len(d) >= 9:
            cur = {"number": d[2], "alt": d[3], "class": d[5], "subclass": d[6], "protocol": d[7], "iInterface": d[8],
                   "className": usb.CLASS_NAMES.get(d[5], f"0x{d[5]:02X}"), "endpoints": []}
            out.append(cur)
        elif t == 5 and len(d) >= 7 and cur is not None:
            xt = {0: 2, 1: 0, 2: 3, 3: 1}[d[3] & 3]
            cur["endpoints"].append({"address": d[2], "label": f"{d[2] & 0x0F} {'IN' if d[2] & 0x80 else 'OUT'}", "type": usb.TRANSFER_NAMES[xt],
                                     "maxPacket": (d[4] | d[5] << 8) & 0x7FF, "interval": d[6]})
        elif t == 0x21 and cur is not None and len(d) >= 9:
            cur["hidReportLength"] = struct.unpack_from("<H", d, 7)[0]
    return out


def class_detail(i):
    c, s, p = i["class"], i["subclass"], i["protocol"]
    if c == 3:
        kind = {1: "Tastatur", 2: "Maus"}.get(p) if s == 1 else None
        return "HID" + (f" (Boot-{kind})" if kind else "")
    if c == 2:
        return {2: "CDC-ACM (serielle Schnittstelle)", 6: "CDC-ECM (Netzwerk)", 0x0D: "CDC-NCM (Netzwerk)"}.get(s, "CDC")
    if c == 0x0A:
        return "CDC-Daten"
    if c == 8:
        return {6: "Massenspeicher (SCSI)", 2: "Massenspeicher (ATAPI)", 4: "Diskette (UFI)"}.get(s, "Massenspeicher")
    if c == 1:
        return {1: "Audio-Steuerung", 2: "Audio-Streaming", 3: "MIDI"}.get(s, "Audio")
    if c == 0xFE:
        return {1: "Firmware-Update (DFU)", 2: "IrDA-Bridge", 3: "Messgerät (USBTMC)"}.get(s, "Anwendungsspezifisch")
    if c == 0xE0 and s == 1 and p == 1:
        return "Bluetooth-Adapter"
    if c == 0xFF and s == 0x42 and p == 1:
        return "Android ADB"
    if c == 0xFF:
        return "Herstellerspezifisch"
    return i["className"]


def report_overview(rd):
    rows = []
    for f in rd.fields:
        if f.const:
            continue
        if f.usages:
            names = [hiddec.usage_name(u >> 16, u & 0xFFFF) for u in f.usages[:4]]
            name = ", ".join(dict.fromkeys(names)) + (" …" if len(f.usages) > 4 else "")
        elif f.umin is not None:
            a, b = f.umin, f.umax if f.umax is not None else f.umin
            name = hiddec.usage_name(a >> 16, a & 0xFFFF) + (f" … {hiddec.usage_name(b >> 16, b & 0xFFFF)}" if b != a else "")
        else:
            name = hiddec.PAGES.get(f.page, f"Page 0x{f.page:04X}")
        rows.append({"type": f.kind, "reportId": f.rid, "name": name, "bits": f.size, "count": f.count,
                     "range": f"{f.lmin} … {f.lmax}", "variable": f.variable, "offset": f.offset})
    return rows


def describe(raw, meta):
    dev = usb.DeviceInfo(0, meta.get("address") or 0)
    groups = []
    caps = []
    if raw.get("device"):
        f, _ = usb.decode_descriptor(_setup(1), raw["device"], dev)
        groups.append({"title": "Device-Deskriptor", "fields": f, "hex": raw["device"].hex()})
    strings = raw.get("strings") or {}
    for idx, s in strings.items():
        dev.strings[int(idx)] = s
    ifaces = []
    for k, cfg in enumerate(raw.get("configs") or []):
        f, _ = usb.decode_descriptor(_setup(2, k), cfg, dev)
        groups.append({"title": f"Configuration {k + 1}", "fields": f, "hex": cfg.hex()})
        if k == 0:
            ifaces = interfaces_of(cfg)
    if strings:
        groups.append({"title": "Strings", "fields": [(f"#{k}", v) for k, v in sorted(strings.items(), key=lambda kv: int(kv[0]))]})
    if raw.get("bos"):
        groups.append({"title": "BOS", "fields": [("Länge", len(raw["bos"]))], "hex": raw["bos"].hex()})
    if raw.get("msos"):
        groups.append({"title": "Microsoft OS 1.0", "fields": [("Signatur", "MSFT100"), ("Vendor-Code", f"0x{raw['msos'][16]:02X}")], "hex": raw["msos"].hex()})
        caps.append("Microsoft-OS-Deskriptor (automatische Treiberzuordnung, z. B. WinUSB)")
    if raw.get("qualifier"):
        caps.append("High-Speed-fähig (Device Qualifier vorhanden)")
    reports = {}
    for i in ifaces:
        i["detail"] = class_detail(i)
        i["name"] = strings.get(i["iInterface"]) if i["iInterface"] else None
        rd = (raw.get("reports") or {}).get(i["number"])
        if rd:
            try:
                parsed = hiddec.ReportDescriptor(rd)
                i["hid"] = {"collections": list(dict.fromkeys(parsed.collections)), "reports": parsed.describe(),
                            "fields": report_overview(parsed), "hex": rd.hex(), "hasIds": parsed.has_ids}
                reports[i["number"]] = parsed
            except Exception as ex:
                i["hid"] = {"error": str(ex), "hex": rd.hex()}
        eps = ", ".join(f"EP {e['label']} {e['type']}" for e in i["endpoints"]) or "nur Control-Endpunkt"
        caps.append(f"Interface {i['number']}: {i['detail']}" + (f" „{i['name']}“" if i["name"] else "") + f" – {eps}")
    return {"groups": [{"title": g["title"], "fields": [[str(k), str(v)] for k, v in g["fields"]], "hex": g.get("hex")} for g in groups],
            "interfaces": ifaces, "capabilities": caps, "errors": raw.get("errors") or [],
            "manufacturer": dev.string(dev.i_manufacturer), "product": dev.string(dev.i_product), "serial": dev.string(dev.i_serial)}


class WindowsBackend:
    name = "windows"

    def __init__(self):
        from . import winapi
        self.w = winapi
        self.cache = {}

    def list_devices(self):
        devs = self.w.list_devices()
        self.cache = {d["id"]: d for d in devs}
        return [{k: v for k, v in d.items() if k != "devinst"} for d in devs]

    def describe(self, dev_id):
        dev = self.cache.get(dev_id)
        if dev is None:
            self.list_devices()
            dev = self.cache.get(dev_id)
        if dev is None:
            raise KeyError("Gerät nicht mehr verbunden")
        raw = self.w.read_descriptors(dev)
        info = describe(raw, dev)
        hid_ifaces, ports = self.w.related(dev)
        hids = []
        for h in hid_ifaces:
            try:
                hi = self.w.hid_info(h["path"])
                hi.update({"interface": h["interface"], "collection": h["collection"]})
            except Exception as ex:
                hi = {"path": h["path"], "interface": h["interface"], "error": str(ex)}
            hids.append(hi)
        info["hid"] = hids
        info["serial"] = ports
        info["device"] = {k: v for k, v in dev.items() if k != "devinst"}
        info["known"] = known.identify(dev["vid"], dev["pid"], info.get("product"), info.get("manufacturer"))
        return info

    def feature_get(self, path, rid, length):
        return self.w.hid_get_feature(path, rid, length)

    def feature_set(self, path, data):
        self.w.hid_set_feature(path, data)

    def input_get(self, path, rid, length):
        return self.w.hid_get_input(path, rid, length)

    def output_write(self, path, data):
        self.w.hid_write(path, data)

    def reader(self, path, length, cb):
        return self.w.HidReader(path, length, cb)

    def serial_port(self, port):
        return None

    def signature(self):
        try:
            return self.w.usb_signature()
        except Exception:
            return None

    def storage_volumes(self):
        return self.w.storage_volumes()

    def raw_capacity(self, root, limit_bytes=None, progress=None, stop=None):
        return self.w.raw_capacity(root, limit_bytes, progress=progress, stop=stop)

    def cap_to_real_size(self, root, size_bytes):
        return self.w.cap_to_real_size(root, size_bytes)


class DemoSerial:
    def __init__(self):
        self.buf = bytearray()
        self.lock = threading.Lock()
        self.dtr = False
        self.rts = False
        self.t0 = time.time()

    def write(self, data):
        resp = b""
        t = data.strip()
        if t == b"M115":
            resp = b"FIRMWARE_NAME:Marlin 2.1.2.1 (Demo) SOURCE_CODE_URL:github.com/MarlinFirmware/Marlin PROTOCOL_VERSION:1.0 MACHINE_TYPE:Demo EXTRUDER_COUNT:1\nCap:AUTOREPORT_TEMP:1\nok\n"
        elif t == b"ID;":
            resp = b"ID019;"
        elif t == b"FA;":
            resp = b"FA00014074000;"
        elif t == b"help":
            resp = b"Befehle: help, version, temp?, led on|off\r\n"
        elif t == b"version":
            resp = b"Demo-Firmware 1.4.2\r\n"
        elif t:
            resp = b"?\r\n" if not data.startswith(b"\xfe") and data != b"\xff" else b""
        with self.lock:
            self.buf += resp

    def read(self, n):
        time.sleep(0.03)
        with self.lock:
            out = bytes(self.buf[:n])
            del self.buf[:n]
        return out

    def flush(self):
        pass

    def close(self):
        pass


class DemoBackend:
    name = "demo"

    def __init__(self):
        self.relay = 0
        self.devices = [
            {"id": "demo|1", "hub": "demo", "port": 1, "address": 5, "vid": 0x16C0, "pid": 0x05DF, "bcdDevice": 0x0100, "class": 0, "isHub": False, "speed": "Low-Speed",
             "name": "USB-Eingabegerät", "manufacturer": "(Standard-USB-Hostcontroller)", "instance": "USB\\VID_16C0&PID_05DF\\5&DEMO", "iManufacturer": 1, "iProduct": 2, "iSerial": 0},
            {"id": "demo|2", "hub": "demo", "port": 2, "address": 6, "vid": 0x1A86, "pid": 0x7523, "bcdDevice": 0x0264, "class": 0xFF, "isHub": False, "speed": "Full-Speed",
             "name": "USB-SERIAL CH340 (COM7)", "manufacturer": "wch.cn", "instance": "USB\\VID_1A86&PID_7523\\5&DEMO2", "iManufacturer": 0, "iProduct": 2, "iSerial": 0},
            {"id": "demo|3", "hub": "demo", "port": 3, "address": 7, "vid": 0x0781, "pid": 0x5567, "bcdDevice": 0x0100, "class": 0x00, "isHub": False, "speed": "High-Speed",
             "name": "USB Mass Storage Device", "manufacturer": "SanDisk", "instance": "USB\\VID_0781&PID_5567\\DEMOSTICK", "iManufacturer": 1, "iProduct": 2, "iSerial": 3},
        ]

    def list_devices(self):
        return list(self.devices)

    def describe(self, dev_id):
        dev = next(d for d in self.devices if d["id"] == dev_id)
        if dev["pid"] == 0x05DF:
            rd = bytes.fromhex("0600ff0901a101150026ff007508950809018102950809010902b102c0")
            devd = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0110, 0, 0, 0, 8, 0x16C0, 0x05DF, 0x0100, 1, 2, 0, 1)
            cfg = bytes([9, 2, 34, 0, 1, 1, 0, 0x80, 20, 9, 4, 0, 0, 1, 3, 0, 0, 0, 9, 0x21, 0x01, 1, 0, 1, 0x22, len(rd), 0, 7, 5, 0x81, 3, 8, 0, 20])
            raw = {"device": devd, "configs": [cfg], "strings": {1: "www.dcttech.com", 2: "USBRelay2"}, "reports": {0: rd}}
            info = describe(raw, dev)
            info["hid"] = [{"path": "demo-relay", "interface": 0, "access": "rw", "vid": 0x16C0, "pid": 0x05DF, "product": "USBRelay2", "manufacturer": "www.dcttech.com",
                            "usagePage": 0xFF00, "usage": 1, "inputLength": 9, "outputLength": 0, "featureLength": 9,
                            "items": [{"type": "input", "kind": "value", "reportId": 0, "page": 0xFF00, "usageMin": 1, "usageMax": 1, "bits": 8, "count": 8, "logicalMin": 0, "logicalMax": 255},
                                      {"type": "feature", "kind": "value", "reportId": 0, "page": 0xFF00, "usageMin": 2, "usageMax": 2, "bits": 8, "count": 8, "logicalMin": 0, "logicalMax": 255}]}]
            info["serial"] = []
        else:
            devd = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0110, 0xFF, 0, 0, 8, 0x1A86, 0x7523, 0x0264, 0, 2, 0, 1)
            cfg = bytes([9, 2, 39, 0, 1, 1, 0, 0x80, 49, 9, 4, 0, 0, 3, 0xFF, 1, 2, 0, 7, 5, 0x82, 2, 32, 0, 0, 7, 5, 0x02, 2, 32, 0, 0, 7, 5, 0x81, 3, 8, 0, 1])
            raw = {"device": devd, "configs": [cfg], "strings": {2: "USB Serial"}}
            info = describe(raw, dev)
            info["hid"] = []
            info["serial"] = [{"port": "COM7", "name": "USB-SERIAL CH340 (COM7)"}]
        if dev["pid"] == 0x5567:
            devd = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0200, 0, 0, 0, 64, 0x0781, 0x5567, 0x0100, 1, 2, 3, 1)
            cfg = bytes([9, 2, 32, 0, 1, 1, 0, 0x80, 100, 9, 4, 0, 0, 2, 8, 6, 0x50, 0, 7, 5, 0x81, 2, 0x00, 0x02, 0, 7, 5, 0x02, 2, 0x00, 0x02, 0])
            raw = {"device": devd, "configs": [cfg], "strings": {1: "SanDisk", 2: "Cruzer Blade", 3: "4C530001234567"}}
            info = describe(raw, dev)
            info["hid"] = []
            info["serial"] = []
        info["device"] = dict(dev)
        info["known"] = known.identify(dev["vid"], dev["pid"], info.get("product"), info.get("manufacturer"))
        return info

    def feature_get(self, path, rid, length):
        return bytes([0]) + b"ABCDE" + bytes([0, 0, self.relay])

    def feature_set(self, path, data):
        if len(data) >= 3:
            cmd, n = data[1], data[2]
            if cmd == 0xFF:
                self.relay |= 1 << (n - 1)
            elif cmd == 0xFD:
                self.relay &= ~(1 << (n - 1))
            elif cmd == 0xFE:
                self.relay = 0x03
            elif cmd == 0xFC:
                self.relay = 0

    def input_get(self, path, rid, length):
        raise OSError("Das Gerät unterstützt GET_INPUT_REPORT nicht")

    def output_write(self, path, data):
        raise OSError("Das Gerät hat keinen Output-Report")

    def reader(self, path, length, cb):
        class R:
            def start(self_inner):
                pass

            def stop(self_inner):
                pass
        return R()

    def serial_port(self, port):
        return DemoSerial()

    def signature(self):
        return "demo-static"

    def storage_volumes(self):
        return self._storage_demo()

    def raw_capacity(self, root, limit_bytes=None, progress=None, stop=None):
        total = 64 * 1024**3
        if progress:
            for p in range(0, total, total // 20):
                if stop and stop():
                    break
                progress("raw", p, total)
        return {"mode": "raw", "verdict": "ok", "free_bytes": total, "tested_bytes": total,
                "samples": 512, "real_usable_bytes": total, "first_bad_offset": None, "wrapped": False}

    def cap_to_real_size(self, root, size_bytes):
        return {"ok": True, "disk": 2, "size_mb": int(size_bytes) // (1024 * 1024) - 2, "output": "(Demo) Partition erstellt.", "error": None}

    def _storage_demo(self):
        return [{"letter": "E", "root": "E:\\", "label": "USB-STICK", "fs": "exFAT",
                 "total": 64 * 1024**3, "free": 63 * 1024**3, "removable": True, "usb": True, "bus": "USB",
                 "instance": "USB\\VID_0781&PID_5567\\DEMOSTICK", "vid": 0x0781, "pid": 0x5567,
                 "inqVendor": "SanDisk", "inqProduct": "Cruzer Blade", "inqRevision": "1.00", "inqSerial": "4C530001234567"},
                {"letter": "F", "root": "F:\\", "label": "SD", "fs": "FAT32",
                 "total": 32 * 1024**3, "free": 30 * 1024**3, "removable": True, "usb": False, "bus": "SD",
                 "instance": None, "vid": None, "pid": None,
                 "inqVendor": "Generic", "inqProduct": "SD/MMC", "inqRevision": "1.0", "inqSerial": None}]


def get_backend():
    if os.environ.get("USBLENS_PROBE_DEMO"):
        return DemoBackend()
    if IS_WINDOWS:
        try:
            return WindowsBackend()
        except Exception:
            return None
    return None
