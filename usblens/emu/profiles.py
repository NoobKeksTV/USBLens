import json
import os
import re
import struct
import time
from collections import Counter, OrderedDict, defaultdict

from .. import usb
from .builder import build
from .rules import escape_text, new_id



def _derive_formula(recs):
    if len(recs) < 4:
        return None
    resps = [r["resp"] for r in recs]
    L = len(resps[0])
    if L == 0 or any(len(x) != L for x in resps):
        return None
    if len(set(resps)) == 1:
        return None
    wv_ok = len({r["wv"] for r in recs}) >= 3
    wi_ok = len({r["wi"] for r in recs}) >= 3
    covered = [False] * L
    slots = {}
    o = 0
    while o + 2 <= L:
        win = [r["resp"][o:o + 2] for r in recs]
        tok = None
        if wv_ok and all(win[k] == (recs[k]["wv"] & 0xFFFF).to_bytes(2, "little") for k in range(len(recs))):
            tok = "{wvalue}"
        elif wv_ok and all(win[k] == (recs[k]["wv"] & 0xFFFF).to_bytes(2, "big") for k in range(len(recs))):
            tok = "{wvaluebe}"
        elif wi_ok and all(win[k] == (recs[k]["wi"] & 0xFFFF).to_bytes(2, "little") for k in range(len(recs))):
            tok = "{windex}"
        elif wi_ok and all(win[k] == (recs[k]["wi"] & 0xFFFF).to_bytes(2, "big") for k in range(len(recs))):
            tok = "{windexbe}"
        if tok:
            slots[o] = tok
            covered[o] = covered[o + 1] = True
            o += 2
            continue
        o += 1
    if not slots:
        return None
    for i in range(L):
        if not covered[i] and len({r["resp"][i] for r in recs}) != 1:
            return None
    base = resps[0]
    parts = []
    i = 0
    while i < L:
        if i in slots:
            parts.append(slots[i])
            i += 2
        else:
            parts.append(f"{base[i]:02X}")
            i += 1
    desc = "Echo " + "+".join(sorted({v.strip("{}") for v in slots.values()})) + " + feste Bytes"
    return {"format": "hex", "template": " ".join(parts), "desc": desc}


_REQ_CHECKS = ["crc16", "crc16ccitt", "crc16xmodem", "crc16kermit", "sum16", "crc8", "crc8maxim", "sum8", "nsum8", "xor8", "crc32"]


def _periodic_key(items, op):
    for klen in range(1, 9):
        key = None
        ok = True
        for req, resp in items:
            if len(req) != len(resp) or len(req) < klen:
                ok = False
                break
            if op == "xor":
                d = bytes(resp[i] ^ req[i] for i in range(len(req)))
            else:
                d = bytes((resp[i] - req[i]) & 0xFF for i in range(len(req)))
            if any(d[i] != d[i % klen] for i in range(len(d))):
                ok = False
                break
            k = d[:klen]
            if key is None:
                key = k
            elif key != k:
                ok = False
                break
        if ok and key is not None:
            return key
    return None


def _derive_io_formula(items):
    from .rules import _check
    items = [(bytes(a), bytes(b)) for a, b in items if b]
    if len({a for a, _ in items}) < 4:
        return None
    if len({b for _, b in items}) == 1:
        return None
    if all(a == b for a, b in items):
        return {"template": "{echo:0}", "desc": "Antwort = Anfrage (Echo)"}
    for name in _REQ_CHECKS:
        if all(b == a + _check(name, a) for a, b in items):
            return {"template": "{echo:0}{req" + name + ":0}", "desc": f"Echo + {name.upper()} über die Anfrage"}
        if all(b == _check(name, a) for a, b in items):
            return {"template": "{req" + name + ":0}", "desc": f"{name.upper()} über die Anfrage"}
    k = _periodic_key(items, "xor")
    if k is not None and any(x for x in k):
        return {"template": "{xor:0::" + k.hex(" ").upper() + "}", "desc": f"XOR-Schlüssel ({len(k)} B)"}
    k = _periodic_key(items, "add")
    if k is not None and any(x for x in k):
        return {"template": "{add:0::" + k.hex(" ").upper() + "}", "desc": f"Additions-Schlüssel ({len(k)} B)"}
    return None


def default_settings():
    return {
        "encoding": "utf-8",
        "terminator": "",
        "unmatched": "ignore",
        "unmatchedFormat": "text",
        "unmatchedData": "",
        "controlDefault": "zeros",
        "controlFallback": True,
        "ftdi": False,
        "winusb": False,
        "msc": {"enabled": False, "image": "", "sizeMB": 64, "readonly": False, "vendor": "USB Lens", "product": "Virtueller Stick", "revision": "1.00"},
    }


class ProfileStore:
    def __init__(self, root):
        self.root = root
        os.makedirs(root, exist_ok=True)

    def _path(self, pid):
        if not re.fullmatch(r"[0-9a-f]{6,32}", pid or ""):
            raise KeyError(pid)
        return os.path.join(self.root, pid + ".json")

    def list(self):
        res = []
        for name in os.listdir(self.root):
            if not name.endswith(".json"):
                continue
            try:
                with open(os.path.join(self.root, name), encoding="utf-8") as fh:
                    p = json.load(fh)
            except (OSError, ValueError):
                continue
            res.append({"id": p.get("id"), "name": p.get("name"), "vid": p.get("vid"), "pid": p.get("pid"),
                        "rules": len(p.get("rules") or []), "updated": p.get("updated", 0)})
        res.sort(key=lambda r: -r["updated"])
        return res

    def get(self, pid):
        with open(self._path(pid), encoding="utf-8") as fh:
            return json.load(fh)

    def save(self, profile):
        profile.setdefault("id", new_id())
        profile["updated"] = time.time()
        normalize(profile)
        tmp = self._path(profile["id"]) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(profile, fh, ensure_ascii=False, indent=1)
        os.replace(tmp, self._path(profile["id"]))
        return profile

    def delete(self, pid):
        os.remove(self._path(pid))


def normalize(p):
    p.setdefault("name", "Virtuelles Gerät")
    p.setdefault("speed", "full")
    st = default_settings()
    msc = dict(st["msc"])
    st.update(p.get("settings") or {})
    msc.update(st.get("msc") or {})
    st["msc"] = msc
    p["settings"] = st
    for r in p.setdefault("rules", []):
        r.setdefault("id", new_id())
        if r.get("memory"):
            r.setdefault("control", {})
        r.setdefault("enabled", True)
        r.setdefault("kind", "data")
        r.setdefault("match", {"format": "text", "mode": "exact", "pattern": "", "ep": None})
        r.setdefault("response", {"format": "text", "data": "", "delay": 0, "ep": None, "stall": False})
    for q in p.setdefault("periodic", []):
        q.setdefault("id", new_id())
        q.setdefault("enabled", True)
    return p


def summary(profile):
    try:
        b = build(profile)
    except (ValueError, KeyError) as ex:
        return {"error": str(ex), "interfaces": [], "endpoints": []}
    from .device import parse_endpoints, parse_interfaces
    eps = parse_endpoints(b["configs"][0])
    ifs = parse_interfaces(b["configs"][0])
    dev = b["device"]
    return {
        "error": None,
        "class": usb.CLASS_NAMES.get(dev[4], f"0x{dev[4]:02X}"),
        "usb": usb.bcd(dev[2] | dev[3] << 8),
        "interfaces": [usb.CLASS_NAMES.get(c, f"0x{c:02X}") for c, _, _ in ifs],
        "endpoints": [{"address": a, "label": f"{a & 0x0F} {'IN' if a & 0x80 else 'OUT'}", "type": usb.TRANSFER_NAMES[t], "maxPacket": m, "interface": i}
                      for a, (t, m, i) in sorted(eps.items(), key=lambda kv: (kv[0] & 0x0F, kv[0] & 0x80))],
    }


def _config(parts):
    body = b"".join(parts)
    n_if = sum(1 for p in parts if p[1] == 4 and p[3] == 0)
    hdr = struct.pack("<BBHBBBBB", 9, 2, 9 + len(body), n_if, 1, 0, 0x80, 50)
    return hdr + body


def _ep(addr, attr, mps, interval=0):
    return struct.pack("<BBBBHB", 7, 5, addr, attr, mps, interval)


def template(kind):
    if kind == "cdc":
        dev = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0200, 0xEF, 0x02, 0x01, 64, 0x1209, 0x0001, 0x0100, 1, 2, 3, 1)
        cfg = _config([
            bytes([8, 0x0B, 0, 2, 0x02, 0x02, 0x01, 0]),
            bytes([9, 4, 0, 0, 1, 0x02, 0x02, 0x01, 0]),
            bytes([5, 0x24, 0x00, 0x10, 0x01]),
            bytes([5, 0x24, 0x01, 0x00, 0x01]),
            bytes([4, 0x24, 0x02, 0x02]),
            bytes([5, 0x24, 0x06, 0x00, 0x01]),
            _ep(0x83, 3, 16, 16),
            bytes([9, 4, 1, 0, 2, 0x0A, 0x00, 0x00, 0]),
            _ep(0x02, 2, 64),
            _ep(0x81, 2, 64),
        ])
        p = {
            "name": "Serielles Gerät (CDC)",
            "vid": 0x1209, "pid": 0x0001, "bcdDevice": 0x0100,
            "manufacturer": "USB Lens", "product": "Virtueller COM-Port", "serial": "UL0001",
            "speed": "full",
            "descriptors": {"device": dev.hex(), "configurations": [cfg.hex()], "strings": {}, "langids": [0x0409], "extra": {}},
            "settings": dict(default_settings(), terminator="\\r"),
            "rules": [
                {"name": "Kennung", "kind": "data", "match": {"format": "text", "mode": "exact", "pattern": "ID?\\r", "ep": None},
                 "response": {"format": "text", "data": "USBLENS,EMU,1.0\\r\\n", "delay": 5, "ep": None, "stall": False}},
                {"name": "Echo SET", "kind": "data", "match": {"format": "text", "mode": "regex", "pattern": "SET (\\w+)=(.*)\\r", "ep": None},
                 "response": {"format": "text", "data": "OK $1=$2\\r\\n", "delay": 0, "ep": None, "stall": False}},
            ],
            "periodic": [],
        }
    elif kind == "vendor":
        dev = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0200, 0x00, 0x00, 0x00, 64, 0x1209, 0x0002, 0x0100, 1, 2, 3, 1)
        cfg = _config([
            bytes([9, 4, 0, 0, 2, 0xFF, 0x00, 0x00, 0]),
            _ep(0x01, 2, 64),
            _ep(0x81, 2, 64),
        ])
        p = {
            "name": "Herstellerspezifisch (WinUSB)",
            "vid": 0x1209, "pid": 0x0002, "bcdDevice": 0x0100,
            "manufacturer": "USB Lens", "product": "Virtuelles Bulk-Gerät", "serial": "UL0002",
            "speed": "full",
            "descriptors": {"device": dev.hex(), "configurations": [cfg.hex()], "strings": {}, "langids": [0x0409], "extra": {}},
            "settings": dict(default_settings(), winusb=True),
            "rules": [],
            "periodic": [],
        }
    elif kind == "hid":
        rd = bytes.fromhex("0600ff0901a101150026ff0075089540090181020901910209019540b102c0")
        dev = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0200, 0x00, 0x00, 0x00, 64, 0x1209, 0x0003, 0x0100, 1, 2, 3, 1)
        cfg = _config([
            bytes([9, 4, 0, 0, 2, 0x03, 0x00, 0x00, 0]),
            bytes([9, 0x21, 0x11, 0x01, 0x00, 0x01, 0x22, len(rd), 0]),
            _ep(0x81, 3, 64, 1),
            _ep(0x01, 3, 64, 1),
        ])
        p = {
            "name": "HID-Gerät (64-Byte-Reports)",
            "vid": 0x1209, "pid": 0x0003, "bcdDevice": 0x0100,
            "manufacturer": "USB Lens", "product": "Virtuelles HID-Gerät", "serial": "UL0003",
            "speed": "full",
            "descriptors": {"device": dev.hex(), "configurations": [cfg.hex()], "strings": {}, "langids": [0x0409], "extra": {"34:0:0": rd.hex()}},
            "settings": default_settings(),
            "rules": [
                {"name": "Ping", "kind": "data", "match": {"format": "hex", "mode": "prefix", "pattern": "01", "ep": None},
                 "response": {"format": "hex", "data": "81 $0", "delay": 0, "ep": None, "stall": False}},
            ],
            "periodic": [],
        }
    elif kind == "msc":
        dev = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0200, 0x00, 0x00, 0x00, 64, 0x1209, 0x0004, 0x0100, 1, 2, 3, 1)
        cfg = _config([
            bytes([9, 4, 0, 0, 2, 0x08, 0x06, 0x50, 0]),
            _ep(0x81, 2, 64),
            _ep(0x02, 2, 64),
        ])
        st = default_settings()
        st["msc"]["enabled"] = True
        p = {
            "name": "USB-Stick (Image-Datei oder RAM)",
            "vid": 0x1209, "pid": 0x0004, "bcdDevice": 0x0100,
            "manufacturer": "USB Lens", "product": "Virtueller Stick", "serial": "UL0004USBLENS",
            "speed": "full",
            "descriptors": {"device": dev.hex(), "configurations": [cfg.hex()], "strings": {}, "langids": [0x0409], "extra": {}},
            "settings": st,
            "rules": [],
            "periodic": [],
        }
    else:
        raise KeyError(kind)
    return normalize(p)


def guess_speed(device_desc, config):
    if device_desc[7] == 8 and device_desc[2] | device_desc[3] << 8 < 0x0200:
        return "low"
    from .device import parse_endpoints
    for t, mps, _ in parse_endpoints(config).values():
        if (t == 3 and mps == 512) or mps > 64:
            return "high"
    return "full"


def clone(session, dev_key):
    dev = session.devices.get(dev_key)
    if dev is None:
        raise ValueError("Gerät nicht im Mitschnitt")
    raw = dev.raw
    devd = next((v for (t, i, w), v in raw.items() if t == 1 and len(v) >= 18), None)
    cfgs = sorted(((v, w) for (t, i, w), v in raw.items() if t == 2 and i == 0), key=lambda x: -len(x[0]))
    cfg = None
    for v, _ in cfgs:
        total = v[2] | v[3] << 8 if len(v) >= 4 else 0
        if len(v) >= total and total >= 9:
            cfg = v[:total]
            break
    if devd is None or cfg is None:
        raise ValueError(
            "Für dieses Gerät fehlen Deskriptoren im Mitschnitt. Aufzeichnung mit aktivierter Option "
            "„Deskriptoren bereits verbundener Geräte einlesen“ wiederholen oder das Gerät während der Aufzeichnung neu einstecken."
        )
    strings = {}
    langids = [0x0409]
    extra = {}
    for (t, i, w), v in raw.items():
        if t == 3 and i == 0 and len(v) >= 4:
            langids = [struct.unpack("<H", v[k:k + 2])[0] for k in range(2, len(v) - 1, 2)] or [0x0409]
        elif t == 3 and i > 0 and len(v) >= 2:
            strings[str(i)] = v[2:v[0]].decode("utf-16-le", errors="replace")
        elif t not in (1, 2, 3):
            extra[f"{t}:{i}:{w}"] = v.hex()
    devd = devd[:18]
    vid, pid, bcd = struct.unpack("<HHH", devd[8:14])
    man = strings.pop(str(devd[14]), None) if devd[14] else None
    prod = strings.pop(str(devd[15]), None) if devd[15] else None
    ser = strings.pop(str(devd[16]), None) if devd[16] else None
    st = default_settings()
    st["ftdi"] = dev.is_ftdi
    is_msc = any(c == 0x08 for c, _, _ in dev.iface_info.values())
    if is_msc:
        st["msc"]["enabled"] = True
        cap = dev.state.get("msc_capacity")
        if cap:
            st["msc"]["sizeMB"] = max(1, min(4096, cap[0] * cap[1] // (1024 * 1024)))
        inq = dev.state.get("msc_inquiry")
        if inq:
            st["msc"]["vendor"], st["msc"]["product"], st["msc"]["revision"] = inq
        rules, term = [], ""
    else:
        rules, term = learn(session, dev, st)
    if term:
        st["terminator"] = term
    p = {
        "name": (prod or dev.label()) + " (Klon)",
        "vid": vid, "pid": pid, "bcdDevice": bcd,
        "manufacturer": man or "", "product": prod or "", "serial": ser or "",
        "speed": guess_speed(devd, cfg),
        "descriptors": {"device": devd.hex(), "configurations": [cfg.hex()], "strings": strings, "langids": langids, "extra": extra},
        "settings": st,
        "rules": rules,
        "periodic": [],
        "source": {"bus": dev.bus, "address": dev.address, "label": dev.label(), "packets": len(session.packets)},
    }
    return normalize(p)


def _fmt_for(*datas):
    return "text" if all(not d or usb.is_mostly_text(d) for d in datas) and any(datas) else "hex"


def _render_data(fmt, data, enc):
    return escape_text(data, enc) if fmt == "text" else data.hex(" ").upper()


def learn(session, dev, settings, limit=400):
    enc = settings.get("encoding", "utf-8")
    pairs = OrderedDict()
    cur = None

    def finish():
        if cur is None:
            return
        key = (cur["ep"], cur["req"], cur.get("ctl"))
        entry = pairs.setdefault(key, {"responses": Counter(), "resp_ep": None, "count": 0})
        entry["count"] += 1
        if cur["resp"]:
            entry["responses"][bytes(cur["resp"])] += 1
            entry["resp_ep"] = cur["resp_ep"]

    controls = OrderedDict()
    ctl_records = []
    last_out = {}
    for p in session.packets:
        if p.bus != dev.bus or p.device != dev.address:
            continue
        if p.transfer == 2 and not p.from_device and p.setup is not None and p.setup["direction"] == "out" and p.setup["type"] in ("Class", "Vendor"):
            so = p.setup
            last_out[(so["bmRequestType"], so["bRequest"])] = (so["wValue"], so["wIndex"], bytes(p.payload))
        if p.transfer in (1, 3):
            if not p.from_device and not p.ep_in and p.payload:
                finish()
                cur = {"ep": p.endpoint, "req": p.payload, "resp": bytearray(), "resp_ep": None}
            elif p.from_device and p.ep_in and cur is not None:
                eff = session.effective(p, dev)
                if eff:
                    cur["resp"] += eff
                    cur["resp_ep"] = p.endpoint
        elif p.transfer == 2 and not p.from_device and p.setup is not None and p.payload and p.setup["direction"] == "out" and ((p.setup["type"] == "Vendor" and dev.vid not in usb.VENDOR_TABLES) or (p.setup["type"] == "Class" and p.setup["bRequest"] == 0x09 and dev.iface_info.get(p.setup["wIndex"] & 0xFF, (0,))[0] == 3)):
            s = p.setup
            finish()
            cur = {"ep": None, "ctl": (s["bmRequestType"], s["bRequest"], s["wValue"], s["wIndex"]), "req": p.payload, "resp": bytearray(), "resp_ep": None}
        elif p.transfer == 2 and p.from_device and p.setup is not None and p.status == 0:
            s = p.setup
            if s["type"] in ("Class", "Vendor") and s["direction"] == "in" and p.payload:
                if s["type"] == "Class" and s["bRequest"] == 0x21:
                    continue
                key = (s["bmRequestType"], s["bRequest"], s["wValue"], s["wIndex"])
                controls.setdefault(key, Counter())[p.payload] += 1
                ctl_records.append({"bm": s["bmRequestType"], "req": s["bRequest"], "wv": s["wValue"], "wi": s["wIndex"], "resp": bytes(p.payload), "ctx": dict(last_out)})
        elif p.transfer == 2 and not p.from_device and p.setup is not None and p.setup["type"] in ("Class", "Vendor") and p.setup["direction"] == "out":
            so = p.setup
            last_out[(so["bmRequestType"], so["bRequest"])] = (so["wValue"], so["wIndex"], bytes(p.payload))
    finish()

    term_votes = Counter()
    for (ep, req, ctl) in pairs:
        if ctl:
            continue
        for t in (b"\r\n", b"\r", b"\n", b";"):
            if req.endswith(t):
                term_votes[t] += 1
                break
    term = ""
    data_pairs = sum(1 for k in pairs if not k[2])
    if data_pairs and term_votes:
        t, n = term_votes.most_common(1)[0]
        if n >= max(2, data_pairs * 0.8):
            term = {b"\r\n": "\\n", b"\r": "\\r", b"\n": "\\n", b";": ";"}[t]

    data_items = defaultdict(list)
    data_rep = {}
    for (ep, req, ctl), e in pairs.items():
        if ctl or not e["responses"]:
            continue
        resp, _ = e["responses"].most_common(1)[0]
        data_items[ep].append((req, resp))
        data_rep.setdefault(ep, e["resp_ep"])
    computed_eps = {}
    for ep, items in data_items.items():
        f = _derive_io_formula(items)
        if f:
            computed_eps[ep] = f

    rules = []
    for ep, f in computed_eps.items():
        rules.append({
            "id": new_id(), "name": f"Berechnet EP 0x{ep:02X} ({f['desc']})", "enabled": True, "kind": "data",
            "match": {"format": "bin", "mode": "regex", "pattern": ".*", "ep": ep},
            "response": {"format": "hex", "data": f["template"], "delay": 0, "ep": data_rep.get(ep), "stall": False},
            "learned": True,
        })
    for (ep, req, ctl), e in pairs.items():
        if not e["responses"]:
            continue
        if not ctl and ep in computed_eps:
            continue
        if ctl:
            resp, _ = e["responses"].most_common(1)[0]
            bm, rq, wv, wi = ctl
            rules.append({
                "id": new_id(), "name": f"Control 0x{bm:02X}/0x{rq:02X} " + req[:6].hex(" ").upper(), "enabled": True, "kind": "control",
                "match": {"format": "hex", "mode": "exact", "pattern": req.hex(" ").upper(), "ep": None},
                "control": {"bmRequestType": f"0x{bm:02X}", "bRequest": f"0x{rq:02X}", "wValue": f"0x{wv:04X}", "wIndex": f"0x{wi:04X}"},
                "response": {"format": "hex", "data": resp.hex(" ").upper(), "delay": 0, "ep": e["resp_ep"], "stall": False},
                "learned": True,
            })
            continue
        resp, _ = e["responses"].most_common(1)[0]
        fmt = _fmt_for(req)
        rfmt = _fmt_for(resp)
        variants = len(e["responses"])
        name = usb.text_preview(req, 28) if fmt == "text" else req[:8].hex(" ").upper()
        if variants > 1:
            name += f" ({variants} Varianten)"
        rules.append({
            "id": new_id(), "name": name, "enabled": True, "kind": "data",
            "match": {"format": fmt, "mode": "exact", "pattern": _render_data(fmt, req, enc), "ep": ep},
            "response": {"format": rfmt, "data": _render_data(rfmt, resp, enc), "delay": 0, "ep": e["resp_ep"], "stall": False},
            "learned": True,
        })
        if len(rules) >= limit:
            break
    by_cmd = OrderedDict()
    for r in ctl_records:
        by_cmd.setdefault((r["bm"], r["req"]), []).append(r)
    tbl = usb.VENDOR_TABLES.get(dev.vid) if dev.vid is not None else None
    for (bm, req), recs in by_cmd.items():
        formula = _derive_formula(recs)
        if formula:
            rname = (tbl or {}).get(req) if bm & 0x60 == 0x40 else None
            rules.append({
                "id": new_id(), "name": (rname or f"Berechnet 0x{bm:02X}/0x{req:02X}") + f" ({formula['desc']})", "enabled": True, "kind": "control",
                "match": {"format": "hex", "mode": "exact", "pattern": "", "ep": None},
                "control": {"bmRequestType": f"0x{bm:02X}", "bRequest": f"0x{req:02X}", "wValue": "", "wIndex": ""},
                "response": {"format": formula["format"], "data": formula["template"], "delay": 0, "ep": None, "stall": False},
                "learned": True,
            })
            continue
        wvs = {r["wv"] for r in recs}
        wis = {r["wi"] for r in recs}
        if len(recs) >= 8 and (len(wvs) >= 8 or len(wis) >= 8):
            primary = "wValue" if len(wvs) >= len(wis) else "wIndex"
            secondary = "wIndex" if primary == "wValue" else "wValue"
            default = Counter(r["resp"] for r in recs).most_common(1)[0][0]
            ctl_cands = []
            seen_ctl = {k for r in recs for k in r["ctx"]}
            for (sbm, sreq) in sorted(seen_ctl):
                ctl_cands += [f"0x{sbm:02X}/0x{sreq:02X}:wValue", f"0x{sbm:02X}/0x{sreq:02X}:wIndex"]
            steps = ["self:" + primary, "self:" + secondary] + ctl_cands

            def kv(part, r):
                if part.startswith("self:"):
                    return r["wi"] if part.endswith("wIndex") else r["wv"]
                src, field = part.split(":")
                bmreq = tuple(int(x, 16) for x in src.split("/"))
                c = r["ctx"].get(bmreq)
                if c is None:
                    return "-"
                return c[1] if field == "wIndex" else c[0]

            def ambiguity(key):
                m = defaultdict(set)
                for r in recs:
                    m[tuple(kv(p2, r) for p2 in key)].add(r["resp"])
                return sum(1 for v in m.values() if len(v) > 1)

            key = ["self:" + primary]
            amb = ambiguity(key)
            pool = steps[1:]
            while amb > 0 and pool:
                best_single = min(((ambiguity(key + [e]), [e]) for e in pool), key=lambda x: x[0])
                if best_single[0] < amb:
                    key += best_single[1]
                    amb = best_single[0]
                    pool = [e for e in pool if e not in key]
                    continue
                best_pair = None
                for i in range(len(pool)):
                    for j in range(i + 1, len(pool)):
                        a2 = ambiguity(key + [pool[i], pool[j]])
                        if best_pair is None or a2 < best_pair[0]:
                            best_pair = (a2, [pool[i], pool[j]])
                if best_pair and best_pair[0] < amb:
                    key += best_pair[1]
                    amb = best_pair[0]
                    pool = [e for e in pool if e not in key]
                else:
                    break

            def keystr(r):
                parts = []
                for part in key:
                    v = kv(part, r)
                    parts.append(v.hex().upper() if isinstance(v, bytes) else (f"{v:04X}" if isinstance(v, int) else v))
                return ":".join(parts)

            cells = {}
            for r in recs:
                cells[keystr(r)] = r["resp"]
            cell_out = {k: v.hex(" ").upper() for k, v in cells.items() if v != default}
            rname = (tbl or {}).get(req) if bm & 0x60 == 0x40 else None
            dep = [p2 for p2 in key if not p2.startswith("self:")]
            depname = (" · abhängig von " + ", ".join(sorted({p2.split(":")[0].split("/")[1] for p2 in dep}))) if dep else ""
            rules.append({
                "id": new_id(), "name": (rname or f"Speicher 0x{bm:02X}/0x{req:02X}") + f" ({len(cell_out)} Werte{depname})", "enabled": True, "kind": "control",
                "match": {"format": "hex", "mode": "exact", "pattern": "", "ep": None},
                "control": {"bmRequestType": f"0x{bm:02X}", "bRequest": f"0x{req:02X}", "wValue": "", "wIndex": ""},
                "memory": {"key": key, "default": default.hex(" ").upper(), "cells": cell_out},
                "response": {"format": "hex", "data": "", "delay": 0, "ep": None, "stall": False},
                "learned": True,
            })
            continue
            continue
        agg = OrderedDict()
        for r in recs:
            agg.setdefault((r["wv"], r["wi"]), Counter())[r["resp"]] += 1
        entries = [(wv, wi, c.most_common(1)[0][0]) for (wv, wi), c in agg.items()]
        rname = (tbl or {}).get(req) if bm & 0x60 == 0x40 else None
        base = rname or f"Control 0x{bm:02X}/0x{req:02X}"
        generic = len(entries) > 1 and len({e[2] for e in entries}) == 1
        if generic:
            entries = [(None, None, entries[0][2])]
        for wv, wi, resp in entries:
            rules.append({
                "id": new_id(), "name": base + (" (alle Werte)" if generic else ""), "enabled": True, "kind": "control",
                "match": {"format": "text", "mode": "exact", "pattern": "", "ep": None},
                "control": {"bmRequestType": f"0x{bm:02X}", "bRequest": f"0x{req:02X}",
                            "wValue": "" if wv is None else f"0x{wv:04X}", "wIndex": "" if wi is None else f"0x{wi:04X}"},
                "response": {"format": "hex", "data": resp.hex(" ").upper(), "delay": 0, "ep": None, "stall": False},
                "learned": True,
            })
    return rules, term
