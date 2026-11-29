import asyncio
import struct
import time
from collections import deque

from .msc import MscTarget
from .rules import Rule, parse_text, render

FTDI_STATUS = b"\x01\x60"
MS_VENDOR_CODE = 0x20

EPIPE = -32
ECONNRESET = -104


STD_NAMES = {0x00: "GET_STATUS", 0x01: "CLEAR_FEATURE", 0x03: "SET_FEATURE", 0x05: "SET_ADDRESS", 0x06: "GET_DESCRIPTOR",
             0x07: "SET_DESCRIPTOR", 0x08: "GET_CONFIGURATION", 0x09: "SET_CONFIGURATION", 0x0A: "GET_INTERFACE",
             0x0B: "SET_INTERFACE", 0x0C: "SYNCH_FRAME"}
DESC_NAMES = {1: "Device", 2: "Configuration", 3: "String", 6: "Device Qualifier", 7: "Other Speed", 0x0F: "BOS",
              0x21: "HID", 0x22: "HID-Report"}
CLASS_NAMES = {(0x21, 0x20): "SET_LINE_CODING", (0xA1, 0x21): "GET_LINE_CODING", (0x21, 0x22): "SET_CONTROL_LINE_STATE",
               (0x21, 0x23): "SEND_BREAK", (0x21, 0x09): "SET_REPORT", (0xA1, 0x01): "GET_REPORT", (0x21, 0x0A): "SET_IDLE",
               (0xA1, 0x02): "GET_IDLE", (0x21, 0x0B): "SET_PROTOCOL", (0xA1, 0x03): "GET_PROTOCOL",
               (0xA1, 0xFE): "GET_MAX_LUN", (0x21, 0xFF): "MASS_STORAGE_RESET"}
SCSI_NAMES = {0x00: "TEST UNIT READY", 0x03: "REQUEST SENSE", 0x12: "INQUIRY", 0x1A: "MODE SENSE(6)", 0x1B: "START STOP UNIT",
              0x1E: "PREVENT ALLOW MEDIUM REMOVAL", 0x23: "READ FORMAT CAPACITIES", 0x25: "READ CAPACITY(10)", 0x28: "READ(10)",
              0x2A: "WRITE(10)", 0x2F: "VERIFY(10)", 0x35: "SYNCHRONIZE CACHE", 0x5A: "MODE SENSE(10)", 0x9E: "READ CAPACITY(16)",
              0xA0: "REPORT LUNS"}


def describe_setup(bm, req, wv, wi):
    typ = (bm >> 5) & 3
    if typ == 0:
        name = STD_NAMES.get(req, f"Standard 0x{req:02X}")
        if req == 0x06:
            dt = wv >> 8
            name += " " + DESC_NAMES.get(dt, f"0x{dt:02X}") + (f" #{wv & 0xFF}" if dt == 3 else "")
        elif req in (0x09, 0x05):
            name += f" {wv}"
        return name
    if typ == 1:
        return CLASS_NAMES.get((bm, req), f"Class 0x{req:02X}")
    return f"Vendor 0x{req:02X}"


class Urb:
    __slots__ = ("seq", "ep", "length", "npk", "cancelled")

    def __init__(self, seq, ep, length, npk):
        self.seq = seq
        self.ep = ep
        self.length = length
        self.npk = npk
        self.cancelled = False


def string_descriptor(text):
    b = text.encode("utf-16-le")[:252]
    return bytes([len(b) + 2, 3]) + b


def walk(data):
    i = 0
    while i + 2 <= len(data):
        ln = data[i]
        if ln < 2:
            break
        yield data[i + 1], data[i:i + ln]
        i += ln


def parse_iface_classes(config):
    res = {}
    for t, d in walk(config):
        if t == 4 and len(d) >= 9 and d[2] not in res:
            res[d[2]] = (d[5], d[6], d[7])
    return res


def parse_endpoints(config):
    eps = {}
    iface = 0
    for t, d in walk(config):
        if t == 4 and len(d) >= 9:
            iface = d[2]
        elif t == 5 and len(d) >= 7:
            xt = {0: 2, 1: 0, 2: 3, 3: 1}[d[3] & 3]
            eps[d[2]] = (xt, (d[4] | d[5] << 8) & 0x7FF, iface)
    return eps


def parse_interfaces(config):
    res = []
    seen = set()
    for t, d in walk(config):
        if t == 4 and len(d) >= 9 and d[2] not in seen:
            seen.add(d[2])
            res.append((d[5], d[6], d[7]))
    return res


class VirtualDevice:
    def __init__(self, built, profile, events):
        self.built = built
        self.events = events
        self.device_desc = built["device"]
        self.configs = built["configs"]
        self.strings = built["strings"]
        self.langids = built["langids"]
        self.extra = built["extra"]
        self.speed = built["speed"]
        self.endpoints = parse_endpoints(self.configs[0]) if self.configs else {}
        self.interfaces = parse_interfaces(self.configs[0]) if self.configs else []
        self.iface_classes = parse_iface_classes(self.configs[0]) if self.configs else {}
        self.msc = None
        self.config_value = 0
        self.line_coding = struct.pack("<IBBB", 115200, 0, 0, 8)
        self.control_lines = 0
        self.queues = {}
        self.pending = {}
        self.inbuf = {}
        self.hits = {}
        self.unmatched = deque(maxlen=40)
        self.complete = None
        self.timers = set()
        self.periodic_tasks = []
        self.hold = False
        self.activity = deque(maxlen=500)
        self.act_seq = 0
        self.stats = {"total": 0, "rule": 0, "partial": 0, "auto": 0, "unmatched": 0}
        self._ctl = None
        self.last_ctl = {}
        self.apply(profile)

    def apply(self, profile):
        st = profile.get("settings") or {}
        self.encoding = st.get("encoding") or "utf-8"
        try:
            "".encode(self.encoding)
        except LookupError:
            self.encoding = "utf-8"
        term = st.get("terminator") or ""
        self.terminator = parse_text(term, self.encoding) if term else b""
        self.unmatched_mode = st.get("unmatched", "ignore")
        self.unmatched_fmt = st.get("unmatchedFormat", "text")
        self.unmatched_data = st.get("unmatchedData", "")
        self.control_default = st.get("controlDefault", "zeros")
        self.control_fallback = st.get("controlFallback", True)
        self.ftdi = bool(st.get("ftdi"))
        self.winusb = bool(st.get("winusb"))
        self.rules = [Rule(r, self.encoding) for r in profile.get("rules") or []]
        self.periodic = profile.get("periodic") or []
        mcfg = st.get("msc") or {}
        if mcfg.get("enabled"):
            if self.msc is None:
                self.msc = MscTarget(mcfg)
                self.msc_eps = self._class_eps(0x08)
            else:
                self.msc.readonly = bool(mcfg.get("readonly"))
        elif self.msc is not None:
            self.msc.close()
            self.msc = None
        self.restart_periodic()

    def _class_eps(self, cls):
        out_ep = in_ep = None
        for a, (t, m, i) in sorted(self.endpoints.items()):
            if self.iface_classes.get(i, (None,))[0] != cls or t != 3:
                continue
            if a & 0x80 and in_ep is None:
                in_ep = a
            elif not a & 0x80 and out_ep is None:
                out_ep = a
        return out_ep, in_ep

    def restart_periodic(self):
        for t in self.periodic_tasks:
            t.cancel()
        self.periodic_tasks = []
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        for p in self.periodic:
            if not p.get("enabled", True):
                continue
            interval = max(10, int(p.get("interval") or 1000)) / 1000
            try:
                render(p.get("format", "text"), p.get("data", ""), None, self.encoding, b"", {})
            except ValueError:
                continue
            ep = p.get("ep")
            ep = int(ep) if ep not in (None, "") else self.default_in()
            self.periodic_tasks.append(loop.create_task(self._periodic(interval, ep, p.get("format", "text"), p.get("data", ""))))

    async def _periodic(self, interval, ep, fmt, template):
        state = {}
        while True:
            await asyncio.sleep(interval)
            if self.config_value and ep is not None:
                try:
                    data = render(fmt, template, None, self.encoding, b"", state)
                except ValueError:
                    continue
                if data:
                    self.enqueue(ep, data)

    def shutdown(self):
        if self.msc is not None:
            self.msc.close()
        for t in self.periodic_tasks:
            t.cancel()
        for h in list(self.timers):
            h.cancel()
        self.timers.clear()
        self.pending.clear()

    def default_in(self, out_ep=None):
        iface = None
        if out_ep is not None and out_ep in self.endpoints:
            iface = self.endpoints[out_ep][2]
        cands = [a for a, (t, _, i) in sorted(self.endpoints.items()) if a & 0x80 and t in (3, 1)]
        same = [a for a in cands if self.endpoints[a][2] == iface and self.endpoints[a][0] == 3]
        if same:
            return same[0]
        bulk = [a for a in cands if self.endpoints[a][0] == 3]
        if bulk:
            return bulk[0]
        return cands[0] if cands else None

    def ep_type(self, addr):
        if addr & 0x0F == 0:
            return 2
        return self.endpoints.get(addr, (3, 64, 0))[0]

    def ep_mps(self, addr):
        return self.endpoints.get(addr, (3, 64, 0))[1] or 64

    def device_qualifier(self):
        d = self.device_desc
        return bytes([10, 6, d[2], d[3], d[4], d[5], d[6], d[7], d[17], 0])

    def record(self, kind, ep, setup, data, status, rule=None, response=b"", text=""):
        self.act_seq += 1
        e = {
            "id": self.act_seq, "t": time.time(), "kind": kind, "ep": ep, "setup": list(setup) if setup else None,
            "req": bytes(data[:1024]).hex(), "reqLen": len(data), "status": status,
            "rule": rule.id if rule is not None else None, "ruleName": (rule.name or "ohne Name") if rule is not None else None,
            "resp": bytes(response[:1024]).hex(), "respLen": len(response), "text": text,
        }
        self.activity.append(e)
        self.stats["total"] += 1
        self.stats[status] = self.stats.get(status, 0) + 1
        self.events.changed()
        fn = getattr(self.events, "activity", None)
        if fn:
            fn(e)

    def handle_control(self, setup_raw, data):
        self._ctl = {"rule": None, "resp": b"", "partial": False, "known": False}
        status, resp, note = self._handle_control(setup_raw, data)
        bm, req, wv, wi, wl = struct.unpack("<BBHHH", setup_raw)
        rule = self._ctl["rule"]
        if rule is not None:
            st = "partial" if self._ctl["partial"] else "rule"
        elif note and note.startswith("Keine passende Regel"):
            st = "unmatched"
        else:
            st = "auto"
        text = describe_setup(bm, req, wv, wi)
        if st == "partial":
            text += " – Befehl bekannt, wValue/wIndex neu"
        elif st == "unmatched" and self._ctl["known"]:
            text += " – Befehl bekannt, aber nur mit anderen wValue/wIndex"
        if st == "auto" and status != 0:
            text += " – nicht vorhanden (STALL)"
        elif st == "unmatched":
            text += " – " + note.split("–", 1)[-1].strip()
        elif note and st == "auto":
            text += " – " + note
        out = resp if bm & 0x80 else self._ctl["resp"]
        self.record("control", 0, (bm, req, wv, wi, wl), data, st, rule, out if status == 0 else b"", text)
        return status, resp, note

    def _handle_control(self, setup_raw, data):
        bm, req, wv, wi, wl = struct.unpack("<BBHHH", setup_raw)
        setup = (bm, req, wv, wi, wl)
        self.last_ctl[(bm, req)] = (wv, wi, data)
        typ = (bm >> 5) & 3
        is_in = bool(bm & 0x80)

        hit = None
        for r in self.rules:
            m = r.match_control(setup, data)
            if m is not None and m is not False:
                hit = (r, m, False)
                break
        if hit is None:
            cands = [r for r in self.rules if r.kind == "control" and r.enabled and not r.error and r.bm == bm and r.req == req]
            if cands and self._ctl is not None:
                self._ctl["known"] = True
            if cands and self.control_fallback:
                cands.sort(key=lambda r: (r.windex not in (None, wi), abs((r.wvalue if r.wvalue is not None else wv) - wv)))
                hit = (cands[0], None, True)
        if hit is not None:
            r, m, partial = hit
            self.hit(r)
            if self._ctl is not None:
                self._ctl["rule"] = r
                self._ctl["partial"] = partial
            label = f"Regel „{r.name or 'ohne Name'}“" + (" (andere wValue/wIndex)" if partial else "")
            if r.stall:
                return EPIPE, b"", label + ": STALL"
            if r.memory:
                resp, hit_cell = r.mem_response(setup, self.last_ctl)
                label = f"Regel „{r.name or 'ohne Name'}“ · Speicher " + r.mem_key(setup, self.last_ctl) + ("" if hit_cell else " (Standardwert)")
                if self._ctl is not None and not hit_cell:
                    self._ctl["partial"] = True
            else:
                try:
                    resp = r.response(m, data, {"wValue": wv, "wIndex": wi, "wLength": wl, "bRequest": req})
                except ValueError:
                    resp = b""
            if not is_in:
                if resp:
                    if self._ctl is not None:
                        self._ctl["resp"] = resp
                    self.respond(r.rep if r.rep is not None else self.default_in(), resp, r.delay)
                return 0, b"", label
            return 0, resp[:wl], label

        if typ == 0:
            return self.standard_request(bm, req, wv, wi, wl, data)

        if typ == 1:
            if bm == 0x21 and req == 0x20 and len(data) >= 7:
                self.line_coding = data[:7]
                return 0, b"", None
            if bm == 0xA1 and req == 0x21:
                return 0, self.line_coding[:wl], None
            if bm == 0x21 and req == 0x22:
                self.control_lines = wv
                return 0, b"", None
            if bm == 0x21 and req in (0x23, 0x0A, 0x0B, 0x09):
                return 0, b"", None

        if typ == 1 and self.msc is not None:
            if bm == 0xA1 and req == 0xFE:
                return 0, b"\x00"[:wl], None
            if bm == 0x21 and req == 0xFF:
                self.msc.write = None
                return 0, b"", "Mass-Storage-Reset"

        if typ == 2 and self.winusb and req == MS_VENDOR_CODE and is_in:
            if wi == 4:
                body = struct.pack("<IHHB7x", 40, 0x0100, 4, 1) + bytes([0, 1]) + b"WINUSB\0\0" + bytes(8) + bytes(6)
                return 0, body[:wl], "MS-OS-Kompatibilitäts-ID (WinUSB)"
            return EPIPE, b"", None

        if is_in:
            if self.control_default == "stall":
                return EPIPE, b"", "Keine passende Regel – STALL"
            return 0, bytes(wl), "Keine passende Regel – Nullbytes"
        return 0, b"", "Keine passende Regel – bestätigt"

    def standard_request(self, bm, req, wv, wi, wl, data):
        if req == 0x06:
            dt, idx = wv >> 8, wv & 0xFF
            body = None
            if dt == 1:
                body = self.device_desc
            elif dt == 2:
                body = self.configs[idx] if idx < len(self.configs) else None
            elif dt == 3:
                if idx == 0:
                    body = bytes([2 + 2 * len(self.langids), 3]) + b"".join(struct.pack("<H", l) for l in self.langids)
                elif idx == 0xEE and self.winusb:
                    body = string_descriptor("MSFT100")[:16] + bytes([MS_VENDOR_CODE, 0])
                    body = bytes([len(body)]) + body[1:]
                elif idx in self.strings:
                    body = string_descriptor(self.strings[idx])
            elif dt == 6 and self.speed == 3:
                body = self.extra.get((6, 0, 0)) or self.device_qualifier()
            if body is None:
                body = self.extra.get((dt, idx, wi)) or self.extra.get((dt, idx, None))
                if body is None:
                    for (t, i, w), v in self.extra.items():
                        if t == dt and i == idx:
                            body = v
                            break
            if body is None:
                return EPIPE, b"", None
            return 0, body[:wl], None
        if req == 0x00:
            return 0, b"\x00\x00"[:wl], None
        if req == 0x08:
            return 0, bytes([self.config_value])[:wl], None
        if req == 0x09:
            self.config_value = wv & 0xFF
            return 0, b"", None
        if req == 0x0A:
            return 0, b"\x00"[:wl], None
        if req in (0x01, 0x03, 0x05, 0x0B, 0x07):
            return 0, b"", None
        return EPIPE, b"", None

    def hit(self, rule):
        self.hits[rule.id] = self.hits.get(rule.id, 0) + 1
        self.events.changed()

    def handle_out(self, ep, data):
        if not data:
            return None
        if self.msc is not None and ep == self.msc_eps[0]:
            if len(data) == 31 and data[:4] == b"USBC" and self.msc.write is None:
                op = data[15]
                self.record("data", ep, None, data, "auto", None, b"", "SCSI " + SCSI_NAMES.get(op, f"0x{op:02X}"))
            for item in self.msc.out(data):
                self.queues.setdefault(self.msc_eps[1], deque()).append(item if item is None else bytearray(item))
            if not self.hold:
                self.dispatch(self.msc_eps[1])
            self.events.changed()
            return "Massenspeicher"
        if self.terminator:
            buf = self.inbuf.setdefault(ep, bytearray())
            buf += data
            notes = []
            while True:
                k = buf.find(self.terminator)
                if k < 0:
                    break
                msg = bytes(buf[:k + len(self.terminator)])
                del buf[:k + len(self.terminator)]
                notes.append(self.process(ep, msg))
            if len(buf) > 65536:
                msg = bytes(buf)
                buf.clear()
                notes.append(self.process(ep, msg))
            notes = [n for n in notes if n]
            if not notes:
                return "Gepuffert – warte auf Trennzeichen"
            return " · ".join(dict.fromkeys(notes))
        return self.process(ep, data)

    def process(self, ep, msg):
        for r in self.rules:
            m = r.match_data(ep, msg)
            if m is not None:
                self.hit(r)
                try:
                    resp = r.response(m, msg)
                except ValueError:
                    resp = b""
                if resp:
                    self.respond(r.rep if r.rep is not None else self.default_in(ep), resp, r.delay)
                self.record("data", ep, None, msg, "rule", r, resp, "")
                return f"Regel „{r.name or 'ohne Name'}“"
        self.unmatched.append({"t": time.time(), "ep": ep, "hex": msg[:4096].hex()})
        self.events.changed()
        if self.unmatched_mode == "echo":
            self.respond(self.default_in(ep), msg, 0)
            self.record("data", ep, None, msg, "unmatched", None, msg, "Echo")
            return "Keine passende Regel – Echo"
        if self.unmatched_mode == "fixed" and self.unmatched_data:
            try:
                resp = render(self.unmatched_fmt, self.unmatched_data, None, self.encoding)
            except ValueError:
                resp = b""
            if resp:
                self.respond(self.default_in(ep), resp, 0)
            self.record("data", ep, None, msg, "unmatched", None, resp, "Standardantwort")
            return "Keine passende Regel – Standardantwort"
        self.record("data", ep, None, msg, "unmatched", None, b"", "ignoriert")
        return "Keine passende Regel"

    def respond(self, ep, data, delay_ms):
        if ep is None or not data:
            return
        if delay_ms:
            loop = asyncio.get_running_loop()
            h = None

            def fire():
                self.timers.discard(h)
                self.enqueue(ep, data)

            h = loop.call_later(delay_ms / 1000, fire)
            self.timers.add(h)
        else:
            self.enqueue(ep, data)

    def enqueue(self, ep, data):
        info = self.endpoints.get(ep)
        if info and info[0] == 1 and self.iface_classes.get(info[2], (None,))[0] == 3 and len(data) < info[1]:
            data = bytes(data) + bytes(info[1] - len(data))
        self.queues.setdefault(ep, deque()).append(bytearray(data))
        self.events.changed()
        if not self.hold:
            self.dispatch(ep)

    def release(self):
        self.hold = False
        for ep in list(self.queues):
            self.dispatch(ep)

    def submit_in(self, urb):
        self.pending.setdefault(urb.ep, deque()).append(urb)
        self.dispatch(urb.ep)

    def cancel(self, seq):
        for q in self.pending.values():
            for u in q:
                if u.seq == seq:
                    q.remove(u)
                    return True
        return False

    def dispatch(self, ep):
        q = self.queues.get(ep)
        pend = self.pending.get(ep)
        while q and pend:
            urb = pend.popleft()
            if q[0] is None:
                q.popleft()
                self.complete(urb, EPIPE, b"")
                continue
            out = bytearray()
            if self.ftdi:
                mps = self.ep_mps(ep)
                room = urb.length
                while q and room > 2:
                    chunk = q[0]
                    take = min(len(chunk), mps - 2, room - 2)
                    out += FTDI_STATUS + chunk[:take]
                    del chunk[:take]
                    room -= take + 2
                    if not chunk:
                        q.popleft()
                    if take < mps - 2:
                        break
            else:
                chunk = q[0]
                take = min(len(chunk), urb.length)
                out += chunk[:take]
                del chunk[:take]
                if not chunk:
                    q.popleft()
            self.complete(urb, 0, bytes(out))

    def queue_sizes(self):
        return {f"0x{ep:02X}": sum(len(c) for c in q if c is not None) for ep, q in self.queues.items() if q}
