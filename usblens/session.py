import csv
import io
import json
import os
import time
from datetime import datetime

from . import decoders, usb
from .pcap import LINKTYPE_USBPCAP, PcapWriter

PREVIEW_BYTES = 256
MAX_PACKETS = 2_000_000


class Session:
    def __init__(self, capture_dir):
        self.capture_dir = capture_dir
        os.makedirs(capture_dir, exist_ok=True)
        self.writer = None
        self.source = None
        self.reset()

    def reset(self):
        if self.writer:
            self.writer.close()
        self.writer = None
        self.source = None
        self.packets = []
        self.devices = {}
        self.pending = {}
        self.endpoints = {}
        self.t0 = None
        self.bytes_out = 0
        self.bytes_in = 0
        self.skipped = 0
        self.full = False
        self.outbox = []
        self.protocols = {}
        self.devices_dirty = False
        self.generation = int(time.time() * 1000)

    def open_writer(self, label="capture"):
        if self.writer:
            self.writer.close()
        name = f"usblens_{label}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pcap"
        self.writer = PcapWriter(os.path.join(self.capture_dir, name))
        return self.writer.path

    def device(self, bus, address):
        key = f"{bus}.{address}"
        dev = self.devices.get(key)
        if dev is None:
            dev = usb.DeviceInfo(bus, address)
            self.devices[key] = dev
            self.devices_dirty = True
        return dev

    def hint_device(self, bus, address, name):
        dev = self.device(bus, address)
        if name and dev.name_hint != name:
            dev.name_hint = name
            self.devices_dirty = True

    def add_record(self, ts, linktype, raw, note=None):
        if self.full:
            return None
        if linktype != LINKTYPE_USBPCAP:
            self.skipped += 1
            return None
        p = usb.parse_usbpcap(len(self.packets), ts, raw)
        if p is None:
            self.skipped += 1
            return None
        if self.t0 is None:
            self.t0 = ts
        p.note = note
        self.packets.append(p)
        if self.writer:
            self.writer.write(ts, raw)
        self._process(p)
        self.outbox.append(self.brief(p))
        if len(self.packets) >= MAX_PACKETS:
            self.full = True
        return p

    def _process(self, p):
        dev = self.device(p.bus, p.device)
        req = None
        if not p.from_device:
            prev_i = self.pending.get(p.irp)
            prev = self.packets[prev_i] if prev_i is not None else None
            if (
                prev is not None and p.transfer == 2 and p.stage in (1, 2)
                and prev.stage == 0 and prev.pair is None
            ):
                p.request = prev.index
                p.setup = prev.setup
            else:
                self.pending[p.irp] = p.index
        else:
            req_i = self.pending.get(p.irp)
            if req_i is not None:
                req = self.packets[req_i]
                p.request = req_i
                if req.pair is None:
                    req.pair = p.index
                p.pair = req_i
                p.latency = p.ts - req.ts
                if req.setup is not None:
                    p.setup = req.setup

        if p.from_device and p.transfer == 3 and p.ep_in and len(p.payload) == 2 and p.payload[0] & 0x0F == 1 and not dev.is_ftdi:
            dev.ftdi_hits += 1
            if dev.is_ftdi:
                self.devices_dirty = True
        n = len(p.payload)
        if n:
            if p.from_device:
                self.bytes_in += n
            else:
                self.bytes_out += n

        ep_key = (p.bus, p.device, p.endpoint if p.transfer != 2 else 0)
        st = self.endpoints.get(ep_key)
        if st is None:
            st = {"bus": p.bus, "device": p.device, "endpoint": ep_key[2], "transfer": p.transfer,
                  "packets": 0, "bytesOut": 0, "bytesIn": 0, "first": p.ts, "last": p.ts, "errors": 0}
            self.endpoints[ep_key] = st
        st["packets"] += 1
        st["last"] = p.ts
        if n:
            st["bytesIn" if p.from_device else "bytesOut"] += n
        if p.from_device and p.status != 0:
            st["errors"] += 1

        p.summary = self._summarize(p, dev)
        res = decoders.decode(self, p, dev)
        if res is not None:
            p.decoded = res
            p.summary = res.summary
            self.protocols[res.proto] = self.protocols.get(res.proto, 0) + 1

    def _summarize(self, p, dev):
        fn = usb.URB_FUNCTIONS.get(p.function, f"URB 0x{p.function:04X}")
        err = "" if p.status == 0 or not p.from_device else f" · {usb.status_name(p.status)}"
        if p.transfer == 2:
            setup = p.setup
            if setup is None:
                if p.from_device:
                    return f"Antwort · {len(p.payload)} B{err}" if p.payload else f"Abgeschlossen{err}"
                return fn
            name = usb.describe_setup(setup, dev)
            if not p.from_device:
                if p.stage == 0:
                    text = name
                    if setup["direction"] == "in":
                        text += f" · fordert {setup['wLength']} B an"
                    elif p.payload:
                        text += self._out_detail(name, p.payload)
                    return text
                return f"{name} · Daten{self._out_detail(name, p.payload)}"
            if setup["type"] == "Standard" and setup["bRequest"] == 0x06 and p.payload and p.status == 0:
                key = (setup["wValue"] >> 8, setup["wValue"] & 0xFF, setup["wIndex"])
                if len(p.payload) > len(dev.raw.get(key, b"")):
                    dev.raw[key] = p.payload
                _, s = usb.decode_descriptor(setup, p.payload, dev)
                self.devices_dirty = True
                return f"↳ {name}" + (f": {s}" if s else f" · {len(p.payload)} B")
            if name == "GET_LINE_CODING" and p.payload:
                lc = usb.decode_line_coding(p.payload)
                if lc:
                    return f"↳ {name}: {lc['text']}"
            if p.payload:
                return f"↳ {name} · {len(p.payload)} B{err}"
            return f"↳ {name}{err or ' · OK'}"
        if p.transfer in (1, 3, 0):
            if p.function not in (0x0009, 0x000A):
                return fn + err
            if not p.from_device:
                if p.payload:
                    return self._data_preview(p.payload)
                return "Leseanforderung" if p.ep_in else "Leerer Schreibvorgang"
            if p.payload:
                eff = self.effective(p, dev)
                if not eff and eff is not p.payload:
                    return f"FTDI-Status {p.payload[:2].hex(' ').upper()}" + err
                return self._data_preview(eff) + err
            return ("Bestätigt" if not p.ep_in else "Keine Daten") + err
        return fn + err

    def _out_detail(self, name, payload):
        if name == "SET_LINE_CODING":
            lc = usb.decode_line_coding(payload)
            if lc:
                return f": {lc['text']}"
        return f" · {len(payload)} B"

    def effective(self, p, dev=None):
        if not p.payload or not p.from_device or p.transfer != 3:
            return p.payload
        if dev is None:
            dev = self.devices.get(f"{p.bus}.{p.device}")
        if dev is None or not dev.is_ftdi:
            return p.payload
        mps = dev.endpoints.get(p.endpoint, (3, 64))[1] or 64
        return usb.strip_ftdi(p.payload, mps)

    @staticmethod
    def _data_preview(data):
        if usb.is_mostly_text(data):
            return f"\"{usb.text_preview(data, 64)}\""
        h = data[:16].hex(" ").upper()
        return h + (" …" if len(data) > 16 else "")

    def rel(self, ts):
        return ts - self.t0 if self.t0 is not None else 0.0

    def brief(self, p):
        eff = self.effective(p)
        return {
            "i": p.index,
            "t": round(self.rel(p.ts), 6),
            "b": p.bus,
            "d": p.device,
            "e": p.endpoint,
            "x": p.transfer,
            "o": 1 if p.from_device else 0,
            "n": len(eff),
            "s": p.status,
            "g": p.stage,
            "f": p.function,
            "p": p.pair,
            "l": round(p.latency * 1000, 3) if p.latency is not None else None,
            "m": p.summary,
            "h": eff[:PREVIEW_BYTES].hex(),
            "w": p.note,
            "pr": p.decoded.proto if p.decoded is not None else None,
        }

    def take_outbox(self):
        out, self.outbox = self.outbox, []
        return out

    def detail(self, i):
        p = self.packets[i]
        dev = self.devices.get(f"{p.bus}.{p.device}")
        groups = []
        general = [
            ("Paket", f"#{p.index}"),
            ("Zeit", f"{self.rel(p.ts):.6f} s"),
            ("Zeitstempel", datetime.fromtimestamp(p.ts).strftime("%d.%m.%Y %H:%M:%S.%f") if p.ts > 1e8 else f"{p.ts:.6f}"),
            ("Richtung", "Gerät → Host" if p.from_device else "Host → Gerät"),
            ("Art", "Abschluss (Completion)" if p.from_device else "Anfrage (Submit)"),
            ("Gerät", f"Bus {p.bus}, Adresse {p.device}" + (f" · {dev.label()}" if dev else "")),
            ("Endpunkt", f"0x{p.endpoint:02X} ({p.ep_num} {'IN' if p.ep_in else 'OUT'})"),
            ("Transfer", usb.TRANSFER_NAMES.get(p.transfer, f"0x{p.transfer:02X}")),
        ]
        if p.stage is not None:
            general.append(("Stage", usb.STAGE_NAMES.get(p.stage, str(p.stage))))
        general += [
            ("URB-Funktion", f"0x{p.function:04X} {usb.URB_FUNCTIONS.get(p.function, '')}".strip()),
            ("Status", f"0x{p.status:08X} {usb.status_name(p.status)}"),
            ("IRP-ID", f"0x{p.irp:016X}"),
            ("Nutzdaten", f"{len(p.payload)} Bytes"),
        ]
        if p.note:
            general.append(("Emulator", p.note))
        if p.pair is not None:
            general.append(("Gegenstück", f"#{p.pair}"))
        if p.latency is not None:
            general.append(("Antwortzeit", f"{p.latency * 1000:.3f} ms"))
        groups.append({"title": "Allgemein", "fields": general})

        if p.setup is not None:
            s = p.setup
            name = usb.request_name(s, dev)
            fields = [
                ("bmRequestType", f"0x{s['bmRequestType']:02X} · {'IN' if s['direction'] == 'in' else 'OUT'} · {s['type']} · {s['recipient']}"),
                ("bRequest", f"0x{s['bRequest']:02X} {name}"),
                ("wValue", f"0x{s['wValue']:04X}"),
                ("wIndex", f"0x{s['wIndex']:04X}"),
                ("wLength", s["wLength"]),
            ]
            if s["type"] == "Standard" and s["bRequest"] == 0x06:
                dt = s["wValue"] >> 8
                fields.insert(2, ("Deskriptor", f"{usb.DESCRIPTOR_TYPES.get(dt, hex(dt))}, Index {s['wValue'] & 0xFF}"))
            if name == "SET_CONTROL_LINE_STATE":
                fields.append(("Leitungen", f"DTR {'an' if s['wValue'] & 1 else 'aus'}, RTS {'an' if s['wValue'] & 2 else 'aus'}"))
            groups.append({"title": "Setup-Paket" + (" (aus Anfrage)" if p.from_device else ""), "fields": fields})
            if p.payload:
                if s["type"] == "Standard" and s["bRequest"] == 0x06 and p.from_device:
                    f, _ = usb.decode_descriptor(s, p.payload, dev)
                    if f:
                        groups.append({"title": "Deskriptor", "fields": f})
                if name in ("SET_LINE_CODING", "GET_LINE_CODING"):
                    lc = usb.decode_line_coding(p.payload)
                    if lc:
                        groups.append({"title": "Line Coding (serielle Schnittstelle)",
                                       "fields": [(k, v) for k, v in lc.items() if k != "text"]})

        if p.decoded is not None:
            res = p.decoded
            groups.insert(1, {"title": res.title or res.proto, "fields": [("Protokoll", res.proto), ("Bedeutung", res.summary)] + list(res.fields)})
        data = self.effective(p, dev)
        if data is not p.payload:
            groups.insert(1, {"title": "FTDI", "fields": [
                ("Statusbytes", " · ".join(p.payload[i:i + 2].hex(" ").upper() for i in range(0, len(p.payload), dev.endpoints.get(p.endpoint, (3, 64))[1] or 64))),
                ("Nutzdaten ohne Status", f"{len(data)} Bytes"),
            ]})
        return {
            "index": p.index,
            "groups": [{"title": g["title"], "fields": [[str(k), str(v)] for k, v in g["fields"]]} for g in groups],
            "payload": data[:1 << 20].hex(),
            "payloadLength": len(data),
            "raw": p.data[:1 << 20].hex(),
            "summary": p.summary,
        }

    def _match(self, p, dev_key, ep):
        if dev_key and f"{p.bus}.{p.device}" != dev_key:
            return False
        if ep is not None:
            epv = p.endpoint if p.transfer != 2 else 0
            if epv != ep:
                return False
        return True

    def conversation(self, dev_key=None, ep=None, include_control=False, limit=20000):
        out = []
        for p in reversed(self.packets):
            if not p.payload:
                continue
            if p.transfer == 2 and not include_control:
                continue
            if not self._match(p, dev_key, ep):
                continue
            data = self.effective(p)
            if not data:
                continue
            out.append({
                "i": p.index, "t": round(self.rel(p.ts), 6), "o": 1 if p.from_device else 0,
                "b": p.bus, "d": p.device, "e": p.endpoint if p.transfer != 2 else 0, "x": p.transfer,
                "h": data[:65536].hex(),
            })
            if len(out) >= limit:
                break
        out.reverse()
        return out

    def endpoint_stats(self):
        res = []
        for st in self.endpoints.values():
            d = dict(st)
            d["first"] = round(self.rel(d["first"]), 6)
            d["last"] = round(self.rel(d["last"]), 6)
            res.append(d)
        res.sort(key=lambda r: (r["bus"], r["device"], r["endpoint"] & 0x0F, r["endpoint"] & 0x80))
        return res

    def device_list(self):
        return [d.to_dict() for d in sorted(self.devices.values(), key=lambda d: (d.bus, d.address))]

    def state(self):
        return {
            "generation": self.generation,
            "packets": len(self.packets),
            "bytesOut": self.bytes_out,
            "bytesIn": self.bytes_in,
            "skipped": self.skipped,
            "full": self.full,
            "protocols": self.protocols,
            "file": self.writer.path if self.writer else self.source,
            "source": self.source,
        }

    def export_csv(self, dev_key=None, ep=None):
        buf = io.StringIO()
        w = csv.writer(buf, delimiter=";")
        w.writerow(["Nr", "Zeit_s", "Bus", "Geraet", "Endpunkt", "Transfer", "Richtung", "Art", "Status", "Laenge", "Beschreibung", "Daten_Hex", "Daten_ASCII"])
        for p in self.packets:
            if not self._match(p, dev_key, ep):
                continue
            w.writerow([
                p.index, f"{self.rel(p.ts):.6f}", p.bus, p.device, f"0x{p.endpoint:02X}",
                usb.TRANSFER_NAMES.get(p.transfer, p.transfer),
                "Geraet->Host" if p.from_device else "Host->Geraet",
                "Completion" if p.from_device else "Submit",
                usb.status_name(p.status), len(p.payload), p.summary,
                p.payload.hex(" ").upper(), usb.ascii_preview(p.payload, 1 << 30),
            ])
        return buf.getvalue().encode("utf-8-sig")

    def export_json(self, dev_key=None, ep=None):
        items = []
        for p in self.packets:
            if not self._match(p, dev_key, ep):
                continue
            items.append({
                "nr": p.index, "zeit": round(self.rel(p.ts), 6), "zeitstempel": p.ts,
                "bus": p.bus, "geraet": p.device, "endpunkt": p.endpoint,
                "transfer": usb.TRANSFER_NAMES.get(p.transfer, p.transfer),
                "richtung": "in" if p.from_device else "out",
                "status": usb.status_name(p.status), "irp": f"0x{p.irp:016X}",
                "setup": p.setup, "beschreibung": p.summary, "daten": p.payload.hex(),
            })
        return json.dumps({"geraete": self.device_list(), "pakete": items}, ensure_ascii=False, indent=1).encode("utf-8")

    def export_stream(self, direction, dev_key=None, ep=None):
        want_dev = direction == "in"
        chunks = []
        for p in self.packets:
            if not p.payload or p.transfer == 2:
                continue
            if p.from_device != want_dev:
                continue
            if not self._match(p, dev_key, ep):
                continue
            chunks.append(self.effective(p))
        return b"".join(chunks)

    def export_text(self, dev_key=None, ep=None, encoding=None, include_control=False):
        lines = []
        cur = None
        buf = b""
        t0 = 0.0

        def flush():
            if cur is None or not buf:
                return
            arrow = "<-" if cur[0] else "->"
            text = usb.decode_text(buf, encoding)
            text = text.replace("\r\n", "\n").replace("\r", "\n")
            parts = text.split("\n")
            if parts and parts[-1] == "":
                parts.pop()
            for k, part in enumerate(parts):
                clean = "".join(c if c.isprintable() or c == "\t" else f"<{ord(c):02X}>" for c in part)
                lines.append(f"[{t0:12.6f}] {arrow} {clean}" if k == 0 else f"{'':16}{arrow} {clean}")

        for p in self.packets:
            if not p.payload or (p.transfer == 2 and not include_control):
                continue
            if not self._match(p, dev_key, ep):
                continue
            data = self.effective(p)
            if not data:
                continue
            key = (p.from_device, p.bus, p.device)
            if key != cur:
                flush()
                cur, buf, t0 = key, b"", self.rel(p.ts)
            buf += data
        flush()
        return ("\r\n".join(lines) + "\r\n").encode("utf-8-sig")

    def flush(self):
        if self.writer:
            self.writer.flush()
