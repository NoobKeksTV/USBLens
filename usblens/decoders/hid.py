from .base import Result

GENERIC_DESKTOP = {
    0x01: "Pointer", 0x02: "Mouse", 0x04: "Joystick", 0x05: "Gamepad", 0x06: "Keyboard", 0x07: "Keypad",
    0x08: "Multi-axis", 0x30: "X", 0x31: "Y", 0x32: "Z", 0x33: "Rx", 0x34: "Ry", 0x35: "Rz", 0x36: "Slider",
    0x37: "Dial", 0x38: "Wheel", 0x39: "Hat", 0x3D: "Start", 0x3E: "Select", 0x80: "System Control",
    0x81: "Power Down", 0x82: "Sleep", 0x83: "Wake Up", 0x90: "D-Pad Up", 0x91: "D-Pad Down",
    0x92: "D-Pad Right", 0x93: "D-Pad Left",
}
CONSUMER = {
    0x01: "Consumer Control", 0x30: "Power", 0x40: "Menu", 0x6F: "Helligkeit +", 0x70: "Helligkeit −",
    0xB0: "Play", 0xB1: "Pause", 0xB3: "Vorspulen", 0xB4: "Zurückspulen", 0xB5: "Nächster Titel",
    0xB6: "Vorheriger Titel", 0xB7: "Stop", 0xCD: "Play/Pause", 0xE2: "Stumm", 0xE9: "Lauter", 0xEA: "Leiser",
    0x183: "Media-Player", 0x18A: "E-Mail", 0x192: "Rechner", 0x194: "Explorer", 0x221: "Suche",
    0x223: "Startseite", 0x224: "Zurück", 0x225: "Vor", 0x226: "Stop", 0x227: "Aktualisieren",
    0x22A: "Favoriten", 0x238: "Horizontal scrollen",
}
DIGITIZER = {
    0x01: "Digitizer", 0x02: "Pen", 0x04: "Touch Screen", 0x05: "Touch Pad", 0x22: "Finger", 0x30: "Druck",
    0x32: "In Range", 0x33: "Touch", 0x42: "Tip Switch", 0x44: "Barrel Switch", 0x45: "Eraser",
    0x47: "Confidence", 0x48: "Breite", 0x49: "Höhe", 0x51: "Contact ID", 0x54: "Contact Count",
    0x55: "Contact Count Max",
}
LED = {0x01: "NumLock", 0x02: "CapsLock", 0x03: "ScrollLock", 0x04: "Compose", 0x05: "Kana"}

KEYS = {0x28: "Enter", 0x29: "Esc", 0x2A: "Backspace", 0x2B: "Tab", 0x2C: "Leertaste", 0x2D: "-", 0x2E: "=",
        0x2F: "[", 0x30: "]", 0x31: "\\", 0x32: "#", 0x33: ";", 0x34: "'", 0x35: "`", 0x36: ",", 0x37: ".",
        0x38: "/", 0x39: "CapsLock", 0x46: "Druck", 0x47: "Rollen", 0x48: "Pause", 0x49: "Einfg", 0x4A: "Pos1",
        0x4B: "Bild↑", 0x4C: "Entf", 0x4D: "Ende", 0x4E: "Bild↓", 0x4F: "→", 0x50: "←", 0x51: "↓", 0x52: "↑",
        0x53: "NumLock", 0x54: "Num /", 0x55: "Num *", 0x56: "Num -", 0x57: "Num +", 0x58: "Num Enter",
        0x63: "Num ,", 0x64: "<", 0x65: "Menü", 0xE0: "Strg", 0xE1: "Shift", 0xE2: "Alt", 0xE3: "Win",
        0xE4: "Strg rechts", 0xE5: "Shift rechts", 0xE6: "AltGr", 0xE7: "Win rechts"}
for _i in range(26):
    KEYS[0x04 + _i] = chr(ord("A") + _i)
for _i in range(9):
    KEYS[0x1E + _i] = str(_i + 1)
KEYS[0x27] = "0"
for _i in range(12):
    KEYS[0x3A + _i] = f"F{_i + 1}"
for _i in range(9):
    KEYS[0x59 + _i] = f"Num {_i + 1}"
KEYS[0x62] = "Num 0"
for _i in range(12):
    KEYS[0x68 + _i] = f"F{_i + 13}"

PAGES = {0x01: "Generic Desktop", 0x02: "Simulation", 0x06: "Generic Device", 0x07: "Tastatur", 0x08: "LED",
         0x09: "Button", 0x0C: "Consumer", 0x0D: "Digitizer", 0x0F: "Force Feedback", 0x14: "Alphanumeric Display",
         0x20: "Sensor", 0x40: "Medical", 0x84: "Power Device", 0x85: "Battery System", 0x8C: "Barcode Scanner",
         0x8D: "Waage", 0x8E: "Magnetkarte", 0x91: "Kamera"}


def usage_name(page, usage):
    if page == 0x01:
        return GENERIC_DESKTOP.get(usage, f"GD 0x{usage:02X}")
    if page == 0x07:
        return KEYS.get(usage, f"Taste 0x{usage:02X}")
    if page == 0x08:
        return LED.get(usage, f"LED {usage}")
    if page == 0x09:
        return f"Taste {usage}" if usage else "keine"
    if page == 0x0C:
        return CONSUMER.get(usage, f"Consumer 0x{usage:03X}")
    if page == 0x0D:
        return DIGITIZER.get(usage, f"Digitizer 0x{usage:02X}")
    if page >= 0xFF00:
        return f"Vendor {page:04X}:{usage:02X}"
    return f"{PAGES.get(page, f'Page 0x{page:02X}')} 0x{usage:02X}"


class Field:
    __slots__ = ("kind", "rid", "offset", "size", "count", "flags", "usages", "umin", "umax", "lmin", "lmax", "page")

    def __init__(self, **kw):
        for k, v in kw.items():
            setattr(self, k, v)

    @property
    def const(self):
        return bool(self.flags & 1)

    @property
    def variable(self):
        return bool(self.flags & 2)

    @property
    def relative(self):
        return bool(self.flags & 4)


class ReportDescriptor:
    def __init__(self, data):
        self.fields = []
        self.collections = []
        self.has_ids = False
        self.sizes = {}
        self._parse(data)

    def _parse(self, data):
        g = {"page": 0, "lmin": 0, "lmax": 0, "size": 0, "count": 0, "rid": 0}
        stack = []
        local = {"usages": [], "umin": None, "umax": None}
        offsets = {}
        i = 0
        while i < len(data):
            b = data[i]
            if b == 0xFE:
                if i + 2 >= len(data):
                    break
                i += 3 + data[i + 1]
                continue
            size = (0, 1, 2, 4)[b & 3]
            typ = (b >> 2) & 3
            tag = b >> 4
            raw = data[i + 1:i + 1 + size]
            i += 1 + size
            uval = int.from_bytes(raw, "little") if raw else 0
            sval = int.from_bytes(raw, "little", signed=True) if raw else 0
            if typ == 1:
                if tag == 0:
                    g["page"] = uval
                elif tag == 1:
                    g["lmin"] = sval
                elif tag == 2:
                    g["lmax"] = sval if g["lmin"] < 0 else uval
                elif tag == 7:
                    g["size"] = uval
                elif tag == 8:
                    g["rid"] = uval
                    self.has_ids = True
                elif tag == 9:
                    g["count"] = uval
                elif tag == 10:
                    stack.append(dict(g))
                elif tag == 11 and stack:
                    g = stack.pop()
            elif typ == 2:
                full = uval if size == 4 else (g["page"] << 16) | uval
                if tag == 0:
                    local["usages"].append(full)
                elif tag == 1:
                    local["umin"] = full
                elif tag == 2:
                    local["umax"] = full
            elif typ == 0:
                if tag in (8, 9, 11):
                    kind = {8: "input", 9: "output", 11: "feature"}[tag]
                    key = (kind, g["rid"])
                    off = offsets.get(key, 0)
                    f = Field(kind=kind, rid=g["rid"], offset=off, size=g["size"], count=g["count"], flags=uval,
                              usages=list(local["usages"]), umin=local["umin"], umax=local["umax"],
                              lmin=g["lmin"], lmax=g["lmax"], page=g["page"])
                    self.fields.append(f)
                    offsets[key] = off + g["size"] * g["count"]
                elif tag == 10:
                    if local["usages"]:
                        u = local["usages"][0]
                        self.collections.append(usage_name(u >> 16, u & 0xFFFF))
                local = {"usages": [], "umin": None, "umax": None}
        for (kind, rid), bits in offsets.items():
            self.sizes[(kind, rid)] = (bits + 7) // 8

    def describe(self):
        out = []
        for (kind, rid), n in sorted(self.sizes.items()):
            out.append(f"{ {'input': 'Input', 'output': 'Output', 'feature': 'Feature'}[kind] }-Report{f' {rid}' if self.has_ids else ''}: {n} Bytes")
        return out

    def decode(self, kind, data):
        rid = 0
        body = data
        if self.has_ids and data:
            rid = data[0]
            body = data[1:]
        fields = [f for f in self.fields if f.kind == kind and f.rid == rid]
        if not fields:
            return None
        bits = int.from_bytes(body, "little")
        nbits = len(body) * 8
        values = []
        pressed = []
        for f in fields:
            if f.const:
                continue
            for k in range(f.count):
                pos = f.offset + k * f.size
                if pos + f.size > nbits:
                    break
                v = (bits >> pos) & ((1 << f.size) - 1)
                if f.lmin < 0 and v & (1 << (f.size - 1)):
                    v -= 1 << f.size
                if f.variable:
                    if f.usages:
                        u = f.usages[min(k, len(f.usages) - 1)]
                    elif f.umin is not None:
                        u = f.umin + k
                    else:
                        u = (f.page << 16)
                    page, usage = u >> 16, u & 0xFFFF
                    name = usage_name(page, usage)
                    if f.size == 1 and page in (0x07, 0x09, 0x08, 0x0C):
                        if v:
                            pressed.append(name)
                        continue
                    if page >= 0xFF00:
                        values.append((name, v, True))
                    else:
                        values.append((name, v, False))
                else:
                    if v == 0 or (f.lmin <= 0 and v < f.lmin):
                        continue
                    base = f.umin if f.umin is not None else (f.usages[0] if f.usages else f.page << 16)
                    u = base + (v - f.lmin)
                    if f.usages and f.umin is None and v - f.lmin < len(f.usages):
                        u = f.usages[v - f.lmin]
                    pressed.append(usage_name(u >> 16, u & 0xFFFF))
        return rid, values, pressed


def get_rd(dev, iface):
    cache = dev.state.setdefault("hid_rd", {})
    raw = None
    for (t, i, w), v in dev.raw.items():
        if t == 0x22 and w == iface:
            raw = v
    if raw is None:
        return None
    hit = cache.get(iface)
    if hit and hit[0] == len(raw):
        return hit[1]
    try:
        rd = ReportDescriptor(raw)
    except Exception:
        return None
    cache[iface] = (len(raw), rd)
    return rd


def boot_keyboard(data):
    if len(data) != 8 or data[1] != 0:
        return None
    mods = [n for b, n in ((0, "Strg"), (1, "Shift"), (2, "Alt"), (3, "Win"), (4, "Strg r."), (5, "Shift r."), (6, "AltGr"), (7, "Win r.")) if data[0] & (1 << b)]
    keys = [KEYS.get(k, f"0x{k:02X}") for k in data[2:] if k]
    return mods, keys


def decode_report(dev, iface, kind, data, sub=0, proto=0):
    if not data:
        return None
    rd = get_rd(dev, iface)
    fields = []
    if rd is not None:
        res = rd.decode(kind, data)
        if res is not None:
            rid, values, pressed = res
            parts = []
            vendor_vals = [v for n, v, vendor in values if vendor]
            normal = [(n, v) for n, v, vendor in values if not vendor]
            if pressed:
                parts.append(" + ".join(pressed))
            for n, v in normal[:8]:
                if v:
                    parts.append(f"{n}={v}")
            for n, v in normal:
                fields.append((n, v))
            if pressed:
                fields.append(("Aktiv", ", ".join(pressed)))
            if vendor_vals and not parts:
                body = data[1:] if rd.has_ids else data
                trimmed = body.rstrip(b"\0")
                parts.append(f"Vendor-Daten {len(trimmed)} B: {trimmed[:12].hex(' ').upper()}{' …' if len(trimmed) > 12 else ''}")
            label = {"input": "Input", "output": "Output", "feature": "Feature"}[kind]
            head = f"HID {label}" + (f" #{rid}" if rd.has_ids else "")
            summary = head + (": " + "  ".join(parts) if parts else ": keine Eingabe")
            if rd.has_ids:
                fields.insert(0, ("Report-ID", rid))
            return Result("HID", summary, fields, "HID-Report")
    if proto == 1 and kind == "input":
        r = boot_keyboard(data)
        if r:
            mods, keys = r
            txt = " + ".join(mods + keys) or "keine Taste"
            return Result("HID", f"Tastatur: {txt}", [("Modifier", ", ".join(mods) or "–"), ("Tasten", ", ".join(keys) or "–")], "HID-Tastatur")
    if proto == 2 and kind == "input" and 3 <= len(data) <= 8:
        btn = [f"Taste {k + 1}" for k in range(5) if data[0] & (1 << k)]
        x = int.from_bytes(data[1:2], "little", signed=True)
        y = int.from_bytes(data[2:3], "little", signed=True)
        w = int.from_bytes(data[3:4], "little", signed=True) if len(data) > 3 else 0
        parts = btn + [f"X={x}" if x else "", f"Y={y}" if y else "", f"Rad={w}" if w else ""]
        return Result("HID", "Maus: " + ("  ".join(p for p in parts if p) or "Ruhe"), [("Tasten", ", ".join(btn) or "–"), ("X", x), ("Y", y), ("Rad", w)], "HID-Maus")
    return Result("HID", f"HID {kind.capitalize()}-Report · {len(data)} B: {data[:12].hex(' ').upper()}{' …' if len(data) > 12 else ''}", [], None)


def decode_control(dev, p, setup, iface):
    req = setup["bRequest"]
    cls = dev.iface_info.get(iface, (3, 0, 0))
    if setup["type"] == "Standard" and req == 6 and setup["wValue"] >> 8 == 0x22 and p.from_device and p.payload:
        rd = get_rd(dev, iface)
        if rd:
            return Result("HID", f"HID-Report-Deskriptor: {', '.join(dict.fromkeys(rd.collections)) or 'ohne Collection'}",
                          [("Collections", ", ".join(dict.fromkeys(rd.collections)) or "–")] + [("Report", d) for d in rd.describe()], "HID-Report-Deskriptor")
        return None
    if setup["type"] != "Class":
        return None
    rtype = {1: "input", 2: "output", 3: "feature"}.get(setup["wValue"] >> 8, "feature")
    rid = setup["wValue"] & 0xFF
    if req == 0x09:
        data = p.payload
        if not data:
            return None
        r = decode_report(dev, iface, rtype, data, cls[1], cls[2])
        if r:
            r.summary = "SET_REPORT → " + r.summary
        return r
    if req == 0x01 and p.from_device and p.payload:
        r = decode_report(dev, iface, rtype, p.payload, cls[1], cls[2])
        if r:
            r.summary = "GET_REPORT ← " + r.summary
        return r
    if req == 0x0A:
        dur = setup["wValue"] >> 8
        return Result("HID", f"SET_IDLE {'unbegrenzt' if dur == 0 else f'{dur * 4} ms'}" + (f" (Report {rid})" if rid else ""), [], None)
    if req == 0x0B:
        return Result("HID", f"SET_PROTOCOL {'Boot' if setup['wValue'] == 0 else 'Report'}", [], None)
    return None


def decode(dev, p, iface, info):
    kind = "input" if p.ep_in else "output"
    data = p.payload
    if not data or (p.ep_in and not p.from_device) or (not p.ep_in and p.from_device):
        return None
    return decode_report(dev, iface, kind, data, info[1], info[2])
