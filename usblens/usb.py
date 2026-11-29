import struct

TRANSFER_NAMES = {0: "Isochron", 1: "Interrupt", 2: "Control", 3: "Bulk"}
TRANSFER_SHORT = {0: "ISO", 1: "INT", 2: "CTRL", 3: "BULK"}
STAGE_NAMES = {0: "Setup", 1: "Data", 2: "Status", 3: "Complete"}

URB_FUNCTIONS = {
    0x0000: "SELECT_CONFIGURATION", 0x0001: "SELECT_INTERFACE", 0x0002: "ABORT_PIPE",
    0x0003: "TAKE_FRAME_LENGTH_CONTROL", 0x0004: "RELEASE_FRAME_LENGTH_CONTROL",
    0x0005: "GET_FRAME_LENGTH", 0x0006: "SET_FRAME_LENGTH", 0x0007: "GET_CURRENT_FRAME_NUMBER",
    0x0008: "CONTROL_TRANSFER", 0x0009: "BULK_OR_INTERRUPT_TRANSFER", 0x000A: "ISOCH_TRANSFER",
    0x000B: "GET_DESCRIPTOR_FROM_DEVICE", 0x000C: "SET_DESCRIPTOR_TO_DEVICE",
    0x000D: "SET_FEATURE_TO_DEVICE", 0x000E: "SET_FEATURE_TO_INTERFACE", 0x000F: "SET_FEATURE_TO_ENDPOINT",
    0x0010: "CLEAR_FEATURE_TO_DEVICE", 0x0011: "CLEAR_FEATURE_TO_INTERFACE", 0x0012: "CLEAR_FEATURE_TO_ENDPOINT",
    0x0013: "GET_STATUS_FROM_DEVICE", 0x0014: "GET_STATUS_FROM_INTERFACE", 0x0015: "GET_STATUS_FROM_ENDPOINT",
    0x0017: "VENDOR_DEVICE", 0x0018: "VENDOR_INTERFACE", 0x0019: "VENDOR_ENDPOINT",
    0x001A: "CLASS_DEVICE", 0x001B: "CLASS_INTERFACE", 0x001C: "CLASS_ENDPOINT",
    0x001E: "SYNC_RESET_PIPE_AND_CLEAR_STALL", 0x001F: "CLASS_OTHER", 0x0020: "VENDOR_OTHER",
    0x0021: "GET_STATUS_FROM_OTHER", 0x0022: "CLEAR_FEATURE_TO_OTHER", 0x0023: "SET_FEATURE_TO_OTHER",
    0x0024: "GET_DESCRIPTOR_FROM_ENDPOINT", 0x0025: "SET_DESCRIPTOR_TO_ENDPOINT",
    0x0026: "GET_CONFIGURATION", 0x0027: "GET_INTERFACE", 0x0028: "GET_DESCRIPTOR_FROM_INTERFACE",
    0x0029: "SET_DESCRIPTOR_TO_INTERFACE", 0x002A: "GET_MS_FEATURE_DESCRIPTOR",
    0x0030: "SYNC_RESET_PIPE", 0x0031: "SYNC_CLEAR_STALL", 0x0032: "CONTROL_TRANSFER_EX",
}

USBD_STATUS = {
    0x00000000: "OK",
    0xC0000001: "CRC",
    0xC0000002: "BTSTUFF",
    0xC0000003: "DATA_TOGGLE_MISMATCH",
    0xC0000004: "STALL_PID",
    0xC0000005: "DEV_NOT_RESPONDING",
    0xC0000006: "PID_CHECK_FAILURE",
    0xC0000007: "UNEXPECTED_PID",
    0xC0000008: "DATA_OVERRUN",
    0xC0000009: "DATA_UNDERRUN",
    0xC000000C: "BUFFER_OVERRUN",
    0xC000000D: "BUFFER_UNDERRUN",
    0xC0000011: "ENDPOINT_HALTED",
    0xC0000012: "ISO_NOT_ACCESSED",
    0xC0000030: "INVALID_URB_FUNCTION",
    0xC0000100: "INVALID_PARAMETER",
    0xC0000200: "ERROR_BUSY",
    0xC0000400: "REQUEST_FAILED",
    0xC0000500: "INVALID_PIPE_HANDLE",
    0xC0000600: "NO_BANDWIDTH",
    0xC0000800: "INTERNAL_HC_ERROR",
    0xC0000A00: "ERROR_SHORT_TRANSFER",
    0xC0000E00: "TIMEOUT",
    0xC0010000: "CANCELED",
    0xC0007000: "DEVICE_GONE",
}

STD_REQUESTS = {
    0x00: "GET_STATUS", 0x01: "CLEAR_FEATURE", 0x03: "SET_FEATURE", 0x05: "SET_ADDRESS",
    0x06: "GET_DESCRIPTOR", 0x07: "SET_DESCRIPTOR", 0x08: "GET_CONFIGURATION",
    0x09: "SET_CONFIGURATION", 0x0A: "GET_INTERFACE", 0x0B: "SET_INTERFACE", 0x0C: "SYNCH_FRAME",
}

CDC_REQUESTS = {
    0x00: "SEND_ENCAPSULATED_COMMAND", 0x01: "GET_ENCAPSULATED_RESPONSE",
    0x20: "SET_LINE_CODING", 0x21: "GET_LINE_CODING", 0x22: "SET_CONTROL_LINE_STATE", 0x23: "SEND_BREAK",
}

HID_REQUESTS = {
    0x01: "GET_REPORT", 0x02: "GET_IDLE", 0x03: "GET_PROTOCOL",
    0x09: "SET_REPORT", 0x0A: "SET_IDLE", 0x0B: "SET_PROTOCOL",
}

MSC_REQUESTS = {0xFE: "GET_MAX_LUN", 0xFF: "BULK_ONLY_RESET"}

FTDI_REQUESTS = {
    0x00: "FTDI_RESET", 0x01: "FTDI_MODEM_CTRL", 0x02: "FTDI_SET_FLOW_CTRL", 0x03: "FTDI_SET_BAUDRATE",
    0x04: "FTDI_SET_DATA", 0x05: "FTDI_GET_MODEM_STATUS", 0x06: "FTDI_SET_EVENT_CHAR",
    0x07: "FTDI_SET_ERROR_CHAR", 0x09: "FTDI_SET_LATENCY_TIMER", 0x0A: "FTDI_GET_LATENCY_TIMER",
    0x0B: "FTDI_SET_BITMODE", 0x0C: "FTDI_READ_PINS", 0x90: "FTDI_READ_EEPROM",
}

CP210X_REQUESTS = {
    0x00: "CP210X_IFC_ENABLE", 0x01: "CP210X_SET_BAUDDIV", 0x03: "CP210X_SET_LINE_CTL",
    0x05: "CP210X_SET_BREAK", 0x07: "CP210X_SET_MHS", 0x08: "CP210X_GET_MDMSTS",
    0x0F: "CP210X_GET_PROPS", 0x10: "CP210X_GET_COMM_STATUS", 0x12: "CP210X_PURGE",
    0x13: "CP210X_SET_FLOW", 0x19: "CP210X_SET_CHARS", 0x1E: "CP210X_SET_BAUDRATE",
    0x1D: "CP210X_GET_BAUDRATE",
}

CH340_REQUESTS = {0x5F: "CH34X_GET_VERSION", 0x95: "CH34X_READ_REG", 0x9A: "CH34X_WRITE_REG", 0xA1: "CH34X_SERIAL_INIT", 0xA4: "CH34X_MODEM_CTRL"}

PL2303_REQUESTS = {0x01: "PL2303_VENDOR_WRITE"}

VENDOR_TABLES = {0x0403: FTDI_REQUESTS, 0x10C4: CP210X_REQUESTS, 0x1A86: CH340_REQUESTS, 0x067B: PL2303_REQUESTS}

DESCRIPTOR_TYPES = {
    1: "Device", 2: "Configuration", 3: "String", 4: "Interface", 5: "Endpoint",
    6: "Device Qualifier", 7: "Other Speed", 8: "Interface Power", 0x0B: "Interface Association",
    0x0F: "BOS", 0x21: "HID", 0x22: "HID Report", 0x24: "CS Interface", 0x25: "CS Endpoint",
}

CLASS_NAMES = {
    0x00: "Per Interface", 0x01: "Audio", 0x02: "CDC Control", 0x03: "HID", 0x05: "Physical",
    0x06: "Image", 0x07: "Printer", 0x08: "Mass Storage", 0x09: "Hub", 0x0A: "CDC Data",
    0x0B: "Smart Card", 0x0D: "Content Security", 0x0E: "Video", 0x0F: "Personal Healthcare",
    0x10: "Audio/Video", 0x11: "Billboard", 0x12: "USB-C Bridge", 0xDC: "Diagnostic",
    0xE0: "Wireless", 0xEF: "Miscellaneous", 0xFE: "Application Specific", 0xFF: "Vendor Specific",
}

KNOWN_VENDORS = {
    0x0403: "FTDI", 0x10C4: "Silicon Labs", 0x1A86: "QinHeng (CH34x)", 0x067B: "Prolific",
    0x2341: "Arduino", 0x2E8A: "Raspberry Pi", 0x0483: "STMicroelectronics", 0x303A: "Espressif",
    0x046D: "Logitech", 0x045E: "Microsoft", 0x05AC: "Apple", 0x8087: "Intel", 0x0BDA: "Realtek",
    0x04D8: "Microchip", 0x1209: "pid.codes", 0x16C0: "Van Ooijen (V-USB)", 0x08BB: "Texas Instruments",
    0x0D8C: "C-Media", 0x1915: "Nordic Semiconductor", 0x239A: "Adafruit", 0x1366: "SEGGER",
    0x04B4: "Cypress", 0x0451: "Texas Instruments", 0x1D6B: "Linux Foundation", 0x0781: "SanDisk",
    0x058F: "Alcor Micro", 0x2109: "VIA Labs", 0x1B1C: "Corsair", 0x1532: "Razer", 0x0B05: "ASUS",
}

STOP_BITS = {0: "1", 1: "1,5", 2: "2"}
PARITY = {0: "keine", 1: "ungerade", 2: "gerade", 3: "Mark", 4: "Space"}

USBPCAP_HDR = struct.Struct("<HQIHBHHBBI")


class Packet:
    __slots__ = (
        "index", "ts", "irp", "status", "function", "info", "bus", "device", "endpoint",
        "transfer", "stage", "data", "setup", "payload", "header_len", "pair", "latency",
        "request", "summary", "decoded", "note",
    )

    def __init__(self):
        self.pair = None
        self.latency = None
        self.request = None
        self.summary = ""
        self.decoded = None
        self.setup = None
        self.stage = None
        self.note = None

    @property
    def from_device(self):
        return bool(self.info & 1)

    @property
    def ep_in(self):
        return bool(self.endpoint & 0x80)

    @property
    def ep_num(self):
        return self.endpoint & 0x0F

    def ep_label(self):
        return f"{self.ep_num}{'IN' if self.ep_in else 'OUT'}" if self.transfer != 2 else "0"


def parse_usbpcap(index, ts, raw):
    if len(raw) < USBPCAP_HDR.size:
        return None
    hlen, irp, status, func, info, bus, dev, ep, xfer, dlen = USBPCAP_HDR.unpack_from(raw, 0)
    if hlen < USBPCAP_HDR.size or hlen > len(raw):
        return None
    p = Packet()
    p.index = index
    p.ts = ts
    p.irp = irp
    p.status = status
    p.function = func
    p.info = info
    p.bus = bus
    p.device = dev
    p.endpoint = ep
    p.transfer = xfer
    p.header_len = hlen
    if xfer == 2 and hlen >= USBPCAP_HDR.size + 1:
        p.stage = raw[USBPCAP_HDR.size]
    p.data = bytes(raw[hlen:])
    payload = p.data
    if xfer == 2 and p.stage == 0 and not p.from_device and len(payload) >= 8:
        p.setup = parse_setup(payload[:8])
        payload = payload[8:]
    p.payload = payload
    return p


def parse_setup(b):
    bm, req, wval, widx, wlen = struct.unpack("<BBHHH", b[:8])
    return {
        "bmRequestType": bm,
        "direction": "in" if bm & 0x80 else "out",
        "type": ("Standard", "Class", "Vendor", "Reserved")[(bm >> 5) & 3],
        "recipient": {0: "Device", 1: "Interface", 2: "Endpoint", 3: "Other"}.get(bm & 0x1F, "Reserved"),
        "bRequest": req,
        "wValue": wval,
        "wIndex": widx,
        "wLength": wlen,
    }


def status_name(code):
    return USBD_STATUS.get(code, f"0x{code:08X}")


def vendor_name(vid):
    return KNOWN_VENDORS.get(vid)


def ascii_preview(data, limit=48):
    out = []
    for b in data[:limit]:
        if b == 0x0D:
            out.append("\\r")
        elif b == 0x0A:
            out.append("\\n")
        elif b == 0x09:
            out.append("\\t")
        elif 0x20 <= b < 0x7F:
            out.append(chr(b))
        else:
            out.append("·")
    s = "".join(out)
    if len(data) > limit:
        s += "…"
    return s


def decode_text(data, encoding=None):
    if encoding:
        return data.decode(encoding, errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", errors="replace")


def text_preview(data, limit=64, encoding=None):
    s = decode_text(data[:limit * 4], encoding)
    out = []
    for ch in s:
        if ch == "\r":
            out.append("\\r")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch.isprintable():
            out.append(ch)
        else:
            out.append("·")
        if len(out) >= limit:
            break
    res = "".join(out)
    if len(out) >= limit and (len(s) > len(out) or len(data) > limit * 4):
        res += "…"
    return res


UMLAUT_BYTES = frozenset(b"\xc4\xd6\xdc\xe4\xf6\xfc\xdf\xb0\xb5\xe9\xe8\xe0")


def is_mostly_text(data):
    if not data:
        return False
    try:
        s = data.decode("utf-8")
    except UnicodeDecodeError:
        ok = sum(1 for b in data if 0x20 <= b < 0x7F or b in (9, 10, 13) or b in UMLAUT_BYTES)
        return ok / len(data) >= 0.85
    if not s:
        return False
    printable = sum(1 for c in s if c.isprintable() or c in "\r\n\t")
    return printable / len(s) >= 0.85


def strip_ftdi(data, mps=64):
    out = bytearray()
    for i in range(0, len(data), mps):
        out += data[i + 2:i + mps]
    return bytes(out)


class DeviceInfo:
    def __init__(self, bus, address):
        self.bus = bus
        self.address = address
        self.vid = None
        self.pid = None
        self.bcd_usb = None
        self.bcd_device = None
        self.dev_class = None
        self.i_manufacturer = 0
        self.i_product = 0
        self.i_serial = 0
        self.strings = {}
        self.interfaces = {}
        self.endpoints = {}
        self.name_hint = None
        self.raw = {}
        self.virtual = False
        self.ftdi_hits = 0
        self.iface_info = {}
        self.ep_iface = {}
        self.state = {}

    @property
    def is_ftdi(self):
        return self.vid == 0x0403 or (self.vid is None and self.ftdi_hits >= 3)

    @property
    def key(self):
        return f"{self.bus}.{self.address}"

    def string(self, idx):
        return self.strings.get(idx) if idx else None

    def label(self):
        prod = self.string(self.i_product)
        if prod:
            return prod
        if self.name_hint:
            return self.name_hint
        if self.vid is not None:
            v = vendor_name(self.vid)
            return f"{v} {self.vid:04X}:{self.pid:04X}" if v else f"USB {self.vid:04X}:{self.pid:04X}"
        return f"Gerät {self.address}"

    def to_dict(self):
        return {
            "key": self.key,
            "virtual": self.virtual,
            "ftdi": self.is_ftdi,
            "bus": self.bus,
            "address": self.address,
            "label": self.label(),
            "vid": self.vid,
            "pid": self.pid,
            "vendor": vendor_name(self.vid) if self.vid is not None else None,
            "manufacturer": self.string(self.i_manufacturer),
            "product": self.string(self.i_product),
            "serial": self.string(self.i_serial),
            "usb": bcd(self.bcd_usb) if self.bcd_usb is not None else None,
            "class": CLASS_NAMES.get(self.dev_class) if self.dev_class is not None else None,
            "interfaces": [
                {"number": n, "class": CLASS_NAMES.get(c, f"0x{c:02X}"), "classCode": c}
                for n, c in sorted(self.interfaces.items())
            ],
            "endpoints": [
                {"address": a, "label": f"{a & 0x0F}{'IN' if a & 0x80 else 'OUT'}", "type": TRANSFER_NAMES.get(t, "?"), "maxPacket": m}
                for a, (t, m) in sorted(self.endpoints.items())
            ],
        }


def bcd(v):
    if v is None:
        return None
    s = f"{v >> 8:x}.{(v >> 4) & 0xF:x}{v & 0xF:x}".rstrip("0")
    return s + "0" if s.endswith(".") else s


def request_name(setup, dev):
    req = setup["bRequest"]
    t = setup["type"]
    if t == "Standard":
        return STD_REQUESTS.get(req, f"Standard 0x{req:02X}")
    if t == "Class":
        cls = None
        if setup["recipient"] == "Interface" and dev is not None:
            cls = dev.interfaces.get(setup["wIndex"] & 0xFF)
        if cls == 0x03:
            return HID_REQUESTS.get(req, f"HID 0x{req:02X}")
        if cls == 0x08:
            return MSC_REQUESTS.get(req, f"MSC 0x{req:02X}")
        if cls in (0x02, 0x0A) or req in (0x20, 0x21, 0x22, 0x23):
            return CDC_REQUESTS.get(req, f"CDC 0x{req:02X}")
        if req in HID_REQUESTS and setup["recipient"] == "Interface":
            return HID_REQUESTS[req] + "?"
        return f"Class 0x{req:02X}"
    if t == "Vendor":
        table = VENDOR_TABLES.get(dev.vid) if dev is not None and dev.vid is not None else None
        if table and req in table:
            return table[req]
        return f"Vendor 0x{req:02X}"
    return f"0x{req:02X}"


def describe_setup(setup, dev):
    name = request_name(setup, dev)
    extra = ""
    if setup["type"] == "Standard" and setup["bRequest"] == 0x06:
        dtype = setup["wValue"] >> 8
        didx = setup["wValue"] & 0xFF
        extra = f" {DESCRIPTOR_TYPES.get(dtype, f'0x{dtype:02X}')}"
        if dtype == 3:
            extra += f" #{didx}"
    elif setup["type"] == "Standard" and setup["bRequest"] == 0x09:
        extra = f" {setup['wValue']}"
    elif setup["type"] == "Standard" and setup["bRequest"] == 0x05:
        extra = f" {setup['wValue']}"
    elif name == "SET_CONTROL_LINE_STATE":
        v = setup["wValue"]
        extra = f" DTR={'1' if v & 1 else '0'} RTS={'1' if v & 2 else '0'}"
    return name + extra


def decode_line_coding(data):
    if len(data) < 7:
        return None
    rate, stop, parity, bits = struct.unpack("<IBBB", data[:7])
    return {
        "Baudrate": rate,
        "Datenbits": bits,
        "Parität": PARITY.get(parity, str(parity)),
        "Stoppbits": STOP_BITS.get(stop, str(stop)),
        "text": f"{rate} Baud, {bits}{'NOEMS'[parity] if parity < 5 else '?'}{STOP_BITS.get(stop, '?')}",
    }


def walk_descriptors(data):
    i = 0
    while i + 2 <= len(data):
        ln = data[i]
        if ln < 2:
            break
        yield data[i + 1], data[i:i + ln]
        i += ln


def decode_descriptor(setup, data, dev):
    dtype = setup["wValue"] >> 8
    didx = setup["wValue"] & 0xFF
    fields = []
    if dtype == 1 and len(data) >= 18:
        (bl, bt, bcdusb, cls, sub, proto, mps, vid, pid, bcddev, im, ip, isn, ncfg) = struct.unpack("<BBHBBBBHHHBBBB", data[:18])
        if dev is not None:
            dev.vid, dev.pid, dev.bcd_usb, dev.bcd_device, dev.dev_class = vid, pid, bcdusb, bcddev, cls
            dev.i_manufacturer, dev.i_product, dev.i_serial = im, ip, isn
        v = vendor_name(vid)
        fields = [
            ("Deskriptor", "Device"),
            ("USB-Version", bcd(bcdusb)),
            ("Klasse", f"0x{cls:02X} {CLASS_NAMES.get(cls, '')}".strip()),
            ("Subklasse / Protokoll", f"0x{sub:02X} / 0x{proto:02X}"),
            ("Max. Paketgröße EP0", mps),
            ("Vendor-ID", f"0x{vid:04X}" + (f" ({v})" if v else "")),
            ("Product-ID", f"0x{pid:04X}"),
            ("Geräteversion", bcd(bcddev)),
            ("String-Indizes", f"Hersteller {im}, Produkt {ip}, Seriennr. {isn}"),
            ("Konfigurationen", ncfg),
        ]
        return fields, f"VID {vid:04X} PID {pid:04X}" + (f" · {v}" if v else "")
    if dtype == 2 and len(data) >= 9:
        total, nif, cval, ic, attr, power = struct.unpack("<HBBBBB", data[2:9])
        fields = [
            ("Deskriptor", "Configuration"),
            ("Gesamtlänge", total),
            ("Interfaces", nif),
            ("Konfiguration", cval),
            ("Attribute", f"0x{attr:02X}" + (" self-powered" if attr & 0x40 else "") + (" remote-wakeup" if attr & 0x20 else "")),
            ("Max. Strom", f"{power * 2} mA"),
        ]
        cur_if = None
        parts = []
        for t, d in walk_descriptors(data):
            if t == 4 and len(d) >= 9:
                cur_if = d[2]
                cls = d[5]
                if dev is not None:
                    dev.interfaces[cur_if] = cls
                    if d[3] == 0 or cur_if not in dev.iface_info:
                        dev.iface_info[cur_if] = (cls, d[6], d[7])
                label = f"#{cur_if} Alt {d[3]}"
                fields.append((f"Interface {label}", f"{CLASS_NAMES.get(cls, f'0x{cls:02X}')} · {d[4]} Endpunkt(e)"))
                parts.append(CLASS_NAMES.get(cls, f"0x{cls:02X}"))
            elif t == 5 and len(d) >= 7:
                addr, attrs = d[2], d[3]
                mps = d[4] | (d[5] << 8)
                xt = {0: 2, 1: 0, 2: 3, 3: 1}[attrs & 3]
                if dev is not None:
                    dev.endpoints[addr] = (xt, mps & 0x7FF)
                    if cur_if is not None:
                        dev.ep_iface[addr] = cur_if
                fields.append((f"  Endpunkt 0x{addr:02X}", f"{addr & 0x0F}{'IN' if addr & 0x80 else 'OUT'} · {TRANSFER_NAMES[xt]} · {mps & 0x7FF} B · Intervall {d[6]}"))
            elif t == 0x0B and len(d) >= 8:
                fields.append(("Interface Association", f"Interfaces {d[2]}–{d[2] + d[3] - 1} · {CLASS_NAMES.get(d[4], f'0x{d[4]:02X}')}"))
            elif t == 0x21 and len(d) >= 6:
                fields.append(("  HID", f"bcdHID {bcd(d[2] | d[3] << 8)} · {d[5]} Deskriptor(en)"))
        summary = f"{nif} Interface(s)" + (f": {', '.join(dict.fromkeys(parts))}" if parts else "")
        return fields, summary
    if dtype == 3:
        if didx == 0:
            langs = [f"0x{struct.unpack('<H', data[i:i + 2])[0]:04X}" for i in range(2, len(data) - 1, 2)]
            return [("Deskriptor", "String 0 (Sprachen)"), ("LANGIDs", ", ".join(langs))], "Sprachen: " + ", ".join(langs)
        if len(data) >= 2:
            s = data[2:data[0] if data[0] <= len(data) else len(data)].decode("utf-16-le", errors="replace")
            if dev is not None:
                dev.strings[didx] = s
            return [("Deskriptor", f"String #{didx}"), ("Text", s)], f"\"{s}\""
    if dtype == 0x0F and len(data) >= 5:
        return [("Deskriptor", "BOS"), ("Gesamtlänge", struct.unpack("<H", data[2:4])[0]), ("Capabilities", data[4])], "BOS"
    if dtype == 0x22:
        return [("Deskriptor", "HID Report"), ("Länge", len(data))], f"HID-Report-Deskriptor, {len(data)} Bytes"
    return [("Deskriptor", DESCRIPTOR_TYPES.get(dtype, f"0x{dtype:02X}"))], None
