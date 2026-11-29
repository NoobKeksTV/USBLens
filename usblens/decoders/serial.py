import json
import re
import struct

from .base import Result, crc16_modbus, u16, u32

PARITY = {0: "N", 1: "O", 2: "E", 3: "M", 4: "S"}
STOP = {0: "1", 1: "1,5", 2: "2"}
FTDI_FRAC = [0, 0.5, 0.25, 0.125, 0.375, 0.625, 0.75, 0.875]


def ftdi(setup, payload, from_device):
    req, wv, wi = setup["bRequest"], setup["wValue"], setup["wIndex"]
    if setup["type"] != "Vendor":
        return None
    if req == 0x00:
        return {0: "FTDI Reset", 1: "FTDI Empfangspuffer leeren", 2: "FTDI Sendepuffer leeren"}.get(wv, "FTDI Reset")
    if req == 0x01:
        parts = []
        if wv & 0x100:
            parts.append(f"DTR {'an' if wv & 1 else 'aus'}")
        if wv & 0x200:
            parts.append(f"RTS {'an' if wv & 2 else 'aus'}")
        return "FTDI Steuerleitungen: " + (", ".join(parts) or "unverändert")
    if req == 0x02:
        mode = wi >> 8
        return "FTDI Flusssteuerung: " + ({0: "keine", 1: "RTS/CTS", 2: "DTR/DSR", 4: "XON/XOFF"}.get(mode, hex(mode)))
    if req == 0x03:
        div = wv & 0x3FFF
        frac = FTDI_FRAC[((wv >> 14) & 3) | ((wi & 1) << 2)]
        if div == 0 and frac == 0:
            baud = 3000000
        elif div == 1 and frac == 0:
            baud = 2000000
        else:
            baud = round(3000000 / (div + frac))
        return f"FTDI Baudrate ≈ {baud:,} Bd".replace(",", ".")
    if req == 0x04:
        bits, par, stop = wv & 0xFF, (wv >> 8) & 7, (wv >> 11) & 3
        return f"FTDI Datenformat {bits}{PARITY.get(par, '?')}{STOP.get(stop, '?')}" + (" + Break" if wv & 0x4000 else "")
    if req == 0x05:
        if from_device and len(payload) >= 2:
            m = payload[0]
            lines = [n for b, n in ((4, "CTS"), (5, "DSR"), (6, "RI"), (7, "DCD")) if m & (1 << b)]
            return "FTDI Modemstatus: " + (", ".join(lines) or "keine Leitung aktiv")
        return "FTDI Modemstatus lesen"
    if req == 0x06:
        return f"FTDI Ereigniszeichen 0x{wv & 0xFF:02X} {'an' if wv & 0x100 else 'aus'}"
    if req == 0x07:
        return f"FTDI Fehlerzeichen 0x{wv & 0xFF:02X} {'an' if wv & 0x100 else 'aus'}"
    if req == 0x09:
        return f"FTDI Latenz-Timer {wv & 0xFF} ms"
    if req == 0x0A:
        return "FTDI Latenz-Timer lesen" + (f" → {payload[0]} ms" if from_device and payload else "")
    if req == 0x0B:
        modes = {0: "Reset", 1: "Async Bitbang", 2: "MPSSE", 4: "Sync Bitbang", 8: "MCU Host", 0x10: "Fast Serial", 0x20: "CBUS Bitbang", 0x40: "Sync FIFO"}
        return f"FTDI Bitmodus {modes.get(wv >> 8, hex(wv >> 8))}, Maske 0x{wv & 0xFF:02X}"
    if req == 0x0C:
        return "FTDI Pins lesen" + (f" → 0x{payload[0]:02X}" if from_device and payload else "")
    if req == 0x90:
        return f"FTDI EEPROM lesen Adresse {wi}" + (f" → {payload[:2].hex(' ').upper()}" if from_device and payload else "")
    if req == 0x91:
        return f"FTDI EEPROM schreiben Adresse {wi} = 0x{wv:04X}"
    return None


def cp210x(setup, payload, from_device):
    if setup["type"] != "Vendor":
        return None
    req, wv = setup["bRequest"], setup["wValue"]
    if req == 0x00:
        return f"CP210x Schnittstelle {'aktivieren' if wv else 'deaktivieren'}"
    if req == 0x01:
        return f"CP210x Baudrate ≈ {round(3686400 / wv) if wv else 0} Bd"
    if req == 0x03:
        stop, par, bits = wv & 0xF, (wv >> 4) & 0xF, wv >> 8
        return f"CP210x Datenformat {bits}{PARITY.get(par, '?')}{STOP.get(stop, '?')}"
    if req == 0x05:
        return f"CP210x Break {'an' if wv else 'aus'}"
    if req == 0x07:
        parts = []
        if wv & 0x100:
            parts.append(f"DTR {'an' if wv & 1 else 'aus'}")
        if wv & 0x200:
            parts.append(f"RTS {'an' if wv & 2 else 'aus'}")
        return "CP210x Steuerleitungen: " + (", ".join(parts) or "unverändert")
    if req == 0x08:
        if from_device and payload:
            m = payload[0]
            return "CP210x Modemstatus: " + (", ".join(n for b, n in ((0, "DTR"), (1, "RTS"), (4, "CTS"), (5, "DSR"), (6, "RI"), (7, "DCD")) if m & (1 << b)) or "–")
        return "CP210x Modemstatus lesen"
    if req == 0x12:
        return "CP210x Puffer leeren"
    if req == 0x13:
        return "CP210x Flusssteuerung setzen"
    if req == 0x1E:
        if len(payload) >= 4:
            return f"CP210x Baudrate {u32(payload):,} Bd".replace(",", ".")
        return "CP210x Baudrate setzen"
    if req == 0x1D:
        return "CP210x Baudrate lesen" + (f" → {u32(payload):,} Bd".replace(",", ".") if from_device and len(payload) >= 4 else "")
    if req == 0x0F:
        return "CP210x Eigenschaften lesen"
    if req == 0x10:
        return "CP210x Kommunikationsstatus lesen"
    if req == 0xFF:
        return f"CP210x Vendor-Funktion 0x{wv:04X}"
    return None


def ch34x(setup, payload, from_device):
    if setup["type"] != "Vendor":
        return None
    req, wv, wi = setup["bRequest"], setup["wValue"], setup["wIndex"]
    if req == 0x5F:
        return "CH34x Version lesen" + (f" → {payload[:2].hex(' ').upper()}" if from_device and payload else "")
    if req in (0x9A, 0x95):
        regs = {0x1312: "Baudrate", 0x2518: "Datenformat", 0x0F2C: "Baudrate-Feinabgleich", 0x2727: "Ausgänge"}
        name = regs.get(wv, f"Register 0x{wv:04X}")
        if req == 0x9A:
            if wv == 0x1312:
                ps, fact = wi & 0x07, (wi >> 8) & 0xFF
                base = {0: 1532620800 // 4096, 1: 1532620800 // 512, 2: 1532620800 // 64, 3: 1532620800 // 8}.get(ps & 3)
                baud = round(base / (256 - fact)) if base and fact < 256 else None
                return f"CH34x Baudrate ≈ {baud:,} Bd".replace(",", ".") if baud else f"CH34x {name} = 0x{wi:04X}"
            if wv == 0x2518:
                lcr = wi & 0xFF
                bits = 5 + (lcr & 3)
                par = "N" if not lcr & 0x08 else "OEMS"[(lcr >> 4) & 3]
                return f"CH34x Datenformat {bits}{par}{'2' if lcr & 0x04 else '1'}"
            return f"CH34x {name} = 0x{wi:04X}"
        return f"CH34x {name} lesen" + (f" → {payload.hex(' ').upper()}" if from_device and payload else "")
    if req == 0xA1:
        return "CH34x Initialisierung"
    if req == 0xA4:
        v = ~wv & 0xFF
        return f"CH34x Steuerleitungen: DTR {'an' if v & 0x20 else 'aus'}, RTS {'an' if v & 0x40 else 'aus'}"
    return None


def pl2303(setup, payload, from_device):
    if setup["type"] != "Vendor":
        return None
    req, wv, wi = setup["bRequest"], setup["wValue"], setup["wIndex"]
    if req == 0x01:
        if from_device:
            return f"PL2303 Register 0x{wv:04X} lesen" + (f" → {payload.hex(' ').upper()}" if payload else "")
        return f"PL2303 Register 0x{wv:04X} = 0x{wi:04X}"
    return None


CHIPS = {0x0403: ("FTDI", ftdi), 0x10C4: ("CP210x", cp210x), 0x1A86: ("CH34x", ch34x), 0x067B: ("PL2303", pl2303)}


def chip_control(dev, p, setup):
    if dev.vid not in CHIPS:
        return None
    name, fn = CHIPS[dev.vid]
    s = fn(setup, p.payload, p.from_device)
    if s:
        return Result("Seriell", s, [], f"USB-Seriell ({name})")
    return None


def cdc_notification(dev, p):
    d = p.payload
    if len(d) < 8 or d[0] != 0xA1:
        return None
    n = d[1]
    if n == 0x20 and len(d) >= 10:
        v = u16(d, 8)
        lines = [nm for b, nm in ((0, "DCD"), (1, "DSR"), (2, "Break"), (3, "RI"), (4, "Framing-Fehler"), (5, "Paritätsfehler"), (6, "Überlauf")) if v & (1 << b)]
        return Result("Seriell", "CDC Leitungsstatus: " + (", ".join(lines) or "alle inaktiv"), [("Status", f"0x{v:04X}")], "CDC-Benachrichtigung")
    if n == 0x00:
        return Result("Seriell", f"CDC Netzwerk {'verbunden' if u16(d, 2) else 'getrennt'}", [], None)
    if n == 0x2A and len(d) >= 16:
        return Result("Netzwerk", f"CDC Verbindungsgeschwindigkeit {u32(d, 8) // 1000000} Mbit/s", [], None)
    if n == 0x01:
        return Result("Seriell", "CDC Antwort verfügbar", [], None)
    return None


MODBUS_FN = {1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Registers", 4: "Read Input Registers",
             5: "Write Single Coil", 6: "Write Single Register", 7: "Read Exception Status", 8: "Diagnostics",
             11: "Get Comm Event Counter", 15: "Write Multiple Coils", 16: "Write Multiple Registers",
             17: "Report Slave ID", 22: "Mask Write Register", 23: "Read/Write Multiple Registers", 43: "Read Device Identification"}
MODBUS_EXC = {1: "Illegal Function", 2: "Illegal Data Address", 3: "Illegal Data Value", 4: "Slave Device Failure",
              5: "Acknowledge", 6: "Slave Busy", 10: "Gateway Path Unavailable", 11: "Gateway Target Failed"}


def modbus_rtu(data, to_device):
    if len(data) < 4 or len(data) > 256:
        return None
    if crc16_modbus(data[:-2]) != u16(data, len(data) - 2):
        return None
    addr, fn = data[0], data[1]
    if addr > 247:
        return None
    body = data[2:-2]
    if fn & 0x80:
        exc = body[0] if body else 0
        return f"Modbus RTU Slave {addr}: Fehler bei {MODBUS_FN.get(fn & 0x7F, fn & 0x7F)} – {MODBUS_EXC.get(exc, exc)}"
    if fn not in MODBUS_FN:
        return None
    n = len(body)
    bc_ok = n >= 1 and body[0] == n - 1
    valid = {
        1: n == 4 or bc_ok, 2: n == 4 or bc_ok, 3: n == 4 or (bc_ok and n % 2 == 1), 4: n == 4 or (bc_ok and n % 2 == 1),
        5: n == 4 and body[2:4] in (b"\xff\x00", b"\x00\x00"), 6: n == 4, 7: n in (0, 1), 8: n >= 4, 11: n in (0, 4),
        15: n == 4 or (n >= 5 and body[4] == n - 5), 16: n == 4 or (n >= 5 and body[4] == n - 5 and body[4] % 2 == 0),
        17: n == 0 or bc_ok, 22: n == 6, 23: (n >= 9 and body[8] == n - 9) or (bc_ok and n % 2 == 1), 43: n >= 3,
    }.get(fn, False)
    if not valid:
        return None
    name = MODBUS_FN[fn]
    s = f"Modbus RTU Slave {addr}: {name}"
    if fn in (1, 2, 3, 4) and len(body) == 4:
        s += f" ab {struct.unpack('>H', body[:2])[0]}, Anzahl {struct.unpack('>H', body[2:])[0]}"
    elif fn in (3, 4) and body and body[0] == len(body) - 1:
        regs = [struct.unpack(">H", body[1 + k:3 + k])[0] for k in range(0, body[0] - 1, 2)]
        s += f" → {', '.join(map(str, regs[:10]))}" + (" …" if len(regs) > 10 else "")
    elif fn in (1, 2) and body and body[0] == len(body) - 1:
        s += f" → {body[1:].hex(' ').upper()}"
    elif fn in (5, 6) and len(body) == 4:
        a, v = struct.unpack(">HH", body)
        s += f" Adresse {a} = {('EIN' if v == 0xFF00 else 'AUS') if fn == 5 else v}"
    elif fn in (15, 16) and len(body) >= 4:
        a, n = struct.unpack(">HH", body[:4])
        s += f" ab {a}, Anzahl {n}"
        if fn == 16 and len(body) >= 5 and body[4] == len(body) - 5:
            vals = [struct.unpack(">H", body[5 + k:7 + k])[0] for k in range(0, body[4], 2)]
            s += f" = {', '.join(map(str, vals[:10]))}"
    return s


NMEA_RE = re.compile(rb"^[$!]([A-Z]{2})([A-Z]{3}),([^*\r\n]*)\*([0-9A-F]{2})\r?\n?$")
NMEA_NAMES = {"GGA": "Position", "RMC": "Position/Kurs", "GSV": "Satelliten", "GSA": "DOP/aktive Satelliten",
              "VTG": "Kurs/Geschwindigkeit", "GLL": "Position", "ZDA": "Zeit", "TXT": "Text"}


def nmea(data):
    for line in data.strip().split(b"\n")[:1]:
        m = NMEA_RE.match(line.strip() + b"\n")
        if not m:
            return None
        body = line.strip()[1:].split(b"*")[0]
        cs = 0
        for b in body:
            cs ^= b
        ok = f"{cs:02X}".encode() == m.group(4)
        return f"NMEA {m.group(1).decode()}{m.group(2).decode()} {NMEA_NAMES.get(m.group(2).decode(), '')}".strip() + ("" if ok else " (Prüfsumme falsch)")
    return None


def text_kind(data, to_device):
    try:
        t = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    s = t.strip()
    if not s:
        return None
    u = s.upper()
    if u.startswith("AT") and (len(s) == 2 or not s[2].isalpha() or s[2] in "+&#%$^"):
        return "AT", f"AT-Befehl {s[:60]}"
    if not to_device and u in ("OK", "ERROR", "CONNECT", "NO CARRIER", "RING", "BUSY") or u.startswith(("+CME ERROR", "+CMS ERROR")):
        return "AT", f"AT-Antwort {s[:60]}"
    if to_device and (re.match(r"^\*[A-Z]{3}\??(\s|$)", u) or re.match(r"^:?[A-Z]{3,}(:[A-Z]{2,}[0-9]*)+\??(\s|$)", u)):
        return "SCPI", f"SCPI {s[:80]}"
    if s[:1] in "{[" and s[-1:] in "}]":
        try:
            obj = json.loads(s)
            keys = list(obj.keys())[:5] if isinstance(obj, dict) else []
            return "JSON", "JSON" + (f" {{{', '.join(keys)}}}" if keys else f" [{len(obj)} Einträge]" if isinstance(obj, list) else "")
        except ValueError:
            pass
    if s.startswith(":") and re.fullmatch(r":[0-9A-F]+", s.strip()):
        return "Modbus", "Modbus ASCII " + s[:40]
    return None


def payload(dev, p, iface, info):
    data = p.payload
    if not data or p.transfer not in (1, 3):
        return None
    if (p.ep_in and not p.from_device) or (not p.ep_in and p.from_device):
        return None
    to_device = not p.ep_in
    if info and info[0] == 0x02 and p.transfer == 1 and p.ep_in:
        return cdc_notification(dev, p)
    if info and info[0] == 0x07 and to_device:
        if data.startswith(b"\x1b%-12345X"):
            return Result("Drucker", "PJL-Druckauftrag", [], None)
        if data[:2] == b"\x1b@":
            return Result("Drucker", "ESC/POS Initialisierung", [], None)
        if data[:4] == b"%!PS":
            return Result("Drucker", "PostScript-Druckauftrag", [], None)
        if data[:1] == b"^" and b"^XA" in data[:20]:
            return Result("Drucker", "ZPL-Etikett", [], None)
    m = modbus_rtu(data, to_device)
    if m:
        return Result("Modbus", m, [], "Modbus RTU")
    n = nmea(data)
    if n:
        return Result("NMEA", n, [], None)
    k = text_kind(data, to_device)
    if k:
        return Result(k[0], k[1], [], None)
    return None
