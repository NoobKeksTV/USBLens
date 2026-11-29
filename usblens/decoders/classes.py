import struct

from .base import Result, be16, size_text, u16, u32

NOTES = ["C", "C#", "D", "D#", "E", "F", "F#", "G", "G#", "A", "A#", "H"]
CC_NAMES = {0: "Bank Select", 1: "Modulation", 7: "Lautstärke", 10: "Panorama", 11: "Expression", 64: "Sustain",
            91: "Hall", 93: "Chorus", 120: "All Sound Off", 121: "Reset Controllers", 123: "All Notes Off"}


def note(n):
    return f"{NOTES[n % 12]}{n // 12 - 1}"


def midi(dev, p, iface, info):
    data = p.payload
    if not data or len(data) % 4 or (p.ep_in and not p.from_device) or (not p.ep_in and p.from_device):
        return None
    events = []
    fields = []
    for i in range(0, len(data), 4):
        cin, b1, b2, b3 = data[i] & 0x0F, data[i + 1], data[i + 2], data[i + 3]
        if data[i] == 0 and not (b1 or b2 or b3):
            continue
        ch = (b1 & 0x0F) + 1
        if cin == 0x9 and b3:
            e = f"Note On {note(b2)} vel {b3} (K{ch})"
        elif cin in (0x8, 0x9):
            e = f"Note Off {note(b2)} (K{ch})"
        elif cin == 0xB:
            e = f"CC {b2} {CC_NAMES.get(b2, '')} = {b3} (K{ch})".replace("  ", " ")
        elif cin == 0xC:
            e = f"Program {b2 + 1} (K{ch})"
        elif cin == 0xE:
            e = f"Pitch {((b3 << 7) | b2) - 8192} (K{ch})"
        elif cin == 0xD:
            e = f"Aftertouch {b2} (K{ch})"
        elif cin == 0xA:
            e = f"Poly-AT {note(b2)} {b3} (K{ch})"
        elif cin in (0x4, 0x5, 0x6, 0x7):
            e = "SysEx " + data[i + 1:i + 1 + (3 if cin == 4 else cin - 4)].hex(" ").upper()
        elif cin == 0xF:
            e = {0xF8: "Clock", 0xFA: "Start", 0xFB: "Continue", 0xFC: "Stop", 0xFE: "Active Sensing", 0xFF: "Reset"}.get(b1, f"0x{b1:02X}")
        else:
            e = data[i:i + 4].hex(" ").upper()
        events.append(e)
        fields.append((f"Ereignis {len(events)}", e + (f" · Kabel {data[i] >> 4}" if data[i] >> 4 else "")))
    if not events:
        return None
    s = ", ".join(events[:4]) + (f" … (+{len(events) - 4})" if len(events) > 4 else "")
    return Result("MIDI", s, fields, "USB-MIDI")


PTP_OPS = {
    0x1001: "GetDeviceInfo", 0x1002: "OpenSession", 0x1003: "CloseSession", 0x1004: "GetStorageIDs",
    0x1005: "GetStorageInfo", 0x1006: "GetNumObjects", 0x1007: "GetObjectHandles", 0x1008: "GetObjectInfo",
    0x1009: "GetObject", 0x100A: "GetThumb", 0x100B: "DeleteObject", 0x100C: "SendObjectInfo", 0x100D: "SendObject",
    0x100E: "InitiateCapture", 0x1014: "GetDevicePropDesc", 0x1015: "GetDevicePropValue", 0x1016: "SetDevicePropValue",
    0x101B: "GetPartialObject", 0x9801: "GetObjectPropsSupported", 0x9802: "GetObjectPropDesc",
    0x9803: "GetObjectPropValue", 0x9804: "SetObjectPropValue", 0x9805: "GetObjectPropList", 0x9810: "GetObjectReferences",
    0x95C1: "GetPartialObject64", 0x95C4: "Android:GetPartialObject64",
}
PTP_RESP = {0x2001: "OK", 0x2002: "GeneralError", 0x2003: "SessionNotOpen", 0x2005: "OperationNotSupported",
            0x2008: "InvalidStorageID", 0x2009: "InvalidObjectHandle", 0x200C: "StoreFull", 0x200F: "AccessDenied",
            0x2019: "DeviceBusy", 0x201D: "InvalidParameter", 0x201E: "SessionAlreadyOpen", 0x201F: "TransactionCancelled"}
PTP_EVT = {0x4002: "ObjectAdded", 0x4003: "ObjectRemoved", 0x4004: "StoreAdded", 0x4005: "StoreRemoved",
           0x4006: "DevicePropChanged", 0x4007: "ObjectInfoChanged", 0x400C: "StorageInfoChanged", 0xC801: "ObjectPropChanged"}


def ptp(dev, p, iface, info):
    data = p.payload
    if not data or (p.ep_in and not p.from_device) or (not p.ep_in and p.from_device):
        return None
    st = dev.state.setdefault("ptp", {})
    if len(data) >= 12:
        ln, typ, code, tid = struct.unpack_from("<IHHI", data)
        if 1 <= typ <= 4 and ln >= 12 and (0x1000 <= code < 0x2000 or 0x2000 <= code < 0x3000 or 0x4000 <= code < 0x5000 or code >= 0x9000):
            params = [u32(data, o) for o in range(12, min(len(data), 32), 4)] if typ != 2 else []
            if typ == 1:
                st["op"] = code
                name = PTP_OPS.get(code, f"Op 0x{code:04X}")
                s = f"MTP {name}" + (f"({', '.join(hex(x) for x in params)})" if params else "")
            elif typ == 2:
                name = PTP_OPS.get(code, f"0x{code:04X}")
                s = f"MTP Daten zu {name} · {size_text(ln - 12)}"
                if code == 0x1001 and len(data) > 20:
                    st["devinfo"] = True
            elif typ == 3:
                s = f"MTP Antwort {PTP_RESP.get(code, hex(code))}" + (f" ({', '.join(hex(x) for x in params)})" if params else "")
            else:
                s = f"MTP Ereignis {PTP_EVT.get(code, hex(code))}" + (f" {', '.join(hex(x) for x in params)}" if params else "")
            st["remaining"] = max(0, ln - len(data)) if typ == 2 else 0
            return Result("MTP", s, [("Containertyp", {1: "Command", 2: "Data", 3: "Response", 4: "Event"}[typ]),
                                     ("Code", f"0x{code:04X}"), ("Transaktion", tid), ("Länge", ln)] + [(f"Parameter {k + 1}", hex(v)) for k, v in enumerate(params)], "PTP/MTP")
    if st.get("remaining"):
        st["remaining"] = max(0, st["remaining"] - len(data))
        return Result("MTP", f"MTP Daten (Fortsetzung) · {size_text(len(data))}", [], None)
    return None


ADB_CMDS = {0x4E584E43: "CNXN", 0x4E45504F: "OPEN", 0x59414B4F: "OKAY", 0x45534C43: "CLSE", 0x45545257: "WRTE",
            0x48545541: "AUTH", 0x534C5453: "STLS", 0x434E5953: "SYNC"}


def adb(dev, p, iface, info):
    data = p.payload
    if not data or (p.ep_in and not p.from_device) or (not p.ep_in and p.from_device):
        return None
    st = dev.state.setdefault("adb", {})
    key = "in" if p.ep_in else "out"
    if len(data) == 24 or (len(data) > 24 and u32(data) in ADB_CMDS):
        cmd, a0, a1, ln, crc, magic = struct.unpack_from("<IIIIII", data)
        if cmd in ADB_CMDS and magic == cmd ^ 0xFFFFFFFF:
            name = ADB_CMDS[cmd]
            st[key] = (name, ln)
            s = f"ADB {name}"
            if name in ("OPEN", "WRTE", "OKAY", "CLSE"):
                s += f" lokal {a0} → remote {a1}"
            if ln:
                s += f" · {ln} B Daten"
            payload = data[24:24 + ln]
            if payload:
                s += ": " + payload.decode("utf-8", "replace").rstrip("\0")[:60]
            return Result("ADB", s, [("Befehl", name), ("arg0", a0), ("arg1", a1), ("Datenlänge", ln)], "Android Debug Bridge")
    prev = st.get(key)
    if prev and prev[1]:
        st[key] = None
        txt = data.decode("utf-8", "replace").rstrip("\0")
        return Result("ADB", f"ADB {prev[0]}-Daten: {txt[:80]}", [("Text", txt[:2000])], None)
    return None


TMC_MSG = {1: "DEV_DEP_MSG_OUT", 2: "REQUEST_DEV_DEP_MSG_IN", 126: "VENDOR_SPECIFIC_OUT", 127: "REQUEST_VENDOR_SPECIFIC_IN"}


def usbtmc(dev, p, iface, info):
    data = p.payload
    if not data or len(data) < 12 or (p.ep_in and not p.from_device) or (not p.ep_in and p.from_device):
        return None
    mid, tag, inv = data[0], data[1], data[2]
    if tag ^ inv != 0xFF:
        return None
    size = u32(data, 4)
    if p.ep_in and mid == 2:
        msg = data[12:12 + size]
        txt = msg.decode("utf-8", "replace").strip()
        return Result("USBTMC", f"Antwort: {txt[:100]}" if txt else "Antwort (leer)", [("Tag", tag), ("Länge", size), ("Text", txt[:4000])], "USBTMC (Messgerät)")
    if not p.ep_in and mid == 1:
        msg = data[12:12 + size]
        txt = msg.decode("utf-8", "replace").strip()
        return Result("USBTMC", f"Befehl: {txt[:100]}", [("Tag", tag), ("Länge", size), ("EOM", "ja" if data[8] & 1 else "nein"), ("Text", txt[:4000])], "USBTMC (Messgerät)")
    if not p.ep_in and mid == 2:
        return Result("USBTMC", f"Antwort anfordern (max. {size} B)", [("Tag", tag)], None)
    return Result("USBTMC", TMC_MSG.get(mid, f"MsgID {mid}"), [], None)


CCID_MSG = {0x62: "IccPowerOn", 0x63: "IccPowerOff", 0x65: "GetSlotStatus", 0x6F: "XfrBlock", 0x6C: "GetParameters",
            0x6D: "ResetParameters", 0x61: "SetParameters", 0x6B: "Escape", 0x6E: "IccClock", 0x6A: "T0APDU",
            0x69: "Secure", 0x71: "Mechanical", 0x72: "Abort", 0x73: "SetDataRateAndClockFrequency",
            0x80: "DataBlock", 0x81: "SlotStatus", 0x82: "Parameters", 0x83: "Escape-Antwort", 0x84: "DataRateAndClockFrequency"}
APDU_INS = {0xA4: "SELECT", 0xB0: "READ BINARY", 0xB2: "READ RECORD", 0xD6: "UPDATE BINARY", 0xDC: "UPDATE RECORD",
            0x84: "GET CHALLENGE", 0x88: "INTERNAL AUTHENTICATE", 0x82: "EXTERNAL AUTHENTICATE", 0x20: "VERIFY",
            0x24: "CHANGE REFERENCE DATA", 0x2C: "RESET RETRY COUNTER", 0xCA: "GET DATA", 0xCB: "GET DATA",
            0xC0: "GET RESPONSE", 0xDA: "PUT DATA", 0x2A: "PERFORM SECURITY OPERATION", 0x22: "MANAGE SECURITY ENVIRONMENT",
            0x86: "GENERAL AUTHENTICATE", 0x87: "GENERAL AUTHENTICATE", 0x70: "MANAGE CHANNEL", 0x0E: "ERASE BINARY",
            0x44: "ACTIVATE FILE", 0x04: "DEACTIVATE FILE", 0xE0: "CREATE FILE", 0xE4: "DELETE FILE", 0xF2: "STATUS"}
SW = {0x9000: "OK", 0x6282: "Dateiende", 0x6300: "Prüfung fehlgeschlagen", 0x6581: "Speicherfehler", 0x6700: "Falsche Länge",
      0x6882: "Secure Messaging nicht unterstützt", 0x6982: "Sicherheitsstatus nicht erfüllt", 0x6983: "PIN gesperrt",
      0x6985: "Bedingungen nicht erfüllt", 0x6986: "Befehl nicht erlaubt", 0x6A80: "Falsche Daten", 0x6A81: "Funktion nicht unterstützt",
      0x6A82: "Datei nicht gefunden", 0x6A83: "Record nicht gefunden", 0x6A86: "Falsche P1/P2", 0x6A88: "Daten nicht gefunden",
      0x6B00: "Falsche Parameter", 0x6D00: "INS nicht unterstützt", 0x6E00: "CLA nicht unterstützt", 0x6F00: "Unbekannter Fehler"}


def apdu_cmd(a):
    if len(a) < 4:
        return None
    s = f"APDU {APDU_INS.get(a[1], f'INS 0x{a[1]:02X}')} CLA {a[0]:02X} P1 {a[2]:02X} P2 {a[3]:02X}"
    if a[1] == 0xA4 and len(a) > 5:
        lc = a[4]
        aid = a[5:5 + lc]
        s += f" AID {aid.hex().upper()}"
    return s


def apdu_resp(a):
    if len(a) < 2:
        return None
    sw = be16(a, len(a) - 2)
    txt = SW.get(sw) or (f"{a[-1]} Bytes verfügbar" if a[-2] == 0x61 else f"falsche Länge, erwartet {a[-1]}" if a[-2] == 0x6C
                         else f"PIN falsch, {a[-1] & 0x0F} Versuche übrig" if a[-2] == 0x63 and a[-1] & 0xF0 == 0xC0 else "")
    return f"SW {sw:04X} {txt}".strip() + (f" · {len(a) - 2} B Daten" if len(a) > 2 else "")


def ccid(dev, p, iface, info):
    data = p.payload
    if not data or (p.ep_in and not p.from_device) or (not p.ep_in and p.from_device):
        return None
    if p.transfer == 1:
        if data[0] == 0x50 and len(data) >= 2:
            return Result("CCID", "Karte " + ("eingesteckt" if data[1] & 1 else "entfernt"), [], None)
        return None
    if len(data) < 10:
        return None
    mt = data[0]
    if mt not in CCID_MSG:
        return None
    ln, slot, seq = u32(data, 1), data[5], data[6]
    body = data[10:10 + ln]
    s = f"CCID {CCID_MSG[mt]}"
    fields = [("Nachricht", CCID_MSG[mt]), ("Slot", slot), ("Sequenz", seq), ("Länge", ln)]
    if mt == 0x6F:
        a = apdu_cmd(body)
        if a:
            s += " · " + a
            fields.append(("APDU", body.hex(" ").upper()))
    elif mt == 0x80:
        if body:
            if dev.state.get("ccid_poweron") == seq:
                s += f" · ATR {body.hex(' ').upper()}"
                fields.append(("ATR", body.hex(" ").upper()))
            else:
                r = apdu_resp(body)
                if r:
                    s += " · " + r
                fields.append(("Antwort", body.hex(" ").upper()))
        st, err = data[7], data[8]
        if st & 0x40:
            s += f" · Fehler 0x{err:02X}"
    elif mt == 0x81:
        st = data[7]
        s += " · " + {0: "Karte aktiv", 1: "Karte inaktiv", 2: "keine Karte"}.get(st & 3, "")
    if mt == 0x62:
        dev.state["ccid_poweron"] = seq
    return Result("CCID", s, fields, "Smartcard (CCID)")


DFU_REQ = {0: "DFU_DETACH", 1: "DFU_DNLOAD", 2: "DFU_UPLOAD", 3: "DFU_GETSTATUS", 4: "DFU_CLRSTATUS", 5: "DFU_GETSTATE", 6: "DFU_ABORT"}
DFU_STATE = {0: "appIDLE", 1: "appDETACH", 2: "dfuIDLE", 3: "dfuDNLOAD-SYNC", 4: "dfuDNBUSY", 5: "dfuDNLOAD-IDLE",
             6: "dfuMANIFEST-SYNC", 7: "dfuMANIFEST", 8: "dfuMANIFEST-WAIT-RESET", 9: "dfuUPLOAD-IDLE", 10: "dfuERROR"}


def dfu_control(dev, p, setup, iface):
    if setup["type"] != "Class":
        return None
    req = setup["bRequest"]
    name = DFU_REQ.get(req)
    if not name:
        return None
    s = name
    if req in (1, 2):
        s += f" Block {setup['wValue']}"
        if p.payload:
            s += f" · {len(p.payload)} B"
            if req == 1 and setup["wValue"] == 0 and p.payload[:1] == b"\x21":
                s += " (DfuSe-Befehl)"
    if req == 3 and p.from_device and len(p.payload) >= 6:
        status, poll, state = p.payload[0], p.payload[1] | p.payload[2] << 8 | p.payload[3] << 16, p.payload[4]
        s += f" → {DFU_STATE.get(state, state)}, Status {status}, warten {poll} ms"
    if req == 5 and p.from_device and p.payload:
        s += f" → {DFU_STATE.get(p.payload[0], p.payload[0])}"
    return Result("DFU", s, [], "Firmware-Update (DFU)")


HCI_CMDS = {0x0C03: "Reset", 0x0C01: "Set Event Mask", 0x0C14: "Read Local Name", 0x0C13: "Write Local Name",
            0x0C1A: "Write Scan Enable", 0x0C24: "Write Class of Device", 0x0C56: "Write Simple Pairing Mode",
            0x1001: "Read Local Version", 0x1002: "Read Local Commands", 0x1003: "Read Local Features",
            0x1005: "Read Buffer Size", 0x1009: "Read BD_ADDR", 0x0401: "Inquiry", 0x0402: "Inquiry Cancel",
            0x0405: "Create Connection", 0x0406: "Disconnect", 0x0419: "Remote Name Request", 0x040B: "Link Key Reply",
            0x2001: "LE Set Event Mask", 0x2002: "LE Read Buffer Size", 0x2005: "LE Set Random Address",
            0x2006: "LE Set Adv Params", 0x2008: "LE Set Adv Data", 0x2009: "LE Set Scan Response", 0x200A: "LE Set Adv Enable",
            0x200B: "LE Set Scan Params", 0x200C: "LE Set Scan Enable", 0x200D: "LE Create Connection",
            0x2016: "LE Read Remote Features", 0x2041: "LE Set Ext Scan Params", 0x2042: "LE Set Ext Scan Enable"}
HCI_EVT = {0x01: "Inquiry Complete", 0x02: "Inquiry Result", 0x03: "Connection Complete", 0x05: "Disconnection Complete",
           0x07: "Remote Name", 0x0E: "Command Complete", 0x0F: "Command Status", 0x13: "Completed Packets",
           0x3E: "LE Meta", 0x2F: "Extended Inquiry Result", 0xFF: "Vendor"}
LE_SUB = {0x01: "Connection Complete", 0x02: "Advertising Report", 0x03: "Connection Update", 0x0A: "Enhanced Connection Complete", 0x0D: "Extended Advertising Report"}


def hci_cmd_name(op):
    return HCI_CMDS.get(op, f"OGF {op >> 10:#x} OCF {op & 0x3FF:#05x}")


def bt_control(dev, p, setup, iface):
    if setup["type"] != "Class" or setup["bmRequestType"] & 0x80 or not p.payload or len(p.payload) < 3:
        return None
    op = u16(p.payload)
    return Result("HCI", f"HCI Befehl {hci_cmd_name(op)}", [("Opcode", f"0x{op:04X}"), ("Parameter", p.payload[3:].hex(" ").upper() or "–")], "Bluetooth HCI")


def bluetooth(dev, p, iface, info):
    data = p.payload
    if not data or (p.ep_in and not p.from_device) or (not p.ep_in and p.from_device):
        return None
    if p.transfer == 1 and len(data) >= 2:
        ev = data[0]
        s = f"HCI Ereignis {HCI_EVT.get(ev, hex(ev))}"
        if ev == 0x0E and len(data) >= 6:
            s += f": {hci_cmd_name(u16(data, 3))} → Status {data[5]}"
            if u16(data, 3) == 0x1009 and len(data) >= 12:
                s += " · " + ":".join(f"{b:02X}" for b in reversed(data[6:12]))
        elif ev == 0x0F and len(data) >= 6:
            s += f": {hci_cmd_name(u16(data, 4))} → Status {data[2]}"
        elif ev == 0x3E and len(data) >= 3:
            s += f": {LE_SUB.get(data[2], hex(data[2]))}"
        return Result("HCI", s, [], "Bluetooth HCI")
    if p.transfer == 3 and len(data) >= 4:
        h = u16(data)
        return Result("HCI", f"ACL Handle 0x{h & 0x0FFF:03X} · {u16(data, 2)} B", [], "Bluetooth HCI")
    return None


ETHERTYPES = {0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP", 0x8100: "VLAN", 0x88CC: "LLDP"}
IP_PROTO = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6", 2: "IGMP"}
PORTS = {53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 443: "HTTPS", 123: "NTP", 5353: "mDNS", 137: "NetBIOS",
         138: "NetBIOS", 1900: "SSDP", 22: "SSH", 502: "Modbus/TCP", 1883: "MQTT", 8883: "MQTT/TLS", 5355: "LLMNR", 3702: "WS-Discovery"}


def ethernet(frame):
    if len(frame) < 14:
        return None
    dst, src, et = frame[:6], frame[6:12], be16(frame, 12)
    mac = lambda m: ":".join(f"{b:02X}" for b in m)
    s = ETHERTYPES.get(et, f"EtherType 0x{et:04X}")
    fields = [("Ziel-MAC", mac(dst)), ("Quell-MAC", mac(src)), ("EtherType", s)]
    body = frame[14:]
    if et == 0x0800 and len(body) >= 20:
        ihl = (body[0] & 0x0F) * 4
        proto = body[9]
        srcip, dstip = ".".join(map(str, body[12:16])), ".".join(map(str, body[16:20]))
        s = f"IPv4 {srcip} → {dstip} {IP_PROTO.get(proto, proto)}"
        l4 = body[ihl:]
        if proto in (6, 17) and len(l4) >= 4:
            sp, dp = be16(l4), be16(l4, 2)
            svc = PORTS.get(dp) or PORTS.get(sp)
            s += f" {sp} → {dp}" + (f" ({svc})" if svc else "")
            if proto == 6 and len(l4) >= 14:
                flags = l4[13]
                s += " [" + ",".join(n for m, n in ((0x02, "SYN"), (0x10, "ACK"), (0x08, "PSH"), (0x01, "FIN"), (0x04, "RST")) if flags & m) + "]"
        fields.append(("IP", f"{srcip} → {dstip}"))
    elif et == 0x86DD and len(body) >= 40:
        import ipaddress
        s = f"IPv6 {ipaddress.IPv6Address(body[8:24])} → {ipaddress.IPv6Address(body[24:40])} {IP_PROTO.get(body[6], body[6])}"
    elif et == 0x0806 and len(body) >= 28:
        op = be16(body, 6)
        spa, tpa = ".".join(map(str, body[14:18])), ".".join(map(str, body[24:28]))
        s = f"ARP {'Wer hat ' + tpa + '? sagt ' + spa if op == 1 else spa + ' ist ' + mac(body[8:14])}"
    return s, fields


def network(dev, p, iface, info):
    data = p.payload
    if not data or (p.ep_in and not p.from_device) or (not p.ep_in and p.from_device):
        return None
    if p.transfer == 1:
        return None
    frame = data
    kind = "Ethernet"
    if len(data) >= 44 and u32(data) == 1 and u32(data, 4) <= len(data) + 4096:
        off, ln = u32(data, 8), u32(data, 12)
        frame = data[8 + off:8 + off + ln]
        kind = "RNDIS"
    elif data[:4] == b"NCMH" and len(data) >= 12:
        ndp = u16(data, 10)
        if ndp + 16 <= len(data) and data[ndp:ndp + 3] == b"NCM":
            off, ln = u16(data, ndp + 8), u16(data, ndp + 10)
            frame = data[off:off + ln]
            kind = "NCM"
    r = ethernet(frame)
    if not r:
        return None
    s, fields = r
    return Result("Netzwerk", f"{kind}: {s}", fields, f"Netzwerk ({kind})")


def rndis_control(dev, p, setup, iface):
    data = p.payload
    if setup["type"] != "Class" or len(data) < 8:
        return None
    t = u32(data)
    names = {2: "INITIALIZE", 0x80000002: "INITIALIZE_CMPLT", 4: "QUERY", 0x80000004: "QUERY_CMPLT", 5: "SET",
             0x80000005: "SET_CMPLT", 6: "RESET", 7: "INDICATE_STATUS", 8: "KEEPALIVE", 0x80000008: "KEEPALIVE_CMPLT", 3: "HALT"}
    if t not in names:
        return None
    s = f"RNDIS {names[t]}"
    if t in (4, 5) and len(data) >= 16:
        s += f" OID 0x{u32(data, 12):08X}"
    return Result("Netzwerk", s, [], None)
