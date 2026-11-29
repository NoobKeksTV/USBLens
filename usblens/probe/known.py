import re

HID_RELAY = "hid_relay"


def identify(vid, pid, product, manufacturer):
    product = product or ""
    manufacturer = manufacturer or ""
    if vid == 0x16C0 and pid == 0x05DF and re.match(r"USBRelay\d", product):
        n = int(re.match(r"USBRelay(\d)", product).group(1))
        return {"kind": HID_RELAY, "name": f"USB-HID-Relaisplatine ({n} Kanal{'' if n == 1 else 'e'})", "channels": n,
                "info": "Weit verbreitete V-USB-Relaisplatine („dcttech“). Sie meldet sich als HID-Gerät und wird über Feature-Reports gesteuert: "
                        "GET_FEATURE liefert Seriennummer und Schaltzustand, SET_FEATURE schaltet die Relais.",
                "commands": relay_commands(n)}
    if vid == 0x16C0 and pid == 0x05DF:
        return {"kind": "vusb", "name": "V-USB-Gerät (Objective Development)",
                "info": "Gemeinsame VID/PID vieler Bastel- und Kleinserien-Geräte auf V-USB-Basis. Hersteller- und Produktname unterscheiden die Geräte.",
                "commands": []}
    return None


def relay_commands(n):
    cmds = [{"label": "Status lesen", "type": "feature_get", "reportId": 0, "length": 9, "info": "Seriennummer und Schaltzustand"}]
    for k in range(1, n + 1):
        cmds.append({"label": f"Relais {k} EIN", "type": "feature_set", "data": f"00 FF {k:02X} 00 00 00 00 00 00", "group": f"Relais {k}"})
        cmds.append({"label": f"Relais {k} AUS", "type": "feature_set", "data": f"00 FD {k:02X} 00 00 00 00 00 00", "group": f"Relais {k}"})
    if n > 1:
        cmds.append({"label": "Alle EIN", "type": "feature_set", "data": "00 FE 00 00 00 00 00 00 00", "group": "Alle"})
        cmds.append({"label": "Alle AUS", "type": "feature_set", "data": "00 FC 00 00 00 00 00 00 00", "group": "Alle"})
    return cmds


def parse_relay_status(data, n):
    body = data[1:] if len(data) >= 9 else data
    serial = body[:5].decode("ascii", errors="replace").strip("\0 ")
    state = body[7] if len(body) > 7 else 0
    return {"serial": serial, "relays": [bool(state & (1 << k)) for k in range(n)], "raw": data.hex(" ").upper()}
