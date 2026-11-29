from types import SimpleNamespace

from . import classes, hid, msc, serial

PROTOCOLS = ["HID", "SCSI", "Seriell", "Modbus", "NMEA", "AT", "SCPI", "JSON", "MIDI", "MTP", "ADB", "USBTMC",
             "CCID", "DFU", "HCI", "Netzwerk", "Drucker"]


def _network_kind(dev):
    for cls, sub, proto in dev.iface_info.values():
        if (cls == 0x02 and sub in (0x06, 0x0D)) or (cls == 0xE0 and sub == 0x01 and proto == 0x03) \
                or (cls == 0xEF and sub == 0x04 and proto == 0x01) or (cls == 0x02 and sub == 0x02 and proto == 0xFF):
            return True
    return False


def _view(session, p, dev):
    if p.from_device and p.transfer == 3 and dev.is_ftdi:
        eff = session.effective(p, dev)
        if eff is not p.payload:
            return SimpleNamespace(payload=eff, ep_in=p.ep_in, from_device=p.from_device, transfer=p.transfer, endpoint=p.endpoint)
    return p


def _control(dev, p):
    s = p.setup
    if s is None:
        return None
    if s["type"] == "Vendor":
        return serial.chip_control(dev, p, s)
    iface = s["wIndex"] & 0xFF
    info = dev.iface_info.get(iface) if s["recipient"] == "Interface" else None
    if s["type"] == "Standard" and s["bRequest"] == 6 and s["wValue"] >> 8 == 0x22:
        return hid.decode_control(dev, p, s, iface)
    if s["type"] != "Class":
        return None
    if s["recipient"] == "Device" and any(c == 0xE0 and sc == 1 and pr == 1 for c, sc, pr in dev.iface_info.values()):
        return classes.bt_control(dev, p, s, iface)
    if info is None:
        return None
    cls, sub, proto = info
    if cls == 3:
        return hid.decode_control(dev, p, s, iface)
    if cls == 8:
        return msc.decode_control(dev, p, s, iface)
    if cls == 0xFE and sub == 1:
        return classes.dfu_control(dev, p, s, iface)
    if s["bRequest"] in (0, 1) and _network_kind(dev):
        return classes.rndis_control(dev, p, s, iface)
    return None


def _data(session, dev, p):
    iface = dev.ep_iface.get(p.endpoint)
    info = dev.iface_info.get(iface) if iface is not None else None
    data = p.payload
    if info:
        cls, sub, proto = info
        if cls == 3:
            return hid.decode(dev, p, iface, info)
        if cls == 8:
            return msc.decode(dev, p, iface, info)
        if cls == 1 and sub == 3:
            return classes.midi(dev, p, iface, info)
        if cls == 6:
            return classes.ptp(dev, p, iface, info)
        if cls == 0xFF and sub == 0x42 and proto == 1:
            return classes.adb(dev, p, iface, info)
        if cls == 0xFE and sub == 3:
            return classes.usbtmc(dev, p, iface, info)
        if cls == 0x0B:
            return classes.ccid(dev, p, iface, info)
        if cls == 0xE0 and sub == 1 and proto == 1:
            return classes.bluetooth(dev, p, iface, info)
        if cls == 0x0A and _network_kind(dev):
            return classes.network(dev, p, iface, info)
    elif data:
        if data[:4] in (b"USBC", b"USBS") and len(data) in (13, 31):
            return msc.decode(dev, p, iface, info)
        if len(data) >= 24:
            r = classes.adb(dev, p, iface, info)
            if r:
                return r
    return serial.payload(dev, _view(session, p, dev), iface, info)


def decode(session, p, dev):
    try:
        if p.transfer == 2:
            return _control(dev, p)
        if p.transfer in (1, 3):
            return _data(session, dev, p)
    except Exception:
        return None
    return None
