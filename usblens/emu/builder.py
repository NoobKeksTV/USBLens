import struct

SPEEDS = {"low": 1, "full": 2, "high": 3}


def _hex(b):
    return b.hex() if b else ""


def build(profile):
    d = profile["descriptors"]
    dev = bytearray(bytes.fromhex(d["device"]))
    if len(dev) < 18:
        raise ValueError("Device-Deskriptor fehlt oder ist zu kurz")
    configs = [bytes.fromhex(c) for c in d.get("configurations") or [] if c]
    if not configs:
        raise ValueError("Configuration-Deskriptor fehlt")
    strings = {int(k): v for k, v in (d.get("strings") or {}).items()}
    struct.pack_into("<HHH", dev, 8, int(profile.get("vid", 0)) & 0xFFFF, int(profile.get("pid", 0)) & 0xFFFF,
                     int(profile.get("bcdDevice", 0x0100)) & 0xFFFF)
    used = set(strings)
    for off, field in ((14, "manufacturer"), (15, "product"), (16, "serial")):
        val = profile.get(field)
        if val:
            idx = dev[off] or next(i for i in range(1, 255) if i not in used)
            used.add(idx)
            strings[idx] = val
            dev[off] = idx
        else:
            dev[off] = 0
    speed = SPEEDS.get(profile.get("speed", "full"), 2)
    if speed == 3 and dev[2] == 0x10 and dev[3] == 0x01:
        dev[2], dev[3] = 0x00, 0x02
    extra = {}
    for k, v in (d.get("extra") or {}).items():
        parts = k.split(":")
        t, i = int(parts[0]), int(parts[1])
        w = int(parts[2]) if len(parts) > 2 and parts[2] != "" else None
        extra[(t, i, w)] = bytes.fromhex(v)
    langids = d.get("langids") or [0x0409]
    return {"device": bytes(dev), "configs": configs, "strings": strings, "extra": extra, "speed": speed, "langids": langids}
