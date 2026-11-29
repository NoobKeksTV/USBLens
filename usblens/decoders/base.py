import struct

from ..emu.checks import crc8, crc8_maxim, crc16_ccitt, crc16_kermit, crc16_modbus


class Result:
    __slots__ = ("proto", "summary", "fields", "title")

    def __init__(self, proto, summary, fields=None, title=None):
        self.proto = proto
        self.summary = summary
        self.fields = fields or []
        self.title = title


def u16(b, o=0):
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o=0):
    return struct.unpack_from("<I", b, o)[0]


def be16(b, o=0):
    return struct.unpack_from(">H", b, o)[0]


def be32(b, o=0):
    return struct.unpack_from(">I", b, o)[0]


def size_text(n):
    for unit, f in (("TB", 1 << 40), ("GB", 1 << 30), ("MB", 1 << 20), ("KB", 1 << 10)):
        if n >= f:
            return f"{n / f:.1f} {unit}".replace(".", ",")
    return f"{n} B"


def ascii_field(b):
    return b.decode("ascii", errors="replace").strip(" \0")
