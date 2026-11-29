import re
import uuid
import zlib

from .checks import crc8, crc8_maxim, crc16_ccitt, crc16_kermit, crc16_modbus

HEX_TOKEN = re.compile(r"\?\?|[0-9a-fA-F]{2}")
CHECK_NAMES = "sum8|nsum8|xor8|crc8|crc8maxim|sum16|crc16|crc16ccitt|crc16xmodem|crc16kermit|crc32|len|len16|len16be"
DYN_NAMES = "wvalue|wvaluebe|windex|windexbe|wlength|wvaluelo|wvaluehi|windexlo|windexhi|time32|time32be|ms32|ms32be|us64|bcdtime|bcddate|timetext|counter8|counter16|counter16be|counter32|counter32be|rand|echo|xor|add|reqsum16|reqsum8|reqnsum8|reqxor8|reqcrc8maxim|reqcrc8|reqcrc16ccitt|reqcrc16xmodem|reqcrc16kermit|reqcrc16|reqcrc32"
GROUP_TOKEN = re.compile(r"\$(\d)|\{(" + CHECK_NAMES + r")(?::(\d+))?\}|\{(" + DYN_NAMES + r")(?::([^{}]*))?\}")


def new_id():
    return uuid.uuid4().hex[:10]


def parse_text(s, encoding="utf-8"):
    out = bytearray()
    lit = []

    def flush():
        if lit:
            out.extend("".join(lit).encode(encoding, errors="replace"))
            lit.clear()

    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            d = s[i + 1]
            simple = {"r": 13, "n": 10, "t": 9, "0": 0, "e": 27, "\\": 92, "$": 36, "{": 123, "}": 125}
            if d in simple:
                flush()
                out.append(simple[d])
                i += 2
                continue
            if d == "x" and i + 3 < n + 1 and re.fullmatch(r"[0-9a-fA-F]{2}", s[i + 2:i + 4] or ""):
                flush()
                out.append(int(s[i + 2:i + 4], 16))
                i += 4
                continue
        lit.append(c)
        i += 1
    flush()
    return bytes(out)


def parse_hex(s):
    cleaned = re.sub(r"0x", "", s, flags=re.I)
    cleaned = re.sub(r"[^0-9a-fA-F]", "", cleaned)
    if len(cleaned) % 2:
        raise ValueError("Ungerade Anzahl Hex-Zeichen")
    return bytes.fromhex(cleaned)


def escape_text(data, encoding="utf-8"):
    try:
        s = data.decode(encoding)
    except UnicodeDecodeError:
        s = None
    out = []
    if s is None:
        for b in data:
            out.append(_esc_char(chr(b)) if 0x20 <= b < 0x7F or b in (9, 10, 13) else f"\\x{b:02X}")
        return "".join(out)
    for ch in s:
        if ch.isprintable() or ch in "\r\n\t":
            out.append(_esc_char(ch))
        else:
            for b in ch.encode(encoding):
                out.append(f"\\x{b:02X}")
    return "".join(out)


def _esc_char(ch):
    return {"\\": "\\\\", "\r": "\\r", "\n": "\\n", "\t": "\\t", "$": "\\$", "{": "\\{"}.get(ch, ch)


def hex_regex(pattern):
    cleaned = re.sub(r"0x", "", pattern, flags=re.I)
    tokens = HEX_TOKEN.findall(cleaned)
    rest = HEX_TOKEN.sub("", cleaned)
    if re.search(r"[0-9a-fA-F?]", rest):
        raise ValueError("Ungültiges Hex-Muster")
    return b"".join(b"." if t == "??" else re.escape(bytes([int(t, 16)])) for t in tokens)


def compile_pattern(fmt, mode, pattern, encoding):
    if fmt == "hex":
        body = hex_regex(pattern)
    elif mode == "regex":
        body = pattern.encode(encoding)
    else:
        body = re.escape(parse_text(pattern, encoding))
    rx = re.compile(body, re.DOTALL)
    if mode == "exact":
        return lambda d: rx.fullmatch(d)
    if mode == "prefix":
        return lambda d: rx.match(d)
    return lambda d: rx.search(d)


def _check(name, data):
    if name == "sum8":
        return bytes([sum(data) & 0xFF])
    if name == "nsum8":
        return bytes([(-sum(data)) & 0xFF])
    if name == "xor8":
        x = 0
        for b in data:
            x ^= b
        return bytes([x])
    if name == "crc8":
        return bytes([crc8(data)])
    if name == "crc8maxim":
        return bytes([crc8_maxim(data)])
    if name == "sum16":
        return (sum(data) & 0xFFFF).to_bytes(2, "big")
    if name == "crc16":
        return crc16_modbus(data).to_bytes(2, "little")
    if name == "crc16ccitt":
        return crc16_ccitt(data).to_bytes(2, "big")
    if name == "crc16xmodem":
        return crc16_ccitt(data, 0).to_bytes(2, "big")
    if name == "crc16kermit":
        return crc16_kermit(data).to_bytes(2, "little")
    if name == "crc32":
        return (zlib.crc32(data) & 0xFFFFFFFF).to_bytes(4, "little")
    return b""


CHECK_WIDTH = {"sum8": 1, "nsum8": 1, "xor8": 1, "crc8": 1, "crc8maxim": 1, "sum16": 2, "crc16": 2, "crc16ccitt": 2,
               "crc16xmodem": 2, "crc16kermit": 2, "crc32": 4, "len": 1, "len16": 2, "len16be": 2}


def _bcd(v):
    return ((v // 10) << 4) | (v % 10)


def _dynamic(name, arg, whole, encoding, state, ctx=None):
    import os
    import time as _t
    if name.startswith(("wvalue", "windex", "wlength")):
        c = ctx or {}
        key = "wValue" if name.startswith("wvalue") else "wIndex" if name.startswith("windex") else "wLength"
        v = int(c.get(key, 0)) & 0xFFFF
        if name.endswith("lo"):
            return bytes([v & 0xFF])
        if name.endswith("hi"):
            return bytes([v >> 8])
        return v.to_bytes(2, "big" if name.endswith("be") else "little")
    now = _t.time()
    if name in ("time32", "time32be"):
        return (int(now) & 0xFFFFFFFF).to_bytes(4, "big" if name.endswith("be") else "little")
    if name in ("ms32", "ms32be"):
        return (int(now * 1000) & 0xFFFFFFFF).to_bytes(4, "big" if name.endswith("be") else "little")
    if name == "us64":
        return (int(now * 1e6) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
    if name == "bcdtime":
        t = _t.localtime(now)
        return bytes([_bcd(t.tm_hour), _bcd(t.tm_min), _bcd(t.tm_sec)])
    if name == "bcddate":
        t = _t.localtime(now)
        return bytes([_bcd(t.tm_mday), _bcd(t.tm_mon), _bcd(t.tm_year % 100)])
    if name == "timetext":
        return _t.strftime(arg or "%H:%M:%S", _t.localtime(now)).encode(encoding, errors="replace")
    if name.startswith("counter"):
        width = {"counter8": 1, "counter16": 2, "counter16be": 2, "counter32": 4, "counter32be": 4}[name]
        parts = (arg or "").split(":")
        start = int(parts[0], 0) if parts and parts[0] else 0
        step = int(parts[1], 0) if len(parts) > 1 and parts[1] else 1
        key = "c:" + name + ":" + (arg or "")
        st = state if state is not None else {}
        v = st.get(key, start)
        st[key] = v + step
        return (v & ((1 << (8 * width)) - 1)).to_bytes(width, "big" if name.endswith("be") else "little")
    if name == "rand":
        return os.urandom(max(1, min(256, int(arg or 4, 0))))
    if name in ("echo", "xor", "add"):
        src = whole or b""
        parts = (arg or "").split(":")
        off = int(parts[0], 0) if parts and parts[0] else 0
        ln = int(parts[1], 0) if len(parts) > 1 and parts[1] else max(0, len(src) - off)
        chunk = src[off:off + ln]
        if name == "echo":
            return chunk
        key = parse_hex(parts[2]) if len(parts) > 2 and parts[2] else b"\x00"
        if not key:
            key = b"\x00"
        if name == "xor":
            return bytes(b ^ key[i % len(key)] for i, b in enumerate(chunk))
        return bytes((b + key[i % len(key)]) & 0xFF for i, b in enumerate(chunk))
    if name.startswith("req"):
        base = name[3:]
        if base in CHECK_WIDTH and base not in ("len", "len16", "len16be"):
            src = whole or b""
            parts = (arg or "").split(":")
            off = int(parts[0], 0) if parts and parts[0] else 0
            ln = int(parts[1], 0) if len(parts) > 1 and parts[1] else max(0, len(src) - off)
            return _check(base, src[off:off + ln])
    return b""


def render(fmt, template, match, encoding, whole=None, state=None, ctx=None):
    groups = []
    if match is not None and hasattr(match, "group"):
        groups = [match.group(0)] + [g or b"" for g in match.groups()]
    if whole is not None:
        groups = [whole] + groups[1:]
    segs = []
    pos = 0
    for m in GROUP_TOKEN.finditer(template):
        if m.start() > 0 and template[m.start() - 1] == "\\":
            continue
        segs.append(("lit", _literal(fmt, template[pos:m.start()], encoding)))
        if m.group(1) is not None:
            k = int(m.group(1))
            segs.append(("lit", groups[k] if k < len(groups) else b""))
        elif m.group(2) is not None:
            segs.append(("fn", m.group(2), int(m.group(3) or 0)))
        else:
            segs.append(("lit", _dynamic(m.group(4), m.group(5), whole, encoding, state, ctx)))
        pos = m.end()
    segs.append(("lit", _literal(fmt, template[pos:], encoding)))
    total = sum(len(sg[1]) if sg[0] == "lit" else CHECK_WIDTH[sg[1]] for sg in segs)
    out = bytearray()
    for sg in segs:
        if sg[0] == "lit":
            out += sg[1]
        elif sg[1] == "len":
            out.append((total - sg[2]) & 0xFF)
        elif sg[1] == "len16":
            out += ((total - sg[2]) & 0xFFFF).to_bytes(2, "little")
        elif sg[1] == "len16be":
            out += ((total - sg[2]) & 0xFFFF).to_bytes(2, "big")
        else:
            out += _check(sg[1], bytes(out[sg[2]:]))
    return bytes(out)


def _literal(fmt, s, encoding):
    if not s:
        return b""
    return parse_hex(s) if fmt == "hex" else parse_text(s, encoding)


def _key_part(spec):
    src, field = spec.split(":", 1)
    field = field.strip()
    fl = "windex" if field.lower().startswith("wi") else "data" if field.lower() == "data" else "wvalue"
    if src == "self":
        return ("self", fl)
    bm, req = src.split("/")
    return (_opt_int(bm), _opt_int(req), fl)


def _key_value(part, setup, last_ctl):
    bm, req, wv, wi, wl = setup
    if part[0] == "self":
        return f"{(wi if part[1] == 'windex' else wv):04X}"
    prev = last_ctl.get((part[0], part[1]))
    if prev is None:
        return "-"
    pwv, pwi, pdata = prev
    if part[2] == "data":
        return pdata.hex().upper()
    return f"{(pwi if part[2] == 'windex' else pwv):04X}"


def _opt_int(v):
    if v is None or v == "":
        return None
    if isinstance(v, str):
        v = v.strip()
        return int(v, 16) if v.lower().startswith("0x") else int(v)
    return int(v)


class Rule:
    def __init__(self, d, encoding):
        self.id = d.get("id") or new_id()
        self.name = d.get("name") or ""
        self.enabled = d.get("enabled", True)
        self.kind = d.get("kind", "data")
        m = d.get("match") or {}
        self.fmt = m.get("format", "text")
        self.mode = m.get("mode", "exact")
        self.pattern = m.get("pattern", "")
        self.ep = _opt_int(m.get("ep"))
        c = d.get("control") or {}
        self.bm = _opt_int(c.get("bmRequestType"))
        self.req = _opt_int(c.get("bRequest"))
        self.wvalue = _opt_int(c.get("wValue"))
        self.windex = _opt_int(c.get("wIndex"))
        r = d.get("response") or {}
        self.rfmt = r.get("format", "text")
        self.rdata = r.get("data", "")
        self.delay = max(0, int(r.get("delay") or 0))
        self.rep = _opt_int(r.get("ep"))
        self.stall = bool(r.get("stall"))
        self.encoding = encoding
        self.state = {}
        self.error = None
        self._fn = None
        mem = d.get("memory")
        self.memory = None
        if mem and self.kind == "control":
            try:
                key = mem.get("key")
                if not key:
                    addr = "wIndex" if (mem.get("address") or "wValue").lower().startswith("wi") else "wValue"
                    key = []
                    sel = mem.get("selector")
                    if sel:
                        key.append(f"{sel.get('bmRequestType')}/{sel.get('bRequest')}:{'wIndex' if (sel.get('field') or 'wValue').lower().startswith('wi') else 'wValue'}")
                    key.append("self:" + addr)
                cells = {str(k).upper(): parse_hex(v) for k, v in (mem.get("cells") or {}).items()}
                self.memory = {"key": [_key_part(k) for k in key], "default": parse_hex(mem.get("default", "")), "cells": cells}
            except (ValueError, TypeError) as ex:
                self.error = f"Speichertabelle: {ex}"
        try:
            if self.kind == "data" or (self.kind == "control" and self.pattern and not self.memory):
                self._fn = compile_pattern(self.fmt, self.mode, self.pattern, encoding)
            render(self.rfmt, self.rdata, None, encoding, b"", {})
        except (ValueError, re.error) as ex:
            self.error = str(ex)

    def match_data(self, ep, data):
        if not self.enabled or self.error or self.kind != "data" or self._fn is None:
            return None
        if self.ep is not None and self.ep != ep:
            return None
        if self.pattern == "" and self.mode != "regex":
            return None
        return self._fn(data)

    def mem_response(self, setup, last_ctl=None):
        if not self.memory:
            return None
        key = ":".join(_key_value(part, setup, last_ctl or {}) for part in self.memory["key"])
        v = self.memory["cells"].get(key)
        return (v, True) if v is not None else (self.memory["default"], False)

    def mem_key(self, setup, last_ctl=None):
        return ":".join(_key_value(part, setup, last_ctl or {}) for part in self.memory["key"]) if self.memory else ""

    def match_control(self, setup, data):
        if not self.enabled or self.error or self.kind != "control":
            return None
        bm, req, wv, wi, _ = setup
        if self.bm is not None and self.bm != bm:
            return None
        if self.req is not None and self.req != req:
            return None
        if self.memory:
            return True
        if self.wvalue is not None and self.wvalue != wv:
            return None
        if self.windex is not None and self.windex != wi:
            return None
        if self._fn is not None:
            return self._fn(data)
        return True

    def response(self, match, whole=None, ctx=None):
        return render(self.rfmt, self.rdata, match, self.encoding, whole, self.state, ctx)
