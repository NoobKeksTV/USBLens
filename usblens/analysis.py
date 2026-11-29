import zlib
from collections import Counter, OrderedDict

from . import usb
from .decoders.base import crc8, crc8_maxim, crc16_ccitt, crc16_kermit, crc16_modbus


def _sum8(d):
    return sum(d) & 0xFF


def _xor8(d):
    x = 0
    for b in d:
        x ^= b
    return x


CHECKS = [
    ("Summe 8 Bit", 1, lambda d: bytes([_sum8(d)])),
    ("Summe 8 Bit, negiert (Zweierkomplement)", 1, lambda d: bytes([(-_sum8(d)) & 0xFF])),
    ("Summe 8 Bit, invertiert", 1, lambda d: bytes([~_sum8(d) & 0xFF])),
    ("XOR 8 Bit", 1, lambda d: bytes([_xor8(d)])),
    ("CRC-8 (Poly 0x07)", 1, lambda d: bytes([crc8(d)])),
    ("CRC-8/Maxim (Dallas 1-Wire)", 1, lambda d: bytes([crc8_maxim(d)])),
    ("Summe 16 Bit (Big Endian)", 2, lambda d: (sum(d) & 0xFFFF).to_bytes(2, "big")),
    ("Summe 16 Bit (Little Endian)", 2, lambda d: (sum(d) & 0xFFFF).to_bytes(2, "little")),
    ("CRC-16/Modbus", 2, lambda d: crc16_modbus(d).to_bytes(2, "little")),
    ("CRC-16/CCITT-FALSE (BE)", 2, lambda d: crc16_ccitt(d).to_bytes(2, "big")),
    ("CRC-16/CCITT-FALSE (LE)", 2, lambda d: crc16_ccitt(d).to_bytes(2, "little")),
    ("CRC-16/XMODEM", 2, lambda d: crc16_ccitt(d, 0).to_bytes(2, "big")),
    ("CRC-16/Kermit", 2, lambda d: crc16_kermit(d).to_bytes(2, "little")),
    ("CRC-32 (LE)", 4, lambda d: (zlib.crc32(d) & 0xFFFFFFFF).to_bytes(4, "little")),
    ("CRC-32 (BE)", 4, lambda d: (zlib.crc32(d) & 0xFFFFFFFF).to_bytes(4, "big")),
]

FRAMES = {0x02: "STX (0x02)", 0x7E: "HDLC-Flag (0x7E)", 0xC0: "SLIP-END (0xC0)", 0x55: "0x55", 0xAA: "0xAA", 0x5A: "0x5A", 0xA5: "0xA5", 0x3A: "':'", 0x24: "'$'", 0x1B: "ESC (0x1B)", 0x68: "0x68 (M-Bus/IEC)"}
ENDS = {0x03: "ETX (0x03)", 0x0D: "CR (0x0D)", 0x0A: "LF (0x0A)", 0x7E: "HDLC-Flag (0x7E)", 0xC0: "SLIP-END (0xC0)", 0x3B: "';'", 0x00: "0x00 (evtl. COBS)", 0x16: "0x16 (M-Bus)", 0x04: "EOT (0x04)"}


def _pct(a, b):
    return round(100 * a / b) if b else 0


def detect_checksums(msgs):
    res = []
    cand = [m for m in msgs if len(m) >= 3]
    if len(cand) < 3:
        return res
    for name, width, fn in CHECKS:
        for skip_start, skip_label in ((0, ""), (1, " ohne erstes Byte"), (2, " ohne die ersten 2 Bytes")):
            for skip_end, end_label in ((0, ""), (1, ", vor dem Endbyte")):
                ok = 0
                tested = 0
                for m in cand:
                    if len(m) < width + skip_start + skip_end + 1:
                        continue
                    tested += 1
                    end = len(m) - skip_end
                    body = m[skip_start:end - width]
                    if fn(body) == m[end - width:end]:
                        ok += 1
                if tested >= 3 and ok / tested >= 0.9:
                    res.append({"name": name + skip_label + end_label, "width": width, "start": skip_start, "endSkip": skip_end, "pct": _pct(ok, tested), "n": tested})
        if res and res[-1]["pct"] == 100:
            pass
    res.sort(key=lambda r: (-r["pct"], -r["width"], r["start"] + r["endSkip"]))
    seen = set()
    out = []
    for r in res:
        key = (r["width"], r["start"], r["endSkip"])
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    return out[:4]


def detect_length(msgs):
    res = []
    cand = [m for m in msgs if len(m) >= 3]
    if len(cand) < 3 or len(set(len(m) for m in cand)) < 2:
        return res
    for pos in range(0, 4):
        for delta in range(-6, 7):
            for width, order in ((1, None), (2, "little"), (2, "big")):
                ok = tested = 0
                for m in cand:
                    if len(m) < pos + width:
                        continue
                    tested += 1
                    v = m[pos] if width == 1 else int.from_bytes(m[pos:pos + width], order)
                    if v == len(m) + delta:
                        ok += 1
                if tested >= 3 and ok / tested >= 0.95:
                    rel = "Gesamtlänge" if delta == 0 else f"Gesamtlänge {delta:+d}"
                    res.append({"pos": pos, "width": width, "order": order, "delta": delta, "pct": _pct(ok, tested),
                                "text": f"Byte {pos}{'–' + str(pos + 1) if width == 2 else ''}{' (' + ('LE' if order == 'little' else 'BE') + ')' if width == 2 else ''} = {rel}"})
    res.sort(key=lambda r: (-r["pct"], abs(r["delta"]), r["pos"], r["width"]))
    return res[:3]


def lead_constant(msgs):
    if not msgs:
        return 0
    n = 0
    for pos in range(4):
        vals = Counter(m[pos] for m in msgs if len(m) > pos)
        if not vals:
            break
        top, c = vals.most_common(1)[0]
        if c / len(msgs) >= 0.95:
            n += 1
        else:
            break
    return n


def matrix(msgs, limit=60):
    rows = msgs[:limit]
    width = max((len(m) for m in rows), default=0)
    cols = []
    for pos in range(min(width, 128)):
        vals = [m[pos] for m in rows if len(m) > pos]
        c = Counter(vals)
        if len(c) == 1:
            kind = "const"
        elif len(c) <= 4:
            kind = "few"
        else:
            kind = "var"
        cols.append({"kind": kind, "distinct": len(c), "min": min(vals), "max": max(vals), "top": [f"{v:02X}" for v, _ in c.most_common(4)]})
    return {"rows": [m[:128].hex() for m in rows], "cols": cols}


def text_key(m):
    s = m.decode("utf-8", "replace").strip()
    out = ""
    for ch in s:
        if ch.isalpha() or ch in "*:+$#_?":
            out += ch
            if ch == "?" or len(out) >= 16:
                break
        else:
            break
    return out or s[:4]


def analyze_direction(msgs):
    datas = [m[4] for m in msgs]
    n = len(datas)
    if not n:
        return None
    lens = Counter(len(d) for d in datas)
    text = sum(1 for d in datas if usb.is_mostly_text(d))
    is_text = text / n >= 0.7
    findings = []
    lead = 0 if is_text else lead_constant(datas)
    if lead:
        b = datas[0][0]
        findings.append({"kind": "start", "text": f"Beginnt immer mit {' '.join(f'{x:02X}' for x in datas[0][:lead])}" + (f" – typisch für {FRAMES[b]}" if b in FRAMES else "")})
    ends = Counter(d[-1] for d in datas)
    eb, ec = ends.most_common(1)[0]
    if ec / n >= 0.9 and n >= 3:
        findings.append({"kind": "end", "text": f"Endet {'immer' if ec == n else 'fast immer'} mit {eb:02X}" + (f" – {ENDS[eb]}" if eb in ENDS else "")})
    checks = [] if is_text else detect_checksums(datas)
    for c in checks:
        findings.append({"kind": "checksum", "text": f"Prüfsumme {c['name']} in den letzten {c['width']} Byte(s) – passt bei {c['pct']} % von {c['n']}", "check": c})
    lengths = [] if is_text else detect_length(datas)
    for l in lengths:
        findings.append({"kind": "length", "text": f"Längenfeld: {l['text']} – passt bei {l['pct']} %", "length": l})
    if is_text:
        findings.append({"kind": "text", "text": f"Textprotokoll ({_pct(text, n)} % lesbarer Text)"})
    elif text:
        findings.append({"kind": "text", "text": f"{_pct(text, n)} % der Nachrichten sind Text"})
    if len(lens) == 1:
        findings.append({"kind": "size", "text": f"Feste Nachrichtenlänge {datas[0].__len__()} Bytes"})

    groups = OrderedDict()
    for m in msgs:
        d = m[4]
        key = ("t:" + text_key(d)) if is_text else ("h:" + d[:lead + 1].hex())
        g = groups.get(key)
        if g is None:
            g = groups[key] = {"key": key[2:], "text": is_text, "count": 0, "lengths": Counter(), "first": m[0], "items": []}
        g["count"] += 1
        g["lengths"][len(d)] += 1
        if len(g["items"]) < 60:
            g["items"].append(d)
    glist = sorted(groups.values(), key=lambda g: -g["count"])[:80]
    out_groups = []
    for g in glist:
        out_groups.append({
            "key": g["key"], "text": g["text"], "count": g["count"], "first": g["first"],
            "lengths": [[k, v] for k, v in g["lengths"].most_common(5)],
            "example": g["items"][0][:64].hex(),
            "matrix": matrix(g["items"]),
        })
    return {
        "count": n,
        "bytes": sum(len(d) for d in datas),
        "lengths": [[k, v] for k, v in lens.most_common(8)],
        "textPct": _pct(text, n),
        "isText": is_text,
        "lead": lead,
        "findings": findings,
        "checks": checks,
        "lengthFields": lengths,
        "groups": out_groups,
        "matrix": matrix(datas),
    }


def collect(session, dev_key, ep=None):
    msgs = []
    for p in session.packets:
        if p.transfer not in (1, 3) or not p.payload:
            continue
        if f"{p.bus}.{p.device}" != dev_key:
            continue
        if p.ep_in != p.from_device:
            continue
        if ep is not None and p.endpoint != ep:
            continue
        d = session.effective(p)
        if d:
            msgs.append((p.index, session.rel(p.ts), 1 if p.from_device else 0, p.endpoint, d))
    return msgs


def merge_by_terminator(msgs, term):
    if not term:
        return msgs
    out = []
    bufs = {}
    for idx, t, o, ep, d in msgs:
        key = (o, ep)
        b = bufs.get(key)
        if b is None:
            b = bufs[key] = [idx, t, bytearray()]
        b[2] += d
        while True:
            k = b[2].find(term)
            if k < 0:
                break
            out.append((b[0], b[1], o, ep, bytes(b[2][:k + len(term)])))
            del b[2][:k + len(term)]
            b[0], b[1] = idx, t
    for (o, ep), (idx, t, rest) in bufs.items():
        if rest:
            out.append((idx, t, o, ep, bytes(rest)))
    out.sort(key=lambda m: m[0])
    return out


def pairs(msgs, limit=150):
    table = OrderedDict()
    cur = None
    for idx, t, o, ep, d in msgs:
        if o == 0:
            if cur:
                table.setdefault(cur[0], {"first": cur[1], "count": 0, "resp": Counter()})
                e = table[cur[0]]
                e["count"] += 1
                e["resp"][bytes(cur[2])] += 1
            cur = [d, idx, bytearray()]
        elif cur is not None:
            cur[2] += d
    if cur:
        e = table.setdefault(cur[0], {"first": cur[1], "count": 0, "resp": Counter()})
        e["count"] += 1
        e["resp"][bytes(cur[2])] += 1
    rows = sorted(table.items(), key=lambda kv: -kv[1]["count"])[:limit]
    return [{
        "req": req[:256].hex(), "count": e["count"], "first": e["first"],
        "responses": [[r[:256].hex(), c] for r, c in e["resp"].most_common(4)],
        "variants": len(e["resp"]),
    } for req, e in rows]


def control_pairs(session, dev_key, limit=200):
    table = OrderedDict()
    dev = session.devices.get(dev_key)
    for p in session.packets:
        if p.transfer != 2 or not p.from_device or p.setup is None:
            continue
        if f"{p.bus}.{p.device}" != dev_key:
            continue
        s = p.setup
        if s["type"] == "Standard":
            continue
        req = session.packets[p.request] if p.request is not None else None
        out_data = req.payload if req is not None and s["direction"] == "out" else b""
        key = (s["bmRequestType"], s["bRequest"], s["wValue"], s["wIndex"], bytes(out_data))
        e = table.get(key)
        if e is None:
            e = table[key] = {"first": p.request if p.request is not None else p.index, "count": 0, "resp": Counter(), "errors": 0, "name": usb.request_name(s, dev)}
        e["count"] += 1
        if p.status != 0:
            e["errors"] += 1
            e["resp"][f"STALL/Fehler: {usb.status_name(p.status)}".encode()] += 1
        else:
            e["resp"][bytes(p.payload)] += 1
    rows = sorted(table.items(), key=lambda kv: kv[1]["first"])[:limit]
    return [{
        "bm": k[0], "req": k[1], "wValue": k[2], "wIndex": k[3], "dir": "in" if k[0] & 0x80 else "out",
        "type": ("Standard", "Class", "Vendor", "Reserved")[(k[0] >> 5) & 3], "name": e["name"],
        "data": k[4][:256].hex(), "count": e["count"], "first": e["first"], "errors": e["errors"],
        "responses": [[r[:256].hex(), c] for r, c in e["resp"].most_common(4)], "variants": len(e["resp"]),
    } for k, e in rows]


def analyze(session, dev_key, ep=None, terminator=b""):
    msgs = collect(session, dev_key, ep)
    msgs = merge_by_terminator(msgs, terminator)
    out_msgs = [m for m in msgs if m[2] == 0]
    in_msgs = [m for m in msgs if m[2] == 1]
    eps = Counter(m[3] for m in msgs)
    dev = session.devices.get(dev_key)
    return {
        "device": dev.to_dict() if dev else None,
        "messages": len(msgs),
        "endpoints": [[e, c] for e, c in sorted(eps.items())],
        "out": analyze_direction(out_msgs),
        "in": analyze_direction(in_msgs),
        "pairs": pairs(msgs),
        "control": control_pairs(session, dev_key),
        "commands": control_commands(session, dev_key),
        "memory": memory_maps(session, dev_key),
        "dynamics": dynamics(session, dev_key, ep, terminator),
        "crypto": challenge_response(session, dev_key),
        "formulas": formulas(session, dev_key),
    }


def _exchanges(session, dev_key, ep=None, terminator=b""):
    msgs = merge_by_terminator(collect(session, dev_key, ep), terminator)
    ts = {p.index: p.ts for p in session.packets} if msgs else {}
    out = []
    cur = None
    for idx, t, o, e, d in msgs:
        if o == 0:
            if cur:
                out.append(cur)
            cur = {"kind": "data", "req": d, "ts": ts.get(idx, 0), "resp": bytearray(), "rts": None, "first": idx}
        elif cur is not None:
            if cur["rts"] is None:
                cur["rts"] = ts.get(idx, 0)
            cur["resp"] += d
    if cur:
        out.append(cur)
    rev = []
    last_in = None
    prev = None
    for idx, t, o, e, d in msgs:
        if o == 1:
            last_in = (d, ts.get(idx, 0), idx) if prev != 0 else None
        elif last_in is not None:
            rev.append({"kind": "rev", "req": last_in[0], "ts": last_in[1], "resp": d, "rts": ts.get(idx, 0), "first": last_in[2]})
            last_in = None
        prev = o
    for p in session.packets:
        if p.transfer != 2 or not p.from_device or p.setup is None or f"{p.bus}.{p.device}" != dev_key:
            continue
        s = p.setup
        if s["type"] == "Standard" or s["direction"] != "in" or p.status != 0:
            continue
        req = struct_setup(s)
        out.append({"kind": "control", "req": req, "ts": p.ts - (p.latency or 0), "resp": p.payload, "rts": p.ts,
                    "first": p.request if p.request is not None else p.index,
                    "label": f"{usb.request_name(s, session.devices.get(dev_key))} wValue 0x{s['wValue']:04X} wIndex 0x{s['wIndex']:04X}"})
    return out, rev


def struct_setup(s):
    return bytes([s["bmRequestType"], s["bRequest"]]) + s["wValue"].to_bytes(2, "little") + s["wIndex"].to_bytes(2, "little")


def _fields(resps):
    n = min(len(r) for r in resps)
    var = [len(set(r[i] for r in resps)) > 1 for i in range(n)]
    fields = []
    i = 0
    while i < n:
        if var[i]:
            j = i
            while j + 1 < n and (var[j + 1] or (j + 2 < n and var[j + 2])):
                j += 1
            fields.append((i, j + 1))
            i = j + 1
        else:
            i += 1
    return fields


def _linfit(xs, ys):
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    vx = sum((x - mx) ** 2 for x in xs)
    if vx == 0:
        return None
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / vx
    off = my - slope * mx
    err = max(abs(y - (slope * x + off)) for x, y in zip(xs, ys))
    return slope, off, err


def _is_bcd(b):
    return all((x >> 4) < 10 and (x & 0x0F) < 10 for x in b)


def _bcdv(x):
    return (x >> 4) * 10 + (x & 0x0F)


def _rng(start, w):
    return f"{start}" if w == 1 else f"{start}–{start + w - 1}"


def classify_fields(samples, times, fields):
    var = set()
    for a, b in fields:
        var |= set(range(a, b))
    lo = min(a for a, _ in fields)
    hi = max(b for _, b in fields)
    cands = classify_field(samples, times, lo, hi, var)
    best = []
    covered = set()
    for r in sorted(cands, key=lambda r: -r["score"]):
        span = set(range(r["pos"], r["pos"] + r["width"]))
        if span & covered or not span & var:
            continue
        covered |= span
        best.append(r)
    for a, b in fields:
        rest = [i for i in range(a, b) if i not in covered]
        if not rest:
            continue
        a2, b2 = rest[0], rest[-1] + 1
        best += fallback_field(samples, a2, b2)
    best.sort(key=lambda r: r["pos"])
    return best


def fallback_field(samples, off, end):
    width = end - off
    chunk = [x[off:end] for x in samples]
    distinct = len(set(chunk))
    if distinct == len(chunk) and width >= 4 and len(set(b2 for c in chunk for b2 in c)) / min(256, width * len(chunk)) > 0.6:
        return [{"kind": "random", "pos": off, "width": width, "text": f"Byte {_rng(off, width)}: jedes Mal anders und ohne Muster – vermutlich Zufallswert/Nonce oder verschlüsselt", "hint": f"{{rand:{width}}}", "score": 1}]
    vals = sorted(set(chunk))
    return [{"kind": "value", "pos": off, "width": width, "text": f"Byte {_rng(off, width)}: {distinct} verschiedene Werte (z. B. {', '.join(v.hex(' ').upper() for v in vals[:3])}) – vermutlich Mess- oder Zustandswert", "hint": None, "score": 0}]


def classify_field(samples, times, off, end, var=None):
    import time as _t
    n = min(len(x) for x in samples)
    res = []
    for w in (1, 2, 4, 8):
        for order in (("little", "big") if w > 1 else ("big",)):
            for start in range(max(0, off - w + 1), min(end, n - w + 1)):
                vals = [int.from_bytes(x[start:start + w], order) for x in samples]
                if len(set(vals)) < 3:
                    continue
                ol = "" if w == 1 else (" LE" if order == "little" else " BE")
                diffs = [b2 - a2 for a2, b2 in zip(vals, vals[1:])]
                common = Counter(diffs).most_common(1)[0]
                fit = _linfit(times, vals)
                timed = False
                if fit:
                    slope, o, err = fit
                    for unit, factor, ph in (("Sekunden", 1, "time32"), ("Millisekunden", 1000, "ms32"), ("Mikrosekunden", 1e6, None)):
                        if abs(slope - factor) / factor < 0.03 and err <= max(1.5, factor * 0.05):
                            unix = unit == "Sekunden" and abs(vals[-1] - times[-1]) < 3 * 86400
                            text = f"Zeitwert in Byte {_rng(start, w)}{ol}: läuft mit der Uhr in {unit}"
                            if unix:
                                text += f" – Unix-Zeit, Abweichung zur PC-Uhr {int(vals[-1] - times[-1])} s"
                            res.append({"kind": "time", "pos": start, "width": w, "text": text,
                                        "hint": (f"{{{ph}{'be' if order == 'big' else ''}}}" if ph and w == 4 else None), "score": 5 + w + (3 if unix else 0)})
                            timed = True
                if not timed and common[0] != 0 and common[1] >= 0.8 * len(diffs) and len(diffs) >= 2:
                    ph = {(1, "big"): "counter8", (2, "little"): "counter16", (2, "big"): "counter16be", (4, "little"): "counter32", (4, "big"): "counter32be"}.get((w, order))
                    res.append({"kind": "counter", "pos": start, "width": w,
                                "text": f"Zähler in Byte {_rng(start, w)}{ol}: steigt pro Anfrage um {common[0]}",
                                "hint": f"{{{ph}:{vals[-1] + common[0]}:{common[0]}}}" if ph else None, "score": 3 + w + (2 if abs(common[0]) == 1 else 0)})
    for start in range(max(0, off - 2), min(end, n - 2)):
        trip = [x[start:start + 3] for x in samples]
        if len(set(trip)) < 2 or not all(_is_bcd(t) for t in trip):
            continue
        if not all(t[0] < 0x24 and t[1] < 0x60 and t[2] < 0x60 for t in trip):
            continue
        secs = [_bcdv(t[0]) * 3600 + _bcdv(t[1]) * 60 + _bcdv(t[2]) for t in trip]
        local = []
        for x in times:
            lt = _t.localtime(x)
            local.append(lt.tm_hour * 3600 + lt.tm_min * 60 + lt.tm_sec)
        if max(abs(a2 - b2) for a2, b2 in zip(secs, local)) <= 120:
            res.append({"kind": "time", "pos": start, "width": 3, "text": f"Uhrzeit als BCD (hh mm ss) in Byte {_rng(start, 3)}, passt zur PC-Uhr", "hint": "{bcdtime}", "score": 20})
    return res


def _relation(reqs, resps):
    from .emu.checks import crc16_ccitt, crc16_modbus
    if len(reqs) < 3 or len(set(reqs)) < 3:
        return None
    rf = _fields(reqs)
    if not rf:
        return None
    ro, re_ = rf[0][0], rf[-1][1]
    rfield = [r[ro:re_] for r in reqs]
    for off in range(0, min(len(r) for r in resps) - (re_ - ro) + 1):
        if all(a[off:off + re_ - ro] == b for a, b in zip(resps, rfield)):
            return {"kind": "echo", "text": f"Antwort enthält Byte {ro}–{re_ - 1} der Anfrage unverändert ab Position {off} (Echo)", "hint": f"{{echo:{ro}:{re_ - ro}}}", "pos": off}
    w = re_ - ro
    for off in range(0, min(len(r) for r in resps) - w + 1):
        keys = {bytes(x ^ y for x, y in zip(a[off:off + w], b)) for a, b in zip(resps, rfield)}
        if len(keys) == 1:
            k = keys.pop()
            if any(k):
                return {"kind": "xor", "text": f"Antwort Byte {off}–{off + w - 1} = Anfrage Byte {ro}–{re_ - 1} XOR {k.hex(' ').upper()} – fester Schlüssel, nachbildbar", "hint": f"{{xor:{ro}:{w}:{k.hex().upper()}}}", "pos": off}
        adds = {bytes((x - y) & 0xFF for x, y in zip(a[off:off + w], b)) for a, b in zip(resps, rfield)}
        if len(adds) == 1 and any(next(iter(adds))):
            return {"kind": "add", "text": f"Antwort Byte {off}–{off + w - 1} = Anfrage-Bytes + {next(iter(adds)).hex(' ').upper()} (je Byte)", "hint": None, "pos": off}
    fns = [("CRC-16/Modbus", lambda d: crc16_modbus(d).to_bytes(2, "little"), "crc16"), ("CRC-16/CCITT", lambda d: crc16_ccitt(d).to_bytes(2, "big"), "crc16ccitt"),
           ("CRC-32", lambda d: (zlib.crc32(d) & 0xFFFFFFFF).to_bytes(4, "little"), "crc32"), ("Summe 8 Bit", lambda d: bytes([sum(d) & 0xFF]), "sum8"),
           ("XOR 8 Bit", lambda d: bytes([_xor8(d)]), "xor8")]
    for name, fn, ph in fns:
        for src_name, srcs in (("Anfrage-Daten", rfield), ("gesamten Anfrage", reqs)):
            outs = [fn(x) for x in srcs]
            w2 = len(outs[0])
            for off in range(0, min(len(r) for r in resps) - w2 + 1):
                if all(a[off:off + w2] == o for a, o in zip(resps, outs)):
                    return {"kind": "check", "text": f"Antwort Byte {off}–{off + w2 - 1} = {name} der {src_name}", "hint": None, "pos": off}
    pairs_map = {}
    det = True
    for a, b in zip(reqs, resps):
        if a in pairs_map and pairs_map[a] != b:
            det = False
        pairs_map[a] = b
    rvar = _fields(resps)
    if not rvar:
        return {"kind": "fixed", "text": "Antwort ist trotz wechselnder Anfrage immer gleich – die variablen Anfragebytes werden nicht ausgewertet", "hint": None}
    vb = sum(e - s for s, e in rvar)
    if det:
        return {"kind": "crypto", "text": f"Antwort hängt von Byte {ro}–{re_ - 1} der Anfrage ab ({vb} veränderliche Antwortbytes), aber nicht über eine einfache Rechnung – vermutlich kryptografisch (z. B. AES/HMAC). Ohne Schlüssel nur für bereits gesehene Anfragen nachbildbar.", "hint": None}
    return {"kind": "crypto", "text": "Gleiche Anfrage ergibt verschiedene Antworten – die Antwort hängt zusätzlich von Zeit, Zähler oder Zufall ab.", "hint": None}


def dynamics(session, dev_key, ep=None, terminator=b""):
    ex, rev = _exchanges(session, dev_key, ep, terminator)
    findings = []
    lat = {}
    groups = OrderedDict()
    for e in ex:
        key = (e["kind"], bytes(e["req"]))
        groups.setdefault(key, []).append(e)
        if e["rts"] is not None and e["resp"]:
            lat.setdefault(key, []).append((e["rts"] - e["ts"]) * 1000)
    for (kind, req), items in groups.items():
        resps = [bytes(i["resp"]) for i in items if i["resp"]]
        label = items[0].get("label") or (usb.text_preview(req, 40) if usb.is_mostly_text(req) else req[:16].hex(" ").upper())
        l = sorted(lat.get((kind, req), []))
        lat_txt = f"{l[len(l) // 2]:.1f} ms (min {l[0]:.1f}, max {l[-1]:.1f})" if l else None
        if len(resps) >= 3 and len(set(resps)) > 1:
            times = [i["ts"] for i in items if i["resp"]]
            if usb.is_mostly_text(resps[0]):
                texts = [r.decode("utf-8", "replace") for r in resps]
                import re as _re
                nums = [list(map(int, _re.findall(r"\d+", t))) for t in texts]
                tf = []
                if all(len(n) == len(nums[0]) for n in nums):
                    for k in range(len(nums[0])):
                        col = [n[k] for n in nums]
                        if len(set(col)) < 2:
                            continue
                        diffs = [b - a for a, b in zip(col, col[1:])]
                        cm = Counter(diffs).most_common(1)[0]
                        if cm[0] and cm[1] >= 0.8 * len(diffs):
                            tf.append({"kind": "counter", "text": f"Zahl Nr. {k + 1} im Text steigt pro Anfrage um {cm[0]}", "hint": None})
                            continue
                        fit = _linfit(times, col)
                        if fit and abs(fit[0] - 1) < 0.03 and fit[2] <= 2:
                            tf.append({"kind": "time", "text": f"Zahl Nr. {k + 1} im Text läuft sekundengenau mit der Uhr", "hint": "{timetext:%s}"})
                            continue
                        tf.append({"kind": "value", "text": f"Zahl Nr. {k + 1} im Text ändert sich ({min(col)} … {max(col)}) – Mess- oder Zustandswert", "hint": None})
                if any(_re.search(r"\d{1,2}:\d{2}:\d{2}", t) for t in texts):
                    tf.append({"kind": "time", "text": "Antwort enthält eine Uhrzeit (hh:mm:ss)", "hint": "{timetext:%H:%M:%S}"})
                fl = tf
            else:
                fl = []
                if len(set(len(r) for r in resps)) == 1:
                    fs = _fields(resps)
                    if fs:
                        fl += classify_fields(resps, times, fs)
                else:
                    fl.append({"kind": "value", "text": "Antwortlänge schwankt", "hint": None})
            if fl:
                findings.append({"title": label, "kind": kind, "count": len(items), "latency": lat_txt, "first": items[0]["first"], "fields": fl})
        elif len(resps) >= 2 and lat_txt:
            findings.append({"title": label, "kind": kind, "count": len(items), "latency": lat_txt, "first": items[0]["first"], "fields": [], "static": True})
    by_cmd = OrderedDict()
    for e in ex:
        if not e["resp"] or e["kind"] == "control":
            continue
        r = bytes(e["req"])
        key = (len(r), r[:1])
        by_cmd.setdefault(key, []).append(e)
    challenges = []
    for (ln, lead), items in by_cmd.items():
        reqs = [bytes(i["req"]) for i in items]
        resps = [bytes(i["resp"]) for i in items]
        if len(set(reqs)) < 3 or len(set(len(r) for r in resps)) != 1:
            continue
        rel = _relation(reqs, resps)
        if rel:
            challenges.append({"title": f"Anfragen mit {ln} B, Beginn {lead.hex().upper()}", "direction": "host", "count": len(items), "first": items[0]["first"], **rel})
    rgroups = OrderedDict()
    for e in rev:
        rgroups.setdefault((len(e["req"]), len(e["resp"])), []).append(e)
    for (a, b), items in rgroups.items():
        reqs = [bytes(i["req"]) for i in items]
        resps = [bytes(i["resp"]) for i in items]
        if len(items) < 3 or len(set(reqs)) < 3 or len(set(len(r) for r in resps)) != 1:
            continue
        rel = _relation(reqs, resps)
        if rel and rel["kind"] != "fixed":
            rel = dict(rel)
            rel["text"] = "Gerät stellt Challenge, Host antwortet: " + rel["text"]
            challenges.append({"title": f"Gerät sendet {a} B, Host antwortet mit {b} B", "direction": "device", "count": len(items), "first": items[0]["first"], **rel})
    return {"fields": findings, "challenges": challenges}


def _seq_pattern(vals, lens):
    if len(set(vals)) == 1:
        return f"immer 0x{vals[0]:04X}"
    if len(vals) < 3:
        return None
    diffs = [b - a for a, b in zip(vals, vals[1:])]
    c = Counter(diffs).most_common(1)[0]
    if c[1] >= 0.8 * len(diffs):
        step = c[0]
        if lens and step and all(abs(step) == ln for ln in lens[:-1]):
            return f"Adresse: steigt jeweils um wLength ({step}) – blockweiser Speicherzugriff"
        if step:
            return f"Zähler: Schritt {step:+d}"
    return None


def control_commands(session, dev_key):
    dev = session.devices.get(dev_key)
    groups = OrderedDict()
    for p in session.packets:
        if p.transfer != 2 or not p.from_device or p.setup is None or f"{p.bus}.{p.device}" != dev_key:
            continue
        s = p.setup
        if s["type"] == "Standard":
            continue
        req = session.packets[p.request] if p.request is not None else None
        out_data = bytes(req.payload) if req is not None and s["direction"] == "out" else b""
        g = groups.setdefault((s["bmRequestType"], s["bRequest"]), {"items": [], "name": usb.request_name(s, dev), "first": p.request if p.request is not None else p.index})
        g["items"].append((s["wValue"], s["wIndex"], s["wLength"], out_data, bytes(p.payload) if p.status == 0 else None, p.status))
    out = []
    for (bm, rq), g in groups.items():
        items = g["items"]
        wvs = [i[0] for i in items]
        wis = [i[1] for i in items]
        wls = [i[2] for i in items]
        is_in = bool(bm & 0x80)
        dv = Counter(wvs)
        di = Counter(wis)
        behaviour = []
        hint = None
        if is_in:
            resps = [i[4] for i in items if i[4] is not None]
            by_key = {}
            consistent = True
            for wv, wi, wl, od, rp, st in items:
                if rp is None:
                    continue
                k = (wv, wi, od)
                if k in by_key and by_key[k] != rp:
                    consistent = False
                by_key[k] = rp
            pairs_seen = len({(i[0], i[1]) for i in items})
            if resps and len(set(resps)) == 1 and pairs_seen == 1:
                behaviour.append("Nur mit einem Wertepaar gesehen – Antwort immer gleich")
                hint = "Regel mit wValue/wIndex = beliebig deckt auch andere Werte ab"
            elif resps and len(set(resps)) == 1:
                behaviour.append("Antwort immer gleich – unabhängig von wValue/wIndex")
                hint = "Eine Regel mit wValue/wIndex = beliebig genügt"
            elif resps:
                if consistent:
                    behaviour.append("Antwort hängt von wValue/wIndex ab")
                else:
                    behaviour.append("Antwort wechselt auch bei gleichen Werten (Messwert, Zähler oder Zeit)")
                echo_le = all(rp is None or (wv.to_bytes(2, "little") in rp) for wv, wi, wl, od, rp, st in items)
                echo_be = all(rp is None or (wv.to_bytes(2, "big") in rp) for wv, wi, wl, od, rp, st in items)
                if len(dv) > 1 and echo_le:
                    behaviour.append("Antwort enthält wValue (LE)")
                    hint = "Antwort mit Platzhalter {wvalue} bilden"
                elif len(dv) > 1 and echo_be:
                    behaviour.append("Antwort enthält wValue (BE)")
                    hint = "Antwort mit Platzhalter {wvaluebe} bilden"
                elif consistent and not hint:
                    hint = "Werte einzeln übernehmen (Klonen erzeugt je Wertepaar eine Regel)"
            if resps and all(len(i[4]) == i[2] for i in items if i[4] is not None):
                behaviour.append("Antwortlänge = wLength")
        else:
            datas = [i[3] for i in items]
            if any(datas):
                behaviour.append(f"sendet {len(set(datas))} verschiedene Datenblöcke" if len(set(datas)) > 1 else "sendet immer dieselben Daten")
            hint = "Bestätigen genügt meist – Regel optional"
        if any(i[5] for i in items):
            behaviour.append(f"{sum(1 for i in items if i[5])}× vom Gerät abgelehnt (STALL)")
        wv_pat = _seq_pattern(wvs, wls)
        wi_pat = _seq_pattern(wis, wls)
        comb = [(b << 16) | a for a, b in zip(wvs, wis)]
        comb_pat = _seq_pattern(comb, wls) if len(dv) > 1 and len(di) > 1 else None
        out.append({
            "bm": bm, "req": rq, "name": g["name"], "dir": "in" if is_in else "out",
            "type": ("Standard", "Class", "Vendor", "Reserved")[(bm >> 5) & 3],
            "count": len(items), "first": g["first"],
            "wValue": {"distinct": len(dv), "top": [f"0x{v:04X}" for v, _ in dv.most_common(6)], "min": f"0x{min(wvs):04X}", "max": f"0x{max(wvs):04X}", "pattern": wv_pat},
            "wIndex": {"distinct": len(di), "top": [f"0x{v:04X}" for v, _ in di.most_common(6)], "min": f"0x{min(wis):04X}", "max": f"0x{max(wis):04X}", "pattern": wi_pat},
            "combined": comb_pat,
            "wLength": sorted(set(wls))[:6],
            "behaviour": behaviour, "hint": hint,
        })
    return out


def _block_entropy(blocks):
    if not blocks:
        return 0.0
    tot = 0.0
    for b in blocks:
        tot += len(set(b)) / max(len(b), 1)
    return tot / len(blocks)


def challenge_response(session, dev_key):
    dev = session.devices.get(dev_key)
    cmds = OrderedDict()
    for p in session.packets:
        if p.transfer != 2 or not p.from_device or p.setup is None or p.status != 0:
            continue
        if f"{p.bus}.{p.device}" != dev_key:
            continue
        s = p.setup
        if s["type"] == "Standard":
            continue
        rec = cmds.setdefault((s["bmRequestType"], s["bRequest"]), {"in": [], "out": []})
        if s["direction"] == "in" and p.payload:
            rec["in"].append((s["wValue"], s["wIndex"], bytes(p.payload)))
        elif s["direction"] == "out":
            req = session.packets[p.request] if p.request is not None else None
            od = bytes(req.payload) if req is not None else b""
            rec["out"].append((s["wValue"], s["wIndex"], od))

    out_sizes = set()
    for rec in cmds.values():
        for wv, wi, od in rec["out"]:
            if od:
                out_sizes.add(len(od))

    signals = []
    commands = []
    nonce_cmd = None
    for (bm, rq), rec in cmds.items():
        ins = rec["in"]
        if len(ins) < 6:
            continue
        resps = [r for _, _, r in ins]
        sizes = Counter(len(r) for r in resps)
        size = sizes.most_common(1)[0][0]
        same = [r for r in resps if len(r) == size]
        if size not in (4, 8, 16, 32) or len(same) < 6:
            continue
        ent = _block_entropy(same)
        distinct = len(set(same))
        base, bcount = Counter(same).most_common(1)[0]
        base_cov = bcount / len(same)
        outliers = distinct - 1
        wv_le_echo = sum(1 for wv, wi, r in ins if len(r) >= 2 and r[:2] == (wv & 0xFFFF).to_bytes(2, "little"))
        echo = wv_le_echo / len(ins)
        high_ent = ent >= 0.6
        info = {
            "bm": bm, "req": rq,
            "name": usb.request_name({"bmRequestType": bm, "bRequest": rq, "type": ("Standard", "Class", "Vendor", "Reserved")[(bm >> 5) & 3], "recipient": "Device", "wIndex": 0}, dev),
            "size": size, "reads": len(same), "entropy": round(ent, 2),
            "baseCoverage": round(base_cov, 2), "outliers": outliers, "nonceEcho": round(echo, 2),
        }
        if high_ent and echo >= 0.8:
            info["role"] = "nonce"
            nonce_cmd = info
            signals.append(f"0x{rq:02X}: Antwort spiegelt den angefragten wValue (Nonce-Echo) – frischer Token je Sitzung")
        elif high_ent and base_cov >= 0.5 and outliers >= 2:
            info["role"] = "response"
            signals.append(f"0x{rq:02X}: {size}-Byte-Blöcke, hohe Entropie, ein Basiswert ({int(base_cov*100)} %) mit wenigen Ausreißern")
        elif high_ent and distinct >= 4 and size in (8, 16, 32):
            info["role"] = "response"
            signals.append(f"0x{rq:02X}: {size}-Byte-Blöcke mit hoher Entropie, nicht adressstabil")
        else:
            continue
        if size in out_sizes:
            signals.append(f"0x{rq:02X}: passender OUT-Befehl gleicher Blockgröße ({size} B) = Challenge-Schreiben")
        commands.append(info)

    detected = bool(commands) and (nonce_cmd is not None or any(c["role"] == "response" for c in commands))
    verdict = ""
    confidence = None
    if detected:
        confidence = "hoch" if nonce_cmd is not None and any(c["role"] == "response" for c in commands) else "mittel"
        verdict = ("Dieses Gerät berechnet seine Antworten aus einem Sitzungs-Nonce "
                   "(Challenge-Response, Muster passt zu AES/HMAC). Der Nonce wechselt bei "
                   "jedem Einstecken, der Schlüssel liegt im Chip. Mitschnitt-Klonen kann "
                   "diese Antworten prinzipbedingt nicht nachbilden – gelernte Werte gelten "
                   "nur für genau die eine Sitzung.")
    return {"detected": detected, "confidence": confidence, "signals": signals,
            "commands": commands, "verdict": verdict}


def formulas(session, dev_key):
    from .emu.profiles import _derive_formula, _derive_io_formula
    dev = session.devices.get(dev_key)
    ctl = OrderedDict()
    data = OrderedDict()
    last_out = {}
    for p in session.packets:
        if f"{p.bus}.{p.device}" != dev_key:
            continue
        if p.transfer == 2 and not p.from_device and p.setup is not None and p.setup["direction"] == "out" and p.setup["type"] in ("Class", "Vendor"):
            s = p.setup
            last_out[(s["bmRequestType"], s["bRequest"])] = (s["wValue"], s["wIndex"], bytes(p.payload))
        if p.transfer == 2 and p.from_device and p.setup is not None and p.status == 0:
            s = p.setup
            if s["type"] in ("Class", "Vendor") and s["direction"] == "in" and p.payload:
                ctl.setdefault((s["bmRequestType"], s["bRequest"]), []).append(
                    {"wv": s["wValue"], "wi": s["wIndex"], "resp": bytes(p.payload), "ctx": dict(last_out)})
    cur = None
    for p in session.packets:
        if f"{p.bus}.{p.device}" != dev_key or p.transfer not in (1, 3):
            continue
        if not p.from_device and not p.ep_in and p.payload:
            if cur and cur["resp"]:
                data.setdefault(cur["ep"], []).append((cur["req"], bytes(cur["resp"])))
            cur = {"ep": p.endpoint, "req": bytes(p.payload), "resp": bytearray()}
        elif p.from_device and p.ep_in and cur is not None:
            eff = session.effective(p, dev)
            if eff:
                cur["resp"] += eff
    if cur and cur["resp"]:
        data.setdefault(cur["ep"], []).append((cur["req"], bytes(cur["resp"])))

    items = []
    for (bm, rq), recs in ctl.items():
        if len(recs) < 4:
            continue
        f = _derive_formula(recs)
        resps = {r["resp"] for r in recs}
        if f:
            res = f["desc"]
        elif len(resps) == 1:
            res = "konstante Antwort"
        else:
            res = None
        items.append({"scope": "control", "label": f"0x{bm:02X}/0x{rq:02X}", "formula": res,
                      "detail": (f["template"] if f else "")})
    for ep, pairs in data.items():
        if len(pairs) < 4:
            continue
        f = _derive_io_formula(pairs)
        resps = {b for _, b in pairs}
        if f:
            res = f["desc"]
        elif len(resps) == 1:
            res = "konstante Antwort"
        else:
            res = None
        items.append({"scope": "data", "label": f"EP 0x{ep:02X}", "formula": res,
                      "detail": (f["template"] if f else "")})
    return {"items": items}


def memory_maps(session, dev_key):
    maps = []
    cmds = OrderedDict()
    for p in session.packets:
        if p.transfer != 2 or not p.from_device or p.setup is None or p.status != 0:
            continue
        if f"{p.bus}.{p.device}" != dev_key:
            continue
        s = p.setup
        if s["type"] == "Standard" or s["direction"] != "in" or not p.payload:
            continue
        cmds.setdefault((s["bmRequestType"], s["bRequest"]), []).append((s["wValue"], s["wIndex"], bytes(p.payload), p.request if p.request is not None else p.index))
    for (bm, req), items in cmds.items():
        wvs = {i[0] for i in items}
        wis = {i[1] for i in items}
        if len(items) < 8 or (len(wvs) < 8 and len(wis) < 8):
            continue
        addr_field = "wValue" if len(wvs) >= len(wis) else "wIndex"
        cells = OrderedDict()
        nondet = 0
        for wv, wi, resp, first in items:
            a = wv if addr_field == "wValue" else wi
            if a in cells and cells[a][0] != resp:
                nondet += 1
            cells.setdefault(a, (resp, first))
            cells[a] = (resp, cells[a][1])
        size = Counter(len(v[0]) for v in cells.values()).most_common(1)[0][0]
        default, dcount = Counter(v[0] for v in cells.values()).most_common(1)[0]
        addrs = sorted(cells)
        # page structure: high byte, low byte
        low = sorted({a & 0xFF for a in addrs})
        step = (low[1] - low[0]) if len(low) > 1 else 1
        pages = OrderedDict()
        for a in addrs:
            pages.setdefault(a >> 8, []).append(a)
        page_rows = []
        for pg, pa in pages.items():
            vals = {cells[a][0] for a in pa}
            page_rows.append({"page": f"0x{pg:02X}", "count": len(pa), "distinct": len(vals),
                              "allDefault": vals == {default}})
        entries = [{"addr": f"0x{a:04X}", "hex": cells[a][0].hex(), "default": cells[a][0] == default, "first": cells[a][1]} for a in addrs]
        maps.append({
            "bm": bm, "req": req, "name": usb.request_name({"bmRequestType": bm, "bRequest": req, "type": "Vendor" if bm & 0x60 == 0x40 else "Class", "recipient": "Device", "wIndex": 0}, session.devices.get(dev_key)),
            "address": addr_field, "cellSize": size, "count": len(cells), "nondeterministic": nondet,
            "default": default.hex(), "defaultCount": dcount, "step": step,
            "min": f"0x{addrs[0]:04X}", "max": f"0x{addrs[-1]:04X}",
            "pages": page_rows, "entries": entries, "stateful": nondet > 0,
            "written": [e for e in entries if not e["default"]],
        })
    maps.sort(key=lambda m: -m["count"])
    return maps
