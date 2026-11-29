import asyncio
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from usblens.emu import profiles
from usblens.emu.rules import escape_text, parse_text, render, compile_pattern
from usblens.pcap import PcapStream
from usblens.server import App

from sample import build as build_sample
from usbip_client import Client

PORT = 33240


def test_rules_helpers():
    assert parse_text("FA;\\r\\x01\\\\") == b"FA;\r\x01\\"
    assert parse_text(escape_text(b"A\x00\xff\r\n\\$")) == b"A\x00\xff\r\n\\$"
    assert compile_pattern("hex", "exact", "46 ?? 3B", "utf-8")(b"FA;")
    assert not compile_pattern("hex", "exact", "46 ?? 3B", "utf-8")(b"FA;;")
    m = compile_pattern("text", "regex", r"SET (\w+)=(.*)\r", "utf-8")(b"SET A=5\r")
    assert render("text", "OK $1=$2\\r\\n", m, "utf-8") == b"OK A=5\r\n"
    assert render("hex", "AA $1 BB", m, "utf-8") == b"\xaaA\xbb"


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_cdc_emulation_end_to_end():
    async def main():
        app = App(capture_dir=tempfile.mkdtemp())
        p = app.emu.store.save(profiles.template("cdc"))
        await app.emu.start(p["id"], PORT)
        devs = await Client.devlist(PORT)
        assert len(devs) == 1
        d, ifs = devs[0]
        assert d[288:300] != bytes(12)
        assert struct.unpack(">HH", d[300:304]) == (0x1209, 0x0001)
        assert ifs[0] == 0x02 and ifs[4] == 0x0A

        c, dev = await Client.attach(PORT)
        assert c is not None
        st, desc = await c.control(0x80, 6, 0x0100, 0, 18)
        assert st == 0 and desc[0] == 18 and desc[1] == 1
        st, cfg = await c.control(0x80, 6, 0x0200, 0, 9)
        total = cfg[2] | cfg[3] << 8
        st, cfg = await c.control(0x80, 6, 0x0200, 0, total)
        assert len(cfg) == total
        st, s = await c.control(0x80, 6, 0x0302, 0x0409, 255)
        assert s[2:].decode("utf-16-le") == "Virtueller COM-Port"
        st, _ = await c.control(0x80, 6, 0x03EE, 0, 255)
        assert st == -32
        st, _ = await c.control(0x00, 9, 1, 0, 0)
        assert st == 0
        st, n = await c.control(0x21, 0x20, 0, 0, 0, struct.pack("<IBBB", 9600, 0, 0, 8))
        assert st == 0
        st, lc = await c.control(0xA1, 0x21, 0, 0, 7)
        assert struct.unpack("<I", lc[:4])[0] == 9600

        seq, rd = c.submit(1, True, 64)
        await asyncio.sleep(0.05)
        assert not rd.done()
        _, w = c.submit(2, False, data=b"ID")
        assert (await w) == (0, 2)
        await asyncio.sleep(0.02)
        assert not rd.done()
        _, w = c.submit(2, False, data=b"?\r")
        await w
        st, data = await asyncio.wait_for(rd, 1)
        assert data == b"USBLENS,EMU,1.0\r\n"

        _, rd = c.submit(1, True, 4)
        _, w = c.submit(2, False, data=b"SET FREQ=14074\r")
        await w
        st, part = await asyncio.wait_for(rd, 1)
        assert part == b"OK F"
        _, rd = c.submit(1, True, 64)
        st, part = await asyncio.wait_for(rd, 1)
        assert part == b"REQ=14074\r\n"

        seq, rd = c.submit(1, True, 64)
        await asyncio.sleep(0.02)
        assert (await c.unlink(seq)) == -104

        app.emu.send("text", "Hallo\\n", None)
        _, rd = c.submit(1, True, 64)
        st, data = await asyncio.wait_for(rd, 1)
        assert data == b"Hallo\n"

        _, w = c.submit(2, False, data=b"XYZ\r")
        await w
        assert app.emu.status()["unmatched"][0]["hex"] == b"XYZ\r".hex()
        assert app.emu.status()["client"]

        s = app.session
        assert s.devices["0.1"].label() == "Virtueller COM-Port"
        assert any("Kennung" in (p.note or "") for p in s.packets)
        conv = s.conversation("0.1")
        assert bytes.fromhex(conv[-1]["h"]) == b"XYZ\r"
        c.close()
        await asyncio.sleep(0.05)
        assert app.emu.status()["client"] is None
        await app.emu.stop()

    run(main())


def test_clone_from_capture():
    path = os.path.join(tempfile.mkdtemp(), "s.pcap")
    build_sample(path)
    app = App(capture_dir=tempfile.mkdtemp())
    ps = PcapStream()
    for ts, lt, d in ps.feed(open(path, "rb").read()):
        app.session.add_record(ts, lt, d)
    p = profiles.clone(app.session, "1.5")
    assert p["vid"] == 0x2E8A and p["product"] == "Pico CAT Bridge" and p["serial"] == "E6614C311B4D2F21"
    assert p["settings"]["terminator"] == ";"
    pats = {r["match"]["pattern"]: r["response"]["data"] for r in p["rules"] if r["kind"] == "data"}
    assert pats["FA;"] in ("FA00014074000;", "FA00014074500;")
    assert pats["ID;"] == "ID024;"
    assert "SM0;" in pats
    built = profiles.build(p)
    assert built["strings"][2] == "Pico CAT Bridge"

    async def main():
        saved = app.emu.store.save(p)
        await app.emu.start(saved["id"], PORT + 1)
        c, _ = await Client.attach(PORT + 1)
        await c.control(0x00, 9, 1, 0, 0)
        _, rd = c.submit(1, True, 64)
        _, w = c.submit(2, False, data=b"ID;MD;")
        await w
        st, data = await asyncio.wait_for(rd, 1)
        _, rd2 = c.submit(1, True, 64)
        st, data2 = await asyncio.wait_for(rd2, 1)
        assert data + data2 == b"ID024;MD2;"
        c.close()
        await app.emu.stop()

    run(main())


def test_msc_and_hid_templates():
    async def main():
        app = App(capture_dir=tempfile.mkdtemp())
        p = app.emu.store.save(profiles.template("msc"))
        p["settings"]["msc"]["sizeMB"] = 2
        app.emu.store.save(p)
        await app.emu.start(p["id"], PORT + 2)
        c, _ = await Client.attach(PORT + 2)
        await c.control(0x00, 9, 1, 0, 0)
        st, lun = await c.control(0xA1, 0xFE, 0, 0, 1)
        assert lun == b"\x00"

        async def cmd(tag, cb, dlen, is_in, data=b""):
            cbw = struct.pack("<IIIBBB", 0x43425355, tag, dlen, 0x80 if is_in else 0, 0, len(cb)) + cb.ljust(16, b"\0")
            _, w = c.submit(2, False, data=cbw)
            await w
            res = None
            if dlen and is_in:
                _, rd = c.submit(1, True, dlen)
                res = await asyncio.wait_for(rd, 1)
            elif dlen:
                _, w = c.submit(2, False, data=data)
                await w
            _, rd = c.submit(1, True, 13)
            st, csw = await asyncio.wait_for(rd, 1)
            return res, csw

        res, csw = await cmd(1, bytes([0x12, 0, 0, 0, 36, 0]), 36, True)
        assert res[1][16:32].rstrip() == b"Virtueller Stick" and csw[12] == 0
        res, csw = await cmd(2, bytes([0x25] + [0] * 9), 8, True)
        assert struct.unpack(">II", res[1]) == (4095, 512)
        blk = bytes(range(256)) * 2
        res, csw = await cmd(3, bytes([0x2A, 0, 0, 0, 0, 5, 0, 0, 1, 0]), 512, False, blk)
        assert csw[12] == 0
        res, csw = await cmd(4, bytes([0x28, 0, 0, 0, 0, 5, 0, 0, 1, 0]), 512, True)
        assert res[1] == blk
        res, csw = await cmd(5, bytes([0x99]), 16, True)
        assert res[0] == -32 and csw[12] == 1
        assert any(x.decoded and x.decoded.proto == "SCSI" for x in app.session.packets)
        c.close()
        await app.emu.stop()

        h = app.emu.store.save(profiles.template("hid"))
        await app.emu.start(h["id"], PORT + 3)
        c, _ = await Client.attach(PORT + 3)
        st, rd = await c.control(0x81, 6, 0x2200, 0, 255)
        assert rd[:3] == bytes.fromhex("0600ff")
        await c.control(0x00, 9, 1, 0, 0)
        _, r = c.submit(1, True, 64)
        _, w = c.submit(1, False, data=b"\x01\x02\x03")
        await w
        st, data = await asyncio.wait_for(r, 1)
        assert data[:4] == b"\x81\x01\x02\x03" and len(data) == 64
        c.close()
        await app.emu.stop()

    run(main())


def test_standalone_export():
    import subprocess
    from usblens.emu import export

    p = profiles.template("cdc")
    p["name"] = "Prüfgerät Ä"
    root = tempfile.mkdtemp()
    path, stem = export.export_dir(root, p)
    script = os.path.join(path, stem + ".py")
    assert stem == "Pruefgeraet_Ae"
    proc = subprocess.Popen([sys.executable, "-I", script, "--no-attach", "--port", str(PORT + 4), "--no-color"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=root)
    try:
        async def main():
            for _ in range(50):
                try:
                    c, _ = await Client.attach(PORT + 4)
                    break
                except OSError:
                    await asyncio.sleep(0.1)
            await c.control(0x00, 9, 1, 0, 0)
            _, rd = c.submit(1, True, 64)
            _, w = c.submit(2, False, data=b"ID?\r")
            await w
            st, data = await asyncio.wait_for(rd, 2)
            assert data == b"USBLENS,EMU,1.0\r\n"
            c.close()

        run(main())
    finally:
        proc.terminate()
        out = proc.communicate(timeout=5)[0].decode("utf-8", "replace")
    assert "Prüfgerät Ä" in out and "Regel „Kennung“" in out
    data, stem2 = export.export_zip(p)
    assert data[:2] == b"PK" and stem2 == stem


def test_control_fallback_and_activity():
    async def main():
        app = App(capture_dir=tempfile.mkdtemp())
        p = profiles.template("vendor")
        p["rules"] = [{"name": "Lesen", "kind": "control", "control": {"bmRequestType": "0xC0", "bRequest": "0x17", "wValue": "0x0001", "wIndex": "0x0000"},
                       "response": {"format": "hex", "data": "AA {wvalue} BB", "delay": 0, "ep": None, "stall": False}}]
        p = app.emu.store.save(p)
        await app.emu.start(p["id"], PORT + 5)
        c, _ = await Client.attach(PORT + 5)
        st, d = await c.control(0xC0, 0x17, 0x0001, 0, 8)
        assert d == bytes.fromhex("AA0100BB")
        st, d = await c.control(0xC0, 0x17, 0x0042, 0x0003, 8)
        assert d == bytes.fromhex("AA4200BB")
        st, d = await c.control(0xC0, 0x18, 0x0000, 0, 4)
        dev = app.emu.device
        kinds = [e["status"] for e in dev.activity]
        assert kinds[-3:] == ["rule", "partial", "unmatched"]
        assert dev.stats["partial"] == 1 and dev.stats["rule"] == 1
        p["settings"]["controlFallback"] = False
        app.emu.reload(app.emu.store.save(p))
        st, d = await c.control(0xC0, 0x17, 0x0042, 0, 8)
        assert dev.activity[-1]["status"] == "unmatched" and "Befehl bekannt" in dev.activity[-1]["text"]
        c.close()
        await app.emu.stop()

    run(main())


def test_memory_table_emulation():
    import struct
    from usblens.pcap import PcapStream
    from usblens.session import Session as Sess

    cap = os.path.join(os.path.dirname(__file__), "mem.pcap")
    g = __import__("sample").Gen(cap)
    dev = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0200, 0xFF, 0, 0, 8, 0x1234, 0x0001, 0x0100, 0, 0, 0, 1)
    g.control_in(1, 7, 0x80, 6, 0x0100, 0, 18, dev)
    cfg = bytes([9, 2, 18, 0, 1, 0, 0, 0x80, 50, 9, 4, 0, 0, 0, 0xFF, 0, 0, 0])
    g.control_in(1, 7, 0x80, 6, 0x0200, 0, len(cfg), cfg)
    table = {}
    for a in range(0x1001, 0x1100, 8):
        val = bytes([a & 0xFF, a >> 8]) + b"\xAA\xBB\xCC\xDD\xEE\xFF" if a in (0x1011, 0x1051) else b"\x00" * 8
        table[a] = val
        g.control_in(1, 7, 0xC0, 0x17, a, 0xA364, 8, val)
    g.w.close()
    sess = Sess(tempfile.mkdtemp())
    for ts, lt, d in PcapStream().feed(open(cap, "rb").read()):
        sess.add_record(ts, lt, d)

    async def main():
        app = App(capture_dir=tempfile.mkdtemp())
        prof = app.emu.store.save(profiles.clone(sess, "1.7"))
        memrule = [r for r in prof["rules"] if r.get("memory")]
        assert memrule and memrule[0]["memory"]["key"] == ["self:wValue"]
        await app.emu.start(prof["id"], PORT + 6)
        c, _ = await Client.attach(PORT + 6)
        await c.control(0x00, 9, 1, 0, 0)
        st, d = await c.control(0xC0, 0x17, 0x1011, 0xA364, 8)
        assert d == table[0x1011]
        st, d = await c.control(0xC0, 0x17, 0x1051, 0xA364, 8)
        assert d == table[0x1051]
        st, d = await c.control(0xC0, 0x17, 0x1009, 0xA364, 8)
        assert d == b"\x00" * 8
        c.close()
        await app.emu.stop()

    run(main())
    os.remove(cap)


def test_stateful_select_memory():
    import struct
    from usblens.pcap import PcapStream
    from usblens.session import Session as Sess

    cap = os.path.join(os.path.dirname(__file__), "sel.pcap")
    g = __import__("sample").Gen(cap)
    dev = struct.pack("<BBHBBBBHHHBBBB", 18, 1, 0x0200, 0xFF, 0, 0, 8, 0x1234, 0x0002, 0x0100, 0, 0, 0, 1)
    g.control_in(1, 7, 0x80, 6, 0x0100, 0, 18, dev)
    cfg = bytes([9, 2, 18, 0, 1, 0, 0, 0x80, 50, 9, 4, 0, 0, 0, 0xFF, 0, 0, 0])
    g.control_in(1, 7, 0x80, 6, 0x0200, 0, len(cfg), cfg)
    expect = {}
    for sel in range(0x10):
        g.control_out(1, 7, 0x40, 0x14, 0, sel, b"\x00" * 8)
        for a in range(0x20):
            resp = bytes([sel, a, (sel ^ a) & 0xFF, 0, 0, 0, 0, 0])
            expect[(sel, a)] = resp
            g.control_in(1, 7, 0xC0, 0x13, a, a, 8, resp)
    g.w.close()
    sess = Sess(tempfile.mkdtemp())
    for ts, lt, d in PcapStream().feed(open(cap, "rb").read()):
        sess.add_record(ts, lt, d)

    async def main():
        app = App(capture_dir=tempfile.mkdtemp())
        prof = app.emu.store.save(__import__("usblens.emu.profiles", fromlist=["clone"]).clone(sess, "1.7"))
        mr = [r for r in prof["rules"] if r.get("memory") and r["control"]["bRequest"] == "0x13"][0]
        assert any("0x14" in k for k in mr["memory"]["key"])
        await app.emu.start(prof["id"], PORT + 7)
        c, _ = await Client.attach(PORT + 7)
        await c.control(0x00, 9, 1, 0, 0)
        bad = 0
        for sel in (3, 10, 15):
            await c.control(0x40, 0x14, 0, sel, 0, b"\x00" * 8)
            for a in (1, 7, 0x1F):
                st, got = await c.control(0xC0, 0x13, a, a, 8)
                if got != expect[(sel, a)]:
                    bad += 1
        assert bad == 0, f"{bad} Abweichungen"
        c.close()
        await app.emu.stop()

    run(main())
    os.remove(cap)


def test_derive_formula_echo_and_crypto():
    from usblens.emu.profiles import _derive_formula
    from usblens.emu.rules import render
    recs = []
    for wv in range(0x2000, 0x2010):
        resp = (wv & 0xFFFF).to_bytes(2, "little") + bytes([0x11, 0x22, 0x33, 0x44, 0x55, 0x66])
        recs.append({"wv": wv, "wi": 0, "resp": resp, "ctx": {}})
    f = _derive_formula(recs)
    assert f is not None and "{wvalue}" in f["template"]
    out = render(f["format"], f["template"], None, "utf-8", b"", None, {"wValue": 0xABCD, "wIndex": 0, "wLength": 8})
    assert out == bytes.fromhex("CDAB112233445566")

    import os
    rnd = [{"wv": 0x3000 + i, "wi": 0, "resp": os.urandom(8), "ctx": {}} for i in range(16)]
    assert _derive_formula(rnd) is None


def test_derive_io_formula_transforms():
    import os
    from usblens.emu.profiles import _derive_io_formula
    from usblens.emu.rules import render, _check

    xorit = [(bytes([i, i + 1, i + 2]), bytes([i ^ 0xAA, (i + 1) ^ 0xBB, (i + 2) ^ 0xAA])) for i in range(1, 10)]
    f = _derive_io_formula(xorit)
    assert f and f["template"] == "{xor:0::AA BB}"
    assert render("hex", f["template"], None, "utf-8", bytes([7, 7, 7])) == bytes([7 ^ 0xAA, 7 ^ 0xBB, 7 ^ 0xAA])

    addit = [(bytes([i, i + 1]), bytes([(i + 5) & 0xFF, (i + 7) & 0xFF])) for i in range(1, 10)]
    assert _derive_io_formula(addit)["template"] == "{add:0::05 06}"

    crcit = [(bytes([1, i, 0x7F]), bytes([1, i, 0x7F]) + _check("crc16", bytes([1, i, 0x7F]))) for i in range(1, 10)]
    assert _derive_io_formula(crcit)["template"] == "{echo:0}{reqcrc16:0}"

    assert _derive_io_formula([(os.urandom(8), os.urandom(8)) for _ in range(12)]) is None
