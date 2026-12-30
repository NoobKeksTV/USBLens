import os
import tempfile

from usblens import fakecap as fc


def _leftover(d):
    return [f for f in os.listdir(d) if f.startswith(fc.PREFIX)]


def test_check_block_states():
    seed = 999
    good = fc.make_block(0, seed)
    assert fc.check_block(good, seed, 0) == "ok"
    assert fc.check_block(fc.make_block(fc.BLOCK * 7, seed), seed, 0) == "wrapped"
    assert fc.check_block(good[:50] + bytes(1) + good[51:], seed, 0) == "corrupt"
    assert fc.check_block(bytes(fc.BLOCK), seed, 0) == "garbage"
    assert fc.check_block(fc.make_block(0, seed + 1), seed, 0) == "foreign"


def test_analyze_detects_fake():
    res = [(i * fc.BLOCK, "ok") for i in range(50)]
    res += [(50 * fc.BLOCK, "wrapped"), (51 * fc.BLOCK, "garbage")]
    a = fc.analyze(res)
    assert a["first_bad_offset"] == 50 * fc.BLOCK and a["wrapped"] and a["ok_blocks"] == 50


def test_analyze_samples():
    res = [(0, "ok"), (1000, "ok"), (2000, "ok"), (3000, "garbage"), (4000, "wrapped")]
    a = fc.analyze_samples(res)
    assert a["last_ok_offset"] == 2000 and a["first_bad_offset"] == 3000 and a["wrapped"]


def test_thorough_honest_and_cleanup():
    d = tempfile.mkdtemp()
    r = fc.run(d, limit_bytes=8 * 1024 * 1024, mode="thorough", checkpoint_bytes=4 * 1024 * 1024)
    assert r["verdict"] == "ok_partial"
    assert r["first_bad_offset"] is None and r["wrapped"] is False
    assert r["real_usable_bytes"] == r["tested_bytes"] == 8 * 1024 * 1024
    assert _leftover(d) == []


def test_fast_honest_and_cleanup():
    d = tempfile.mkdtemp()
    r = fc.run(d, limit_bytes=8 * 1024 * 1024, mode="fast")
    assert r["verdict"] in ("ok", "ok_partial")
    assert r["first_bad_offset"] is None and r["wrapped"] is False
    assert _leftover(d) == []


def test_stop_aborts_and_cleans():
    d = tempfile.mkdtemp()
    calls = {"n": 0}

    def stop():
        calls["n"] += 1
        return calls["n"] > 1
    r = fc.run(d, limit_bytes=64 * 1024 * 1024, mode="thorough", checkpoint_bytes=4 * 1024 * 1024, stop=stop)
    assert r["tested_bytes"] < 64 * 1024 * 1024
    assert _leftover(d) == []
