import os
import random
import shutil
import struct
import sys

MAGIC = b"FKC1"
BLOCK = 4096
FILE_BLOCKS = 2048
FILE_BYTES = BLOCK * FILE_BLOCKS
HEAD = 20
PREFIX = "usblens_fakecap_"
PROBE = PREFIX + "probe.bin"
GiB = 1024 * 1024 * 1024


_BODY = {}


def _body(seed):
    b = _BODY.get(seed)
    if b is None:
        b = random.Random(seed).randbytes(BLOCK - HEAD)
        _BODY[seed] = b
    return b


def make_block(off, seed):
    return MAGIC + struct.pack("<QQ", off, seed) + _body(seed)


def check_block(data, seed, expected_off):
    if len(data) < HEAD or data[:4] != MAGIC:
        return "garbage"
    got_off, got_seed = struct.unpack("<QQ", data[4:HEAD])
    if got_seed != seed:
        return "foreign"
    if data[HEAD:] != _body(seed):
        return "corrupt"
    if got_off != expected_off:
        return "wrapped"
    return "ok"


def analyze(results):
    first_bad = None
    wrapped = False
    ok = 0
    for off, state in results:
        if state == "ok":
            ok += 1
            continue
        if state == "wrapped":
            wrapped = True
        if first_bad is None:
            first_bad = off
    return {"ok_blocks": ok, "first_bad_offset": first_bad, "wrapped": wrapped}


def analyze_samples(results):
    last_ok = -1
    first_bad = None
    wrapped = False
    for off, state in results:
        if state == "ok":
            if off > last_ok:
                last_ok = off
        else:
            if state == "wrapped":
                wrapped = True
            if first_bad is None:
                first_bad = off
    return {"last_ok_offset": last_ok, "first_bad_offset": first_bad, "wrapped": wrapped}


def _budget(target_dir, limit_bytes):
    free = shutil.disk_usage(target_dir).free
    b = max(0, free - 8 * 1024 * 1024)
    if limit_bytes:
        b = min(b, limit_bytes)
    return b - (b % BLOCK), free


def _path(target_dir, idx):
    return os.path.join(target_dir, f"{PREFIX}{idx:05d}.bin")


def _set_sparse(fileno):
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        import msvcrt
        from ctypes import wintypes
        h = msvcrt.get_osfhandle(fileno)
        ret = wintypes.DWORD(0)
        return bool(ctypes.windll.kernel32.DeviceIoControl(h, 0x000900C4, None, 0, None, 0, ctypes.byref(ret), None))
    except Exception:
        return False


def cleanup(target_dir):
    try:
        for name in os.listdir(target_dir):
            if name.startswith(PREFIX):
                try:
                    os.remove(os.path.join(target_dir, name))
                except OSError:
                    pass
    except OSError:
        pass


def _read_block_at(target_dir, off):
    path = _path(target_dir, off // FILE_BYTES)
    try:
        with open(path, "rb") as f:
            f.seek(off % FILE_BYTES)
            return f.read(BLOCK)
    except OSError:
        return b""


def _verify_span(target_dir, seed, start, end):
    results = []
    off = start
    while off < end:
        idx = off // FILE_BYTES
        path = _path(target_dir, idx)
        try:
            with open(path, "rb") as f:
                f.seek(off % FILE_BYTES)
                while off < end:
                    if off % FILE_BYTES == 0 and off != start:
                        break
                    data = f.read(BLOCK)
                    if not data:
                        break
                    results.append((off, check_block(data, seed, off)))
                    off += BLOCK
        except OSError:
            results.append((off, "garbage"))
            break
    return results


def run_thorough(target_dir, limit_bytes=None, checkpoint_bytes=16 * GiB, progress=None, stop=None):
    seed = random.getrandbits(64)
    budget, free = _budget(target_dir, limit_bytes)
    written = 0
    idx = 0
    disk_full = False
    bad = None
    wrapped = False
    stopped = False
    last_ckpt = 0
    sentinels = [0]
    try:
        while written < budget and bad is None:
            if stop and stop():
                stopped = True
                break
            n = min(FILE_BYTES, budget - written)
            path = _path(target_dir, idx)
            try:
                with open(path, "wb") as f:
                    f.write(b"".join(make_block(written + b, seed) for b in range(0, n, BLOCK)))
                    f.flush()
                    os.fsync(f.fileno())
            except OSError:
                disk_full = True
                try:
                    os.remove(path)
                except OSError:
                    pass
                break
            written += n
            idx += 1
            if progress:
                progress("fill", written, budget)
            if written - last_ckpt >= checkpoint_bytes or written >= budget:
                res = _verify_span(target_dir, seed, last_ckpt, written)
                for s in sentinels:
                    res.append((s, check_block(_read_block_at(target_dir, s), seed, s)))
                a = analyze(res)
                if a["first_bad_offset"] is not None or a["wrapped"]:
                    bad = a["first_bad_offset"]
                    wrapped = a["wrapped"]
                    break
                sentinels.append(last_ckpt)
                last_ckpt = written
                if progress:
                    progress("verify", written, budget)
    finally:
        cleanup(target_dir)
    real = bad if bad is not None else written
    if bad is not None or wrapped:
        verdict = "fake"
    elif stopped:
        verdict = "stopped"
    elif disk_full and not limit_bytes:
        verdict = "ok"
    else:
        verdict = "ok_partial"
    return {"mode": "thorough", "verdict": verdict, "free_bytes": free, "tested_bytes": written,
            "real_usable_bytes": real, "first_bad_offset": bad, "wrapped": wrapped, "seed": seed}


def run_fast(target_dir, limit_bytes=None, samples=512, progress=None, stop=None):
    seed = random.getrandbits(64)
    budget, free = _budget(target_dir, limit_bytes)
    if budget < BLOCK:
        return {"mode": "fast", "verdict": "error", "error": "Zu wenig freier Platz."}
    step = max(BLOCK, (budget // samples) // BLOCK * BLOCK)
    offs = list(range(0, budget, step))
    path = os.path.join(target_dir, PROBE)
    results = []
    stopped = False
    try:
        try:
            with open(path, "wb") as f:
                if not _set_sparse(f.fileno()):
                    cleanup(target_dir)
                    return {"mode": "fast", "verdict": "error",
                            "error": "Der schnelle Modus braucht ein NTFS-Laufwerk. Dieses Laufwerk (exFAT/FAT32) kann keine Sparse-Dateien – bitte den gründlichen Modus mit einem Limit nutzen."}
                for i, off in enumerate(offs):
                    if stop and stop():
                        stopped = True
                        break
                    f.seek(off)
                    f.write(make_block(off, seed))
                    if progress:
                        progress("probe", off, budget)
                f.flush()
                os.fsync(f.fileno())
        except OSError as ex:
            cleanup(target_dir)
            return {"mode": "fast", "verdict": "error",
                    "error": f"Stichproben-Schreiben fehlgeschlagen ({ex}). Bei exFAT/FAT32 den gründlichen Modus nehmen."}
        if not stopped:
            with open(path, "rb") as f:
                for i, off in enumerate(offs):
                    if stop and stop():
                        stopped = True
                        break
                    f.seek(off)
                    results.append((off, check_block(f.read(BLOCK), seed, off)))
                    if progress:
                        progress("read", off, budget)
    finally:
        cleanup(target_dir)
    a = analyze_samples(results)
    if a["first_bad_offset"] is not None or a["wrapped"]:
        verdict = "fake"
        real = a["last_ok_offset"] + BLOCK if a["last_ok_offset"] >= 0 else 0
    elif stopped:
        verdict = "stopped"
        real = (a["last_ok_offset"] + BLOCK) if a["last_ok_offset"] >= 0 else 0
    else:
        verdict = "ok" if not limit_bytes else "ok_partial"
        real = budget
    return {"mode": "fast", "verdict": verdict, "free_bytes": free, "tested_bytes": budget,
            "samples": len(offs), "real_usable_bytes": real, "first_bad_offset": a["first_bad_offset"],
            "wrapped": a["wrapped"], "seed": seed}


def run(target_dir, limit_bytes=None, mode="thorough", checkpoint_bytes=16 * GiB, progress=None, stop=None):
    if not os.path.isdir(target_dir):
        return {"verdict": "error", "error": f"Kein Ordner: {target_dir}"}
    if not os.access(target_dir, os.W_OK):
        return {"verdict": "error", "error": f"Ordner ist nicht beschreibbar: {target_dir}"}
    if mode == "fast":
        return run_fast(target_dir, limit_bytes, progress=progress, stop=stop)
    return run_thorough(target_dir, limit_bytes, checkpoint_bytes, progress=progress, stop=stop)


def _human(n):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.1f} {u}" if u != "B" else f"{n} B"
        n /= 1024


def main(argv=None):
    import argparse
    p = argparse.ArgumentParser(description="USB Lens – Fake-Kapazität prüfen")
    p.add_argument("path", help="Ordner auf dem zu prüfenden Laufwerk, z. B. E:\\")
    p.add_argument("--mode", choices=["thorough", "fast"], default="thorough")
    p.add_argument("--limit-mb", type=int, default=0, help="nur so viele MB testen (0 = freien Platz)")
    p.add_argument("--checkpoint-gb", type=int, default=16, help="gründlich: alle X GB zurücklesen")
    args = p.parse_args(argv)
    limit = args.limit_mb * 1024 * 1024 if args.limit_mb else None

    def prog(phase, done, total):
        pct = (done / total * 100) if total else 0
        print(f"\r{phase}: {_human(done)} / {_human(total)} ({pct:4.1f}%)   ", end="", flush=True)

    r = run(args.path, limit, mode=args.mode, checkpoint_bytes=args.checkpoint_gb * GiB, progress=prog)
    print()
    if r.get("error"):
        print("Fehler:", r["error"])
        return 2
    print(f"Modus:        {r['mode']}")
    print(f"Verdikt:      {r['verdict']}")
    print(f"Getestet:     {_human(r['tested_bytes'])}")
    print(f"Echt nutzbar: {_human(r['real_usable_bytes'])}")
    if r.get("wrapped"):
        print("Wrap-around erkannt – klassischer Fake.")
    return 1 if r["verdict"] == "fake" else 0


if __name__ == "__main__":
    raise SystemExit(main())
