import asyncio
import base64
import io
import json
import os
import re
import sys
import time
import zipfile
import zlib

MODULES = ["checks", "rules", "msc", "device", "builder", "usbip", "standalone"]
HERE = os.path.join(sys._MEIPASS, "usblens", "emu") if getattr(sys, "_MEIPASS", None) else os.path.dirname(os.path.abspath(__file__))


def safe_name(name):
    s = re.sub(r"[^\w\- ]+", "", name or "", flags=re.UNICODE).strip()
    s = re.sub(r"\s+", " ", s)
    return s[:60] or "Virtuelles Geraet"


def file_stem(name):
    return re.sub(r"[^A-Za-z0-9_-]+", "_", safe_name(name).replace("ä", "ae").replace("ö", "oe").replace("ü", "ue")
                  .replace("Ä", "Ae").replace("Ö", "Oe").replace("Ü", "Ue").replace("ß", "ss")).strip("_") or "Geraet"


def _source(mod):
    path = os.path.join(HERE, mod + ".py")
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    out = []
    for ln in lines:
        if re.match(r"^from \.+\w* import ", ln) or re.match(r"^from \. import ", ln):
            continue
        out.append(ln)
    return "\n".join(out).strip("\n")


def bundle(profile):
    imports = set()
    bodies = []
    for mod in MODULES:
        body = []
        for ln in _source(mod).splitlines():
            if re.match(r"^(import \w[\w.]*|from \w[\w.]* import .+)$", ln):
                imports.add(ln)
            else:
                body.append(ln)
        bodies.append("\n".join(body).strip("\n"))
    clean = dict(profile)
    clean.pop("source", None)
    payload = base64.b64encode(zlib.compress(json.dumps(clean, ensure_ascii=False).encode("utf-8"), 9)).decode("ascii")
    chunks = [payload[i:i + 100] for i in range(0, len(payload), 100)]
    plain = sorted(l for l in imports if l.startswith("import "))
    froms = sorted(l for l in imports if l.startswith("from "))
    head = "\n".join(plain + froms)
    data = "PROFILE_DATA = (\n" + "\n".join(f'    "{c}"' for c in chunks) + "\n)\n"
    tail = "\n\nif __name__ == \"__main__\":\n    main(json.loads(zlib.decompress(base64.b64decode(\"\".join(PROFILE_DATA))).decode(\"utf-8\")))\n"
    needed = {"import base64", "import json", "import zlib"} - set(plain)
    if needed:
        head = "\n".join(sorted(set(plain) | needed) + froms)
    return head + "\n\n" + data + "\n\n" + "\n\n\n".join(bodies) + tail


def build_ps1(stem):
    return (
        'param([string]$VenvDir = "")\n'
        '$ErrorActionPreference = "Stop"\n'
        'Set-Location $PSScriptRoot\n'
        'if (-not $VenvDir) { $VenvDir = Join-Path $PSScriptRoot ".venv" }\n'
        '\n'
        'function Find-Python {\n'
        '    foreach ($cand in @(@("py", "-3"), @("python"), @("python3"))) {\n'
        '        if (-not (Get-Command $cand[0] -ErrorAction SilentlyContinue)) { continue }\n'
        '        $chk = @($cand | Select-Object -Skip 1) + @("-c", "import sys; print(sys.version_info >= (3, 9))")\n'
        '        try { if ((& $cand[0] @chk 2>$null) -eq "True") { return ,$cand } } catch { }\n'
        '    }\n'
        '    return $null\n'
        '}\n'
        '\n'
        '$py = Join-Path $VenvDir "Scripts\\python.exe"\n'
        'if (-not (Test-Path $py)) {\n'
        '    $base = Find-Python\n'
        '    if (-not $base) { Write-Host "Python 3.9 oder neuer wurde nicht gefunden (winget install Python.Python.3.12)." -ForegroundColor Red; exit 1 }\n'
        '    $a = @($base | Select-Object -Skip 1) + @("-m", "venv", $VenvDir)\n'
        '    & $base[0] @a\n'
        '    if ($LASTEXITCODE -ne 0) { throw "venv konnte nicht erstellt werden" }\n'
        '}\n'
        '& $py -m pip install --disable-pip-version-check -q pyinstaller\n'
        'if ($LASTEXITCODE -ne 0) { throw "PyInstaller konnte nicht installiert werden" }\n'
        f'& $py -m PyInstaller --noconfirm --clean --onefile --console --name "{stem}" --distpath "$PSScriptRoot" --workpath "$env:TEMP\\usblens-build-{stem}" --specpath "$env:TEMP\\usblens-build-{stem}" "{stem}.py"\n'
        'if ($LASTEXITCODE -ne 0) { throw "Build fehlgeschlagen" }\n'
        f'Write-Host ""\nWrite-Host "Fertig: {stem}.exe" -ForegroundColor Green\n'
    )


def start_bat(stem):
    return (
        "@echo off\r\n"
        "cd /d \"%~dp0\"\r\n"
        f"if exist \"{stem}.exe\" (\r\n  \"{stem}.exe\" %*\r\n) else (\r\n"
        f"  where py >nul 2>nul && (py -3 \"{stem}.py\" %*) || (python \"{stem}.py\" %*)\r\n)\r\n"
        "pause\r\n"
    )


def readme(profile, stem):
    name = profile.get("name") or "Virtuelles Gerät"
    vid, pid = int(profile.get("vid", 0)), int(profile.get("pid", 0))
    return f"""# {name}

Eigenständiges virtuelles USB-Gerät ({vid:04X}:{pid:04X}, {len(profile.get('rules') or [])} Antwort-Regeln), exportiert aus USB Lens.

## Voraussetzung

usbip-win2 muss installiert sein: https://github.com/vadimgrn/usbip-win2/releases

## Starten

- `{stem}.exe` doppelklicken – oder ohne EXE: `start.bat` (benötigt Python 3.9+).
- Das Gerät wird automatisch eingesteckt; Beenden mit Strg+C zieht es wieder ab.

Optionen:

| Option | Wirkung |
| --- | --- |
| `-v` | Alle Anfragen anzeigen, auch Standard-Requests |
| `--port 3240` | Port des USB/IP-Servers |
| `--no-attach` | Nicht automatisch einstecken |
| `--image <Datei>` | Image-Datei für den Massenspeicher |

## EXE erstellen

```powershell
powershell -ExecutionPolicy Bypass -File .\\build.ps1
```

Das Skript `{stem}.py` braucht nur die Python-Standardbibliothek; die EXE läuft ohne installiertes Python.
"""


def export_dir(root, profile):
    stem = file_stem(profile.get("name"))
    path = os.path.join(root, stem)
    os.makedirs(path, exist_ok=True)
    files = {
        f"{stem}.py": bundle(profile),
        "build.ps1": build_ps1(stem),
        "start.bat": start_bat(stem),
        "README.md": readme(profile, stem),
    }
    for name, content in files.items():
        with open(os.path.join(path, name), "w", encoding="utf-8-sig" if name == "build.ps1" else "utf-8", newline="" if name.endswith(".bat") else None) as fh:
            fh.write(content)
    return path, stem


def export_zip(profile):
    stem = file_stem(profile.get("name"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"{stem}/{stem}.py", bundle(profile))
        z.writestr(f"{stem}/build.ps1", "﻿" + build_ps1(stem))
        z.writestr(f"{stem}/start.bat", start_bat(stem))
        z.writestr(f"{stem}/README.md", readme(profile, stem))
    return buf.getvalue(), stem


class BuildJob:
    def __init__(self):
        self.state = "idle"
        self.log = ""
        self.path = None
        self.exe = None
        self.name = None
        self.started = None
        self.task = None

    def status(self):
        return {"state": self.state, "log": self.log[-4000:], "path": self.path, "exe": self.exe, "name": self.name, "started": self.started}

    async def run(self, root, profile, on_change):
        self.state = "running"
        self.log = ""
        self.started = time.time()
        self.name = profile.get("name")
        self.exe = None
        try:
            path, stem = export_dir(root, profile)
            self.path = path
            on_change()
            if sys.platform != "win32":
                self.state = "exported"
                self.log = "EXE-Erstellung ist nur unter Windows möglich. Das Skript-Paket liegt im Export-Ordner."
                return
            venv = os.path.join(root, ".buildenv")
            args = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", os.path.join(path, "build.ps1"), "-VenvDir", venv]
            proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
                                                        stdin=asyncio.subprocess.DEVNULL, cwd=path, creationflags=0x08000000)
            while True:
                chunk = await proc.stdout.readline()
                if not chunk:
                    break
                self.log = (self.log + chunk.decode("utf-8", "replace"))[-20000:]
                on_change()
            code = await proc.wait()
            exe = os.path.join(path, stem + ".exe")
            if code == 0 and os.path.isfile(exe):
                self.exe = exe
                self.state = "done"
            else:
                self.state = "failed"
        except Exception as ex:
            self.state = "failed"
            self.log += f"\n{ex}"
        finally:
            on_change()
