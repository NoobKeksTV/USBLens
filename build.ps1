$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

function Find-Python {
    foreach ($cand in @(@("py", "-3"), @("python"), @("python3"))) {
        $exe = $cand[0]
        if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
        $chk = @($cand | Select-Object -Skip 1) + @("-c", "import sys; print(sys.version_info >= (3, 9))")
        try {
            $ok = & $exe @chk 2>$null
            if ($ok -eq "True") { return ,$cand }
        } catch { }
    }
    return $null
}

if (-not (Test-Path .venv\Scripts\python.exe)) {
    $py = Find-Python
    if (-not $py) {
        Write-Host "Python 3.9 oder neuer wurde nicht gefunden." -ForegroundColor Red
        Write-Host "Installation: winget install Python.Python.3.12   (danach neues Terminal oeffnen)"
        exit 1
    }
    $venvArgs = @($py | Select-Object -Skip 1) + @("-m", "venv", ".venv")
    & $py[0] @venvArgs
    if ($LASTEXITCODE -ne 0) { throw "venv konnte nicht erstellt werden" }
}

.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt

.\.venv\Scripts\python.exe -m PyInstaller `
  --noconfirm --clean --onefile --windowed --uac-admin `
  --name "USBLens" --icon "usblens\web\app.ico" `
  --add-data "usblens\web;usblens\web" --add-data "usblens\emu\*.py;usblens\emu" `
  --collect-all webview `
  run.py

Write-Host ""
Write-Host "Fertig: dist\USBLens.exe" -ForegroundColor Green
