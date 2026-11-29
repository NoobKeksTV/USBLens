import argparse
import asyncio
import os
import socket
import sys
import threading
import time
import webbrowser

from aiohttp import web

from . import __version__
from .capture import is_admin
from .server import resource_dir
from .server import App, build_app


def relaunch_elevated():
    import ctypes
    if getattr(sys, "frozen", False):
        exe = sys.executable
        params = " ".join(f'"{a}"' for a in sys.argv[1:])
    else:
        exe = sys.executable
        params = " ".join(['-m', 'usblens'] + [f'"{a}"' for a in sys.argv[1:]])
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, os.getcwd(), 1)
    return rc > 32


def say(msg, err=False):
    stream = sys.stderr if err else sys.stdout
    if stream:
        print(msg, file=stream)


def free_port(preferred):
    for port in [preferred] + list(range(preferred + 1, preferred + 50)):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ServerThread(threading.Thread):
    def __init__(self, app_state, host, port):
        super().__init__(daemon=True)
        self.state = app_state
        self.host = host
        self.port = port
        self.ready = threading.Event()
        self.loop = None
        self.runner = None
        self.error = None

    def run(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        try:
            self.loop.run_until_complete(self._start())
        except Exception as ex:
            self.error = ex
            self.ready.set()
            return
        self.ready.set()
        self.loop.run_forever()
        self.loop.run_until_complete(self.runner.cleanup())
        self.loop.close()

    async def _start(self):
        self.runner = web.AppRunner(build_app(self.state), access_log=None)
        await self.runner.setup()
        site = web.TCPSite(self.runner, self.host, self.port)
        await site.start()

    def shutdown(self):
        if self.loop and self.loop.is_running():
            self.loop.call_soon_threadsafe(self.loop.stop)
        self.join(timeout=5)


def main():
    ap = argparse.ArgumentParser(prog="usblens", description="USB Lens – USB-Kommunikation mitschneiden und analysieren")
    ap.add_argument("--port", type=int, default=8737)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--browser", action="store_true", help="Im Standardbrowser statt im eigenen Fenster öffnen")
    ap.add_argument("--headless", action="store_true", help="Nur den Server starten")
    ap.add_argument("--no-elevate", action="store_true", help="Nicht automatisch Administratorrechte anfordern")
    ap.add_argument("--usbpcap", help="Pfad zu USBPcapCMD.exe")
    ap.add_argument("--data", help="Ordner für Mitschnitte")
    ap.add_argument("--version", action="version", version=f"USB Lens {__version__}")
    args = ap.parse_args()

    if sys.platform == "win32" and not args.no_elevate and not is_admin():
        if relaunch_elevated():
            return
        say("Ohne Administratorrechte kann USBPcap nicht mitschneiden.", True)

    port = free_port(args.port) if args.host in ("127.0.0.1", "localhost") else args.port
    state = App(capture_dir=args.data, usbpcap=args.usbpcap)
    server = ServerThread(state, args.host, port)
    server.start()
    server.ready.wait()
    if server.error:
        say(f"Server konnte nicht gestartet werden: {server.error}", True)
        sys.exit(1)
    url = f"http://{'127.0.0.1' if args.host in ('0.0.0.0', '::') else args.host}:{port}/"

    if args.headless:
        say(f"USB Lens läuft auf {url}")
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
        server.shutdown()
        return

    if not args.browser:
        try:
            import webview
            try:
                webview.settings["ALLOW_DOWNLOADS"] = True
            except Exception:
                pass
            webview.create_window("USB Lens", url, width=1480, height=920, min_size=(1100, 680), background_color="#0B0D10")
            icon = os.path.join(resource_dir(), "app.ico")
            try:
                webview.start(icon=icon)
            except TypeError:
                webview.start()
            server.shutdown()
            return
        except Exception:
            pass

    webbrowser.open(url)
    say(f"USB Lens läuft auf {url} – Beenden mit Strg+C")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    server.shutdown()


if __name__ == "__main__":
    main()
