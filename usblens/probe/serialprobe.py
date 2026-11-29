import threading
import time

from ..decoders.base import crc16_modbus
from ..decoders.serial import modbus_rtu, nmea, text_kind


def _mb(body):
    return (body + crc16_modbus(body).to_bytes(2, "little")).hex(" ").upper()


QUERIES = [
    {"id": "listen", "group": "Allgemein", "label": "Nur zuhören (2 s)", "fmt": "text", "data": "", "wait": 2.0, "info": "Zeigt, ob das Gerät von selbst sendet (z. B. GPS/NMEA, Messwerte)"},
    {"id": "scpi", "group": "Messgeräte", "label": "SCPI *IDN?", "fmt": "text", "data": "*IDN?\\n", "info": "Hersteller, Modell, Seriennummer, Firmware (Netzteile, Multimeter, Oszilloskope)"},
    {"id": "at", "group": "Modems & Module", "label": "AT", "fmt": "text", "data": "AT\\r", "info": "Prüft, ob ein AT-Befehlssatz antwortet (Modem, GSM, ESP, Bluetooth-Modul)"},
    {"id": "ati", "group": "Modems & Module", "label": "ATI", "fmt": "text", "data": "ATI\\r", "info": "Modulkennung"},
    {"id": "atgmr", "group": "Modems & Module", "label": "AT+GMR", "fmt": "text", "data": "AT+GMR\\r\\n", "info": "Firmware-Version (ESP8266/ESP32)"},
    {"id": "marlin", "group": "3D-Drucker & CNC", "label": "Marlin M115", "fmt": "text", "data": "M115\\n", "info": "Firmware und Fähigkeiten eines 3D-Druckers"},
    {"id": "grbl", "group": "3D-Drucker & CNC", "label": "GRBL $I", "fmt": "text", "data": "$I\\n", "info": "Build-Info einer GRBL-CNC-Steuerung"},
    {"id": "kenwood", "group": "Funkgeräte (CAT)", "label": "Kenwood/Yaesu/Elecraft ID;", "fmt": "text", "data": "ID;", "info": "Modellkennung über CAT"},
    {"id": "freq", "group": "Funkgeräte (CAT)", "label": "Frequenz FA;", "fmt": "text", "data": "FA;", "info": "Aktuelle VFO-A-Frequenz"},
    {"id": "civ", "group": "Funkgeräte (CAT)", "label": "ICOM CI-V Geräte-ID", "fmt": "hex", "data": "FE FE 00 E0 19 00 FD", "info": "Transceiver-ID per Broadcast (CI-V)"},
    {"id": "mbid", "group": "Industrie", "label": "Modbus RTU Geräte-ID (Slave 1)", "fmt": "hex", "data": _mb(bytes([1, 0x2B, 0x0E, 0x01, 0x00])), "info": "Read Device Identification (Funktion 43/14)"},
    {"id": "mbreg", "group": "Industrie", "label": "Modbus RTU Register 0 (Slave 1)", "fmt": "hex", "data": _mb(bytes([1, 0x03, 0, 0, 0, 1])), "info": "Liest Holding-Register 0"},
    {"id": "lcus", "group": "Relais", "label": "LCUS-Relais Status", "fmt": "hex", "data": "FF", "info": "Statusabfrage serieller LCUS-Relaismodule (CH340)"},
    {"id": "help", "group": "Allgemein", "label": "help", "fmt": "text", "data": "help\\r\\n", "info": "Viele Eigenbau-Firmwares listen damit ihre Befehle"},
    {"id": "qm", "group": "Allgemein", "label": "?", "fmt": "text", "data": "?\\r\\n", "info": "Kurzhilfe/Status (z. B. GRBL-Status)"},
    {"id": "version", "group": "Allgemein", "label": "version", "fmt": "text", "data": "version\\r\\n", "info": "Firmware-Version"},
]

DEFAULT_QUERIES = ["listen", "scpi", "at", "marlin", "grbl", "kenwood", "civ", "mbid", "help", "qm", "version"]


def interpret(data, to_device=False):
    if not data:
        return None
    m = modbus_rtu(data, to_device)
    if m:
        return m
    n = nmea(data.split(b"\n")[0] + b"\n") if data.startswith((b"$", b"!")) else None
    if n:
        return n
    if data.startswith(b"\xfe\xfe") and data.endswith(b"\xfd") and len(data) >= 6:
        return f"ICOM CI-V Antwort von Adresse 0x{data[3]:02X}" + (f", Transceiver-ID 0x{data[6]:02X}" if len(data) > 7 and data[4] == 0x19 else "")
    k = text_kind(data, to_device)
    if k:
        return k[1]
    try:
        t = data.decode("utf-8").strip()
    except UnicodeDecodeError:
        return None
    if t.startswith("FIRMWARE_NAME:"):
        return "Marlin-Firmware: " + t.split("FIRMWARE_NAME:", 1)[1].split(" ")[0]
    if t.startswith("[VER:") or t.startswith("Grbl"):
        return "GRBL: " + t.splitlines()[0]
    if t.startswith("ID") and t.endswith(";") and t[2:-1].isdigit():
        return f"CAT-Modellkennung {t[2:-1]}"
    if t.startswith("FA") and t.endswith(";") and t[2:-1].isdigit():
        f = int(t[2:-1])
        return f"Frequenz {f / 1e6:.6f} MHz".replace(".", ",")
    if t.startswith("CH") and ":" in t:
        return "Relais-Status: " + " ".join(t.split())
    if t in ("?", "ERR", "ERROR", "Unknown command", "unknown command"):
        return "Befehl nicht unterstützt"
    if t:
        return "Textantwort"
    return None


class SerialSession:
    def __init__(self, port, baud, on_data, demo=None):
        self.port = port
        self.baud = baud
        self.on_data = on_data
        self.demo = demo
        self.ser = None
        self.thread = None
        self.running = False
        self.lock = threading.Lock()
        self.capture = None

    def open(self):
        if self.demo is not None:
            self.ser = self.demo
        else:
            import serial
            self.ser = serial.Serial(self.port, self.baud, timeout=0.05, write_timeout=1)
        self.running = True
        self.thread = threading.Thread(target=self._reader, daemon=True)
        self.thread.start()

    def _reader(self):
        while self.running:
            try:
                data = self.ser.read(4096)
            except Exception:
                break
            if data:
                with self.lock:
                    if self.capture is not None:
                        self.capture.extend(data)
                self.on_data(data)
        self.running = False

    def write(self, data):
        self.ser.write(data)
        try:
            self.ser.flush()
        except Exception:
            pass

    def set_lines(self, dtr=None, rts=None):
        if dtr is not None:
            self.ser.dtr = dtr
        if rts is not None:
            self.ser.rts = rts

    def query(self, data, wait=0.8, quiet=0.15):
        with self.lock:
            self.capture = bytearray()
        start = time.time()
        if data:
            self.write(data)
        last_len = 0
        last_change = time.time()
        while time.time() - start < wait:
            time.sleep(0.02)
            with self.lock:
                n = len(self.capture)
            if n != last_len:
                last_len = n
                last_change = time.time()
            elif n and time.time() - last_change >= quiet and data:
                break
        with self.lock:
            out = bytes(self.capture)
            self.capture = None
        return out, time.time() - start

    def close(self):
        self.running = False
        try:
            if self.ser is not None:
                self.ser.close()
        except Exception:
            pass
