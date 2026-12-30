<div align="center">

![USB Lens](docs/banner.png)

**USB Lens** zeichnet die Kommunikation zwischen Windows-Programmen und USB-Geräten auf, macht sie lesbar, analysiert unbekannte Protokolle und kann Geräte als virtuellen Zwilling nachbilden.

![Release](https://img.shields.io/github/v/release/noobkekstv/usblens?style=flat-square&label=Release&color=5EC8FF)
![Windows](https://img.shields.io/badge/Windows-10%20%7C%2011-2b2f36?style=flat-square&logo=windows&logoColor=5EC8FF)
![Python](https://img.shields.io/badge/Python-3.9%2B-4584b6?style=flat-square&logo=python&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-17%20passing-4fd18b?style=flat-square)
![Lizenz](https://img.shields.io/badge/Lizenz-proprietär-9aa7b3?style=flat-square)

</div>

---

## Was es kann

- **Live-Mitschnitt** einzelner Geräte oder kompletter USB-Controller (über USBPcap)
- **Paketliste** mit Dekodierung von Standard-Requests, Deskriptoren, CDC-Seriell, HID, Mass Storage und Vendor-Requests (FTDI, CP210x, CH34x, PL2303)
- **Datenstrom** als Gesprächsverlauf: PC links, Gerät rechts – Text, Hex oder beides
- **Protokoll-Decoder** übersetzen die Pakete automatisch in Klartext (HID, SCSI, Modbus, MIDI, MTP, ADB, USBTMC, CCID, DFU, Bluetooth-HCI, Netzwerk, Drucker …)
- **Analyse** unbekannter Binärprotokolle: Start-/Endbytes, Längenfelder, Prüfsummen, Befehlsgruppen, Byte-Matrix, Anfrage → Antwort, Challenge-Response-Erkennung
- **Gerät abfragen:** aktiv alle Deskriptoren, HID-Reports und serielle Standard-Abfragen (SCPI, AT, Marlin, GRBL, CAT, Modbus) auslesen; bei USB-Sticks die **echte Kapazität prüfen** (Fake-Erkennung, gründlich mit Früh-Abbruch oder schnelle Stichprobe)
- **Emulator:** ein USB-Gerät nachbilden – aus einem Mitschnitt geklont oder aus einer Vorlage – mit Regeln, berechneten Antworten und Export als eigenständige EXE
- **Export/Import** als pcap (Wireshark), CSV, JSON und rohe Byte-Ströme

Alle Aufzeichnungen werden automatisch als pcap unter `Dokumente\USB Lens` gespeichert.

## Schnellstart

**Voraussetzung:** USBPcap installieren (in Wireshark mitliefern oder als eigenständigen Installer von desowin.org), danach Windows neu starten. USB Lens findet `USBPcapCMD.exe` automatisch.

```text
1. USBLens.exe starten (fordert Administratorrechte selbst an)
2. Links unter „Quelle" das Gerät anhaken
3. „Aufzeichnen" drücken und die zu untersuchende Aktion auslösen
4. „Stoppen" – oder live mitlesen
```

Mitschnitte lassen sich auch per Drag & Drop öffnen (`.pcap` / `.pcapng`, z. B. aus Wireshark).

## Aus dem Quellcode starten

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\python run.py
```

| Option | Wirkung |
| --- | --- |
| `--browser` | Oberfläche im Standardbrowser statt im eigenen Fenster |
| `--headless` | Nur den lokalen Server starten |
| `--port 8737` | Port des lokalen Servers (nur `127.0.0.1`) |
| `--usbpcap <Pfad>` | Pfad zu `USBPcapCMD.exe` |
| `--data <Ordner>` | Speicherort der Mitschnitte |
| `--no-elevate` | Keine Administratorrechte anfordern |

## EXE bauen

```powershell
.\build.ps1
```

Erzeugt `dist\USBLens.exe` (eine Datei, fordert Administratorrechte an). Alternativ über den GitHub-Actions-Workflow **Build** (manuell gestartet).

## Tests

```powershell
.\.venv\Scripts\pip install -r requirements-dev.txt
.\.venv\Scripts\python -m pytest -q tests
```

---

<details>
<summary><b>Erkannte Protokolle</b></summary>

| Bereich | Was dekodiert wird |
| --- | --- |
| HID (Tastatur, Maus, Gamepad, Touch, eigene HID-Geräte) | Report-Deskriptor wird gelesen, jeder Report in Felder zerlegt: Tasten, Achsen, Rad, Consumer-Tasten, Vendor-Daten; Boot-Tastatur/-Maus auch ohne Deskriptor; SET/GET_REPORT, SET_IDLE |
| Massenspeicher (USB-Sticks, Festplatten, Kartenleser) | CBW/CSW, SCSI-Befehle mit LBA und Länge, INQUIRY (Hersteller/Produkt), Kapazität, Sense-Fehler, Bootsektor-/Partitionserkennung |
| USB-Seriell-Chips | FTDI, CP210x, CH34x, PL2303 und CDC: Baudrate, Datenformat, DTR/RTS, Flusssteuerung, Modemstatus, Latenz, Bitbang/MPSSE, EEPROM |
| Serielle Protokolle in den Daten | Modbus RTU (inkl. CRC-Prüfung), Modbus ASCII, NMEA (GPS), AT-Befehle, SCPI, JSON |
| Messgeräte | USBTMC: SCPI-Befehle und -Antworten ohne Header |
| Smartcards | CCID: Einschalten/ATR, APDUs (SELECT, READ BINARY, VERIFY …) mit Statuswort-Klartext |
| Smartphones/Kameras | MTP/PTP: Operationen, Antworten, Ereignisse; Android ADB: CNXN/OPEN/WRTE mit Inhalt |
| MIDI | Note On/Off mit Notennamen, Controller, Program Change, Pitch Bend, SysEx |
| Firmware-Updates | DFU/DfuSe: DNLOAD/UPLOAD/GETSTATUS mit Zustand |
| Bluetooth-Adapter | HCI-Befehle und -Ereignisse, ACL |
| Netzwerkadapter | CDC-ECM, NCM, RNDIS: Ethernet, ARP, IPv4/IPv6, TCP/UDP mit Diensterkennung |
| Drucker | PJL, ESC/POS, PostScript, ZPL |

Herstellerspezifische Binärprotokolle lassen sich naturgemäß nicht automatisch übersetzen – dafür gibt es den Tab **Analyse**.

</details>

<details>
<summary><b>Analyse unbekannter Protokolle</b></summary>

Im Tab **Analyse** ein Gerät wählen (optional Endpunkt und Trennzeichen). USB Lens untersucht alle Nutzdaten getrennt nach Richtung:

- **Erkenntnisse:** festes Startbyte, typisches Endbyte, Längenfeld (Position, 8/16 Bit, Bezug), Prüfsumme (Summe 8/16, XOR, CRC-8, CRC-8/Maxim, CRC-16 Modbus/CCITT/XMODEM/Kermit, CRC-32), feste Länge, Textanteil.
- **Nachrichtengruppen:** Nachrichten mit gleichem Anfang (Befehlscode) werden zusammengefasst. Ein Klick zeigt die **Byte-Matrix**: konstante, wenig veränderliche und variable Bytes farbig, Prüfsummen- und Längenfelder markiert.
- **Anfrage → Antwort:** jede unterschiedliche Anfrage mit den Antworten darauf; Varianten zeigen, wo Messwerte oder Zähler stecken.
- **Berechenbarkeit der Antworten:** USB Lens prüft pro Befehl/Endpunkt, ob die Antwort aus der Anfrage berechenbar ist – Echo, XOR-/Additions-Schlüssel, Prüfsumme über die Anfrage, wValue-Echo, konstant – oder **nicht herleitbar**.
- **Zeit, Zähler & Challenge-Response:** Zeitwerte (Unix, BCD, Text), Zähler, Zufalls- und Messwerte werden erkannt. Bleibt kein Muster übrig, wird die Stelle als vermutlich kryptografisch (Challenge-Response) markiert. Zu jedem Fund gibt es den passenden Emulator-Platzhalter zum Kopieren.

Echte kryptografische Challenge-Response-Verfahren (z. B. AES) lassen sich ohne Schlüssel grundsätzlich nicht aus Mitschnitten nachbilden – der Detektor weist genau darauf hin.

### Speicherabbild (adressindizierte Control-Reads)

Nutzt ein Gerät einen Control-Befehl, dessen wValue/wIndex als **Adresse** dient, baut die Analyse daraus ein **Speicherabbild**: Adressraum, Zellengröße, Standardwert, Seitenübersicht und ein Hex/ASCII-Raster. Beim Klonen wird das zu **einer** kompakten Speichertabelle-Regel – inklusive **zusammengesetztem Schlüssel**, wenn die Antwort zusätzlich von einem vorherigen Befehl abhängt.

</details>

<details>
<summary><b>Gerät abfragen</b></summary>

Der Tab **Gerät abfragen** spricht aktiv mit einem angeschlossenen Gerät – ohne Treiberwechsel:

- **Alle USB-Geräte** mit VID/PID, Hersteller, Geschwindigkeit und Port.
- **Deskriptoren direkt vom Gerät:** Device, Configurations, Strings, BOS, Device Qualifier, Microsoft-OS-Deskriptor und HID-Report-Deskriptoren. Daraus eine Übersicht „Was das Gerät kann".
- **HID-Geräte:** Reports lesen, live mitlesen, Output- und Feature-Reports senden – mit Dekodierung.
- **Serielle Geräte:** Port öffnen, Standard-Abfragen (SCPI `*IDN?`, AT/ATI, Marlin `M115`, GRBL `$I`, CAT, ICOM CI-V, Modbus) und Terminal.
- **Bekannte Geräte:** USB-HID-Relaisplatinen (16C0:05DF) werden erkannt und lassen sich schalten.
- **Fake-Kapazität prüfen:** bei Speichergeräten die echte nutzbare Größe messen (dateibasiert, wie H2testw/F3). USB Lens erkennt die Laufwerke selbst (Buchstabe, Name, Größe, USB/Wechsel) und ordnet sie über VID/PID dem gewählten Gerät zu – so ist klar, welches Laufwerk zu welchem Stick gehört, auch bei mehreren gleich benannten. **Gründlich** schreibt und liest den freien Platz zurück, prüft in Abständen und bricht beim ersten Fehler ab (ein 1-TB-Fake mit echten 64 GB ist entlarvt, ohne 1 TB zu schreiben). **Schnell** schreibt nur verteilte Stichproben über eine Sparse-Datei (kein Vollschreiben, nur NTFS). **Schnell (roh)** schreibt Stichproben direkt in die Sektoren des Datenträgers (am Dateisystem vorbei, daher auch FAT/exFAT; sichert jeden Sektor vorher und schreibt ihn zurück, sperrt das Laufwerk, nur USB-/Wechseldatenträger, Adminrechte nötig). Alle Modi erkennen Wrap-around und still verworfene Schreibzugriffe. Bei einem erkannten Fake kann USB Lens den Datenträger **auf die echte Größe kappen** (einzelne Partition nur über die reale Kapazität, wie f3fix – macht den Stick sicher nutzbar, ändert aber nicht, was der Controller meldet; dafür braucht es das MPTool des Controllers). Zusätzlich liest USB Lens die **Identität** des Speichergeräts aus (Hersteller, Produkt, Revision, Seriennummer aus dem Storage-Descriptor); den genauen Controller-Chip und die NAND-Flash-ID liefert es nicht – dafür bleibt ChipGenius/ChipEasy das Werkzeug.

Nur Windows (nutzt Windows-USB-Schnittstellen). Standard-Abfragen senden nur lesende Befehle.

</details>

<details>
<summary><b>Emulator</b></summary>

Der Emulator bildet ein USB-Gerät nach. Windows sieht es wie ein echtes, lädt den Treiber, und die Software am PC spricht damit – die Antworten kommen aus deinen Regeln.

**Voraussetzung:** [usbip-win2](https://github.com/vadimgrn/usbip-win2/releases) installieren. USB Lens startet einen USB/IP-Server auf `127.0.0.1:3240`.

1. Echtes Gerät aufzeichnen und dabei alle Funktionen benutzen, die später funktionieren sollen.
2. **Neu → Aus Mitschnitt klonen** – übernimmt VID/PID, Deskriptoren und jede Anfrage mit Antwort als Regel.
3. Echtes Gerät abziehen, **Einstecken** drücken.

**Regeln** unterstützen Vergleichsmodi (ist genau / beginnt mit / enthält / Regex), Text- und Hex-Antworten, Verzögerung, Control-Requests über EP 0 sowie **berechnete Antworten** mit Platzhaltern:

- Werte aus der Anfrage: `{echo:Pos:Länge}`, `{xor:Pos:Länge:KEY}`, `{add:Pos:Länge:KEY}`, `{wvalue}`, `{windex}`, `{wlength}`
- Prüfsummen über die Anfrage: `{reqcrc16}`, `{reqxor8}`, `{reqsum8}` u. a.
- Prüfsummen/Längen über die Antwort: `{crc16}`, `{xor8}`, `{len}` …
- Zeit & Zähler: `{time32}`, `{bcdtime}`, `{counter16:Start:Schritt}`, `{rand:n}`

Beim Klonen erkennt der Builder automatisch, ob eine Antwort eine **Funktion der Anfrage** ist (Echo, XOR-/Additions-Schlüssel, Echo+Prüfsumme) und erzeugt dann eine berechnete Regel statt starrer Einzelpaare – die auch für nie aufgezeichnete Anfragen rechnet. Ist die Antwort kryptografisch, bleibt es bei der aufgezeichneten Tabelle, und der Detektor weist darauf hin.

**Vorlagen:** serielles Gerät (CDC), herstellerspezifisch (WinUSB), HID-Gerät, USB-Stick (SCSI, aus Image oder RAM-Laufwerk).

**Live-Ansicht:** jede eingehende Anfrage mit Ergebnis (per Regel / automatisch / ohne Regel), Filter, „Regel anlegen", automatische Aufzeichnung beim Einstecken.

**Als Programm exportieren:** **EXE erstellen** baut eine einzelne `.exe`, die nur dieses virtuelle Gerät bereitstellt; **Skript-Paket** liefert ein ZIP mit Python-Skript (nur Standardbibliothek), `build.ps1` und `start.bat`.

Grenzen: Isochrone Geräte (Audio/Video) werden nicht unterstützt. Challenge-Response ohne Schlüssel lässt sich nur für aufgezeichnete Challenges wiedergeben.

</details>

<details>
<summary><b>Wie die Pakete zu lesen sind</b></summary>

USBPcap sitzt zwischen Windows-Treiber und USB-Controller und sieht jeden USB-Request zweimal: beim **Absenden** (*zum Gerät*) und beim **Abschluss** (*vom Gerät*).

- Daten, die der PC **sendet** (OUT), stehen im Absende-Paket.
- Daten, die der PC **empfängt** (IN), stehen im Abschluss-Paket; das Absende-Paket ist nur die Leseanforderung.

Einzelne Bit-Ebenen-Vorgänge (Token, NAK, Handshakes) sind softwareseitig nicht sichtbar – dafür wäre ein Hardware-USB-Analyzer nötig.

</details>

<details>
<summary><b>Projektaufbau</b></summary>

| Datei | Inhalt |
| --- | --- |
| `usblens/main.py` | Start, Rechteanforderung, Fenster |
| `usblens/server.py` | Lokaler HTTP-/WebSocket-Server |
| `usblens/capture.py` | Steuerung von USBPcapCMD, Geräteliste |
| `usblens/pcap.py` | pcap/pcapng lesen und schreiben |
| `usblens/usb.py` | USBPcap-Header und USB-Protokolle dekodieren |
| `usblens/session.py` | Paketspeicher, Zuordnung, Statistik, Export |
| `usblens/decoders/` | Protokoll-Decoder |
| `usblens/analysis.py` | Strukturanalyse unbekannter Protokolle |
| `usblens/probe/` | Geräteabfrage (Windows-USB-/HID-/COM-Schnittstellen) |
| `usblens/emu/` | Emulator: USB/IP-Server, virtuelles Gerät, Regeln, Profile, Klonen |
| `usblens/web/` | Oberfläche |

</details>

---

<div align="center">
<sub>© Lars · Alle Rechte vorbehalten</sub>
</div>
