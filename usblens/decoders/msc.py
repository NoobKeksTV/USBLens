import struct

from .base import Result, ascii_field, be16, be32, size_text, u32


def de(n):
    return f"{n:,}".replace(",", ".")

SCSI = {
    0x00: "TEST UNIT READY", 0x03: "REQUEST SENSE", 0x04: "FORMAT UNIT", 0x12: "INQUIRY", 0x15: "MODE SELECT(6)",
    0x1A: "MODE SENSE(6)", 0x1B: "START STOP UNIT", 0x1D: "SEND DIAGNOSTIC", 0x1E: "PREVENT ALLOW MEDIUM REMOVAL",
    0x23: "READ FORMAT CAPACITIES", 0x25: "READ CAPACITY(10)", 0x28: "READ(10)", 0x2A: "WRITE(10)",
    0x2F: "VERIFY(10)", 0x35: "SYNCHRONIZE CACHE(10)", 0x43: "READ TOC", 0x46: "GET CONFIGURATION",
    0x4A: "GET EVENT STATUS NOTIFICATION", 0x51: "READ DISC INFORMATION", 0x55: "MODE SELECT(10)",
    0x5A: "MODE SENSE(10)", 0x88: "READ(16)", 0x8A: "WRITE(16)", 0x9E: "SERVICE ACTION IN(16)",
    0xA0: "REPORT LUNS", 0xA1: "ATA PASS-THROUGH(12)", 0x85: "ATA PASS-THROUGH(16)", 0xA8: "READ(12)",
    0xAA: "WRITE(12)", 0xBB: "SET CD SPEED", 0xBD: "MECHANISM STATUS", 0xBE: "READ CD",
}

SENSE_KEYS = {0: "NO SENSE", 1: "RECOVERED ERROR", 2: "NOT READY", 3: "MEDIUM ERROR", 4: "HARDWARE ERROR",
              5: "ILLEGAL REQUEST", 6: "UNIT ATTENTION", 7: "DATA PROTECT", 0xB: "ABORTED COMMAND"}
ASC = {(0x3A, 0): "Kein Medium", (0x20, 0): "Ungültiger Befehl", (0x24, 0): "Ungültiges Feld im CDB",
       (0x28, 0): "Medium gewechselt", (0x29, 0): "Reset", (0x04, 1): "Wird bereit", (0x27, 0): "Schreibgeschützt",
       (0x21, 0): "LBA außerhalb", (0x11, 0): "Lesefehler", (0x0C, 0): "Schreibfehler"}
PERIPH = {0: "Festplatte/Stick", 1: "Band", 5: "CD/DVD", 7: "Optisch", 0x0E: "RBC", 0x1F: "unbekannt"}


def _cdb_summary(cb, dlen):
    op = cb[0]
    name = SCSI.get(op, f"SCSI 0x{op:02X}")
    fields = [("SCSI-Befehl", f"0x{op:02X} {name}")]
    extra = ""
    if op in (0x28, 0x2A, 0x2F) and len(cb) >= 10:
        lba, n = be32(cb, 2), be16(cb, 7)
        extra = f" LBA {de(lba)}, {n} {'Block' if n == 1 else 'Blöcke'}"
        fields += [("LBA", lba), ("Blöcke", n)]
    elif op in (0x88, 0x8A) and len(cb) >= 16:
        lba, n = struct.unpack_from(">QI", cb, 2)
        extra = f" LBA {de(lba)}, {n} Blöcke"
        fields += [("LBA", lba), ("Blöcke", n)]
    elif op in (0xA8, 0xAA) and len(cb) >= 12:
        lba, n = be32(cb, 2), be32(cb, 6)
        extra = f" LBA {de(lba)}, {n} Blöcke"
    elif op == 0x12:
        if cb[1] & 1:
            extra = f" VPD-Seite 0x{cb[2]:02X}"
    elif op == 0x1B:
        extra = " " + {0: "Stopp", 1: "Start", 2: "Auswerfen", 3: "Laden"}.get(cb[4] & 3, "")
    elif op == 0x1E:
        extra = " sperren" if cb[4] & 1 else " freigeben"
    elif op in (0x1A, 0x5A):
        extra = f" Seite 0x{cb[2] & 0x3F:02X}"
    return name + extra, fields


def decode(dev, p, iface, info):
    st = dev.state.setdefault("msc", {})
    data = p.payload
    if not data:
        return None
    if not p.from_device and not p.ep_in and len(data) == 31 and u32(data) == 0x43425355:
        tag, dlen, flags, lun, cblen = struct.unpack_from("<IIBBB", data, 4)
        cb = data[15:15 + max(1, min(16, cblen))]
        summary, fields = _cdb_summary(cb, dlen)
        st["cmd"] = (cb[0], tag, dlen, bool(flags & 0x80), bytes(cb))
        fields = [("Tag", f"0x{tag:08X}"), ("Datenlänge", f"{dlen} B {'(lesen)' if flags & 0x80 else '(schreiben)' if dlen else ''}"),
                  ("LUN", lun)] + fields + [("CDB", cb.hex(" ").upper())]
        return Result("SCSI", f"CBW {summary}" + (f" · {size_text(dlen)} {'←' if flags & 0x80 else '→'}" if dlen else ""), fields, "Mass Storage (Bulk-Only)")
    if p.from_device and p.ep_in and len(data) == 13 and u32(data) == 0x53425355:
        tag, residue, status = struct.unpack_from("<IIB", data, 4)
        cmd = st.get("cmd")
        name = SCSI.get(cmd[0], "") if cmd else ""
        txt = {0: "OK", 1: "Fehlgeschlagen", 2: "Phasenfehler"}.get(status, f"Status {status}")
        return Result("SCSI", f"CSW {txt}" + (f" · {name}" if name else "") + (f" · Rest {residue} B" if residue else ""),
                      [("Tag", f"0x{tag:08X}"), ("Status", txt), ("Residue", residue)], "Mass Storage (Bulk-Only)")
    cmd = st.get("cmd")
    if not cmd:
        return None
    op = cmd[0]
    is_data_in = p.from_device and p.ep_in
    is_data_out = not p.from_device and not p.ep_in
    if not (is_data_in or is_data_out):
        return None
    if op == 0x12 and is_data_in and len(data) >= 36:
        vendor, product, rev = ascii_field(data[8:16]), ascii_field(data[16:32]), ascii_field(data[32:36])
        dev.state["msc_inquiry"] = (vendor, product, rev)
        return Result("SCSI", f"INQUIRY-Daten: {vendor} {product} {rev} · {PERIPH.get(data[0] & 0x1F, 'Typ ' + str(data[0] & 0x1F))}{' · wechselbar' if data[1] & 0x80 else ''}",
                      [("Hersteller", vendor), ("Produkt", product), ("Revision", rev), ("Gerätetyp", PERIPH.get(data[0] & 0x1F, data[0] & 0x1F)),
                       ("Wechselmedium", "ja" if data[1] & 0x80 else "nein")], "SCSI INQUIRY")
    if op == 0x25 and is_data_in and len(data) >= 8:
        last, bs = be32(data, 0), be32(data, 4)
        size = (last + 1) * bs
        dev.state["msc_capacity"] = (last + 1, bs)
        return Result("SCSI", f"Kapazität: {size_text(size)} ({de(last + 1)} × {bs} B)",
                      [("Letzter Block", last), ("Blockgröße", bs), ("Gesamt", size_text(size))], "SCSI READ CAPACITY")
    if op == 0x9E and is_data_in and len(data) >= 12:
        last, bs = struct.unpack_from(">QI", data, 0)
        dev.state["msc_capacity"] = (last + 1, bs)
        return Result("SCSI", f"Kapazität: {size_text((last + 1) * bs)}", [("Blöcke", last + 1), ("Blockgröße", bs)], "SCSI READ CAPACITY(16)")
    if op == 0x03 and is_data_in and len(data) >= 14:
        key, asc, ascq = data[2] & 0x0F, data[12], data[13]
        txt = f"{SENSE_KEYS.get(key, key)}" + (f" · {ASC.get((asc, ascq), f'ASC {asc:02X}/{ascq:02X}')}" if asc or ascq else "")
        return Result("SCSI", f"Sense: {txt}", [("Sense Key", SENSE_KEYS.get(key, key)), ("ASC/ASCQ", f"{asc:02X}/{ascq:02X} {ASC.get((asc, ascq), '')}")], "SCSI Sense")
    if op == 0x23 and is_data_in and len(data) >= 12:
        n, bs = be32(data, 4), int.from_bytes(data[9:12], "big")
        return Result("SCSI", f"Formatkapazität: {size_text(n * bs)}", [("Blöcke", n), ("Blockgröße", bs)], None)
    if op in (0x28, 0x88, 0xA8, 0x2A, 0x8A, 0xAA):
        lba = be32(cmd[4], 2) if op in (0x28, 0x2A, 0xA8, 0xAA) else struct.unpack_from(">Q", cmd[4], 2)[0]
        kind = "Gelesen" if is_data_in else "Geschrieben"
        hint = ""
        if len(data) >= 512 and data[510:512] == b"\x55\xAA":
            if data[3:11] == b"NTFS    ":
                hint = " · NTFS-Bootsektor"
            elif data[82:87] == b"FAT32" or data[54:59] in (b"FAT16", b"FAT12"):
                hint = " · FAT-Bootsektor"
            elif data[3:11] == b"EXFAT   ":
                hint = " · exFAT-Bootsektor"
            elif lba == 0:
                hint = " · Partitionstabelle (MBR)"
        elif len(data) >= 8 and data[:8] == b"EFI PART":
            hint = " · GPT-Header"
        return Result("SCSI", f"{kind}: {size_text(len(data))} ab LBA {de(lba)}{hint}", [("LBA", lba)], None)
    return Result("SCSI", f"Daten zu {SCSI.get(op, hex(op))} · {len(data)} B", [], None)


def decode_control(dev, p, setup, iface):
    if setup["type"] != "Class":
        return None
    if setup["bRequest"] == 0xFE:
        if p.from_device and p.payload:
            return Result("SCSI", f"GET_MAX_LUN: {p.payload[0] + 1} Laufwerk(e)", [], None)
        return Result("SCSI", "GET_MAX_LUN", [], None)
    if setup["bRequest"] == 0xFF:
        return Result("SCSI", "Bulk-Only Mass Storage Reset", [], None)
    return None
