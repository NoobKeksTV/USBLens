import ctypes
import re
import struct
import threading
from ctypes import wintypes

setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
cfgmgr = ctypes.WinDLL("cfgmgr32", use_last_error=True)
hid = ctypes.WinDLL("hid", use_last_error=True)

HANDLE = wintypes.HANDLE
INVALID_HANDLE = HANDLE(-1).value
PTR_SIZE = ctypes.sizeof(ctypes.c_void_p)

DIGCF_PRESENT = 0x02
DIGCF_ALLCLASSES = 0x04
DIGCF_DEVICEINTERFACE = 0x10
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 1
FILE_SHARE_WRITE = 2
OPEN_EXISTING = 3

SPDRP_DEVICEDESC = 0x00
SPDRP_DRIVER = 0x09
SPDRP_MFG = 0x0B
SPDRP_FRIENDLYNAME = 0x0C

IOCTL_USB_GET_NODE_INFORMATION = 0x220408
IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION = 0x220410
IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME = 0x220420
IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX = 0x220448


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD), ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def parse(cls, s):
        s = s.strip("{}")
        a, b, c, d, e = s.split("-")
        g = cls()
        g.Data1, g.Data2, g.Data3 = int(a, 16), int(b, 16), int(c, 16)
        raw = bytes.fromhex(d + e)
        for i in range(8):
            g.Data4[i] = raw[i]
        return g


class SP_DEVINFO_DATA(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("ClassGuid", GUID), ("DevInst", wintypes.DWORD), ("Reserved", ctypes.c_void_p)]


class SP_DEVICE_INTERFACE_DATA(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("InterfaceClassGuid", GUID), ("Flags", wintypes.DWORD), ("Reserved", ctypes.c_void_p)]


class HIDD_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Size", wintypes.ULONG), ("VendorID", wintypes.USHORT), ("ProductID", wintypes.USHORT), ("VersionNumber", wintypes.USHORT)]


class HIDP_CAPS(ctypes.Structure):
    _fields_ = [("Usage", wintypes.USHORT), ("UsagePage", wintypes.USHORT), ("InputReportByteLength", wintypes.USHORT),
                ("OutputReportByteLength", wintypes.USHORT), ("FeatureReportByteLength", wintypes.USHORT),
                ("Reserved", wintypes.USHORT * 17), ("NumberLinkCollectionNodes", wintypes.USHORT),
                ("NumberInputButtonCaps", wintypes.USHORT), ("NumberInputValueCaps", wintypes.USHORT),
                ("NumberInputDataIndices", wintypes.USHORT), ("NumberOutputButtonCaps", wintypes.USHORT),
                ("NumberOutputValueCaps", wintypes.USHORT), ("NumberOutputDataIndices", wintypes.USHORT),
                ("NumberFeatureButtonCaps", wintypes.USHORT), ("NumberFeatureValueCaps", wintypes.USHORT),
                ("NumberFeatureDataIndices", wintypes.USHORT)]


HDEVINFO = ctypes.c_void_p

setupapi.SetupDiGetClassDevsW.argtypes = [ctypes.POINTER(GUID), wintypes.LPCWSTR, wintypes.HWND, wintypes.DWORD]
setupapi.SetupDiGetClassDevsW.restype = HDEVINFO
setupapi.SetupDiEnumDeviceInterfaces.argtypes = [HDEVINFO, ctypes.c_void_p, ctypes.POINTER(GUID), wintypes.DWORD, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA)]
setupapi.SetupDiEnumDeviceInterfaces.restype = wintypes.BOOL
setupapi.SetupDiGetDeviceInterfaceDetailW.argtypes = [HDEVINFO, ctypes.POINTER(SP_DEVICE_INTERFACE_DATA), ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(SP_DEVINFO_DATA)]
setupapi.SetupDiGetDeviceInterfaceDetailW.restype = wintypes.BOOL
setupapi.SetupDiEnumDeviceInfo.argtypes = [HDEVINFO, wintypes.DWORD, ctypes.POINTER(SP_DEVINFO_DATA)]
setupapi.SetupDiEnumDeviceInfo.restype = wintypes.BOOL
setupapi.SetupDiGetDeviceRegistryPropertyW.argtypes = [HDEVINFO, ctypes.POINTER(SP_DEVINFO_DATA), wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
setupapi.SetupDiGetDeviceRegistryPropertyW.restype = wintypes.BOOL
setupapi.SetupDiDestroyDeviceInfoList.argtypes = [HDEVINFO]
setupapi.SetupDiDestroyDeviceInfoList.restype = wintypes.BOOL

cfgmgr.CM_Get_Parent.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD, wintypes.ULONG]
cfgmgr.CM_Get_Parent.restype = wintypes.DWORD
cfgmgr.CM_Get_Device_IDW.argtypes = [wintypes.DWORD, wintypes.LPWSTR, wintypes.ULONG, wintypes.ULONG]
cfgmgr.CM_Get_Device_IDW.restype = wintypes.DWORD

kernel32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, HANDLE]
kernel32.CreateFileW.restype = HANDLE
kernel32.CloseHandle.argtypes = [HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
kernel32.DeviceIoControl.argtypes = [HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
kernel32.DeviceIoControl.restype = wintypes.BOOL
kernel32.ReadFile.argtypes = [HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
kernel32.ReadFile.restype = wintypes.BOOL
kernel32.WriteFile.argtypes = [HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
kernel32.WriteFile.restype = wintypes.BOOL
kernel32.CancelIoEx.argtypes = [HANDLE, ctypes.c_void_p]
kernel32.CancelIoEx.restype = wintypes.BOOL

hid.HidD_GetHidGuid.argtypes = [ctypes.POINTER(GUID)]
hid.HidD_GetHidGuid.restype = None
hid.HidD_GetAttributes.argtypes = [HANDLE, ctypes.POINTER(HIDD_ATTRIBUTES)]
hid.HidD_GetAttributes.restype = wintypes.BOOLEAN
for _n in ("HidD_GetProductString", "HidD_GetManufacturerString", "HidD_GetSerialNumberString"):
    getattr(hid, _n).argtypes = [HANDLE, ctypes.c_void_p, wintypes.ULONG]
    getattr(hid, _n).restype = wintypes.BOOLEAN
hid.HidD_GetPreparsedData.argtypes = [HANDLE, ctypes.POINTER(ctypes.c_void_p)]
hid.HidD_GetPreparsedData.restype = wintypes.BOOLEAN
hid.HidD_FreePreparsedData.argtypes = [ctypes.c_void_p]
hid.HidD_FreePreparsedData.restype = wintypes.BOOLEAN
hid.HidP_GetCaps.argtypes = [ctypes.c_void_p, ctypes.POINTER(HIDP_CAPS)]
hid.HidP_GetCaps.restype = wintypes.LONG
hid.HidP_GetValueCaps.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(wintypes.USHORT), ctypes.c_void_p]
hid.HidP_GetValueCaps.restype = wintypes.LONG
hid.HidP_GetButtonCaps.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(wintypes.USHORT), ctypes.c_void_p]
hid.HidP_GetButtonCaps.restype = wintypes.LONG
for _n in ("HidD_GetFeature", "HidD_SetFeature", "HidD_GetInputReport", "HidD_SetOutputReport"):
    getattr(hid, _n).argtypes = [HANDLE, ctypes.c_void_p, wintypes.ULONG]
    getattr(hid, _n).restype = wintypes.BOOLEAN

GUID_DEVINTERFACE_USB_HUB = GUID.parse("{f18a0e88-c30c-11d0-8815-00a0c906bed8}")
GUID_DEVCLASS_PORTS = GUID.parse("{4d36e978-e325-11ce-bfc1-08002be10318}")


class WinError(Exception):
    pass


def _err(what):
    code = ctypes.get_last_error()
    return WinError(f"{what} fehlgeschlagen ({ctypes.FormatError(code).strip()}, Code {code})")


def open_path(path, access=GENERIC_READ | GENERIC_WRITE):
    h = kernel32.CreateFileW(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None)
    if h in (None, INVALID_HANDLE):
        raise _err("Öffnen")
    return h


def close(h):
    if h not in (None, INVALID_HANDLE):
        kernel32.CloseHandle(h)


def interface_paths(guid):
    hdev = setupapi.SetupDiGetClassDevsW(ctypes.byref(guid), None, None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
    if not hdev or hdev == INVALID_HANDLE:
        return []
    res = []
    try:
        i = 0
        while True:
            ifd = SP_DEVICE_INTERFACE_DATA()
            ifd.cbSize = ctypes.sizeof(SP_DEVICE_INTERFACE_DATA)
            if not setupapi.SetupDiEnumDeviceInterfaces(hdev, None, ctypes.byref(guid), i, ctypes.byref(ifd)):
                break
            i += 1
            need = wintypes.DWORD(0)
            setupapi.SetupDiGetDeviceInterfaceDetailW(hdev, ctypes.byref(ifd), None, 0, ctypes.byref(need), None)
            if not need.value:
                continue
            buf = ctypes.create_string_buffer(need.value + 8)
            struct.pack_into("<I", buf, 0, 8 if PTR_SIZE == 8 else 6)
            dev = SP_DEVINFO_DATA()
            dev.cbSize = ctypes.sizeof(SP_DEVINFO_DATA)
            if not setupapi.SetupDiGetDeviceInterfaceDetailW(hdev, ctypes.byref(ifd), buf, need.value + 8, None, ctypes.byref(dev)):
                continue
            path = ctypes.wstring_at(ctypes.addressof(buf) + 4)
            res.append((path, dev.DevInst))
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hdev)
    return res


def device_id(devinst):
    buf = ctypes.create_unicode_buffer(512)
    if cfgmgr.CM_Get_Device_IDW(devinst, buf, 512, 0) != 0:
        return None
    return buf.value


def ancestors(devinst, depth=6):
    out = []
    cur = devinst
    for _ in range(depth):
        parent = wintypes.DWORD()
        if cfgmgr.CM_Get_Parent(ctypes.byref(parent), cur, 0) != 0:
            break
        cur = parent.value
        did = device_id(cur)
        if did:
            out.append(did.upper())
    return out


def _prop(hdev, dev, prop):
    need = wintypes.DWORD(0)
    typ = wintypes.DWORD(0)
    buf = ctypes.create_unicode_buffer(1024)
    if not setupapi.SetupDiGetDeviceRegistryPropertyW(hdev, ctypes.byref(dev), prop, ctypes.byref(typ), buf, ctypes.sizeof(buf), ctypes.byref(need)):
        return None
    return buf.value


def device_table(enumerator=None, guid=None, flags=DIGCF_PRESENT | DIGCF_ALLCLASSES):
    hdev = setupapi.SetupDiGetClassDevsW(ctypes.byref(guid) if guid else None, enumerator, None, flags)
    if not hdev or hdev == INVALID_HANDLE:
        return []
    res = []
    try:
        i = 0
        while True:
            dev = SP_DEVINFO_DATA()
            dev.cbSize = ctypes.sizeof(SP_DEVINFO_DATA)
            if not setupapi.SetupDiEnumDeviceInfo(hdev, i, ctypes.byref(dev)):
                break
            i += 1
            res.append({
                "devinst": dev.DevInst,
                "id": (device_id(dev.DevInst) or "").upper(),
                "driver": _prop(hdev, dev, SPDRP_DRIVER),
                "desc": _prop(hdev, dev, SPDRP_DEVICEDESC),
                "friendly": _prop(hdev, dev, SPDRP_FRIENDLYNAME),
                "mfg": _prop(hdev, dev, SPDRP_MFG),
            })
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hdev)
    return res


def ioctl(h, code, inbuf, outsize):
    out = ctypes.create_string_buffer(outsize)
    got = wintypes.DWORD(0)
    src = ctypes.create_string_buffer(bytes(inbuf), len(inbuf)) if inbuf else None
    ok = kernel32.DeviceIoControl(h, code, src, len(inbuf) if inbuf else 0, out, outsize, ctypes.byref(got), None)
    if not ok:
        raise _err("DeviceIoControl")
    return out.raw[:got.value]


def hub_ports(h):
    raw = ioctl(h, IOCTL_USB_GET_NODE_INFORMATION, bytes(80), 80)
    return raw[6] if len(raw) > 6 else 0


def port_info(h, port):
    raw = ioctl(h, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX, struct.pack("<I", port) + bytes(508), 512)
    if len(raw) < 35:
        return None
    desc = raw[4:22]
    cur_cfg, speed, is_hub = raw[22], raw[23], raw[24]
    addr = struct.unpack_from("<H", raw, 25)[0]
    status = struct.unpack_from("<I", raw, 31)[0]
    return {"descriptor": desc, "config": cur_cfg, "speed": speed, "isHub": bool(is_hub), "address": addr, "status": status}


def port_driver_key(h, port):
    try:
        raw = ioctl(h, IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME, struct.pack("<II", port, 0) + bytes(512), 520)
    except WinError:
        return None
    if len(raw) <= 8:
        return None
    return raw[8:].decode("utf-16-le", errors="replace").split("\0", 1)[0]


def get_descriptor(h, port, dtype, index=0, windex=0, length=4096, bm=0x80):
    req = struct.pack("<IBBHHH", port, bm, 6, (dtype << 8) | index, windex, length)
    raw = ioctl(h, IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION, req + bytes(length), 12 + length)
    return raw[12:]


SPEEDS = {0: "Low-Speed", 1: "Full-Speed", 2: "High-Speed", 3: "SuperSpeed"}


def usb_signature():
    sig = []
    hdev = setupapi.SetupDiGetClassDevsW(None, "USB", None, DIGCF_PRESENT | DIGCF_ALLCLASSES)
    if not hdev or hdev == INVALID_HANDLE:
        return ""
    try:
        i = 0
        while True:
            dev = SP_DEVINFO_DATA()
            dev.cbSize = ctypes.sizeof(SP_DEVINFO_DATA)
            if not setupapi.SetupDiEnumDeviceInfo(hdev, i, ctypes.byref(dev)):
                break
            i += 1
            did = device_id(dev.DevInst)
            if did:
                sig.append(did)
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(hdev)
    return "|".join(sorted(sig))


def list_devices():
    table = {}
    for d in device_table("USB"):
        if d["driver"]:
            table[d["driver"].upper()] = d
    devices = []
    for hub_path, _ in interface_paths(GUID_DEVINTERFACE_USB_HUB):
        try:
            h = open_path(hub_path, GENERIC_WRITE)
        except WinError:
            continue
        try:
            n = hub_ports(h)
            for port in range(1, n + 1):
                try:
                    info = port_info(h, port)
                except WinError:
                    continue
                if not info or info["status"] != 1:
                    continue
                d = info["descriptor"]
                vid, pid = struct.unpack_from("<HH", d, 8)
                key = port_driver_key(h, port)
                meta = table.get((key or "").upper(), {})
                devices.append({
                    "id": f"{hub_path}|{port}",
                    "hub": hub_path, "port": port, "address": info["address"],
                    "vid": vid, "pid": pid, "bcdDevice": struct.unpack_from("<H", d, 12)[0],
                    "class": d[4], "isHub": info["isHub"], "speed": SPEEDS.get(info["speed"], str(info["speed"])),
                    "name": meta.get("friendly") or meta.get("desc") or "",
                    "manufacturer": meta.get("mfg") or "",
                    "instance": meta.get("id") or "",
                    "devinst": meta.get("devinst"),
                    "iManufacturer": d[14], "iProduct": d[15], "iSerial": d[16],
                })
        finally:
            close(h)
    return devices


def read_descriptors(dev):
    h = open_path(dev["hub"], GENERIC_WRITE)
    port = dev["port"]
    out = {"device": None, "configs": [], "strings": {}, "langids": [], "bos": None, "msos": None, "qualifier": None, "reports": {}, "errors": []}
    try:
        try:
            out["device"] = get_descriptor(h, port, 1, 0, 0, 18)
        except WinError as ex:
            out["errors"].append(str(ex))
        ncfg = out["device"][17] if out["device"] and len(out["device"]) >= 18 else 1
        for i in range(max(1, ncfg)):
            try:
                head = get_descriptor(h, port, 2, i, 0, 9)
                total = struct.unpack_from("<H", head, 2)[0] if len(head) >= 4 else 9
                out["configs"].append(get_descriptor(h, port, 2, i, 0, max(9, total)))
            except WinError as ex:
                out["errors"].append(f"Configuration {i}: {ex}")
        try:
            l0 = get_descriptor(h, port, 3, 0, 0, 255)
            out["langids"] = [struct.unpack_from("<H", l0, k)[0] for k in range(2, len(l0) - 1, 2)]
        except WinError:
            pass
        lang = out["langids"][0] if out["langids"] else 0x0409
        indices = set()
        if out["device"]:
            indices |= {x for x in out["device"][14:17] if x}
        for c in out["configs"]:
            i = 0
            while i + 2 <= len(c):
                ln, t = c[i], c[i + 1]
                if ln < 2:
                    break
                if t == 2 and ln >= 7 and c[i + 6]:
                    indices.add(c[i + 6])
                if t == 4 and ln >= 9 and c[i + 8]:
                    indices.add(c[i + 8])
                if t == 0x0B and ln >= 8 and c[i + 7]:
                    indices.add(c[i + 7])
                i += ln
        for idx in sorted(indices):
            try:
                s = get_descriptor(h, port, 3, idx, lang, 255)
                if len(s) >= 2 and s[1] == 3:
                    out["strings"][idx] = s[2:s[0]].decode("utf-16-le", errors="replace")
            except WinError:
                pass
        try:
            s = get_descriptor(h, port, 3, 0xEE, 0, 18)
            if len(s) >= 18 and s[2:16].decode("utf-16-le", errors="ignore") == "MSFT100":
                out["msos"] = s
        except WinError:
            pass
        if out["device"] and struct.unpack_from("<H", out["device"], 2)[0] >= 0x0201:
            try:
                head = get_descriptor(h, port, 0x0F, 0, 0, 5)
                total = struct.unpack_from("<H", head, 2)[0] if len(head) >= 4 else 5
                out["bos"] = get_descriptor(h, port, 0x0F, 0, 0, total)
            except WinError:
                pass
        if out["device"] and struct.unpack_from("<H", out["device"], 2)[0] >= 0x0200:
            try:
                out["qualifier"] = get_descriptor(h, port, 6, 0, 0, 10)
            except WinError:
                pass
        for c in out["configs"][:1]:
            i = 0
            cur_if = None
            while i + 2 <= len(c):
                ln, t = c[i], c[i + 1]
                if ln < 2:
                    break
                if t == 4 and ln >= 9:
                    cur_if = c[i + 2] if c[i + 5] == 3 else None
                if t == 0x21 and cur_if is not None and ln >= 9:
                    rlen = struct.unpack_from("<H", c, i + 7)[0]
                    try:
                        rd = get_descriptor(h, port, 0x22, 0, cur_if, rlen, bm=0x81)
                        if rd:
                            out["reports"][cur_if] = rd
                    except WinError as ex:
                        out["errors"].append(f"HID-Report-Deskriptor Interface {cur_if}: {ex}")
                i += ln
    finally:
        close(h)
    return out


def related(dev):
    inst = (dev.get("instance") or "").upper()
    hid_ifaces = []
    ports = []
    if not inst:
        return hid_ifaces, ports
    hg = GUID()
    hid.HidD_GetHidGuid(ctypes.byref(hg))
    for path, devinst in interface_paths(hg):
        anc = ancestors(devinst)
        if inst in anc:
            m = re.search(r"mi_([0-9a-f]{2})", path, re.I)
            col = re.search(r"col([0-9a-f]{2})", path, re.I)
            hid_ifaces.append({"path": path, "interface": int(m.group(1), 16) if m else 0, "collection": int(col.group(1), 16) if col else None})
    for d in device_table(None, GUID_DEVCLASS_PORTS, DIGCF_PRESENT):
        if inst == d["id"] or inst in ancestors(d["devinst"]):
            m = re.search(r"\((COM\d+)\)", d["friendly"] or "")
            if m:
                ports.append({"port": m.group(1), "name": d["friendly"]})
    return hid_ifaces, ports


def _wstr(fn, h):
    buf = ctypes.create_string_buffer(512)
    if fn(h, buf, 512):
        return buf.raw.decode("utf-16-le", errors="replace").split("\0", 1)[0]
    return None


def _caps_list(kind, func, count, pp):
    if not count:
        return []
    n = wintypes.USHORT(count)
    buf = ctypes.create_string_buffer(72 * count)
    if func(kind, buf, ctypes.byref(n), pp) != 0x00110000:
        return []
    res = []
    for i in range(n.value):
        b = buf.raw[i * 72:(i + 1) * 72]
        page, rid = struct.unpack_from("<HB", b, 0)
        is_range = b[12]
        umin, umax = struct.unpack_from("<HH", b, 56)
        res.append({"page": page, "reportId": rid, "isRange": bool(is_range), "usageMin": umin, "usageMax": umax if is_range else umin, "raw": b})
    return res


def hid_info(path):
    access = GENERIC_READ | GENERIC_WRITE
    try:
        h = open_path(path, access)
        mode = "rw"
    except WinError:
        h = open_path(path, 0)
        mode = "none"
    try:
        attr = HIDD_ATTRIBUTES()
        attr.Size = ctypes.sizeof(HIDD_ATTRIBUTES)
        hid.HidD_GetAttributes(h, ctypes.byref(attr))
        info = {"path": path, "access": mode, "vid": attr.VendorID, "pid": attr.ProductID, "version": attr.VersionNumber,
                "product": _wstr(hid.HidD_GetProductString, h), "manufacturer": _wstr(hid.HidD_GetManufacturerString, h),
                "serial": _wstr(hid.HidD_GetSerialNumberString, h)}
        pp = ctypes.c_void_p()
        if hid.HidD_GetPreparsedData(h, ctypes.byref(pp)):
            try:
                caps = HIDP_CAPS()
                hid.HidP_GetCaps(pp, ctypes.byref(caps))
                info["usagePage"] = caps.UsagePage
                info["usage"] = caps.Usage
                info["inputLength"] = caps.InputReportByteLength
                info["outputLength"] = caps.OutputReportByteLength
                info["featureLength"] = caps.FeatureReportByteLength
                items = []
                for kind, name, nb, nv in ((0, "input", caps.NumberInputButtonCaps, caps.NumberInputValueCaps),
                                           (1, "output", caps.NumberOutputButtonCaps, caps.NumberOutputValueCaps),
                                           (2, "feature", caps.NumberFeatureButtonCaps, caps.NumberFeatureValueCaps)):
                    for c in _caps_list(kind, hid.HidP_GetButtonCaps, nb, pp):
                        items.append({"type": name, "kind": "button", "reportId": c["reportId"], "page": c["page"], "usageMin": c["usageMin"], "usageMax": c["usageMax"]})
                    for c in _caps_list(kind, hid.HidP_GetValueCaps, nv, pp):
                        b = c["raw"]
                        bits, count = struct.unpack_from("<HH", b, 18)
                        lmin, lmax = struct.unpack_from("<ii", b, 40)
                        items.append({"type": name, "kind": "value", "reportId": c["reportId"], "page": c["page"], "usageMin": c["usageMin"],
                                      "usageMax": c["usageMax"], "bits": bits, "count": count, "logicalMin": lmin, "logicalMax": lmax})
                info["items"] = items
            finally:
                hid.HidD_FreePreparsedData(pp)
        return info
    finally:
        close(h)


def hid_get_feature(path, report_id, length):
    h = open_path(path)
    try:
        buf = ctypes.create_string_buffer(max(2, length))
        buf[0] = report_id
        if not hid.HidD_GetFeature(h, buf, max(2, length)):
            raise _err("GET_FEATURE")
        return buf.raw
    finally:
        close(h)


def hid_set_feature(path, data):
    h = open_path(path)
    try:
        buf = ctypes.create_string_buffer(bytes(data), len(data))
        if not hid.HidD_SetFeature(h, buf, len(data)):
            raise _err("SET_FEATURE")
    finally:
        close(h)


def hid_get_input(path, report_id, length):
    h = open_path(path)
    try:
        buf = ctypes.create_string_buffer(max(2, length))
        buf[0] = report_id
        if not hid.HidD_GetInputReport(h, buf, max(2, length)):
            raise _err("GET_INPUT_REPORT")
        return buf.raw
    finally:
        close(h)


def hid_write(path, data):
    h = open_path(path)
    try:
        buf = ctypes.create_string_buffer(bytes(data), len(data))
        got = wintypes.DWORD(0)
        if not kernel32.WriteFile(h, buf, len(data), ctypes.byref(got), None):
            if not hid.HidD_SetOutputReport(h, buf, len(data)):
                raise _err("Output-Report senden")
    finally:
        close(h)


class HidReader:
    def __init__(self, path, length, callback):
        self.path = path
        self.length = max(2, length)
        self.callback = callback
        self.handle = None
        self.running = False
        self.thread = None

    def start(self):
        self.handle = open_path(self.path, GENERIC_READ)
        self.running = True
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        buf = ctypes.create_string_buffer(self.length)
        got = wintypes.DWORD(0)
        while self.running:
            ok = kernel32.ReadFile(self.handle, buf, self.length, ctypes.byref(got), None)
            if not ok or not self.running:
                break
            self.callback(buf.raw[:got.value])
        self.running = False

    def stop(self):
        self.running = False
        if self.handle:
            kernel32.CancelIoEx(self.handle, None)
            close(self.handle)
            self.handle = None


DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400
IOCTL_STORAGE_GET_DEVICE_NUMBER = 0x002D1080
GUID_DEVINTERFACE_DISK = GUID.parse("{53f56307-b6bf-11d0-94f2-00a0c91efb8b}")
BUS_NAMES = {1: "SCSI", 3: "ATA", 4: "SCSI", 7: "USB", 8: "RAID", 0x11: "NVMe", 0x0C: "SATA", 0x0D: "SD", 0x0E: "MMC"}


def _disk_number(path):
    h = kernel32.CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None)
    if h == INVALID_HANDLE:
        return None
    try:
        buf = ctypes.create_string_buffer(32)
        ret = wintypes.DWORD(0)
        if kernel32.DeviceIoControl(h, IOCTL_STORAGE_GET_DEVICE_NUMBER, None, 0, buf, 32, ctypes.byref(ret), None) and ret.value >= 8:
            return struct.unpack_from("<I", buf.raw, 4)[0]
    finally:
        kernel32.CloseHandle(h)
    return None


def _disk_instances():
    out = {}
    for path, devinst in interface_paths(GUID_DEVINTERFACE_DISK):
        try:
            num = _disk_number(path)
            if num is None:
                continue
            for s in [device_id(devinst) or ""] + ancestors(devinst):
                u = (s or "").upper()
                if u.startswith("USB\\") and "VID_" in u:
                    out[num] = u
                    break
        except Exception:
            continue
    return out


def _bus_type(letter):
    h = kernel32.CreateFileW(f"\\\\.\\{letter}:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None)
    if h == INVALID_HANDLE:
        return None
    try:
        query = struct.pack("<III", 0, 0, 0)
        buf = ctypes.create_string_buffer(1024)
        ret = wintypes.DWORD(0)
        ok = kernel32.DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, query, len(query), buf, 1024, ctypes.byref(ret), None)
        if not ok or ret.value < 32:
            return None
        return struct.unpack_from("<I", buf.raw, 28)[0]
    finally:
        kernel32.CloseHandle(h)


def _storage_strings(letter):
    h = kernel32.CreateFileW(f"\\\\.\\{letter}:", 0, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None)
    if h == INVALID_HANDLE:
        return (None, None, None, None)
    try:
        query = struct.pack("<III", 0, 0, 0)
        buf = ctypes.create_string_buffer(2048)
        ret = wintypes.DWORD(0)
        if not kernel32.DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, query, len(query), buf, 2048, ctypes.byref(ret), None) or ret.value < 36:
            return (None, None, None, None)
        raw = buf.raw[:ret.value]

        def gstr(pos):
            off = struct.unpack_from("<I", raw, pos)[0]
            if not off or off >= len(raw):
                return None
            end = raw.find(b"\x00", off)
            txt = raw[off:(end if end >= 0 else len(raw))].decode("latin1", "replace").strip()
            return txt or None
        return (gstr(12), gstr(16), gstr(20), gstr(24))
    finally:
        kernel32.CloseHandle(h)


def cap_to_real_size(root, size_bytes):
    import os
    import subprocess
    import tempfile
    letter = root[0]
    num = _disk_number(f"\\\\.\\{letter}:")
    if num is None:
        return {"ok": False, "error": "Konnte die physische Platte nicht bestimmen."}
    bus = None
    try:
        bus = _bus_type(letter)
    except Exception:
        bus = None
    kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetDriveTypeW.restype = wintypes.UINT
    if kernel32.GetDriveTypeW(f"{letter}:\\") != DRIVE_REMOVABLE and bus != 7:
        return {"ok": False, "error": "Sicherheitssperre: Kappen ist nur für USB-/Wechseldatenträger erlaubt."}
    mb = int(size_bytes) // (1024 * 1024) - 2
    if mb < 1:
        return {"ok": False, "error": "Ziellgröße zu klein."}
    script = f"select disk {num}\r\nclean\r\ncreate partition primary size={mb}\r\nformat fs=exfat quick label=USBLENS\r\nassign\r\nexit\r\n"
    fd, path = tempfile.mkstemp(suffix=".txt")
    os.close(fd)
    with open(path, "w") as f:
        f.write(script)
    try:
        p = subprocess.run(["diskpart", "/s", path], capture_output=True, text=True, timeout=240)
        ok = p.returncode == 0
        return {"ok": ok, "disk": num, "size_mb": mb, "output": (p.stdout or "")[-1500:], "error": None if ok else "diskpart meldete einen Fehler."}
    except Exception as ex:
        return {"ok": False, "error": str(ex)}
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def storage_volumes():
    kernel32.GetLogicalDriveStringsW.argtypes = [wintypes.DWORD, wintypes.LPWSTR]
    kernel32.GetLogicalDriveStringsW.restype = wintypes.DWORD
    kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetDriveTypeW.restype = wintypes.UINT
    buf = ctypes.create_unicode_buffer(512)
    n = kernel32.GetLogicalDriveStringsW(512, buf)
    roots = [s for s in buf[:n].split("\x00") if s]
    try:
        instances = _disk_instances()
    except Exception:
        instances = {}
    out = []
    for root in roots:
        letter = root[0]
        dtype = kernel32.GetDriveTypeW(root)
        if dtype not in (DRIVE_REMOVABLE, DRIVE_FIXED):
            continue
        bus = None
        try:
            bus = _bus_type(letter)
        except Exception:
            bus = None
        removable = dtype == DRIVE_REMOVABLE
        is_usb = bus == 7
        if dtype == DRIVE_FIXED and not is_usb:
            continue
        label = ctypes.create_unicode_buffer(261)
        fsname = ctypes.create_unicode_buffer(261)
        try:
            kernel32.GetVolumeInformationW(root, label, 261, None, None, None, fsname, 261)
        except Exception:
            pass
        total = ctypes.c_ulonglong(0)
        free = ctypes.c_ulonglong(0)
        try:
            kernel32.GetDiskFreeSpaceExW(root, None, ctypes.byref(total), ctypes.byref(free))
        except Exception:
            pass
        inst = None
        try:
            num = _disk_number(f"\\\\.\\{letter}:")
            if num is not None:
                inst = instances.get(num)
        except Exception:
            inst = None
        vid = pid = None
        if inst:
            m = re.search(r"VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})", inst)
            if m:
                vid, pid = int(m.group(1), 16), int(m.group(2), 16)
        try:
            iv, ip, ir, iser = _storage_strings(letter)
        except Exception:
            iv = ip = ir = iser = None
        out.append({"letter": letter, "root": root, "label": label.value, "fs": fsname.value,
                    "total": total.value, "free": free.value, "removable": removable,
                    "usb": bool(is_usb), "bus": BUS_NAMES.get(bus, ""),
                    "instance": inst, "vid": vid, "pid": pid,
                    "inqVendor": iv, "inqProduct": ip, "inqRevision": ir, "inqSerial": iser})
    return out


IOCTL_DISK_GET_DRIVE_GEOMETRY = 0x00070000
IOCTL_DISK_GET_LENGTH_INFO = 0x0007405C
FSCTL_LOCK_VOLUME = 0x00090018
FSCTL_DISMOUNT_VOLUME = 0x00090020
FSCTL_UNLOCK_VOLUME = 0x0009001C
kernel32.SetFilePointerEx.argtypes = [HANDLE, ctypes.c_longlong, ctypes.POINTER(ctypes.c_longlong), wintypes.DWORD]
kernel32.SetFilePointerEx.restype = wintypes.BOOL


def _raw_read(h, off, size):
    if not kernel32.SetFilePointerEx(h, off, None, 0):
        return None
    buf = ctypes.create_string_buffer(size)
    got = wintypes.DWORD(0)
    if not kernel32.ReadFile(h, buf, size, ctypes.byref(got), None) or got.value != size:
        return None
    return buf.raw


def _raw_write(h, off, data):
    if not kernel32.SetFilePointerEx(h, off, None, 0):
        return False
    wrote = wintypes.DWORD(0)
    return bool(kernel32.WriteFile(h, data, len(data), ctypes.byref(wrote), None)) and wrote.value == len(data)


def _sector_size(h):
    buf = ctypes.create_string_buffer(24)
    ret = wintypes.DWORD(0)
    if kernel32.DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY, None, 0, buf, 24, ctypes.byref(ret), None):
        return struct.unpack_from("<I", buf.raw, 20)[0]
    return None


def _disk_length(num):
    h = kernel32.CreateFileW(f"\\\\.\\PhysicalDrive{num}", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None)
    if h == INVALID_HANDLE:
        return None
    try:
        buf = ctypes.create_string_buffer(8)
        ret = wintypes.DWORD(0)
        if kernel32.DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, None, 0, buf, 8, ctypes.byref(ret), None):
            return struct.unpack_from("<q", buf.raw, 0)[0]
    finally:
        kernel32.CloseHandle(h)
    return None


def _lock_volume(letter):
    h = kernel32.CreateFileW(f"\\\\.\\{letter}:", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None)
    if h == INVALID_HANDLE:
        return None
    ret = wintypes.DWORD(0)
    locked = kernel32.DeviceIoControl(h, FSCTL_LOCK_VOLUME, None, 0, None, 0, ctypes.byref(ret), None)
    kernel32.DeviceIoControl(h, FSCTL_DISMOUNT_VOLUME, None, 0, None, 0, ctypes.byref(ret), None)
    if not locked:
        kernel32.CloseHandle(h)
        return None
    return h


def _unlock_volume(h):
    try:
        ret = wintypes.DWORD(0)
        kernel32.DeviceIoControl(h, FSCTL_UNLOCK_VOLUME, None, 0, None, 0, ctypes.byref(ret), None)
    finally:
        kernel32.CloseHandle(h)


def raw_capacity(root, limit_bytes=None, samples=512, progress=None, stop=None):
    from .. import fakecap as fc
    kernel32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetDriveTypeW.restype = wintypes.UINT
    letter = root[0]
    num = _disk_number(f"\\\\.\\{letter}:")
    if num is None:
        return {"mode": "raw", "verdict": "error", "error": "Konnte die physische Platte des Laufwerks nicht bestimmen."}
    bus = None
    try:
        bus = _bus_type(letter)
    except Exception:
        bus = None
    if kernel32.GetDriveTypeW(f"{letter}:\\") != DRIVE_REMOVABLE and bus != 7:
        return {"mode": "raw", "verdict": "error", "error": "Sicherheitssperre: Der rohe Modus ist nur für USB-/Wechseldatenträger erlaubt."}
    length = _disk_length(num)
    if not length or length <= 0:
        return {"mode": "raw", "verdict": "error", "error": "Konnte die Größe der physischen Platte nicht lesen (Adminrechte?)."}
    budget = min(length, limit_bytes) if limit_bytes else length
    pd = f"\\\\.\\PhysicalDrive{num}"
    h = kernel32.CreateFileW(pd, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, None, OPEN_EXISTING, 0, None)
    if h == INVALID_HANDLE:
        return {"mode": "raw", "verdict": "error", "error": f"Konnte {pd} nicht öffnen – bitte als Administrator starten."}
    sector = _sector_size(h) or 512
    block = fc.BLOCK if fc.BLOCK % sector == 0 else sector
    vh = _lock_volume(letter)
    if vh is None:
        kernel32.CloseHandle(h)
        return {"mode": "raw", "verdict": "error", "error": f"Laufwerk {letter}: ließ sich nicht sperren. Bitte alle Programme und Explorer-Fenster schließen, die darauf zugreifen."}
    seed = random.getrandbits(64)
    step = max(block, (budget // samples) // block * block)
    offs = [o for o in range(0, budget - block, step)]
    results = []
    backups = {}
    stopped = False
    try:
        for off in offs:
            if stop and stop():
                stopped = True
                break
            orig = _raw_read(h, off, block)
            if orig is None:
                results.append((off, "garbage"))
                break
            backups[off] = orig
            if not _raw_write(h, off, fc.make_block(off, seed)):
                results.append((off, "garbage"))
                break
            results.append((off, fc.check_block(_raw_read(h, off, block) or b"", seed, off)))
            if progress:
                progress("raw", off, budget)
    finally:
        for off, orig in backups.items():
            try:
                _raw_write(h, off, orig)
            except Exception:
                pass
        _unlock_volume(vh)
        kernel32.CloseHandle(h)
    a = fc.analyze_samples(results)
    if a["first_bad_offset"] is not None or a["wrapped"]:
        verdict = "fake"
        real = a["last_ok_offset"] + block if a["last_ok_offset"] >= 0 else 0
    elif stopped:
        verdict = "stopped"
        real = a["last_ok_offset"] + block if a["last_ok_offset"] >= 0 else 0
    else:
        verdict = "ok" if not limit_bytes else "ok_partial"
        real = budget
    return {"mode": "raw", "verdict": verdict, "free_bytes": length, "tested_bytes": budget,
            "samples": len(offs), "real_usable_bytes": real, "first_bad_offset": a["first_bad_offset"],
            "wrapped": a["wrapped"], "seed": seed}
