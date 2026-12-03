# -*- coding: utf-8 -*-
"""
MyASUS device identity injection engine v2  device_inject.py
============================================================

Principle (in one sentence)
---------------------------
No string content is touched; only the 8-byte pointers of two reference fields in UserCenterPluginModel:
    before the write:  CurrentDeviceSN  -> "the machine's real SN string object"
    after the write:   CurrentDeviceSN  -> "constructed target SN string object"
The string object itself is a valid .NET String (it has a MethodTable, a length header, and a length equal
to the actual character count), so GC traversal of the object chain computes the correct next address, and
the target SN's length does not matter.

Why not the other approaches
----------------------------
* edit the characters + pad with spaces: equal length only; the server compares the whole string, so a
  shorter value is invalid (Result 11).
* edit the characters + edit the length header: the object's logical size shrinks, and the GC computes the
  next object address from the length header → clr.dll 0xc0000005 / process exit code 80131506.
* equal-length overwrite of an existing string: the target string must already exist in the heap (it has
  to have been displayed by the client once).

v2 uses VirtualAllocEx to allocate a block inside the target process, hand-writes a valid String object
header, and points the field at it — any length, any model, with no dependency on the string already
existing in the heap.

Field location (.NET x64 layout)
--------------------------------
    String object: [MethodTable 8][length int32 4][chars UTF-16 ...]
    obj+0x00 MethodTable (must point at a real .NET type table inside a MEM_IMAGE region)
    obj+0x08 length
    obj+0x0C chars

The three properties in UserCenterPluginModel are declared adjacently, forming a six-slot tuple:
    [SN][CN][Model][?][?][?]   every slot is a String reference
Using "the currently displayed model string" as the anchor:
  1. scan all memory for a valid String object whose content == the model;
  2. scan all memory for 8-byte-aligned slots whose value equals that object's base → candidate model slots;
  3. validate around the model slot: -16 is the SN slot, -8 is the CN slot (CN must be the empty string),
     and +8/+16/+24 are all Strings with the same MethodTable;
  4. the validated -16 is the address of the CurrentDeviceSN field.

Usage
-----
    python device_inject.py probe                 # locate only, do not write
    python device_inject.py patch --sn TARGET_SN  # write once + read back to verify
    python device_inject.py watch --sn TARGET_SN  # continuous guard (recalibrates every 20ms by default)
    python device_inject.py watch --sn TARGET_SN --model-override FA608PM --duration 1800
    python device_inject.py models                # list every model-looking string in the process

Common parameters
    --model model string (used for locating), defaults to WMI Win32_BaseBoard.Product
    --model-override also change CurrentDeviceModel to this value
    --discover-models "FA608PM,GM5HG0A,FX608JMR" additional model names used for locating
    --interval 0.02 recalibration interval (seconds)
    --duration 0 run time, 0 = run forever
    --pid target process id
    --launch try to launch MyASUS when the process is not found

Prerequisite: MyASUS is signed in and has entered "Member Center / My Products" once, so a
UserCenterPluginModel instance exists.
Permissions: administrator required (reading and writing across integrity levels inside AsusMyASUS.exe).

Author's note: all changes live only in MyASUS process memory; restarting the client fully restores them,
leaving nothing on disk.
"""
import argparse
import ctypes
import ctypes.wintypes as wt
import json
import logging
import os
import struct
import subprocess
import sys
import time
from collections import Counter

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_VM_OPERATION = 0x0008
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_IMAGE = 0x1000000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100
PAGE_READWRITE = 0x04
TH32CS_SNAPPROCESS = 0x00000002

STR_DATA_OFF = 0x0C          # chars = obj + 0x0C
STR_LEN_OFF = 0x08           # length = obj + 0x08
SLOT_BYTES = 8


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wt.DWORD),
        ("PartitionId", wt.WORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("cntUsage", wt.DWORD),
        ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wt.DWORD),
        ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase", wt.LONG),
        ("dwFlags", wt.DWORD),
        ("szExeFile", wt.WCHAR * 260),
    ]


kernel32.OpenProcess.restype = wt.HANDLE
kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t
kernel32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p,
                                    ctypes.POINTER(MBI), ctypes.c_size_t]
kernel32.ReadProcessMemory.restype = wt.BOOL
kernel32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                       ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
kernel32.WriteProcessMemory.restype = wt.BOOL
kernel32.WriteProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                        ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
kernel32.VirtualAllocEx.restype = ctypes.c_void_p
kernel32.VirtualAllocEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t,
                                    wt.DWORD, wt.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wt.HANDLE
kernel32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
kernel32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
kernel32.CloseHandle.argtypes = [wt.HANDLE]

EXE = "AsusMyASUS.exe"
APP_ID = r"shell:AppsFolder\B9ECED6F.ASUSPCAssistant_qmba6cd70vzyy!App"
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LOG = os.path.join(HERE, "inject.log")

log = logging.getLogger("inject")


def setup_logging(path=None, quiet=False):
    log.setLevel(logging.DEBUG)
    log.handlers[:] = []
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%H:%M:%S")
    if not quiet:
        sh = logging.StreamHandler(sys.stdout)
        sh.setFormatter(fmt)
        log.addHandler(sh)
    if path:
        try:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            fh = logging.FileHandler(path, encoding="utf-8")
            fh.setFormatter(fmt)
            log.addHandler(fh)
        except Exception:
            pass


# ---------------------------------------------------------------- process io
def find_pids(exe=EXE):
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == wt.HANDLE(-1).value:
        return []
    pe = PROCESSENTRY32W()
    pe.dwSize = ctypes.sizeof(pe)
    pids = []
    ok = kernel32.Process32FirstW(snap, ctypes.byref(pe))
    while ok:
        if pe.szExeFile.lower() == exe.lower():
            pids.append(int(pe.th32ProcessID))
        ok = kernel32.Process32NextW(snap, ctypes.byref(pe))
    kernel32.CloseHandle(snap)
    return pids


def detect_model():
    """Local model (the motherboard Product field, which is what MyASUS displays)"""
    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command",
             "(Get-CimInstance Win32_BaseBoard -ErrorAction SilentlyContinue).Product"],
            stderr=subprocess.DEVNULL, timeout=20)
        for line in out.decode("utf-8", "ignore").splitlines():
            line = line.strip().lstrip("\ufeff")
            if line:
                return line
    except Exception:
        pass
    return ""


class MemProc:
    """A memory view of one MyASUS process"""

    def __init__(self, pid):
        self.pid = pid
        self.h = kernel32.OpenProcess(
            PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION,
            False, pid)
        if not self.h:
            raise OSError("OpenProcess failed, Win32 error %d (most likely not running as administrator)"
                          % ctypes.get_last_error())
        self.regions = []           # (base, size, protect, type)
        addr = 0
        while addr < 0x7FFFFFFFFFFF:
            m = MBI()
            if kernel32.VirtualQueryEx(self.h, ctypes.c_void_p(addr),
                                       ctypes.byref(m), ctypes.sizeof(m)) == 0:
                break
            base = m.BaseAddress or 0
            size = m.RegionSize or 0
            if size == 0:
                break
            if m.State == MEM_COMMIT and (m.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0:
                self.regions.append((base, size, m.Protect, m.Type))
            addr = base + size
        self._alloc_cursor = None

    # --- raw io
    def read(self, addr, size):
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t(0)
        if not kernel32.ReadProcessMemory(self.h, ctypes.c_void_p(addr), buf, size,
                                          ctypes.byref(got)):
            return None
        return buf.raw[:got.value]

    def write(self, addr, data):
        buf = ctypes.create_string_buffer(data, len(data))
        got = ctypes.c_size_t(0)
        ok = kernel32.WriteProcessMemory(self.h, ctypes.c_void_p(addr), buf, len(data),
                                         ctypes.byref(got))
        return bool(ok) and got.value == len(data)

    def alloc(self, size):
        p = kernel32.VirtualAllocEx(self.h, None, size, MEM_COMMIT | MEM_RESERVE,
                                    PAGE_READWRITE)
        if not p:
            raise OSError("VirtualAllocEx failed, Win32 error %d" % ctypes.get_last_error())
        return p

    # --- typed reads
    def q(self, addr):
        if not addr:
            return None
        d = self.read(addr, 8)
        return struct.unpack("<Q", d)[0] if d and len(d) == 8 else None

    def i32(self, addr):
        d = self.read(addr, 4)
        return struct.unpack("<i", d)[0] if d and len(d) == 4 else None

    def region_of(self, addr):
        for base, size, prot, typ in self.regions:
            if base <= addr < base + size:
                return (base, size, prot, typ)
            if base > addr:
                break
        return None

    def plausible_mt(self, ptr):
        """The MethodTable must live in an image region (DLL/EXE) and be 8-byte aligned"""
        if not ptr or ptr % 8:
            return False
        r = self.region_of(ptr)
        return bool(r and r[3] == MEM_IMAGE)

    def str_at(self, obj, mt=None):
        """Read object contents using the .NET String layout; enforce mt when given"""
        if not obj:
            return None
        m = self.q(obj)
        if m is None:
            return None
        if mt is not None and m != mt:
            return None
        ln = self.i32(obj + STR_LEN_OFF)
        if ln is None or ln < 0 or ln > 4096:
            return None
        if ln == 0:
            return ""
        d = self.read(obj + STR_DATA_OFF, ln * 2)
        if d is None or len(d) != ln * 2:
            return None
        try:
            return d.decode("utf-16le")
        except Exception:
            return None

    # --- scans
    def scan(self, needle, chunk=4 * 1024 * 1024):
        hits = []
        for base, size, prot, typ in self.regions:
            off = 0
            while off < size:
                n = min(chunk, size - off)
                d = self.read(base + off, n)
                if d:
                    pos = 0
                    while True:
                        i = d.find(needle, pos)
                        if i < 0:
                            break
                        hits.append(base + off + i)
                        pos = i + 1
                off += n
        return hits

    def scan_qword(self, value, chunk=4 * 1024 * 1024):
        pat = struct.pack("<Q", value)
        return [a for a in self.scan(pat, chunk) if a % 8 == 0]

    def find_string_objects(self, text):
        """Find valid String objects whose content == text; returns (object base list, MethodTable)"""
        if not text:
            return [], None
        hits = self.scan(text.encode("utf-16le"))
        cand = []
        for p in hits:
            obj = p - STR_DATA_OFF
            mt = self.q(obj)
            ln = self.i32(obj + STR_LEN_OFF)
            if mt and ln == len(text) and self.plausible_mt(mt):
                if self.str_at(obj, mt) == text:
                    cand.append((obj, mt))
        if not cand:
            return [], None
        best_mt = Counter(mt for _, mt in cand).most_common(1)[0][0]
        return sorted({o for o, mt in cand if mt == best_mt}), best_mt

    def create_remote_string(self, text, mt):
        """Build a valid String object inside the target process (outside the GC heap, so it is never moved or collected)"""
        total = 0x20 + len(text.encode("utf-16le")) + 8
        alloc = self.alloc(max(0x100, total))
        obj = alloc + 0x10
        buf = bytearray(max(0x100, total))
        struct.pack_into("<Q", buf, 0x10, mt)
        struct.pack_into("<i", buf, 0x18, len(text))
        raw = text.encode("utf-16le")
        buf[0x1C:0x1C + len(raw)] = raw
        buf[0x1C + len(raw):0x1C + len(raw) + 2] = b"\0\0"
        if not self.write(alloc, bytes(buf)):
            raise OSError("failed to write remote string @ %#x" % alloc)
        return obj

    def close(self):
        if self.h:
            kernel32.CloseHandle(self.h)
            self.h = None


# ------------------------------------------------------- field discovery
def find_model_fields(mp, model, mt_hint=None, sn_expect=None):
    """
    Locate the string field block of UserCenterPluginModel; returns (SN field address list, MethodTable).
    Six-slot layout: [SN][CN][Model][+8][+16][+24]
    """
    objs, mt = mp.find_string_objects(model)
    if mt_hint and not mt:
        mt = mt_hint
    if not objs or not mt:
        return [], mt

    refs = []
    for obj in objs:
        refs.extend(mp.scan_qword(obj))

    fields = []
    for ref in sorted(set(refs)):
        vals = [mp.q(ref - 16), mp.q(ref - 8), mp.q(ref),
                mp.q(ref + 8), mp.q(ref + 16), mp.q(ref + 24)]
        if any(not v for v in vals):
            continue
        if vals[2] not in objs:                     # the slot at ref must be the model object
            continue
        if mp.q(vals[0]) != mt or mp.q(vals[1]) != mt:
            continue
        if mp.str_at(vals[1], mt) != "":            # the CN slot is the empty string
            continue
        sn = mp.str_at(vals[0], mt)
        if sn is None or (sn_expect is not None and sn not in ("", sn_expect)):
            continue
        good = True
        for v in vals[3:]:
            if mp.q(v) != mt or mp.str_at(v, mt) is None:
                good = False
                break
        if good:
            fields.append(ref - 16)                 # SN slot
    return sorted(set(fields)), mt


def describe(mp, fields, mt):
    out = []
    for f in fields:
        out.append({
            "field": f,
            "sn": mp.str_at(mp.q(f) or 0, mt),
            "cn": mp.str_at(mp.q(f + 8) or 0, mt),
            "model": mp.str_at(mp.q(f + 16) or 0, mt),
        })
    return out


def wait_fields(mp, models, deadline, tries=120, every=2.0, mt=None):
    fields = []
    for _ in range(tries):
        if deadline and time.time() > deadline:
            break
        for m in models:
            fields, mt2 = find_model_fields(mp, m, mt)
            if fields:
                return fields, mt2 or mt
            if mt2:
                mt = mt2
        time.sleep(every)
    return [], mt


# --------------------------------------------------------------- actions
def do_probe(args):
    models = collect_models(args)
    pids = [args.pid] if args.pid else find_pids(args.exe)
    if not pids:
        log.error("%s is not running" % args.exe)
        return 3
    rc = 0
    for pid in pids:
        try:
            mp = MemProc(pid)
        except Exception as e:
            log.error("PID %d: %s" % (pid, e))
            rc = 3
            continue
        try:
            log.info("PID %d connected, %d memory regions" % (pid, len(mp.regions)))
            fields, mt = wait_fields(mp, models, None, tries=args.wait, every=1.0)
            log.info("model anchors tried: %r" % (models,))
            if not fields:
                log.warning("no field block found — first open \"Member Center / My Products\" in MyASUS")
                rc = 4
                continue
            log.info("MethodTable = %#x, %d field blocks" % (mt, len(fields)))
            for d in describe(mp, fields, mt):
                log.info("  SN field=%#x  SN=%r  CN=%r  Model=%r"
                         % (d["field"], d["sn"], d["cn"], d["model"]))
        finally:
            mp.close()
    return rc


def do_models(args):
    pids = [args.pid] if args.pid else find_pids(args.exe)
    if not pids:
        log.error("%s is not running" % args.exe)
        return 3
    mp = MemProc(pids[0])
    try:
        seen = {}
        # only count how many valid String objects each candidate anchor appears as in the heap
        for m in collect_models(args):
            objs, mt = mp.find_string_objects(m)
            if objs:
                seen[m] = (len(objs), mt)
        for m, (n, mt) in sorted(seen.items()):
            print("%-14s objects=%d  MT %s" % (m, n, ("%#x" % mt) if mt else "-"))
        if not seen:
            print("nothing matched; pass more model names via --discover-models")
    finally:
        mp.close()
    return 0


def do_patch(args, loop=False):
    models = collect_models(args)
    log.info("model anchors used for locating: %r" % (models,))
    deadline = time.time() + args.duration if args.duration > 0 else None
    last_pid = None
    launched = False
    while True:
        if deadline and time.time() > deadline:
            log.info("duration reached, exiting")
            return 0
        pids = [args.pid] if args.pid else find_pids(args.exe)
        if not pids:
            if args.launch and not launched:
                log.info("MyASUS is not running; attempting to launch")
                subprocess.Popen(["explorer.exe", APP_ID])
                launched = True
            if not loop:
                log.error("%s is not running" % args.exe)
                return 3
            time.sleep(2)
            continue
        pid = pids[0]
        if pid != last_pid or loop:
            last_pid = pid
            rc = run_for_pid(pid, args, models, deadline, loop)
            if not loop:
                return rc
            if deadline and time.time() > deadline:
                return 0
        time.sleep(1)


def run_for_pid(pid, args, models, deadline, loop, should_stop=None):
    try:
        mp = MemProc(pid)
    except Exception as e:
        log.error("PID %d: %s" % (pid, e))
        return 3
    try:
        fields, mt = wait_fields(mp, models, deadline, tries=(120 if loop else 8))
        if not fields:
            log.warning("PID %d: no UserCenterPluginModel field block found (open Member Center first)" % pid)
            return 4

        cur = describe(mp, fields, mt)
        log.info("PID %d: %d field blocks, MT=%#x" % (pid, len(fields), mt))
        for d in cur:
            log.info("  current SN=%r CN=%r Model=%r" % (d["sn"], d["cn"], d["model"]))

        sn_objs, _ = mp.find_string_objects(args.sn)
        if sn_objs:
            sn_obj = sn_objs[0]
            log.info("target SN object already in heap at %#x; reusing it" % sn_obj)
        else:
            sn_obj = mp.create_remote_string(args.sn, mt)
            log.info("built target SN object %#x (%r)" % (sn_obj, args.sn))

        model_obj = None
        if args.model_override:
            model_obj = mp.create_remote_string(args.model_override, mt)
            log.info("built model object %#x (%r)" % (model_obj, args.model_override))

        for f in fields:
            ok = mp.write(f, struct.pack("<Q", sn_obj))
            if model_obj:
                mp.write(f + 16, struct.pack("<Q", model_obj))
            log.info("wrote SN field %#x ok=%s readback=%r model readback=%r"
                     % (f, ok,
                        mp.str_at(mp.q(f) or 0, mt),
                        mp.str_at(mp.q(f + 16) or 0, mt)))

        if not loop:
            log.info("single injection complete; restarting MyASUS restores everything")
            return 0

        # guard: the app resets fields or rebuilds the model instance, so continuous recalibration is required
        interval = max(0.002, args.interval)
        last_sn = sn_obj
        log.info("entering guard mode, interval %.3fs" % interval)
        while True:
            if deadline and time.time() > deadline:
                log.info("guard finished")
                return 0
            if should_stop and should_stop():
                log.info("stop signal received, guard finished")
                return 0
            for f in list(fields):
                cur_ptr = mp.q(f)
                if cur_ptr is None:
                    log.warning("field %#x unreadable (process exited?)" % f)
                    fields.remove(f)
                    continue
                if mp.str_at(cur_ptr, mt) == args.sn:
                    last_sn = cur_ptr
                    continue
                if mp.str_at(last_sn, mt) != args.sn:
                    try:
                        last_sn = mp.create_remote_string(args.sn, mt)
                        log.info("rebuilt target SN object %#x" % last_sn)
                    except Exception as e:
                        log.warning("rebuild failed: %s" % e)
                        fields.remove(f)
                        continue
                ok = mp.write(f, struct.pack("<Q", last_sn))
                log.info("recalibrated SN field %#x (previous value %r) ok=%s"
                         % (f, mp.str_at(cur_ptr, mt), ok))
                if model_obj:
                    curm = mp.q(f + 16)
                    if curm is not None and mp.str_at(curm, mt) != args.model_override:
                        mp.write(f + 16, struct.pack("<Q", model_obj))
                        log.info("recalibrated Model field %#x" % (f + 16))
            if not fields:
                log.info("no usable fields left; exiting to await reconnection")
                return 0
            time.sleep(interval)
    finally:
        mp.close()


def collect_models(args):
    out = []
    if args.model_override:
        out.append(args.model_override)
    if args.model:
        out.append(args.model)
    auto = detect_model()
    if auto:
        out.append(auto)
    for x in (args.discover_models or "").split(","):
        x = x.strip()
        if x:
            out.append(x)
    seen, uniq = set(), []
    for m in out:
        if m and m not in seen:
            seen.add(m)
            uniq.append(m)
    return uniq


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    ap = argparse.ArgumentParser(description="MyASUS device identity injection engine v2")
    ap.add_argument("cmd", nargs="?", default="probe",
                    choices=["probe", "patch", "watch", "models"])
    ap.add_argument("--sn", default="", help="target SN")
    ap.add_argument("--model", default="", help="model used for locating (defaults to WMI auto-detect)")
    ap.add_argument("--model-override", default="", help="also change CurrentDeviceModel")
    ap.add_argument("--discover-models", default="", help="additional model names, comma-separated")
    ap.add_argument("--interval", type=float, default=0.02)
    ap.add_argument("--duration", type=float, default=0.0, help="seconds, 0 = run forever")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--wait", type=int, default=20, help="max rounds to wait for the field block during probe")
    ap.add_argument("--exe", default=EXE)
    ap.add_argument("--launch", action="store_true")
    ap.add_argument("--log", default=DEFAULT_LOG)
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    setup_logging(args.log, args.quiet)
    args.exe = args.exe

    if args.cmd in ("patch", "watch") and not args.sn:
        log.error("--sn is required")
        return 2
    if args.sn and not args.sn.isalnum():
        log.error("SN may contain only uppercase letters and digits")
        return 2

    if args.cmd == "probe":
        return do_probe(args)
    if args.cmd == "models":
        return do_models(args)
    if args.cmd == "patch":
        return do_patch(args, loop=False)
    return do_patch(args, loop=True)


if __name__ == "__main__":
    try:
        sys.exit(main() or 0)
    except KeyboardInterrupt:
        log.info("interrupted")
        sys.exit(0)
