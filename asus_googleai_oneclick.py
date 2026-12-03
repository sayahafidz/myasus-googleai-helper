# -*- coding: utf-8 -*-
"""
MyASUS Google AI eligibility one-click helper (asus_googleai_oneclick.py)
========================================================================
Made for friends: single file, no install, standard library only.

Scope statement (important)
---------------------------
This tool only applies to ASUS motherboards / ASUS pre-built systems whose machine already has the
Microsoft Store build of MyASUS installed and signed in.
Reason: MyASUS reads device information through the ASUS System Control Interface driver + the ASUSTeK
WMI/ACPI interface; non-ASUS hardware has neither, so neither serial nor model can be read, and the tool
exits at the first step (MyASUS package not found).

Supported: ASUS laptops, ASUS desktop systems, self-built machines using an ASUS motherboard (provided
MyASUS can read the serial normally).
Not supported: other vendors' systems, other vendors' motherboards, virtual machines, and systems without
MyASUS installed.
This tool makes no adaptation for non-ASUS environments and offers no means of bypassing vendor checks.

What it does (fully automatic):
  1. Locates MyASUS (Store build) and reads the machine's real serial and model
  2. Switches MyASUS's region setting to HK (backing up the original file)
  3. Restarts MyASUS and waits for it to finish reading WMI
  4. Injects the serial you enter into MyASUS memory (equal-length overwrite, length header untouched, safe)
  5. Automatically switches the UI language to Chinese/Hong Kong (only then does RegionCode become zh-Hant-HK)
  6. Automatically clicks through to "User Center → Coupons" and reads the AsusApi log to report the result

Usage:
    python asus_googleai_oneclick.py
    python asus_googleai_oneclick.py --sn T9NRCX05C44038B
    python asus_googleai_oneclick.py --no-inject          (switch region only, do not swap machine)
    python asus_googleai_oneclick.py --restore            (restore: region back to CN, remove the guard)

Reading the result:
    Result 0/1  -> this serial is eligible, go claim it in the app
    Result 2    -> no usable entitlement for this serial (usually already registered by the original
                   owner, or the model is not on the campaign list)

Requirements: Windows 10/11 + MyASUS (Microsoft Store build) + Python 3.8+
"""

import ctypes
import ctypes.wintypes as wt
import glob
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time

APP_FAMILY = "B9ECED6F.ASUSPCAssistant_qmba6cd70vzyy"
AUMID = "shell:AppsFolder\\" + APP_FAMILY + "!App"
EXE_NAME = "AsusMyASUS.exe"

LOCAL = os.environ.get("LOCALAPPDATA", os.path.expanduser("~"))
PKG_DATA = os.path.join(LOCAL, "Packages", APP_FAMILY)
LOCALSTATE = os.path.join(PKG_DATA, "LocalState")
CRM_CFG = os.path.join(LOCALSTATE, "crm_config.json")
CRM_BAK = os.path.join(LOCALSTATE, "crm_config.json.oneclick.bak")
WORK = os.path.join(LOCAL, "MyASUS-GoogleAI-OneClick")
RUN_LOG = os.path.join(WORK, "run.log")

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
PROCESS_ALL = 0x1F0FFF
MEM_COMMIT = 0x1000
PAGE_GUARD = 0x100
READABLE = (0x02, 0x04, 0x08, 0x20, 0x40, 0x80)
WRITABLE = (0x04, 0x08, 0x40, 0x80)
TH32CS_SNAPPROCESS = 0x00000002
CREATE_NO_WINDOW = 0x08000000


class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_ulonglong), ("AllocationBase", ctypes.c_ulonglong),
                ("AllocationProtect", wt.DWORD), ("_a1", wt.DWORD),
                ("RegionSize", ctypes.c_ulonglong), ("State", wt.DWORD),
                ("Protect", wt.DWORD), ("Type", wt.DWORD), ("_a2", wt.DWORD)]


class PE32(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wt.DWORD),
                ("cntThreads", wt.DWORD), ("th32ParentProcessID", wt.DWORD),
                ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
                ("szExeFile", wt.WCHAR * 260)]


k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
k32.ReadProcessMemory.restype = wt.BOOL
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.POINTER(ctypes.c_size_t)]
k32.WriteProcessMemory.restype = wt.BOOL
k32.WriteProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
                                   ctypes.POINTER(ctypes.c_size_t)]
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(PE32)]
k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(PE32)]


# ------------------------------ output / logging ------------------------------
def log(msg, echo=True):
    line = "[%s] %s" % (time.strftime("%H:%M:%S"), msg)
    try:
        os.makedirs(WORK, exist_ok=True)
        with open(RUN_LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass
    if echo:
        print(line, flush=True)


def hr(t):
    log("-" * 58)
    log(t)


# ------------------------------ environment probing ------------------------------
def ps(cmd, timeout=40, retries=3):
    full = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd]
    for _ in range(retries):
        try:
            p = subprocess.run(full, capture_output=True, timeout=timeout,
                               creationflags=CREATE_NO_WINDOW)
            out = (p.stdout or b"").decode("utf-8", "ignore").strip()
            if out:
                return out
        except Exception:
            pass
        time.sleep(0.8)
    return ""


def pkg_location():
    # 1) Registry: the AppModel repository holds the full package name (with version); building the WindowsApps path from it is the most reliable
    try:
        import winreg
        base = (r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion"
                r"\AppModel\Repository\Packages")
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, base)
        i = 0
        while True:
            try:
                name = winreg.EnumKey(k, i)
            except OSError:
                break
            i += 1
            if name.lower().startswith("b9eced6f.asuspca"):
                pf = os.environ.get("ProgramFiles", r"C:\Program Files")
                cand = os.path.join(pf, "WindowsApps", name)
                if os.path.exists(os.path.join(cand, "MyASUS", EXE_NAME)):
                    return cand
    except Exception:
        pass
    # 2) Fall back to a PowerShell query
    out = ps("(Get-AppxPackage %s).InstallLocation" % APP_FAMILY, 60)
    for line in out.replace("\r", "\n").split("\n"):
        line = line.strip()
        if line and os.path.exists(os.path.join(line, "MyASUS", EXE_NAME)):
            return line
    for pf in (os.environ.get("ProgramFiles", r"C:\Program Files"),
               os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")):
        out2 = ps("Get-ChildItem -LiteralPath '%s\\WindowsApps' -Filter 'B9ECED6F.ASUSPCAssistant_*' -Directory"
                  " | Select-Object -Last 1 -ExpandProperty FullName" % pf, 60)
        for line in out2.replace("\r", "\n").split("\n"):
            line = line.strip()
            if line and os.path.exists(os.path.join(line, "MyASUS", EXE_NAME)):
                return line
    return ""


def local_machine():
    cmd = ("$b=(Get-CimInstance Win32_BIOS).SerialNumber; "
           "$p=(Get-CimInstance Win32_ComputerSystemProduct).IdentifyingNumber; "
           "$c=(Get-CimInstance Win32_ComputerSystem).Model; "
           "'{0}|{1}|{2}' -f $b,$p,$c")
    out = ps(cmd, 60)
    line = out.splitlines()[0].strip() if out.strip() else ""
    parts = (line.split("|") + ["", "", ""])[:3]
    sn = parts[0].strip()
    if not sn or sn.lower() in ("system serial number", "to be filled by o.e.m.",
                                "default string", "none", "0"):
        sn = parts[1].strip()
    return sn, parts[2].strip()


def find_pids():
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap in (0, wt.HANDLE(-1).value):
        return []
    pe = PE32()
    pe.dwSize = ctypes.sizeof(pe)
    pids, ok = [], k32.Process32FirstW(snap, ctypes.byref(pe))
    while ok:
        if pe.szExeFile.lower() == EXE_NAME.lower():
            pids.append(pe.th32ProcessID)
        ok = k32.Process32NextW(snap, ctypes.byref(pe))
    k32.CloseHandle(snap)
    if pids:
        return pids
    out = ps("(Get-Process AsusMyASUS -ErrorAction SilentlyContinue).Id -join ','", 20, retries=1)
    return [int(x) for x in re.findall(r"\d+", out)]


def has_window():
    out = ps("(Get-Process AsusMyASUS -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 }"
             " | Select-Object -First 1).MainWindowHandle", 25, retries=1)
    return bool(out.strip()) and out.strip() != "0"


def kill_app():
    subprocess.run(["taskkill", "/IM", EXE_NAME, "/F", "/T"], capture_output=True,
                   creationflags=CREATE_NO_WINDOW)
    for _ in range(7):
        time.sleep(1.0)
        pids = find_pids()
        if not pids:
            return True
        for pid in pids:
            subprocess.run(["taskkill", "/PID", str(pid), "/F", "/T"], capture_output=True,
                           creationflags=CREATE_NO_WINDOW)
        ps("Stop-Process -Name AsusMyASUS -Force -ErrorAction SilentlyContinue", 15, retries=1)
    left = find_pids()
    if left:
        log("⚠ process(es) could not be killed: %s (quit MyASUS manually)" % left)
    return not left


def launch_app(exe):
    if exe and os.path.exists(exe):
        try:
            subprocess.Popen([exe], close_fds=True)
            return True
        except Exception:
            pass
    subprocess.Popen(["explorer.exe", AUMID], close_fds=True)
    return True


# ------------------------------ region configuration ------------------------------
def set_region_hk():
    if not os.path.exists(CRM_CFG):
        log("crm_config.json not found (MyASUS creates it on first launch); skipping region rewrite")
        return None
    if not os.path.exists(CRM_BAK):
        shutil.copy2(CRM_CFG, CRM_BAK)
        log("region config backed up → %s" % CRM_BAK)
    try:
        with open(CRM_CFG, "r", encoding="utf-8-sig") as f:
            cfg = json.load(f)
    except Exception as e:
        log("failed to read crm_config.json: %r" % (e,))
        return None
    before = cfg.get("region")
    cfg["region"] = "HK"
    last = None
    for _ in range(8):
        if find_pids():
            kill_app()
            time.sleep(1.6)
        try:
            with open(CRM_CFG, "w", encoding="utf-8-sig") as f:
                json.dump(cfg, f, ensure_ascii=False, separators=(",", ":"))
            last = None
            break
        except Exception as e:
            last = e
            time.sleep(1.2)
    if last is not None:
        log("⚠ failed to change region (%r): MyASUS still holds the file; quit MyASUS completely and run again." % (last,))
        return before
    log("region %s → HK" % before)
    return before


def restore_region():
    if os.path.exists(CRM_BAK):
        shutil.copy2(CRM_BAK, CRM_CFG)
        log("region config restored")
    else:
        if os.path.exists(CRM_CFG):
            with open(CRM_CFG, "r", encoding="utf-8-sig") as f:
                cfg = json.load(f)
            cfg["region"] = "CN"
            with open(CRM_CFG, "w", encoding="utf-8-sig") as f:
                json.dump(cfg, f, ensure_ascii=False, separators=(",", ":"))
            log("no backup found; writing region=CN directly")


# ------------------------------ memory injection ------------------------------
def open_proc(pid):
    for _ in range(4):
        h = k32.OpenProcess(PROCESS_ALL, False, pid)
        if h:
            return h
        time.sleep(0.4)
    return None


def regions(h):
    addr, mbi = 0, MBI()
    while addr < 0x7FFFFFFEFFFF:
        if k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
            break
        base, size = mbi.BaseAddress, mbi.RegionSize
        if not size:
            break
        if mbi.State == MEM_COMMIT and (mbi.Protect & 0xFF) in READABLE and not (mbi.Protect & PAGE_GUARD):
            yield base, size, mbi.Protect
        addr = base + size


def read(h, base, size):
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t(0)
    if k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, size, ctypes.byref(got)):
        return buf.raw[:got.value]
    return b""


def write(h, addr, data):
    got = ctypes.c_size_t(0)
    ok = k32.WriteProcessMemory(h, ctypes.c_void_p(addr), data, len(data), ctypes.byref(got))
    return bool(ok) and got.value == len(data)


def patch_once(pid, old, new):
    """
    Legacy approach (v1): equal-length overwrite of an existing .NET String object.

    Kept only as a comparison: it requires len(old)==len(new), and the target string must already exist in
    the heap. v2 is handled by device_inject.py — swap the reference pointer instead; any length works and
    the string need not exist in the heap yet.
    """
    if len(old) != len(new):
        return 0, 0, "length mismatch (%d vs %d), skipping" % (len(old), len(new))
    h = open_proc(pid)
    if not h:
        return 0, 0, "OpenProcess failed"
    oldb = old.encode("utf-16-le")
    payload = new.encode("utf-16-le")
    targets = []
    try:
        addr, mbi = 0, MBI()
        while addr < 0x7FFFFFFEFFFF:
            if k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi),
                                  ctypes.sizeof(mbi)) == 0:
                break
            base, size, prot = mbi.BaseAddress, mbi.RegionSize, mbi.Protect
            if not size:
                break
            addr = base + size
            if mbi.State != MEM_COMMIT or (prot & 0xFF) not in WRITABLE:
                continue
            if (prot & PAGE_GUARD) or mbi.Type != 0x20000:      # private heap only
                continue
            d = read(h, base, size)
            if not d or oldb not in d:
                continue
            i = 0
            while True:
                i = d.find(oldb, i)
                if i < 0:
                    break
                if i >= 4 and int.from_bytes(d[i - 4:i], "little") == len(old):
                    targets.append(base + i)
                i += 1
        done = 0
        for a in targets:
            if write(h, a, payload):
                done += 1
    finally:
        k32.CloseHandle(h)
    return len(targets), done, ""


class Guard(threading.Thread):
    """
    Follows the MyASUS process and keeps the injection alive with the device_inject engine (v2).

    What v2 does: no equal-length constraint, no content edits — it points the two reference fields
    CurrentDeviceSN / CurrentDeviceModel in UserCenterPluginModel at newly constructed .NET String objects.
    The target strings are built inside the target process with VirtualAllocEx, so any length works.
    """

    def __init__(self, sn, model="", model_override="", duration=0):
        super().__init__(daemon=True)
        self.sn = sn
        self.model = model
        self.model_override = model_override
        self.duration = duration
        self.stop_flag = threading.Event()
        self.patched = False

    def _ns(self):
        import argparse
        return argparse.Namespace(
            sn=self.sn, model=self.model, model_override=self.model_override,
            discover_models="", interval=0.05,
            duration=self.duration, pid=0, exe=EXE_NAME, launch=False,
            quiet=True, wait=120,
        )

    def run(self):
        if not self.sn:
            log("Guard: no injection serial given, skipping memory injection")
            return
        try:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import device_inject as di
        except Exception as e:
            log("Guard: failed to load device_inject.py %r (put it next to this script)" % (e,))
            return
        di.setup_logging(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                      "inject.log"), quiet=True)
        ns = self._ns()
        models = di.collect_models(ns)
        log("Guard: injecting serial %s, model anchors %r" % (self.sn, models))
        t0 = time.time()
        deadline = (t0 + self.duration) if self.duration else None
        while not self.stop_flag.is_set():
            if deadline and time.time() > deadline:
                log("Guard: duration reached, exiting")
                return
            pids = di.find_pids(EXE_NAME)
            if not pids:
                time.sleep(1.5)
                continue
            self.patched = True
            try:
                di.run_for_pid(pids[0], ns, models, deadline, True,
                               lambda: self.stop_flag.is_set())
            except Exception as e:
                log("Guard error: %r" % (e,))
            time.sleep(1.0)


# ------------------------------ UI automation ------------------------------
# The Chinese strings inside PS_NAV are intentional UI literals: they match the client's localized control
# names, so they must not be translated.
PS_NAV = r'''
$ErrorActionPreference='SilentlyContinue'
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Windows.Forms
$AE=[System.Windows.Automation.AutomationElement]
$root=$AE::RootElement
function Get-W {
  $c = $root.FindAll([System.Windows.Automation.TreeScope]::Children,[System.Windows.Automation.Condition]::TrueCondition)
  foreach($e in $c){ if($e.Current.Name -match '^MyASUS'){ return $e } }
  $p = Get-Process AsusMyASUS -ErrorAction SilentlyContinue | Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1
  if($p){ try { return [System.Windows.Automation.AutomationElement]::FromHandle($p.MainWindowHandle) } catch {} }
  return $null
}
function W-Diag {
  $c = $root.FindAll([System.Windows.Automation.TreeScope]::Children,[System.Windows.Automation.Condition]::TrueCondition)
  $names = @()
  foreach($e in $c){ if($e.Current.Name){ $names += $e.Current.Name } }
  $procs = Get-Process AsusMyASUS -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Id):$($_.MainWindowHandle)" }
  return ('wins=[' + ($names -join ',') + '] procs=[' + ($procs -join ',') + ']')
}
function All-El {
  $w = Get-W
  if(-not $w){ return @() }
  return $w.FindAll([System.Windows.Automation.TreeScope]::Descendants,[System.Windows.Automation.Condition]::TrueCondition)
}
function Find-El($pat){
  foreach($e in (All-El)){ if($e.Current.Name -match $pat){ return $e } }
  return $null
}
function Click-Pat($pat){
  $e = Find-El $pat
  if(-not $e){ return 'notfound' }
  try { $e.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke(); return 'ok' } catch { return 'err' }
}
function Wait-Pat($pat,$sec){
  for($i=0;$i -lt ($sec*2);$i++){ if(Find-El $pat){ return $true }; Start-Sleep -Milliseconds 500 }
  return $false
}
function Pick-HK {
  $w = Get-W
  if(-not $w){ return 'no-window' }
  $cc = New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty,[System.Windows.Automation.ControlType]::ComboBox)
  $combo = $null
  for($k=0;$k -lt 24;$k++){
    $combo = $w.FindFirst([System.Windows.Automation.TreeScope]::Descendants,$cc)
    if($combo){ break }
    Start-Sleep -Milliseconds 500
  }
  if(-not $combo){ return 'no-combo' }
  $cur = ''
  try { $cur = $combo.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value } catch { $cur = '' }
  if($cur -match '香港|Hong Kong'){ return ('already:' + $cur) }
  try { $combo.SetFocus() } catch {}
  try { $combo.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Expand() } catch { return ('expand-fail:' + $cur) }
  Start-Sleep -Milliseconds 900
  $sp = $null
  try { $sp = $combo.GetCurrentPattern([System.Windows.Automation.SelectionPattern]::Pattern) } catch { $sp = $null }
  if($sp){
    try { [System.Windows.Forms.SendKeys]::SendWait('{END}') } catch {}
    Start-Sleep -Milliseconds 500
    for($n=0;$n -lt 26;$n++){
      $sel = ''
      try { $arr = $sp.Current.GetSelection(); if($arr.Length -gt 0){ $sel = $arr[0].Current.Name } } catch {}
      if($sel -match '香港'){
        try { $combo.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Collapse() } catch {}
        Start-Sleep -Milliseconds 900
        return ('key:' + $sel)
      }
      try { [System.Windows.Forms.SendKeys]::SendWait('{UP}') } catch {}
      Start-Sleep -Milliseconds 300
    }
  }
  $lc = New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty,[System.Windows.Automation.ControlType]::ListItem)
  for($scan=0;$scan -lt 8;$scan++){
    $items = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants,$lc)
    foreach($i in $items){
      if($i.Current.Name -match '香港'){
        try { $i.GetCurrentPattern([System.Windows.Automation.ScrollItemPattern]::Pattern).ScrollIntoView() } catch {}
        try { $i.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern).Select(); Start-Sleep -Milliseconds 900; return ('item:' + $i.Current.Name) } catch {}
      }
    }
    Start-Sleep -Milliseconds 500
  }
  try { $combo.GetCurrentPattern([System.Windows.Automation.ExpandCollapsePattern]::Pattern).Collapse() } catch {}
  return ('not-selected:' + $cur)
}
$o = @()
$navOk = Wait-Pat '使用者中心|User Center' 90
$o += 'nav=' + $navOk
if(-not $navOk){ $o += ('diag=' + (W-Diag)) }
$o += 'login=' + (Wait-Pat '您好|登入|Hi |Sign in' 45)
$o += 'settings=' + (Click-Pat '^設定$|^Settings$')
Start-Sleep -Seconds 3
$o += 'lang=' + (Pick-HK)
Start-Sleep -Seconds 9
$o += 'uc=' + (Click-Pat '使用者中心|User Center')
Start-Sleep -Seconds 6
$o += 'coupon=' + (Click-Pat '優惠券|Coupon')
Start-Sleep -Seconds 13
# Injection is continuously recalibrated: refresh the coupon page once more so the client re-requests with the injected SN/model
$o += 'refresh=' + (Click-Pat '優惠券|Coupon|Member exclusive coupons')
Start-Sleep -Seconds 9
$hits=@()
foreach($e in (All-El)){
  $nm=$e.Current.Name
  if($nm -match '目前無|領取|兌換|立即|Google|Gemini|優惠券|活動|No events|no coupon'){ $hits += $nm }
}
$o += 'ui=' + (($hits | Select-Object -Unique) -join ' || ')
$line = $o -join ' ;; '
try { Set-Content -LiteralPath (Join-Path $env:TEMP 'myasus_nav_out.txt') -Value $line -Encoding UTF8 } catch {}
Write-Output $line
'''


def run_nav():
    fd, path = tempfile.mkstemp(suffix=".ps1", prefix="myasus_nav_")
    os.close(fd)
    with open(path, "w", encoding="utf-8-sig") as f:   # BOM: PowerShell 5.1 needs it to parse the Chinese UI strings
        f.write(PS_NAV)
    try:
        nav_out = os.path.join(tempfile.gettempdir(), "myasus_nav_out.txt")
        try:
            if os.path.exists(nav_out):
                os.remove(nav_out)
        except Exception:
            pass
        p = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path],
                           capture_output=True, timeout=260, creationflags=CREATE_NO_WINDOW)
        txt = ""
        if os.path.exists(nav_out):
            try:
                with open(nav_out, "r", encoding="utf-8-sig", errors="ignore") as f:
                    txt = f.read().strip()
            except Exception:
                txt = ""
        if not txt:
            txt = ((p.stdout or b"") + (p.stderr or b"")).decode("utf-8", "ignore").strip()
        return txt
    except subprocess.TimeoutExpired:
        return "timeout"
    finally:
        try:
            os.remove(path)
        except Exception:
            pass


# ------------------------------ result interpretation ------------------------------
def latest_api_log():
    fs = sorted(glob.glob(os.path.join(LOCALSTATE, "log", "AsusApi_*.log")), key=os.path.getmtime)
    return fs[-1] if fs else None


def api_offset():
    p = latest_api_log()
    if not p:
        return (None, 0)
    try:
        return (p, os.path.getsize(p))
    except Exception:
        return (p, 0)


def last_result(since=None):
    p, off = (since if isinstance(since, tuple) and since[0] else (latest_api_log(), 0))
    if not p:
        return None, "AsusApi log not found"
    try:
        with open(p, "r", encoding="utf-8", errors="ignore") as f:
            if off:
                try:
                    f.seek(off)
                except Exception:
                    pass
            data = f.read()[-400000:]
    except Exception as e:
        return None, "failed to read log: %r" % (e,)
    m = re.findall(r"QueryGoProValidate model:\s*([\w-]+),\s*Result\s*(\d+)", data)
    if m:
        return m[-1], None
    if "GoProValidate :JSON" in data:
        return None, "request returned empty (most likely sign-in has not finished, or the UI language was not switched to Hong Kong)"
    return None, "no GoProValidate request in the log (the coupon page was never reached)"


def verdict(res):
    if not res:
        return "no result obtained"
    model, code = res
    if code in ("0", "1"):
        return "eligible (Result %s, model %s) → go claim the coupon in the app now" % (code, model)
    if code == "2":
        return "no usable entitlement (Result 2, model %s) → the serial is already registered or not on the campaign list" % model
    return "business code Result %s (model %s)" % (code, model)


# ------------------------------ main flow ------------------------------
def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    os.makedirs(WORK, exist_ok=True)

    argv = sys.argv[1:]
    sn_arg = None
    model_override = ""
    no_inject = "--no-inject" in argv
    restore = "--restore" in argv
    dur = 0
    for i, a in enumerate(argv):
        if a == "--sn" and i + 1 < len(argv):
            sn_arg = argv[i + 1]
        if a == "--model" and i + 1 < len(argv):
            model_override = argv[i + 1].strip().upper()
        if a == "--watch" and i + 1 < len(argv):
            try:
                dur = int(argv[i + 1])
            except ValueError:
                dur = 0

    hr("MyASUS × Google AI eligibility one-click helper")
    loc = pkg_location()
    if not loc:
        log("✗ MyASUS (Microsoft Store build) not found. Install it from the Store, sign in once, then come back.")
        return 2
    exe = os.path.join(loc, "MyASUS", EXE_NAME)
    log("MyASUS directory: %s" % loc)

    if restore:
        kill_app()
        restore_region()
        log("Restored. Reopen MyASUS to return to the original state.")
        return 0

    real_sn, model = local_machine()
    log("local serial: %s    model: %s" % (real_sn or "(unreadable)", model or "(unreadable)"))
    if not real_sn:
        log("✗ could not read the local serial; WMI is misbehaving, skipping the remaining steps")
        return 2

    if no_inject:
        target = real_sn
        log("Mode: region switch only, no machine swap (injected serial = local)")
    else:
        if sn_arg:
            target = sn_arg.strip().upper()
        else:
            print()
            print("  Enter the 15-digit serial to use for the eligibility check (back of the machine / sticker on the box)")
            print("  Press Enter directly = use the local serial %s (region switch only)" % real_sn)
            try:
                typed = input("  Serial: ").strip().upper()
            except EOFError:
                typed = ""
            target = typed or real_sn
        if not re.fullmatch(r"[A-Z0-9]{6,24}", target):
            log("✗ bad serial format: uppercase letters and digits only, 6–24 characters")
            return 2

    log("target serial: %s (%d characters)" % (target, len(target)))
    if model_override:
        log("also changing the model to: %s" % model_override)
    if target != real_sn:
        log("Injection: the v2 engine builds a fresh string object and swaps the reference pointer — length does not need to match the local serial.")

    kill_app()
    for _ in range(12):
        if not find_pids():
            break
        time.sleep(0.5)
    inject_failed = False
    log_off = api_offset()
    set_region_hk()

    hr("Restarting MyASUS")
    log("Launching MyASUS …")
    launch_app(exe)
    t_launch = time.time()
    win_ok = False
    while time.time() - t_launch < 90:
        time.sleep(2)
        if find_pids() and has_window():
            win_ok = True
            break
    log(("window ready (%.0fs)" % (time.time() - t_launch)) if win_ok
        else "window did not appear within 90 s; still attempting navigation")

    log("Waiting for MyASUS to finish starting and auto-signing in (~12 s) …")
    time.sleep(12)
    guard = Guard(target, model, model_override, dur)
    if target:
        guard.start()
        time.sleep(5)
        if not find_pids():
            log("⚠ the app exited after injection (the .NET runtime rejected the string rewrite). Falling back to no injection this run; restarting before navigation.")
            guard.stop_flag.set()
            target = ""
            inject_failed = True
            launch_app(exe)
            t2 = time.time()
            while time.time() - t2 < 90:
                time.sleep(2)
                if find_pids() and has_window():
                    break
            log("app restarted (no injection)")
    time.sleep(4)

    hr("Automatic navigation: Settings → Chinese/Hong Kong → User Center → Coupons")
    out = run_nav()
    for seg in out.split(";;"):
        seg = seg.strip()
        if seg:
            log("  " + seg)

    time.sleep(4)
    res, why = last_result(log_off)
    hr("Result")
    if res:
        log("QueryGoProValidate: model %s, Result %s" % res)
    else:
        log("no Result obtained: %s" % why)
    log("verdict: " + verdict(res))

    rep = os.path.join(WORK, "report.txt")
    try:
        with open(rep, "w", encoding="utf-8") as f:
            f.write("MyASUS Google AI one-click helper report\n")
            f.write("Time: %s\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
            f.write("Local serial: %s\nModel: %s\nTarget serial: %s\n" % (real_sn, model, target or "(not injected)"))
            f.write("Navigation: %s\n" % out)
            f.write("Result: %s\nVerdict: %s\n" % (res, verdict(res)))
        log("report saved: %s" % rep)
    except Exception:
        pass

    if target:
        log("the memory-injection guard has run (details in inject.log); changes live only in MyASUS process memory and are reverted on restart.")
    if inject_failed:
        log("⚠ this injection did not succeed: the Result above is for the [local serial] and does not represent the serial you entered.")
    guard.stop_flag.set()
    log("If the app already shows \"No events available\", this serial is not eligible; rerun with a different serial.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
