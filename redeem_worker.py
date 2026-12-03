# -*- coding: utf-8 -*-
"""
MyASUS redemption worker  redeem_worker.py
==========================================

Runs the chain "click Redeem → fill Check Number → submit → wait for result → capture activation link" as
a loop.

Why PowerShell instead of pure Python
-------------------------------------
MyASUS is WinUI/UWP, so the control tree requires UI Automation. PowerShell ships the
UIAutomationClient / UIAutomationTypes .NET assemblies, so pywin32/comtypes need not be installed;
Python only handles arguments, processes, the injection guard, and writing results to disk.

Controls (measured on MyASUS 4.0.82.0)
--------------------------------------
    RedeemItemButton          AutomationId  the Redeem button on the coupon
    CnTF                      AutomationId  Check Number input box
    SubmitBtn                 AutomationId  submit
    OKBtn                     AutomationId  OK on the result dialog
    "User Center" (使用者中心)                    Name  sidebar
    "Member exclusive coupons" (會員專屬優惠券)   Name  coupon page

Success text: successful | Success! | Redeem code | redeem code | Congratulations |
              Open Google | Redemption complete
Failure text: Redemption failed | backend | Error message | Please try again | 發生錯誤

After success the client puts the Google redemption link on the clipboard; the worker reads it, saves it as
activation_link_<SN>.txt, and prints ACTIVATION_LINK=...

Usage
-----
    python redeem_worker.py --cn FLD7 --sn T9NRCX05C44038B --model FA608PM
    python redeem_worker.py --cn FLD7 --sn XXX --attempts 20 --interval 0.3
    python redeem_worker.py --cn FLD7 --sn XXX --dry-run      # only confirm the controls exist, do not click
    python redeem_worker.py --cn FLD7 --sn XXX --ps1-only     # only generate the ps1

    --no-engine   do not start the device_inject guard automatically (use when it is already running elsewhere)
    Ctrl+C        stop: write the stop file, exit after the current round

Prerequisites
-------------
* MyASUS is signed in and parked on the "User Center → Member exclusive coupons" page
* the target SN / model have been injected with device_inject.py (this script starts the engine for you by default)
* Check Number is 4 characters (e.g. the first 4 of FLD7 / GM5HG0A, depending on the model)
"""
import argparse
import os
import re
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
STOP_FILE = os.path.join(HERE, "redeem.stop")
LOG_FILE = os.path.join(HERE, "redeem_worker.log")
ENGINE = os.path.join(HERE, "device_inject.py")

PS_TEMPLATE = r'''
param(
  [Parameter(Mandatory=$true)][string]$cn,
  [string]$sn = '',
  [int]$maxAttempts = 0,
  [double]$interval = 0.3,
  [double]$submitDelay = 0.8,
  [string]$stopFile = '',
  [string]$outDir = '',
  [switch]$dryRun
)
$ErrorActionPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes

$AE = [System.Windows.Automation.AutomationElement]
$SUCCESS_PAT = 'successful|Success!|Success |Redeem code|redeem code|Congratulations|Open Google|Redemption complete'
$FAIL_PAT    = 'Redemption failed|backend|Error message|Please try again|伺服器發生問題|伺服器发生问题|無法兌換|无法兑换|錯誤訊息|错误讯息|稍後重試|稍后重试|已兌換|已兑换|已領取|已领取|發生錯誤|发生错误'   # Chinese variants are the client's localized dialog text

function Log([string]$m) {
  Write-Output ('[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $m)
}

function Get-Win {
  $p = Get-Process AsusMyASUS -ErrorAction SilentlyContinue |
       Where-Object { $_.MainWindowHandle -ne 0 } | Select-Object -First 1
  if (-not $p) { return $null }
  return $AE::FromHandle($p.MainWindowHandle)
}

function By-Id($w, [string]$id) {
  if (-not $w) { return $null }
  $c = New-Object System.Windows.Automation.PropertyCondition($AE::AutomationIdProperty, $id)
  return $w.FindFirst([System.Windows.Automation.TreeScope]::Descendants, $c)
}

function By-Name($w, [string]$pat) {
  if (-not $w) { return $null }
  $all = $w.FindAll([System.Windows.Automation.TreeScope]::Descendants,
                    [System.Windows.Automation.Condition]::TrueCondition)
  for ($i = 0; $i -lt $all.Count; $i++) {
    if ($all.Item($i).Current.Name -match $pat) { return $all.Item($i) }
  }
  return $null
}

function Hit($e) {
  try { $e.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke() } catch {}
}

function Names($w) {
  $out = @()
  if (-not $w) { return $out }
  $all = $w.FindAll([System.Windows.Automation.TreeScope]::Descendants,
                    [System.Windows.Automation.Condition]::TrueCondition)
  for ($i = 0; $i -lt $all.Count; $i++) {
    $n = $all.Item($i).Current.Name
    if ($n) { $out += $n }
  }
  return $out
}

Log ('=== worker start cn={0} sn={1} interval={2} submit={3} max={4} dryRun={5} ===' -f $cn, $sn, $interval, $submitDelay, $maxAttempts, $dryRun)

$infinite = ($maxAttempts -le 0)
$attempt = 0
$success = $false

while ($infinite -or $attempt -lt $maxAttempts) {
  $attempt++
  if ($stopFile -and (Test-Path $stopFile)) { Log 'stop flag detected'; break }

  $w = Get-Win
  if (-not $w) { Log 'MyASUS window gone; stop'; break }

  $ok = By-Id $w 'OKBtn'
  if ($ok) {
    Hit $ok
    Log 'dismissed leftover dialog'
    Start-Sleep -Milliseconds 250
    $w = Get-Win
  }

  $btn = By-Id $w 'RedeemItemButton'
  if (-not $btn) {
    Log 'no RedeemItemButton; navigating to coupons'
    $uc = By-Name $w '使用者中心|User Center'   # UI literal: matches the client's localized sidebar label
    if ($uc) { Hit $uc; Start-Sleep -Milliseconds 700 }
    $w = Get-Win
    $cp = By-Name $w '會員專屬優惠券|Member exclusive coupons|優惠券|Coupon'   # UI literal: localized coupon page label
    if ($cp) { Hit $cp; Start-Sleep -Milliseconds 2000 }
    $w = Get-Win
    $btn = By-Id $w 'RedeemItemButton'
  }
  if (-not $btn) {
    Log ('attempt {0}: no RedeemItemButton' -f $attempt)
    Start-Sleep -Milliseconds ([int]($interval * 1000))
    continue
  }
  if ($dryRun) { Log 'dry-run: RedeemItemButton found, stop'; break }

  Log ('attempt {0}: clicking Redeem' -f $attempt)
  Hit $btn

  $edit = $null
  for ($i = 0; $i -lt 60; $i++) {
    $w = Get-Win
    $edit = By-Id $w 'CnTF'
    if ($edit) { break }
    Start-Sleep -Milliseconds 100
  }
  if (-not $edit) {
    Log ('attempt {0}: CN dialog not found' -f $attempt)
    Start-Sleep -Milliseconds ([int]($interval * 1000))
    continue
  }

  try {
    $edit.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).SetValue($cn)
    Start-Sleep -Milliseconds ([int]($submitDelay * 1000))
    $rb = $edit.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern).Current.Value
    Log ('attempt {0}: CN readback={1}' -f $attempt, $rb)
  } catch {
    Log ('attempt {0}: set CN failed' -f $attempt)
  }

  Start-Sleep -Milliseconds 120
  $w = Get-Win
  $send = By-Id $w 'SubmitBtn'
  if (-not $send) {
    Log ('attempt {0}: SubmitBtn not found' -f $attempt)
    Start-Sleep -Milliseconds ([int]($interval * 1000))
    continue
  }
  Log ('attempt {0}: SubmitBtn enabled={1}' -f $attempt, $send.Current.IsEnabled)
  Hit $send

  $result = 'timeout'
  for ($i = 0; $i -lt 70; $i++) {
    if ($stopFile -and (Test-Path $stopFile)) { $result = 'stopped'; break }
    Start-Sleep -Milliseconds 100
    $w = Get-Win
    if (-not $w) { $result = 'process-gone'; break }
    $names = Names $w
    $hit = @($names | Where-Object { $_ -match $SUCCESS_PAT })
    if ($hit.Count -gt 0) {
      $success = $true
      $result = 'SUCCESS: ' + ($hit -join ' | ')
      break
    }
    $ok2 = By-Id $w 'OKBtn'
    if ($ok2) {
      $bad = @($names | Where-Object { $_ -match $FAIL_PAT })
      if ($bad.Count -eq 0) { $bad = @($names | Where-Object { $_.Length -ge 4 } | Select-Object -First 6) }
      $result = 'failed: ' + (($bad | Select-Object -First 6) -join ' | ')
      Hit $ok2
      Start-Sleep -Milliseconds 150
      break
    }
  }
  Log ('attempt {0}: {1}' -f $attempt, $result)

  if ($success) {
    $link = $null
    for ($k = 0; $k -lt 15; $k++) {
      try {
        $clip = Get-Clipboard -Raw
        if ($clip -and ($clip -match 'https?://[^\s]+')) { $link = $Matches[0]; break }
      } catch {}
      Start-Sleep -Milliseconds 300
    }
    if ($link) {
      Log ('ACTIVATION_LINK=' + $link)
      $safeName = ($sn -replace '[^A-Za-z0-9_-]', '_')
      if (-not $safeName) { $safeName = 'unknown' }
      $f = Join-Path $outDir ('activation_link_' + $safeName + '.txt')
      try { [IO.File]::WriteAllText($f, $link); Log ('saved ' + $f) } catch { Log 'save failed' }
    } else {
      Log 'ACTIVATION_LINK not found in clipboard'
    }
    Log 'RESULT=SUCCESS'
    break
  }
  if ($result -eq 'stopped' -or $result -eq 'process-gone') { break }
  Start-Sleep -Milliseconds ([int]($interval * 1000))
}

Log ('=== worker end attempt={0} success={1} ===' -f $attempt, $success)
if ($success) { exit 0 } else { exit 1 }
'''


def log(msg):
    line = "[%s] %s" % (time.strftime("%H:%M:%S"), msg)
    print(line, flush=True)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


def build_ps1(cn, sn, attempts, interval, submit_delay, dry_run):
    body = PS_TEMPLATE
    return body


def myasus_running():
    try:
        out = subprocess.check_output(["tasklist", "/FI", "IMAGENAME eq AsusMyASUS.exe"],
                                      stderr=subprocess.DEVNULL, timeout=15)
        return b"AsusMyASUS.exe" in out
    except Exception:
        return False


def start_engine(sn, model, model_override):
    if not os.path.exists(ENGINE):
        log("device_inject.py not found; skipping the injection guard")
        return None
    cmd = [sys.executable, ENGINE, "watch", "--sn", sn, "--quiet"]
    if model:
        cmd += ["--model", model]
    if model_override:
        cmd += ["--model-override", model_override]
    log("starting injection guard: %s" % " ".join(cmd[1:]))
    return subprocess.Popen(cmd, cwd=HERE,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def run_worker(cn, sn, attempts, interval, submit_delay, dry_run):
    fd, path = tempfile.mkstemp(suffix=".ps1", prefix="myasus_redeem_")
    os.close(fd)
    with open(path, "w", encoding="utf-8-sig") as f:   # BOM: PowerShell 5.1 needs it to parse the Chinese UI strings
        f.write(PS_TEMPLATE)

    cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path,
           "-cn", cn, "-sn", sn,
           "-maxAttempts", str(attempts),
           "-interval", str(interval),
           "-submitDelay", str(submit_delay),
           "-stopFile", STOP_FILE,
           "-outDir", HERE]
    if dry_run:
        cmd.append("-dryRun")

    if os.path.exists(STOP_FILE):
        try:
            os.remove(STOP_FILE)
        except Exception:
            pass

    log("worker start: cn=%s sn=%s attempts=%s interval=%s" % (cn, sn or "-", attempts, interval))
    p = subprocess.Popen(cmd, cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    rc = 1
    try:
        for raw in iter(p.stdout.readline, b""):
            line = raw.decode("utf-8", "replace").rstrip()
            if line:
                print(line, flush=True)
                try:
                    with open(LOG_FILE, "a", encoding="utf-8") as f:
                        f.write(line + "\n")
                except Exception:
                    pass
        rc = p.wait()
    except KeyboardInterrupt:
        log("Ctrl+C received; writing stop flag")
        try:
            with open(STOP_FILE, "w", encoding="utf-8") as f:
                f.write("stop")
        except Exception:
            pass
        try:
            rc = p.wait(timeout=40)
        except Exception:
            p.kill()
            rc = 130
    finally:
        try:
            os.remove(path)
        except Exception:
            pass
        if os.path.exists(STOP_FILE):
            try:
                os.remove(STOP_FILE)
            except Exception:
                pass
    return rc


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="MyASUS redemption worker (UIA automation)")
    ap.add_argument("--cn", required=True, help="Check Number, 4 characters")
    ap.add_argument("--sn", default="", help="target SN for injection (also used to name the activation link)")
    ap.add_argument("--model", default="", help="model used for locating fields (defaults to WMI auto)")
    ap.add_argument("--model-override", default="", help="also change the model")
    ap.add_argument("--attempts", type=int, default=0, help="0 = unlimited")
    ap.add_argument("--interval", type=float, default=0.3)
    ap.add_argument("--submit-delay", type=float, default=0.8)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-engine", action="store_true", help="do not start the injection guard automatically")
    ap.add_argument("--ps1-only", action="store_true", help="only write the ps1 to the current directory")
    a = ap.parse_args()

    if not re.fullmatch(r"[A-Za-z0-9]{2,8}", a.cn):
        log("--cn looks wrong: a Check Number is usually 4 alphanumeric characters")
        return 2
    if a.sn and not a.sn.isalnum():
        log("--sn may contain only uppercase letters and digits")
        return 2

    if a.ps1_only:
        out = os.path.join(HERE, "redeem_loop_generated.ps1")
        with open(out, "w", encoding="utf-8-sig") as f:
            f.write(PS_TEMPLATE)
        log("generated %s" % out)
        return 0

    if not myasus_running():
        log("MyASUS is not running — open it, sign in, and park on the Member exclusive coupons page")
        return 3

    engine = None
    if a.sn and not a.no_engine and not a.dry_run:
        engine = start_engine(a.sn, a.model, a.model_override)
        time.sleep(3)

    rc = run_worker(a.cn, a.sn, a.attempts, a.interval, a.submit_delay, a.dry_run)

    if engine:
        engine.terminate()
        try:
            engine.wait(timeout=10)
        except Exception:
            engine.kill()

    log("worker exit code %d%s" % (rc, " (success)" if rc == 0 else ""))
    link_file = os.path.join(HERE, "activation_link_%s.txt" % ((a.sn or "unknown").replace("/", "_")))
    if os.path.exists(link_file):
        with open(link_file, encoding="utf-8") as f:
            log("activation link: %s" % f.read().strip())
    return rc


if __name__ == "__main__":
    sys.exit(main() or 0)
