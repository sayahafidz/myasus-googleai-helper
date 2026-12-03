# MyASUS × Google AI Eligibility Helper

> **Scope**: this tool only works on **ASUS motherboards / ASUS pre-built systems** that already have the Microsoft Store edition of MyASUS installed and signed in.
> MyASUS reads device information through the ASUS System Control Interface driver and the ASUSTeK WMI/ACPI interface; non-ASUS hardware cannot return a serial number or model, and
> the tool exits immediately at the first step (MyASUS package not found). Supports ASUS laptops, ASUS desktop systems, and self-built machines using an ASUS motherboard.

ASUS's 2026 "buy a qualifying laptop, get Google AI Pro / Google AI Plus" redemption entry point exists only inside the MyASUS client, under
"User Center → Member exclusive coupons", and it only actually issues an eligibility query when three conditions hold at the same time:

1. **Client region = HK/international** — a mainland-China install ships `crm_config.json` with `"region":"CN"`
2. **UI language = Traditional Chinese (Hong Kong)** — otherwise `RegionCode` resolves to `en`, `GetPromotion` throws `NullReferenceException`,
   `GoProValidate` returns an empty body, and the log only records "invalid JSON string", which looks like "no coupon"
3. **Signed in to an ASUS account** — the same endpoint returns an empty response when not signed in

## Components

| File | Purpose |
|---|---|
| `asus_googleai_oneclick.py` | One-click script: switch region → restart app → navigate to coupons → read Result from the log. Injection is delegated to the engine below |
| `device_inject.py` | **Injection engine v2**: locates `UserCenterPluginModel` and swaps the reference pointers of `CurrentDeviceSN / CurrentDeviceModel`, continuously recalibrating |
| `myasus_protocol.py` | Protocol client: calls `ActivityList` directly to check coupon type (Pro/Plus); optionally `Member/Token` and `Redeem` |
| `redeem_worker.py` | Redeem worker: loops clicking Redeem → fills Check Number → waits for the result → captures the activation link to disk |
| `kv_extract.example.json` | KVBox template used by the protocol client; the real file is `kv_extract.json`, which `.gitignore` already excludes |

## Usage

### Option 1: packaged build (no Python install)

Extract `MyASUS_GoogleAI_Helper.zip`; it contains two single-file exes (first launch unpacks to %TEMP%, adding a second or two):

| exe | Purpose |
|---|---|
| `MyASUS_GoogleAI_DIR.exe` | switch region to HK → swap serial/model → navigate to the coupon page → read Result |
| `MyASUS_Redeem_Worker.exe` | loop on the coupon page clicking Redeem, filling CN, capturing the activation link |

One-click helper: double-click and follow the prompts:

```
Enter the 15-digit serial to use for the eligibility check (back of the machine / sticker on the box)
Press Enter directly = use the local serial (only switches region)
```

Redeem worker (first park the app on "User Center → Member exclusive coupons" and sign in):

```bash
MyASUS_Redeem_Worker.exe --cn 4Y5F --sn T9NRCX05C44038B --no-engine --dry-run   # first confirm the button is there
MyASUS_Redeem_Worker.exe --cn 4Y5F --sn T9NRCX05C44038B --no-engine --attempts 1
```

> The packaged build does not include `device_inject.py`, so the worker's `--sn` is only used to name the activation-link file; to swap the serial, inject first with `DIR.exe`, or run the worker from source (the source build starts its own injection daemon).

### Option 2: from source

```bash
python asus_googleai_oneclick.py                    # interactive serial input
python asus_googleai_oneclick.py --sn T9NRCX05C44038B --watch 60
python asus_googleai_oneclick.py --sn T9NRCX05C44038B --model FA608PM   # swap serial and model together
python asus_googleai_oneclick.py --no-inject         # only switch region, query with the local serial
python asus_googleai_oneclick.py --restore           # restore the region setting
```

### Running only the injection engine

```bash
python device_inject.py probe                        # inspect only: where the fields are, what they currently hold
python device_inject.py patch --sn T9NRCX05C44038B  # write once + read back to verify
python device_inject.py watch --sn T9NRCX05C44038B --model-override FA608PM --duration 1800
python device_inject.py models --discover-models "FA608PM,GM5HG0A,FX608JMR"
```

The engine needs administrator rights (it reads and writes `AsusMyASUS.exe` across integrity levels). Add `--launch` when the app is not running.

### Protocol probe (no app install, no UI clicks)

```bash
python myasus_protocol.py probe --sn T9NRCX05C44038B --model FA608PM --proxy http://127.0.0.1:7897
python myasus_protocol.py content --event Gemini_AI_Pro   # pull the official campaign Content.jwt to see terms and the eligible list
```

Requires `requests` + `cryptography`, plus `kv_extract.json` (see the end of this document).

## How the serial swap works (v2)

### In one sentence

No string is touched; only the **8-byte pointers** of two reference fields inside `UserCenterPluginModel` are changed to point at a newly constructed, valid .NET String:

```
Before: CurrentDeviceSN  ->  "the machine's real SN string object"
After:  CurrentDeviceSN  ->  "target SN string object" (newly built, any length)
```

### Why the contents cannot be edited

Layout of `System.String` on .NET x64:

```
[0x00..0x07]  MethodTable*
[0x08..0x0B]  length (int32)
[0x0C..]      chars (UTF-16LE) + \0\0
```

Both of the old approaches fail:

| Approach | Result |
|---|---|
| Change the characters + pad with spaces | equal length only; the server compares the whole string, so a shorter value is invalid → `Result 11` |
| Change the characters + change the length header | the object's logical size shrinks; the GC computes the next object address incorrectly while walking the object chain → `clr.dll 0xc0000005`, exit code `80131506` |

Measured record (length-header version): `hits=74 / relinked=0 / failed=18`, after which the process crashed repeatedly. Event Viewer:

```
AsusMyASUS.exe 3.0.0.0 / clr.dll 4.8.9300.0 / 0xc0000005
.NET Runtime: process terminated because of an internal error in the .NET Runtime … exit code 80131506
```

This is a CLR crash, not a catchable exception.

### The v2 approach: build a new object, swap only the pointer

1. `VirtualAllocEx` allocates a block in the target process (0x100 bytes by default);
2. a valid String object is written by hand: the MethodTable is borrowed from an existing string object of the same kind in the same process (it must point at a real type table inside a `MEM_IMAGE` region),
   then `length` and `chars` are written, with the length matching the actual character count;
3. the 8 bytes of the `CurrentDeviceSN` field are replaced with the address of this new object.

The object itself is valid, has exactly one reference, and the GC sees no difference — **the length problem disappears**, and serials of any length and model names of any length work.

### How the fields are located

In `UserCenterPluginModel`, `CurrentDeviceSN`, `CurrentDeviceCN`, and `CurrentDeviceModel` are declared adjacently, forming a six-tuple:

```
[SN][CN][Model][+8][+16][+24]     every slot is a String reference
```

The model name currently displayed by the app is used as the anchor:

1. scan all memory for a valid String object whose content == the model name (the MethodTable must fall inside an image region, and length must equal the character count);
2. scan all memory for 8-byte-aligned slots whose value equals that object's base address → candidate Model slots;
3. validate around the Model slot: `-16` is the SN slot, `-8` is the CN slot (CN must be the empty string), and `+8/+16/+24` are all Strings with the same MethodTable;
4. the validated `-16` is the address of the CurrentDeviceSN field.

Deliberately not using "a string that looks like an SN" as a general heuristic — that would misidentify things like `Project = "MyASUS"` as SN fields.

### Why it must be watched continuously

Entering User Center may cause MyASUS to **create a new** `UserCenterPluginModel` (with an empty-string SN), or to reset the fields back to local values.
So the engine is not write-once; it recalibrates every 20 ms by default (`--interval`) and writes into every instance it finds.

When the coupon page shows "There are no events or coupons available": first confirm `device_inject.py probe` can see the field block, then click
"Member exclusive coupons" again in the app so it re-requests.

### Limits

* Changes live only in the MyASUS process memory; **restarting the client fully restores it**, leaving nothing on disk;
* every app restart brings a new PID and requires re-attaching; the engine follows automatically;
* the target serial must be **not yet registered** and its model must be on the campaign list — injection cannot fix that; it is a campaign rule (one coupon per device, first registered wins).

## Coupon types and return codes

### Two interfaces, two code tables

**A. Client-side local call `AsusApi.Api.Redeem.GoProValidate`** (the one the old script read from `AsusApi_*.log`):

| Result | Meaning |
|---|---|
| 0 / 1 | eligible, go to the app and claim the coupon |
| 2 | not eligible: serial already registered, or model not on the campaign list |

**B. REST `POST /api/Redemption/Event/ActivityList`** (the one the protocol probe uses):

| Result | Meaning |
|---|---|
| 1 | eligible and unredeemed; `Events` carries the EventKey |
| 11 | this SN is not on the campaign list (region/model mismatch) |
| 23 | Invalid model — the model string is wrong |
| 25 | backend busy / processing failed; slow down and retry |

EventKey and tier:

| EventKey | Tier |
|---|---|
| `Gemini_AI_Pro` | Google AI Pro (5TB, US$19.99/month) |
| `Google_AI_Plus` | Google AI Plus (400GB, US$4.99/month) |

`RedeemState`: `1` = redeemable; `2` / `3` = already redeemed, requested, or locked — switching accounts will not help at this point.
HTTP `429` = `Member/Token` rate limiting; pause 10–30 minutes or switch nodes.

## Controls used by UI automation

The `redeem` flow relies on UI Automation and locates controls by AutomationId / Name (measured on MyASUS 4.0.82.0):

| Control | Located by | Purpose |
|---|---|---|
| `RedeemItemButton` | AutomationId | the "Redeem" button on the coupon |
| `CnTF` | AutomationId | Check Number input box |
| `SubmitBtn` | AutomationId | submit |
| `OKBtn` | AutomationId | the OK button of the result dialog |
| `User Center` | Name | sidebar navigation |
| `Member exclusive coupons` | Name | the coupon page |

Success text regex: `successful|Success!|Redeem code|redeem code|Congratulations|Open Google|Redemption complete`;
failure text: `Redemption failed|backend|Error message|Please try again`.
After a successful redemption the client puts the Google redemption link on the clipboard; to capture it, read `Get-Clipboard` and save it as `activation_link_<SN>.txt`.

## Redeem worker

`redeem_worker.py` runs "click Redeem → fill Check Number → submit → wait for result → capture the activation link" as a loop, and writes the coupon to disk once obtained.

```bash
python redeem_worker.py --cn FLD7 --sn T9NRCX05C44038B --model FA608PM
python redeem_worker.py --cn FLD7 --sn XXX --attempts 20 --interval 0.3
python redeem_worker.py --cn FLD7 --sn XXX --dry-run   # only confirm RedeemItemButton exists; does not click
python redeem_worker.py --cn FLD7 --ps1-only           # emit the ps1 only, edit it yourself
```

| Parameter | Description |
|---|---|
| `--cn` | Check Number, 4 alphanumeric characters (required) |
| `--sn` | target SN for injection; also used to name the activation-link file |
| `--model` / `--model-override` | passed through to the injection engine unchanged |
| `--attempts` | 0 = unlimited, default 0 |
| `--interval` | seconds between rounds, default 0.3 |
| `--submit-delay` | wait from filling CN to clicking submit, default 0.8 |
| `--dry-run` | only locate controls, do not click; used to confirm the UI has not changed |
| `--no-engine` | do not start `device_inject watch` automatically (use when it is already running elsewhere) |
| `--ps1-only` | only generate `redeem_loop_generated.ps1`, do not execute |

Flow:

1. check whether `AsusMyASUS.exe` is running; exit immediately if not (exit code 3)
2. start `device_inject.py watch --sn ... --quiet` to guard the fields (`--no-engine` disables)
3. generate a BOM-prefixed temporary `.ps1` and execute it, forwarding logs line by line to `redeem_worker.log`
4. on a success-text match → read the clipboard → `activation_link_<SN>.txt` → print `ACTIVATION_LINK=...` → exit code 0
5. Ctrl+C → write `redeem.stop`, exit after the current round finishes, and clean up the temporary ps1

Why PowerShell instead of pure Python: the control tree needs UI Automation, and PowerShell ships the `UIAutomationClient` / `UIAutomationTypes` assemblies, so there is no need to install pywin32 / comtypes; Python only handles arguments, processes, the injection guard, and writing files.

Failures are basically three kinds: coupon already locked (`redeem_state=3`), wrong CN, model not on the list (Result 11 / 23). In the log, the dialog text follows `attempt N: failed: ...`.

## Common pitfalls

| Symptom | Cause | Fix |
|---|---|---|
| coupon page keeps saying no events | the app created a new `UserCenterPluginModel` with an empty-string SN | the engine recalibrates continuously + click the coupon page again in the app |
| `Result 11` | SN not on the list / wrong region | change the serial; confirm region HK and language Traditional Chinese (Hong Kong) |
| `Result 23` | wrong model string | use `--model-override` with the correct model |
| `Result 25` | backend busy | slow down, retry after a few minutes |
| HTTP 429 | `Member/Token` is rate-limited per account | pause 10–30 minutes; each UI-mode redemption consumes one token, so do not click rapidly |
| app crashes after injection | old equal-length / length-header approach | use the v2 engine; `clr.dll 0xc0000005` is a CLR crash and a restart restores everything |

## Environment

* Windows 10/11
* Microsoft Store edition of MyASUS (tested on 4.0.82.0, signed in once)
* Python 3.8+ (source build); the packaged build does not need it
* the protocol probe additionally needs `requests`, `cryptography`
* network access to asus.com (a Hong Kong node is more stable)

## Keys needed for the protocol layer

`myasus_protocol.py` needs the KVBox obfuscation tables and embedded ciphertexts (one set each for `CommonValidate` / `MemberToken` / `ProductApi`)
plus the corresponding RSA public keys. These constants live in the ASUS client binary, not in this repository: fill them into `kv_extract.json`; the structure is in `kv_extract.example.json`.

Envelope format: `X-AST-Crypto-Version: 2`, body is `{Content, Data, Nonce, Tag, Timestamp}`,
AES-GCM-128 encrypting the inner JSON, with the AES key wrapped using RSA-OAEP-SHA256.

## Campaign and model list

* Campaign page: https://www.asus.com/hk/content/asus-googleai/
* Terms: https://www.asus.com/support/faq/1057238/
* Eligible model list (static JSON, about 680 models): https://dlcdnwebimgs.asus.com/files/media/202607/19800b40-fe82-4c4d-b0c7-96b2e9af5ff9/model.json
* Campaign content JWT: `https://dlcdnets.asus.com/pub/ASUS/APService/Notebook/Redemption/MyASUS/{EventKey}/Content.jwt`

## Notes

This project only performs local queries and automated operations; it contains no activation, card binding, or subscription actions; the redemption link obtained still requires you to sign in to Google yourself to complete the rest.

## Friends

- [LINUX DO](https://linux.do/): an open developer community; this project is published and discussed there.

## License

MIT
