# -*- coding: utf-8 -*-
"""
MyASUS redemption protocol client  myasus_protocol.py
=====================================================

Reproduces the layer of the MyASUS client that talks to the ASUS redemption backend:
    POST {base}/Redemption/Event/ActivityList   check which coupons this device can claim (read-only)
    POST {base}/Member/Token                    exchange a member ticket for a short-lived token (very tight quota)
    POST {base}/Redemption/Event/Redeem         submit a redemption (needs token + CheckNumber)

Envelope format (X-AST-Crypto-Version: 2)
    Authorization: basic base64(CallerID:CallerPW)   ← derived from the KVBox ciphertext
    body = {
        Content : base64(AES-GCM ciphertext without the trailing 16-byte tag),
        Data    : base64(RSA-OAEP-SHA256(base64(aes_key))),
        Nonce   : base64(12 random bytes),
        Tag     : base64(last 16 bytes of the ciphertext),
        Timestamp: unix seconds
    }
    The response is likewise {Content, Nonce, Tag}, decrypted with the same aes_key.

CallerID / CallerPW / the RSA public key all live in the client binary, derived with the KVBox obfuscation
table + the embedded AES-CBC ciphertext. These constants are not in this repository: put them in
kv_extract.json (see kv_extract.example.json) and extract them yourself from the local MyASUS install
directory. The repository .gitignore already excludes it.

Usage
-----
    python myasus_protocol.py probe --sn SN --model MODEL [--proxy http://127.0.0.1:7897]
    python myasus_protocol.py token --ticket TICKET
    python myasus_protocol.py redeem --sn SN --model MODEL --cn CN --token TOKEN [--event Gemini_AI_Pro]

Return code cheat sheet
    Result 1  → eligible, unredeemed
    Result 11 → this SN is not on the campaign list (region/model mismatch)
    Result 23 → wrong model string
    Result 25 → backend busy/failed, slow down and retry
    RedeemState 1 = redeemable; 2/3 = redeemed or locked
    HTTP 429  → Member/Token rate limit, pause 10–30 minutes
"""
import argparse
import base64
import json
import os
import re
import sys
import time

BASES = [
    "https://asc-appservice-01.asus.com:8020/api",
    "https://asc-hk-test-01.asus.com:17333/api",
]
PATH_ACTIVITY = "/Redemption/Event/ActivityList"
PATH_TOKEN = "/Member/Token"
PATH_REDEEM = "/Redemption/Event/Redeem"
PATH_OWNERSHIP = ("https://demeter.asus.com/WSC/VIPServiceV2/ProductInfo/"
                  "GetOwnershipOnly")
CONTENT_JWT = ("https://dlcdnets.asus.com/pub/ASUS/APService/Notebook/Redemption/"
               "MyASUS/{event}/Content.jwt")

HERE = os.path.dirname(os.path.abspath(__file__))
KV_FILE = os.path.join(HERE, "kv_extract.json")

EVENT_PRO = "Gemini_AI_Pro"
EVENT_PLUS = "Google_AI_Plus"


# ------------------------------------------------------------------ kvbox
def kv_get(kv_key, app_name, secret_b64):
    """
    KVBox derivation: use the character sum of app_name as an index, assemble the AES iv/key from the
    obfuscation table, then decrypt the embedded base64 ciphertext to get {'Id': CallerID, 'Key': CallerPW}.
    """
    h = sum(ord(c) for c in app_name) % 8
    s = kv_key[h]
    pos = h
    for i in range(14, 0, -1):
        pos += i
        s += kv_key[pos]
    s += kv_key[pos + 1]

    raw = s.encode("utf-8")
    iv = bytearray(16)
    if len(raw) >= 16:
        iv[:] = raw[:16]
    else:
        for i in range(16):
            iv[i] = raw[i % len(raw)]
    key = bytes(iv[(31 - j) % 16] for j in range(32))

    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    ct = base64.b64decode(secret_b64)
    dec = Cipher(algorithms.AES(key), modes.CBC(bytes(iv))).decryptor()
    pt = dec.update(ct) + dec.finalize()
    pt = pt[:-pt[-1]]
    obj = json.loads(pt.decode("utf-8"))
    return obj["Id"], obj["Key"]


def rsa_from_xml(xml):
    from cryptography.hazmat.primitives.asymmetric import rsa
    m = re.search(r"<Modulus>([^<]+)</Modulus>", xml)
    e = re.search(r"<Exponent>([^<]+)</Exponent>", xml)
    if not m or not e:
        raise ValueError("Modulus/Exponent not found in RSAKeyValue")
    n = int.from_bytes(base64.b64decode(m.group(1)), "big")
    ee = int.from_bytes(base64.b64decode(e.group(1)), "big")
    return rsa.RSAPublicNumbers(ee, n).public_key()


def load_kv(path=KV_FILE):
    if not os.path.exists(path):
        raise SystemExit(
            "missing %s\n"
            "this file holds the KVBox obfuscation table / embedded ciphertext / RSA public key from the ASUS "
            "client; the structure is in kv_extract.example.json.\n"
            "extract them yourself from the local MyASUS install directory, then run again; it is excluded by "
            ".gitignore and will not enter the repository."
            % path)
    with open(path, encoding="utf-8") as f:
        return json.load(f)


# ------------------------------------------------------------------ envelope
def seal(secret_b64, rsa_xml, app_name, kv, payload, base=BASES[0], path="", token=None,
         proxy=None, timeout=30):
    import requests
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives import hashes

    caller_id, caller_pw = kv_get(kv["kvbox_key"], app_name, secret_b64)
    aes_key = os.urandom(32)
    nonce = os.urandom(12)

    plain = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    blob = AESGCM(aes_key).encrypt(nonce, plain.encode("utf-8"), None)
    ct, tag = blob[:-16], blob[-16:]

    pub = rsa_from_xml(rsa_xml)
    data = base64.b64encode(pub.encrypt(
        base64.b64encode(aes_key),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None))).decode()

    body = {
        "Content": base64.b64encode(ct).decode(),
        "Data": data,
        "Nonce": base64.b64encode(nonce).decode(),
        "Tag": base64.b64encode(tag).decode(),
        "Timestamp": int(time.time()),
    }
    headers = {
        "Authorization": "basic " + base64.b64encode(
            (caller_id + ":" + caller_pw).encode("iso-8859-1")).decode(),
        "X-AST-Crypto-Version": "2",
        "Content-Type": "application/json",
    }
    if token:
        headers["Authorization"] = headers["Authorization"]
        headers["Token"] = token
    proxies = {"http": proxy, "https": proxy} if proxy else None
    url = base.rstrip("/") + path
    r = requests.post(url, json=body, headers=headers, proxies=proxies, timeout=timeout)

    out = {"http": r.status_code, "url": url, "raw": r.text[:800]}
    try:
        j = r.json()
    except Exception:
        return out
    if all(k in j for k in ("Content", "Nonce", "Tag")):
        try:
            c = base64.b64decode(j["Content"])
            n = base64.b64decode(j["Nonce"])
            t = base64.b64decode(j["Tag"])
            dec = AESGCM(aes_key).decrypt(n, c + t, None)
            out["json"] = json.loads(dec.decode("utf-8"))
        except Exception as e:
            out["decrypt_error"] = repr(e)
    else:
        out["json"] = j
    return out


# ------------------------------------------------------------------ helpers
def classify(events):
    keys = [e.get("EventKey") for e in events if isinstance(e, dict)]
    if EVENT_PRO in keys:
        return "Pro (Google AI Pro 5TB)"
    if EVENT_PLUS in keys:
        return "Plus (Google AI Plus 400GB)"
    return "no coupon / not on the list"


def summarize(obj):
    events = obj.get("Events") or []
    keys = [{"event": e.get("EventKey"), "state": e.get("RedeemState"), "id": e.get("Id")}
            for e in events if isinstance(e, dict)]
    return {
        "Result": obj.get("Result"),
        "SN": obj.get("SN"),
        "Location": obj.get("Location"),
        "Events": keys,
        "coupon_type": classify(events),
    }


def cmd_probe(a):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
    kv = load_kv(a.kv)
    payload = {"SN": a.sn, "Model": a.model, "Project": "MyASUS"}
    res = seal(kv["commonvalidate_secret"], kv["commonvalidate_rsa"], "CommonValidate",
               kv, payload, base=a.base, path=PATH_ACTIVITY, proxy=a.proxy)
    print("HTTP %s  %s" % (res["http"], res["url"]))
    if "json" not in res:
        print("response could not be unpacked: %s" % res.get("raw"))
        return 1
    print(json.dumps(summarize(res["json"]), ensure_ascii=False, indent=2))
    if res["http"] == 429:
        print("→ 429: Member/Token rate limit; switch nodes or wait 10–30 minutes")
    return 0


def cmd_token(a):
    kv = load_kv(a.kv)
    if "member_token_secret" not in kv:
        print("kv_extract.json is missing member_token_secret / member_token_rsa")
        return 2
    payload = {"Ticket": a.ticket}
    res = seal(kv["member_token_secret"], kv["member_token_rsa"], "MemberToken",
               kv, payload, base=a.base, path=PATH_TOKEN, proxy=a.proxy)
    print("HTTP %s" % res["http"])
    print(json.dumps(res.get("json", res.get("raw")), ensure_ascii=False, indent=2))
    return 0


def cmd_redeem(a):
    kv = load_kv(a.kv)
    payload = {
        "SN": a.sn, "TPM": "", "EventKey": a.event, "Model": a.model,
        "Project": "MyASUS", "Cusid": a.cusid, "Email": a.email,
        "Lang": a.lang, "CheckNumber": a.cn,
    }
    res = seal(kv["commonvalidate_secret"], kv["commonvalidate_rsa"], "CommonRedeem",
               kv, payload, base=a.base, path=PATH_REDEEM, token=a.token, proxy=a.proxy)
    print("HTTP %s" % res["http"])
    print(json.dumps(res.get("json", res.get("raw")), ensure_ascii=False, indent=2))
    return 0


def cmd_content(a):
    import urllib.request
    url = CONTENT_JWT.format(event=a.event)
    try:
        with urllib.request.urlopen(url, timeout=20) as r:
            jwt = r.read().decode("utf-8", "ignore").strip()
    except Exception as e:
        print("fetch failed: %r" % (e,))
        return 1
    print("URL:", url, "length", len(jwt))
    parts = jwt.split(".")
    if len(parts) >= 2:
        seg = parts[1] + "=" * (-len(parts[1]) % 4)
        try:
            claims = json.loads(base64.urlsafe_b64decode(seg).decode("utf-8"))
            print(json.dumps(claims, ensure_ascii=False, indent=2)[:4000])
        except Exception as e:
            print("failed to parse claims: %r" % (e,))
    return 0


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="MyASUS redemption protocol client")
    ap.add_argument("cmd", choices=["probe", "token", "redeem", "content"])
    ap.add_argument("--sn", default="")
    ap.add_argument("--model", default="")
    ap.add_argument("--kv", default=KV_FILE)
    ap.add_argument("--base", default=BASES[0])
    ap.add_argument("--proxy", default="")
    ap.add_argument("--ticket", default="")
    ap.add_argument("--token", default="")
    ap.add_argument("--cn", default="", help="CheckNumber, 4 characters")
    ap.add_argument("--event", default=EVENT_PRO)
    ap.add_argument("--cusid", default="")
    ap.add_argument("--email", default="")
    ap.add_argument("--lang", default="zh-TW")
    a = ap.parse_args()

    if a.cmd in ("probe", "redeem") and not a.sn:
        print("--sn is required")
        return 2
    if a.cmd == "probe":
        return cmd_probe(a)
    if a.cmd == "token":
        return cmd_token(a)
    if a.cmd == "redeem":
        return cmd_redeem(a)
    return cmd_content(a)


if __name__ == "__main__":
    sys.exit(main() or 0)
