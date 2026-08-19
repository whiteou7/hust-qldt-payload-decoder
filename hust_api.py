#!/usr/bin/env python3
"""
Shared client for the HUST (qldt.hust.edu.vn) grade API: payload crypto,
session cookie management, and grade extraction. Used by both
decode_payload.py (one-shot payload decoder) and bot.py (the grade watcher).

The e.hust.edu.vn API encrypts both the request params and the response body
with a single fixed AES-256-CBC key/iv that is hardcoded in the site's JS
bundle:

    key = SHA256("304c7f6dff373663d32879ac1c1f1318")   # 32 bytes
    iv  = MD5   ("069635c0806598e069583aee5440e448")   # 16 bytes

Request : GET .../student-timetable?payload=<base64( AES(JSON(params)) )>
Response: {"payload": "<base64( AES(JSON(data)) )>"}

"""

import base64
import hashlib
import json
import os
import subprocess
import urllib.parse
from datetime import datetime, timezone

import requests

def _load_dotenv(path):
    """Minimal .env parser: KEY=VALUE per line, '#' comments, no overrides
    of variables already set in the environment. Avoids a third-party dep."""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            os.environ.setdefault(key, value)


_HERE = os.path.dirname(os.path.abspath(__file__))
_load_dotenv(os.path.join(_HERE, ".env"))

STUDENT_ID = os.environ["STUDENT_ID"]
SEMESTER = os.environ["SEMESTER"]   # e.g. 20252 = spring, 20253 = summer AY2025

# --- Authentication ----------------------------------------------------------
# The grade API only needs `x-student-portal-token`, which lives ~1 hour. Two
# ways to supply it:
#
#   1. AUTO_LOGIN (recommended): hust_login.js reuses a saved browser profile
#      to fetch a fresh cookie.txt via SSO. Because login is Office 365 (with
#      MFA), you sign in ONCE interactively:
#          node hust_login.js --setup
#      After that, callers refresh the cookie on their own (headless, no
#      password) whenever it nears expiry or gets rejected. When the saved
#      session finally expires, re-run the --setup command once.
#      Requires Node + `npm install playwright` + a Chromium install in this
#      folder (PLAYWRIGHT_BROWSERS_PATH=0 npx playwright install chromium).
#
#   2. Manual: set AUTO_LOGIN = False and paste a full Cookie header into
#      COOKIE below (DevTools > Network > request > Headers > cookie).
AUTO_LOGIN = True

# Refresh the cookie when the portal token has less than this many seconds left.
REFRESH_BEFORE = 8 * 60

LOGIN_SCRIPT = os.path.join(_HERE, "hust_login.js")
COOKIE_FILE = os.path.join(_HERE, "cookie.txt")

COOKIE = ""

BASE = "https://e.hust.edu.vn/student-crs-services/api/v2/timetables/student-timetable"

# claude wrote this shit
_SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i

_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36,
         0x6C, 0xD8, 0xAB, 0x4D]


def _xtime(a):
    a <<= 1
    if a & 0x100:
        a ^= 0x11B
    return a & 0xFF


def _mul(a, b):
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        b >>= 1
        a = _xtime(a)
    return res & 0xFF


def _key_expansion(key):
    nk = len(key) // 4          # 8 for AES-256
    nr = nk + 6                 # 14 rounds
    w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = temp[1:] + temp[:1]                    # RotWord
            temp = [_SBOX[b] for b in temp]               # SubWord
            temp[0] ^= _RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    return w, nr


def _add_round_key(state, w, rnd):
    for c in range(4):
        for r in range(4):
            state[r][c] ^= w[rnd * 4 + c][r]


def _inv_sub_bytes(state):
    for r in range(4):
        for c in range(4):
            state[r][c] = _INV_SBOX[state[r][c]]


def _inv_shift_rows(state):
    for r in range(1, 4):
        state[r] = state[r][-r:] + state[r][:-r]


def _inv_mix_columns(state):
    for c in range(4):
        a = [state[r][c] for r in range(4)]
        state[0][c] = _mul(a[0], 14) ^ _mul(a[1], 11) ^ _mul(a[2], 13) ^ _mul(a[3], 9)
        state[1][c] = _mul(a[0], 9) ^ _mul(a[1], 14) ^ _mul(a[2], 11) ^ _mul(a[3], 13)
        state[2][c] = _mul(a[0], 13) ^ _mul(a[1], 9) ^ _mul(a[2], 14) ^ _mul(a[3], 11)
        state[3][c] = _mul(a[0], 11) ^ _mul(a[1], 13) ^ _mul(a[2], 9) ^ _mul(a[3], 14)


def _sub_bytes(state):
    for r in range(4):
        for c in range(4):
            state[r][c] = _SBOX[state[r][c]]


def _shift_rows(state):
    for r in range(1, 4):
        state[r] = state[r][r:] + state[r][:r]


def _mix_columns(state):
    for c in range(4):
        a = [state[r][c] for r in range(4)]
        state[0][c] = _mul(a[0], 2) ^ _mul(a[1], 3) ^ a[2] ^ a[3]
        state[1][c] = a[0] ^ _mul(a[1], 2) ^ _mul(a[2], 3) ^ a[3]
        state[2][c] = a[0] ^ a[1] ^ _mul(a[2], 2) ^ _mul(a[3], 3)
        state[3][c] = _mul(a[0], 3) ^ a[1] ^ a[2] ^ _mul(a[3], 2)


def _bytes_to_state(block):
    return [[block[r + 4 * c] for c in range(4)] for r in range(4)]


def _state_to_bytes(state):
    return bytes(state[r][c] for c in range(4) for r in range(4))


def _encrypt_block(block, w, nr):
    state = _bytes_to_state(block)
    _add_round_key(state, w, 0)
    for rnd in range(1, nr):
        _sub_bytes(state)
        _shift_rows(state)
        _mix_columns(state)
        _add_round_key(state, w, rnd)
    _sub_bytes(state)
    _shift_rows(state)
    _add_round_key(state, w, nr)
    return _state_to_bytes(state)


def _decrypt_block(block, w, nr):
    state = _bytes_to_state(block)
    _add_round_key(state, w, nr)
    for rnd in range(nr - 1, 0, -1):
        _inv_shift_rows(state)
        _inv_sub_bytes(state)
        _add_round_key(state, w, rnd)
        _inv_mix_columns(state)
    _inv_shift_rows(state)
    _inv_sub_bytes(state)
    _add_round_key(state, w, 0)
    return _state_to_bytes(state)


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


KEY = hashlib.sha256(b"304c7f6dff373663d32879ac1c1f1318").digest()
IV = hashlib.md5(b"069635c0806598e069583aee5440e448").digest()
_W, _NR = _key_expansion(KEY)


def encrypt(plaintext: str) -> str:
    data = plaintext.encode("utf-8")
    pad = 16 - (len(data) % 16)
    data += bytes([pad]) * pad
    prev = IV
    out = bytearray()
    for i in range(0, len(data), 16):
        block = _xor(data[i:i + 16], prev)
        enc = _encrypt_block(block, _W, _NR)
        out += enc
        prev = enc
    return base64.b64encode(bytes(out)).decode()


def decrypt(b64: str) -> str:
    data = base64.b64decode(b64)
    prev = IV
    out = bytearray()
    for i in range(0, len(data), 16):
        block = data[i:i + 16]
        dec = _xor(_decrypt_block(block, _W, _NR), prev)
        out += dec
        prev = block
    pad = out[-1]
    return out[:-pad].decode("utf-8")

class AuthExpired(Exception):
    """Raised when the session cookies are rejected (token expired)."""


_active_cookie = None


def _read_cookie_file():
    if os.path.exists(COOKIE_FILE):
        s = open(COOKIE_FILE, encoding="utf-8").read().strip()
        return s or None
    return None


def current_cookie() -> str:
    """The cookie header in use: cookie.txt if present, else the COOKIE const."""
    global _active_cookie
    if _active_cookie is None:
        _active_cookie = _read_cookie_file() or COOKIE
    return _active_cookie.strip()


def refresh_cookie() -> bool:
    """
    Run hust_login.js to log in via SSO and rewrite cookie.txt, then adopt it.
    Credentials come from the saved Playwright browser profile (see setup).
    """
    global _active_cookie
    if not AUTO_LOGIN:
        return False
    print(f"[{now_str()}] Refreshing session via SSO login ...")
    try:
        r = subprocess.run(["node", LOGIN_SCRIPT], cwd=_HERE,
                           capture_output=True, text=True, timeout=180,
                           encoding="utf-8", errors="replace")
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        print(f"[{now_str()}] Auto-login could not run: {e}")
        return False
    if r.stderr:
        print("   " + r.stderr.strip().replace("\n", "\n   "))
    if r.returncode == 0:
        fresh = _read_cookie_file()
        if fresh:
            _active_cookie = fresh
            return True
    return False


def portal_seconds_left():
    """Seconds until the active x-student-portal-token expires, or None."""
    for pair in current_cookie().split(";"):
        pair = pair.strip()
        if pair.startswith("x-student-portal-token="):
            exp = _jwt_exp(pair.partition("=")[2])
            if exp is not None:
                return exp - datetime.now(timezone.utc).timestamp()
    return None


def ensure_fresh_cookie(force=False):
    """Refresh the cookie when it's missing / expired / near expiry."""
    if not AUTO_LOGIN:
        return
    left = portal_seconds_left()
    if force or left is None or left < REFRESH_BEFORE:
        if refresh_cookie():
            l2 = portal_seconds_left()
            print(f"[{now_str()}] Cookie refreshed"
                  + (f"; portal token valid ~{_fmt_delta(l2)}." if l2 else "."))
        else:
            print(f"[{now_str()}] Cookie refresh failed - the saved browser "
                  f"session likely expired. Re-run:  node hust_login.js --setup")


def run_with_auth(fn):
    """Call fn(); on a rejected token, refresh once via SSO and retry."""
    try:
        return fn()
    except AuthExpired:
        if AUTO_LOGIN and refresh_cookie():
            return fn()
        raise

def fetch(student_id: str, semester: str) -> list:
    payload = encrypt(json.dumps({"studentId": student_id, "semester": semester},
                                 separators=(",", ":")))
    url = f"{BASE}?payload={urllib.parse.quote(payload, safe='')}"
    headers = {
        "accept": "application/json",
        "origin": "https://qldt.hust.edu.vn",
        "referer": "https://qldt.hust.edu.vn/",
        "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                      "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
        "cookie": current_cookie(),
    }
    r = requests.get(url, headers=headers, timeout=30)
    if r.status_code in (401, 403):
        raise AuthExpired(f"HTTP {r.status_code}")
    r.raise_for_status()
    body = r.json()
    if isinstance(body, dict) and "payload" in body:
        return json.loads(decrypt(body["payload"]))
    return body

def fmt(mark):
    """-1 / missing means 'not graded yet'."""
    if mark is None or mark == -1:
        return "—"
    return f"{mark:g}"


def course_mark(process, exam, weight):
    if process == -1 or exam == -1 or weight == -1:
        return -1
    return round(exam * weight + process * (1 - weight), 2)


def extract_grades(records: list):
    best = {}
    name = None
    for o in records:
        cm = o.get("_courseMember") or {}
        cid = o.get("courseId", "?")
        name = name or cm.get("studentName")
        process = cm.get("processMark", -1)
        exam = cm.get("examMark", -1)
        weight = cm.get("examWeight", -1)
        entry = {
            "name": o.get("courseName", ""),
            "process": process,
            "exam": exam,
            "weight": weight,
            # course mark is CALCULATED, not taken from cm["finalMark"]
            "course": course_mark(process, exam, weight),
            "letter": cm.get("finalMarkLetter", ""),
        }
        entry["complete"] = (process != -1) + (exam != -1) + (entry["course"] != -1)
        if cid not in best or entry["complete"] > best[cid]["complete"]:
            best[cid] = entry
    return best, (name or STUDENT_ID)

def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _jwt_exp(value: str):
    """Return the `exp` (unix seconds) of a JWT cookie value, or None."""
    parts = value.split(".")
    if len(parts) != 3:
        return None
    try:
        pl = parts[1] + "=" * (-len(parts[1]) % 4)
        return int(json.loads(base64.urlsafe_b64decode(pl)).get("exp"))
    except (ValueError, TypeError, json.JSONDecodeError):
        return None


def _fmt_delta(seconds: float) -> str:
    seconds = int(abs(seconds))
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m, _ = divmod(rem, 60)
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    return f"{m}m"


def cookie_expiry_lines():
    now = datetime.now(timezone.utc)
    lines, soonest = [], None
    for pair in current_cookie().split(";"):
        pair = pair.strip()
        if "=" not in pair:
            continue
        name, _, value = pair.partition("=")
        name = name.strip()
        exp = _jwt_exp(value.strip())
        if exp is None:
            lines.append(f"• `{name}`: no expiry (not a JWT)")
            continue
        exp_dt = datetime.fromtimestamp(exp, timezone.utc)
        delta = (exp_dt - now).total_seconds()
        when = exp_dt.strftime("%Y-%m-%d %H:%M UTC")
        if delta <= 0:
            lines.append(f"• `{name}`: ⚠️ EXPIRED {_fmt_delta(delta)} ago ({when})")
        else:
            warn = "⚠️ " if delta < 3600 else ""
            lines.append(f"• `{name}`: {warn}expires in {_fmt_delta(delta)} ({when})")
        soonest = exp if soonest is None else min(soonest, exp)
    return lines, soonest
