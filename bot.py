#!/usr/bin/env python3
"""
grade watcher bot
"""

import json
import os
import random
import sys
import time

import requests

import hust_api as api

# Windows consoles default to cp1252 and choke on Vietnamese text.
try:
    sys.stdout.reconfigure(encoding="utf-8")
except (AttributeError, ValueError):
    pass

STUDENT_ID = api.STUDENT_ID
SEMESTER = api.SEMESTER

WEBHOOK_URL = os.environ["WEBHOOK_URL"]
STATE_FILE = os.path.join(api._HERE, f"grade_state_{SEMESTER}.json")

MIN_INTERVAL = 15 * 60
MAX_INTERVAL = 15 * 60

def diff_grades(old: dict, new: dict):
    changes = []
    for cid, cur in new.items():
        prev = old.get(cid)
        fields = [("Process", "process"), ("Exam", "exam"), ("Course", "course")]
        if prev is None:
            # brand-new course row: report only if it already carries a mark
            deltas = [(lbl, None, cur[key]) for lbl, key in fields if cur[key] != -1]
        else:
            deltas = [(lbl, prev[key], cur[key]) for lbl, key in fields
                      if prev[key] != cur[key]]
        if deltas:
            changes.append((cid, cur, deltas))
    return changes

def send_discord(content: str):
    if not WEBHOOK_URL or WEBHOOK_URL.startswith("PASTE_"):
        print("[!] WEBHOOK_URL is not set - skipping Discord push. Message was:\n" + content)
        return False
    try:
        r = requests.post(WEBHOOK_URL, json={"content": content[:1900]}, timeout=30)
        if r.status_code not in (200, 204):
            print(f"[!] Discord returned HTTP {r.status_code}: {r.text[:200]}")
            return False
        return True
    except requests.RequestException as e:
        print(f"[!] Failed to reach Discord: {e}")
        return False


def snapshot_text(grades: dict):
    lines = []
    for cid in sorted(grades):
        g = grades[cid]
        lines.append(f"`{cid}` {g['name']}  —  "
                     f"process **{api.fmt(g['process'])}**, exam **{api.fmt(g['exam'])}**, "
                     f"course **{api.fmt(g['course'])}**")
    return "\n".join(lines) if lines else "_(no courses this semester)_"

def load_state():
    if not os.path.exists(STATE_FILE):
        return None
    with open(STATE_FILE, encoding="utf-8") as f:
        return json.load(f)


def save_state(grades: dict, name: str):
    data = {"student": name, "studentId": STUDENT_ID, "semester": SEMESTER,
            "updated_at": api.now_str(), "grades": grades}
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)

def stop_watcher(reason):
    if api.AUTO_LOGIN:
        alert = (f"⚠️ **HUST grade watcher stopped** ({reason}).\n"
                 f"Auto-login failed for `{STUDENT_ID}` - the saved browser "
                 f"session likely expired. Re-run `node hust_login.js --setup`, "
                 f"then restart the watcher.")
    else:
        alert = (f"⚠️ **HUST grade watcher stopped** ({reason}).\n"
                 f"Session cookie for `{STUDENT_ID}` expired - refresh cookie.txt "
                 f"(or COOKIE) and restart.")
    print(f"[{api.now_str()}] {alert}")
    send_discord(alert)


def first_run():
    print(f"[{api.now_str()}] First run - fetching current state for {SEMESTER} ...")

    cookie_lines, soonest = api.cookie_expiry_lines()
    print("  Cookie expiry:")
    for ln in cookie_lines:
        print("   " + ln.replace("`", "").replace("⚠️ ", "! "))

    grades, name = api.extract_grades(api.fetch(STUDENT_ID, SEMESTER))
    save_state(grades, name)
    graded = sum(1 for g in grades.values() if g["course"] != -1)
    msg = (f"✅ **HUST grade watcher started**\n"
           f"Student: **{name}** (`{STUDENT_ID}`)  •  Semester: `{SEMESTER}`\n"
           f"Tracking **{len(grades)}** courses ({graded} with a course mark). "
           f"Checking every {MIN_INTERVAL // 60}-{MAX_INTERVAL // 60} min.\n"
           f"_This is a test message confirming notifications work._\n\n"
           f"**🔑 Cookie expiry**\n" + "\n".join(cookie_lines) + "\n\n"
           f"{snapshot_text(grades)}")
    send_discord(msg)
    print(f"[{api.now_str()}] Saved {len(grades)} courses to {STATE_FILE}")


def check_once():
    state = load_state()
    old = state["grades"] if state else {}
    name = state["student"] if state else STUDENT_ID
    grades, name = api.extract_grades(api.fetch(STUDENT_ID, SEMESTER))
    changes = diff_grades(old, grades)
    if changes:
        parts = [f"🔔 **Grade update** for **{name}** (`{SEMESTER}`)\n"]
        for cid, cur, deltas in changes:
            dtxt = ", ".join(
                f"{lbl}: {api.fmt(o) if o is not None else '—'} → **{api.fmt(n)}**"
                for lbl, o, n in deltas)
            parts.append(f"`{cid}` {cur['name']}\n  {dtxt}")
        send_discord("\n".join(parts))
        save_state(grades, name)
        print(f"[{api.now_str()}] {len(changes)} change(s) detected and pushed.")
    else:
        print(f"[{api.now_str()}] No changes.")


def main():
    api.ensure_fresh_cookie()          # make sure we start with a live token
    try:
        if not load_state():
            api.run_with_auth(first_run)
        else:
            print(f"[{api.now_str()}] State file exists - resuming watch (no test message).")
    except api.AuthExpired as e:
        stop_watcher(e)
        sys.exit(1)
    while True:
        wait = random.randint(MIN_INTERVAL, MAX_INTERVAL)
        print(f"[{api.now_str()}] Next check in {wait // 60} min {wait % 60} s.")
        time.sleep(wait)
        api.ensure_fresh_cookie()      # proactive: refresh before the token lapses
        try:
            api.run_with_auth(check_once)
        except api.AuthExpired as e:
            stop_watcher(e)
            sys.exit(1)
        except requests.RequestException as e:
            # transient network problem: log and retry next cycle
            print(f"[{api.now_str()}] Network error (will retry): {e}")


if __name__ == "__main__":
    main()
