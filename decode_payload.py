#!/usr/bin/env python3
"""
One-shot payload decoder for the HUST (qldt.hust.edu.vn) grade API.

With no arguments it fetches the current grade snapshot for STUDENT_ID /
SEMESTER (read from .env) and prints a summary. It can also encrypt/decrypt
arbitrary payload strings offline, without hitting the network, which is
useful for inspecting the API's AES payload format directly.

Usage:
    python decode_payload.py                  # fetch + print current grades
    python decode_payload.py --json            # ... print raw decrypted JSON
    python decode_payload.py --decrypt B64     # decrypt a payload string
    python decode_payload.py --encrypt '{...}' # encrypt a JSON string
"""

import argparse
import json
import sys

import hust_api as api


def main():
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--decrypt", metavar="PAYLOAD",
                        help="decrypt a base64 AES payload and print the JSON")
    parser.add_argument("--encrypt", metavar="JSON",
                        help="encrypt a JSON string and print the base64 payload")
    parser.add_argument("--json", action="store_true",
                        help="print raw decrypted JSON instead of a grade summary")
    args = parser.parse_args()

    if args.decrypt:
        print(api.decrypt(args.decrypt))
        return

    if args.encrypt:
        print(api.encrypt(args.encrypt))
        return

    api.ensure_fresh_cookie()
    try:
        records = api.run_with_auth(lambda: api.fetch(api.STUDENT_ID, api.SEMESTER))
    except api.AuthExpired as e:
        print(f"[!] Auth expired and could not refresh: {e}", file=sys.stderr)
        sys.exit(1)

    if args.json:
        print(json.dumps(records, ensure_ascii=False, indent=2))
        return

    grades, name = api.extract_grades(records)
    print(f"Student: {name} ({api.STUDENT_ID})  Semester: {api.SEMESTER}")
    for cid in sorted(grades):
        g = grades[cid]
        print(f"  {cid} {g['name']} — process {api.fmt(g['process'])}, "
              f"exam {api.fmt(g['exam'])}, course {api.fmt(g['course'])}")


if __name__ == "__main__":
    main()
