#!/usr/bin/env python3
"""Smoke check: every proxy-group in skeleton_clash.json must carry an
explicit "empty-fallback".

Rationale (T569): the Mihomo core defaults a missing empty-fallback to
COMPATIBLE, which is a direct connection. If a group's member list
empties at runtime, a group without the field silently turns its
traffic into a direct leak — for the chain tier groups
(⛓ 出口优选 / ⛓ 入口优选) that collapses the whole chain. Every group
in the skeleton is expected to pin "empty-fallback": "REJECT" so a
chain fails closed instead.

Usage:  python3 check_skeleton_ef.py [path-to-skeleton_clash.json]
Exit:   0 when every group carries empty-fallback, 1 otherwise.
"""
import json
import os
import sys

def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "skeleton_clash.json")
    with open(path, encoding="utf-8") as f:
        sk = json.load(f)
    groups = sk.get("proxy-groups") or []
    missing = [g.get("name", "?") for g in groups
               if not g.get("empty-fallback")]
    if missing:
        print("FAIL: groups missing empty-fallback: " + ", ".join(missing))
        return 1
    print(f"OK: all {len(groups)} groups in {path} carry empty-fallback")
    return 0

if __name__ == "__main__":
    sys.exit(main())
