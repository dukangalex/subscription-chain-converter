#!/usr/bin/env python3
"""Read-only export of short links for migration to another instance.

Reads links.json (never writes it) and writes an export file whose
shape matches the Prisma edition's importer
(scripts/import-links.mjs):

    {"<code>": {"kind", "target", "url", "entry", "exit", "name",
                "traffic", "used", "expire", "xpacket", "created",
                "hits", "identity"}}

Missing fields are filled with null (hits with 0). identity is the
sha256 hex of JSON.stringify([kind, entry, exit, url]) with nulls
for absent fields — the same identity the importing engine
recomputes for dedupe. Records are normalized to the engine shape:
conv carries url only, chain carries entry/exit only.

Usage:
    python3 export_links.py [links.json] <export.json>
    python3 export_links.py --links links.json --out export.json

With one positional argument it is the output file and links.json
defaults to the one next to this script. The export contains
subscription URLs (tokens), so the output file is written mode
0600 and stdout carries counts only, never payloads. This is a
local script on purpose: no HTTP endpoint exposes the mapping.
"""
import argparse
import hashlib
import json
import os
import sys


def _clean(value):
    if value is None:
        return None
    if isinstance(value, str):
        value = value.strip()
        return value or None
    return value


def _identity(kind, entry, exit_, url):
    raw = json.dumps([kind, entry, exit_, url],
                     ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def export_record(rec):
    """Normalize one stored record to the export shape, or return
    None when it is not a usable link record."""
    if not isinstance(rec, dict):
        return None
    url = _clean(rec.get("url"))
    entry = _clean(rec.get("entry"))
    exit_ = _clean(rec.get("exit"))
    kind = _clean(rec.get("kind"))
    if kind not in ("chain", "conv"):
        kind = "chain" if (entry or exit_) else "conv"
    if kind == "chain":
        url = None
    else:
        entry = exit_ = None
    xpacket = rec.get("xpacket", rec.get("xhttp_packet"))
    hits = rec.get("hits")
    return {
        "kind": kind,
        "target": _clean(rec.get("target")),
        "url": url,
        "entry": entry,
        "exit": exit_,
        "name": _clean(rec.get("name")),
        "traffic": _clean(rec.get("traffic")),
        "used": _clean(rec.get("used")),
        "expire": _clean(rec.get("expire")),
        "xpacket": 1 if xpacket in (1, "1", True) else None,
        "created": _clean(rec.get("created")),
        "hits": hits if isinstance(hits, int) and hits >= 0 else 0,
        "identity": _identity(kind, entry, exit_, url),
    }


def export_links(links):
    """Export a parsed links mapping; returns (export, skipped)."""
    out = {}
    skipped = 0
    for code, rec in links.items():
        exported = export_record(rec)
        if exported is None:
            skipped += 1
            continue
        out[str(code)] = exported
    return out, skipped


def main(argv=None):
    here = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(
        description="Export links.json read-only for migration.")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="[links.json] <export.json>")
    parser.add_argument("--links", help="input links.json path")
    parser.add_argument("--out", help="output export file path")
    args = parser.parse_args(argv)
    paths = list(args.paths)
    links_path = args.links
    out_path = args.out
    if paths and out_path is None:
        out_path = paths.pop()
    if paths and links_path is None:
        links_path = paths.pop()
    if paths or not out_path:
        parser.error("usage: export_links.py [links.json] <export.json>")
    if links_path is None:
        links_path = os.path.join(here, "links.json")
    if os.path.abspath(links_path) == os.path.abspath(out_path):
        print("export_links: output must differ from links.json",
              file=sys.stderr)
        return 2
    try:
        with open(links_path, encoding="utf-8") as f:
            links = json.load(f)
    except Exception as e:
        print(f"export_links: cannot read links file: {e}",
              file=sys.stderr)
        return 1
    if not isinstance(links, dict):
        print("export_links: links file is not a JSON object",
              file=sys.stderr)
        return 1
    exported, skipped = export_links(links)
    # The payload carries subscription tokens: owner-only file,
    # written atomically via a same-directory temp file.
    tmp = out_path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(exported, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, out_path)
    except Exception as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        print(f"export_links: cannot write export: {e}",
              file=sys.stderr)
        return 1
    counts = {
        "total": len(exported),
        "chain": sum(1 for r in exported.values()
                     if r["kind"] == "chain"),
        "conv": sum(1 for r in exported.values()
                    if r["kind"] == "conv"),
        "skipped": skipped,
    }
    print(json.dumps(counts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
