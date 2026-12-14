#!/usr/bin/env python3
"""Copy the shared UI kit into the peer and server dashboards.

The peer (`peer/ui/v2/index.html`) and server (`server/ui/v1/index.html`)
dashboards are single embedded HTML files, so they cannot import files from
this repo at build time. Instead each file carries generated blocks between
marker comments, and this script rewrites those blocks from the sources here:

  tailwind.config.js       -> /* >>> mtrxai-shared-tailwind ... <<< */
  tokens.css + components.css -> /* >>> mtrxai-shared-css ... <<< */
  logo.svg                 -> <repo>/<crate>/ui/assets/logo.svg

Usage (from the org root that holds the sibling repos):
  python3 mtrxAI-common/ui/sync_ui.py          # write
  python3 mtrxAI-common/ui/sync_ui.py --check  # exit 1 if anything is out of date
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

TARGETS = [
    ("mtrxAI-peer", "peer/ui/v2/index.html", "peer/ui/assets/logo.svg"),
    ("mtrxAI-server", "server/ui/v1/index.html", "server/ui/assets/logo.svg"),
]

BLOCKS = {
    "mtrxai-shared-tailwind": ["tailwind.config.js"],
    "mtrxai-shared-css": ["tokens.css", "components.css"],
}

NOTICE = "generated from mtrxAI-common/ui by sync_ui.py; edit there, not here"


def block_body(sources: list[str]) -> str:
    return "\n".join((HERE / s).read_text().rstrip("\n") for s in sources)


def indent(text: str, prefix: str) -> str:
    return "\n".join((prefix + line) if line else line for line in text.split("\n"))


def render(html: str, name: str, body: str, path: Path) -> str:
    pattern = re.compile(
        r"(?P<indent>[ \t]*)/\* >>> " + re.escape(name) + r"\b.*?\*/\n.*?[ \t]*/\* <<< "
        + re.escape(name) + r" \*/",
        re.S,
    )
    m = pattern.search(html)
    if not m:
        raise SystemExit(f"{path}: missing '/* >>> {name} */ ... /* <<< {name} */' markers")
    pad = m.group("indent")
    new = f"{pad}/* >>> {name} ({NOTICE}) */\n{indent(body, pad)}\n{pad}/* <<< {name} */"
    return html[: m.start()] + new + html[m.end():]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=Path, default=HERE.parent.parent, help="org root holding the sibling repos")
    ap.add_argument("--check", action="store_true", help="only report drift; do not write")
    args = ap.parse_args()

    logo = (HERE / "logo.svg").read_bytes()
    stale: list[str] = []
    for repo, html_rel, logo_rel in TARGETS:
        base = args.root / repo
        if not base.is_dir():
            print(f"skip {repo}: not found under {args.root}")
            continue
        html_path = base / html_rel
        raw = html_path.read_bytes().decode("utf-8")
        crlf = "\r\n" in raw  # keep the file's own line endings
        html = raw.replace("\r\n", "\n")
        updated = html
        for name, sources in BLOCKS.items():
            updated = render(updated, name, block_body(sources), html_path)
        if updated != html:
            stale.append(str(html_path))
            if not args.check:
                out = updated.replace("\n", "\r\n") if crlf else updated
                html_path.write_bytes(out.encode("utf-8"))
        logo_path = base / logo_rel
        if not logo_path.exists() or logo_path.read_bytes() != logo:
            stale.append(str(logo_path))
            if not args.check:
                logo_path.parent.mkdir(parents=True, exist_ok=True)
                logo_path.write_bytes(logo)

    verb = "out of date" if args.check else "updated"
    for p in stale:
        print(f"{verb}: {p}")
    if not stale:
        print("shared UI kit is in sync")
    return 1 if (args.check and stale) else 0


if __name__ == "__main__":
    sys.exit(main())
