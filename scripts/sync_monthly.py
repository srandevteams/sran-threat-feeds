#!/usr/bin/env python3
"""
Monthly sync (1st of month 02:00 UTC):
  - Merges IEEE Registration Authority MA-L, MA-M, MA-S CSV exports into a single
    sorted TSV (`ieee-oui.tsv.gz`) compatible with SRAN Security Center OuiLookup.
"""

from __future__ import annotations

import csv
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

from common import (
    DIST_DIR,
    download_to_file,
    ensure_dist,
    record_asset,
    save_partial_manifest,
    utc_now_iso,
    write_gzip_bytes,
)

IEEE_REGISTRIES = {
    "MA-L": "https://standards-oui.ieee.org/oui/oui.csv",
    "MA-M": "https://standards-oui.ieee.org/oui28/mam.csv",
    "MA-S": "https://standards-oui.ieee.org/oui36/oui36.csv",
}
HEX_RE = re.compile(r"^[0-9A-F]{6,10}$")


def main() -> int:
    print("=== sync_monthly: IEEE OUI (MA-L / MA-M / MA-S) ===")
    ensure_dist()
    assets: dict[str, dict[str, Any]] = {}
    entries: dict[str, str] = {}

    with tempfile.TemporaryDirectory(prefix="sran-oui-") as td:
        tdir = Path(td)
        for name, url in IEEE_REGISTRIES.items():
            csv_path = tdir / f"{name}.csv"
            try:
                download_to_file(url, csv_path, timeout=120, retries=3)
            except Exception as exc:  # noqa: BLE001
                print(f"  [fail] IEEE {name} download failed: {exc} — aborting to avoid partial OUI table")
                return 1

            added = 0
            with csv_path.open("rt", encoding="utf-8", errors="replace", newline="") as fh:
                reader = csv.reader(fh)
                next(reader, None)  # header
                for row in reader:
                    if len(row) < 3:
                        continue
                    prefix = row[1].strip().upper()
                    org = " ".join(row[2].replace("\t", " ").split())
                    if not org or not HEX_RE.match(prefix):
                        continue
                    entries[prefix] = org
                    added += 1
            print(f"  [ok] IEEE {name}: {added} assignments")

    if len(entries) < 40000:
        print(f"  [fail] Merged OUI count too small ({len(entries)})")
        return 1

    lines = [
        f"# IEEE Registration Authority OUI table (MA-L + MA-M + MA-S) generated {utc_now_iso()}",
        f"# Total prefixes: {len(entries)}",
    ]
    for prefix in sorted(entries):
        lines.append(f"{prefix}\t{entries[prefix]}")

    dest = DIST_DIR / "ieee-oui.tsv.gz"
    write_gzip_bytes(dest, ("\n".join(lines) + "\n").encode("utf-8"))
    record_asset(
        assets,
        filename="ieee-oui.tsv.gz",
        path=dest,
        source_url="https://standards-oui.ieee.org/",
        license_tier="clearly-licensed",
        record_count=len(entries),
        category="inventory",
    )

    save_partial_manifest(assets, "sync-monthly")
    print(f"Completed sync_monthly: {len(entries)} OUI prefixes staged.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
