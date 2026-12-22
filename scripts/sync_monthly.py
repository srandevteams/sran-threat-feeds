#!/usr/bin/env python3
"""
Monthly sync (1st of month 02:00 UTC):
  - Merges IEEE Registration Authority MA-L, MA-M, MA-S CSV exports into a single
    sorted TSV (`ieee-oui.tsv.gz`) compatible with SRAN Security Center OuiLookup.
  - Fetches latest ProjectDiscovery `nuclei-templates` GitHub release tarball
    (`nuclei-community-templates.tar.gz`) for SRAN VM Nuclei scanner.
"""

from __future__ import annotations

import csv
import json
import os
import re
import shutil
import sys
import tarfile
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

NUCLEI_RELEASES_API_URL = "https://api.github.com/repos/projectdiscovery/nuclei-templates/releases/latest"
NUCLEI_TEMPLATES_FILENAME = "nuclei-community-templates.tar.gz"


def verify_nuclei_templates_tarball(path: Path, *, min_templates: int = 100) -> int:
    """
    Verify that `path` is a valid gzip-compressed tar archive containing non-empty
    YAML template files (`.yaml`/`.yml`) with count >= `min_templates`.
    Returns total YAML template file count.
    """
    with path.open("rb") as fh:
        if fh.read(2) != b"\x1f\x8b":
            raise ValueError("not a gzip archive")

    template_count = 0
    with tarfile.open(path, mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile() or member.size <= 0:
                continue
            lower_name = member.name.lower()
            if lower_name.endswith(".yaml") or lower_name.endswith(".yml"):
                template_count += 1

    if template_count < min_templates:
        raise ValueError(f"tarball contains too few YAML templates ({template_count} < {min_templates})")
    return template_count


def _resolve_nuclei_tarball_url(work_dir: Path) -> str:
    override = os.environ.get("NUCLEI_TEMPLATES_URL", "").strip()
    if override:
        return override

    headers = {"Accept": "application/vnd.github+json"}
    token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    meta_path = work_dir / "nuclei-release.json"
    download_to_file(NUCLEI_RELEASES_API_URL, meta_path, timeout=60, retries=3, headers=headers)
    payload = json.loads(meta_path.read_text(encoding="utf-8"))
    tarball_url = payload.get("tarball_url") if isinstance(payload, dict) else None
    if not isinstance(tarball_url, str) or not tarball_url.startswith("https://"):
        raise ValueError("GitHub release metadata missing valid HTTPS tarball_url")
    return tarball_url


def sync_nuclei_templates(
    assets: dict[str, dict[str, Any]],
    *,
    dist_dir: Path | None = None,
    min_templates: int = 100,
) -> bool:
    """Download and verify latest ProjectDiscovery nuclei-templates tarball."""
    target_dist = dist_dir or DIST_DIR
    target_dist.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sran-nuclei-") as td:
        tdir = Path(td)
        tmp = tdir / NUCLEI_TEMPLATES_FILENAME
        try:
            tarball_url = _resolve_nuclei_tarball_url(tdir)
            headers: dict[str, str] = {}
            token = (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
            if token and tarball_url.startswith("https://api.github.com/"):
                headers["Authorization"] = f"Bearer {token}"
            download_to_file(tarball_url, tmp, timeout=240, retries=3, headers=headers or None)
            template_count = verify_nuclei_templates_tarball(tmp, min_templates=min_templates)
            dest = target_dist / NUCLEI_TEMPLATES_FILENAME
            shutil.copyfile(tmp, dest)
            record_asset(
                assets,
                filename=NUCLEI_TEMPLATES_FILENAME,
                path=dest,
                source_url=tarball_url,
                license_tier="clearly-licensed",
                record_count=template_count,
                category="vuln-templates",
            )
            return True
        except Exception as exc:  # noqa: BLE001
            print(f"  [warn] {NUCLEI_TEMPLATES_FILENAME} failed: {exc}")
            return False


def sync_ieee_oui(assets: dict[str, dict[str, Any]], *, dist_dir: Path | None = None) -> bool:
    target_dist = dist_dir or DIST_DIR
    target_dist.mkdir(parents=True, exist_ok=True)
    entries: dict[str, str] = {}

    with tempfile.TemporaryDirectory(prefix="sran-oui-") as td:
        tdir = Path(td)
        for name, url in IEEE_REGISTRIES.items():
            csv_path = tdir / f"{name}.csv"
            try:
                download_to_file(url, csv_path, timeout=120, retries=3)
            except Exception as exc:  # noqa: BLE001
                print(f"  [warn] IEEE {name} download failed: {exc} — skipping OUI table to avoid partial publish")
                return False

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
        print(f"  [warn] Merged OUI count too small ({len(entries)})")
        return False

    lines = [
        f"# IEEE Registration Authority OUI table (MA-L + MA-M + MA-S) generated {utc_now_iso()}",
        f"# Total prefixes: {len(entries)}",
    ]
    for prefix in sorted(entries):
        lines.append(f"{prefix}\t{entries[prefix]}")

    dest = target_dist / "ieee-oui.tsv.gz"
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
    return True


def main() -> int:
    print("=== sync_monthly: IEEE OUI (MA-L / MA-M / MA-S) + Nuclei Community Templates ===")
    ensure_dist()
    assets: dict[str, dict[str, Any]] = {}
    sync_ieee_oui(assets)
    sync_nuclei_templates(assets)
    save_partial_manifest(assets, "sync-monthly")
    print(f"Completed sync_monthly: {len(assets)} assets staged.")
    return 0 if assets else 1


if __name__ == "__main__":
    sys.exit(main())
