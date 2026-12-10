#!/usr/bin/env python3
"""
Merge dist/manifest.partial.json into the existing `latest` rolling GitHub Release
manifest.json and upload updated assets atomically via `gh release`.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from common import DIST_DIR, PARTIAL_MANIFEST, utc_now_iso

RELEASE_TAG = os.environ.get("RELEASE_TAG", "latest")
RELEASE_TITLE = "SRAN Threat & Security Feeds (Rolling Latest)"


def run_gh(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["gh", *args],
        text=True,
        capture_output=True,
        check=check,
    )


def ensure_release_exists() -> None:
    res = run_gh(["release", "view", RELEASE_TAG], check=False)
    if res.returncode == 0:
        return
    notes = (
        "Automated rolling release of pre-processed, SHA-256 verified threat intelligence, "
        "2-tier phishing lists, vulnerability catalogs (NVD/KEV/EPSS), IEEE OUI, and GeoLite2 feeds.\n\n"
        "Verify downloads using `manifest.json`. See `NOTICE.md` and `ATTRIBUTION.md` for upstream licenses."
    )
    run_gh(["release", "create", RELEASE_TAG, "--title", RELEASE_TITLE, "--notes", notes, "--latest"])
    print(f"Created rolling release tag '{RELEASE_TAG}'.")


def load_existing_manifest() -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="sran-manifest-") as td:
        res = run_gh(
            ["release", "download", RELEASE_TAG, "--pattern", "manifest.json", "--dir", td],
            check=False,
        )
        mpath = Path(td) / "manifest.json"
        if res.returncode == 0 and mpath.is_file():
            try:
                data = json.loads(mpath.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("assets"), dict):
                    return data
            except Exception:  # noqa: BLE001
                pass
    return {"schema_version": 1, "assets": {}}


def main() -> int:
    if not PARTIAL_MANIFEST.is_file():
        print("No manifest.partial.json found; nothing to publish.")
        return 0

    partial = json.loads(PARTIAL_MANIFEST.read_text(encoding="utf-8"))
    new_assets: dict[str, dict[str, Any]] = partial.get("assets", {})
    if not new_assets:
        print("Partial manifest has 0 assets; skipping release upload.")
        return 0

    ensure_release_exists()
    existing = load_existing_manifest()
    merged_assets: dict[str, dict[str, Any]] = dict(existing.get("assets", {}))
    merged_assets.update(new_assets)

    merged_manifest = {
        "schema_version": 1,
        "repository": os.environ.get("GITHUB_REPOSITORY", "srandevteams/sran-threat-feeds"),
        "release_tag": RELEASE_TAG,
        "updated_at": utc_now_iso(),
        "last_workflow": partial.get("workflow", "manual"),
        "asset_count": len(merged_assets),
        "assets": dict(sorted(merged_assets.items())),
    }

    manifest_path = DIST_DIR / "manifest.json"
    manifest_path.write_text(json.dumps(merged_manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    upload_files = [str(DIST_DIR / name) for name in sorted(new_assets.keys()) if (DIST_DIR / name).is_file()]
    upload_files.append(str(manifest_path))

    print(f"Uploading {len(upload_files)} file(s) to release '{RELEASE_TAG}'...")
    run_gh(["release", "upload", RELEASE_TAG, "--clobber", *upload_files])
    print("Release upload completed successfully.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
