#!/usr/bin/env python3
"""
Vulnerability intelligence sync (every 6 hours):
  - cisa-kev.json.gz       (CISA Known Exploited Vulnerabilities)
  - first-epss.csv.gz      (FIRST.org EPSS Scores)
  - nvd-cves-recent.json.gz (NIST NVD CVE API 2.0 — last 30 days modified CVEs)
"""

from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import shutil
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any

from common import (
    DIST_DIR,
    count_nonempty_lines,
    download_to_file,
    ensure_dist,
    gzip_file,
    record_asset,
    save_partial_manifest,
    utc_now_iso,
    write_gzip_bytes,
)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def sync_kev(assets: dict[str, dict[str, Any]]) -> None:
    with tempfile.TemporaryDirectory(prefix="sran-kev-") as td:
        raw = Path(td) / "kev.json"
        try:
            download_to_file(KEV_URL, raw, timeout=60)
            data = json.loads(raw.read_text(encoding="utf-8"))
            vulns = data.get("vulnerabilities", [])
            if not isinstance(vulns, list) or len(vulns) < 100:
                print(f"  [skip] cisa-kev.json.gz: unexpected payload ({len(vulns) if isinstance(vulns, list) else 0})")
                return
            dest = DIST_DIR / "cisa-kev.json.gz"
            gzip_file(raw, dest)
            record_asset(
                assets,
                filename="cisa-kev.json.gz",
                path=dest,
                source_url=KEV_URL,
                license_tier="clearly-licensed",
                record_count=len(vulns),
                category="vulnerability",
            )
        except Exception as exc:  # noqa: BLE001
            print(f"  [warn] cisa-kev.json.gz failed: {exc}")


def sync_epss(assets: dict[str, dict[str, Any]]) -> None:
    with tempfile.TemporaryDirectory(prefix="sran-epss-") as td:
        raw = Path(td) / "epss.csv.gz"
        try:
            download_to_file(EPSS_URL, raw, timeout=90)
            dest = DIST_DIR / "first-epss.csv.gz"
            with raw.open("rb") as fh:
                magic = fh.read(2)
            if magic == b"\x1f\x8b":
                shutil.copyfile(raw, dest)
            else:
                gzip_file(raw, dest)
            cnt = count_nonempty_lines(dest, skip_comments=True)
            if cnt < 10000:
                dest.unlink(missing_ok=True)
                print(f"  [skip] first-epss.csv.gz: only {cnt} rows")
                return
            record_asset(
                assets,
                filename="first-epss.csv.gz",
                path=dest,
                source_url=EPSS_URL,
                license_tier="clearly-licensed",
                record_count=cnt,
                category="vulnerability",
            )
        except Exception as exc:  # noqa: BLE001
            print(f"  [warn] first-epss.csv.gz failed: {exc}")


def sync_nvd_recent(assets: dict[str, dict[str, Any]]) -> None:
    days = int(os.environ.get("NVD_LOOKBACK_DAYS", "30"))
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    now = dt.datetime.now(dt.timezone.utc).replace(second=0, microsecond=0)
    since = now - dt.timedelta(days=days)

    headers = {"apiKey": api_key} if api_key else {}
    pause = 0.8 if api_key else 6.5
    results_per_page = 2000
    start_index = 0
    all_vulns: list[dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="sran-nvd-") as td:
        page_path = Path(td) / "page.json"
        try:
            while True:
                qs = urllib.parse.urlencode(
                    {
                        "lastModStartDate": since.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                        "lastModEndDate": now.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                        "resultsPerPage": results_per_page,
                        "startIndex": start_index,
                    }
                )
                download_to_file(f"{NVD_URL}?{qs}", page_path, timeout=90, retries=3, headers=headers)
                payload = json.loads(page_path.read_text(encoding="utf-8"))
                batch = payload.get("vulnerabilities", [])
                if not isinstance(batch, list):
                    break
                all_vulns.extend(batch)
                total = int(payload.get("totalResults", 0))
                start_index += len(batch)
                if not batch or start_index >= total or start_index >= 40000:
                    break
                time.sleep(pause)
        except Exception as exc:  # noqa: BLE001
            print(f"  [warn] nvd-cves-recent.json.gz failed at startIndex={start_index}: {exc}")
            if len(all_vulns) < 50:
                return

    if len(all_vulns) < 50:
        print(f"  [skip] nvd-cves-recent.json.gz: only {len(all_vulns)} CVEs")
        return

    out = {
        "schema_version": 1,
        "generated_at": utc_now_iso(),
        "window_days": days,
        "from": since.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "until": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "totalResults": len(all_vulns),
        "vulnerabilities": all_vulns,
    }
    dest = DIST_DIR / "nvd-cves-recent.json.gz"
    write_gzip_bytes(dest, json.dumps(out, separators=(",", ":")).encode("utf-8"))
    record_asset(
        assets,
        filename="nvd-cves-recent.json.gz",
        path=dest,
        source_url=NVD_URL,
        license_tier="clearly-licensed",
        record_count=len(all_vulns),
        category="vulnerability",
    )


def main() -> int:
    print("=== sync_vuln: CISA KEV + FIRST EPSS + NIST NVD Recent CVEs ===")
    ensure_dist()
    assets: dict[str, dict[str, Any]] = {}
    sync_kev(assets)
    sync_epss(assets)
    sync_nvd_recent(assets)
    save_partial_manifest(assets, "sync-vuln")
    print(f"Completed sync_vuln: {len(assets)} assets staged.")
    return 0 if assets else 1


if __name__ == "__main__":
    sys.exit(main())
