#!/usr/bin/env python3
"""
Daily sync (02:30 UTC):
  - clearly-licensed: CPS abuse-ch, binarydefense, cobaltstrike, Tor exits/relays,
                      Suricata Emerging Threats Open (`suricata-et-open.tar.gz`)
  - community-feeds:  AbuseIPDB 30d, FireHOL Level 2, GeoLite2 Country/City/ASN .mmdb
"""

from __future__ import annotations

import os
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
    mirror_plain_as_gz,
    record_asset,
    save_partial_manifest,
)

CPS_BASE = "https://raw.githubusercontent.com/CriticalPathSecurity/Public-Intelligence-Feeds/master"
TOR_BASE = "https://raw.githubusercontent.com/burachai-x/tornode-database/main/torlist-db"
GEOIP_BASE = os.environ.get("GEOIP_UPSTREAM_BASE", "https://raw.githubusercontent.com/burachai-x/geolite-database/main/v2")
SURICATA_ET_OPEN_DEFAULT_URL = "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"
SURICATA_ET_OPEN_FILENAME = "suricata-et-open.tar.gz"

MMDB_META_MARKER = b"\xab\xcd\xefMaxMind.com"


def verify_suricata_et_open_tarball(path: Path, *, min_rules: int = 100) -> int:
    """
    Verify that `path` is a valid gzip-compressed tar archive containing `.rules` files
    with at least `min_rules` active (non-empty, non-comment) rule lines.
    Returns total active rule count.
    """
    with path.open("rb") as fh:
        if fh.read(2) != b"\x1f\x8b":
            raise ValueError("not a gzip archive")

    rule_files = 0
    rule_count = 0
    with tarfile.open(path, mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            if not member.name.lower().endswith(".rules"):
                continue
            rule_files += 1
            extracted = tf.extractfile(member)
            if extracted is None:
                continue
            for raw_line in extracted:
                line = raw_line.strip()
                if not line or line.startswith(b"#"):
                    continue
                rule_count += 1

    if rule_files < 1:
        raise ValueError("tarball contains no .rules files")
    if rule_count < min_rules:
        raise ValueError(f"tarball contains too few active rules ({rule_count} < {min_rules})")
    return rule_count


def sync_suricata_et_open(
    assets: dict[str, dict[str, Any]],
    *,
    dist_dir: Path | None = None,
    min_rules: int = 100,
) -> bool:
    """Download and verify Proofpoint Emerging Threats Open Suricata ruleset tarball."""
    url = os.environ.get("SURICATA_ET_OPEN_URL", "").strip() or SURICATA_ET_OPEN_DEFAULT_URL
    target_dist = dist_dir or DIST_DIR
    target_dist.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="sran-suricata-et-") as td:
        tmp = Path(td) / SURICATA_ET_OPEN_FILENAME
        try:
            download_to_file(url, tmp, timeout=180, retries=3)
            rule_count = verify_suricata_et_open_tarball(tmp, min_rules=min_rules)
            dest = target_dist / SURICATA_ET_OPEN_FILENAME
            shutil.copyfile(tmp, dest)
            record_asset(
                assets,
                filename=SURICATA_ET_OPEN_FILENAME,
                path=dest,
                source_url=url,
                license_tier="clearly-licensed",
                record_count=rule_count,
                category="ids-rules",
            )
            return True
        except Exception as exc:  # noqa: BLE001
            print(f"  [warn] {SURICATA_ET_OPEN_FILENAME} failed: {exc}")
            return False


def sync_geoip(assets: dict[str, dict[str, Any]]) -> None:
    for fname in ("GeoLite2-Country.mmdb", "GeoLite2-City.mmdb", "GeoLite2-ASN.mmdb"):
        url = f"{GEOIP_BASE.rstrip('/')}/{fname}"
        with tempfile.TemporaryDirectory(prefix="sran-geoip-") as td:
            tmp = Path(td) / fname
            try:
                download_to_file(url, tmp, timeout=180)
                # Verify MaxMind DB metadata marker at tail of file
                size = tmp.stat().st_size
                if size < 100_000:
                    print(f"  [skip] {fname}: too small ({size} bytes)")
                    continue
                with tmp.open("rb") as fh:
                    fh.seek(max(0, size - 128 * 1024))
                    tail = fh.read()
                if MMDB_META_MARKER not in tail:
                    print(f"  [skip] {fname}: missing MaxMind metadata marker")
                    continue
                dest = DIST_DIR / fname
                shutil.copyfile(tmp, dest)
                record_asset(
                    assets,
                    filename=fname,
                    path=dest,
                    source_url=url,
                    license_tier="community-feeds",
                    record_count=1,
                    category="geoip",
                )
            except Exception as exc:  # noqa: BLE001
                print(f"  [warn] {fname} failed: {exc}")


def main() -> int:
    print("=== sync_daily: Network IP Intel + Tor + GeoLite2 + Suricata ET/Open ===")
    ensure_dist()
    assets: dict[str, dict[str, Any]] = {}

    text_feeds = [
        ("abuse-ch-ipblocklist.txt.gz", f"{CPS_BASE}/abuse-ch-ipblocklist.txt", "clearly-licensed", "network-ti", 50),
        ("binarydefense.txt.gz", f"{CPS_BASE}/binarydefense.txt", "clearly-licensed", "network-ti", 50),
        ("cps-cobaltstrike-ip.txt.gz", f"{CPS_BASE}/cps_cobaltstrike_ip.txt", "clearly-licensed", "network-ti", 10),
        ("tor-exit.csv.gz", f"{TOR_BASE}/latest.exits.csv", "clearly-licensed", "network-ti", 100),
        ("tor-relay.csv.gz", f"{TOR_BASE}/latest.all.csv", "clearly-licensed", "network-ti", 500),
        ("abuseipdb-s100-30d.ipv4.gz", "https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-30d.ipv4", "community-feeds", "network-ti", 1000),
        ("firehol-level2.netset.gz", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset", "community-feeds", "network-ti", 500),
    ]
    for fname, url, tier, cat, min_rec in text_feeds:
        mirror_plain_as_gz(
            assets,
            filename=fname,
            url=url,
            license_tier=tier,
            category=cat,
            min_records=min_rec,
            timeout=120,
        )

    sync_geoip(assets)
    sync_suricata_et_open(assets)
    save_partial_manifest(assets, "sync-daily")
    print(f"Completed sync_daily: {len(assets)} assets staged.")
    return 0 if assets else 1


if __name__ == "__main__":
    sys.exit(main())
