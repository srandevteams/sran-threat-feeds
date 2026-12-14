#!/usr/bin/env python3
"""
Fast-cadence sync (every 2 hours):
  1. Pre-split Phishing.Database (MIT) 65+ MB master list + NEW-today into:
       - phishing-domains-tier-a.txt.gz (Dedicated phishing domains only, safe for DNS/Zeek/EDL)
       - phishing-urls-tier-b.txt.gz    (Full phishing URLs including shared cloud hosts)
  2. mhearsh/threat-intel-feed (iocs.csv.gz, file-hashes.csv.gz)
  3. ThreatDefence/agentic-attack-detections (aad_ioc_{ip,domain,hash}.csv.gz)
"""

from __future__ import annotations

import ipaddress
import re
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any

from common import (
    DIST_DIR,
    download_to_file,
    ensure_dist,
    mirror_plain_as_gz,
    record_asset,
    save_partial_manifest,
    write_gzip_bytes,
)
from sync_brand_lookalikes import OFFICIAL_THAI_BRAND_ROOTS

PHISHING_DB_ACTIVE = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt"
PHISHING_DB_NEW_TODAY = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-NEW-today.txt"

DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
S3_HOST_RE = re.compile(r"^s3(?:-[a-z0-9-]+|\.[a-z0-9-]+)?\.amazonaws\.com$")

# Multi-tenant shared cloud/shortener hosts: NEVER Tier-A domain, ONLY Tier-B full URL when path is specific.
SHARED_PATH_HOSTS = {
    "sites.google.com", "docs.google.com", "drive.google.com", "forms.gle",
    "storage.googleapis.com", "firebasestorage.googleapis.com",
    "onedrive.live.com", "1drv.ms", "forms.office.com", "sway.cloud.microsoft",
    "dropbox.com", "www.dropbox.com", "dl.dropboxusercontent.com",
    "s3.amazonaws.com", "raw.githubusercontent.com", "gist.github.com",
    "gitlab.com", "bitbucket.org", "pastebin.com", "telegra.ph", "medium.com",
    "linktr.ee", "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rebrand.ly",
    "is.gd", "rb.gy", "shorturl.at", "ipfs.io", "cloudflare-ipfs.com",
    "dweb.link", "arweave.net",
}

# First-party roots & major Thai/global platforms that must never enter Tier-A domain blocklists.
SAFE_ROOTS = {
    "localhost", "local", "lan", "internal",
    "google.com", "googleapis.com", "gstatic.com", "microsoft.com", "windowsupdate.com",
    "live.com", "office.com", "office365.com", "microsoftonline.com", "azure.com",
    "apple.com", "icloud.com", "github.com", "githubcopilot.com", "cloudflare.com",
    "ubuntu.com", "debian.org", "redhat.com", "sran.net",
    "anthropic.com", "claude.ai", "openai.com", "chatgpt.com", "deepseek.com",
    "x.ai", "grok.com", "openrouter.ai", "huggingface.co", "perplexity.ai",
    "mistral.ai", "groq.com", "cursor.com", "cursor.sh", "db-ip.com",
    "slack.com", "zoom.us", "discord.com",
    "kasikornbank.com", "kbank.com", "scb.co.th", "krungthai.com", "ktb.co.th",
    "bangkokbank.com", "krungsri.com", "ttbbank.com", "gsb.or.th", "baac.or.th",
    "bot.or.th", "thailandpost.co.th", "rd.go.th", "go.th", "ac.th", "or.th",
    "ais.th", "ais.co.th", "true.th", "truecorp.co.th", "dtac.co.th", "line.me",
} | OFFICIAL_THAI_BRAND_ROOTS

SAFE_EXACT_APEXES = {
    "pages.dev", "workers.dev", "firebaseapp.com", "web.app",
    "vercel.app", "netlify.app", "githubusercontent.com", "amazonaws.com",
}

THAI_PRIORITY_TOKENS = (
    ".th/", ".co.th", ".or.th", ".go.th", ".ac.th", ".in.th",
    "kbank", "kasikorn", "scb", "krungthai", "ktb", "bualuang",
    "bangkokbank", "krungsri", "ttbbank", "gsb", "thailandpost",
    "paotang", "ais", "truecorp", "dtac", "line.me",
)

TIER_A_CAP = 50000
TIER_B_CAP = 50000


def is_shared_host(host: str) -> bool:
    return host in SHARED_PATH_HOSTS or bool(S3_HOST_RE.match(host))


def is_safe_root(host: str) -> bool:
    if host in SAFE_EXACT_APEXES:
        return True
    for root in SAFE_ROOTS:
        if host == root or host.endswith("." + root):
            return True
    return False


def is_public_ipv4(host: str) -> bool:
    try:
        ip = ipaddress.IPv4Address(host)
        return ip.is_global
    except ValueError:
        return False


def sync_phishing_db(assets: dict[str, dict[str, Any]]) -> None:
    ensure_dist()
    priority_domains: list[str] = []
    general_domains: list[str] = []
    seen_domains: set[str] = set()

    priority_urls: list[str] = []
    general_urls: list[str] = []
    seen_urls: set[str] = set()

    def process_file(path: Path, *, force_priority: bool = False) -> None:
        with path.open("rt", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                candidate = line if line.lower().startswith(("http://", "https://")) else f"https://{line}"
                try:
                    parsed = urllib.parse.urlsplit(candidate)
                except ValueError:
                    continue
                host = (parsed.hostname or "").strip(".").lower()
                if len(host) < 4 or len(host) > 253:
                    continue

                is_ip = False
                try:
                    ipaddress.ip_address(host)
                    is_ip = True
                except ValueError:
                    pass

                if is_ip and not is_public_ipv4(host):
                    continue
                if not is_ip and not DOMAIN_RE.match(host):
                    continue

                path_part = parsed.path or "/"
                if not path_part.startswith("/"):
                    path_part = "/" + path_part
                query_part = f"?{parsed.query}" if parsed.query else ""
                has_path = path_part != "/" and len(path_part) >= 4
                lower_line = line.lower()
                is_thai = force_priority or any(tok in lower_line for tok in THAI_PRIORITY_TOKENS)

                if not is_ip and is_shared_host(host):
                    if has_path:
                        norm_url = f"https://{host}{path_part}{query_part}"[:1024]
                        key = norm_url.lower()
                        if key not in seen_urls:
                            seen_urls.add(key)
                            priority_urls.append(norm_url)
                    continue

                if not is_ip and is_safe_root(host):
                    continue

                if not is_ip and host not in seen_domains:
                    seen_domains.add(host)
                    if is_thai:
                        priority_domains.append(host)
                    else:
                        general_domains.append(host)

                if has_path or is_ip:
                    scheme = "http" if parsed.scheme.lower() == "http" else "https"
                    norm_url = f"{scheme}://{host}{path_part}{query_part}"[:1024]
                    key = norm_url.lower()
                    if key not in seen_urls:
                        seen_urls.add(key)
                        if is_thai:
                            priority_urls.append(norm_url)
                        else:
                            general_urls.append(norm_url)

    with tempfile.TemporaryDirectory(prefix="sran-phish-") as td:
        tdir = Path(td)
        # 1. Best-effort today's fresh links first (highest priority)
        try:
            today_path = download_to_file(PHISHING_DB_NEW_TODAY, tdir / "today.txt", timeout=30)
            process_file(today_path, force_priority=True)
        except Exception as exc:  # noqa: BLE001
            print(f"  [info] phishing-links-NEW-today skipped: {exc}")

        # 2. Master active links (65+ MB streamed cleanly on GitHub runner)
        try:
            active_path = download_to_file(PHISHING_DB_ACTIVE, tdir / "active.txt", timeout=180)
            process_file(active_path, force_priority=False)
        except Exception as exc:  # noqa: BLE001
            print(f"  [warn] Phishing.Database ACTIVE failed: {exc}")
            return

    # Uniform stride sample across A-Z for general_domains/general_urls so output stays compact & unbiased
    def select_balanced(prio: list[str], gen: list[str], cap: int) -> list[str]:
        out = prio[:cap]
        rem = cap - len(out)
        if rem <= 0 or not gen:
            return out
        if len(gen) <= rem:
            return out + gen
        step = len(gen) / rem
        return out + [gen[int(i * step)] for i in range(rem)]

    final_domains = select_balanced(priority_domains, general_domains, TIER_A_CAP)
    final_urls = select_balanced(priority_urls, general_urls, TIER_B_CAP)

    if len(final_domains) >= 500:
        dom_path = DIST_DIR / "phishing-domains-tier-a.txt.gz"
        write_gzip_bytes(dom_path, ("\n".join(final_domains) + "\n").encode("utf-8"))
        record_asset(
            assets,
            filename="phishing-domains-tier-a.txt.gz",
            path=dom_path,
            source_url=PHISHING_DB_ACTIVE,
            license_tier="clearly-licensed",
            record_count=len(final_domains),
            category="phishing",
        )

    if len(final_urls) >= 500:
        url_path = DIST_DIR / "phishing-urls-tier-b.txt.gz"
        write_gzip_bytes(url_path, ("\n".join(final_urls) + "\n").encode("utf-8"))
        record_asset(
            assets,
            filename="phishing-urls-tier-b.txt.gz",
            path=url_path,
            source_url=PHISHING_DB_ACTIVE,
            license_tier="clearly-licensed",
            record_count=len(final_urls),
            category="phishing",
        )


def main() -> int:
    print("=== sync_fast: Phishing.Database (2-Tier) + Endpoint Threat Feeds ===")
    assets: dict[str, dict[str, Any]] = {}

    sync_phishing_db(assets)

    feeds = [
        ("mhearsh-iocs.csv.gz", "https://raw.githubusercontent.com/mhearsh/threat-intel-feed/main/feeds/generic/csv/iocs.csv", 10),
        ("mhearsh-file-hashes.csv.gz", "https://raw.githubusercontent.com/mhearsh/threat-intel-feed/main/feeds/generic/csv/file-hashes.csv", 5),
        ("threatdefence-aad-ip.csv.gz", "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/deploy/splunk/TA-agentic-attack-detections/lookups/aad_ioc_ip.csv", 5),
        ("threatdefence-aad-domain.csv.gz", "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/deploy/splunk/TA-agentic-attack-detections/lookups/aad_ioc_domain.csv", 5),
        ("threatdefence-aad-hash.csv.gz", "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/deploy/splunk/TA-agentic-attack-detections/lookups/aad_ioc_hash.csv", 2),
    ]
    for fname, url, min_rec in feeds:
        mirror_plain_as_gz(
            assets,
            filename=fname,
            url=url,
            license_tier="clearly-licensed",
            category="endpoint-ti",
            min_records=min_rec,
        )

    save_partial_manifest(assets, "sync-fast")
    print(f"Completed sync_fast: {len(assets)} assets staged.")
    return 0 if assets else 1


if __name__ == "__main__":
    sys.exit(main())
