#!/usr/bin/env python3
"""
Phase 3A: Public Thai Brand Lookalike Mirror (pure Python 3 stdlib, MIT-compatible).

Queries Certificate Transparency logs (crt.sh JSON API) for newly issued TLS certificates
impersonating major Thai public brands (banks, telco, postal, gov), enforces label/hyphen
boundary matching + lure/risky-TLD gates for short tokens, strictly strips official brand
roots, affiliates, shared-cloud hosts, and CDN infrastructure suffixes, optionally performs
time-bounded DNS resolution, and emits byte-deterministic `dist/thai-brand-lookalikes.json.gz`
(capped at 5,000 entries, watch-only feed) recorded in `manifest.partial.json` with SHA-256.
"""

from __future__ import annotations

import concurrent.futures
import datetime as dt
import json
import os
import re
import socket
import sys
import tempfile
import time
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from common import (
    DIST_DIR,
    download_to_file,
    ensure_dist,
    record_asset,
    save_partial_manifest,
    write_gzip_bytes,
)

CRT_SH_URL = "https://crt.sh/"
CTLOGS_DEV_URL = "https://ctlogs.dev/search"
CTLOGS_ROW_CAP_HINT = 90  # ctlogs.dev caps responses at ~100 rows; supplement with crt.sh when near cap or 0 matches
CRTSH_SUPPLEMENT_MAX_FAILURES = 2
CRTSH_SUPPLEMENT_MIN_BUDGET_SECONDS = 15.0
CRTSH_SUPPLEMENT_MAX_SECONDS = 30.0
CRTSH_SUPPLEMENT_TOTAL_CAP_SECONDS = 180.0
ASSET_FILENAME = "thai-brand-lookalikes.json.gz"
MAX_ENTRIES = 5000
MAX_CRT_RESPONSE_BYTES = 25 * 1024 * 1024
DEFAULT_TOTAL_BUDGET_SECONDS = 660.0
DEFAULT_DNS_BUDGET_SECONDS = 45.0
MAX_CONSECUTIVE_FAILURES = 5
MIN_TOKEN_SUCCESS_RATIO = 0.6
EXIT_SKIPPED = 75  # EX_TEMPFAIL: intentional non-fatal skip when crt.sh is degraded
EXIT_EMPTY = 76  # crt.sh healthy but 0 entries matched lookback/filters (preserve previous asset, warn)

DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)

# Public Thai brands mirrored from SRAN Security Center BrandLookalikeDetector::BRANDS
THAI_BRANDS: dict[str, dict[str, Any]] = {
    "kasikorn": {
        "label": "Kasikornbank (KBank)",
        "tokens": ["kasikorn", "kbank", "kplus", "kbiz"],
        "roots": [
            "kasikornbank.com",
            "kasikornbank.com.vn",
            "kbank.com",
            "kasikornbankgroup.com",
            "kasikornasset.com",
            "kasikornsecurities.com",
            "kasikornresearch.com",
            "kasikornline.com",
            "kasikornfactory-equipment.com",
            "kbtg.tech",
        ],
    },
    "scb": {
        "label": "Siam Commercial Bank (SCB)",
        "tokens": ["scbeasy", "scbbank", "scbprotect"],
        "roots": ["scb.co.th", "scbeasy.com", "scbprotect.co.th", "scbx.com", "scbam.com"],
    },
    "krungthai": {
        "label": "Krungthai Bank (KTB / Paotang)",
        "tokens": ["krungthai", "ktbnetbank", "paotang", "tangrat"],
        "roots": ["krungthai.com", "ktb.co.th", "krungthai-axa.co.th", "krungthaixspring.com"],
    },
    "bangkokbank": {
        "label": "Bangkok Bank (BBL)",
        "tokens": ["bangkokbank", "bualuang"],
        "roots": ["bangkokbank.com", "bualuang.co.th"],
    },
    "krungsri": {
        "label": "Bank of Ayudhya (Krungsri)",
        "tokens": ["krungsri", "kma-krungsri"],
        "roots": ["krungsri.com", "krungsricard.com", "krungsriasset.com", "krungsrisecurities.com"],
    },
    "ttb": {
        "label": "TMBThanachart Bank (ttb)",
        "tokens": ["ttbbank", "ttbtouch"],
        "roots": ["ttbbank.com"],
    },
    "gsb": {
        "label": "Government Savings Bank (GSB)",
        "tokens": ["gsbbank", "mymo-gsb"],
        "roots": ["gsb.or.th"],
    },
    "thaipost": {
        "label": "Thailand Post",
        "tokens": ["thailandpost", "thaipost"],
        "roots": ["thailandpost.co.th", "thailandpostmart.com"],
    },
    "ais": {
        "label": "AIS",
        "tokens": ["myais", "aisfibre"],
        "roots": ["ais.th", "ais.co.th"],
    },
    "true": {
        "label": "True / TrueMoney",
        "tokens": ["truemoney", "trueid", "trueiservice"],
        "roots": ["true.th", "truecorp.co.th", "truemoney.com", "trueid.net"],
    },
    "gov_th": {
        "label": "Thai Government Portals",
        "tokens": ["rd-go-th", "dbd-go-th", "dlt-go-th", "moph-go-th", "thaigov"],
        "roots": ["go.th", "or.th", "ac.th", "mi.th", "thaigov.go.th"],
    },
}

# Short/ambiguous tokens MUST additionally carry a credential lure keyword or risky TLD (F2).
STRICT_TOKENS: frozenset[str] = frozenset(
    {"kbank", "kplus", "kbiz", "myais", "trueid", "thaipost"}
)

# Official first-party Thai brand & affiliate roots (shared with sync_fast.py Tier-A blocklist protection).
OFFICIAL_THAI_BRAND_ROOTS: frozenset[str] = frozenset(
    r for b in THAI_BRANDS.values() for r in b["roots"]
)

# Official first-party, known non-phishing homonyms, shared-cloud, and CDN infrastructure suffixes.
SAFE_ROOTS: frozenset[str] = frozenset(
    {
        *OFFICIAL_THAI_BRAND_ROOTS,
        "baac.or.th",
        "bot.or.th",
        "rd.go.th",
        "dtac.co.th",
        "line.me",
        "linecorp.com",
        # Known unrelated legitimate businesses sharing a brand string (F2)
        "thaipost.net",
        "kbanknow.com",
        "truemoney.com.kh",
        # Shared-hosting & multi-tenant cloud platforms
        "sites.google.com",
        "docs.google.com",
        "drive.google.com",
        "googleapis.com",
        "googleusercontent.com",
        "google.com",
        "google.co.th",
        "microsoft.com",
        "microsoftonline.com",
        "office.com",
        "azure.com",
        "azurewebsites.net",
        "windows.net",
        "amazonaws.com",
        "cloudfront.net",
        "cloudflare.com",
        "workers.dev",
        "pages.dev",
        "github.io",
        "githubusercontent.com",
        "github.com",
        "gitlab.com",
        "vercel.app",
        "netlify.app",
        "herokuapp.com",
        "firebaseapp.com",
        "web.app",
        "blogspot.com",
        "wordpress.com",
        "wixsite.com",
        "myshopify.com",
        "webflow.io",
        "salesforce.com",
        "force.com",
        "zendesk.com",
        "atlassian.net",
        "servicenow.com",
        "freshdesk.com",
        "okta.com",
        "amplifyapp.com",
        "azurestaticapps.net",
        "onmicrosoft.com",
        "onrender.com",
        "akamai.net",
        "akamaiedge.net",
        "fastly.net",
        "sran.net",
        "local",
        "localhost",
        "internal",
        "arpa",
        "invalid",
    }
)

RISKY_TLDS: frozenset[str] = frozenset(
    {
        "top",
        "xyz",
        "icu",
        "buzz",
        "click",
        "cfd",
        "sbs",
        "rest",
        "quest",
        "work",
        "zip",
        "mov",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "pw",
        "monster",
        "cam",
        "loan",
        "win",
        "vip",
        "shop",
        "live",
        "link",
    }
)

LURE_RE = re.compile(
    r"(?:^|[-.])(login|signin|verify|auth|secure|account|update|otp|confirm|portal|sso|claim|reward|refund|billing|wallet|netbank|ibanking|ebanking)(?:[-.]|$)",
    re.IGNORECASE,
)


def resolve_lookback_days() -> int:
    raw = os.environ.get("BRAND_CT_LOOKBACK_DAYS", "30").strip()
    try:
        return max(1, min(60, int(raw)))
    except ValueError:
        return 30


# Dynamic DNS roots where the bare apex itself is safe, but attacker-registered subdomains
# (e.g. `kbank-login.duckdns.org`) frequently obtain individual Let's Encrypt certs and MUST remain observable.
BARE_APEX_SAFE: frozenset[str] = frozenset({"duckdns.org"})


def is_safe_domain(domain: str) -> bool:
    bare = domain.strip().lower().rstrip(".")
    if bare.startswith("*."):
        bare = bare[2:]
    if not bare or "." not in bare:
        return True
    if bare in BARE_APEX_SAFE:
        return True
    for safe in SAFE_ROOTS:
        if bare == safe or bare.endswith("." + safe):
            return True
    return False


# IDNA2008 deviation characters that Python's IDNA2003 stdlib codec would silently remap (#9)
IDNA2008_DEVIATION_CHARS: frozenset[str] = frozenset({"\u00df", "\u03c2", "\u200c", "\u200d"})


def normalize_domain(raw: str) -> str | None:
    s = raw.strip().lower().rstrip(".")
    if s.startswith("*."):
        s = s[2:]
    if not s or "." not in s:
        return None
    # R2-5 + #9: Skip IDNA2008 deviation characters instead of silently remapping, then convert to canonical punycode
    if not s.isascii():
        if any(ch in IDNA2008_DEVIATION_CHARS for ch in s):
            return None
        try:
            s = s.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None
    if len(s) < 4 or len(s) > 253 or "." not in s:
        return None
    if not DOMAIN_RE.match(s):
        return None
    if is_safe_domain(s):
        return None
    return s


def _is_allowed_display_char(ch: str) -> bool:
    """Allow only ASCII alnum/hyphen, Latin script, and Thai script (U+0E00..U+0E7F) to block Katakana/CJK slash lookalikes (#2)."""
    if ch == "-" or ("0" <= ch <= "9") or ("a" <= ch <= "z") or ("A" <= ch <= "Z"):
        return True
    cp = ord(ch)
    if 0x0E00 <= cp <= 0x0E7F:
        cat = unicodedata.category(ch)
        return cat.startswith("L") or cat.startswith("M") or cat.startswith("N")
    cat = unicodedata.category(ch)
    if cat.startswith("L") or cat.startswith("M"):
        return "LATIN" in unicodedata.name(ch, "")
    return False


def decode_idna_display(domain: str) -> str | None:
    """Safely decode punycode domain for operator display; restricts to Latin+Thai scripts and rejects bidi/slash confusables (#2)."""
    if not any(lbl.startswith("xn--") for lbl in domain.split(".")):
        return None
    try:
        decoded = domain.encode("ascii").decode("idna")
        if decoded == domain:
            return None
        for lbl in decoded.split("."):
            if not lbl:
                return None
            if not all(_is_allowed_display_char(ch) for ch in lbl):
                return None
        return decoded
    except UnicodeError:
        return None


def token_matches_domain(domain: str, token: str) -> bool:
    """
    Match short/ambiguous tokens with two-sided label/hyphen boundaries + lure/risky-TLD gate (F2),
    while allowing distinctive full brand names on a left boundary so compound lures like
    `kasikornbank-verify.top`, `krungthaibank-login.com`, and `truemoneywallet-claim.xyz` match (R2-1).
    """
    if token in STRICT_TOKENS:
        if re.search(rf"(?:^|[.-]){re.escape(token)}(?:[.-]|$)", domain) is None:
            return False
        tld = domain.rsplit(".", 1)[-1]
        if tld not in RISKY_TLDS and LURE_RE.search(domain) is None:
            return False
        return True
    return re.search(rf"(?:^|[.-]){re.escape(token)}", domain) is not None


def parse_ct_iso(raw: Any) -> dt.datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    txt = raw.strip().replace("Z", "+00:00")
    if "T" not in txt and " " in txt:
        txt = txt.replace(" ", "T", 1)
    try:
        parsed = dt.datetime.fromisoformat(txt)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def classify_mutation(domain: str) -> str:
    labels = domain.split(".")
    if any(lbl.startswith("xn--") for lbl in labels[:-1]):
        return "punycode"
    if LURE_RE.search(domain):
        return "combosquat"
    tld = labels[-1]
    if tld in RISKY_TLDS:
        return "tld_swap"
    return "combosquat"


def fetch_crtsh_token(
    token: str,
    *,
    timeout: int = 35,
    retries: int = 3,
    deadline: float | None = None,
    not_found_ok: bool = False,
) -> list[dict[str, Any]]:
    qs = urllib.parse.urlencode({"q": f"%{token}%", "output": "json", "exclude": "expired", "deduplicate": "Y"})
    url = f"{CRT_SH_URL}?{qs}"
    with tempfile.TemporaryDirectory(prefix="sran-crt-") as td:
        out = Path(td) / "crt.json"
        try:
            download_to_file(
                url,
                out,
                timeout=timeout,
                retries=retries,
                headers={"Accept": "application/json"},
                deadline=deadline,
                max_bytes=MAX_CRT_RESPONSE_BYTES,
            )
        except RuntimeError as exc:
            # Only the supplemental pass tolerates crt.sh HTTP 404 ("0 matching certs");
            # primary/fallback paths remain strictly fail-closed so endpoint outages cannot mask brands_failed.
            if not_found_ok and ("HTTP Error 404" in str(exc) or "HTTP 404" in str(exc)):
                return []
            raise
        if out.stat().st_size > MAX_CRT_RESPONSE_BYTES:
            raise ValueError(f"crt.sh payload exceeded {MAX_CRT_RESPONSE_BYTES} bytes")
        raw = out.read_text(encoding="utf-8", errors="replace").strip()
        if not raw:
            raise ValueError("crt.sh returned empty response")
        if not raw.startswith("["):
            raise ValueError("crt.sh returned non-JSON response")
        parsed = json.loads(raw)
        if not isinstance(parsed, list):
            raise ValueError("crt.sh JSON root is not a list")
        return parsed


def fetch_ctlogs_token(
    token: str,
    *,
    timeout: int = 25,
    retries: int = 2,
    deadline: float | None = None,
) -> list[dict[str, Any]]:
    """Query ctlogs.dev JSON CT search API and normalize rows to canonical crt.sh-compatible dicts."""
    qs = urllib.parse.urlencode({"q": f"%{token}%", "output": "json"})
    url = f"{CTLOGS_DEV_URL}?{qs}"
    with tempfile.TemporaryDirectory(prefix="sran-ctlogs-") as td:
        out = Path(td) / "ctlogs.json"
        download_to_file(
            url,
            out,
            timeout=timeout,
            retries=retries,
            headers={"Accept": "application/json"},
            deadline=deadline,
            max_bytes=MAX_CRT_RESPONSE_BYTES,
        )
        if out.stat().st_size > MAX_CRT_RESPONSE_BYTES:
            raise ValueError(f"ctlogs.dev payload exceeded {MAX_CRT_RESPONSE_BYTES} bytes")
        raw = out.read_text(encoding="utf-8", errors="replace").strip()
        if not raw:
            raise ValueError("ctlogs.dev returned empty response")
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            if parsed.get("error"):
                raise ValueError(f"ctlogs.dev error response: {str(parsed.get('error'))[:160]}")
            rows = parsed.get("rows")
        elif isinstance(parsed, list):
            rows = parsed
        else:
            rows = None
        if not isinstance(rows, list):
            raise ValueError("ctlogs.dev JSON missing 'rows' list")
        normalized: list[dict[str, Any]] = []
        valid_rows = 0
        for row in rows:
            if not isinstance(row, dict):
                continue
            doms = row.get("domains")
            if isinstance(doms, list) and doms:
                name_value = "\n".join(str(d) for d in doms if isinstance(d, str) and d.strip())
            else:
                name_value = str(row.get("name_value") or row.get("subject_cn") or row.get("common_name") or "")
            nb_raw = row.get("not_before") or row.get("entry_timestamp")
            if name_value.strip() and parse_ct_iso(nb_raw) is not None:
                valid_rows += 1
            normalized.append(
                {
                    "name_value": name_value,
                    "common_name": str(row.get("subject_cn") or row.get("common_name") or ""),
                    "not_before": nb_raw,
                    "issuer_name": str(row.get("issuer") or row.get("issuer_name") or ""),
                }
            )
        if rows and valid_rows == 0:
            raise ValueError("ctlogs.dev returned non-empty rows with no parseable domain/timestamp")
        return normalized


def fetch_ct_token(
    token: str,
    *,
    timeout: int = 35,
    retries: int = 3,
    deadline: float | None = None,
    primary_state: dict[str, int] | None = None,
    source_out: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Query ctlogs.dev first (short per-token deadline + 2-strike bypass) and fall back to crt.sh on failure."""
    skip_primary = primary_state is not None and primary_state.get("consecutive_failures", 0) >= 2
    if not skip_primary:
        primary_timeout = min(timeout, 15)
        primary_retries = min(retries, 2)
        primary_deadline = time.monotonic() + 20.0
        if deadline is not None:
            primary_deadline = min(deadline, primary_deadline)
        try:
            rows = fetch_ctlogs_token(token, timeout=primary_timeout, retries=primary_retries, deadline=primary_deadline)
            if primary_state is not None:
                primary_state["consecutive_failures"] = 0
            if source_out is not None:
                source_out["source"] = "ctlogs"
            return rows
        except Exception as primary_exc:  # noqa: BLE001
            if primary_state is not None:
                primary_state["consecutive_failures"] = primary_state.get("consecutive_failures", 0) + 1
            if deadline is not None and time.monotonic() >= deadline:
                raise
            print(
                json.dumps(
                    {
                        "level": "warn",
                        "event": "ctlogs_fallback_to_crtsh",
                        "token": token,
                        "error": str(primary_exc)[:200],
                    }
                ),
                file=sys.stderr,
            )
    rows = fetch_crtsh_token(token, timeout=timeout, retries=retries, deadline=deadline)
    if source_out is not None:
        source_out["source"] = "crtsh"
    return rows


def default_dns_resolver(domain: str) -> bool | None:
    # R2-4: Explicitly pass AF_UNSPEC (IPv4 + IPv6); return False only on NXDOMAIN/NODATA, None on transient errors
    nx_codes = {code for name in ("EAI_NONAME", "EAI_NODATA") if (code := getattr(socket, name, None)) is not None}
    try:
        res = socket.getaddrinfo(domain, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
        return bool(res)
    except socket.gaierror as exc:
        return False if exc.errno in nx_codes else None
    except OSError:
        return None


def build_token_schedule(ref_now: dt.datetime) -> list[tuple[str, str]]:
    """
    Round-robin 1 primary token per brand first so every brand is covered even under slow crt.sh latency,
    then rotate secondary/tail tokens with coprime stride 7 per 6-hour UTC slot so all tail tokens cycle
    within ~3 slots (18h) instead of stalling for days under tight budgets.
    """
    brand_keys = list(THAI_BRANDS.keys())
    max_tokens = max(len(spec["tokens"]) for spec in THAI_BRANDS.values())
    primary: list[tuple[str, str]] = []
    tail: list[tuple[str, str]] = []
    for idx in range(max_tokens):
        for bk in brand_keys:
            toks: list[str] = THAI_BRANDS[bk]["tokens"]
            if idx < len(toks):
                if idx == 0:
                    primary.append((bk, toks[idx]))
                else:
                    tail.append((bk, toks[idx]))
    if len(tail) > 1:
        slot = int(ref_now.timestamp() // 21600)
        offset = (slot * 7) % len(tail)
        tail = tail[offset:] + tail[:offset]
    return primary + tail


def collect_brand_lookalikes(
    *,
    fetcher: Callable[[str], list[dict[str, Any]]] = fetch_ct_token,
    dns_resolver: Callable[[str], bool | None] | None = default_dns_resolver,
    now: dt.datetime | None = None,
    lookback_days: int | None = None,
    pause_seconds: float = 2.0,
    max_entries: int = MAX_ENTRIES,
    total_budget_seconds: float = DEFAULT_TOTAL_BUDGET_SECONDS,
    dns_budget_seconds: float = DEFAULT_DNS_BUDGET_SECONDS,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    days = lookback_days if lookback_days is not None else resolve_lookback_days()
    ref_now = (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    cutoff = ref_now - dt.timedelta(days=max(1, days))
    deadline = time.monotonic() + max(5.0, total_budget_seconds)

    found: dict[str, dict[str, Any]] = {}
    tokens_total = 0
    tokens_ok = 0
    tokens_failed = 0
    tokens_skipped_budget = 0
    failed_tokens: list[str] = []
    skipped_tokens: list[str] = []
    brands_ok: list[str] = []
    brands_failed: list[str] = []
    consecutive_failures = 0
    aborted = False
    budget_exhausted = False
    primary_state: dict[str, int] = {"consecutive_failures": 0}
    crtsh_supplement_state: dict[str, int] = {"consecutive_failures": 0}
    supplement_queue: list[tuple[str, str]] = []
    supplement_attempted = 0
    supplement_ok = 0
    supplement_failed = 0
    supplement_domains_added = 0

    brand_keys = list(THAI_BRANDS.keys())
    brand_rank = {bk: idx for idx, bk in enumerate(brand_keys)}
    brand_had_ok_map: dict[str, bool] = {bk: False for bk in brand_keys}
    full_schedule = build_token_schedule(ref_now)
    primary_queue = full_schedule[: len(brand_keys)]
    tail_queue = full_schedule[len(brand_keys) :]

    def _ingest_rows(brand_key: str, token: str, row_list: list[dict[str, Any]]) -> tuple[int, int]:
        spec = THAI_BRANDS[brand_key]
        brand_label: str = spec["label"]
        official_root: str = spec["roots"][0]
        matched = 0
        added = 0
        for row in row_list:
            if not isinstance(row, dict):
                continue
            # F12: Require a valid parseable certificate timestamp within lookback window
            not_before = parse_ct_iso(row.get("not_before") or row.get("entry_timestamp"))
            if not_before is None or not_before < cutoff:
                continue

            raw_names = str(row.get("name_value") or row.get("common_name") or "")
            issuer = str(row.get("issuer_name") or "")[:160]
            for candidate in raw_names.splitlines():
                dom = normalize_domain(candidate)
                if dom is None:
                    continue
                if not token_matches_domain(dom, token):
                    continue

                matched += 1
                iso_nb = not_before.strftime("%Y-%m-%dT%H:%M:%SZ")
                existing = found.get(dom)
                existing_nb = (existing.get("not_before") or "") if existing is not None else ""
                # Deterministic tie-break by fixed THAI_BRANDS order so brand attribution never depends on rotation slot
                if (
                    existing is None
                    or existing_nb < iso_nb
                    or (existing_nb == iso_nb and brand_rank[brand_key] < brand_rank.get(existing["brand"], 999))
                ):
                    if existing is None:
                        added += 1
                    entry: dict[str, Any] = {
                        "domain": dom,
                        "brand": brand_key,
                        "brand_label": brand_label,
                        "target_domain": official_root,
                        "mutation_kind": classify_mutation(dom),
                        "has_a": None,
                        "has_mx": None,
                        "has_fresh_tls": True,
                        "not_before": iso_nb,
                        "issuer": issuer,
                    }
                    unicode_dom = decode_idna_display(dom)
                    if unicode_dom is not None:
                        entry["unicode_domain"] = unicode_dom
                    found[dom] = entry
        return matched, added

    def _process_token(brand_key: str, token: str) -> None:
        nonlocal tokens_total, tokens_ok, tokens_failed, tokens_skipped_budget, consecutive_failures, aborted, budget_exhausted

        tokens_total += 1
        if aborted or time.monotonic() >= deadline:
            if not aborted:
                budget_exhausted = True
                print(
                    json.dumps({"level": "warn", "event": "budget_exhausted", "brand": brand_key, "token": token}),
                    file=sys.stderr,
                )
            if budget_exhausted:
                tokens_skipped_budget += 1
            skipped_tokens.append(token)
            tokens_failed += 1
            aborted = True
            return

        source_out: dict[str, str] = {}
        try:
            if fetcher is fetch_ct_token:
                rem = deadline - time.monotonic()
                rem_timeout = max(5, min(35, int(rem)))
                rem_retries = 1 if rem < 40.0 else (2 if rem < 80.0 else 3)
                rows = fetch_ct_token(
                    token,
                    timeout=rem_timeout,
                    retries=rem_retries,
                    deadline=deadline,
                    primary_state=primary_state,
                    source_out=source_out,
                )
            elif fetcher is fetch_crtsh_token:
                rem = deadline - time.monotonic()
                rem_timeout = max(5, min(35, int(rem)))
                rem_retries = 1 if rem < 40.0 else (2 if rem < 80.0 else 3)
                rows = fetch_crtsh_token(token, timeout=rem_timeout, retries=rem_retries, deadline=deadline)
            else:
                rows = fetcher(token)
            tokens_ok += 1
            brand_had_ok_map[brand_key] = True
            consecutive_failures = 0
        except Exception as exc:  # noqa: BLE001
            tokens_failed += 1
            failed_tokens.append(token)
            consecutive_failures += 1
            print(
                json.dumps({"level": "warn", "event": "crtsh_token_failed", "brand": brand_key, "token": token, "error": str(exc)[:200]}),
                file=sys.stderr,
            )
            if consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
                print(
                    json.dumps({"level": "warn", "event": "circuit_breaker_tripped", "consecutive_failures": consecutive_failures}),
                    file=sys.stderr,
                )
                aborted = True
            elif pause_seconds > 0 and time.monotonic() < deadline:
                cooldown = min(pause_seconds * (2 ** min(consecutive_failures, 3)), 16.0)
                time.sleep(min(cooldown, max(0.0, deadline - time.monotonic())))
            return

        matched_primary, _ = _ingest_rows(brand_key, token, rows)

        # Defer crt.sh supplementation to a bounded second pass AFTER all primary & tail tokens complete,
        # so slow crt.sh responses can never starve primary/tail tokens or increment tokens_failed.
        if (
            fetcher is fetch_ct_token
            and source_out.get("source") == "ctlogs"
            and (matched_primary == 0 or len(rows) >= CTLOGS_ROW_CAP_HINT)
        ):
            supplement_queue.append((brand_key, token))

        if pause_seconds > 0 and time.monotonic() < deadline:
            time.sleep(min(pause_seconds, max(0.0, deadline - time.monotonic())))

    for bk, tok in primary_queue:
        _process_token(bk, tok)

    # Promote 1 fallback token per brand that failed Round 0 ahead of the rotated tail so rotation never starves recovery
    failed_after_primary = {bk for bk in brand_keys if not brand_had_ok_map[bk]}
    if failed_after_primary and tail_queue:
        priority_fallbacks: list[tuple[str, str]] = []
        remaining_tail: list[tuple[str, str]] = []
        promoted_brands: set[str] = set()
        for bk, tok in tail_queue:
            if bk in failed_after_primary and bk not in promoted_brands:
                priority_fallbacks.append((bk, tok))
                promoted_brands.add(bk)
            else:
                remaining_tail.append((bk, tok))
        tail_queue = priority_fallbacks + remaining_tail

    for bk, tok in tail_queue:
        _process_token(bk, tok)

    # Second pass: bounded crt.sh supplementation for ctlogs.dev tokens that hit the row cap or yielded 0 matches.
    if supplement_queue and not aborted:
        sup_pass_budget = min(CRTSH_SUPPLEMENT_TOTAL_CAP_SECONDS, max(0.0, total_budget_seconds * 0.25))
        sup_pass_deadline = min(deadline, time.monotonic() + sup_pass_budget)
        for bk, tok in supplement_queue:
            if crtsh_supplement_state["consecutive_failures"] >= CRTSH_SUPPLEMENT_MAX_FAILURES:
                break
            rem_sup = sup_pass_deadline - time.monotonic()
            if rem_sup < CRTSH_SUPPLEMENT_MIN_BUDGET_SECONDS:
                break
            per_call_deadline = min(sup_pass_deadline, time.monotonic() + CRTSH_SUPPLEMENT_MAX_SECONDS)
            per_call_timeout = max(5, min(25, int(per_call_deadline - time.monotonic())))
            supplement_attempted += 1
            try:
                sup_rows = fetch_crtsh_token(
                    tok,
                    timeout=per_call_timeout,
                    retries=1,
                    deadline=per_call_deadline,
                    not_found_ok=True,
                )
                crtsh_supplement_state["consecutive_failures"] = 0
                supplement_ok += 1
                _, added = _ingest_rows(bk, tok, sup_rows)
                supplement_domains_added += added
            except Exception as sup_exc:  # noqa: BLE001
                supplement_failed += 1
                crtsh_supplement_state["consecutive_failures"] += 1
                print(
                    json.dumps(
                        {
                            "level": "warn",
                            "event": "crtsh_supplement_failed",
                            "brand": bk,
                            "token": tok,
                            "error": str(sup_exc)[:200],
                        }
                    ),
                    file=sys.stderr,
                )
            if pause_seconds > 0 and time.monotonic() < sup_pass_deadline:
                time.sleep(min(pause_seconds, max(0.0, sup_pass_deadline - time.monotonic())))

    for bk in brand_keys:
        if brand_had_ok_map[bk]:
            brands_ok.append(bk)
        else:
            brands_failed.append(bk)

    ordered = sorted(found.values(), key=lambda item: item["domain"])
    ordered.sort(key=lambda item: item.get("not_before") or "", reverse=True)
    ordered = ordered[:max_entries]

    # Time-bounded concurrent DNS A/AAAA probe (leaves unprobed entries as None, F5 & F6)
    if dns_resolver is not None and ordered and time.monotonic() < deadline:
        probe_slice = ordered[: min(len(ordered), 400)]
        dns_deadline = min(deadline, time.monotonic() + max(2.0, dns_budget_seconds))
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=8)
        try:
            fut_map = {pool.submit(dns_resolver, entry["domain"]): entry for entry in probe_slice}
            remaining = max(0.1, dns_deadline - time.monotonic())
            try:
                for fut in concurrent.futures.as_completed(fut_map, timeout=remaining):
                    entry = fut_map[fut]
                    try:
                        val = fut.result()
                        entry["has_a"] = None if val is None else bool(val)
                    except Exception:  # noqa: BLE001
                        entry["has_a"] = None
            except concurrent.futures.TimeoutError:
                pass
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

    stats: dict[str, Any] = {
        "tokens_total": tokens_total,
        "tokens_ok": tokens_ok,
        "tokens_failed": tokens_failed,
        "tokens_skipped_budget": tokens_skipped_budget,
        "failed_tokens": failed_tokens,
        "skipped_tokens": skipped_tokens,
        "brands_ok": brands_ok,
        "brands_failed": brands_failed,
        "supplement_attempted": supplement_attempted,
        "supplement_ok": supplement_ok,
        "supplement_failed": supplement_failed,
        "supplement_domains_added": supplement_domains_added,
    }
    return ordered, stats


def sync_thai_brand_lookalikes(
    assets: dict[str, dict[str, Any]],
    *,
    dist_dir: Path | None = None,
    fetcher: Callable[[str], list[dict[str, Any]]] = fetch_ct_token,
    dns_resolver: Callable[[str], bool | None] | None = default_dns_resolver,
    now: dt.datetime | None = None,
    pause_seconds: float = 2.0,
    total_budget_seconds: float = DEFAULT_TOTAL_BUDGET_SECONDS,
    result_out: dict[str, Any] | None = None,
) -> bool:
    target_dist = (dist_dir or DIST_DIR).resolve()
    target_dist.mkdir(parents=True, exist_ok=True)
    skip_dns = os.environ.get("SKIP_DNS_PROBE", "0").strip() == "1"
    resolver = None if skip_dns else dns_resolver
    days = resolve_lookback_days()

    entries, stats = collect_brand_lookalikes(
        fetcher=fetcher,
        dns_resolver=resolver,
        now=now,
        lookback_days=days,
        pause_seconds=pause_seconds,
        total_budget_seconds=total_budget_seconds,
    )
    ratio = (stats["tokens_ok"] / stats["tokens_total"]) if stats["tokens_total"] > 0 else 0.0
    if not entries or ratio < MIN_TOKEN_SUCCESS_RATIO or stats["brands_failed"]:
        # #4: Classify outage/brand failures ahead of empty_entries so full crt.sh outages aren't mislabelled as empty
        if stats["brands_failed"]:
            reason = "brands_failed"
        elif ratio < MIN_TOKEN_SUCCESS_RATIO:
            reason = "low_token_success_ratio"
        else:
            reason = "empty_entries"
        print(
            json.dumps(
                {
                    "level": "warn",
                    "event": "publish_skipped",
                    "reason": reason,
                    "asset": ASSET_FILENAME,
                    "entries": len(entries),
                    "tokens_ok": stats["tokens_ok"],
                    "tokens_failed": stats["tokens_failed"],
                    "tokens_skipped_budget": stats["tokens_skipped_budget"],
                    "failed_tokens": stats["failed_tokens"],
                    "skipped_tokens": stats["skipped_tokens"],
                    "tokens_total": stats["tokens_total"],
                    "brands_failed": stats["brands_failed"],
                }
            ),
            file=sys.stderr,
        )
        if result_out is not None:
            result_out["skip_reason"] = reason
        return False

    # F10: Byte-deterministic payload (no volatile wall-clock generated_at; manifest.json carries updated_at)
    newest_cert = max((e["not_before"] for e in entries if e.get("not_before")), default=None)
    payload = {
        "schema_version": 1,
        "watch_only": True,
        "lookback_days": days,
        "newest_cert_at": newest_cert,
        "tokens_ok": stats["tokens_ok"],
        "tokens_failed": stats["tokens_failed"],
        "tokens_skipped_budget": stats["tokens_skipped_budget"],
        "failed_tokens": stats["failed_tokens"],
        "skipped_tokens": stats["skipped_tokens"],
        "brands_ok": stats["brands_ok"],
        "brands_failed": stats["brands_failed"],
        "total": len(entries),
        "entries": entries,
    }
    dest = target_dist / ASSET_FILENAME
    write_gzip_bytes(dest, json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
    record_asset(
        assets,
        filename=ASSET_FILENAME,
        path=dest,
        source_url=CTLOGS_DEV_URL,
        license_tier="community-feeds",
        record_count=len(entries),
        category="phishing",
    )
    return True


def main() -> int:
    print("=== sync_brand_lookalikes: Public Thai Brand CT Lookalikes (watch-only) ===")
    ensure_dist()
    assets: dict[str, dict[str, Any]] = {}
    outcome: dict[str, Any] = {}
    ok = sync_thai_brand_lookalikes(assets, result_out=outcome)
    if ok:
        save_partial_manifest(assets, "sync-brand-lookalikes")
    print(f"Completed sync_brand_lookalikes: {len(assets)} asset(s) staged.")
    if ok:
        return 0
    return EXIT_EMPTY if outcome.get("skip_reason") == "empty_entries" else EXIT_SKIPPED


if __name__ == "__main__":
    sys.exit(main())
