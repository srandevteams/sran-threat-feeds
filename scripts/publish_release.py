#!/usr/bin/env python3
"""
Merge dist/manifest.partial.json into the existing `latest` rolling GitHub Release
manifest.json and upload updated assets atomically via `gh release`.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any

from common import DIST_DIR, PARTIAL_MANIFEST, utc_now_iso

REPO_ROOT = Path(__file__).resolve().parent.parent
REGISTRY_PATH = REPO_ROOT / "registry.json"
RELEASE_TAG = os.environ.get("RELEASE_TAG", "latest")
RELEASE_TITLE = "SRAN Threat & Security Feeds (Rolling Latest)"

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_ENDPOINT_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_DISALLOWED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".lan")
_DISALLOWED_HOSTS = frozenset({"localhost", "localhost.localdomain"})


def _check_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, *, field: str) -> None:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        _check_public_ip(ip.ipv4_mapped, field=field)
        return
    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET)
    ):
        raise ValueError(f"{field}: non-public IP address is not allowed ({ip})")


def validate_https_url(value: Any, *, field: str) -> str:
    """Strictly validate a public HTTPS URL (no http://, no credentials, no private/loopback hosts)."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field}: URL must be a non-empty string")
    if value != value.strip() or any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise ValueError(f"{field}: URL must not contain whitespace or control characters")
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"{field}: URL must use https:// scheme")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{field}: URL must not contain embedded credentials")
    host = parsed.hostname
    if not host:
        raise ValueError(f"{field}: URL must include a valid hostname")
    host_l = host.lower().rstrip(".")
    if host_l in _DISALLOWED_HOSTS or any(host_l.endswith(sfx) for sfx in _DISALLOWED_HOST_SUFFIXES):
        raise ValueError(f"{field}: local/internal hostname is not allowed ({host})")
    try:
        ip = ipaddress.ip_address(host_l)
    except ValueError:
        ip = None
    if ip is not None:
        _check_public_ip(ip, field=field)
    return value


def validate_registry(data: Any) -> dict[str, Any]:
    """Validate registry.json structure for manifest.json v2 emission."""
    if not isinstance(data, dict):
        raise ValueError("registry.json must be a JSON object")

    raw_mirror_base = data.get("mirror_base")
    if raw_mirror_base is None:
        mirror_base: str | None = None
    else:
        mirror_base = validate_https_url(raw_mirror_base, field="mirror_base")

    raw_endpoints = data.get("endpoints")
    if not isinstance(raw_endpoints, dict) or not raw_endpoints:
        raise ValueError("endpoints must be a non-empty JSON object")
    endpoints: dict[str, str] = {}
    for key, raw_url in raw_endpoints.items():
        if not isinstance(key, str) or not _ENDPOINT_KEY_RE.match(key):
            raise ValueError(f"endpoints: invalid endpoint key {key!r}")
        endpoints[key] = validate_https_url(raw_url, field=f"endpoints.{key}")

    raw_rss = data.get("rss_sources")
    if not isinstance(raw_rss, list) or not raw_rss:
        raise ValueError("rss_sources must be a non-empty list")
    rss_sources: list[dict[str, str]] = []
    for idx, item in enumerate(raw_rss):
        if not isinstance(item, dict):
            raise ValueError(f"rss_sources[{idx}]: entry must be a JSON object")
        name = item.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"rss_sources[{idx}].name: must be a non-empty string")
        url = validate_https_url(item.get("url"), field=f"rss_sources[{idx}].url")
        rss_sources.append({"name": name.strip(), "url": url})

    return {
        "mirror_base": mirror_base,
        "endpoints": endpoints,
        "rss_sources": rss_sources,
    }


def load_registry(path: Path | None = None) -> dict[str, Any]:
    reg_path = path or REGISTRY_PATH
    if not reg_path.is_file():
        raise RuntimeError(f"Refusing to publish: registry file not found at {reg_path}")
    data = json.loads(reg_path.read_text(encoding="utf-8"))
    return validate_registry(data)


def build_merged_manifest(
    existing: dict[str, Any],
    partial: dict[str, Any],
    registry: dict[str, Any],
    *,
    repository: str | None = None,
    release_tag: str | None = None,
    updated_at: str | None = None,
) -> dict[str, Any]:
    """Merge existing and newly staged assets into a manifest.json v2 payload."""
    validated_reg = validate_registry(registry)
    existing_assets: dict[str, dict[str, Any]] = dict(existing.get("assets", {}))
    new_assets: dict[str, dict[str, Any]] = dict(partial.get("assets", {}))
    merged_assets: dict[str, dict[str, Any]] = dict(existing_assets)
    merged_assets.update(new_assets)

    return {
        "schema_version": 2,
        "repository": repository or os.environ.get("GITHUB_REPOSITORY", "srandevteams/sran-threat-feeds"),
        "release_tag": release_tag or RELEASE_TAG,
        "updated_at": updated_at or utc_now_iso(),
        "last_workflow": partial.get("workflow", "manual"),
        "mirror_base": validated_reg["mirror_base"],
        "endpoints": dict(validated_reg["endpoints"]),
        "rss_sources": list(validated_reg["rss_sources"]),
        "asset_count": len(merged_assets),
        "assets": dict(sorted(merged_assets.items())),
    }


def run_gh(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        ["gh", *args],
        text=True,
        capture_output=True,
        check=False,
    )
    if check and res.returncode != 0:
        err_msg = (res.stderr or res.stdout or "").strip()
        if err_msg:
            print(f"gh {' '.join(args[:3])} stderr: {err_msg[:500]}", file=sys.stderr)
        raise subprocess.CalledProcessError(res.returncode, res.args, output=res.stdout, stderr=res.stderr)
    return res


def ensure_release_exists() -> bool:
    """Ensure the rolling release exists; returns True when newly created, False when already present."""
    res = run_gh(["release", "view", RELEASE_TAG], check=False)
    if res.returncode == 0:
        return False
    notes = (
        "Automated rolling release of pre-processed, SHA-256 verified threat intelligence, "
        "2-tier phishing lists, vulnerability catalogs (NVD/KEV/EPSS), IEEE OUI, and GeoLite2 feeds.\n\n"
        "Verify downloads using `manifest.json`. See `NOTICE.md` and `ATTRIBUTION.md` for upstream licenses."
    )
    run_gh(["release", "create", RELEASE_TAG, "--title", RELEASE_TITLE, "--notes", notes, "--latest"])
    print(f"Created rolling release tag '{RELEASE_TAG}'.")
    return True


def release_asset_names() -> set[str]:
    """Inspect release asset metadata and return the set of currently uploaded asset filenames."""
    res = run_gh(["release", "view", RELEASE_TAG, "--json", "assets"], check=True)
    data = json.loads(res.stdout or "{}")
    assets = data.get("assets")
    if not isinstance(assets, list):
        raise RuntimeError("Unexpected `gh release view --json assets` payload")
    return {str(a["name"]) for a in assets if isinstance(a, dict) and isinstance(a.get("name"), str)}


def _download_manifest_asset(asset_name: str, *, retries: int = 3) -> dict[str, Any]:
    last_err = ""
    for attempt in range(1, max(1, retries) + 1):
        with tempfile.TemporaryDirectory(prefix="sran-manifest-") as td:
            res = run_gh(
                ["release", "download", RELEASE_TAG, "--pattern", asset_name, "--dir", td],
                check=False,
            )
            mpath = Path(td) / asset_name
            if res.returncode == 0 and mpath.is_file():
                try:
                    data = json.loads(mpath.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and isinstance(data.get("assets"), dict):
                        return data
                    last_err = f"{asset_name} missing dict 'assets'"
                except Exception as exc:  # noqa: BLE001
                    last_err = f"JSON parse error: {exc}"
            else:
                last_err = (res.stderr or res.stdout or f"exit {res.returncode}").strip()[:300]
        if attempt < retries:
            time.sleep(min(2 * attempt, 6))
    raise RuntimeError(f"Refusing to publish: failed to download {asset_name} after {retries} attempts ({last_err})")


def load_existing_manifest(*, newly_created: bool = False, retries: int = 3) -> dict[str, Any]:
    """
    Download existing manifest.json from the rolling release.
    Fail-closed: only returns an empty manifest when the release was just created OR has zero assets.
    If manifest.json is missing on a non-empty release (e.g. interrupted previous upload), recovers from
    manifest.prev.json if present, otherwise refuses to publish so existing feeds are never wiped.
    """
    if newly_created:
        return {"schema_version": 1, "assets": {}}

    names = release_asset_names()
    if not names:
        return {"schema_version": 1, "assets": {}}
    if "manifest.json" in names:
        return _download_manifest_asset("manifest.json", retries=retries)
    if "manifest.prev.json" in names:
        print("manifest.json missing on non-empty release; recovering from manifest.prev.json...", file=sys.stderr)
        return _download_manifest_asset("manifest.prev.json", retries=retries)
    raise RuntimeError(
        f"Refusing to publish: release '{RELEASE_TAG}' has {len(names)} existing asset(s) but no manifest.json or manifest.prev.json"
    )


def upload_with_retries(files: list[str], *, retries: int = 3) -> None:
    last_exc: Exception | None = None
    for attempt in range(1, max(1, retries) + 1):
        try:
            run_gh(["release", "upload", RELEASE_TAG, "--clobber", *files])
            return
        except subprocess.CalledProcessError as exc:
            last_exc = exc
            if attempt < retries:
                time.sleep(min(2 * attempt, 6))
    assert last_exc is not None
    raise last_exc


def main() -> int:
    if not PARTIAL_MANIFEST.is_file():
        print("No manifest.partial.json found; nothing to publish.")
        return 0

    partial = json.loads(PARTIAL_MANIFEST.read_text(encoding="utf-8"))
    new_assets: dict[str, dict[str, Any]] = partial.get("assets", {})
    if not new_assets:
        print("Partial manifest has 0 assets; skipping release upload.")
        return 0

    registry = load_registry()
    newly_created = ensure_release_exists()
    existing = load_existing_manifest(newly_created=newly_created)
    existing_assets: dict[str, dict[str, Any]] = dict(existing.get("assets", {}))
    merged_manifest = build_merged_manifest(existing, partial, registry)
    merged_assets: dict[str, dict[str, Any]] = merged_manifest["assets"]

    manifest_path = DIST_DIR / "manifest.json"
    manifest_path.write_text(json.dumps(merged_manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    # Stage feed assets (+ backup of previous manifest when non-empty) FIRST, then upload manifest.json last with retries
    feed_files = [str(DIST_DIR / name) for name in sorted(new_assets.keys()) if (DIST_DIR / name).is_file()]
    if existing_assets:
        prev_path = DIST_DIR / "manifest.prev.json"
        prev_path.write_text(json.dumps(existing, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        feed_files.append(str(prev_path))

    if feed_files:
        print(f"Uploading {len(feed_files)} feed/backup file(s) to release '{RELEASE_TAG}'...")
        upload_with_retries(feed_files)

    print(f"Uploading manifest.json ({len(merged_assets)} assets) to release '{RELEASE_TAG}'...")
    upload_with_retries([str(manifest_path)])
    print("Release upload completed successfully.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
