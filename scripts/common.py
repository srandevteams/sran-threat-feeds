#!/usr/bin/env python3
"""Shared helpers for sran-threat-feeds GitHub Actions sync scripts (pure Python 3 stdlib)."""

from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import json
import os
import shutil
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

USER_AGENT = "SRAN-Threat-Feeds-Mirror/1.0 (+https://github.com/srandevteams/sran-threat-feeds)"
DIST_DIR = Path(os.environ.get("DIST_DIR", "dist")).resolve()
PARTIAL_MANIFEST = DIST_DIR / "manifest.partial.json"


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def ensure_dist() -> Path:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    return DIST_DIR


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def download_to_file(
    url: str,
    dest: Path,
    *,
    timeout: int = 90,
    retries: int = 3,
    headers: dict[str, str] | None = None,
) -> Path:
    """Stream-download URL to dest with retries and transparent HTTP gzip handling."""
    req_headers = {
        "User-Agent": USER_AGENT,
        "Accept-Encoding": "gzip",
    }
    if headers:
        req_headers.update(headers)

    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        tmp = dest.with_suffix(dest.suffix + f".tmp.{os.getpid()}")
        try:
            req = urllib.request.Request(url, headers=req_headers)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200)
                if status < 200 or status >= 300:
                    raise RuntimeError(f"HTTP {status} for {url}")
                content_encoding = (resp.headers.get("Content-Encoding") or "").lower()
                with tmp.open("wb") as out:
                    if content_encoding == "gzip":
                        with gzip.GzipFile(fileobj=resp) as gz:
                            shutil.copyfileobj(gz, out, length=256 * 1024)
                    else:
                        shutil.copyfileobj(resp, out, length=256 * 1024)
            tmp.replace(dest)
            return dest
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            if tmp.exists():
                tmp.unlink(missing_ok=True)
            if attempt < retries:
                time.sleep(min(2 * attempt, 8))
    raise RuntimeError(f"Failed downloading {url}: {last_err}")


def write_gzip_bytes(dest: Path, data: bytes) -> Path:
    """Write deterministic gzip bytes (mtime=0) atomically."""
    tmp = dest.with_suffix(dest.suffix + f".tmp.{os.getpid()}")
    try:
        with tmp.open("wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=6, mtime=0) as gz:
                gz.write(data)
        tmp.replace(dest)
        return dest
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def gzip_file(src: Path, dest: Path) -> Path:
    """Stream-compress a plain file into deterministic gzip (mtime=0)."""
    tmp = dest.with_suffix(dest.suffix + f".tmp.{os.getpid()}")
    try:
        with src.open("rb") as inp, tmp.open("wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=6, mtime=0) as gz:
                shutil.copyfileobj(inp, gz, length=256 * 1024)
        tmp.replace(dest)
        return dest
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def count_nonempty_lines(path: Path, *, skip_comments: bool = True) -> int:
    count = 0
    is_gz = path.suffix == ".gz"
    opener = gzip.open if is_gz else open
    with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            s = line.strip()
            if not s:
                continue
            if skip_comments and s.startswith("#"):
                continue
            count += 1
    return count


def record_asset(
    assets: dict[str, dict[str, Any]],
    *,
    filename: str,
    path: Path,
    source_url: str,
    license_tier: str,
    record_count: int,
    category: str,
) -> None:
    assets[filename] = {
        "filename": filename,
        "category": category,
        "license_tier": license_tier,
        "source_url": source_url,
        "sha256": sha256_file(path),
        "bytes": path.stat().st_size,
        "record_count": record_count,
        "updated_at": utc_now_iso(),
    }
    print(f"  [ok] {filename:<38} {record_count:>8} records  {path.stat().st_size:>10} bytes  ({license_tier})")


def save_partial_manifest(assets: dict[str, dict[str, Any]], workflow_name: str) -> Path:
    ensure_dist()
    payload = {
        "schema_version": 1,
        "workflow": workflow_name,
        "generated_at": utc_now_iso(),
        "assets": assets,
    }
    PARTIAL_MANIFEST.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return PARTIAL_MANIFEST


def mirror_plain_as_gz(
    assets: dict[str, dict[str, Any]],
    *,
    filename: str,
    url: str,
    license_tier: str,
    category: str,
    min_records: int = 1,
    timeout: int = 90,
) -> bool:
    """Download a plain text/csv/json feed, verify minimum record count, and save as .gz."""
    ensure_dist()
    with tempfile.TemporaryDirectory(prefix="sran-feed-") as td:
        raw_path = Path(td) / "raw"
        try:
            download_to_file(url, raw_path, timeout=timeout)
            # If upstream is already gzipped, count lines via gzip else plain
            with raw_path.open("rb") as fh:
                magic = fh.read(2)
            dest = DIST_DIR / filename
            if magic == b"\x1f\x8b":
                shutil.copyfile(raw_path, dest)
            else:
                gzip_file(raw_path, dest)
            cnt = count_nonempty_lines(dest, skip_comments=True)
            if cnt < min_records:
                dest.unlink(missing_ok=True)
                print(f"  [skip] {filename}: only {cnt} records (min {min_records})")
                return False
            record_asset(
                assets,
                filename=filename,
                path=dest,
                source_url=url,
                license_tier=license_tier,
                record_count=cnt,
                category=category,
            )
            return True
        except Exception as exc:  # noqa: BLE001
            print(f"  [warn] {filename} failed: {exc}")
            return False
