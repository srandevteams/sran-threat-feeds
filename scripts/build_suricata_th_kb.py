#!/usr/bin/env python3
"""
Build the compact bilingual (TH/EN) Suricata Threat Knowledge Base SQLite database
from `families_th.jsonl` and `signatures_th.jsonl`, compress it with gzip level 9,
and stage `dist/manifest.partial.json` for rolling release publishing.

Pure Python 3 standard library only.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from common import ensure_dist, sha256_file, utc_now_iso  # noqa: E402

DEFAULT_SOURCE_DIR = Path(r"D:\Workspaces\Office\DGX_G10\suricata-th-kb\data\output")
DEFAULT_OUTPUT_PATH = Path("dist/suricata-th-kb.sqlite.gz")
WORKFLOW_NAME = "manual-suricata-th-kb"
SCHEMA_VERSION = "1"
LICENSE_TIER = "clearly-licensed"
ASSET_CATEGORY = "ids-kb"

SCHEMA_SQL = """
CREATE TABLE kb_meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE families (
    family_id TEXT PRIMARY KEY,
    family_label TEXT,
    grouping_basis TEXT,
    rule_count INTEGER,
    max_severity TEXT,
    title_th TEXT,
    title_en TEXT,
    threat_type_th TEXT,
    threat_type_en TEXT,
    summary_th TEXT,
    summary_en TEXT,
    detection_overview_th TEXT,
    detection_overview_en TEXT,
    impact_th TEXT,
    impact_en TEXT,
    false_positive_th TEXT,
    false_positive_en TEXT,
    triage_steps_th TEXT,
    triage_steps_en TEXT,
    recommendations_th TEXT,
    recommendations_en TEXT,
    mitre_summary_th TEXT,
    mitre_summary_en TEXT,
    cve_ids TEXT,
    mitre_tactic_ids TEXT,
    mitre_technique_ids TEXT,
    keywords_bilingual TEXT
);

CREATE TABLE signatures (
    sid INTEGER PRIMARY KEY,
    family_id TEXT,
    msg TEXT,
    category TEXT,
    normalized_severity TEXT,
    title_th TEXT,
    title_en TEXT,
    summary_th TEXT,
    summary_en TEXT,
    detection_mechanism_th TEXT,
    detection_mechanism_en TEXT,
    specific_fp_note_th TEXT,
    specific_fp_note_en TEXT,
    cve_ids TEXT,
    mitre_technique_ids TEXT
);

CREATE INDEX idx_signatures_family ON signatures(family_id);

CREATE VIRTUAL TABLE families_fts USING fts5(
    family_id UNINDEXED,
    title_th,
    title_en,
    summary_th,
    summary_en,
    keywords_bilingual,
    cve_ids,
    mitre_technique_ids
);
"""

FAMILY_INSERT_SQL = """
INSERT INTO families (
    family_id,
    family_label,
    grouping_basis,
    rule_count,
    max_severity,
    title_th,
    title_en,
    threat_type_th,
    threat_type_en,
    summary_th,
    summary_en,
    detection_overview_th,
    detection_overview_en,
    impact_th,
    impact_en,
    false_positive_th,
    false_positive_en,
    triage_steps_th,
    triage_steps_en,
    recommendations_th,
    recommendations_en,
    mitre_summary_th,
    mitre_summary_en,
    cve_ids,
    mitre_tactic_ids,
    mitre_technique_ids,
    keywords_bilingual
) VALUES (
    ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
)
"""

FAMILY_FTS_INSERT_SQL = """
INSERT INTO families_fts (
    family_id,
    title_th,
    title_en,
    summary_th,
    summary_en,
    keywords_bilingual,
    cve_ids,
    mitre_technique_ids
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
"""

SIGNATURE_INSERT_SQL = """
INSERT INTO signatures (
    sid,
    family_id,
    msg,
    category,
    normalized_severity,
    title_th,
    title_en,
    summary_th,
    summary_en,
    detection_mechanism_th,
    detection_mechanism_en,
    specific_fp_note_th,
    specific_fp_note_en,
    cve_ids,
    mitre_technique_ids
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return str(value)


def _as_int(value: Any, *, field: str, line_no: int) -> int:
    if isinstance(value, bool) or value is None:
        raise ValueError(f"Line {line_no}: field '{field}' must be an integer, got {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        return int(value.strip())
    raise ValueError(f"Line {line_no}: field '{field}' must be an integer, got {value!r}")


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    if isinstance(value, str):
        s = value.strip()
        return [s] if s else []
    return [value]


def _compact_json_array(value: Any) -> str:
    return json.dumps(_as_list(value), ensure_ascii=False, separators=(",", ":"))


def _fts_join(value: Any) -> str:
    return " ".join(str(item).strip() for item in _as_list(value) if item is not None and str(item).strip())


def _iter_jsonl(path: Path):
    if not path.is_file():
        raise FileNotFoundError(f"Required input JSONL file not found: {path}")
    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path.name}:{line_no}: invalid JSON: {exc}") from exc
            if not isinstance(record, dict):
                raise ValueError(f"{path.name}:{line_no}: expected JSON object, got {type(record).__name__}")
            yield line_no, record


def _gzip_file_level9(src: Path, dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + f".tmp.{os.getpid()}")
    try:
        with src.open("rb") as inp, tmp.open("wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=0) as gz:
                shutil.copyfileobj(inp, gz, length=256 * 1024)
        tmp.replace(dest)
        return dest
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def build_kb(
    source_dir: Path,
    output_path: Path,
    *,
    built_at: str | None = None,
) -> dict[str, Any]:
    """Build SQLite KB from JSONL files, verify integrity, VACUUM, gzip level 9, and write manifest.partial.json."""
    source_dir = Path(source_dir)
    output_path = Path(output_path)
    families_jsonl = source_dir / "families_th.jsonl"
    signatures_jsonl = source_dir / "signatures_th.jsonl"

    if not source_dir.is_dir():
        raise FileNotFoundError(f"Source directory not found: {source_dir}")
    if not families_jsonl.is_file():
        raise FileNotFoundError(f"Missing families JSONL: {families_jsonl}")
    if not signatures_jsonl.is_file():
        raise FileNotFoundError(f"Missing signatures JSONL: {signatures_jsonl}")

    timestamp = built_at or utc_now_iso()
    if output_path.parent == Path("dist") or output_path.parent.name == "dist":
        ensure_dist()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    families_count = 0
    signatures_count = 0

    with tempfile.TemporaryDirectory(prefix="sran-suricata-kb-") as td:
        sqlite_path = Path(td) / "suricata-th-kb.sqlite"
        con = sqlite3.connect(str(sqlite_path))
        try:
            con.execute("PRAGMA page_size = 4096")
            con.execute("PRAGMA journal_mode = MEMORY")
            con.execute("PRAGMA synchronous = OFF")
            con.executescript(SCHEMA_SQL)

            with con:
                for line_no, rec in _iter_jsonl(families_jsonl):
                    family_id = _as_text(rec.get("family_id")).strip()
                    if not family_id:
                        raise ValueError(f"{families_jsonl.name}:{line_no}: missing non-empty 'family_id'")
                    rule_count_raw = rec.get("rule_count", 0)
                    rule_count = 0 if rule_count_raw is None else _as_int(rule_count_raw, field="rule_count", line_no=line_no)

                    title_th = _as_text(rec.get("title_th"))
                    title_en = _as_text(rec.get("title_en"))
                    summary_th = _as_text(rec.get("summary_th"))
                    summary_en = _as_text(rec.get("summary_en"))

                    con.execute(
                        FAMILY_INSERT_SQL,
                        (
                            family_id,
                            _as_text(rec.get("family_label")),
                            _as_text(rec.get("grouping_basis")),
                            rule_count,
                            _as_text(rec.get("max_severity")),
                            title_th,
                            title_en,
                            _as_text(rec.get("threat_type_th")),
                            _as_text(rec.get("threat_type_en")),
                            summary_th,
                            summary_en,
                            _as_text(rec.get("detection_overview_th")),
                            _as_text(rec.get("detection_overview_en")),
                            _as_text(rec.get("impact_th")),
                            _as_text(rec.get("impact_en")),
                            _as_text(rec.get("false_positive_th")),
                            _as_text(rec.get("false_positive_en")),
                            _compact_json_array(rec.get("triage_steps_th")),
                            _compact_json_array(rec.get("triage_steps_en")),
                            _compact_json_array(rec.get("recommendations_th")),
                            _compact_json_array(rec.get("recommendations_en")),
                            _as_text(rec.get("mitre_summary_th")),
                            _as_text(rec.get("mitre_summary_en")),
                            _compact_json_array(rec.get("cve_ids")),
                            _compact_json_array(rec.get("mitre_tactic_ids")),
                            _compact_json_array(rec.get("mitre_technique_ids")),
                            _compact_json_array(rec.get("keywords_bilingual")),
                        ),
                    )
                    con.execute(
                        FAMILY_FTS_INSERT_SQL,
                        (
                            family_id,
                            title_th,
                            title_en,
                            summary_th,
                            summary_en,
                            _fts_join(rec.get("keywords_bilingual")),
                            _fts_join(rec.get("cve_ids")),
                            _fts_join(rec.get("mitre_technique_ids")),
                        ),
                    )
                    families_count += 1

                for line_no, rec in _iter_jsonl(signatures_jsonl):
                    sid = _as_int(rec.get("sid"), field="sid", line_no=line_no)
                    con.execute(
                        SIGNATURE_INSERT_SQL,
                        (
                            sid,
                            _as_text(rec.get("family_id")).strip(),
                            _as_text(rec.get("msg")),
                            _as_text(rec.get("category")),
                            _as_text(rec.get("normalized_severity")),
                            _as_text(rec.get("title_th")),
                            _as_text(rec.get("title_en")),
                            _as_text(rec.get("summary_th")),
                            _as_text(rec.get("summary_en")),
                            _as_text(rec.get("detection_mechanism_th")),
                            _as_text(rec.get("detection_mechanism_en")),
                            _as_text(rec.get("specific_fp_note_th")),
                            _as_text(rec.get("specific_fp_note_en")),
                            _compact_json_array(rec.get("cve_ids")),
                            _compact_json_array(rec.get("mitre_technique_ids")),
                        ),
                    )
                    signatures_count += 1

                if families_count == 0:
                    raise ValueError(f"{families_jsonl.name}: contains 0 records")
                if signatures_count == 0:
                    raise ValueError(f"{signatures_jsonl.name}: contains 0 records")

                con.executemany(
                    "INSERT INTO kb_meta (key, value) VALUES (?, ?)",
                    [
                        ("schema_version", SCHEMA_VERSION),
                        ("built_at", timestamp),
                        ("families_count", str(families_count)),
                        ("signatures_count", str(signatures_count)),
                    ],
                )

            integrity_rows = con.execute("PRAGMA integrity_check").fetchall()
            if integrity_rows != [("ok",)]:
                raise RuntimeError(f"SQLite PRAGMA integrity_check failed: {integrity_rows!r}")

            con.execute("VACUUM")
        finally:
            con.close()

        uncompressed_bytes = sqlite_path.stat().st_size
        _gzip_file_level9(sqlite_path, output_path)

    compressed_bytes = output_path.stat().st_size
    digest = sha256_file(output_path)
    asset_name = output_path.name

    partial_manifest_path = output_path.parent / "manifest.partial.json"
    partial_payload = {
        "schema_version": 1,
        "workflow": WORKFLOW_NAME,
        "generated_at": timestamp,
        "assets": {
            asset_name: {
                "filename": asset_name,
                "category": ASSET_CATEGORY,
                "license_tier": LICENSE_TIER,
                "sha256": digest,
                "bytes": compressed_bytes,
                "records": signatures_count,
                "record_count": signatures_count,
                "families": families_count,
                "updated_at": timestamp,
            }
        },
    }
    partial_manifest_path.write_text(
        json.dumps(partial_payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    return {
        "families_count": families_count,
        "signatures_count": signatures_count,
        "uncompressed_bytes": uncompressed_bytes,
        "compressed_bytes": compressed_bytes,
        "sha256": digest,
        "output_path": str(output_path),
        "manifest_path": str(partial_manifest_path),
        "built_at": timestamp,
    }


def invoke_publish(dist_dir: Path) -> None:
    env = dict(os.environ)
    env["DIST_DIR"] = str(dist_dir.resolve())
    subprocess.run(
        [sys.executable, str(SCRIPT_DIR / "publish_release.py")],
        check=True,
        env=env,
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build compact bilingual Suricata Threat KB SQLite (.sqlite.gz) and manifest.partial.json."
    )
    parser.add_argument(
        "--source-dir",
        type=Path,
        default=DEFAULT_SOURCE_DIR,
        help=f"Directory containing families_th.jsonl and signatures_th.jsonl (default: {DEFAULT_SOURCE_DIR})",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT_PATH,
        help=f"Output gzipped SQLite path (default: {DEFAULT_OUTPUT_PATH})",
    )
    parser.add_argument(
        "--publish",
        action="store_true",
        default=False,
        help="Invoke publish_release.py after building (default: False).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    result = build_kb(args.source_dir, args.output)
    ratio = (
        (result["compressed_bytes"] / result["uncompressed_bytes"] * 100.0)
        if result["uncompressed_bytes"]
        else 0.0
    )
    print(f"Built Suricata TH/EN KB: {result['output_path']}")
    print(f"  families_count     : {result['families_count']:,}")
    print(f"  signatures_count   : {result['signatures_count']:,}")
    print(
        f"  uncompressed_bytes : {result['uncompressed_bytes']:,} "
        f"({result['uncompressed_bytes'] / (1024 * 1024):.2f} MiB)"
    )
    print(
        f"  compressed_bytes   : {result['compressed_bytes']:,} "
        f"({result['compressed_bytes'] / (1024 * 1024):.2f} MiB, {ratio:.1f}%)"
    )
    print(f"  sha256             : {result['sha256']}")
    print(f"  manifest.partial   : {result['manifest_path']}")

    if args.publish:
        print("Publishing via publish_release.py...")
        invoke_publish(Path(result["output_path"]).parent)

    return 0


if __name__ == "__main__":
    sys.exit(main())
