#!/usr/bin/env python3
"""Unit tests for scripts/build_suricata_th_kb.py."""

from __future__ import annotations

import gzip
import hashlib
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import build_suricata_th_kb as kb  # noqa: E402


SAMPLE_FAMILIES = [
    {
        "family_id": "FAM-MAL-lumma-stealer",
        "family_label": "Malware Family: Lumma Stealer",
        "grouping_basis": "malware_family",
        "rule_count": 2,
        "sids": [2052537, 2052538],
        "max_severity": "Critical",
        "title_th": "Lumma Stealer มัลแวร์ - ตรวจจับ C2 และกิจกรรมการขโมยข้อมูล",
        "title_en": "Lumma Stealer Malware - C2 and Data Theft Activity Detection",
        "threat_type_th": "มัลแวร์ขโมยข้อมูล",
        "threat_type_en": "Information Stealer Malware",
        "summary_th": "มัลแวร์ขโมยข้อมูลรับรองและคุกกี้เบราว์เซอร์ผ่านการเชื่อมต่อ C2",
        "summary_en": "Steals credentials and browser cookies via C2 communications.",
        "detection_overview_th": "ตรวจจับคำขอ DNS และ HTTP ไปยังโดเมน C2",
        "detection_overview_en": "Detects DNS and HTTP requests to known C2 domains.",
        "impact_th": "เสี่ยงต่อการรั่วไหลของบัญชีผู้ใช้",
        "impact_en": "High risk of credential compromise.",
        "false_positive_th": "ระดับต่ำ อาจพบจาก DNS sinkhole",
        "false_positive_en": "Low; may trigger on DNS sinkhole traffic.",
        "triage_steps_th": ["ตรวจสอบ DNS log", "ตรวจกระบวนการบนเครื่องปลายทาง"],
        "triage_steps_en": ["Inspect DNS logs", "Inspect endpoint processes"],
        "recommendations_th": ["แยกเครื่องออกจากเครือข่าย", "รีเซ็ตรหัสผ่าน"],
        "recommendations_en": ["Isolate host", "Reset passwords"],
        "mitre_summary_th": "TA0011 - T1071, T1105",
        "mitre_summary_en": "TA0011 - T1071, T1105",
        "cve_ids": [],
        "mitre_tactic_ids": ["TA0011"],
        "mitre_technique_ids": ["T1071", "T1105"],
        "keywords_bilingual": ["Lumma Stealer", "ขโมยข้อมูล", "C2"],
    },
    {
        "family_id": "FAM-CVE-cve-2024-3094",
        "family_label": "Vulnerability Exploit: CVE-2024-3094",
        "grouping_basis": "cve",
        "rule_count": None,
        "max_severity": "High",
        "title_th": "CVE-2024-3094 ช่องโหว่แบ็กดอร์ XZ Utils",
        "title_en": "CVE-2024-3094 XZ Utils Backdoor Exploit",
        "threat_type_th": "ช่องโหว่ RCE",
        "threat_type_en": "Remote Code Execution",
        "summary_th": "การโจมตีช่องโหว่ SSH แบ็กดอร์",
        "summary_en": "Exploitation attempt targeting XZ Utils SSH backdoor.",
        "detection_overview_th": None,
        "detection_overview_en": None,
        "impact_th": "ผู้โจมตีสามารถรันคำสั่งระยะไกลได้",
        "impact_en": "Remote unauthenticated code execution.",
        "false_positive_th": "",
        "false_positive_en": "",
        "triage_steps_th": None,
        "triage_steps_en": [],
        "recommendations_th": ["อัปเดตแพ็กเกจ xz-utils"],
        "recommendations_en": ["Upgrade xz-utils package"],
        "mitre_summary_th": "T1195.002 Supply Chain Compromise",
        "mitre_summary_en": "T1195.002 Supply Chain Compromise",
        "cve_ids": ["CVE-2024-3094"],
        "mitre_tactic_ids": ["TA0001"],
        "mitre_technique_ids": ["T1195.002"],
        "keywords_bilingual": ["CVE-2024-3094", "XZ Utils", "แบ็กดอร์"],
    },
]

SAMPLE_SIGNATURES = [
    {
        "sid": 2052537,
        "family_id": "FAM-MAL-lumma-stealer",
        "msg": "ET MALWARE Lumma Stealer Related CnC Domain in DNS Lookup",
        "category": "ET MALWARE",
        "normalized_severity": "Critical",
        "title_th": "Lumma Stealer DNS C2 Lookup",
        "title_en": "Lumma Stealer DNS C2 Lookup",
        "summary_th": "ตรวจพบการค้นหาโดเมน C2 ของ Lumma Stealer",
        "summary_en": "Detects Lumma Stealer C2 DNS query.",
        "detection_mechanism_th": "ตรวจจับ DNS query",
        "detection_mechanism_en": "Inspects DNS query buffer",
        "specific_fp_note_th": "ตรวจว่าเป็น DNS sinkhole หรือไม่",
        "specific_fp_note_en": "Check if resolved by internal DNS sinkhole.",
        "cve_ids": [],
        "mitre_technique_ids": ["T1071"],
    },
    {
        "sid": 2052538,
        "family_id": "FAM-MAL-lumma-stealer",
        "msg": "ET MALWARE Lumma Stealer HTTP Exfil POST",
        "category": "ET MALWARE",
        "normalized_severity": "Critical",
        "title_th": "Lumma Stealer HTTP POST Exfil",
        "title_en": "Lumma Stealer HTTP POST Exfil",
        "summary_th": "ตรวจพบการส่งข้อมูลออกผ่าน HTTP POST",
        "summary_en": "Detects HTTP POST exfiltration.",
        "detection_mechanism_th": "ตรวจจับ HTTP request body",
        "detection_mechanism_en": "Inspects HTTP request body",
        "specific_fp_note_th": None,
        "specific_fp_note_en": None,
        "cve_ids": None,
        "mitre_technique_ids": ["T1071", "T1105"],
    },
    {
        "sid": 2099001,
        "family_id": "FAM-CVE-cve-2024-3094",
        "msg": "ET EXPLOIT XZ Utils Backdoor Attempt (CVE-2024-3094)",
        "category": "ET EXPLOIT",
        "normalized_severity": "High",
        "title_th": "ความพยายามโจมตี CVE-2024-3094",
        "title_en": "CVE-2024-3094 Exploit Attempt",
        "summary_th": "ตรวจจับทราฟฟิก SSH ที่เข้าข่ายแบ็กดอร์",
        "summary_en": "Detects SSH traffic matching backdoor signature.",
        "detection_mechanism_th": "TCP port 22 payload",
        "detection_mechanism_en": "TCP port 22 payload",
        "specific_fp_note_th": "แยกแยะจากเครื่องสแกนช่องโหว่",
        "specific_fp_note_en": "Exclude authorized vulnerability scanners.",
        "cve_ids": ["CVE-2024-3094"],
        "mitre_technique_ids": ["T1195.002"],
    },
]


def _write_jsonl(path: Path, records: list[dict[str, object]]) -> None:
    lines = [json.dumps(rec, ensure_ascii=False) for rec in records]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class SuricataThKbBuilderTest(unittest.TestCase):
    def test_build_kb_schema_normalization_fts5_integrity_gzip_and_manifest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sran-kb-test-") as td:
            root = Path(td)
            src_dir = root / "output"
            src_dir.mkdir()
            _write_jsonl(src_dir / "families_th.jsonl", SAMPLE_FAMILIES)
            _write_jsonl(src_dir / "signatures_th.jsonl", SAMPLE_SIGNATURES)

            out_gz = root / "dist" / "suricata-th-kb.sqlite.gz"
            result = kb.build_kb(src_dir, out_gz, built_at="2026-12-22T12:00:00Z")

            self.assertEqual(result["families_count"], 2)
            self.assertEqual(result["signatures_count"], 3)
            self.assertGreater(result["uncompressed_bytes"], 0)
            self.assertGreater(result["compressed_bytes"], 0)
            self.assertTrue(out_gz.is_file())

            # Verify gzip magic header and SHA-256
            gz_bytes = out_gz.read_bytes()
            self.assertEqual(gz_bytes[:2], b"\x1f\x8b")
            expected_sha = hashlib.sha256(gz_bytes).hexdigest()
            self.assertEqual(result["sha256"], expected_sha)
            self.assertEqual(result["compressed_bytes"], len(gz_bytes))

            # Verify manifest.partial.json
            manifest_path = out_gz.parent / "manifest.partial.json"
            self.assertTrue(manifest_path.is_file())
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["workflow"], "manual-suricata-th-kb")
            self.assertIn("suricata-th-kb.sqlite.gz", manifest["assets"])
            asset = manifest["assets"]["suricata-th-kb.sqlite.gz"]
            self.assertEqual(asset["sha256"], expected_sha)
            self.assertEqual(asset["bytes"], len(gz_bytes))
            self.assertEqual(asset["records"], 3)
            self.assertEqual(asset["families"], 2)
            self.assertEqual(asset["license_tier"], "clearly-licensed")
            self.assertEqual(asset["updated_at"], "2026-12-22T12:00:00Z")

            # Decompress SQLite and verify schema, data, FTS5, index, and PRAGMA integrity_check
            db_bytes = gzip.decompress(gz_bytes)
            self.assertEqual(len(db_bytes), result["uncompressed_bytes"])
            self.assertTrue(db_bytes.startswith(b"SQLite format 3\x00"))

            db_path = root / "decompressed.sqlite"
            db_path.write_bytes(db_bytes)
            con = sqlite3.connect(str(db_path))
            try:
                self.assertEqual(con.execute("PRAGMA integrity_check").fetchall(), [("ok",)])

                # kb_meta
                meta = dict(con.execute("SELECT key, value FROM kb_meta").fetchall())
                self.assertEqual(
                    meta,
                    {
                        "schema_version": "1",
                        "built_at": "2026-12-22T12:00:00Z",
                        "families_count": "2",
                        "signatures_count": "3",
                    },
                )

                # Exact columns on families
                fam_cols = [row[1] for row in con.execute("PRAGMA table_info(families)").fetchall()]
                self.assertEqual(
                    fam_cols,
                    [
                        "family_id",
                        "family_label",
                        "grouping_basis",
                        "rule_count",
                        "max_severity",
                        "title_th",
                        "title_en",
                        "threat_type_th",
                        "threat_type_en",
                        "summary_th",
                        "summary_en",
                        "detection_overview_th",
                        "detection_overview_en",
                        "impact_th",
                        "impact_en",
                        "false_positive_th",
                        "false_positive_en",
                        "triage_steps_th",
                        "triage_steps_en",
                        "recommendations_th",
                        "recommendations_en",
                        "mitre_summary_th",
                        "mitre_summary_en",
                        "cve_ids",
                        "mitre_tactic_ids",
                        "mitre_technique_ids",
                        "keywords_bilingual",
                    ],
                )

                # Exact columns on signatures + index
                sig_cols = [row[1] for row in con.execute("PRAGMA table_info(signatures)").fetchall()]
                self.assertEqual(
                    sig_cols,
                    [
                        "sid",
                        "family_id",
                        "msg",
                        "category",
                        "normalized_severity",
                        "title_th",
                        "title_en",
                        "summary_th",
                        "summary_en",
                        "detection_mechanism_th",
                        "detection_mechanism_en",
                        "specific_fp_note_th",
                        "specific_fp_note_en",
                        "cve_ids",
                        "mitre_technique_ids",
                    ],
                )
                indexes = [row[1] for row in con.execute("PRAGMA index_list(signatures)").fetchall()]
                self.assertIn("idx_signatures_family", indexes)

                # Verify compact JSON array serialization (no ASCII escaping, no spaces)
                row = con.execute(
                    "SELECT triage_steps_th, mitre_technique_ids, keywords_bilingual FROM families WHERE family_id = ?",
                    ("FAM-MAL-lumma-stealer",),
                ).fetchone()
                self.assertEqual(row[0], '["ตรวจสอบ DNS log","ตรวจกระบวนการบนเครื่องปลายทาง"]')
                self.assertEqual(row[1], '["T1071","T1105"]')
                self.assertEqual(row[2], '["Lumma Stealer","ขโมยข้อมูล","C2"]')

                # Verify None normalization
                row_null = con.execute(
                    "SELECT rule_count, detection_overview_th, triage_steps_th FROM families WHERE family_id = ?",
                    ("FAM-CVE-cve-2024-3094",),
                ).fetchone()
                self.assertEqual(row_null, (0, "", "[]"))

                sig_null = con.execute(
                    "SELECT specific_fp_note_th, cve_ids FROM signatures WHERE sid = ?",
                    (2052538,),
                ).fetchone()
                self.assertEqual(sig_null, ("", "[]"))

                # Verify FTS5 search (Thai, English, CVE, MITRE technique)
                fts_en = [
                    r[0]
                    for r in con.execute("SELECT family_id FROM families_fts WHERE families_fts MATCH 'Lumma'").fetchall()
                ]
                self.assertEqual(fts_en, ["FAM-MAL-lumma-stealer"])

                fts_th = [
                    r[0]
                    for r in con.execute("SELECT family_id FROM families_fts WHERE families_fts MATCH 'ขโมยข้อมูล'").fetchall()
                ]
                self.assertEqual(fts_th, ["FAM-MAL-lumma-stealer"])

                fts_cve = [
                    r[0]
                    for r in con.execute(
                        'SELECT family_id FROM families_fts WHERE families_fts MATCH \'"CVE-2024-3094"\''
                    ).fetchall()
                ]
                self.assertEqual(fts_cve, ["FAM-CVE-cve-2024-3094"])

                fts_mitre = [
                    r[0]
                    for r in con.execute("SELECT family_id FROM families_fts WHERE families_fts MATCH 'T1105'").fetchall()
                ]
                self.assertEqual(fts_mitre, ["FAM-MAL-lumma-stealer"])
            finally:
                con.close()

    def test_cli_publish_flag_is_opt_in(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sran-kb-cli-") as td:
            root = Path(td)
            src_dir = root / "output"
            src_dir.mkdir()
            _write_jsonl(src_dir / "families_th.jsonl", SAMPLE_FAMILIES)
            _write_jsonl(src_dir / "signatures_th.jsonl", SAMPLE_SIGNATURES)
            out_gz = root / "dist" / "suricata-th-kb.sqlite.gz"

            with mock.patch.object(kb, "invoke_publish") as mock_pub:
                rc = kb.main(["--source-dir", str(src_dir), "--output", str(out_gz)])
                self.assertEqual(rc, 0)
                mock_pub.assert_not_called()

            with mock.patch.object(kb, "invoke_publish") as mock_pub:
                rc = kb.main(["--source-dir", str(src_dir), "--output", str(out_gz), "--publish"])
                self.assertEqual(rc, 0)
                mock_pub.assert_called_once_with(out_gz.parent)

    def test_fail_closed_on_missing_or_empty_input(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sran-kb-err-") as td:
            root = Path(td)
            src_dir = root / "output"
            src_dir.mkdir()
            out_gz = root / "dist" / "suricata-th-kb.sqlite.gz"

            with self.assertRaises(FileNotFoundError):
                kb.build_kb(src_dir, out_gz)

            (src_dir / "families_th.jsonl").write_text("", encoding="utf-8")
            (src_dir / "signatures_th.jsonl").write_text("", encoding="utf-8")
            with self.assertRaises(ValueError):
                kb.build_kb(src_dir, out_gz)


if __name__ == "__main__":
    unittest.main()
