#!/usr/bin/env python3
"""Unit tests for Unified Central Feed Hub (manifest.json v2, registry.json, Suricata ET/Open, Nuclei)."""

from __future__ import annotations

import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import publish_release as pr  # noqa: E402
import sync_daily as sd  # noqa: E402
import sync_monthly as sm  # noqa: E402


def _make_tar_gz(dest: Path, files: dict[str, bytes]) -> Path:
    with tarfile.open(dest, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return dest


class RegistryValidationTest(unittest.TestCase):
    def test_repo_registry_json_is_valid_and_complete(self) -> None:
        reg = pr.load_registry(REPO_ROOT / "registry.json")
        self.assertIsNone(reg["mirror_base"])

        expected_endpoints = {
            "nvd_cve",
            "osv_querybatch",
            "osv_vulns",
            "msrc_updates",
            "msrc_cvrf",
            "first_epss",
            "crt_sh",
            "rdap_domain",
        }
        self.assertEqual(set(reg["endpoints"].keys()), expected_endpoints)
        for key, url in reg["endpoints"].items():
            self.assertTrue(url.startswith("https://"), f"{key} must be https://")

        rss_names = [item["name"] for item in reg["rss_sources"]]
        self.assertEqual(
            rss_names,
            ["The Hacker News", "BleepingComputer", "SecurityWeek", "ThaiCERT"],
        )
        for item in reg["rss_sources"]:
            self.assertTrue(item["url"].startswith("https://"))

    def test_accepts_valid_https_mirror_base(self) -> None:
        reg = pr.load_registry(REPO_ROOT / "registry.json")
        reg["mirror_base"] = "https://feeds.sran.example.org/latest"
        validated = pr.validate_registry(reg)
        self.assertEqual(validated["mirror_base"], "https://feeds.sran.example.org/latest")

    def test_rejects_http_private_loopback_and_credential_urls(self) -> None:
        bad_urls = [
            "http://example.com/feed",
            "ftp://example.com/feed",
            "https://127.0.0.1/feed",
            "https://127.0.0.2:8443/feed",
            "https://10.0.0.1/feed",
            "https://172.16.5.4/feed",
            "https://192.168.1.10/feed",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.64.0.1/feed",
            "https://0.0.0.0/feed",
            "https://[::1]/feed",
            "https://[::ffff:127.0.0.1]/feed",
            "https://[fc00::1]/feed",
            "https://[fe80::1]/feed",
            "https://localhost/feed",
            "https://mirror.local/feed",
            "https://mirror.internal/feed",
            "https://user:pass@example.com/feed",
            "https://example.com/has space",
            "",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    pr.validate_https_url(url, field="test")

    def test_rejects_malformed_registry_fields(self) -> None:
        base = pr.load_registry(REPO_ROOT / "registry.json")

        bad_mirror = dict(base, mirror_base="http://mirror.example.org")
        with self.assertRaises(ValueError):
            pr.validate_registry(bad_mirror)

        empty_endpoints = dict(base, endpoints={})
        with self.assertRaises(ValueError):
            pr.validate_registry(empty_endpoints)

        bad_endpoint_val = dict(base, endpoints=dict(base["endpoints"], nvd_cve=""))
        with self.assertRaises(ValueError):
            pr.validate_registry(bad_endpoint_val)

        empty_rss = dict(base, rss_sources=[])
        with self.assertRaises(ValueError):
            pr.validate_registry(empty_rss)

        bad_rss_name = dict(base, rss_sources=[{"name": "   ", "url": "https://example.com/rss"}])
        with self.assertRaises(ValueError):
            pr.validate_registry(bad_rss_name)

        bad_rss_url = dict(base, rss_sources=[{"name": "Feed", "url": "https://127.0.0.1/rss"}])
        with self.assertRaises(ValueError):
            pr.validate_registry(bad_rss_url)


class PublishReleaseV2Test(unittest.TestCase):
    def test_build_merged_manifest_v2_preserves_existing_assets(self) -> None:
        registry = pr.load_registry(REPO_ROOT / "registry.json")
        existing = {
            "schema_version": 1,
            "assets": {
                "ieee-oui.tsv.gz": {
                    "filename": "ieee-oui.tsv.gz",
                    "category": "inventory",
                    "license_tier": "clearly-licensed",
                    "sha256": "aaa",
                    "bytes": 123,
                    "record_count": 50000,
                }
            },
        }
        partial = {
            "workflow": "sync-daily",
            "assets": {
                "suricata-et-open.tar.gz": {
                    "filename": "suricata-et-open.tar.gz",
                    "category": "ids-rules",
                    "license_tier": "clearly-licensed",
                    "sha256": "bbb",
                    "bytes": 456,
                    "record_count": 40000,
                }
            },
        }

        merged = pr.build_merged_manifest(
            existing,
            partial,
            registry,
            repository="srandevteams/sran-threat-feeds",
            release_tag="latest",
            updated_at="2026-12-22T00:00:00Z",
        )
        self.assertEqual(merged["schema_version"], 2)
        self.assertIsNone(merged["mirror_base"])
        self.assertEqual(merged["endpoints"], registry["endpoints"])
        self.assertEqual(merged["rss_sources"], registry["rss_sources"])
        self.assertEqual(merged["asset_count"], 2)
        self.assertEqual(set(merged["assets"].keys()), {"ieee-oui.tsv.gz", "suricata-et-open.tar.gz"})
        self.assertEqual(merged["assets"]["ieee-oui.tsv.gz"]["sha256"], "aaa")

    def test_publish_main_fail_closed_on_missing_manifest(self) -> None:
        class FakeGhRes:
            def __init__(self, rc: int, stdout: str = "", stderr: str = "") -> None:
                self.returncode = rc
                self.stdout = stdout
                self.stderr = stderr

        def fake_gh(args: list[str], *, check: bool = True) -> FakeGhRes:
            if args[:2] == ["release", "view"] and "--json" in args:
                return FakeGhRes(0, stdout=json.dumps({"assets": [{"name": "cisa-kev.json.gz"}]}))
            return FakeGhRes(0)

        with tempfile.TemporaryDirectory(prefix="sran-pub-failclosed-") as td:
            dist = Path(td)
            partial_path = dist / "manifest.partial.json"
            (dist / "suricata-et-open.tar.gz").write_bytes(b"dummy")
            partial_path.write_text(
                json.dumps({"workflow": "sync-daily", "assets": {"suricata-et-open.tar.gz": {"sha256": "abc"}}}),
                encoding="utf-8",
            )
            with (
                mock.patch.object(pr, "DIST_DIR", dist),
                mock.patch.object(pr, "PARTIAL_MANIFEST", partial_path),
                mock.patch.object(pr, "run_gh", side_effect=fake_gh),
            ):
                with self.assertRaises(RuntimeError):
                    pr.main()

    def test_publish_main_writes_v2_manifest_and_uploads_prev_before_manifest(self) -> None:
        class FakeGhRes:
            def __init__(self, rc: int, stdout: str = "", stderr: str = "") -> None:
                self.returncode = rc
                self.stdout = stdout
                self.stderr = stderr

        uploaded_batches: list[list[str]] = []

        def fake_gh(args: list[str], *, check: bool = True) -> FakeGhRes:
            if args[:2] == ["release", "view"] and "--json" in args:
                return FakeGhRes(
                    0,
                    stdout=json.dumps({"assets": [{"name": "manifest.json"}, {"name": "ieee-oui.tsv.gz"}]}),
                )
            if args[:2] == ["release", "download"]:
                out_dir = Path(args[args.index("--dir") + 1])
                (out_dir / "manifest.json").write_text(
                    json.dumps({"schema_version": 1, "assets": {"ieee-oui.tsv.gz": {"sha256": "old"}}}),
                    encoding="utf-8",
                )
                return FakeGhRes(0)
            if args[:2] == ["release", "upload"]:
                uploaded_batches.append([Path(p).name for p in args[4:]])
                return FakeGhRes(0)
            return FakeGhRes(0)

        with tempfile.TemporaryDirectory(prefix="sran-pub-v2-") as td:
            dist = Path(td)
            partial_path = dist / "manifest.partial.json"
            (dist / "suricata-et-open.tar.gz").write_bytes(b"dummy")
            partial_path.write_text(
                json.dumps({"workflow": "sync-daily", "assets": {"suricata-et-open.tar.gz": {"sha256": "new"}}}),
                encoding="utf-8",
            )
            with (
                mock.patch.object(pr, "DIST_DIR", dist),
                mock.patch.object(pr, "PARTIAL_MANIFEST", partial_path),
                mock.patch.object(pr, "run_gh", side_effect=fake_gh),
            ):
                rc = pr.main()

            self.assertEqual(rc, 0)
            written = json.loads((dist / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(written["schema_version"], 2)
            self.assertIn("ieee-oui.tsv.gz", written["assets"])
            self.assertIn("suricata-et-open.tar.gz", written["assets"])
            self.assertEqual(len(uploaded_batches), 2)
            self.assertIn("manifest.prev.json", uploaded_batches[0])
            self.assertEqual(uploaded_batches[1], ["manifest.json"])


class SuricataAndNucleiVerificationTest(unittest.TestCase):
    def test_verify_suricata_et_open_tarball_valid_and_invalid(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sran-et-test-") as td:
            tdir = Path(td)
            rules_body = "\n".join(
                ["# Emerging Threats Open header"]
                + [f'alert tcp any any -> any any (msg:"ET Test {i}"; sid:{2000000 + i};)' for i in range(120)]
            ).encode("utf-8")
            good = _make_tar_gz(tdir / "good.tar.gz", {"rules/emerging-test.rules": rules_body})
            self.assertEqual(sd.verify_suricata_et_open_tarball(good), 120)

            not_gz = tdir / "plain.txt"
            not_gz.write_text("not a gzip", encoding="utf-8")
            with self.assertRaises(ValueError):
                sd.verify_suricata_et_open_tarball(not_gz)

            no_rules = _make_tar_gz(tdir / "norules.tar.gz", {"README.txt": b"hello"})
            with self.assertRaises(ValueError):
                sd.verify_suricata_et_open_tarball(no_rules)

            too_few = _make_tar_gz(
                tdir / "toofew.tar.gz",
                {"rules/small.rules": b"# comment only\nalert tcp any any -> any any (sid:1;)\n"},
            )
            with self.assertRaises(ValueError):
                sd.verify_suricata_et_open_tarball(too_few)

    def test_sync_suricata_et_open_stages_and_fails_soft(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sran-et-sync-") as td:
            tdir = Path(td)
            dist = tdir / "dist"
            rules_body = "\n".join(
                f'alert tcp any any -> any any (msg:"ET {i}"; sid:{2000000 + i};)' for i in range(105)
            ).encode("utf-8")
            sample = _make_tar_gz(tdir / "sample.tar.gz", {"rules/emerging-malware.rules": rules_body})

            def fake_download(_url: str, dest: Path, **_kwargs: object) -> Path:
                dest.write_bytes(sample.read_bytes())
                return dest

            assets: dict[str, dict[str, object]] = {}
            with (
                mock.patch.dict(os.environ, {"SURICATA_ET_OPEN_URL": "https://mirror.example.org/et.tar.gz"}),
                mock.patch.object(sd, "download_to_file", side_effect=fake_download),
            ):
                ok = sd.sync_suricata_et_open(assets, dist_dir=dist)

            self.assertTrue(ok)
            self.assertIn("suricata-et-open.tar.gz", assets)
            meta = assets["suricata-et-open.tar.gz"]
            self.assertEqual(meta["license_tier"], "clearly-licensed")
            self.assertEqual(meta["record_count"], 105)
            self.assertEqual(meta["source_url"], "https://mirror.example.org/et.tar.gz")
            self.assertTrue((dist / "suricata-et-open.tar.gz").is_file())

            # Fail-soft on download error
            assets_err: dict[str, dict[str, object]] = {}
            with mock.patch.object(sd, "download_to_file", side_effect=RuntimeError("HTTP 503")):
                ok_err = sd.sync_suricata_et_open(assets_err, dist_dir=dist)
            self.assertFalse(ok_err)
            self.assertEqual(assets_err, {})

    def test_verify_nuclei_templates_tarball_valid_and_invalid(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sran-nuclei-test-") as td:
            tdir = Path(td)
            files = {
                f"projectdiscovery-nuclei-templates-abc/http/cves/cve-2026-{i}.yaml": b"id: test\ninfo:\n  name: Test\n"
                for i in range(60)
            }
            files.update(
                {
                    f"projectdiscovery-nuclei-templates-abc/dns/check-{i}.yml": b"id: dns\n"
                    for i in range(50)
                }
            )
            good = _make_tar_gz(tdir / "nuclei.tar.gz", files)
            self.assertEqual(sm.verify_nuclei_templates_tarball(good), 110)

            not_gz = tdir / "bad.tar.gz"
            not_gz.write_bytes(b"corrupt")
            with self.assertRaises(ValueError):
                sm.verify_nuclei_templates_tarball(not_gz)

            too_few = _make_tar_gz(tdir / "few.tar.gz", {"tpl/one.yaml": b"id: one\n"})
            with self.assertRaises(ValueError):
                sm.verify_nuclei_templates_tarball(too_few)

    def test_sync_nuclei_templates_github_api_override_and_fail_soft(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sran-nuclei-sync-") as td:
            tdir = Path(td)
            dist = tdir / "dist"
            files = {f"nuclei-templates/http/t-{i}.yaml": b"id: t\n" for i in range(105)}
            sample = _make_tar_gz(tdir / "nuclei.tar.gz", files)

            def fake_download(url: str, dest: Path, **_kwargs: object) -> Path:
                if url == sm.NUCLEI_RELEASES_API_URL:
                    dest.write_text(
                        json.dumps({"tarball_url": "https://api.github.com/repos/projectdiscovery/nuclei-templates/tarball/v10.0.0"}),
                        encoding="utf-8",
                    )
                    return dest
                dest.write_bytes(sample.read_bytes())
                return dest

            assets: dict[str, dict[str, object]] = {}
            with (
                mock.patch.dict(os.environ, {"NUCLEI_TEMPLATES_URL": ""}, clear=False),
                mock.patch.object(sm, "download_to_file", side_effect=fake_download),
            ):
                ok = sm.sync_nuclei_templates(assets, dist_dir=dist)

            self.assertTrue(ok)
            self.assertIn("nuclei-community-templates.tar.gz", assets)
            meta = assets["nuclei-community-templates.tar.gz"]
            self.assertEqual(meta["license_tier"], "clearly-licensed")
            self.assertEqual(meta["record_count"], 105)
            self.assertTrue((dist / "nuclei-community-templates.tar.gz").is_file())

            # Env override skips GitHub API lookup
            seen_urls: list[str] = []

            def fake_override(url: str, dest: Path, **_kwargs: object) -> Path:
                seen_urls.append(url)
                dest.write_bytes(sample.read_bytes())
                return dest

            assets_ov: dict[str, dict[str, object]] = {}
            with (
                mock.patch.dict(os.environ, {"NUCLEI_TEMPLATES_URL": "https://mirror.example.org/nuclei.tar.gz"}),
                mock.patch.object(sm, "download_to_file", side_effect=fake_override),
            ):
                ok_ov = sm.sync_nuclei_templates(assets_ov, dist_dir=dist)
            self.assertTrue(ok_ov)
            self.assertEqual(seen_urls, ["https://mirror.example.org/nuclei.tar.gz"])

            # Fail-soft on API/download failure
            assets_err: dict[str, dict[str, object]] = {}
            with mock.patch.object(sm, "download_to_file", side_effect=RuntimeError("GitHub 403")):
                ok_err = sm.sync_nuclei_templates(assets_err, dist_dir=dist)
            self.assertFalse(ok_err)
            self.assertEqual(assets_err, {})


if __name__ == "__main__":
    unittest.main()
