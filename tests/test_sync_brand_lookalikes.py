#!/usr/bin/env python3
"""Unit tests for Phase 3A Thai Brand Lookalike mirror (100% offline, stdlib unittest)."""

from __future__ import annotations

import datetime as dt
import gzip
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import common  # noqa: E402
import publish_release as pr  # noqa: E402
import sync_brand_lookalikes as sbl  # noqa: E402


class SyncBrandLookalikesTest(unittest.TestCase):
    def test_excludes_official_affiliates_homonyms_substring_collisions_and_shared_hosts(self) -> None:
        # Official & affiliate Thai roots
        for safe in (
            "kasikornbank.com",
            "online.kasikornbank.com",
            "kasikornasset.com",
            "kasikornsecurities.com",
            "kasikornline.com",
            "kasikornbank.com.vn",
            "kasikornfactory-equipment.com",
            "scb.co.th",
            "api.krungthai.com",
            "krungthai-axa.co.th",
            "krungthaixspring.com",
            "krungsrisecurities.com",
            "bualuang.co.th",
            "sites.google.com",
            "*.rd.go.th",
            "thaipost.net",
            "kbanknow.com",
            "truemoney.com.kh",
        ):
            self.assertTrue(sbl.is_safe_domain(safe), f"Expected safe: {safe}")

        # Boundary & short-token false-positive guards (F2)
        self.assertFalse(sbl.token_matches_domain("milkbank.com", "kbank"))
        self.assertFalse(sbl.token_matches_domain("silkbank.org", "kbank"))
        self.assertFalse(sbl.token_matches_domain("linkplus.io", "kplus"))
        self.assertFalse(sbl.token_matches_domain("myaistudio.com", "myais"))
        self.assertFalse(sbl.token_matches_domain("trueidea.net", "trueid"))
        self.assertFalse(sbl.token_matches_domain("kbank-news.com", "kbank"))  # no lure or risky TLD

        # Genuine brand phishing lures MUST match (including compound full brand names, R2-1)
        self.assertTrue(sbl.token_matches_domain("kbank-verify-otp.top", "kbank"))
        self.assertTrue(sbl.token_matches_domain("kbank-login.com", "kbank"))
        self.assertTrue(sbl.token_matches_domain("kasikornbank-verify.top", "kasikorn"))
        self.assertTrue(sbl.token_matches_domain("krungthaibank-login.com", "krungthai"))
        self.assertTrue(sbl.token_matches_domain("truemoneywallet-claim.xyz", "truemoney"))
        self.assertTrue(sbl.token_matches_domain("scbeasy-confirm.click", "scbeasy"))

    def test_collect_and_emit_byte_deterministic_gzip_and_manifest_sha256(self) -> None:
        now = dt.datetime(2026, 12, 13, 12, 0, 0, tzinfo=dt.timezone.utc)
        recent = (now - dt.timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S")
        stale = (now - dt.timedelta(days=45)).strftime("%Y-%m-%dT%H:%M:%S")

        def fake_fetcher(token: str) -> list[dict[str, str]]:
            if token == "kbank":
                return [
                    {
                        "name_value": "kasikornbank.com\n*.kbank.com\nmilkbank.com\nkbank-verify-otp.top\n*.kbank-login-secure.xyz",
                        "not_before": recent,
                        "issuer_name": "CN=R11, O=Let's Encrypt",
                    },
                    {
                        "name_value": "old-kbank-stale.top",
                        "not_before": stale,
                        "issuer_name": "CN=Old",
                    },
                    {
                        "name_value": "undated-kbank-login.top",
                        "not_before": "",
                        "issuer_name": "CN=Undated",
                    },
                ]
            if token == "scbeasy":
                return [
                    {
                        "name_value": "scbeasy.com\nscbeasy-confirm.click\nsites.google.com",
                        "not_before": recent,
                        "issuer_name": "CN=ZeroSSL",
                    }
                ]
            return []

        def fake_dns(domain: str) -> bool | None:
            return True if domain.endswith(".top") else False

        entries, stats = sbl.collect_brand_lookalikes(
            fetcher=fake_fetcher,
            dns_resolver=fake_dns,
            now=now,
            lookback_days=14,
            pause_seconds=0.0,
        )
        self.assertEqual(stats["tokens_failed"], 0)
        domains = [e["domain"] for e in entries]
        self.assertEqual(
            set(domains),
            {"kbank-verify-otp.top", "kbank-login-secure.xyz", "scbeasy-confirm.click"},
        )
        # Official, substring collision, undated, and stale rows strictly excluded
        for excluded in ("kasikornbank.com", "kbank.com", "milkbank.com", "scbeasy.com", "sites.google.com", "old-kbank-stale.top", "undated-kbank-login.top"):
            self.assertNotIn(excluded, domains)

        by_dom = {e["domain"]: e for e in entries}
        self.assertIs(by_dom["kbank-verify-otp.top"]["has_a"], True)
        self.assertIs(by_dom["scbeasy-confirm.click"]["has_a"], False)
        self.assertIsNone(by_dom["kbank-verify-otp.top"]["has_mx"])

        # F3 + F10: Verify fixed `now` prevents test rot AND two runs produce byte-identical gzip + SHA-256!
        with tempfile.TemporaryDirectory(prefix="sran-brand-test-") as td1, tempfile.TemporaryDirectory(prefix="sran-brand-test2-") as td2:
            a1: dict[str, dict[str, object]] = {}
            a2: dict[str, dict[str, object]] = {}
            ok1 = sbl.sync_thai_brand_lookalikes(a1, dist_dir=Path(td1), fetcher=fake_fetcher, dns_resolver=fake_dns, now=now, pause_seconds=0.0)
            ok2 = sbl.sync_thai_brand_lookalikes(a2, dist_dir=Path(td2), fetcher=fake_fetcher, dns_resolver=fake_dns, now=now, pause_seconds=0.0)
            self.assertTrue(ok1)
            self.assertTrue(ok2)

            gz1 = (Path(td1) / sbl.ASSET_FILENAME).read_bytes()
            gz2 = (Path(td2) / sbl.ASSET_FILENAME).read_bytes()
            self.assertEqual(gz1, gz2)
            self.assertEqual(a1[sbl.ASSET_FILENAME]["sha256"], common.sha256_file(Path(td1) / sbl.ASSET_FILENAME))
            self.assertEqual(a1[sbl.ASSET_FILENAME]["license_tier"], "community-feeds")

            decoded = json.loads(gzip.decompress(gz1).decode("utf-8"))
            self.assertEqual(decoded["schema_version"], 1)
            self.assertTrue(decoded["watch_only"])
            self.assertEqual(decoded["total"], 3)

    def test_partial_outage_skips_publish_to_preserve_previous_asset(self) -> None:
        now = dt.datetime(2026, 12, 13, 12, 0, 0, tzinfo=dt.timezone.utc)
        recent = (now - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S")

        def failing_fetcher(token: str) -> list[dict[str, str]]:
            if token == "kbank":
                return [{"name_value": "kbank-verify.top", "not_before": recent, "issuer_name": "LE"}]
            raise RuntimeError("crt.sh 503")

        with tempfile.TemporaryDirectory(prefix="sran-brand-fail-") as td:
            assets: dict[str, dict[str, object]] = {}
            ok = sbl.sync_thai_brand_lookalikes(assets, dist_dir=Path(td), fetcher=failing_fetcher, dns_resolver=None, now=now, pause_seconds=0.0)
            self.assertFalse(ok)
            self.assertEqual(assets, {})

    def test_circuit_breaker_single_brand_failure_idna_punycode_and_ipv6_resolver(self) -> None:
        now = dt.datetime(2026, 12, 13, 12, 0, 0, tzinfo=dt.timezone.utc)
        recent = (now - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S")

        # R2-9: Circuit breaker must stop calling fetcher after MAX_CONSECUTIVE_FAILURES
        calls = 0

        def always_fail(_token: str) -> list[dict[str, str]]:
            nonlocal calls
            calls += 1
            raise RuntimeError("crt.sh timeout")

        entries, stats = sbl.collect_brand_lookalikes(
            fetcher=always_fail,
            dns_resolver=None,
            now=now,
            pause_seconds=0.0,
        )
        self.assertEqual(entries, [])
        self.assertEqual(calls, sbl.MAX_CONSECUTIVE_FAILURES)
        self.assertGreater(len(stats["brands_failed"]), 0)
        # Circuit breaker skips MUST NOT be counted as budget skips
        self.assertEqual(stats["tokens_skipped_budget"], 0)

        # R2-9: Even if >=60% of tokens succeed, a single completely failed brand must abort publish
        def one_brand_fail(token: str) -> list[dict[str, str]]:
            if token in ("myais", "aisfibre"):
                raise RuntimeError("ais token 502")
            if token == "kasikorn":
                return [{"name_value": "kasikorn-verify.top", "not_before": recent, "issuer_name": "LE"}]
            return []

        with tempfile.TemporaryDirectory(prefix="sran-brand-onefail-") as td:
            assets: dict[str, dict[str, object]] = {}
            ok = sbl.sync_thai_brand_lookalikes(assets, dist_dir=Path(td), fetcher=one_brand_fail, dns_resolver=None, now=now, pause_seconds=0.0)
            self.assertFalse(ok)
            self.assertEqual(assets, {})

        # R2-5: Unicode IDN SAN normalizes to punycode and classifies as punycode with unicode_domain (non-TLD label)
        idn_norm = sbl.normalize_domain("kbank-verify-ไทย.top")
        self.assertIsNotNone(idn_norm)
        assert idn_norm is not None
        self.assertTrue(any(lbl.startswith("xn--") for lbl in idn_norm.split(".")[:-1]))
        self.assertEqual(sbl.classify_mutation(idn_norm), "punycode")
        self.assertEqual(sbl.decode_idna_display(idn_norm), "kbank-verify-ไทย.top")
        # Non-IDN TLD or mid-label xn-- should NOT misclassify as punycode
        self.assertEqual(sbl.classify_mutation("kbank-login.xn--o3cw4h"), "combosquat")

        # R2-4: default_dns_resolver uses AF_UNSPEC (IPv6 AAAA), returns False on EAI_NONAME, None on transient EAI_AGAIN
        from unittest import mock

        with mock.patch("socket.getaddrinfo", return_value=[(sbl.socket.AF_INET6, 1, 6, "", ("2001:db8::1", 0, 0, 0))]) as mocked_gai:
            self.assertIs(sbl.default_dns_resolver("ipv6-only.example"), True)
            _, kwargs = mocked_gai.call_args
            self.assertEqual(kwargs.get("family"), sbl.socket.AF_UNSPEC)
        with mock.patch("socket.getaddrinfo", side_effect=sbl.socket.gaierror(sbl.socket.EAI_NONAME, "nxdomain")):
            self.assertIs(sbl.default_dns_resolver("missing.example"), False)
        with mock.patch("socket.getaddrinfo", side_effect=sbl.socket.gaierror(sbl.socket.EAI_AGAIN, "servfail")):
            self.assertIsNone(sbl.default_dns_resolver("servfail.example"))

        # #2, #3, #4, #5 & #9: End-to-end IDN row, IDNA2008 deviation skip (ß), Katakana/slash & bidi rejection,
        # empty crt.sh response ValueError, full-outage reason classification, and stderr JSON parsing
        import contextlib
        import io

        self.assertIsNone(sbl.normalize_domain("kbank-straße.top"))
        # Crafted punycode labels with U+2044 (fraction slash), U+30CE (Katakana slash lookalike), and U+2066 (bidi isolate) must be rejected
        for deceptive in ("kbank\u2044verify.top", "kbank\u30ceverify.top", "kbank\u2066verify.top"):
            puny = deceptive.encode("idna").decode("ascii")
            self.assertIsNone(sbl.decode_idna_display(puny), f"Expected deceptive IDN rejected: {deceptive!r}")

        # #6/#3: Empty file from download_to_file must raise ValueError in fetch_crtsh_token
        def write_empty(_url: str, out_path: Path, **_kwargs: object) -> None:
            out_path.write_text("", encoding="utf-8")

        with mock.patch.object(sbl, "download_to_file", side_effect=write_empty):
            with self.assertRaises(ValueError):
                sbl.fetch_crtsh_token("kbank")

        # #4: Full outage must log reason == 'brands_failed' (NOT 'empty_entries')
        outage_err = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="sran-brand-outage-") as td, contextlib.redirect_stderr(outage_err):
            outage_assets: dict[str, dict[str, object]] = {}
            ok_outage = sbl.sync_thai_brand_lookalikes(outage_assets, dist_dir=Path(td), fetcher=always_fail, dns_resolver=None, now=now, pause_seconds=0.0)
            self.assertFalse(ok_outage)
        outage_events = [json.loads(line) for line in outage_err.getvalue().splitlines() if line.strip()]
        skip_ev = next((e for e in outage_events if e.get("event") == "publish_skipped"), None)
        self.assertIsNotNone(skip_ev)
        assert skip_ev is not None
        self.assertEqual(skip_ev.get("reason"), "brands_failed")

        def idn_and_err_fetcher(token: str) -> list[dict[str, str]]:
            if token == "kbank":
                return [{"name_value": "kbank-verify-ไทย.top", "not_before": recent, "issuer_name": "LE"}]
            if token == "myais":
                raise RuntimeError("transient 502")
            return []

        stderr_buf = io.StringIO()
        with contextlib.redirect_stderr(stderr_buf):
            idn_entries, _ = sbl.collect_brand_lookalikes(fetcher=idn_and_err_fetcher, dns_resolver=None, now=now, pause_seconds=0.0)
        self.assertEqual(len(idn_entries), 1)
        self.assertEqual(idn_entries[0]["mutation_kind"], "punycode")
        self.assertEqual(idn_entries[0].get("unicode_domain"), "kbank-verify-ไทย.top")

        warn_lines = [json.loads(line) for line in stderr_buf.getvalue().splitlines() if line.strip()]
        self.assertTrue(any(w.get("event") == "crtsh_token_failed" and w.get("token") == "myais" for w in warn_lines))

    def test_tail_token_rotation_budget_skip_counter_and_synced_saas_safe_roots(self) -> None:
        # Synced SaaS multi-tenant roots must be stripped, while DDNS bare apex is safe and attacker DDNS subdomains stay observable
        for saas in (
            "kbank-fake.myshopify.com",
            "kbank-fake.webflow.io",
            "kbank-fake.salesforce.com",
            "kbank-fake.zendesk.com",
            "kbank-fake.okta.com",
            "kbank-fake.azurestaticapps.net",
            "kbank-fake.onrender.com",
            "duckdns.org",
        ):
            self.assertTrue(sbl.is_safe_domain(saas), f"Expected safe root: {saas}")
        self.assertFalse(sbl.is_safe_domain("kbank-login.duckdns.org"))
        self.assertEqual(sbl.normalize_domain("kbank-login.duckdns.org"), "kbank-login.duckdns.org")

        # Stateless 6-hour time-slot stride-7 rotation: Round 0 fixed first, tail rotates rapidly across slots
        brand_count = len(sbl.THAI_BRANDS)
        t0 = dt.datetime(2026, 12, 13, 0, 0, 0, tzinfo=dt.timezone.utc)
        t1 = dt.datetime(2026, 12, 13, 6, 0, 0, tzinfo=dt.timezone.utc)
        t2 = dt.datetime(2026, 12, 13, 12, 0, 0, tzinfo=dt.timezone.utc)
        sched0 = sbl.build_token_schedule(t0)
        sched1 = sbl.build_token_schedule(t1)
        sched2 = sbl.build_token_schedule(t2)

        self.assertEqual(sched0[:brand_count], sched1[:brand_count])
        self.assertEqual(sched0[:brand_count], sched2[:brand_count])
        self.assertEqual(set(sched0), set(sched1))
        self.assertNotEqual(sched0[brand_count:], sched1[brand_count:])
        # All 20 tail tokens are covered within 3 slots when taking 8 tail tokens/slot
        covered = set(sched0[brand_count : brand_count + 8]) | set(sched1[brand_count : brand_count + 8]) | set(sched2[brand_count : brand_count + 8])
        self.assertEqual(covered, set(sched0[brand_count:]))

        # Dynamic fallback promotion: when a primary token fails (myais), its fallback (aisfibre) runs right after Round 0
        seen_order: list[str] = []

        def ais_primary_fails(token: str) -> list[dict[str, str]]:
            seen_order.append(token)
            if token == "myais":
                raise RuntimeError("transient 502")
            return []

        sbl.collect_brand_lookalikes(fetcher=ais_primary_fails, dns_resolver=None, now=t1, pause_seconds=0.0)
        self.assertEqual(seen_order[brand_count], "aisfibre")

        # Slot-invariant deterministic brand attribution + byte-identical gzip across two slots with reversed token order (F2)
        self.assertLess(sched0.index(("krungthai", "paotang")), sched0.index(("gov_th", "thaigov")))
        self.assertLess(sched2.index(("gov_th", "thaigov")), sched2.index(("krungthai", "paotang")))
        recent = (t0 - dt.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S")

        def overlap_fetcher(token: str) -> list[dict[str, str]]:
            if token in ("paotang", "thaigov"):
                return [{"name_value": "paotang-thaigov.top", "not_before": recent, "issuer_name": "LE"}]
            return []

        with tempfile.TemporaryDirectory(prefix="sran-slot0-") as td0, tempfile.TemporaryDirectory(prefix="sran-slot2-") as td2:
            a0: dict[str, dict[str, object]] = {}
            a2: dict[str, dict[str, object]] = {}
            self.assertTrue(sbl.sync_thai_brand_lookalikes(a0, dist_dir=Path(td0), fetcher=overlap_fetcher, dns_resolver=None, now=t0, pause_seconds=0.0))
            self.assertTrue(sbl.sync_thai_brand_lookalikes(a2, dist_dir=Path(td2), fetcher=overlap_fetcher, dns_resolver=None, now=t2, pause_seconds=0.0))
            b0 = (Path(td0) / sbl.ASSET_FILENAME).read_bytes()
            b2 = (Path(td2) / sbl.ASSET_FILENAME).read_bytes()
            self.assertEqual(b0, b2)
            dec0 = json.loads(gzip.decompress(b0).decode("utf-8"))
            self.assertEqual(dec0["entries"][0]["brand"], "krungthai")
            self.assertEqual(dec0["tokens_skipped_budget"], 0)
            self.assertEqual(dec0["failed_tokens"], [])
            self.assertEqual(dec0["skipped_tokens"], [])

        # Default fetch_crtsh_token passes bounded timeout, retries, deadline & max_bytes to download_to_file
        from unittest import mock
        import contextlib
        import io

        dl_calls: list[dict[str, object]] = []

        def fake_download(_url: str, out_path: Path, **kwargs: object) -> Path:
            dl_calls.append(dict(kwargs))
            out_path.write_text("[]", encoding="utf-8")
            return out_path

        clock_dl = [0.0]

        def step_clock() -> float:
            val = clock_dl[0]
            clock_dl[0] += 2.0
            return val

        stderr_buf = io.StringIO()
        with mock.patch.object(sbl, "download_to_file", side_effect=fake_download), mock.patch(
            "sync_brand_lookalikes.time.monotonic", side_effect=step_clock
        ), contextlib.redirect_stderr(stderr_buf):
            _, stats = sbl.collect_brand_lookalikes(
                dns_resolver=None,
                now=t0,
                pause_seconds=0.0,
                total_budget_seconds=10.0,
            )
        self.assertGreater(len(dl_calls), 0)
        self.assertEqual(dl_calls[0]["max_bytes"], sbl.MAX_CRT_RESPONSE_BYTES)
        self.assertIsNotNone(dl_calls[0]["deadline"])
        self.assertEqual(dl_calls[0]["retries"], 1)  # rem < 40s caps retries to 1
        self.assertGreater(stats["tokens_skipped_budget"], 0)
        self.assertEqual(len(stats["skipped_tokens"]), stats["tokens_skipped_budget"])
        self.assertEqual(stats["tokens_failed"], stats["tokens_skipped_budget"])
        events = [json.loads(line) for line in stderr_buf.getvalue().splitlines() if line.strip()]
        self.assertTrue(any(e.get("event") == "budget_exhausted" for e in events))

        # common.download_to_file enforces streaming max_bytes (plain & gzip), gzip deadline, and Content-Length truncation
        class ChunkedResp:
            status = 200

            def __init__(self, chunks: list[bytes], headers: dict[str, str]) -> None:
                self._chunks = list(chunks)
                self.headers = headers

            def read1(self, _n: int) -> bytes:
                return self._chunks.pop(0) if self._chunks else b""

            def __enter__(self) -> ChunkedResp:
                return self

            def __exit__(self, *_a: object) -> None:
                return None

        gz_huge = gzip.compress(b"a" * 4096)
        with tempfile.TemporaryDirectory(prefix="sran-dl-cap-") as td:
            with mock.patch("urllib.request.urlopen", return_value=ChunkedResp([b"x" * 2048], {"Content-Encoding": ""})):
                with self.assertRaises(ValueError):
                    common.download_to_file("https://example.test/huge", Path(td) / "out.json", retries=1, max_bytes=1024)
            with mock.patch("urllib.request.urlopen", return_value=ChunkedResp([gz_huge[:20], gz_huge[20:]], {"Content-Encoding": "gzip"})):
                with self.assertRaises(ValueError):
                    common.download_to_file("https://example.test/gz-huge", Path(td) / "gz.json", retries=1, max_bytes=1024)
            # Slow gzip trickle exceeding deadline raises RuntimeError(TimeoutError) cleanly
            slow_ticks = [0.0, 0.0, 0.5, 5.0]
            with mock.patch("urllib.request.urlopen", return_value=ChunkedResp([gz_huge[:10], gz_huge[10:]], {"Content-Encoding": "gzip"})), mock.patch(
                "common.time.monotonic", side_effect=lambda: slow_ticks.pop(0) if slow_ticks else 10.0
            ):
                with self.assertRaises(RuntimeError):
                    common.download_to_file("https://example.test/gz-slow", Path(td) / "slow.json", retries=1, deadline=1.0)
            # Truncated uncompressed response vs Content-Length is rejected
            with mock.patch("urllib.request.urlopen", return_value=ChunkedResp([b"abc"], {"Content-Encoding": "", "Content-Length": "100"})):
                with self.assertRaises(RuntimeError):
                    common.download_to_file("https://example.test/trunc", Path(td) / "trunc.txt", retries=1)
            # Truncated gzip stream (missing trailer / EOF) is rejected
            with mock.patch("urllib.request.urlopen", return_value=ChunkedResp([gz_huge[:-8]], {"Content-Encoding": "gzip"})):
                with self.assertRaises(RuntimeError):
                    common.download_to_file("https://example.test/gz-trunc", Path(td) / "gz-trunc.txt", retries=1)
            # Retry backoff sleeps follow 3s, 6s exponential schedule for retries=3
            retry_sleeps: list[float] = []
            with mock.patch("urllib.request.urlopen", side_effect=OSError("502")), mock.patch(
                "common.time.sleep", side_effect=retry_sleeps.append
            ):
                with self.assertRaises(RuntimeError):
                    common.download_to_file("https://example.test/retry", Path(td) / "retry.txt", retries=3)
            self.assertEqual(retry_sleeps, [3.0, 6.0])

        # publish_release.load_existing_manifest: fail-closed on download error, fail-closed on missing manifest in non-empty release (F1),
        # and automatic recovery from manifest.prev.json / transient retry
        class FakeGhRes:
            def __init__(self, rc: int, stdout: str = "", stderr: str = "") -> None:
                self.returncode = rc
                self.stdout = stdout
                self.stderr = stderr

        def fake_gh_download_fail(args: list[str], *, check: bool = True) -> FakeGhRes:
            if args[:2] == ["release", "view"] and "--json" in args:
                return FakeGhRes(0, stdout=json.dumps({"assets": [{"name": "manifest.json"}, {"name": "ieee-oui.tsv.gz"}]}))
            return FakeGhRes(1, stderr="HTTP 502 Bad Gateway")

        with mock.patch.object(pr, "run_gh", side_effect=fake_gh_download_fail), mock.patch("publish_release.time.sleep"):
            with self.assertRaises(RuntimeError):
                pr.load_existing_manifest(newly_created=False, retries=2)

        def fake_gh_missing_manifest(args: list[str], *, check: bool = True) -> FakeGhRes:
            return FakeGhRes(0, stdout=json.dumps({"assets": [{"name": "ieee-oui.tsv.gz"}]}))

        with mock.patch.object(pr, "run_gh", side_effect=fake_gh_missing_manifest):
            with self.assertRaises(RuntimeError):
                pr.load_existing_manifest(newly_created=False, retries=2)

        dl_attempts = 0

        def fake_gh_recover_prev(args: list[str], *, check: bool = True) -> FakeGhRes:
            nonlocal dl_attempts
            if args[:2] == ["release", "view"] and "--json" in args:
                return FakeGhRes(0, stdout=json.dumps({"assets": [{"name": "ieee-oui.tsv.gz"}, {"name": "manifest.prev.json"}]}))
            dl_attempts += 1
            if dl_attempts == 1:
                return FakeGhRes(1, stderr="transient 503")
            out_dir = Path(args[args.index("--dir") + 1])
            (out_dir / "manifest.prev.json").write_text(json.dumps({"schema_version": 1, "assets": {"ieee-oui.tsv.gz": {"sha256": "abc"}}}), encoding="utf-8")
            return FakeGhRes(0)

        with mock.patch.object(pr, "run_gh", side_effect=fake_gh_recover_prev), mock.patch("publish_release.time.sleep"):
            recovered = pr.load_existing_manifest(newly_created=False, retries=2)
        self.assertEqual(dl_attempts, 2)
        self.assertIn("ieee-oui.tsv.gz", recovered["assets"])

    def test_adaptive_cooldown_backoff_on_consecutive_crtsh_failures(self) -> None:
        from unittest import mock

        now = dt.datetime(2026, 12, 14, 0, 0, 0, tzinfo=dt.timezone.utc)
        sleeps: list[float] = []

        def always_502(_token: str) -> list[dict[str, str]]:
            raise RuntimeError("HTTP Error 502: Bad Gateway")

        with mock.patch("sync_brand_lookalikes.time.sleep", side_effect=sleeps.append):
            _, stats = sbl.collect_brand_lookalikes(
                fetcher=always_502,
                dns_resolver=None,
                now=now,
                pause_seconds=2.0,
                total_budget_seconds=600.0,
            )

        # 5 consecutive failures -> 4 adaptive cooldown sleeps (4s, 8s, 16s, 16s), then circuit breaker trips
        self.assertEqual(sleeps, [4.0, 8.0, 16.0, 16.0])
        self.assertEqual(stats["tokens_ok"], 0)
        self.assertGreater(len(stats["brands_failed"]), 0)

        # Default lookback window is 30 days
        with mock.patch.dict("os.environ", {}, clear=False):
            import os as _os

            _os.environ.pop("BRAND_CT_LOOKBACK_DAYS", None)
            self.assertEqual(sbl.resolve_lookback_days(), 30)

        # main() returns literal 0 when staged, 75 when crt.sh degraded, and 76 when empty_entries
        def fake_skip_outage(_assets: dict[str, object], *, result_out: dict[str, object] | None = None) -> bool:
            if result_out is not None:
                result_out["skip_reason"] = "brands_failed"
            return False

        def fake_skip_empty(_assets: dict[str, object], *, result_out: dict[str, object] | None = None) -> bool:
            if result_out is not None:
                result_out["skip_reason"] = "empty_entries"
            return False

        with mock.patch.object(sbl, "ensure_dist"), mock.patch.object(sbl, "save_partial_manifest") as mock_save, mock.patch.object(
            sbl, "sync_thai_brand_lookalikes", side_effect=fake_skip_outage
        ):
            self.assertEqual(sbl.main(), 75)
            mock_save.assert_not_called()

        with mock.patch.object(sbl, "ensure_dist"), mock.patch.object(sbl, "save_partial_manifest") as mock_save, mock.patch.object(
            sbl, "sync_thai_brand_lookalikes", side_effect=fake_skip_empty
        ):
            self.assertEqual(sbl.main(), 76)
            mock_save.assert_not_called()

        with mock.patch.object(sbl, "ensure_dist"), mock.patch.object(sbl, "save_partial_manifest") as mock_save, mock.patch.object(
            sbl, "sync_thai_brand_lookalikes", return_value=True
        ):
            self.assertEqual(sbl.main(), 0)
            mock_save.assert_called_once()

        # Real sync_thai_brand_lookalikes() populates result_out["skip_reason"] for both empty_entries and brands_failed
        with tempfile.TemporaryDirectory(prefix="sran-empty-out-") as td:
            out_empty: dict[str, object] = {}
            ok_empty = sbl.sync_thai_brand_lookalikes(
                {}, dist_dir=Path(td), fetcher=lambda _t: [], dns_resolver=None, now=now, pause_seconds=0.0, result_out=out_empty
            )
            self.assertFalse(ok_empty)
            self.assertEqual(out_empty.get("skip_reason"), "empty_entries")

            out_fail: dict[str, object] = {}
            ok_fail = sbl.sync_thai_brand_lookalikes(
                {}, dist_dir=Path(td), fetcher=always_502, dns_resolver=None, now=now, pause_seconds=0.0, result_out=out_fail
            )
            self.assertFalse(ok_fail)
            self.assertEqual(out_fail.get("skip_reason"), "brands_failed")

        # Workflow contract: sync-vuln.yml branches cleanly on 75), 76), and *)
        import re as _re

        wf_text = (Path(__file__).resolve().parent.parent / ".github" / "workflows" / "sync-vuln.yml").read_text(encoding="utf-8")
        m75 = _re.search(r"75\)(.*?);;", wf_text, _re.DOTALL)
        m76 = _re.search(r"76\)(.*?);;", wf_text, _re.DOTALL)
        mstar = _re.search(r"\*\)(.*?);;", wf_text, _re.DOTALL)
        self.assertIsNotNone(m75)
        self.assertIsNotNone(m76)
        self.assertIsNotNone(mstar)
        assert m75 and m76 and mstar
        self.assertIn("staged=false", m75.group(1))
        self.assertIn("::notice", m75.group(1))
        self.assertIn("staged=false", m76.group(1))
        self.assertIn("::warning", m76.group(1))
        self.assertIn("::error", mstar.group(1))
        self.assertIn('exit "$rc"', mstar.group(1))

        # Full-budget fetch_ct_token passes 15s/2-retry to ctlogs.dev primary, and falls back to crt.sh (35s/3-retry) on failure
        dl_calls: list[dict[str, object]] = []

        def fake_dl(url: str, out_path: Path, **kwargs: object) -> Path:
            dl_calls.append({"url": url, **kwargs})
            out_path.write_text('{"rows":[]}' if "ctlogs.dev" in url else "[]", encoding="utf-8")
            return out_path

        with mock.patch.object(sbl, "download_to_file", side_effect=fake_dl):
            sbl.collect_brand_lookalikes(dns_resolver=None, now=now, pause_seconds=0.0, total_budget_seconds=660.0)
        self.assertGreater(len(dl_calls), 0)
        self.assertIn("ctlogs.dev", str(dl_calls[0]["url"]))
        self.assertEqual(dl_calls[0]["timeout"], 15)
        self.assertEqual(dl_calls[0]["retries"], 2)

        # ctlogs.dev row normalization + error/unparseable-schema rejection + 2-strike primary bypass
        def fake_ctlogs_ok(_url: str, out_path: Path, **_kwargs: object) -> Path:
            out_path.write_text(
                json.dumps(
                    {
                        "rows": [
                            {
                                "domains": ["kbank-verify-otp.top", "www.kbank-verify-otp.top"],
                                "subject_cn": "kbank-verify-otp.top",
                                "issuer": "Let's Encrypt",
                                "not_before": "2026-12-10T00:00:00Z",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            return out_path

        with mock.patch.object(sbl, "download_to_file", side_effect=fake_ctlogs_ok):
            norm_rows = sbl.fetch_ctlogs_token("kbank")
        self.assertEqual(len(norm_rows), 1)
        self.assertIn("kbank-verify-otp.top", norm_rows[0]["name_value"])
        self.assertEqual(norm_rows[0]["issuer_name"], "Let's Encrypt")

        def fake_ctlogs_err(_url: str, out_path: Path, **_kwargs: object) -> Path:
            out_path.write_text(json.dumps({"rows": [], "error": "rate_limited"}), encoding="utf-8")
            return out_path

        with mock.patch.object(sbl, "download_to_file", side_effect=fake_ctlogs_err):
            with self.assertRaises(ValueError):
                sbl.fetch_ctlogs_token("kbank")

        def fake_ctlogs_bad_schema(_url: str, out_path: Path, **_kwargs: object) -> Path:
            out_path.write_text(json.dumps({"rows": [{"renamed_field": "x"}]}), encoding="utf-8")
            return out_path

        with mock.patch.object(sbl, "download_to_file", side_effect=fake_ctlogs_bad_schema):
            with self.assertRaises(ValueError):
                sbl.fetch_ctlogs_token("kbank")

        fallback_calls: list[dict[str, object]] = []

        def fake_primary_fail_fallback_ok(url: str, out_path: Path, **kwargs: object) -> Path:
            fallback_calls.append({"url": url, **kwargs})
            if "ctlogs.dev" in url:
                raise RuntimeError("ctlogs.dev 503")
            out_path.write_text(json.dumps([{"name_value": "kbank-login.top", "not_before": "2026-12-10T00:00:00"}]), encoding="utf-8")
            return out_path

        pstate: dict[str, int] = {"consecutive_failures": 0}
        with mock.patch.object(sbl, "download_to_file", side_effect=fake_primary_fail_fallback_ok):
            fb_rows = sbl.fetch_ct_token("kbank", timeout=35, retries=3, primary_state=pstate)
            sbl.fetch_ct_token("kbank", timeout=35, retries=3, primary_state=pstate)
            # 3rd call must bypass ctlogs.dev completely (2-strike primary breaker)
            sbl.fetch_ct_token("kbank", timeout=35, retries=3, primary_state=pstate)
        self.assertEqual(len(fb_rows), 1)
        ctlogs_attempts = [c for c in fallback_calls if "ctlogs.dev" in str(c["url"])]
        crtsh_attempts = [c for c in fallback_calls if "crt.sh" in str(c["url"])]
        self.assertEqual(len(ctlogs_attempts), 2)
        self.assertEqual(len(crtsh_attempts), 3)
        self.assertEqual(crtsh_attempts[0]["timeout"], 35)
        self.assertEqual(crtsh_attempts[0]["retries"], 3)

    def test_sync_vuln_nvd_fail_closed_on_partial_pagination(self) -> None:
        import contextlib
        import io
        from unittest import mock
        import urllib.parse
        import sync_vuln as sv

        # Page 2 failure after 60 CVEs on page 1 MUST NOT publish a partial NVD asset
        def fake_nvd_page2_fails(url: str, out_path: Path, **_kwargs: object) -> Path:
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            start = int(qs.get("startIndex", ["0"])[0])
            if start == 0:
                out_path.write_text(
                    json.dumps({"totalResults": 120, "vulnerabilities": [{"cve": {"id": f"CVE-2026-{i}"}} for i in range(60)]}),
                    encoding="utf-8",
                )
                return out_path
            raise RuntimeError("NVD HTTP 503 on page 2")

        out_buf = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="sran-nvd-partial-") as td, contextlib.redirect_stdout(out_buf):
            assets: dict[str, dict[str, object]] = {}
            with mock.patch.object(sv, "DIST_DIR", Path(td)), mock.patch.object(
                sv, "download_to_file", side_effect=fake_nvd_page2_fails
            ), mock.patch("sync_vuln.time.sleep"):
                sv.sync_nvd_recent(assets)
            self.assertEqual(assets, {})
            self.assertFalse((Path(td) / "nvd-cves-recent.json.gz").exists())
        self.assertIn("::warning title=NVD Sync::", out_buf.getvalue())
        self.assertIn("startIndex=60", out_buf.getvalue())
        self.assertIn("NVD HTTP 503 on page 2", out_buf.getvalue())

        # Missing totalResults must fail closed (never treat missing totalResults as 0)
        def fake_nvd_missing_total(_url: str, out_path: Path, **_kwargs: object) -> Path:
            out_path.write_text(
                json.dumps({"vulnerabilities": [{"cve": {"id": f"CVE-2026-{i}"}} for i in range(60)]}),
                encoding="utf-8",
            )
            return out_path

        out_buf2 = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="sran-nvd-nototal-") as td, contextlib.redirect_stdout(out_buf2):
            assets_nt: dict[str, dict[str, object]] = {}
            with mock.patch.object(sv, "DIST_DIR", Path(td)), mock.patch.object(
                sv, "download_to_file", side_effect=fake_nvd_missing_total
            ):
                sv.sync_nvd_recent(assets_nt)
            self.assertEqual(assets_nt, {})
            self.assertFalse((Path(td) / "nvd-cves-recent.json.gz").exists())
        self.assertIn("::warning title=NVD Sync::", out_buf2.getvalue())
        self.assertIn("invalid totalResults=None", out_buf2.getvalue())

        # Collapsed totalResults on page 2 (e.g. 5000 -> 0) MUST fail closed (never publish truncated feed)
        def fake_nvd_collapsed_total(url: str, out_path: Path, **_kwargs: object) -> Path:
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            start = int(qs.get("startIndex", ["0"])[0])
            if start == 0:
                out_path.write_text(
                    json.dumps({"totalResults": 5000, "vulnerabilities": [{"cve": {"id": f"CVE-2026-{i}"}} for i in range(60)]}),
                    encoding="utf-8",
                )
            else:
                out_path.write_text(json.dumps({"totalResults": 0, "vulnerabilities": []}), encoding="utf-8")
            return out_path

        out_buf3 = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="sran-nvd-collapse-") as td, contextlib.redirect_stdout(out_buf3):
            assets_col: dict[str, dict[str, object]] = {}
            with mock.patch.object(sv, "DIST_DIR", Path(td)), mock.patch.object(
                sv, "download_to_file", side_effect=fake_nvd_collapsed_total
            ), mock.patch("sync_vuln.time.sleep"):
                sv.sync_nvd_recent(assets_col)
            self.assertEqual(assets_col, {})
            self.assertFalse((Path(td) / "nvd-cves-recent.json.gz").exists())
        self.assertIn("::warning title=NVD Sync::", out_buf3.getvalue())
        self.assertIn("totalResults collapsed", out_buf3.getvalue())

        # Complete response with fewer than 50 CVEs must also fail closed at final completeness check
        def fake_nvd_too_few(_url: str, out_path: Path, **_kwargs: object) -> Path:
            out_path.write_text(
                json.dumps({"totalResults": 10, "vulnerabilities": [{"cve": {"id": f"CVE-2026-{i}"}} for i in range(10)]}),
                encoding="utf-8",
            )
            return out_path

        out_buf4 = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="sran-nvd-few-") as td, contextlib.redirect_stdout(out_buf4):
            assets_few: dict[str, dict[str, object]] = {}
            with mock.patch.object(sv, "DIST_DIR", Path(td)), mock.patch.object(
                sv, "download_to_file", side_effect=fake_nvd_too_few
            ):
                sv.sync_nvd_recent(assets_few)
            self.assertEqual(assets_few, {})
            self.assertFalse((Path(td) / "nvd-cves-recent.json.gz").exists())
        self.assertIn("::warning title=NVD Sync::", out_buf4.getvalue())
        self.assertIn("incomplete or too few CVEs", out_buf4.getvalue())

        # Complete 2-page fetch using real URL startIndex stages all 120 CVEs cleanly
        def fake_nvd_complete(url: str, out_path: Path, **_kwargs: object) -> Path:
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
            start = int(qs.get("startIndex", ["0"])[0])
            out_path.write_text(
                json.dumps({"totalResults": 120, "vulnerabilities": [{"cve": {"id": f"CVE-2026-{i}"}} for i in range(start, start + 60)]}),
                encoding="utf-8",
            )
            return out_path

        with tempfile.TemporaryDirectory(prefix="sran-nvd-ok-") as td:
            assets2: dict[str, dict[str, object]] = {}
            with mock.patch.object(sv, "DIST_DIR", Path(td)), mock.patch.object(
                sv, "download_to_file", side_effect=fake_nvd_complete
            ), mock.patch("sync_vuln.time.sleep"):
                sv.sync_nvd_recent(assets2)
            self.assertIn("nvd-cves-recent.json.gz", assets2)
            self.assertEqual(assets2["nvd-cves-recent.json.gz"]["record_count"], 120)

    def test_sync_fast_shares_official_thai_brand_roots_without_shared_hosts(self) -> None:
        import sync_fast as sf

        for root in sbl.OFFICIAL_THAI_BRAND_ROOTS:
            self.assertTrue(sf.is_safe_root(root), f"Expected sync_fast SAFE_ROOTS to protect {root}")
            self.assertTrue(sf.is_safe_root(f"sub.{root}"), f"Expected sync_fast SAFE_ROOTS to protect sub.{root}")
        for affiliate in (
            "krungsrisecurities.com",
            "kasikornline.com",
            "kasikornasset.com",
            "scbeasy.com",
            "truemoney.com",
            "krungthaixspring.com",
        ):
            self.assertTrue(sf.is_safe_root(affiliate))
        # Shared-hosting attacker subdomains must NOT be protected by SAFE_ROOTS (only exact apexes are)
        self.assertFalse(sf.is_safe_root("evil-kbank.pages.dev"))
        self.assertFalse(sf.is_safe_root("evil-kbank.vercel.app"))
        self.assertFalse(sf.is_safe_root("krungsrisecurities-login.top"))

        # End-to-end offline sync_phishing_db() excludes official Thai affiliates from Tier-A while keeping lookalikes
        from unittest import mock

        filler = [f"https://phish-sample-{i}.example.top/login" for i in range(520)]
        sample_feed = "\n".join(
            [
                "https://iwealth.krungsrisecurities.com/login",
                "https://kasikornline.com/verify",
                "https://krungsrisecurities-login.top/signin",
                *filler,
            ]
        )

        def fake_phish_dl(_url: str, dest: Path, **_kwargs: object) -> Path:
            dest.write_text(sample_feed, encoding="utf-8")
            return dest

        with tempfile.TemporaryDirectory(prefix="sran-fast-test-") as td:
            fast_assets: dict[str, dict[str, object]] = {}
            with mock.patch.object(sf, "DIST_DIR", Path(td)), mock.patch.object(
                sf, "ensure_dist", return_value=Path(td)
            ), mock.patch.object(sf, "download_to_file", side_effect=fake_phish_dl):
                sf.sync_phishing_db(fast_assets)
            self.assertIn("phishing-domains-tier-a.txt.gz", fast_assets)
            tier_a = set(gzip.decompress((Path(td) / "phishing-domains-tier-a.txt.gz").read_bytes()).decode("utf-8").splitlines())
            self.assertNotIn("iwealth.krungsrisecurities.com", tier_a)
            self.assertNotIn("kasikornline.com", tier_a)
            self.assertIn("krungsrisecurities-login.top", tier_a)

    def test_sync_fast_sharded_manifest_dedup_fail_closed_and_fallback(self) -> None:
        from unittest import mock
        import sync_fast as sf

        # 1. Manifest parser strips BOM, deduplicates, ignores comments/blank lines, rejects traversal/URLs/.manifest.txt, and flags cap overflow
        raw_manifest = "\ufeff" + "\n".join(
            [
                "# comment",
                "",
                "phishing-links-ACTIVE1.txt",
                "phishing-links-ACTIVE1.txt",
                "phishing-links-ACTIVE.manifest.txt",
                "../escape.txt",
                "sub/nested.txt",
                "https://evil.example/a.txt",
                "phishing-links-ACTIVE2.txt",
                "not-a-txt.csv",
            ]
        )
        shards, rejected, truncated = sf.parse_phishing_manifest(raw_manifest)
        self.assertEqual(shards, ["phishing-links-ACTIVE1.txt", "phishing-links-ACTIVE2.txt"])
        self.assertIn("phishing-links-ACTIVE.manifest.txt", rejected)
        self.assertIn("../escape.txt", rejected)
        self.assertFalse(truncated)

        over_cap = "\n".join(f"phishing-links-ACTIVE{i}.txt" for i in range(1, sf.MAX_PHISHING_SHARDS + 3))
        cap_shards, cap_rej, cap_trunc = sf.parse_phishing_manifest(over_cap)
        self.assertEqual(len(cap_shards), sf.MAX_PHISHING_SHARDS)
        self.assertEqual(cap_rej, [])
        self.assertTrue(cap_trunc)

        # 2. Multi-shard happy path downloads each deduplicated shard once and records manifest source_url
        shard1 = "\n".join(f"https://shard1-phish-{i}.example.top/login" for i in range(300))
        shard2 = "\n".join(f"https://shard2-phish-{i}.example.top/verify" for i in range(300))
        today1 = "https://kbank-fresh-today.example.top/otp\n"
        seen_urls: list[str] = []

        def fake_sharded_dl(url: str, dest: Path, **_kwargs: object) -> Path:
            seen_urls.append(url)
            if url == sf.PHISHING_DB_NEW_TODAY_MANIFEST:
                dest.write_text("\ufeffphishing-links-NEW-today1.txt\r\nphishing-links-NEW-today1.txt\r\n", encoding="utf-8")
            elif url == f"{sf.PHISHING_DB_NEW_TODAY_DIR}/phishing-links-NEW-today1.txt":
                dest.write_text(today1, encoding="utf-8")
            elif url == sf.PHISHING_DB_ACTIVE_MANIFEST:
                dest.write_text("phishing-links-ACTIVE1.txt\nphishing-links-ACTIVE1.txt\nphishing-links-ACTIVE2.txt\n", encoding="utf-8")
            elif url == f"{sf.PHISHING_DB_ACTIVE_DIR}/phishing-links-ACTIVE1.txt":
                dest.write_text(shard1, encoding="utf-8")
            elif url == f"{sf.PHISHING_DB_ACTIVE_DIR}/phishing-links-ACTIVE2.txt":
                dest.write_text(shard2, encoding="utf-8")
            else:
                raise RuntimeError(f"Unexpected URL: {url}")
            return dest

        with tempfile.TemporaryDirectory(prefix="sran-sharded-ok-") as td:
            assets: dict[str, dict[str, object]] = {}
            with mock.patch.object(sf, "DIST_DIR", Path(td)), mock.patch.object(
                sf, "ensure_dist", return_value=Path(td)
            ), mock.patch.object(sf, "download_to_file", side_effect=fake_sharded_dl):
                sf.sync_phishing_db(assets)
            self.assertIn("phishing-domains-tier-a.txt.gz", assets)
            self.assertEqual(assets["phishing-domains-tier-a.txt.gz"]["source_url"], sf.PHISHING_DB_ACTIVE_MANIFEST)
            self.assertEqual(seen_urls.count(f"{sf.PHISHING_DB_ACTIVE_DIR}/phishing-links-ACTIVE1.txt"), 1)
            tier_a = set(gzip.decompress((Path(td) / "phishing-domains-tier-a.txt.gz").read_bytes()).decode("utf-8").splitlines())
            self.assertIn("kbank-fresh-today.example.top", tier_a)
            self.assertIn("shard1-phish-0.example.top", tier_a)
            self.assertIn("shard2-phish-0.example.top", tier_a)

        # 3. Fail-closed on partial ACTIVE shard failure (must NOT stage partial asset)
        def fake_partial_shard_fail(url: str, dest: Path, **_kwargs: object) -> Path:
            if url in (sf.PHISHING_DB_NEW_TODAY_MANIFEST, sf.PHISHING_DB_NEW_TODAY):
                raise RuntimeError("HTTP Error 404: Not Found")
            if url == sf.PHISHING_DB_ACTIVE_MANIFEST:
                dest.write_text("phishing-links-ACTIVE1.txt\nphishing-links-ACTIVE2.txt\n", encoding="utf-8")
                return dest
            if url == f"{sf.PHISHING_DB_ACTIVE_DIR}/phishing-links-ACTIVE1.txt":
                dest.write_text(shard1 + "\n" + shard2, encoding="utf-8")
                return dest
            raise RuntimeError("HTTP 503 on shard 2")

        with tempfile.TemporaryDirectory(prefix="sran-sharded-partial-") as td:
            assets_fail: dict[str, dict[str, object]] = {}
            with mock.patch.object(sf, "DIST_DIR", Path(td)), mock.patch.object(
                sf, "ensure_dist", return_value=Path(td)
            ), mock.patch.object(sf, "download_to_file", side_effect=fake_partial_shard_fail):
                sf.sync_phishing_db(assets_fail)
            self.assertEqual(assets_fail, {})
            self.assertFalse((Path(td) / "phishing-domains-tier-a.txt.gz").exists())

        # 4. Fail-closed on mixed valid+invalid manifest lines, shard-cap overflow, and transient 503 manifest error
        for label, bad_manifest_cb in (
            (
                "mixed",
                lambda u, d, **_k: (d.write_text("phishing-links-ACTIVE1.txt\n../bad.txt\n", encoding="utf-8"), d)[1]
                if u == sf.PHISHING_DB_ACTIVE_MANIFEST
                else (_ for _ in ()).throw(RuntimeError("HTTP Error 404")),
            ),
            (
                "overflow",
                lambda u, d, **_k: (d.write_text(over_cap, encoding="utf-8"), d)[1]
                if u == sf.PHISHING_DB_ACTIVE_MANIFEST
                else (_ for _ in ()).throw(RuntimeError("HTTP Error 404")),
            ),
            (
                "transient-503",
                lambda u, _d, **_k: (_ for _ in ()).throw(RuntimeError("HTTP Error 503: Service Unavailable"))
                if u == sf.PHISHING_DB_ACTIVE_MANIFEST
                else (_ for _ in ()).throw(RuntimeError("HTTP Error 404")),
            ),
        ):
            with tempfile.TemporaryDirectory(prefix=f"sran-sharded-{label}-") as td:
                assets_bad: dict[str, dict[str, object]] = {}
                with mock.patch.object(sf, "DIST_DIR", Path(td)), mock.patch.object(
                    sf, "ensure_dist", return_value=Path(td)
                ), mock.patch.object(sf, "download_to_file", side_effect=bad_manifest_cb):
                    sf.sync_phishing_db(assets_bad)
                self.assertEqual(assets_bad, {}, f"Expected fail-closed for {label}")

        # 5. Legacy single-file fallback ONLY when manifest returns 404
        def fake_legacy_fallback(url: str, dest: Path, **_kwargs: object) -> Path:
            if url in (sf.PHISHING_DB_NEW_TODAY_MANIFEST, sf.PHISHING_DB_NEW_TODAY, sf.PHISHING_DB_ACTIVE_MANIFEST):
                raise RuntimeError("HTTP Error 404: Not Found")
            if url == sf.PHISHING_DB_ACTIVE:
                dest.write_text(shard1 + "\n" + shard2, encoding="utf-8")
                return dest
            raise RuntimeError(f"Unexpected URL: {url}")

        with tempfile.TemporaryDirectory(prefix="sran-sharded-legacy-") as td:
            assets_leg: dict[str, dict[str, object]] = {}
            with mock.patch.object(sf, "DIST_DIR", Path(td)), mock.patch.object(
                sf, "ensure_dist", return_value=Path(td)
            ), mock.patch.object(sf, "download_to_file", side_effect=fake_legacy_fallback):
                sf.sync_phishing_db(assets_leg)
            self.assertIn("phishing-domains-tier-a.txt.gz", assets_leg)
            self.assertEqual(assets_leg["phishing-domains-tier-a.txt.gz"]["source_url"], sf.PHISHING_DB_ACTIVE)

    def test_ctlogs_supplements_with_crtsh_on_cap_or_zero_matches_and_respects_breaker(self) -> None:
        from unittest import mock

        now = dt.datetime(2026, 12, 22, 12, 0, 0, tzinfo=dt.timezone.utc)
        call_trace: list[str] = []
        crtsh_called_tokens: list[str] = []

        # Case A: ctlogs returns official-only certs (0 lookalike matches) for 'kasikorn' and a valid lookalike (< cap) for 'scbeasy'.
        # Expect crt.sh supplement to run in a SECOND PASS after all ctlogs primary+tail calls complete,
        # running for 'kasikorn' (finding lookalike) and NOT running for 'scbeasy'.
        def fake_ctlogs_a(token: str, **_kwargs: object) -> list[dict[str, object]]:
            call_trace.append(f"ctlogs:{token}")
            if token == "kasikorn":
                return [{"name_value": "openapi.kasikornbank.com", "not_before": "2026-12-20T00:00:00Z", "issuer_name": "GlobalSign"}]
            if token == "scbeasy":
                return [{"name_value": "scbeasy-verify.top", "not_before": "2026-12-20T00:00:00Z", "issuer_name": "Let's Encrypt"}]
            return []

        def fake_crtsh_a(token: str, **_kwargs: object) -> list[dict[str, object]]:
            call_trace.append(f"crtsh:{token}")
            crtsh_called_tokens.append(token)
            if token == "kasikorn":
                return [{"name_value": "kasikorn-otp-login.top", "not_before": "2026-12-21T00:00:00Z", "issuer_name": "Let's Encrypt"}]
            return []

        with mock.patch.object(sbl, "fetch_ctlogs_token", side_effect=fake_ctlogs_a), mock.patch.object(
            sbl, "fetch_crtsh_token", side_effect=fake_crtsh_a
        ):
            entries, stats = sbl.collect_brand_lookalikes(dns_resolver=None, now=now, pause_seconds=0.0, total_budget_seconds=660.0)

        domains = {e["domain"] for e in entries}
        self.assertIn("kasikorn-otp-login.top", domains)
        self.assertIn("scbeasy-verify.top", domains)
        self.assertIn("kasikorn", crtsh_called_tokens)
        self.assertNotIn("scbeasy", crtsh_called_tokens)
        self.assertEqual(stats["tokens_failed"], 0)
        self.assertGreater(stats["supplement_attempted"], 0)
        self.assertEqual(stats["supplement_domains_added"], 1)
        # Verify all primary+tail ctlogs calls finished BEFORE the first supplemental crt.sh call
        last_ctlogs_idx = max(i for i, item in enumerate(call_trace) if item.startswith("ctlogs:"))
        first_crtsh_idx = min(i for i, item in enumerate(call_trace) if item.startswith("crtsh:"))
        self.assertLess(last_ctlogs_idx, first_crtsh_idx)

        # Case B: ctlogs hits row cap (>= CTLOGS_ROW_CAP_HINT) even with 1 match -> still supplements with crt.sh
        crtsh_cap_calls: list[str] = []

        def fake_ctlogs_cap(token: str, **_kwargs: object) -> list[dict[str, object]]:
            if token == "kbank":
                rows = [{"name_value": f"sub{i}.akbank.com.tr", "not_before": "2026-12-20T00:00:00Z", "issuer_name": "DigiCert"} for i in range(95)]
                rows.append({"name_value": "kbank-login-a.top", "not_before": "2026-12-20T00:00:00Z", "issuer_name": "Let's Encrypt"})
                return rows
            return [{"name_value": f"{token}-login.top", "not_before": "2026-12-20T00:00:00Z", "issuer_name": "Let's Encrypt"}]

        def fake_crtsh_cap(token: str, **_kwargs: object) -> list[dict[str, object]]:
            crtsh_cap_calls.append(token)
            if token == "kbank":
                return [{"name_value": "kbank-login-b.top", "not_before": "2026-12-21T00:00:00Z", "issuer_name": "Let's Encrypt"}]
            return []

        with mock.patch.object(sbl, "fetch_ctlogs_token", side_effect=fake_ctlogs_cap), mock.patch.object(
            sbl, "fetch_crtsh_token", side_effect=fake_crtsh_cap
        ):
            entries_cap, stats_cap = sbl.collect_brand_lookalikes(dns_resolver=None, now=now, pause_seconds=0.0, total_budget_seconds=660.0)

        cap_domains = {e["domain"] for e in entries_cap}
        self.assertIn("kbank", crtsh_cap_calls)
        self.assertIn("kbank-login-a.top", cap_domains)
        self.assertIn("kbank-login-b.top", cap_domains)
        self.assertEqual(stats_cap["supplement_domains_added"], 1)

        # Case C: supplemental crt.sh 2-strike breaker stops retrying crt.sh without failing tokens_ok
        sup_fail_count = 0

        def fake_crtsh_fail(_token: str, **_kwargs: object) -> list[dict[str, object]]:
            nonlocal sup_fail_count
            sup_fail_count += 1
            raise RuntimeError("HTTP Error 502: Bad Gateway")

        with mock.patch.object(sbl, "fetch_ctlogs_token", return_value=[]), mock.patch.object(
            sbl, "fetch_crtsh_token", side_effect=fake_crtsh_fail
        ):
            _, stats_b = sbl.collect_brand_lookalikes(dns_resolver=None, now=now, pause_seconds=0.0, total_budget_seconds=660.0)

        self.assertEqual(sup_fail_count, sbl.CRTSH_SUPPLEMENT_MAX_FAILURES)
        self.assertEqual(stats_b["tokens_failed"], 0)
        self.assertEqual(stats_b["tokens_ok"], stats_b["tokens_total"])
        self.assertEqual(stats_b["supplement_failed"], sbl.CRTSH_SUPPLEMENT_MAX_FAILURES)

        # Case D: real HTTPError(404) through download_to_file:
        # - primary/fallback (not_found_ok=False) MUST still raise (fail-closed outage detection)
        # - supplemental (not_found_ok=True) returns [] and does NOT consume the 2-strike breaker
        import urllib.error
        import common as cm

        def fake_urlopen_404(req: object, **_kwargs: object) -> object:
            raise urllib.error.HTTPError(getattr(req, "full_url", "https://crt.sh/"), 404, "Not Found", {}, None)

        def fake_urlopen_502(req: object, **_kwargs: object) -> object:
            raise urllib.error.HTTPError(getattr(req, "full_url", "https://crt.sh/"), 502, "Bad Gateway", {}, None)

        with mock.patch.object(cm.urllib.request, "urlopen", side_effect=fake_urlopen_404):
            with self.assertRaises(RuntimeError):
                sbl.fetch_crtsh_token("scbeasy", retries=1, not_found_ok=False)
            self.assertEqual(sbl.fetch_crtsh_token("scbeasy", retries=1, not_found_ok=True), [])

        with mock.patch.object(cm.urllib.request, "urlopen", side_effect=fake_urlopen_502):
            with self.assertRaises(RuntimeError):
                sbl.fetch_crtsh_token("scbeasy", retries=1, not_found_ok=True)

        # End-to-end supplemental pass: multiple 404s do NOT increment supplement_failed or trip 2-strike breaker
        with mock.patch.object(sbl, "fetch_ctlogs_token", return_value=[]), mock.patch.object(
            cm.urllib.request, "urlopen", side_effect=fake_urlopen_404
        ):
            _, stats_404 = sbl.collect_brand_lookalikes(dns_resolver=None, now=now, pause_seconds=0.0, total_budget_seconds=660.0)
        self.assertEqual(stats_404["supplement_failed"], 0)
        self.assertGreater(stats_404["supplement_ok"], sbl.CRTSH_SUPPLEMENT_MAX_FAILURES)


if __name__ == "__main__":
    unittest.main()
