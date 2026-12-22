# SRAN Threat & Security Feeds (`sran-threat-feeds`)

Public, automated, SHA-256 verified **Unified Central Feed Hub (`manifest.json` v2)** distributing threat intelligence,
2-tier phishing lists, vulnerability catalogs (NVD / CISA KEV / FIRST EPSS), IEEE MAC OUI tables,
GeoLite2 databases, Suricata ET/Open rules, Nuclei Community Templates, and central live-API / RSS pointers — published to a single rolling GitHub Release (`latest`).

Designed for **SRAN Security Center (`v3.559.0+`)** and backward-compatible with `v3.398.0+` and open community consumers.

---

## Quick Usage

All files are published under the rolling **`latest`** release:

```text
https://github.com/srandevteams/sran-threat-feeds/releases/latest/download/<asset>
```

### 1. Fetch `manifest.json` (Schema v2: SHA-256 + Relocation Pointer + Live Endpoints + RSS)

```bash
curl -sSL https://github.com/srandevteams/sran-threat-feeds/releases/latest/download/manifest.json | jq .
```

### 2. Download & Verify Any Feed

```bash
BASE="https://github.com/srandevteams/sran-threat-feeds/releases/latest/download"
curl -sSLO "$BASE/phishing-domains-tier-a.txt.gz"
curl -sSLO "$BASE/manifest.json"
EXPECTED=$(jq -r '.assets["phishing-domains-tier-a.txt.gz"].sha256' manifest.json)
echo "$EXPECTED  phishing-domains-tier-a.txt.gz" | sha256sum -c -
```

---

## Published Assets & Schedules (25 Assets)

| Schedule | Workflow | Assets | Tier |
| --- | --- | --- | --- |
| **Every 2 hours** | `sync-fast.yml` | `phishing-domains-tier-a.txt.gz`, `phishing-urls-tier-b.txt.gz`, `mhearsh-iocs.csv.gz`, `mhearsh-file-hashes.csv.gz` *(published when upstream has >= 5 non-empty lines incl. header)*, `threatdefence-aad-{ip,domain,hash}.csv.gz` | `clearly-licensed` |
| **Every 6 hours** | `sync-vuln.yml` | `cisa-kev.json.gz`, `first-epss.csv.gz`, `nvd-cves-recent.json.gz` | `clearly-licensed` |
| **Every 6 hours** | `sync-vuln.yml` | `thai-brand-lookalikes.json.gz` (watch-only CT brand lookalikes) | `community-feeds` |
| **Daily (02:30 UTC)** | `sync-daily.yml` | `abuse-ch-ipblocklist.txt.gz`, `binarydefense.txt.gz`, `cps-cobaltstrike-ip.txt.gz`, `tor-exit.csv.gz`, `tor-relay.csv.gz`, `suricata-et-open.tar.gz` | `clearly-licensed` |
| **Daily (02:30 UTC)** | `sync-daily.yml` | `abuseipdb-s100-30d.ipv4.gz`, `firehol-level2.netset.gz`, `GeoLite2-{Country,City,ASN}.mmdb` | `community-feeds` |
| **Monthly (1st 02:00 UTC)** | `sync-monthly.yml` | `ieee-oui.tsv.gz`, `nuclei-community-templates.tar.gz` | `clearly-licensed` |
| **Manual (on KB update)** | `manual-suricata-th-kb` | `suricata-th-kb.sqlite.gz` (bilingual TH/EN Suricata threat knowledge base with FTS5) | `clearly-licensed` |

---

## Central Registry (`registry.json` → `manifest.json` v2)

`scripts/publish_release.py` merges [`registry.json`](registry.json) into `manifest.json` on every publish (emitting `schema_version: 2`, fully backward-compatible with v1 clients):

- **`mirror_base`** (`string | null`): Optional HTTPS relocation URL. When set, SRAN Security Center (`v3.559.0+`) automatically follows **1 HTTPS hop** (with global-IP SSRF validation) to the new host without any code update.
- **`endpoints`** (`8` live-API URLs): `nvd_cve`, `osv_querybatch`, `osv_vulns`, `msrc_updates`, `msrc_cvrf`, `first_epss`, `crt_sh`, `rdap_domain`.
- **`rss_sources`** (`4` default VulnNews feeds): The Hacker News, BleepingComputer, SecurityWeek, ThaiCERT.

---

## Runbook (คู่มือกันลืม — เปลี่ยนแหล่งข้อมูลโดยไม่ต้องแก้โค้ด)

### A. ย้ายที่เก็บไฟล์ออกจาก GitHub ไปโดเมน/R2/S3 ใหม่
1. อัปโหลดไฟล์ทั้งหมด + `manifest.json` ไปยัง host ใหม่ (ต้องเป็น `https://` และ public/global IP)
2. แก้ `"mirror_base"` ใน [`registry.json`](registry.json) เป็น URL ใหม่ เช่น `"https://feeds.sran.net/latest"`
3. Commit & push `registry.json` แล้วสั่งรัน workflow ใดก็ได้ (หรือ `sync-fast.yml`) เพื่ออัปเดต `manifest.json` บน GitHub Release
4. เครื่อง SRAN Security Center ทุกเครื่องจะสลับไปดึงจาก host ใหม่โดยอัตโนมัติในรอบ refresh ถัดไป (สูงสุด 1 hop)

### B. เปลี่ยน URL ของ Live API (เช่น NVD, OSV, MSRC, crt.sh, RDAP)
1. แก้ URL ใน `"endpoints"` ของ [`registry.json`](registry.json) (ต้องเป็น `https://`)
2. รัน `python -m unittest discover -s tests -v` เพื่อตรวจสอบ schema/SSRF
3. Push ขึ้น `main` และปล่อยให้ workflow อัปเดต `manifest.json` — เครื่อง SRAN จะใช้ URL ใหม่ทันทีหลัง refresh manifest

### C. ตั้งค่าโหมด Air-Gap / Local Mirror บน SRAN Security Center
- เปิดหน้า Admin UI **`/mgt/system/configurations/feeds`**
- กรอก **Central Mirror Base URL** ชี้ไปเซิร์ฟเวอร์ภายใน (รองรับ `http://` หรือ LAN IP เฉพาะค่าที่ Admin กรอกเอง)
- ปิด **Allow Upstream Auto-Fallback** เพื่อบล็อกการยิงออกอินเทอร์เน็ตโดยสมบูรณ์ และกด **Refresh Manifest**

### D. สร้างและเผยแพร่ Suricata TH/EN Knowledge Base (`suricata-th-kb.sqlite.gz`)
```bash
# Build locally (generates dist/suricata-th-kb.sqlite.gz + dist/manifest.partial.json)
python scripts/build_suricata_th_kb.py

# Build and publish to the rolling `latest` GitHub Release
python scripts/build_suricata_th_kb.py --publish
```

---

### Why 2-Tier Phishing Split?
Upstream `Phishing.Database` (`phishing-links-ACTIVE.txt`) is 65+ MB raw and mixes dedicated
phishing domains with shared cloud hosting URLs (such as `sites.google.com/view/...` or
`docs.google.com/forms/...`). `sync-fast.yml` pre-splits it into:
- **`phishing-domains-tier-a.txt.gz`**: Dedicated phishing domains safe for DNS / Zeek `Intel::DOMAIN` / Firewall EDL (shared cloud hosts & first-party safe roots are stripped).
- **`phishing-urls-tier-b.txt.gz`**: Full phishing URLs (including shared cloud hosts) for exact/prefix URL inspection (`Intel::URL`, proxy/webfilter/email analyzers).

---

## License & Compliance

See [`FEEDS.md`](FEEDS.md) for the complete Thai/English catalog of all 25 mirrored assets, 8 live API endpoints, and 4 RSS sources, and see [`NOTICE.md`](NOTICE.md) and [`ATTRIBUTION.md`](ATTRIBUTION.md) for the exact license tier and attribution of every upstream dataset. Tooling in this repo is MIT-licensed ([`LICENSE`](LICENSE)).
