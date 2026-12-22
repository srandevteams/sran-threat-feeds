# เอกสารสรุปแหล่งข้อมูลตรวจจับภัยคุกคามและข้อมูลประกอบ (SRAN Threat & Security Feeds Reference)

เอกสารฉบับนี้รวบรวมข้อมูลภายนอกทั้งหมด (**ไม่นับรวมข่าวสาร/RSS**) ที่ระบบ **SRAN Security Center** และ **SRAN Endpoint** ใช้ในการตรวจจับภัยคุกคาม วิเคราะห์ช่องโหว่ และระบุตัวตนอุปกรณ์ พร้อมลิงก์ **Mirror กลาง (`srandevteams/sran-threat-feeds`)** และ **แหล่งข้อมูลต้นทาง (Upstream Sources)** ครบทุกรายการ

- **Public Mirror Repository**: <https://github.com/srandevteams/sran-threat-feeds>
- **Rolling Release (`latest`)**: <https://github.com/srandevteams/sran-threat-feeds/releases/tag/latest>
- **SHA-256 Manifest (`schema_version: 2`)**: <https://github.com/srandevteams/sran-threat-feeds/releases/latest/download/manifest.json>
- **Central Registry Source**: [`registry.json`](registry.json) — ควบคุม `mirror_base`, `endpoints`, และ `rss_sources` ที่ publish ลงใน `manifest.json` v2
- **กลไกใน SRAN Security Center (`v3.398.0+`)**: ดึงจาก `srandevteams/sran-threat-feeds` เป็น **Primary** พร้อมตรวจ `SHA-256` จาก `manifest.json` และ **Auto-Fallback** กลับไปต้นทางอัตโนมัติหาก Mirror ไม่พร้อมใช้งาน

### โครงสร้าง `manifest.json` v2 (`schema_version: 2`)

ตั้งแต่ Unified Central Feed Hub เป็นต้นไป `publish_release.py` อ่านและตรวจสอบ [`registry.json`](registry.json) (บังคับ `https://` เท่านั้น ปฏิเสธ private/loopback IP และ credentials ใน URL) แล้วปล่อยฟิลด์เพิ่มใน `manifest.json` โดยคงโครงสร้าง `assets` แบบ v1 ครบ 100%:

- **`schema_version`**: `2`
- **`mirror_base`**: `null` หรือ HTTPS URL ปลายทางใหม่ (กรณีต้องย้ายโฮสต์ในอนาคต — client รองรับ relocation สูงสุด 1 hop เฉพาะ public HTTPS)
- **`endpoints`**: พจนานุกรม URL กลางสำหรับ Live API ที่ไม่สามารถพรี-มิเรอร์เป็นไฟล์ได้ (`nvd_cve`, `osv_querybatch`, `osv_vulns`, `msrc_updates`, `msrc_cvrf`, `first_epss`, `crt_sh`, `rdap_domain`)
- **`rss_sources`**: รายการแหล่งข่าว RSS เริ่มต้น 4 แหล่งสำหรับ VulnNews (`The Hacker News`, `BleepingComputer`, `SecurityWeek`, `ThaiCERT`)
- **`assets`**: แผนที่ metadata ของไฟล์ฟีดทั้งหมด (รูปแบบเดียวกับ v1 ทุกฟิลด์: `filename`, `category`, `license_tier`, `source_url`, `sha256`, `bytes`, `record_count`, `updated_at`)

---

## 1. ภาพรวมสถาปัตยกรรมการดึงข้อมูล (Mirror + Auto-Fallback)

```mermaid
flowchart LR
    UP["Upstream Sources (Phishing.Database / NVD / CISA / FIRST / IEEE / CPS / Tor / AbuseIPDB / FireHOL / GeoLite2)"] -->|"GitHub Actions (2h / 6h / Daily / Monthly)"| GHA["Pre-process + Gzip + SHA-256 manifest.json"]
    GHA --> REL["github.com/srandevteams/sran-threat-feeds (Release: latest)"]
    REL -->|"Primary + SHA-256 Verify"| SRAN["SRAN Security Center (FeedMirrorClient)"]
    REL -->|"Public Open Access"| PUB["บุคคลภายนอก / Community"]
    UP -.->|"Auto-Fallback (เมื่อ GitHub ล่ม / Hash ไม่ตรง)"| SRAN
    SRAN --> ZEEK["Zeek Intel (REREAD)"]
    SRAN --> EP["SRAN Endpoint (mTLS Pack + Policies)"]
    SRAN --> HUB["Phishing / Threats / Vuln / Inventory Hubs"]
```

---

## 2. ตารางรวมฟีดทั้งหมดบน `srandevteams/sran-threat-feeds` พร้อมแหล่งต้นทาง

> ฐาน URL ของ Mirror สำหรับทุกไฟล์ด้านล่างคือ:
> `https://github.com/srandevteams/sran-threat-feeds/releases/latest/download/<ชื่อไฟล์>`

### 2.1 กลุ่มตรวจจับฟิชชิ่ง (Phishing 2-Tier Intelligence) — ซิงค์ทุก 2 ชม. (`sync-fast.yml`)

| ไฟล์บน Mirror | แหล่งข้อมูลต้นทาง (Upstream URL) | License Tier | ข้อมูลล่าสุดบน Mirror | ใช้ตรวจจับที่ไหน |
| --- | --- | --- | --- | --- |
| `phishing-domains-tier-a.txt.gz` | [Phishing.Database `phishing-links-ACTIVE.manifest.txt`](https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE/phishing-links-ACTIVE.manifest.txt) + [`NEW-today.manifest.txt`](https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-NEW-today/phishing-links-NEW-today.manifest.txt) *(รองรับโครงสร้าง sharded พร้อม fallback ไฟล์เดี่ยวเดิม)* | `clearly-licensed` (MIT) | **50,000** โดเมน (`529 KB` จากต้นทาง 65.8 MB) | Zeek `phishing-domains.intel` (`Intel::DOMAIN`), `EndpointThreatIoc`, Firewall EDL, SRAN Endpoint 25k Pack |
| `phishing-urls-tier-b.txt.gz` | แหล่งเดียวกับด้านบน (Pre-split แยก Shared-Host URLs เช่น `sites.google.com/view/...`, `docs.google.com/forms/...`, `onedrive.live.com/...`, `s3.amazonaws.com/...`) | `clearly-licensed` (MIT) | **50,000** URLs (`2.0 MB`) | `phishing_url_iocs`, Zeek `phishing-urls.intel` (`Intel::URL`), URL/.eml Inspector, Firewall URL EDL |
| `thai-brand-lookalikes.json.gz` | Certificate Transparency ([`ctlogs.dev`](https://ctlogs.dev/) เป็นหลัก + [`crt.sh`](https://crt.sh/) สำรองและเสริมอัตโนมัติเมื่อ `ctlogs.dev` แตะเพดานแถว ~100 แถวหรือหลังกรองเหลือ 0 รายการ) กรองเฉพาะใบรับรองใหม่ย้อนหลัง 30 วันที่แอบอ้างแบรนด์สาธารณะไทยหลัก (ธนาคาร, ไปรษณีย์, โทรคมนาคม, ภาครัฐ) โดยบังคับ boundary match + ตัด Official Roots/Affiliates/Shared Hosts ออก (**Watch-only**, ไม่ใช่ blocklist อัตโนมัติ, ซิงค์ทุก 6 ชม. ใน `sync-vuln.yml`; หมายเหตุ: ค้นหาแบบ ASCII token จึงครอบคลุมเฉพาะชื่อที่มี token แบรนด์อยู่ในรูป ASCII ครบตัว ส่วน IDN homograph ทั้งแบบ pure-script และ mixed-script ที่แทนตัวอักษรในชื่อแบรนด์ด้วยอักขระ non-ASCII เช่น Cyrillic `а` จะถูกตรวจจับแบบเรียลไทม์โดย `BrandLookalikeDetector` และ `PhishingDomainGuard` บน SRAN Security Center / Endpoint; หากรอบใด CT API ช้าจนเกินงบ 660 วินาที รายชื่อ token ที่ถูกข้ามจะบันทึกไว้ใน `skipped_tokens` และหมุนคิว tail token ข้ามรอบทุก 6 ชม.) | `community-feeds` | สูงสุด **5,000** โดเมนล่าสุด | `phishing_lookalike_watches` (Brand Hunter Tab ใน `/phishing?tab=hunter` และ Attack Path Entry Vector) |

---

### 2.2 กลุ่ม Endpoint IOC & Agentic AI Attack — ซิงค์ทุก 2 ชม. (`sync-fast.yml`)

| ไฟล์บน Mirror | แหล่งข้อมูลต้นทาง (Upstream URL) | License Tier | ข้อมูลล่าสุดบน Mirror | ใช้ตรวจจับที่ไหน |
| --- | --- | --- | --- | --- |
| `mhearsh-iocs.csv.gz` | [mhearsh/threat-intel-feed `iocs.csv`](https://raw.githubusercontent.com/mhearsh/threat-intel-feed/main/feeds/generic/csv/iocs.csv) *(รวม OpenPhish, FBI PSA, Spamhaus DROP, Ipsum, ThreatFox, Talos, CrowdStrike ฯลฯ)* | `clearly-licensed` | ~25–380+ IOCs (`< 50 KB`) | `endpoint_threat_iocs`, Endpoint DNS Block, NDR, Phishing Hub (เฉพาะ OpenPhish) |
| `mhearsh-file-hashes.csv.gz` | [mhearsh/threat-intel-feed `file-hashes.csv`](https://raw.githubusercontent.com/mhearsh/threat-intel-feed/main/feeds/generic/csv/file-hashes.csv) *(Conditional: publish เฉพาะเมื่อต้นทางมีข้อมูล >= 5 บรรทัดรวม header / >= 4 รายการ; fail-closed ข้ามไฟล์ว่างหรือมีเฉพาะ header)* | `clearly-licensed` | SHA-256 Malware Hashes *(ไม่มีใน `manifest.json` หากยังไม่เคย publish และคงไฟล์เดิมหากเคย publish แล้ว)* | `endpoint_protection_hashes` (บล็อกไฟล์มัลแวร์บน SRAN Endpoint) |
| `threatdefence-aad-ip.csv.gz` | [ThreatDefence `aad_ioc_ip.csv`](https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/deploy/splunk/TA-agentic-attack-detections/lookups/aad_ioc_ip.csv) | `clearly-licensed` (MIT) | **285** IPs (`4.3 KB`) | `endpoint_threat_iocs` (ตรวจจับ Agentic AI Attack C2) |
| `threatdefence-aad-domain.csv.gz` | [ThreatDefence `aad_ioc_domain.csv`](https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/deploy/splunk/TA-agentic-attack-detections/lookups/aad_ioc_domain.csv) | `clearly-licensed` (MIT) | **181** โดเมน (`2.5 KB`) | `endpoint_threat_iocs` (ตรวจจับ Agentic AI Attack Domains) |
| `threatdefence-aad-hash.csv.gz` | [ThreatDefence `aad_ioc_hash.csv`](https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/deploy/splunk/TA-agentic-attack-detections/lookups/aad_ioc_hash.csv) | `clearly-licensed` (MIT) | **51** hashes (`2.6 KB`) | `endpoint_protection_hashes` |

---

### 2.3 กลุ่ม Network IP Intel & Tor (Zeek Intel) — ซิงค์ทุกวัน 02:30 UTC (`sync-daily.yml`)

| ไฟล์บน Mirror | แหล่งข้อมูลต้นทาง (Upstream URL) | License Tier | ข้อมูลล่าสุดบน Mirror | ใช้ตรวจจับที่ไหน |
| --- | --- | --- | --- | --- |
| `abuse-ch-ipblocklist.txt.gz` | [CriticalPathSecurity `abuse-ch-ipblocklist.txt`](https://raw.githubusercontent.com/CriticalPathSecurity/Public-Intelligence-Feeds/master/abuse-ch-ipblocklist.txt) | `clearly-licensed` | **7,980** IPs (`40 KB`) | Zeek `abuse-ch-ipblocklist.intel` (Botnet / C2) |
| `binarydefense.txt.gz` | [CriticalPathSecurity `binarydefense.txt`](https://raw.githubusercontent.com/CriticalPathSecurity/Public-Intelligence-Feeds/master/binarydefense.txt) | `clearly-licensed` | **858** IPs (`3.8 KB`) | Zeek `binarydefense.intel` (Banlist) |
| `cps-cobaltstrike-ip.txt.gz` | [CriticalPathSecurity `cps_cobaltstrike_ip.txt`](https://raw.githubusercontent.com/CriticalPathSecurity/Public-Intelligence-Feeds/master/cps_cobaltstrike_ip.txt) | `clearly-licensed` | **113** IPs (`696 B`) | Zeek `cps_cobaltstrike_ip.intel` (Cobalt Strike C2) |
| `tor-exit.csv.gz` | Tor Onionoo via [burachai-x/tornode-database `latest.exits.csv`](https://raw.githubusercontent.com/burachai-x/tornode-database/main/torlist-db/latest.exits.csv) | `clearly-licensed` | **5,344** rows (`107 KB`) | Zeek `tor-exit.intel` (Inbound จาก Tor Exit Node) |
| `tor-relay.csv.gz` | Tor Onionoo via [burachai-x/tornode-database `latest.all.csv`](https://raw.githubusercontent.com/burachai-x/tornode-database/main/torlist-db/latest.all.csv) | `clearly-licensed` | **15,376** rows (`379 KB`) | Zeek `tor-relay.intel` (Outbound ไปยัง Tor Guard/Relay) |
| `abuseipdb-s100-30d.ipv4.gz` | [borestad/blocklist-abuseipdb `abuseipdb-s100-30d.ipv4`](https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-30d.ipv4) | `community-feeds` | **179,662** IPs (`1.1 MB`) | Zeek `abuseipdb.intel` (IP โจมตีความเชื่อมั่น ~100% ใน 30 วัน) |
| `firehol-level2.netset.gz` | [firehol/blocklist-ipsets `firehol_level2.netset`](https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset) *(Blocklist.de, DShield, Greensnow)* | `community-feeds` | **18,791** IPs/CIDRs (`79 KB`) | Zeek `firehol-level2.intel` (IP โจมตีใน 48 ชม.) |
| `suricata-et-open.tar.gz` | [Proofpoint Emerging Threats Open `emerging.rules.tar.gz`](https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz) *(override ได้ด้วย `SURICATA_ET_OPEN_URL`; ตรวจ gzip tar + กฎ `.rules` >= 100 บรรทัดก่อน publish)* | `clearly-licensed` (BSD) | ~40,000+ active rules | Suricata IDS (`suricata_c1`) |
| `suricata-th-kb.sqlite.gz` | ฐานความรู้ Suricata IDS สองภาษา (ไทย/อังกฤษ) สร้างจาก `families_th.jsonl` + `signatures_th.jsonl` แบบ offline ด้วย `scripts/build_suricata_th_kb.py` (SQLite + FTS5 + `PRAGMA integrity_check` + `VACUUM` + gzip level 9; workflow `manual-suricata-th-kb`) | `clearly-licensed` | **24,669** signatures / **5,932** families (`12.1 MiB` บีบอัดจาก `133.2 MiB`) | SRAN Security Center (คำอธิบาย Alert/Playbook ภาษาไทย-อังกฤษ และการค้นหา FTS5 สำหรับ Suricata IDS) |

---

### 2.4 กลุ่มช่องโหว่ (Vulnerability Intelligence: NVD / KEV / EPSS) — ซิงค์ทุก 6 ชม. (`sync-vuln.yml`)

| ไฟล์บน Mirror | แหล่งข้อมูลต้นทาง (Upstream URL) | License Tier | ข้อมูลล่าสุดบน Mirror | ใช้ตรวจจับที่ไหน |
| --- | --- | --- | --- | --- |
| `cisa-kev.json.gz` | [CISA KEV Catalog `known_exploited_vulnerabilities.json`](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) | `clearly-licensed` (US Gov Public Domain) | **1,821** CVEs (`211 KB`) | `ServiceVulns`, `EndpointVuln`, `VmFinding` (ติดป้าย KEV / Ransomware KEV) |
| `first-epss.csv.gz` | [FIRST.org EPSS `epss_scores-current.csv.gz`](https://epss.cyentia.com/epss_scores-current.csv.gz) | `clearly-licensed` (CC0) | **423,978** scores (`2.9 MB`) | `ServiceVulns`, `EndpointVuln`, `VmFinding` (คะแนนความเสี่ยงถูกโจมตีใน 30 วัน) |
| `nvd-cves-recent.json.gz` | [NIST NVD CVE API 2.0](https://services.nvd.nist.gov/rest/json/cves/2.0) *(ดึงย้อนหลัง 30 วันด้วย `NVD_API_KEY` บน GitHub Secret)* | `clearly-licensed` (US Gov Public Domain) | **31,258** CVEs (`14.1 MB`) | `NvdClient::sync()` (`vuln_cves`) และฐานจับคู่ช่องโหว่ Windows/Services |

---

### 2.5 กลุ่มระบุตัวตนอุปกรณ์และพิกัดเครือข่าย (MAC OUI & GeoIP)

| ไฟล์บน Mirror | แหล่งข้อมูลต้นทาง (Upstream URL) | License Tier | รอบซิงค์ | ข้อมูลล่าสุดบน Mirror | ใช้ทำอะไร |
| --- | --- | --- | --- | --- | --- |
| `ieee-oui.tsv.gz` | IEEE Registration Authority: [`oui.csv`](https://standards-oui.ieee.org/oui/oui.csv) (`MA-L`), [`mam.csv`](https://standards-oui.ieee.org/oui28/mam.csv) (`MA-M`), [`oui36.csv`](https://standards-oui.ieee.org/oui36/oui36.csv) (`MA-S`) | `clearly-licensed` (IEEE Public Registry) | เดือนละครั้ง (วันที่ 1, `sync-monthly.yml`) | **54,731** MAC prefixes (`568 KB`) | ระบุยี่ห้ออุปกรณ์จาก MAC Address (Inventory, BYOD, IoT, NAC) |
| `nuclei-community-templates.tar.gz` | [ProjectDiscovery `nuclei-templates` Latest Release](https://api.github.com/repos/projectdiscovery/nuclei-templates/releases/latest) *(ดึง `tarball_url` ล่าสุด หรือ override ด้วย `NUCLEI_TEMPLATES_URL`; ตรวจ gzip tar + ไฟล์ YAML `.yaml`/`.yml` >= 100 ไฟล์ก่อน publish)* | `clearly-licensed` (MIT) | ~10,000+ YAML templates | เดือนละครั้ง (วันที่ 1, `sync-monthly.yml`) | สแกนช่องโหว่ผ่าน `NucleiRunner` (VM Scanner) |
| `GeoLite2-Country.mmdb` | MaxMind GeoLite2 via [burachai-x/geolite-database](https://raw.githubusercontent.com/burachai-x/geolite-database/main/v2/GeoLite2-Country.mmdb) | `community-feeds` (CC BY-SA 4.0) | รายวัน (`sync-daily.yml`) | `3.4 MB` | ระบุประเทศของ IP ภายนอก (NDR, Attacks, VPN) |
| `GeoLite2-City.mmdb` | MaxMind GeoLite2 via [burachai-x/geolite-database](https://raw.githubusercontent.com/burachai-x/geolite-database/main/v2/GeoLite2-City.mmdb) | `community-feeds` (CC BY-SA 4.0) | รายวัน (`sync-daily.yml`) | `50.3 MB` | ระบุเมือง/พิกัด IP |
| `GeoLite2-ASN.mmdb` | MaxMind GeoLite2 via [burachai-x/geolite-database](https://raw.githubusercontent.com/burachai-x/geolite-database/main/v2/GeoLite2-ASN.mmdb) | `community-feeds` (CC BY-SA 4.0) | รายวัน (`sync-daily.yml`) | `9.0 MB` | ระบุองค์กร/ISP เจ้าของหมายเลข IP (ASN) |

---

## 3. แหล่งข้อมูล Live API ที่แจก URL ผ่าน `manifest.json` v2 (`endpoints` / `rss_sources`) และแหล่งยิงตรง

| แหล่งข้อมูล | Key ใน `manifest.json` v2 / เหตุผลที่ยิงตรง | การใช้งานใน SRAN |
| --- | --- | --- |
| **OSV.dev API** (`https://api.osv.dev/v1/querybatch`, `/v1/vulns/`) | `endpoints.osv_querybatch`, `endpoints.osv_vulns` — Query แบบเจาะจงตามแพ็กเกจ/เวอร์ชันจริงบนเครื่องลูกข่าย | สแกนช่องโหว่แพ็กเกจ Linux (`OsvClient`) |
| **Microsoft MSRC CVRF v3.0** (`https://api.msrc.microsoft.com/cvrf/v3.0/updates`, `/cvrf/`) | `endpoints.msrc_updates`, `endpoints.msrc_cvrf` — ดึงประกาศรายเดือนตาม Windows Build/KB | สแกนช่องโหว่ Windows (`MsrcClient`) |
| **NIST NVD CVE API 2.0** (`https://services.nvd.nist.gov/rest/json/cves/2.0`) | `endpoints.nvd_cve` — ใช้เป็น fallback / query เฉพาะเจาะจงเสริม `nvd-cves-recent.json.gz` | `NvdClient`, `WinAppClient` |
| **FIRST.org EPSS API** (`https://api.first.org/data/v1/epss`) | `endpoints.first_epss` — query คะแนน EPSS ราย CVE เมื่อจำเป็น | `OsvClient` |
| **crt.sh & RDAP** (`https://crt.sh/`, `https://rdap.org/domain/`) | `endpoints.crt_sh`, `endpoints.rdap_domain` — ตรวจสอบ CT Log และอายุโดเมนแบบ on-demand | `LookalikeHunterService`, `DomainReconService` |
| **Default VulnNews RSS (4 แหล่ง)** | `rss_sources` (`The Hacker News`, `BleepingComputer`, `SecurityWeek`, `ThaiCERT`) | ข่าวช่องโหว่ (`vuln-news:fetch`) |
| **Cloudflare GraphQL & REST v4 API** | เป็นข้อมูล Private Telemetry เฉพาะบัญชีและ Zone ขององค์กร (ต้องใช้ API Token) | ตรวจจับ WAF Events, Traffic Analytics และ Origin Bypass (`cloudflare:sync`) |
| **PhishTank** (`https://data.phishtank.com/data/<app_key>/online-valid.json.gz`) | ปิดอยู่โดยค่าเริ่มต้น — เปิดใช้ได้เองใน `/phishing?tab=feeds` เมื่อใส่ `app_key` หรือ Custom Mirror (ปฏิเสธ `.php_serialized` เสมอ) | เสริมฐานข้อมูลฟิชชิ่ง Tier-A & Tier-B ใน `PhishingFeedService` |

---

## 4. การตั้งค่าตัวแปร `.env` สำหรับ SRAN Security Center (Air-Gap & Integrity)

กำหนดค่าได้ที่ `webapp/config/feed_mirror.php` หรือผ่าน `.env`:

```env
# เปิด/ปิดการใช้ Mirror กลาง (ค่าเริ่มต้น: true)
SRAN_FEED_MIRROR_ENABLED=true

# เปลี่ยนเป็น Local Mirror ภายในองค์กรสำหรับระบบ Air-Gap
SRAN_FEED_MIRROR_BASE=https://github.com/srandevteams/sran-threat-feeds/releases/latest/download

# บังคับตรวจ SHA-256 กับ manifest.json ทุกครั้งก่อนนำไฟล์ไปใช้ (ค่าเริ่มต้น: true)
SRAN_FEED_MIRROR_VERIFY_SHA256=true

# Auto-Fallback กลับไปยัง URL ต้นทางเดิมอัตโนมัติเมื่อ Mirror ล่มหรือ Hash ไม่ตรง (Air-Gap ตั้งเป็น false)
SRAN_FEED_MIRROR_FALLBACK=true
```

---

## 5. การสร้างและเผยแพร่ Suricata TH/EN Knowledge Base (`suricata-th-kb.sqlite.gz`)

`suricata-th-kb.sqlite.gz` เป็นไฟล์ที่สร้างแบบ Local/Manual (workflow `manual-suricata-th-kb`) จากผลลัพธ์ JSONL (`families_th.jsonl` และ `signatures_th.jsonl`):

```bash
# สร้างไฟล์ dist/suricata-th-kb.sqlite.gz และ dist/manifest.partial.json แบบ local (ยังไม่ publish)
python scripts/build_suricata_th_kb.py \
  --source-dir "D:\Workspaces\Office\DGX_G10\suricata-th-kb\data\output" \
  --output dist/suricata-th-kb.sqlite.gz

# สร้างและอัปโหลดขึ้น rolling GitHub Release (latest) ผ่าน publish_release.py
python scripts/build_suricata_th_kb.py --publish
```
