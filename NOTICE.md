# Third-Party Data Notices & License Tiers

`sran-threat-feeds` mirrors and pre-processes public security datasets into a single
rolling GitHub Release (`latest`) with SHA-256 verification via `manifest.json`.

Every asset in `manifest.json` carries a `license_tier` field so commercial products
and community users can choose exactly which datasets fit their compliance policy.

---

## Tier 1: `clearly-licensed` (Permissive / Public Domain / Government / Registry)

| Asset | Upstream Source | License / Terms |
| --- | --- | --- |
| `phishing-domains-tier-a.txt.gz` | [Phishing-Database/Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | MIT License |
| `phishing-urls-tier-b.txt.gz` | [Phishing-Database/Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | MIT License |
| `mhearsh-iocs.csv.gz`, `mhearsh-file-hashes.csv.gz` | [mhearsh/threat-intel-feed](https://github.com/mhearsh/threat-intel-feed) | Public open threat-intel aggregation |
| `threatdefence-aad-{ip,domain,hash}.csv.gz` | [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | MIT License |
| `abuse-ch-ipblocklist.txt.gz`, `binarydefense.txt.gz`, `cps-cobaltstrike-ip.txt.gz` | [CriticalPathSecurity/Public-Intelligence-Feeds](https://github.com/CriticalPathSecurity/Public-Intelligence-Feeds) | Apache-2.0 / Public feeds |
| `tor-exit.csv.gz`, `tor-relay.csv.gz` | Tor Project Onionoo API via [burachai-x/tornode-database](https://github.com/burachai-x/tornode-database) | Public Tor Metrics data / MIT |
| `cisa-kev.json.gz` | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | US Government Public Domain |
| `first-epss.csv.gz` | [FIRST.org EPSS](https://www.first.org/epss/) | Public / CC0 |
| `nvd-cves-recent.json.gz` | [NIST NVD CVE API 2.0](https://nvd.nist.gov/) | US Government Public Domain (see `ATTRIBUTION.md`) |
| `ieee-oui.tsv.gz` | [IEEE Registration Authority](https://standards-oui.ieee.org/) (`MA-L`, `MA-M`, `MA-S`) | Public IEEE registry assignment data |

---

## Tier 2: `community-feeds` (Attribution / Non-Commercial Upstream Notices)

| Asset | Upstream Source | Notice / Terms |
| --- | --- | --- |
| `abuseipdb-s100-30d.ipv4.gz` | [borestad/blocklist-abuseipdb](https://github.com/borestad/blocklist-abuseipdb) | Upstream repo does not specify a license; derived from AbuseIPDB community reports. Review before commercial redistribution. |
| `firehol-level2.netset.gz` | [firehol/blocklist-ipsets](https://github.com/firehol/blocklist-ipsets) | Aggregates DShield / Blocklist.de / Greensnow; some upstream feeds specify non-commercial terms. |
| `GeoLite2-{Country,City,ASN}.mmdb` | MaxMind GeoLite2 via [burachai-x/geolite-database](https://github.com/burachai-x/geolite-database) | GeoLite2 EULA / CC BY-SA 4.0 attribution required (see `ATTRIBUTION.md`). |
| `thai-brand-lookalikes.json.gz` | Public Certificate Transparency logs via [ctlogs.dev](https://ctlogs.dev/) (primary) and [crt.sh](https://crt.sh/) (fallback) | Public RFC 6962 Certificate Transparency log data; watch-only brand lookalike monitoring (not an auto-blocklist). |
