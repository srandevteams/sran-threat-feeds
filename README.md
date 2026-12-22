# SRAN Threat & Security Feeds (`sran-threat-feeds`)

Public, automated, SHA-256 verified mirror and pre-processed distribution of threat intelligence,
2-tier phishing lists, vulnerability catalogs (NVD / CISA KEV / FIRST EPSS), IEEE MAC OUI tables,
and GeoLite2 databases — published to a single rolling GitHub Release (`latest`).

Designed for **SRAN Security Center** and open for anyone to consume directly.

---

## Quick Usage

All files are published under the rolling **`latest`** release:

```text
https://github.com/srandevteams/sran-threat-feeds/releases/latest/download/<asset>
```

### 1. Fetch `manifest.json` (SHA-256 + Metadata + License Tier)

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

## Published Assets & Schedules

| Schedule | Workflow | Assets | Tier |
| --- | --- | --- | --- |
| **Every 2 hours** | `sync-fast.yml` | `phishing-domains-tier-a.txt.gz`, `phishing-urls-tier-b.txt.gz`, `mhearsh-iocs.csv.gz`, `mhearsh-file-hashes.csv.gz` *(published when upstream has >= 5 non-empty lines incl. header)*, `threatdefence-aad-{ip,domain,hash}.csv.gz` | `clearly-licensed` |
| **Every 6 hours** | `sync-vuln.yml` | `cisa-kev.json.gz`, `first-epss.csv.gz`, `nvd-cves-recent.json.gz` | `clearly-licensed` |
| **Every 6 hours** | `sync-vuln.yml` | `thai-brand-lookalikes.json.gz` (watch-only CT brand lookalikes) | `community-feeds` |
| **Daily (02:30 UTC)** | `sync-daily.yml` | `abuse-ch-ipblocklist.txt.gz`, `binarydefense.txt.gz`, `cps-cobaltstrike-ip.txt.gz`, `tor-exit.csv.gz`, `tor-relay.csv.gz` | `clearly-licensed` |
| **Daily (02:30 UTC)** | `sync-daily.yml` | `abuseipdb-s100-30d.ipv4.gz`, `firehol-level2.netset.gz`, `GeoLite2-{Country,City,ASN}.mmdb` | `community-feeds` |
| **Monthly (1st 02:00 UTC)** | `sync-monthly.yml` | `ieee-oui.tsv.gz` | `clearly-licensed` |

### Why 2-Tier Phishing Split?
Upstream `Phishing.Database` (`phishing-links-ACTIVE.txt`) is 65+ MB raw and mixes dedicated
phishing domains with shared cloud hosting URLs (such as `sites.google.com/view/...` or
`docs.google.com/forms/...`). `sync-fast.yml` pre-splits it into:
- **`phishing-domains-tier-a.txt.gz`**: Dedicated phishing domains safe for DNS / Zeek `Intel::DOMAIN` / Firewall EDL (shared cloud hosts & first-party safe roots are stripped).
- **`phishing-urls-tier-b.txt.gz`**: Full phishing URLs (including shared cloud hosts) for exact/prefix URL inspection (`Intel::URL`, proxy/webfilter/email analyzers).

---

## License & Compliance

See [`FEEDS.md`](FEEDS.md) for the complete Thai/English catalog of all 22 mirrored assets and upstream sources, and see [`NOTICE.md`](NOTICE.md) and [`ATTRIBUTION.md`](ATTRIBUTION.md) for the exact license tier
and attribution of every upstream dataset. Tooling in this repo is MIT-licensed ([`LICENSE`](LICENSE)).
