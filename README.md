# Wazuh5-Ops Toolkit (`w5-ops`)

**Local-first Wazuh 4.x → 5.0 migration toolkit: `<45 KB` engine-limit decoder auto-splitter, offline/API Sigma batch log replay, 15-rule Wazuh 5.0 content pack, and CISA KEV / EPSS vulnerability triage.**

![Wazuh5-Ops Demo](assets/demo.gif)

## Why Wazuh5-Ops?

Migrating from Wazuh 4.x XML rules/decoders to Wazuh 5.0 YAML + Sigma hits three painful operational walls:
1. **The 50 KB Engine Limit (`RM-P-ENGINE-LIMIT`) & Legacy Helpers:** `wazuh-migrate` frequently outputs oversized YAML decoders (>50 KB) and deprecated `get_date()` calls that Wazuh 5.0.0 rejects.
2. **Regression Testing Custom Detections:** verifying Sigma rules and WCS normalization across syslog, Windows Events, and web logs in batch before cutover.
3. **Vulnerability Detection Noise:** thousands of raw CVEs obscuring the handful of actively exploited CISA KEV / high-EPSS vulnerabilities.

**`w5-ops`** solves all three **100% locally** (zero log or rule uploads):
- **`w5-ops split`:** XXE-safe 4.x XML + 5.0 YAML migrator, optional 90-day dead-rule pruner, automatic `get_date()` removal, `rule.level` → `critical/high/medium/low` mapping, and deterministic `parent -> child_2 -> ...` YAML splitting strictly `< 45 KB`.
- **`w5-ops replay`:** batch replay across offline WCS normalization + Sigma rules (or live Wazuh 5.0 Log Test API) with expected-rule assertions and Markdown/HTML diff reports.
- **`w5-ops triage-vulns`:** prioritizes Vulnerability Detection JSON exports with local CISA KEV + EPSS caches and exports CSV + Jira REST v3 JSON tickets.
- **`w5-ops init-pack`:** scaffolds 15 curated Wazuh 5.0 Sigma rules, Alerting Monitor templates (Slack, Teams, Webhook), and `docker-compose.wazuh5.yml` (highlighting the `1514/1515 -> 1517/TCP` port migration).

## Quickstart

```bash
# Run directly with uvx
uvx --from git+https://github.com/dakaribeckerer-art/wazuh5-ops.git w5-ops --help

# Or install locally
pip install wazuh5-ops
```

### Split Oversized Decoder, Replay Logs & Triage CVEs

```bash
# 1. Split a 140 KB oversized decoder into ordered <45 KB YAML children (stripping get_date())
w5-ops split ./oversized-decoder.yaml --max-bytes 45000 --out-dir ./split-decoders

# 2. Scaffold 15 Wazuh 5.0 Sigma rules, Alerting Monitors & Docker Compose testbed
w5-ops init-pack ./wazuh5-pack

# 3. Replay batch logs against Sigma rules & generate Markdown/HTML diff reports
w5-ops replay --rules ./wazuh5-pack/sigma --logs ./samples.log --report-md replay.md --report-html replay.html

# 4. Reduce 3,000 raw Vulnerability Detection CVEs to prioritized CISA KEV Jira tickets
w5-ops triage-vulns ./vulns.json --kev-cache ./kev.json --kev-only --jira-json tickets.json
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Success / all replay assertions passed / no blocking KEV alerts |
| `1` | Replay assertion failures or KEV findings when `--fail-on-kev` is enabled |
| `2` | Configuration, malformed XML/YAML/JSON, symlink refusal, or license error |

## License

MIT
