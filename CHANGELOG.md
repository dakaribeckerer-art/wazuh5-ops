# Changelog

All notable changes to `wazuh5-ops` are documented here.

## [0.1.0] - 2026-12-28

### Added
- **Wazuh 4.x → 5.0 Migrator & `<45 KB` Decoder Auto-Splitter (`w5-ops split`):** XXE-safe 4.x XML importer, 90-day dead-rule pruner, automatic removal of legacy `get_date()` helpers rejected by Wazuh 5.0.0, legacy `rule.level` to severity mapping, and deterministic `parent -> child` YAML splitting strictly under the 50 KB `RM-P-ENGINE-LIMIT`.
- **Batch Sigma & Log-Test Replay (`w5-ops replay`):** deterministic offline WCS normalizer + Sigma detection engine AND live Wazuh 5.0 Log Test HTTP API client, assertion diffs (`expected_rule_ids`), and Markdown/HTML diff reports.
- **CISA KEV + EPSS Vulnerability Triage (`w5-ops triage-vulns`):** reduces noisy Vulnerability Detection JSON exports (3,000+ CVEs) to prioritized KEV/EPSS CSV and Jira REST v3 tickets.
- **Wazuh 5.0 Content Pack (`w5-ops init-pack`):** 15 curated Wazuh 5.0 defensive Sigma rules (including `CVE-2026-142748` NemesIIS, SSH brute-force, Windows 4625/4769, container/cloud detections), Alerting Monitor templates (Slack/Teams/Webhook), and a `docker-compose.wazuh5.yml` testbed noting the `1514/1515 -> 1517/TCP` port migration.
- Offline Ed25519 Pro license verification.
