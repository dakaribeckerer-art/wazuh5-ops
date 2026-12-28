"""Exercise the Wazuh5-Ops migration, detection, and triage workflow through the CLI."""

from __future__ import annotations

import base64
import csv
import json
from pathlib import Path
from uuid import UUID

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ruamel.yaml import YAML
from typer.testing import CliRunner

from wazuh5_ops.cli import app


@pytest.fixture
def runner(monkeypatch: pytest.MonkeyPatch) -> CliRunner:
    monkeypatch.delenv("W5_OPS_LICENSE_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("W5_OPS_LICENSE_KEY", raising=False)
    return CliRunner()


def test_w5_ops_end_to_end(runner: CliRunner, tmp_path: Path) -> None:
    decoder = tmp_path / "oversized-decoder.yaml"
    decoder_text = ["name: oversized-decoder\nparents:\n  - syslog\nnormalize:\n"]
    for index in range(1200):
        decoder_text.append(
            f"  - map:\n      - event.sequence: {index}\n      - message: sample-{'x' * 56}\n"
        )
        if index % 100 == 0:
            decoder_text.append("      - event.created: +get_date($timestamp)\n")
    decoder.write_text("".join(decoder_text), encoding="utf-8")
    assert 135_000 < decoder.stat().st_size < 145_000

    split_out = tmp_path / "split_out"
    split = runner.invoke(app, [
        "split", str(decoder), "--max-bytes", "45000", "--out-dir", str(split_out),
        "--format", "json",
    ])
    assert split.exit_code == 0, split.output
    split_report = json.loads(split.stdout)
    assert split_report["total_blocks"] == 1200
    assert split_report["removed_get_date_count"] == 12
    chunks = sorted(split_out.glob("*.yml"))
    assert len(chunks) == 4
    assert {chunk.name for chunk in chunks} == {
        chunk["filename"] for chunk in split_report["chunks"]
    }
    for chunk in chunks:
        body = chunk.read_bytes()
        assert len(body) < 45000
        assert b"get_date(" not in body

    pack_dir = tmp_path / "pack_dir"
    pack = runner.invoke(app, ["init-pack", str(pack_dir)])
    assert pack.exit_code == 0, pack.output
    sigma_dir = pack_dir / "sigma"
    yaml = YAML(typ="safe")
    rule_ids = {
        path.stem: yaml.load(path.read_text(encoding="utf-8"))["id"]
        for path in sigma_dir.glob("*.yml")
    }
    assert len(rule_ids) == len({UUID(rule_id) for rule_id in rule_ids.values()}) == 15
    monitors = sorted((pack_dir / "monitors").glob("*.json"))
    assert [monitor.stem for monitor in monitors] == ["slack", "teams", "webhook"]
    for monitor in monitors:
        template = json.loads(monitor.read_text(encoding="utf-8"))
        filters = template["inputs"][0]["search"]["query"]["query"]["bool"]["filter"]
        assert {"terms": {"severity": ["high", "critical"]}} in filters
    assert (pack_dir / "docker-compose.wazuh5.yml").is_file()

    lines = [f"Dec 28 11:58:{index:02} web01 cron[20]: job completed" for index in range(8)]
    other_events: list[tuple[str, dict[str, object]]] = [
        ("w5-sudoers-modification", {"file.path": "/etc/sudoers", "event.action": "modified"}),
        ("w5-docker-sock-access", {"file.path": "/var/run/docker.sock", "process.name": "bash"}),
        ("w5-cron-persistence", {"file.path": "/etc/cron.d/sample", "event.action": "created"}),
        ("w5-cloud-metadata-ssrf", {
            "destination.ip": "169.254.169.254", "network.protocol": "http",
        }),
        ("w5-encoded-powershell", {"process.command_line": "pwsh.exe -enc SYNTHETIC"}),
        ("w5-webshell-indicator", {"process.parent.name": "w3wp.exe", "process.name": "cmd.exe"}),
        ("w5-nextjs-middleware-header", {"http.request.headers.x-middleware-subrequest": "sample"}),
        ("w5-sqli-probe", {"http.request.uri": "/search?q=union%20select"}),
        ("w5-kerberos-ticket-audit", {
            "winlog.event_id": 4769, "winlog.event_data.TicketEncryptionType": "0x17",
        }),
        ("w5-admin-apikey-creation", {"event.action": "api_key_created", "api_key.role": "admin"}),
        ("w5-pipe-to-shell", {"process.command_line": "curl [redacted] | /bin/sh"}),
        ("w5-passwd-shadow-read", {"file.path": "/etc/shadow", "event.action": "read"}),
    ]
    lines.extend(json.dumps(event) for _, event in other_events)
    lines.extend(
        f"Dec 28 11:58:{index:02} web01 sshd[195]: "
        "Failed password for invalid user guest from 192.0.2.9 port 30211 ssh2"
        for index in range(10)
    )
    lines.extend(
        f"WinEventLog: Security: 4625 Account Name: user-{index}; Source Network Address: 192.0.2.8"
        for index in range(10)
    )
    lines.extend(json.dumps({
        "event": {"id": f"iis-{index}", "original": "IIS module anomaly CVE-2026-142748"},
        "iis": {"module": {"name": "NemesIIS (synthetic telemetry)"}},
    }) for index in range(10))
    logs = tmp_path / "samples.log"
    logs.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report_md = tmp_path / "report.md"
    report_html = tmp_path / "report.html"
    replay = runner.invoke(app, [
        "replay", "--rules", str(sigma_dir), "--logs", str(logs),
        "--report-md", str(report_md), "--report-html", str(report_html), "--format", "json",
    ])
    assert replay.exit_code == 0, replay.output
    replay_report = json.loads(replay.stdout)
    assert replay_report["events_processed"] == 50
    assert replay_report["rules_loaded"] == 15
    assert replay_report["events_matched"] == 42
    assert [event["matched_rules"] for event in replay_report["results"]] == (
        [[]] * 8 + [[rule_ids[slug]] for slug, _ in other_events]
        + [[rule_ids["w5-ssh-bruteforce"]]] * 10
        + [[rule_ids["w5-win-failed-logon-burst"]]] * 10
        + [[rule_ids["w5-nemesiis-cve-2026-142748"]]] * 10
    )
    markdown = report_md.read_text(encoding="utf-8")
    assert rule_ids["w5-nemesiis-cve-2026-142748"] in markdown
    assert rule_ids["w5-ssh-bruteforce"] in report_html.read_text(encoding="utf-8")

    vulns = tmp_path / "vulns.json"
    records = [{
        "agent": {"id": "001", "name": "web01"},
        "package": {"name": "example", "version": "1.0"},
        "vulnerability": {"id": f"CVE-2026-{index:04}", "score": {"base": 5 + index % 6}},
    } for index in range(1000, 4000)]
    vulns.write_text(json.dumps({"data": {"affected_items": records}}), encoding="utf-8")
    kev = tmp_path / "kev.json"
    kev.write_text(json.dumps({"vulnerabilities": [
        {"cveID": f"CVE-2026-{index}", "dateAdded": "2026-12-01", "dueDate": "2026-12-31"}
        for index in (1002, 1003, 1004, 1010)
    ]}), encoding="utf-8")
    csv_out = tmp_path / "triage.csv"
    jira_out = tmp_path / "tickets.json"
    triage = runner.invoke(app, [
        "triage-vulns", str(vulns), "--kev-cache", str(kev), "--kev-only",
        "--csv-out", str(csv_out), "--jira-json", str(jira_out), "--format", "json",
    ])
    assert triage.exit_code == 0, triage.output
    summary = json.loads(triage.stdout)
    assert summary["total_input"] == 3000
    assert summary["kev_matches"] == summary["output_count"] == 4
    expected_cves = ["CVE-2026-1010", "CVE-2026-1004", "CVE-2026-1003", "CVE-2026-1002"]
    with csv_out.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert [row["cve_id"] for row in rows] == expected_cves
    assert [float(row["priority_score"]) for row in rows] == [107, 107, 106, 105]
    project, = json.loads(jira_out.read_text(encoding="utf-8"))["projects"]
    assert project["key"] == "SOC"
    assert [issue["summary"].split()[0] for issue in project["issues"]] == expected_cves
    assert all(issue["priority"] == "Highest" for issue in project["issues"])


def test_triage_epss_threshold_and_exit_codes(runner: CliRunner, tmp_path: Path) -> None:
    vulns = tmp_path / "vulns.json"
    vulns.write_text(json.dumps({"vulnerabilities": [
        {"cve": "CVE-2026-1000", "cvss": 7.5}, {"cve": "CVE-2026-1001"},
    ]}), encoding="utf-8")
    kev = tmp_path / "kev.json"
    kev.write_text('{"cve-2026-1001": {}}', encoding="utf-8")
    epss = tmp_path / "epss.csv"
    epss.write_text(
        "#model_version:v2025.03.14,score_date:2026-12-28\n"
        "cve,epss,percentile\nCVE-2026-1000,0.75,0.99\nCVE-2026-1001,0.25,0.9\n",
        encoding="utf-8",
    )
    args = ["triage-vulns", str(vulns), "--epss-cache", str(epss), "--fail-on-kev"]
    clean = runner.invoke(app, args)
    assert clean.exit_code == 0, clean.output
    filtered = runner.invoke(app, [
        *args, "--kev-cache", str(kev), "--min-epss", "0.5", "--format", "json",
    ])
    assert filtered.exit_code == 1, filtered.output
    summary = json.loads(filtered.stdout)
    assert summary["kev_matches"] == summary["high_epss_matches"] == summary["output_count"] == 1
    assert summary["items"][0]["priority_score"] == 45.0
    invalid = runner.invoke(app, [*args, "--min-epss", "nan"])
    assert invalid.exit_code == 2, invalid.output


def test_replay_assertion_and_output_errors(runner: CliRunner, tmp_path: Path) -> None:
    rules = tmp_path / "rules"
    rules.mkdir()
    logs = tmp_path / "samples.log"
    logs.write_text("Dec 28 11:58:00 web01 cron[20]: job completed\n", encoding="utf-8")
    assertions = tmp_path / "expected.json"
    assertions.write_text('{"0": ["missing-rule"]}', encoding="utf-8")
    args = ["replay", "--rules", str(rules), "--logs", str(logs), "--assertions", str(assertions)]
    failed = runner.invoke(app, args)
    assert failed.exit_code == 1, failed.output
    assert "assertion failed" in failed.stdout
    invalid_url = runner.invoke(app, [*args, "--api-url", "/relative/path"])
    assert invalid_url.exit_code == 2, invalid_url.output
    report_link = tmp_path / "report.md"
    report_link.symlink_to(assertions)
    refused = runner.invoke(app, [*args, "--report-md", str(report_link)])
    assert refused.exit_code == 2, refused.output
    assert assertions.read_text(encoding="utf-8") == '{"0": ["missing-rule"]}'


def test_pack_and_triage_refuse_symlink_destinations(runner: CliRunner, tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    pack = tmp_path / "pack"
    pack.mkdir()
    (pack / "monitors").symlink_to(outside, target_is_directory=True)
    refusal = runner.invoke(app, ["init-pack", str(pack)])
    assert refusal.exit_code == 2, refusal.output
    assert list(outside.iterdir()) == []
    assert list((pack / "sigma").iterdir()) == []

    vulns = tmp_path / "vulns.json"
    vulns.write_text("[]", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(outside / "tickets.json")
    csv_out = tmp_path / "triage.csv"
    refusal = runner.invoke(app, [
        "triage-vulns", str(vulns), "--csv-out", str(csv_out), "--jira-json", str(link),
    ])
    assert refusal.exit_code == 2, refusal.output
    assert not csv_out.exists()
    assert list(outside.iterdir()) == []


def test_cli_verifies_license_offline(runner: CliRunner, monkeypatch: pytest.MonkeyPatch) -> None:
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes_raw()
    payload = b'{"email":"soc@example.com","tier":"pro","issued_at":"2026-12-28"}'
    payload_b64 = base64.urlsafe_b64encode(payload).decode("ascii")
    signature_b64 = base64.urlsafe_b64encode(private_key.sign(payload)).decode("ascii")
    token = f"{payload_b64}.{signature_b64}"
    monkeypatch.setenv("W5_OPS_LICENSE_PUBLIC_KEY", base64.urlsafe_b64encode(public_key).decode())
    monkeypatch.setenv("W5_OPS_LICENSE_KEY", token)
    assert runner.invoke(app, ["version"]).exit_code == 0
    assert runner.invoke(app, ["--license-key", "invalid", "version"]).exit_code == 2
    monkeypatch.delenv("W5_OPS_LICENSE_KEY")
    assert runner.invoke(app, ["--license-key", token, "version"]).exit_code == 0
