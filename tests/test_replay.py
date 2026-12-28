from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from ruamel.yaml import YAML

from wazuh5_ops.replay import (
    DOCKER_COMPOSE_WAZUH5_TEMPLATE,
    ReplayError,
    load_assertions,
    load_sigma_rules,
    normalize_log_line,
    render_replay_html,
    render_replay_markdown,
    replay_logs,
)


@pytest.fixture
def rules_directory(tmp_path: Path) -> Path:
    directory = tmp_path / "rules"
    directory.mkdir()
    (directory / "windows").mkdir()
    (directory / "ssh.yml").write_text(
        """\
id: ssh-failure
title: SSH authentication failure
level: high
logsource: {product: linux, service: sshd}
tags: [attack.t1110]
detection:
  selection:
    process.name: sshd
    message|startswith: Failed password
    message|contains|all: [invalid user, ' from ']
  filter_known:
    source.ip: 192.0.2.9
  condition: selection and not filter_known
""",
        encoding="utf-8",
    )
    (directory / "windows" / "login.yaml").write_text(
        """\
id: windows-event
title: Windows authentication or process event
detection:
  selection_failure:
    winlog.event_id: 4625
    user.name: [alice, bob]
  selection_process:
    winlog.event_id: 4688
    process.command_line|re: '^cmd\\.exe /c .+$'
  condition: 1 of selection*
""",
        encoding="utf-8",
    )
    (directory / "http.yaml").write_text(
        """\
id: http-denied
title: HTTP access denied
detection:
  selection_category:
    event.category: web
    http.response.status_code: [401, 403]
  selection_uri:
    http.request.uri|startswith: /admin/
  condition: all of selection*
""",
        encoding="utf-8",
    )
    (directory / "iis.yml").write_text(
        """\
id: iis-page
title: IIS page request
detection:
  selection:
    http.request.uri|endswith: .aspx
  condition: selection
""",
        encoding="utf-8",
    )
    return directory


def test_offline_batch_replay(rules_directory: Path, tmp_path: Path) -> None:
    rules = load_sigma_rules(rules_directory)
    assert [rule.id for rule in rules] == [
        "http-denied", "iis-page", "ssh-failure", "windows-event",
    ]
    assert rules[2].tags == ("attack.t1110",)
    assert rules[2].logsource == {"product": "linux", "service": "sshd"}
    assert rules[2].level == "high"

    syslog = [f"Dec  8 09:00:{i:02} web01 cron[20]: job completed" for i in range(10)]
    ssh = [
        f"Dec  8 09:01:{i:02} bastion sshd[{100 + i}]: "
        f"Failed password for invalid user guest from 192.0.2.{i} port 30211 ssh2"
        for i in range(10)
    ]
    windows = [
        'EventID=4625 User=Alice SourceIP=198.51.100.10 CommandLine="C:\\Tools\\agent.exe --check"',
        "WinEventLog: Security: 4688 Account Name: Bob; Source Network Address: 2001:db8::10; "
        "Process Command Line: cmd.exe /c whoami",
    ] * 5
    iis = [
        json.dumps({
            "event": {"id": f"iis-{i}", "category": "web"},
            "http": {"request": {"uri": "/admin/login.aspx"}, "response": {"status_code": 403}},
            "user": {"name": "<script>alert(1)</script>"},
            "source": {"ip": "203.0.113.8"},
        })
        for i in range(10)
    ]
    ok = [
        json.dumps({
            "event_id": f"ok-{i}",
            "event": {"category": "web", "original": "original IIS access log"},
            "http.request.uri": "/admin/health",
            "http.response.status_code": 200,
        })
        for i in range(10)
    ]
    assertions = tmp_path / "assertions.yml"
    assertions.write_text(
        """\
0: []
10: [ssh-failure]
19: []
20: [windows-event]
iis-0: [iis-page, http-denied, iis-page]
iis-1: [http-denied, absent-rule]
iis-2: [http-denied]
ok-0: []
""",
        encoding="utf-8",
    )
    report = replay_logs(
        rules, syslog + ssh + windows + iis + ok, assertions=load_assertions(assertions),
    )

    assert report.mode == "offline"
    assert report.rules_loaded == 4
    assert report.events_processed == 50
    assert report.events_matched == 29
    assert report.assertions_total == 8
    assert report.assertions_passed == 6
    assert report.assertions_failed == 2
    assert [event.matched_rules for event in report.results] == (
        [()] * 10 + [("ssh-failure",)] * 9 + [()] + [("windows-event",)] * 10
        + [("http-denied", "iis-page")] * 10 + [()] * 10
    )
    assert report.results[0].normalized_fields == {
        "event.original": syslog[0],
        "host.hostname": "web01",
        "process.name": "cron",
        "message": "job completed",
    }
    assert report.results[10].normalized_fields["source.ip"] == "192.0.2.0"
    assert report.results[20].normalized_fields == {
        "event.original": windows[0],
        "winlog.event_id": "4625",
        "user.name": "Alice",
        "source.ip": "198.51.100.10",
        "process.command_line": r"C:\Tools\agent.exe --check",
    }
    assert report.results[21].normalized_fields["source.ip"] == "2001:db8::10"
    assert report.results[21].event_id == "4688"
    assert report.results[21].assertion_passed is None
    assert report.results[30].event_id == "iis-0"
    assert report.results[30].assertion_passed is True
    assert report.results[30].normalized_fields == {
        "event.id": "iis-0",
        "event.category": "web",
        "event.original": iis[0],
        "http.request.uri": "/admin/login.aspx",
        "http.response.status_code": "403",
        "user.name": "<script>alert(1)</script>",
        "source.ip": "203.0.113.8",
    }
    assert report.results[31].assertion_passed is False
    assert report.results[32].assertion_passed is False
    assert report.results[40].event_id == "ok-0"
    assert report.results[40].normalized_fields["event.original"] == "original IIS access log"

    markdown = render_replay_markdown(report)
    assert "| offline | 4 | 50 | 29 | 8 | 6 | 2 |" in markdown
    assert "| 31 | iis-1 | http-denied, iis-page | http-denied, absent-rule |" in markdown
    assert "| absent-rule | iis-page | FAIL |" in markdown
    assert "### Event 49" in markdown
    assert "    " + ssh[0] in markdown

    html = render_replay_html(report)
    assert "<!doctype html>" in html
    assert "<td>absent-rule</td><td>iis-page</td><td>FAIL</td>" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script" not in html
    assert "<link" not in html
    assert "<summary>Event 49</summary>" in html


def test_api_batch_uses_wazuh_results_and_session_token() -> None:
    lines = ["custom log A", "custom log B", "custom log C"]
    responses = [
        {"error": 0, "data": {"token": "session-token", "output": {
            "wcs_fields": {"event": {"id": "api-A"}, "source": {"ip": "203.0.113.10"}},
            "matched_rule_ids": ["api-rule", 123],
        }}},
        {"error": 0, "data": {"output": {"data": {"user.name": "Ada"}, "rule": {"id": "124"}}}},
        {"normalized_fields": {}, "matched_rules": []},
    ]
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        index = len(requests)
        assert request.method == "PUT"
        assert request.url == httpx.URL("https://wazuh.example:55000/logtest")
        assert request.headers["Authorization"] == "Bearer jwt-token"
        body = {"event": lines[index], "log_format": "syslog", "location": "w5-replay"}
        if index:
            body["token"] = "session-token"
        assert json.loads(request.content) == body
        requests.append(request)
        return httpx.Response(200, json=responses[index])

    report = replay_logs(
        [], lines, assertions={"api-A": ("123", "api-rule"), "1": ("125",), "2": ()},
        api_url="https://wazuh.example:55000/", api_token="jwt-token",
        transport=httpx.MockTransport(handler), timeout=3.0,
    )
    assert len(requests) == 3
    assert report.mode == "api"
    assert report.events_processed == 3
    assert report.events_matched == 2
    assert report.assertions_total == 3
    assert report.assertions_passed == 2
    assert report.assertions_failed == 1
    assert report.results[0].normalized_fields == {"event.id": "api-A", "source.ip": "203.0.113.10"}
    assert report.results[0].matched_rules == ("api-rule", "123")
    assert report.results[1].normalized_fields == {"user.name": "Ada"}
    assert report.results[1].matched_rules == ("124",)
    assert report.results[2].matched_rules == ()


@pytest.mark.parametrize(
    ("status", "payload", "error"),
    [(401, {}, "401"), (200, {"error": 1}, "returned error 1"), (200, {}, "neither fields")],
)
def test_api_errors_include_event_index(status: int, payload: object, error: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/custom/logtest"
        assert "Authorization" not in request.headers
        return httpx.Response(status, json=payload)

    with pytest.raises(ReplayError, match=f"Log Test failed for event 0: .*{error}"):
        replay_logs([], ["log"], api_url="http://localhost/custom/logtest",
                    transport=httpx.MockTransport(handler))


def test_invalid_inputs_and_json_assertions(tmp_path: Path) -> None:
    (tmp_path / "bad.yml").write_text("title: Missing rule ID\ndetection: {}\n", encoding="utf-8")
    with pytest.raises(ReplayError, match=r"bad\.yml: id must be"):
        load_sigma_rules(tmp_path)

    assertions = tmp_path / "assertions.json"
    assertions.write_text('{"0": [], "index-1": [42, "sigma-id"]}', encoding="utf-8")
    assert load_assertions(assertions) == {"0": (), "index-1": ("42", "sigma-id")}
    assertions.write_text('{"0": "scalar"}', encoding="utf-8")
    with pytest.raises(ReplayError, match="must be a list"):
        load_assertions(assertions)


def test_normalization_fallback_and_syslog_ipv6() -> None:
    assert normalize_log_line("{malformed JSON") == {"event.original": "{malformed JSON"}
    assert normalize_log_line("{}") == {"event.original": "{}"}
    assert normalize_log_line(
        "<34>Jan 10 13:15:40 host sshd[1]: Connection closed by [2001:db8::5] port 443"
    )["source.ip"] == "2001:db8::5"


def test_windows_attributes_and_assertion_precedence() -> None:
    log = (
        'WinEventLog: [Security] | 4625 User=system Computer=workstation TargetUserName=Alice '
        'SourceIP=198.51.100.10 CommandLine="agent.exe --message User=other"'
    )
    report = replay_logs([], [log, log], assertions={"0": (), "4625": ("absent-rule",)})
    assert report.results[0].normalized_fields == {
        "event.original": log,
        "winlog.event_id": "4625",
        "user.name": "Alice",
        "source.ip": "198.51.100.10",
        "process.command_line": "agent.exe --message User=other",
    }
    assert report.results[0].assertion_passed is True
    assert report.results[1].assertion_passed is False


def test_compose_template() -> None:
    document = YAML(typ="safe").load(DOCKER_COMPOSE_WAZUH5_TEMPLATE)
    manager = document["services"]["manager"]
    assert manager["image"] == "wazuh/wazuh-manager:5.0.0"
    assert "127.0.0.1:1517:1517/tcp" in manager["ports"]
    assert "1514/1515 -> 1517/TCP" in DOCKER_COMPOSE_WAZUH5_TEMPLATE
