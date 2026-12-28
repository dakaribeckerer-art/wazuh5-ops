"""Replay logs against Sigma rules or the Wazuh Log Test API."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from fnmatch import fnmatchcase
from html import escape
from ipaddress import ip_address
from pathlib import Path
from textwrap import indent
from typing import cast

import httpx
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from .models import ReplayEventResult, ReplayReport

DOCKER_COMPOSE_WAZUH5_TEMPLATE = """\
name: wazuh5-logtest
services:
  manager:
    image: wazuh/wazuh-manager:5.0.0
    hostname: wazuh-manager
    ports:
      - "127.0.0.1:55000:55000/tcp"  # Wazuh API
      - "127.0.0.1:1517:1517/tcp"  # Agent port migration: 1514/1515 -> 1517/TCP
"""

_SYSLOG = re.compile(
    r"^(?:<\d+>)?(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r"\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?P<host>\S+)\s+"
    r"(?P<process>[^\s:\[]+)(?:\[\d+\])?:\s*(?P<message>.*)$",
    re.IGNORECASE | re.DOTALL,
)
_IP_CANDIDATE = re.compile(
    r"(?<![\w.])(?:[a-f0-9]*:[a-f0-9:.]*:[a-f0-9:.]*|\d{1,3}(?:\.\d{1,3}){3})"
    r"(?!\w|\.\d)",
    re.IGNORECASE,
)
_WINDOWS_PREFIX = re.compile(r"^\s*WinEventLog\b", re.IGNORECASE)
_WINDOWS_HEADER_ID = re.compile(
    r"^\s*WinEventLog\b[\s:|,]*(?:\[?[\w-]+\]?[\s:|,]+){0,2}?"
    r"(?:AUDIT_\w+\()?([0-9]+)\b",
    re.IGNORECASE,
)
_WINDOWS_ATTRIBUTE = re.compile(
    r'''(?P<quoted>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|'''
    r"(?<![\w-])(?:(?P<event>event[ _-]?id)|"
    r"(?P<target_user>target[ _-]?user[ _-]?name)|"
    r"(?P<user>account[ _-]?name|user(?:[ _-]?name)?)|"
    r"(?P<source>source[ _-]?(?:network[ _-]?address|address|ip)|src(?:[ _-]?ip)?|ip[ _-]?address)|"
    r"(?P<command>process[ _-]?command[ _-]?line|command(?:[ _-]?line)?|cmd(?:[ _-]?line)?))"
    r"\s*[:=]\s*|(?<![\w-])(?P<other>[a-z][\w.-]*)\s*=\s*",
    re.IGNORECASE,
)
_WINDOWS_FIELDS = {
    "event": "winlog.event_id",
    "user": "user.name",
    "source": "source.ip",
    "command": "process.command_line",
}


class ReplayError(ValueError):
    """Replay input or the Log Test API response could not be processed."""


@dataclass(frozen=True)
class SigmaRule:
    id: str
    title: str
    level: str
    logsource: dict[str, object]
    detection: dict[str, object]
    tags: tuple[str, ...] = ()


def _mapping(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise ReplayError(f"{label} must be a mapping with string keys")
    return cast("dict[str, object]", value)


def _string(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ReplayError(f"{label} must be a non-empty string")
    return value


def _id(value: object, label: str) -> str:
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return _string(value, label)


def _read_yaml(path: Path) -> object:
    return YAML(typ="safe").load(path.read_text(encoding="utf-8-sig"))


def load_sigma_rules(rules_dir: Path) -> list[SigmaRule]:
    """Read Sigma rule files in path order, including nested rule directories."""
    if not rules_dir.is_dir():
        raise ReplayError(f"Sigma rule directory does not exist: {rules_dir}")
    rules: list[SigmaRule] = []
    for path in sorted(rules_dir.rglob("*")):
        if path.suffix not in {".yml", ".yaml"} or not path.is_file():
            continue
        try:
            data = _mapping(_read_yaml(path), "rule")
            tags = data.get("tags", [])
            if not isinstance(tags, list):
                raise ReplayError("tags must be a list")
            rules.append(
                SigmaRule(
                    id=_string(data.get("id"), "id"),
                    title=_string(data.get("title"), "title"),
                    level=_string(data.get("level", "informational"), "level"),
                    logsource=_mapping(data.get("logsource", {}), "logsource"),
                    detection=_mapping(data.get("detection"), "detection"),
                    tags=tuple(_string(tag, "tag") for tag in tags),
                )
            )
        except (OSError, YAMLError, ValueError) as exc:
            raise ReplayError(f"Cannot load Sigma rule from {path}: {exc}") from exc
    return rules


def load_assertions(path: Path) -> dict[str, tuple[str, ...]]:
    """Read a YAML or JSON mapping of event identifiers to expected rule IDs."""
    try:
        data = _read_yaml(path)
        if not isinstance(data, dict):
            raise ReplayError("assertions must be a mapping")
        assertions: dict[str, tuple[str, ...]] = {}
        for key, values in data.items():
            event_id = _id(key, "assertion key")
            if event_id in assertions:
                raise ReplayError(f"duplicate assertion key {event_id!r}")
            if not isinstance(values, list):
                raise ReplayError(f"assertion for {event_id!r} must be a list")
            assertions[event_id] = tuple(_id(value, "rule ID") for value in values)
    except (OSError, YAMLError, ValueError) as exc:
        raise ReplayError(f"Cannot load assertions from {path}: {exc}") from exc
    return assertions


def _flatten(data: dict[str, object], prefix: str = "") -> dict[str, str]:
    fields: dict[str, str] = {}
    for key, value in data.items():
        name = f"{prefix}.{key}" if prefix else key
        if isinstance(value, dict):
            fields.update(_flatten(cast("dict[str, object]", value), name))
        else:
            fields[name] = value if isinstance(value, str) else json.dumps(value, sort_keys=True)
    return fields


def _json_object(raw_line: str) -> dict[str, object]:
    if raw_line.lstrip().startswith("{"):
        try:
            return _mapping(json.loads(raw_line), "JSON event")
        except json.JSONDecodeError:
            pass
    return {}


def _find_ip(text: str) -> str | None:
    for match in _IP_CANDIDATE.finditer(text):
        candidate = match[0].rstrip(".")
        try:
            ip_address(candidate)
        except ValueError:
            continue
        return candidate
    return None


def _windows_fields(raw_line: str) -> dict[str, str]:
    attributes = [m for m in _WINDOWS_ATTRIBUTE.finditer(raw_line) if m.lastgroup != "quoted"]
    if not _WINDOWS_PREFIX.match(raw_line) and not any(m.lastgroup == "event" for m in attributes):
        return {}

    values: dict[str, str] = {}
    for index, match in enumerate(attributes):
        key = match.lastgroup
        if key is None or key == "other":
            continue
        end = attributes[index + 1].start() if index + 1 < len(attributes) else len(raw_line)
        value = raw_line[match.end():end].strip().rstrip("|;, \t")
        if key != "command":
            value = value.partition("\n")[0].rstrip()
        quoted = _WINDOWS_ATTRIBUTE.fullmatch(value)
        if quoted and quoted.lastgroup == "quoted":
            value = value[1:-1]
        if key == "event":
            number = re.match(r"\d+\b", value)
            value = number[0] if number else ""
        elif key == "source":
            value = _find_ip(value) or ""
        if value:
            values.setdefault(key, value)
    if target_user := values.pop("target_user", None):
        values["user"] = target_user
    fields = {_WINDOWS_FIELDS[key]: value for key, value in values.items()}
    if header := _WINDOWS_HEADER_ID.match(raw_line):
        fields.setdefault("winlog.event_id", header[1])
    return fields


def normalize_log_line(raw_line: str) -> dict[str, str]:
    """Normalize JSON, traditional syslog, and Windows Event text to WCS fields."""
    if data := _json_object(raw_line):
        fields = _flatten(data)
        fields.setdefault("event.original", raw_line)
        return fields

    fields = {"event.original": raw_line}
    if syslog := _SYSLOG.match(raw_line):
        fields.update({
            "host.hostname": syslog["host"],
            "process.name": syslog["process"],
            "message": syslog["message"],
        })
        if source := _find_ip(syslog["message"]):
            fields["source.ip"] = source
    else:
        fields.update(_windows_fields(raw_line))
    return fields


def _value_matches(actual: str, expected: object, modifier: str) -> bool:
    if not isinstance(expected, (str, int, float, bool)) and expected is not None:
        raise ReplayError("Sigma match values must be scalars")
    pattern = expected if isinstance(expected, str) else json.dumps(expected)
    if modifier == "re":
        try:
            return re.search(pattern, actual) is not None
        except re.error as exc:
            raise ReplayError(f"Invalid Sigma regex {pattern!r}: {exc}") from exc
    actual, pattern = actual.casefold(), pattern.casefold()
    if modifier == "contains":
        return pattern in actual
    if modifier == "startswith":
        return actual.startswith(pattern)
    if modifier == "endswith":
        return actual.endswith(pattern)
    return actual == pattern


def _field_matches(key: str, expected: object, fields: dict[str, str]) -> bool:
    name, *modifiers = key.split("|")
    operators = [modifier for modifier in modifiers if modifier != "all"]
    if len(operators) > 1 or any(
        operator not in {"contains", "startswith", "endswith", "re"} for operator in operators
    ):
        raise ReplayError(f"Unsupported Sigma field modifiers in {key!r}")
    if name not in fields:
        return False
    values = expected if isinstance(expected, list) else [expected]
    operator = operators[0] if operators else ""
    matches = (_value_matches(fields[name], value, operator) for value in values)
    return bool(values) and (all(matches) if "all" in modifiers else any(matches))


def _selection_matches(selection: object, fields: dict[str, str]) -> bool:
    if isinstance(selection, dict):
        return bool(selection) and all(
            _field_matches(key, value, fields)
            for key, value in _mapping(selection, "Sigma selection").items()
        )
    if isinstance(selection, list):
        return any(_selection_matches(item, fields) for item in selection)
    if isinstance(selection, str):
        return _value_matches(fields.get("event.original", ""), selection, "contains")
    raise ReplayError("Sigma selections must be mappings, lists, or keywords")


class _Condition:
    """Evaluate a Sigma condition with the precedence not, and, then or."""

    def __init__(self, expression: str, selections: dict[str, bool]) -> None:
        self._tokens = iter(re.findall(r"\(|\)|[^\s()]+", expression))
        self._token = next(self._tokens, "")
        self._selections = selections

    def _take(self) -> str:
        token = self._token
        self._token = next(self._tokens, "")
        return token

    def evaluate(self) -> bool:
        result = self._disjunction()
        if self._token:
            raise ReplayError(f"Unexpected Sigma condition token {self._token!r}")
        return result

    def _disjunction(self) -> bool:
        result = self._conjunction()
        while self._token == "or":
            self._take()
            other = self._conjunction()
            result = result or other
        return result

    def _conjunction(self) -> bool:
        result = self._term()
        while self._token == "and":
            self._take()
            other = self._term()
            result = result and other
        return result

    def _term(self) -> bool:
        token = self._take()
        if token == "not":
            return not self._term()
        if token == "(":
            result = self._disjunction()
            if self._take() != ")":
                raise ReplayError("Unclosed group in Sigma condition")
            return result
        if token in self._selections:
            return self._selections[token]
        if token == "all" or re.fullmatch(r"[1-9][0-9]*", token):
            if self._take() != "of":
                raise ReplayError("Expected 'of' after Sigma condition quantifier")
            pattern = self._take()
            matches = [
                value for name, value in self._selections.items()
                if pattern == "them" or fnmatchcase(name, pattern)
            ]
            if not matches:
                raise ReplayError(f"Sigma condition pattern {pattern!r} has no selections")
            return all(matches) if token == "all" else sum(matches) >= int(token)
        raise ReplayError(f"Expected a Sigma selection, got {token!r}")


def match_sigma_rule(rule: SigmaRule, fields: dict[str, str]) -> bool:
    """Evaluate one Sigma rule against normalized fields."""
    try:
        condition = _string(rule.detection.get("condition"), "condition")
        selections = {
            name: _selection_matches(selection, fields)
            for name, selection in rule.detection.items()
            if name not in {"condition", "timeframe"}
        }
        return _Condition(condition, selections).evaluate()
    except ReplayError as exc:
        raise ReplayError(f"Sigma rule {rule.id!r}: {exc}") from exc


def _matched_ids(value: object) -> tuple[str, ...]:
    if not isinstance(value, list):
        raise ReplayError("Log Test matched rules must be a list")
    ids = (
        _id(item.get("id") if isinstance(item, dict) else item, "matched rule ID")
        for item in value
    )
    return tuple(dict.fromkeys(ids))


def _api_result(payload: object) -> tuple[dict[str, str], tuple[str, ...], str | None]:
    root = _mapping(payload, "Log Test response")
    if root.get("error") not in (0, None):
        raise ReplayError(f"Log Test API returned error {root['error']}")
    data = _mapping(root.get("data", root), "Log Test response data")
    output = _mapping(data.get("output", data), "Log Test output")
    token = data.get("token")

    field_key = next(
        (key for key in ("wcs_fields", "normalized_fields", "fields", "wcs", "data")
         if key in output),
        None,
    )
    rules_key = next(
        (key for key in ("matched_rule_ids", "matched_rules", "rules", "rule") if key in output),
        None,
    )
    if field_key is None and rules_key is None and "output" not in data:
        raise ReplayError("Log Test response contains neither fields nor rule matches")
    fields = _flatten(_mapping(output[field_key], "Log Test fields")) if field_key else {}
    if rules_key == "rule":
        matched = _matched_ids([output[rules_key]]) if output[rules_key] else ()
    else:
        matched = _matched_ids(output[rules_key]) if rules_key else ()
    return fields, matched, _string(token, "Log Test session token") if token is not None else None


def _api_events(
    log_lines: Sequence[str],
    api_url: str,
    api_token: str | None,
    transport: httpx.BaseTransport | None,
    timeout: float,
) -> list[tuple[dict[str, str], tuple[str, ...]]]:
    results: list[tuple[dict[str, str], tuple[str, ...]]] = []
    session_token: str | None = None
    headers = {"Authorization": f"Bearer {api_token}"} if api_token else {}
    try:
        url = httpx.URL(api_url)
        if url.path in {"", "/"}:
            url = url.copy_with(path="/logtest")
    except httpx.InvalidURL as exc:
        raise ReplayError(f"Invalid Log Test URL: {exc}") from exc
    with httpx.Client(timeout=timeout, transport=transport) as client:
        for index, raw_line in enumerate(log_lines):
            body = {"event": raw_line, "log_format": "syslog", "location": "w5-replay"}
            if session_token is not None:
                body["token"] = session_token
            try:
                response = client.put(url, json=body, headers=headers)
                response.raise_for_status()
                fields, matched, token = _api_result(response.json())
                session_token = token or session_token
            except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
                raise ReplayError(f"Log Test failed for event {index}: {exc}") from exc
            results.append((fields, matched))
    return results


def replay_logs(
    rules: Sequence[SigmaRule],
    log_lines: Sequence[str],
    *,
    assertions: dict[str, tuple[str, ...]] | None = None,
    api_url: str | None = None,
    api_token: str | None = None,
    transport: httpx.BaseTransport | None = None,
    timeout: float = 15.0,
) -> ReplayReport:
    """Replay in input order and compare exact rule ID sets, with index assertions first."""
    if api_url is not None:
        outcomes = _api_events(log_lines, api_url, api_token, transport, timeout)
    else:
        outcomes = []
        for raw_line in log_lines:
            fields = normalize_log_line(raw_line)
            matches = (rule.id for rule in rules if match_sigma_rule(rule, fields))
            matched = tuple(dict.fromkeys(matches))
            outcomes.append((fields, matched))

    expected_by_event = assertions or {}
    results: list[ReplayEventResult] = []
    for index, (raw_line, (fields, matched)) in enumerate(zip(log_lines, outcomes, strict=True)):
        index_key = str(index)
        event_id = (
            fields.get("event.id") or fields.get("event_id")
            or fields.get("winlog.event_id") or index_key
        )
        expected = expected_by_event.get(index_key, expected_by_event.get(event_id))
        passed = set(matched) == set(expected) if expected is not None else None
        results.append(
            ReplayEventResult(index, event_id, raw_line, fields, matched, expected, passed)
        )
    passed_count = sum(event.assertion_passed is True for event in results)
    failed_count = sum(event.assertion_passed is False for event in results)
    return ReplayReport(
        mode="api" if api_url is not None else "offline",
        rules_loaded=len(rules),
        events_processed=len(results),
        events_matched=sum(bool(event.matched_rules) for event in results),
        assertions_total=passed_count + failed_count,
        assertions_passed=passed_count,
        assertions_failed=failed_count,
        results=tuple(results),
    )


_SUMMARY_COLUMNS = (
    "Mode", "Rules loaded", "Events processed", "Events matched",
    "Assertions total", "Assertions passed", "Assertions failed",
)
_EVENT_COLUMNS = (
    "Index", "Event ID", "Matched rules", "Expected rules", "Missing rules",
    "Unexpected rules", "Assertion",
)


def _summary_row(report: ReplayReport) -> tuple[str, ...]:
    return (
        report.mode, str(report.rules_loaded), str(report.events_processed),
        str(report.events_matched), str(report.assertions_total), str(report.assertions_passed),
        str(report.assertions_failed),
    )


def _event_row(event: ReplayEventResult) -> tuple[str, ...]:
    matched = set(event.matched_rules)
    expected = set(event.expected_rules or ())
    status = {True: "PASS", False: "FAIL", None: "—"}[event.assertion_passed]
    return (
        str(event.index),
        event.event_id,
        ", ".join(event.matched_rules) or "—",
        ", ".join(event.expected_rules or ()) or "—",
        ", ".join(sorted(expected - matched)) or "—",
        (", ".join(sorted(matched - expected)) or "—") if event.expected_rules is not None else "—",
        status,
    )


def _event_details(event: ReplayEventResult) -> str:
    fields = json.dumps(event.normalized_fields, ensure_ascii=False, indent=2, sort_keys=True)
    return f"{event.raw_line}\n\n{fields}"


def _markdown_row(row: tuple[str, ...]) -> str:
    cells = (re.sub(r"([\\|`*_\[\]~])", r"\\\1", escape(cell)) for cell in row)
    return "| " + " | ".join(" ".join(cell.splitlines()) for cell in cells) + " |"


def render_replay_markdown(report: ReplayReport) -> str:
    """Render a Markdown report with per-event rule differences and event data."""
    lines = [
        "# Wazuh Log Replay Report", "", _markdown_row(_SUMMARY_COLUMNS),
        _markdown_row(("---",) * len(_SUMMARY_COLUMNS)), _markdown_row(_summary_row(report)),
        "", "## Events", "", _markdown_row(_EVENT_COLUMNS),
        _markdown_row(("---",) * len(_EVENT_COLUMNS)),
    ]
    lines.extend(_markdown_row(_event_row(event)) for event in report.results)
    for event in report.results:
        lines.extend(("", f"### Event {event.index}", "", indent(_event_details(event), "    ")))
    return "\n".join(lines) + "\n"


def _html_row(row: tuple[str, ...], *, heading: bool = False) -> str:
    tag = "th" if heading else "td"
    cells = "".join(f"<{tag}>{escape(cell)}</{tag}>" for cell in row)
    return f"<tr>{cells}</tr>"


def render_replay_html(report: ReplayReport) -> str:
    """Render a self-contained HTML report with escaped event data."""
    lines = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        "<title>Wazuh Log Replay Report</title>",
        "<style>body{font-family:system-ui;margin:2rem}table{border-collapse:collapse}",
        "td,th{border:1px solid;padding:.4rem}pre{white-space:pre-wrap}</style></head>",
        "<body><h1>Wazuh Log Replay Report</h1><table><thead>",
        _html_row(_SUMMARY_COLUMNS, heading=True), "</thead><tbody>",
        _html_row(_summary_row(report)), "</tbody></table>",
        "<h2>Events</h2><table><thead>", _html_row(_EVENT_COLUMNS, heading=True), "</thead><tbody>",
    ]
    lines.extend(_html_row(_event_row(event)) for event in report.results)
    lines.append("</tbody></table>")
    for event in report.results:
        lines.append(
            f"<details><summary>Event {event.index}</summary>"
            f"<pre>{escape(_event_details(event))}</pre></details>"
        )
    lines.append("</body></html>")
    return "\n".join(lines) + "\n"
