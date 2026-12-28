"""Prioritize Wazuh Vulnerability Detection records using local KEV and EPSS caches."""

from __future__ import annotations

import csv
import gzip
import json
import math
import os
import re
from collections.abc import Iterator, Sequence
from contextlib import ExitStack, suppress
from dataclasses import fields
from io import StringIO
from pathlib import Path
from typing import cast
from uuid import uuid4

from .models import TriagedVuln, TriageSummary
from .splitter import _check_destination, _output_directory

_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
_HIGH_EPSS = 0.5
_CSV_FIELDS = tuple(field.name for field in fields(TriagedVuln) if field.name != "raw")


class TriageError(ValueError):
    """A vulnerability export, cache, or triage output could not be processed."""


def _mapping(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, dict) or any(not isinstance(key, str) for key in value):
        raise TriageError(f"Expected an object for {label}")
    return cast("dict[str, object]", value)


def _rows(value: object, label: str) -> Iterator[dict[str, object]]:
    if not isinstance(value, list):
        raise TriageError(f"Expected an array for {label}")
    for index, row in enumerate(cast("list[object]", value), start=1):
        yield _mapping(row, f"{label} row {index}")


def _cve_id(value: object) -> str:
    if isinstance(value, str) and _CVE.fullmatch(cve := value.strip().upper()):
        return cve
    raise TriageError(f"Invalid CVE ID {value!r}")


def _number(value: object, label: str, maximum: float) -> float:
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        raise TriageError(f"Invalid {label} {value!r}")
    try:
        number = float(value)
    except (ValueError, OverflowError) as exc:
        raise TriageError(f"Invalid {label} {value!r}") from exc
    if not math.isfinite(number) or not 0 <= number <= maximum:
        raise TriageError(f"{label} must be between 0 and {maximum:g}")
    return number


def _read_json(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _kev_rows(document: dict[str, object]) -> Iterator[tuple[str, dict[str, object]]]:
    if "vulnerabilities" in document:
        for row in _rows(document["vulnerabilities"], "KEV vulnerabilities"):
            yield _cve_id(row.get("cveID")), row
    else:
        for cve, value in document.items():
            yield _cve_id(cve), _mapping(value, f"KEV entry {cve}")


def load_kev_cache(path: Path) -> dict[str, dict[str, str]]:
    """Read an official CISA catalog or a mapping of CVE IDs to KEV metadata."""
    try:
        return {
            cve: {key: value for key, value in row.items() if isinstance(value, str)}
            for cve, row in _kev_rows(_mapping(_read_json(path), "KEV cache"))
        }
    except (OSError, ValueError) as exc:
        raise TriageError(f"Cannot load KEV cache {path}: {exc}") from exc


def _epss_json_rows(document: object) -> Iterator[tuple[object, object]]:
    if isinstance(document, dict):
        mapping = _mapping(document, "EPSS cache")
        if "data" not in mapping:
            yield from mapping.items()
            return
        document = mapping["data"]
    for row in _rows(document, "EPSS data"):
        yield row.get("cve"), row.get("epss")


def _epss_csv_rows(text: str) -> Iterator[tuple[object, object]]:
    # FIRST bulk snapshots start with a comment containing the model version and date.
    lines = StringIO(text, newline="")
    position = lines.tell()
    while (line := lines.readline()) and (not line.strip() or line.lstrip().startswith("#")):
        position = lines.tell()
    lines.seek(position)
    reader = csv.DictReader(lines, strict=True)
    if not {"cve", "epss"}.issubset(reader.fieldnames or ()):
        raise TriageError("Expected cve and epss columns in EPSS CSV")
    for row in reader:
        yield row["cve"], row["epss"]


def load_epss_cache(path: Path) -> dict[str, float]:
    """Read FIRST EPSS API JSON, bulk CSV, or a mapping of CVE IDs to scores."""
    try:
        if path.suffix.lower() == ".gz":
            with gzip.open(path, "rt", encoding="utf-8-sig") as stream:
                text = stream.read()
        else:
            text = path.read_text(encoding="utf-8-sig")
        if path.suffix.lower() == ".json" or text.lstrip().startswith(("[", "{")):
            rows = _epss_json_rows(json.loads(text))
        else:
            rows = _epss_csv_rows(text)
        return {_cve_id(cve): _number(score, "EPSS score", 1) for cve, score in rows}
    except (OSError, EOFError, ValueError, csv.Error) as exc:
        raise TriageError(f"Cannot load EPSS cache {path}: {exc}") from exc


def load_wazuh_vulns(path: Path) -> list[dict[str, object]]:
    """Read a list, a Wazuh API response, or a named vulnerability array."""
    try:
        document = _read_json(path)
        if isinstance(document, dict):
            envelope = _mapping(document, "Wazuh export")
            if "data" in envelope:
                document = _mapping(envelope["data"], "Wazuh data").get("affected_items")
            else:
                document = envelope.get("vulnerabilities")
        return list(_rows(document, "Wazuh vulnerabilities"))
    except (OSError, ValueError) as exc:
        raise TriageError(f"Cannot load Wazuh vulnerabilities {path}: {exc}") from exc


def _field(record: dict[str, object], *names: str) -> object:
    for name in names:
        value = record.get(name)
        if value is None and "." in name:
            value = record
            for key in name.split("."):
                value = value.get(key) if isinstance(value, dict) else None
        if value is not None and value != "":
            return value
    return None


def _text(record: dict[str, object], *names: str) -> str:
    value = _field(record, *names)
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        return str(value).strip()
    return ""


def _triage_record(
    record: dict[str, object],
    kev_map: dict[str, dict[str, str]],
    epss_map: dict[str, float],
) -> TriagedVuln:
    source = _mapping(record.get("_source", record), "Wazuh vulnerability record")
    cve = _cve_id(_field(source, "vulnerability.id", "cve_id", "cve", "vulnerability.cve", "id"))
    raw_cvss = _field(
        source, "vulnerability.score.base", "cvss_score", "cvss.cvss4.base_score",
        "cvss.cvss3.base_score", "cvss.cvss2.base_score", "cvss.base_score", "cvss.base", "cvss",
    )
    cvss = _number(raw_cvss, f"CVSS score for {cve}", 10) if raw_cvss is not None else None
    epss = epss_map.get(cve)
    in_kev = cve in kev_map
    kev = kev_map.get(cve, {})
    return TriagedVuln(
        cve_id=cve,
        agent_id=_text(source, "agent.id", "agent_id"),
        agent_name=_text(source, "agent.name", "agent_name"),
        package_name=_text(source, "package.name", "package_name", "name", "package"),
        package_version=_text(source, "package.version", "package_version", "version"),
        severity=_text(source, "vulnerability.severity", "severity"),
        cvss_score=cvss,
        in_kev=in_kev,
        kev_date_added=kev.get("dateAdded") or kev.get("date_added"),
        kev_due_date=kev.get("dueDate") or kev.get("due_date"),
        epss_score=epss,
        priority_score=(100 if in_kev else 0) + (epss or 0.0) * 50 + (cvss or 0.0),
        title=_text(source, "vulnerability.title", "title", "vulnerability.description")
        or kev.get("vulnerabilityName", ""),
        raw=record,
    )


def triage_vulnerabilities(
    records: Sequence[dict[str, object]],
    *,
    kev_map: dict[str, dict[str, str]] | None = None,
    epss_map: dict[str, float] | None = None,
    kev_only: bool = False,
    min_epss: float = 0.0,
) -> TriageSummary:
    """Rank each finding and count KEV and EPSS >= 0.5 matches before filtering."""
    threshold = _number(min_epss, "Minimum EPSS score", 1)
    kev_index = {_cve_id(key): value for key, value in (kev_map or {}).items()}
    epss_index = {
        _cve_id(key): _number(value, "EPSS score", 1) for key, value in (epss_map or {}).items()
    }
    kept: list[TriagedVuln] = []
    kev_matches = high_epss_matches = 0
    for index, record in enumerate(records, start=1):
        try:
            item = _triage_record(record, kev_index, epss_index)
        except TriageError as exc:
            raise TriageError(f"Wazuh vulnerability row {index}: {exc}") from exc
        epss = item.epss_score or 0.0
        kev_matches += item.in_kev
        high_epss_matches += epss >= _HIGH_EPSS
        if (item.in_kev or not kev_only) and epss >= threshold:
            kept.append(item)
    kept.sort(key=lambda item: (item.priority_score, item.cve_id, item.agent_id), reverse=True)
    return TriageSummary(len(records), kev_matches, high_epss_matches, len(kept), tuple(kept))


def _write_text_outputs(outputs: Sequence[tuple[Path, str]]) -> None:
    """Stage output files beside their destinations, rejecting symlink path components."""
    with ExitStack() as stack:
        directories: dict[Path, int] = {}
        destinations: set[tuple[int, int, str]] = set()
        pending: list[tuple[int, str, str]] = []
        try:
            for path, content in outputs:
                parent = path.parent.absolute()
                if parent not in directories:
                    directories[parent] = stack.enter_context(_output_directory(parent))
                directory = directories[parent]
                stat = os.fstat(directory)
                destination = (stat.st_dev, stat.st_ino, path.name)
                if destination in destinations:
                    raise ValueError(f"Duplicate output path {path}")
                destinations.add(destination)
                _check_destination(directory, path.name)
                temporary = f".{uuid4().hex}.tmp"
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                fd = os.open(temporary, flags, 0o666, dir_fd=directory)
                pending.append((directory, temporary, path.name))
                with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
                    stream.write(content)
            for directory, _, filename in pending:
                _check_destination(directory, filename)
            for directory, temporary, filename in pending:
                os.replace(temporary, filename, src_dir_fd=directory, dst_dir_fd=directory)
        finally:
            for directory, temporary, _ in pending:
                with suppress(FileNotFoundError):
                    os.unlink(temporary, dir_fd=directory)


def _export_triage_file(out_path: Path, text: str) -> None:
    try:
        _write_text_outputs([(out_path, text)])
    except (OSError, ValueError) as exc:
        raise TriageError(f"Cannot export triage to {out_path}: {exc}") from exc


def _render_triage_csv(summary: TriageSummary) -> str:
    buffer = StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(_CSV_FIELDS)
    writer.writerows([getattr(item, name) for name in _CSV_FIELDS] for item in summary.items)
    return buffer.getvalue()


def export_triage_csv(summary: TriageSummary, out_path: Path) -> None:
    """Export the sorted findings with one CSV row per vulnerability record."""
    _export_triage_file(out_path, _render_triage_csv(summary))


def _jira_issue(item: TriagedVuln) -> dict[str, object]:
    summary = f"{item.cve_id} on {item.agent_name or item.agent_id or 'unknown agent'}"
    if item.package_name:
        summary += f" ({item.package_name})"
    details = [
        item.title,
        f"CVE: {item.cve_id}",
        f"Agent: {item.agent_name} ({item.agent_id})",
        f"Package: {item.package_name} {item.package_version}",
        f"Severity: {item.severity or 'unknown'}",
        f"CVSS: {item.cvss_score if item.cvss_score is not None else 'unavailable'}",
        f"EPSS: {item.epss_score if item.epss_score is not None else 'unavailable'}",
        f"Priority score: {item.priority_score:g}",
        f"CISA KEV: {'yes' if item.in_kev else 'no'}",
    ]
    if item.kev_date_added:
        details.append(f"KEV date added: {item.kev_date_added}")
    if item.kev_due_date:
        details.append(f"CISA remediation due date: {item.kev_due_date}")
    return {
        "summary": " ".join(summary.split())[:255],
        "description": "\n".join(filter(None, details)),
        "issueType": "Task",
        "priority": "Highest" if item.in_kev else "Medium",
        "labels": ["wazuh", "cisa-kev"] if item.in_kev else ["wazuh"],
    }


def _render_triage_jira(summary: TriageSummary, project_key: str) -> str:
    if not project_key.strip():
        raise TriageError("Jira project key must be non-empty")
    document = {"projects": [{
        "key": project_key.strip(),
        "issues": [_jira_issue(item) for item in summary.items],
    }]}
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def export_triage_jira(
    summary: TriageSummary, out_path: Path, *, project_key: str = "SOC"
) -> None:
    """Export one issue per finding using Jira's JSON import format."""
    _export_triage_file(out_path, _render_triage_jira(summary, project_key))
