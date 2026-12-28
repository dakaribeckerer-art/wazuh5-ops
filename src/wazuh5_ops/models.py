"""Core immutable data contracts for Wazuh5-Ops Toolkit."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_CONFIG_ERROR = 2

Severity5 = Literal["critical", "high", "medium", "low", "informational"]


@dataclass(frozen=True)
class SplitChunk:
    name: str
    filename: str
    parent: str | None
    normalize_count: int
    byte_size: int
    yaml_text: str


@dataclass(frozen=True)
class SplitReport:
    source_name: str
    original_bytes: int
    max_bytes: int
    total_blocks: int
    removed_get_date_count: int
    mapped_legacy_levels: int
    pruned_dead_rules: int
    chunks: tuple[SplitChunk, ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReplayEventResult:
    index: int
    event_id: str
    raw_line: str
    normalized_fields: dict[str, str]
    matched_rules: tuple[str, ...]
    expected_rules: tuple[str, ...] | None = None
    assertion_passed: bool | None = None


@dataclass(frozen=True)
class ReplayReport:
    mode: Literal["offline", "api"]
    rules_loaded: int
    events_processed: int
    events_matched: int
    assertions_total: int
    assertions_passed: int
    assertions_failed: int
    results: tuple[ReplayEventResult, ...]


@dataclass(frozen=True)
class TriagedVuln:
    cve_id: str
    agent_id: str
    agent_name: str
    package_name: str
    package_version: str
    severity: str
    cvss_score: float | None
    in_kev: bool
    kev_date_added: str | None
    kev_due_date: str | None
    epss_score: float | None
    priority_score: float
    title: str = ""
    raw: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class TriageSummary:
    total_input: int
    kev_matches: int
    high_epss_matches: int
    output_count: int
    items: tuple[TriagedVuln, ...]
