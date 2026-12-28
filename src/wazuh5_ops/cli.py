"""CLI entry point for Wazuh5-Ops Toolkit."""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import httpx
import typer

from . import __version__
from .content_pack import export_content_pack
from .license import verify_offline_license
from .models import EXIT_CONFIG_ERROR, EXIT_FINDINGS
from .replay import (
    load_assertions,
    load_sigma_rules,
    render_replay_html,
    render_replay_markdown,
    replay_logs,
)
from .splitter import split_decoder_file
from .triage import (
    _render_triage_csv,
    _render_triage_jira,
    _write_text_outputs,
    load_epss_cache,
    load_kev_cache,
    load_wazuh_vulns,
    triage_vulnerabilities,
)

app = typer.Typer(
    name="w5-ops",
    help="Wazuh 4.x -> 5.0 decoder auto-splitter, Sigma replay, and CISA KEV/EPSS triage.",
    add_completion=False,
)


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


@contextmanager
def _command_errors() -> Iterator[None]:
    try:
        yield
    except (OSError, ValueError, httpx.InvalidURL) as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(EXIT_CONFIG_ERROR) from exc


@app.callback()
def _root(
    license_key: Annotated[
        str | None, typer.Option(envvar="W5_OPS_LICENSE_KEY", help="Offline license token.")
    ] = None,
) -> None:
    """Wazuh5-Ops Toolkit CLI."""
    public_key = os.getenv("W5_OPS_LICENSE_PUBLIC_KEY")
    if public_key is not None:
        with _command_errors():
            verify_offline_license(license_key or "", public_key)


@app.command()
def version() -> None:
    """Print w5-ops version."""
    typer.echo(f"w5-ops {__version__}")


@app.command()
def split(
    input_file: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    max_bytes: Annotated[int, typer.Option(help="Maximum bytes per decoder.")] = 45000,
    out_dir: Annotated[Path | None, typer.Option(file_okay=False)] = None,
    dead_stats: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.TEXT,
) -> None:
    """Migrate and split a Wazuh decoder or legacy XML ruleset."""
    with _command_errors():
        report = split_decoder_file(
            input_file, max_bytes=max_bytes, out_dir=out_dir, dead_stats_path=dead_stats,
        )
        if output_format == OutputFormat.JSON:
            typer.echo(json.dumps(asdict(report), ensure_ascii=False))
        else:
            typer.echo(
                f"Split {report.total_blocks} normalization blocks into {len(report.chunks)} files."
            )
            typer.echo(
                f"Removed {report.removed_get_date_count} get_date() calls, "
                f"mapped {report.mapped_legacy_levels} legacy levels, "
                f"and pruned {report.pruned_dead_rules} dead rules."
            )
            for chunk in report.chunks:
                path = out_dir / chunk.filename if out_dir is not None else chunk.filename
                typer.echo(f"  {path} ({chunk.byte_size} bytes)")
            for warning in report.warnings:
                typer.echo(warning, err=True)


@app.command()
def replay(
    rules: Annotated[Path, typer.Option(exists=True, file_okay=False)],
    logs: Annotated[Path, typer.Option(exists=True, dir_okay=False)],
    assertions: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    api_url: Annotated[str | None, typer.Option()] = None,
    api_token: Annotated[str | None, typer.Option()] = None,
    report_md: Annotated[Path | None, typer.Option(dir_okay=False)] = None,
    report_html: Annotated[Path | None, typer.Option(dir_okay=False)] = None,
    output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.TEXT,
) -> None:
    """Replay a log file offline or through the Wazuh Log Test API."""
    with _command_errors():
        if api_url is not None:
            url = httpx.URL(api_url)
            if url.scheme not in {"http", "https"} or not url.host:
                raise ValueError("The Log Test API URL must be an absolute HTTP or HTTPS URL")
        report = replay_logs(
            load_sigma_rules(rules),
            logs.read_text(encoding="utf-8-sig").splitlines(),
            assertions=load_assertions(assertions) if assertions is not None else None,
            api_url=api_url,
            api_token=api_token,
        )
        reports: list[tuple[Path, str]] = []
        if report_md is not None:
            reports.append((report_md, render_replay_markdown(report)))
        if report_html is not None:
            reports.append((report_html, render_replay_html(report)))
        _write_text_outputs(reports)
        if output_format == OutputFormat.JSON:
            typer.echo(json.dumps(asdict(report), ensure_ascii=False))
        else:
            typer.echo(
                f"Replayed {report.events_processed} events against {report.rules_loaded} rules "
                f"({report.mode}). Matched {report.events_matched} events."
            )
            typer.echo(f"Assertions passed {report.assertions_passed}/{report.assertions_total}.")
            for event in report.results:
                if event.matched_rules or event.assertion_passed is False:
                    matches = ", ".join(event.matched_rules) or "none"
                    result = " (assertion failed)" if event.assertion_passed is False else ""
                    typer.echo(f"  Event {event.index} matched {matches}{result}")
    if report.assertions_failed:
        raise typer.Exit(EXIT_FINDINGS)


@app.command()
def triage_vulns(
    vulns_json: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    kev_cache: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    epss_cache: Annotated[Path | None, typer.Option(exists=True, dir_okay=False)] = None,
    kev_only: Annotated[bool, typer.Option()] = False,
    min_epss: Annotated[float, typer.Option(help="Minimum EPSS probability.")] = 0.0,
    csv_out: Annotated[Path | None, typer.Option(dir_okay=False)] = None,
    jira_json: Annotated[Path | None, typer.Option(dir_okay=False)] = None,
    jira_project: Annotated[str, typer.Option()] = "SOC",
    fail_on_kev: Annotated[
        bool, typer.Option(help="Exit with code 1 if any input CVE is in KEV.")
    ] = False,
    output_format: Annotated[OutputFormat, typer.Option("--format")] = OutputFormat.TEXT,
) -> None:
    """Prioritize Vulnerability Detection findings using local KEV and EPSS data."""
    with _command_errors():
        summary = triage_vulnerabilities(
            load_wazuh_vulns(vulns_json),
            kev_map=load_kev_cache(kev_cache) if kev_cache is not None else None,
            epss_map=load_epss_cache(epss_cache) if epss_cache is not None else None,
            kev_only=kev_only,
            min_epss=min_epss,
        )
        outputs: list[tuple[Path, str]] = []
        if csv_out is not None:
            outputs.append((csv_out, _render_triage_csv(summary)))
        if jira_json is not None:
            outputs.append((jira_json, _render_triage_jira(summary, jira_project)))
        _write_text_outputs(outputs)
        if output_format == OutputFormat.JSON:
            typer.echo(json.dumps(asdict(summary), ensure_ascii=False))
        else:
            typer.echo(
                f"Kept {summary.output_count} of {summary.total_input} vulnerabilities. "
                f"Found {summary.kev_matches} KEV and "
                f"{summary.high_epss_matches} high EPSS matches."
            )
            for item in summary.items:
                kev = " (KEV)" if item.in_kev else ""
                typer.echo(f"  {item.cve_id} {item.agent_id} score {item.priority_score:g}{kev}")
    if fail_on_kev and summary.kev_matches:
        raise typer.Exit(EXIT_FINDINGS)


@app.command()
def init_pack(output_dir: Annotated[Path, typer.Argument(file_okay=False)]) -> None:
    """Write the Sigma rules, Alerting Monitors, and Docker Compose template."""
    with _command_errors():
        paths = export_content_pack(output_dir)
        typer.echo(f"Wrote {len(paths)} files to {output_dir}.")


def main() -> None:
    app()
