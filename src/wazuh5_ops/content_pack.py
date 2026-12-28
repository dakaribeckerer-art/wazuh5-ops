"""Defensive Sigma rules and OpenSearch Alerting templates for Wazuh 5.0."""

from __future__ import annotations

import json
from copy import deepcopy
from io import StringIO
from pathlib import Path
from typing import cast
from uuid import NAMESPACE_URL, uuid5

from ruamel.yaml import YAML

from .replay import DOCKER_COMPOSE_WAZUH5_TEMPLATE
from .triage import _write_text_outputs


def _rule(
    slug: str,
    title: str,
    level: str,
    logsource: dict[str, str],
    detection: dict[str, object],
    *tags: str,
    description: str,
    falsepositives: str,
) -> dict[str, object]:
    return {
        "id": str(uuid5(NAMESPACE_URL, f"urn:wazuh5-ops:sigma:{slug}")),
        "name": slug.replace("-", "_"),
        "title": title,
        "status": "experimental",
        "description": description,
        "level": level,
        "logsource": logsource,
        "detection": detection,
        "falsepositives": [falsepositives],
        "tags": list(tags),
    }


SIGMA_RULES_PACK: tuple[dict[str, object], ...] = (
    _rule(
        "w5-nemesiis-cve-2026-142748", "NemesIIS-related IIS module or request anomaly", "high",
        {"category": "webserver", "product": "iis"},
        {
            "selection_module": [
                {"iis.module.name|contains": "NemesIIS"},
                {"dll.name|contains": "NemesIIS", "process.name": "w3wp.exe"},
            ],
            "selection_request": [
                {"http.request.uri|contains": "NemesIIS"},
                {"event.original|contains|all": ["IIS", "CVE-2026-142748"]},
            ],
            "condition": "selection_module or selection_request",
        },
        "attack.persistence", "attack.t1505.004",
        description="Surfaces IIS logs with a NemesIIS module or request marker, or the CVE label.",
        falsepositives="Security scanners, incident investigation, and synthetic log tests.",
    ),
    _rule(
        "w5-ssh-bruteforce", "SSH authentication failure for brute-force correlation", "medium",
        {"product": "linux", "service": "sshd"},
        {
            "selection": {
                "process.name": ["sshd", "sshd-session"],
                "message|contains": [
                    "Failed password", "Failed publickey", "authentication failure",
                    "maximum authentication attempts exceeded",
                ],
            },
            "condition": "selection",
        },
        "attack.credential-access", "attack.t1110",
        description="Group failures by source IP and target host to identify repeated attempts.",
        falsepositives="Mistyped credentials or clients using expired keys.",
    ),
    _rule(
        "w5-win-failed-logon-burst", "Windows failed logon for burst correlation", "medium",
        {"product": "windows", "service": "security"},
        {
            "selection": [{"winlog.event_id": 4625}, {"win.system.eventID": 4625}],
            "condition": "selection",
        },
        "attack.credential-access", "attack.t1110",
        description="Group Event ID 4625 failures by source IP and account to identify bursts.",
        falsepositives="Service accounts with stale passwords and mistyped credentials.",
    ),
    _rule(
        "w5-sudoers-modification", "Sudoers policy file modification", "high",
        {"product": "linux", "category": "file_change"},
        {
            "selection_path": [{"file.path": "/etc/sudoers"},
                               {"file.path|startswith": "/etc/sudoers.d/"}],
            "selection_change": {"event.action": ["created", "modified", "deleted", "renamed"]},
            "condition": "selection_path and selection_change",
        },
        "attack.privilege-escalation", "attack.t1548.003",
        description="Investigate sudo policy changes against approved administrative activity.",
        falsepositives="Approved changes through visudo or configuration management.",
    ),
    _rule(
        "w5-docker-sock-access", "Docker socket access by a container or shell", "high",
        {"product": "linux", "service": "auditd"},
        {
            "selection_socket": {"file.path": ["/var/run/docker.sock", "/run/docker.sock"]},
            "selection_origin": [
                {"process.name": ["sh", "bash", "dash", "zsh", "curl", "wget", "socat"]},
                {"container.id|re": r"^[a-fA-F0-9]{12,64}$"},
            ],
            "condition": "selection_socket and selection_origin",
        },
        "attack.privilege-escalation", "attack.t1611",
        description="Detect an audited Docker socket operation from a container or shell tool.",
        falsepositives="Approved container management systems and development scripts.",
    ),
    _rule(
        "w5-cron-persistence", "Cron schedule modification", "medium",
        {"product": "linux", "category": "file_change"},
        {
            "selection_path": [
                {"file.path": "/etc/crontab"},
                {"file.path|startswith": ["/etc/cron.d/", "/var/spool/cron/"]},
            ],
            "selection_change": {"event.action": ["created", "modified", "deleted", "renamed"]},
            "condition": "selection_path and selection_change",
        },
        "attack.persistence", "attack.t1053.003",
        description="Identify writes to system or per-user cron schedules.",
        falsepositives="Expected package updates and scheduled job maintenance.",
    ),
    _rule(
        "w5-cloud-metadata-ssrf", "HTTP request to cloud instance metadata", "high",
        {"category": "proxy"},
        {
            "selection_url": {
                "url.full|re": r"(?i)^https?://169\.254\.169\.254(?=[:/?#]|$)",
            },
            "selection_destination": {
                "destination.ip": "169.254.169.254",
                "network.protocol": ["http", "https"],
            },
            "condition": "selection_url or selection_destination",
        },
        "attack.credential-access", "attack.t1552.005",
        description="Surface outbound HTTP access to the link-local instance metadata endpoint.",
        falsepositives="Cloud agents and applications authorized to query instance metadata.",
    ),
    _rule(
        "w5-encoded-powershell", "Encoded PowerShell command", "high",
        {"product": "windows", "category": "process_creation"},
        {
            "selection": {
                "process.command_line|re": (
                    r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b.*\s-(?:encodedcommand|enc)(?=\s|:|$)"
                ),
            },
            "condition": "selection",
        },
        "attack.execution", "attack.t1059.001",
        description="Identify PowerShell processes invoked with an encoded command argument.",
        falsepositives="Administration and deployment tools that encode PowerShell arguments.",
    ),
    _rule(
        "w5-webshell-indicator", "Web server spawns a shell interpreter", "critical",
        {"category": "process_creation"},
        {
            "selection": {
                "process.parent.name": ["w3wp.exe", "httpd", "apache2", "nginx", "php-fpm"],
                "process.name": ["cmd.exe", "powershell.exe", "pwsh.exe", "sh", "bash", "dash"],
            },
            "condition": "selection",
        },
        "attack.persistence", "attack.t1505.003",
        description="Identify a child shell of a web server or its request worker.",
        falsepositives="Web applications that invoke shell-based maintenance jobs.",
    ),
    _rule(
        "w5-nextjs-middleware-header", "External Next.js middleware subrequest header", "high",
        {"category": "webserver"},
        {
            "selection_header": [
                {"http.request.headers.x-middleware-subrequest|re": r"\S"},
                {"event.original|contains": "x-middleware-subrequest:"},
            ],
            "filter_trusted": {"source.trusted": True},
            "condition": "selection_header and not filter_trusted",
        },
        "attack.initial-access", "attack.t1190",
        description="Detect client-supplied middleware subrequest headers at a trusted ingress.",
        falsepositives="Internal requests without a trusted-source annotation at the ingress.",
    ),
    _rule(
        "w5-sqli-probe", "SQL injection probe indicators in an HTTP request URI", "medium",
        {"category": "webserver"},
        {
            "selection": {"http.request.uri|re": [
                r"(?i)\bunion(?:\s|\+|%20)+(?:all(?:\s|\+|%20)+)?select\b",
                r"(?i)\b(?:sleep|benchmark|pg_sleep)(?:\s|%20)*(?:\(|%28)",
            ]},
            "condition": "selection",
        },
        "attack.initial-access", "attack.t1190",
        description="Flag SQL expression markers in request URI telemetry for investigation.",
        falsepositives="Search queries containing SQL examples and authorized scanners.",
    ),
    _rule(
        "w5-kerberos-ticket-audit", "Kerberos RC4 service ticket request", "medium",
        {"product": "windows", "service": "security"},
        {
            "selection": [
                {"winlog.event_id": 4769, "winlog.event_data.TicketEncryptionType": ["0x17", 23]},
                {"win.system.eventID": 4769, "win.eventdata.ticketEncryptionType": ["0x17", 23]},
            ],
            "condition": "selection",
        },
        "attack.credential-access", "attack.t1558.003",
        description="Audit RC4-HMAC Kerberos service tickets as a possible Kerberoasting signal.",
        falsepositives="Legacy service accounts or applications requiring RC4.",
    ),
    _rule(
        "w5-admin-apikey-creation", "High-privilege API key creation", "high",
        {"category": "application", "service": "audit"},
        {
            "selection": {
                "event.action": ["api_key_created", "create_api_key", "api-key-created"],
                "api_key.role": ["admin", "administrator", "superuser", "owner"],
            },
            "condition": "selection",
        },
        "attack.persistence", "attack.t1098",
        description="Detect audit events for API keys created with administrative permissions.",
        falsepositives="Approved onboarding and scheduled key rotation.",
    ),
    _rule(
        "w5-pipe-to-shell", "Downloaded content piped to a shell", "high",
        {"product": "linux", "category": "process_creation"},
        {
            "selection": {"process.command_line|re": r"\b(?:curl|wget)\b[^|]*\|\s*"
                                                    r"(?:/[^\s|]*/)?(?:ba|da|z|k)?sh\b"},
            "condition": "selection",
        },
        "attack.execution", "attack.t1059.004",
        description="Detect command lines that stream downloaded content into a shell interpreter.",
        falsepositives="Approved bootstrap scripts and software installation workflows.",
    ),
    _rule(
        "w5-passwd-shadow-read", "Unexpected access to the shadow password file", "high",
        {"product": "linux", "service": "auditd"},
        {
            "selection": {"file.path": "/etc/shadow", "event.action": ["read", "open", "opened"]},
            "filter_expected": {"process.executable": [
                "/usr/bin/passwd", "/usr/sbin/unix_chkpwd", "/sbin/unix_chkpwd",
            ]},
            "condition": "selection and not filter_expected",
        },
        "attack.credential-access", "attack.t1003.008",
        description="Detect audit events for shadow file access by an unexpected process.",
        falsepositives="Approved security scanners, account maintenance, and backup agents.",
    ),
)


def _monitor(channel: str, message: str) -> dict[str, object]:
    return {
        "type": "monitor",
        "schema_version": 0,
        "name": f"Wazuh high and critical alerts ({channel})",
        "monitor_type": "query_level_monitor",
        "enabled": False,
        "schedule": {"period": {"interval": 5, "unit": "MINUTES"}},
        "inputs": [{"search": {
            "indices": ["wazuh-alerts-*"],
            "query": {"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [
                {"terms": {"severity": ["high", "critical"]}},
                {"range": {"@timestamp": {
                    "gt": "{{period_start}}", "lte": "{{period_end}}", "format": "epoch_millis",
                }}},
            ]}}},
        }}],
        "triggers": [{"query_level_trigger": {
            "name": "High or critical alerts found",
            "severity": "1",
            "condition": {"script": {
                "source": "ctx.results[0].hits.total.value > 0",
                "lang": "painless",
            }},
            "actions": [{
                "name": f"Notify {channel}",
                "destination_id": f"REPLACE_WITH_{channel.upper()}_CHANNEL_ID",
                "message_template": {"lang": "mustache", "source": message},
                "throttle_enabled": False,
            }],
        }}],
    }


_ALERT_TEXT = "Wazuh detected {{ctx.results.0.hits.total.value}} high or critical alerts."
ALERTING_MONITOR_TEMPLATES: dict[str, dict[str, object]] = {
    "slack": _monitor("Slack", _ALERT_TEXT),
    "teams": _monitor("Teams", json.dumps({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": None,
            "content": {
                "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                "type": "AdaptiveCard",
                "version": "1.2",
                "body": [{"type": "TextBlock", "text": _ALERT_TEXT, "wrap": True}],
            },
        }],
    })),
    "webhook": _monitor("Webhook", json.dumps({
        "message": _ALERT_TEXT, "alert_count": "{{ctx.results.0.hits.total.value}}",
    })),
}


def export_content_pack(output_dir: Path) -> list[Path]:
    """Export offline replay rules, disabled alerting templates, and Log Test Compose YAML."""
    yaml = YAML()
    yaml.default_flow_style = False
    outputs: list[tuple[Path, str]] = []
    for rule in SIGMA_RULES_PACK:
        buffer = StringIO()
        yaml.dump(deepcopy(rule), buffer)
        slug = cast("str", rule["name"]).replace("_", "-")
        outputs.append((output_dir / "sigma" / f"{slug}.yml", buffer.getvalue()))
    for channel, template in ALERTING_MONITOR_TEMPLATES.items():
        outputs.append((
            output_dir / "monitors" / f"{channel}.json", json.dumps(template, indent=2) + "\n",
        ))
    outputs.append((output_dir / "docker-compose.wazuh5.yml", DOCKER_COMPOSE_WAZUH5_TEMPLATE))
    _write_text_outputs(outputs)
    return [path for path, _ in outputs]
