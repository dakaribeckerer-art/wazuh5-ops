"""Self-contained Wazuh5-Ops PoC demo for VHS recording."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def _run(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(list(args), cwd=cwd, text=True, check=False)


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="w5-ops-demo-") as tmp:
        root = Path(tmp)
        decoder = root / "oversized-decoder.yaml"
        parts = ["name: oversized-decoder\nparents:\n  - syslog\nnormalize:\n"]
        for idx in range(1200):
            parts.append(
                f"  - map:\n      - event.sequence: {idx}\n"
                f"      - message: sample-{'x' * 56}\n"
            )
            if idx % 100 == 0:
                parts.append("      - event.created: +get_date($timestamp)\n")
        decoder.write_text("".join(parts), encoding="utf-8")

        print(
            f"==> 1. Split {decoder.stat().st_size:,} B decoder "
            "(1,200 blocks + get_date()) <45KB"
        )
        rc1 = _run(
            sys.executable, "-m", "wazuh5_ops", "split",
            str(decoder), "--max-bytes", "45000", "--out-dir", str(root / "split_out"),
            cwd=root,
        ).returncode
        if rc1 != 0:
            return rc1

        print("\n==> 2. Scaffold 15 Wazuh 5.0 Sigma rules + Alerting Monitors + Compose")
        pack = root / "pack"
        rc2 = _run(
            sys.executable, "-m", "wazuh5_ops", "init-pack", str(pack), cwd=root
        ).returncode
        if rc2 != 0:
            return rc2

        logs = [f"Dec 28 11:00:{i:02d} web01 cron[10]: job ok" for i in range(47)]
        logs.append(
            json.dumps(
                {
                    "http.request.uri": "/owa/auth/x.js",
                    "http.request.headers.user-agent": "NemesIIS-CVE-2026-142748",
                    "iis.module": "suspicious_module.dll",
                }
            )
        )
        logs.append(
            "Dec 28 11:01:02 ssh01 sshd[99]: Failed password for invalid user root "
            "from 10.0.0.5"
        )
        logs.append("WinEventLog EventID=4625 user=admin source=10.0.0.8")
        (root / "samples.log").write_text("\n".join(logs) + "\n", encoding="utf-8")

        print("\n==> 3. Replay 50 batch events against 15 Sigma rules")
        rc3 = _run(
            sys.executable, "-m", "wazuh5_ops", "replay",
            "--rules", str(pack / "sigma"),
            "--logs", str(root / "samples.log"),
            "--report-md", str(root / "replay.md"),
            cwd=root,
        ).returncode
        if rc3 != 0:
            return rc3

        kev_cves = [f"CVE-2026-14274{i}" for i in range(4)]
        vulns = [
            {
                "cve": kev_cves[i] if i < 4 else f"CVE-2024-{10000 + i}",
                "agent": {"id": f"{(i % 10) + 1:03d}", "name": f"srv-{(i % 10) + 1:02d}"},
                "package": {"name": "iis-core" if i < 4 else "libfoo", "version": "1.0.0"},
                "severity": "Critical" if i < 4 else "Medium",
                "cvss": {"cvss3": {"base_score": 9.8 if i < 4 else 5.3}},
            }
            for i in range(3000)
        ]
        (root / "vulns.json").write_text(json.dumps(vulns), encoding="utf-8")
        (root / "kev.json").write_text(
            json.dumps(
                {
                    "vulnerabilities": [
                        {"cveID": c, "dateAdded": "2026-02-01", "dueDate": "2026-02-22"}
                        for c in kev_cves
                    ]
                }
            ),
            encoding="utf-8",
        )

        print("\n==> 4. Triage 3,000 Vulnerability Detection CVEs -> prioritized CISA KEV tickets")
        rc4 = _run(
            sys.executable, "-m", "wazuh5_ops", "triage-vulns",
            str(root / "vulns.json"),
            "--kev-cache", str(root / "kev.json"),
            "--kev-only",
            "--jira-json", str(root / "tickets.json"),
            cwd=root,
        ).returncode
        return rc4


if __name__ == "__main__":
    raise SystemExit(main())
