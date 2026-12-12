from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, Tuple

from .identity_constants import __version__, __website__
from .finding_model import SEVERITIES, _SARIF_LEVEL
from .rendering import filter_findings
from .rule_catalogue import RULES

# ═══════════════════════════════════════════════════════════════
# EXPORTS — TXT / MARKDOWN / JSON / CSV / SARIF
# ═══════════════════════════════════════════════════════════════


_EXPORT_FIELDS = ["rule", "severity", "category", "title", "location", "evidence",
                  "cwe", "cve", "mitre", "detail", "fix"]

def report_to_txt(rep: Dict[str, Any], min_sev: str = "info") -> str:
    out = io.StringIO()
    out.write("OJenkinsX — Offline Jenkins Controller Audit\n")
    out.write("=" * 64 + "\n")
    out.write(f"Target   : {rep['target']}\nGenerated: {rep['generated']}\n")
    out.write(f"Tool     : OJenkinsX {rep['version']} ({__website__})\n")
    out.write(f"Modules  : {', '.join(rep['modules'])}\n")
    out.write(f"Score    : {rep['score']}/100   Grade: {rep['grade']}\n")
    out.write("Counts   : " + ", ".join(f"{s}={rep['counts'].get(s, 0)}"
                                       for s in SEVERITIES if s != "pass") + "\n\n")
    fs = filter_findings(rep, min_sev)
    for i, f in enumerate(fs, 1):
        out.write(f"[{i}] {f['severity'].upper():<8} {f['rule']}  {f['title']}\n")
        out.write(f"     Location : {f['location']}\n")
        if f["evidence"]:
            out.write(f"     Evidence : {f['evidence']}\n")
        refs = ", ".join(x for x in (f["cwe"], f["cve"], f["mitre"]) if x)
        if refs:
            out.write(f"     Refs     : {refs}\n")
        if f["detail"]:
            out.write(f"     Detail   : {f['detail']}\n")
        out.write(f"     Fix      : {f['fix']}\n\n")
    if not fs:
        out.write("No findings at or above the selected severity.\n")
    return out.getvalue()

def _md_cell(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(rep: Dict[str, Any], min_sev: str = "info") -> str:
    lines = [f"# OJenkinsX audit — `{rep['target']}`", "",
             f"*Generated {rep['generated']} by OJenkinsX {rep['version']} ({__website__})*", "",
             f"**Grade:** {rep['grade']} &nbsp; **Score:** {rep['score']}/100", "",
             "| Severity | Count |", "|---|---|"]
    for s in SEVERITIES:
        if s != "pass":
            lines.append(f"| {s} | {rep['counts'].get(s, 0)} |")
    lines += ["", "## Findings", "",
              "| # | Severity | Rule | Title | Location | Evidence | Refs |",
              "|---|---|---|---|---|---|---|"]
    fs = filter_findings(rep, min_sev)
    for i, f in enumerate(fs, 1):
        refs = ", ".join(x for x in (f["cwe"], f["cve"], f["mitre"]) if x)
        lines.append(f"| {i} | {f['severity']} | {f['rule']} | {_md_cell(f['title'])} | "
                     f"`{_md_cell(f['location'])}` | {_md_cell(f['evidence'])} | {refs} |")
    lines += ["", "## Remediation", ""]
    seen = set()
    for f in fs:
        if f["rule"] in seen or f["severity"] in ("info", "pass"):
            continue
        seen.add(f["rule"])
        lines.append(f"- **{f['rule']} — {f['title']}**: {f['fix']}")
    return "\n".join(lines) + "\n"

def report_to_json(rep: Dict[str, Any], min_sev: str = "info") -> str:
    data = dict(rep)
    data["findings"] = filter_findings(rep, min_sev)
    return json.dumps(data, indent=2, default=str)

def report_to_csv(rep: Dict[str, Any], min_sev: str = "info") -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=_EXPORT_FIELDS, extrasaction="ignore")
    w.writeheader()
    for f in filter_findings(rep, min_sev):
        w.writerow(f)
    return buf.getvalue()

def _sarif_uri(loc: str) -> str:
    u = loc.split(":", 1)[0] if re.match(r"^[^:]+:\d+$", loc) else loc
    return u.replace("\\", "/")

def report_to_sarif(rep: Dict[str, Any], min_sev: str = "info") -> str:
    fs = filter_findings(rep, min_sev)
    used = sorted({f["rule"] for f in fs})
    rules = []
    for rid in used:
        r = RULES[rid]
        tags = ["security", r["category"]] + ([r["cwe"]] if r["cwe"] else [])
        rules.append({
            "id": rid, "name": re.sub(r"[^A-Za-z0-9]+", "", r["title"].title())[:60],
            "shortDescription": {"text": r["title"]},
            "fullDescription": {"text": r["desc"]},
            "help": {"text": r["fix"]},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r["severity"]]},
            "properties": {"tags": tags, "security-severity":
                           {"critical": "9.5", "high": "7.5", "medium": "5.0",
                            "low": "3.0"}.get(r["severity"], "0.0")},
        })
    results = []
    for f in fs:
        region: Dict[str, Any] = {}
        m = re.match(r"^(.+):(\d+)$", f["location"])
        if m:
            region = {"startLine": int(m.group(2))}
        loc: Dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": _sarif_uri(f["location"])}}}
        if region:
            loc["physicalLocation"]["region"] = region
        results.append({
            "ruleId": f["rule"], "level": _SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f"{f['title']}: {f['evidence']}".strip(": ")},
            "locations": [loc],
            "properties": {"severity": f["severity"], "cve": f["cve"], "mitre": f["mitre"]},
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OJenkinsX", "version": __version__,
                                "informationUri": f"https://{__website__}", "rules": rules}},
            "results": results,
            "properties": {"score": rep["score"], "grade": rep["grade"], "target": rep["target"]},
        }],
    }
    return json.dumps(sarif, indent=2)

EXPORTERS: Dict[str, Tuple[str, Callable[..., str]]] = {
    "txt":   (".txt",   report_to_txt),
    "md":    (".md",    report_to_md),
    "json":  (".json",  report_to_json),
    "csv":   (".csv",   report_to_csv),
    "sarif": (".sarif", report_to_sarif),
}

def _safe_name(target: str) -> str:
    h = Path(target).name or "jenkins"
    return re.sub(r"[^A-Za-z0-9._-]", "_", h)[:60]
