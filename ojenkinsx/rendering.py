from __future__ import annotations

import textwrap
from typing import Any, Dict, List, Optional

from .colour_design_system import C, color
from .config import CONFIG
from .finding_model import CATEGORIES, SEVERITIES, _SEV_COLOR, sev_at_least, sev_label
from .orchestration_scoring import grade_color
from .ui_primitives import info, ok, print_header, section, table

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════


def filter_findings(rep: Dict[str, Any], min_sev: str = "info",
                    categories: Optional[List[str]] = None) -> List[Dict[str, str]]:
    return [f for f in rep["findings"] if sev_at_least(f["severity"], min_sev)
            and (not categories or f["category"] in categories)]

def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * max(0, min(100, score)) / 100)
    clr = C.GREEN if score >= 80 else (C.YELLOW if score >= 55 else C.RED)
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_grade(rep: Dict[str, Any]) -> None:
    section("Score & Grade")
    print(f"  │ Grade : {grade_color(rep['grade'])}    Score : {score_bar(rep['score'])} "
          f"{color(str(rep['score']) + '/100', C.BOLD)}")
    c = rep["counts"]
    print("  │ " + "  ".join(color(f"{s.upper()} {c.get(s, 0)}", _SEV_COLOR[s])
                             for s in SEVERITIES if s != "pass"))
    if rep.get("penalties"):
        for cat, pen in sorted(rep["penalties"].items(), key=lambda x: -x[1]):
            if pen:
                name = CATEGORIES.get(cat, (cat, 0))[0]
                print(f"  │   {name:<26} {color('-' + str(pen), C.RED)}")

def render_inventory(rep: Dict[str, Any]) -> None:
    inv = rep.get("inventory", {})
    section("Controller Inventory")
    g = inv.get("global") or {}
    rows: List[List[str]] = []
    for k in ("useSecurity", "securityRealm", "authorizationStrategy", "crumbIssuer",
              "agentProtocols", "slaveAgentPort", "markupFormatter", "numExecutors", "version"):
        if k in g:
            rows.append([k, str(g[k]).rsplit(".", 1)[-1] if "." in str(g[k]) and k != "version" else str(g[k])])
    if inv.get("jenkins_url") is not None and "jenkins_url" in inv:
        rows.append(["jenkinsUrl", inv.get("jenkins_url") or "(unset)"])
    if inv.get("core_version"):
        rows.append(["core version", inv["core_version"]])
    if "credentials" in inv:
        cr = inv["credentials"]
        rows.append(["credentials", f"{cr['count']} (enc {cr['encrypted_values']}, "
                                    f"plain {cr['plaintext_values']})"])
    if "users" in inv:
        rows.append(["users / admins", f"{len(inv['users'])} / {len(inv.get('admins', []))}"])
    if "jobs" in inv:
        rows.append(["jobs", str(len(inv["jobs"]))])
    if "plugins" in inv:
        rows.append(["plugins", str(len(inv["plugins"]))])
    if inv.get("script_approval"):
        sa = inv["script_approval"]
        rows.append(["script approvals", f"{sa['signatures']} sig, {sa['hashes']} hashes, "
                                         f"{sa['pending']} pending"])
    if inv.get("casc_files"):
        rows.append(["JCasC files", ", ".join(inv["casc_files"])])
    if inv.get("init_scripts"):
        rows.append(["init scripts", str(len(inv["init_scripts"]))])
    if rows:
        table(["ITEM", "VALUE"], rows, max_col=60)
    else:
        info("No inventory collected.")

def render_findings(rep: Dict[str, Any], categories: Optional[List[str]] = None,
                    min_sev: Optional[str] = None, verbose: bool = True) -> None:
    floor = min_sev or str(CONFIG.get("min_severity", "info"))
    fs = filter_findings(rep, floor, categories)
    section(f"Findings ({len(fs)})")
    if not fs:
        ok("No findings at or above " + floor + ".")
        return
    cur = ""
    for f in fs:
        if f["category"] != cur and categories is None:
            cur = f["category"]
        print(f"  │ {sev_label(f['severity'])} {color(f['rule'], C.CYAN)} {color(f['title'], C.WHITE + C.BOLD)}")
        print(f"  │      {color('at', C.DIM)} {f['location']}")
        if f.get("evidence"):
            print(f"  │      {color('evidence:', C.DIM)} {f['evidence']}")
        if verbose:
            refs = " ".join(x for x in (f.get("cwe", ""), f.get("cve", ""),
                                        ("ATT&CK " + f["mitre"]) if f.get("mitre") else "") if x)
            if refs:
                print(f"  │      {color(refs, C.MAGENTA)}")
            if f.get("detail"):
                print(f"  │      {color(f['detail'], C.DIM)}")
            if f["severity"] not in ("info", "pass"):
                for ln in textwrap.wrap("fix: " + f["fix"], 88):
                    print(f"  │      {color(ln, C.GREEN)}")

def render_report(rep: Dict[str, Any], categories: Optional[List[str]] = None,
                  min_sev: Optional[str] = None, verbose: bool = True) -> None:
    print_header(f"OJenkinsX — {rep['target']}")
    info(f"Modules: {', '.join(rep['modules'])} │ files: {rep['files_scanned']} │ "
         f"{rep['duration']}s │ {rep['generated']}")
    if categories is None:
        render_inventory(rep)
    render_findings(rep, categories, min_sev, verbose)
    render_grade(rep)
    top = top_actions(rep)
    if top:
        section("Top Priority Fixes")
        for i, f in enumerate(top, 1):
            print(f"  │ {color(str(i) + '.', C.BOLD)} {sev_label(f['severity'])} {f['title']}")
            print(f"  │      {color(f['fix'][:110], C.GREEN)}")

def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, str]]:
    seen, out = set(), []
    for f in rep["findings"]:
        if f["severity"] in ("info", "pass") or f["rule"] in seen:
            continue
        seen.add(f["rule"])
        out.append(f)
        if len(out) >= n:
            break
    return out
