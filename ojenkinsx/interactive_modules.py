from __future__ import annotations

from pathlib import Path
from typing import Any, List, Optional

from .identity_constants import __author__, __version__, __website__
from .colour_design_system import C, color
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, _LAST, save_config
from .demo_selftest import offer_export, run_demo
from .finding_model import CATEGORIES, SEVERITIES
from .generic_helpers import parse_version
from .orchestration_scoring import audit_file, run_audit
from .rendering import render_report
from .rule_catalogue import RULES
from .rule_views import render_explain, render_rule_list
from .ui_primitives import ask, err, hint, info, ok, print_header, section, spinner_run, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


def _ask_home() -> Optional[Path]:
    last = _LAST.get("home") or CONFIG.get("default_home", "/var/lib/jenkins")
    raw = ask("JENKINS_HOME path", str(last)).strip().strip("'\"")
    if not raw:
        err("No path given."); return None
    p = Path(raw).expanduser()
    if not p.is_dir():
        err(f"Not a directory: {p}"); return None
    if not (p / "config.xml").is_file():
        warn("config.xml not found here — results will be partial.")
    _LAST["home"] = str(p)
    return p

def _audit_interactive(mods: Optional[List[str]], title: str,
                       categories: Optional[List[str]] = None) -> None:
    print_header(title)
    home = _ask_home()
    if not home:
        return
    info(f"Auditing {home} (read-only) ...")
    if mods and len(mods) < 3:
        rep = spinner_run(run_audit, home, mods, label="scanning")
    else:
        rep = run_audit(home, mods, progress=True)
    _LAST["report"] = rep
    render_report(rep, categories)
    offer_export(rep)

def module_full() -> None:
    _audit_interactive(None, "Full Audit — JENKINS_HOME")

def module_single_file() -> None:
    print_header("Single File Audit")
    hint("config.xml, job config.xml, credentials.xml, scriptApproval.xml, user config,")
    hint("jenkins.yaml, *.groovy, jenkins.war or a plugin .jpi/.hpi")
    raw = ask("File path").strip().strip("'\"")
    if not raw:
        err("No path given."); return
    try:
        rep = audit_file(Path(raw))
    except FileNotFoundError as e:
        err(str(e)); return
    _LAST["report"] = rep
    render_report(rep)
    offer_export(rep)

def module_last() -> None:
    print_header("Last Report")
    rep = _LAST.get("report")
    if not rep:
        warn("No audit run in this session yet."); return
    floor = ask("Minimum severity (critical/high/medium/low/info)",
                str(CONFIG.get("min_severity", "info"))).lower()
    if floor not in SEVERITIES:
        err("Unknown severity."); return
    render_report(rep, min_sev=floor)
    offer_export(rep)

def module_rules() -> None:
    render_rule_list()

def module_explain() -> None:
    print_header("Explain a Rule")
    rid = ask("Rule id (e.g. JKX-CFG-001 or CFG-1)")
    if rid:
        render_explain(rid)

def module_demo() -> None:
    print_header("Self-Test Demo")
    rc = run_demo(True)
    (ok if rc == 0 else err)(f"Demo exit code {rc}")

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<16} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 0 <= nv <= 1_000_000:
                        raise ValueError("out of range")
                elif k == "min_severity":
                    if v.lower() not in SEVERITIES:
                        raise ValueError("one of " + "/".join(SEVERITIES))
                    nv = v.lower()
                elif k == "eol_baseline":
                    if not parse_version(v):
                        raise ValueError("version like 2.504.1")
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OJenkinsX")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model (max penalty per category)")
    for cat, (name, w) in CATEGORIES.items():
        if w:
            print(f"  │ {name:<26} {color('■' * (w // 2), C.CYAN)} {w}")
    print()
    hint("Penalties: critical 30, high 14, medium 6, low 2. Any critical caps the grade at E.")
    hint("OJenkinsX is strictly read-only: it never decrypts, writes or contacts the network.")
    hint("Secrets are masked in every output (prefix + length only).")
    hint("Audit only Jenkins instances you own or are authorized to assess.")
