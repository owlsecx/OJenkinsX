from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .identity_constants import __version__
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .demo_selftest import run_demo
from .exports import EXPORTERS
from .finding_model import SEVERITIES, sev_at_least, sev_label
from .orchestration_scoring import MODULES, audit_file, run_audit
from .rendering import render_grade, render_report, top_actions
from .rule_catalogue import RULES
from .rule_views import render_explain, render_rule_list, rules_as_text
from .ui_primitives import print_header, section

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OJenkinsX --home /var/lib/jenkins                 full offline audit
  OJenkinsX --home ./jhome --scan --score           grade + counts only
  OJenkinsX --home ./jhome --jobs                   jobs & pipelines only
  OJenkinsX --home ./jhome --plugins                plugins + core CVEs
  OJenkinsX --config ./jhome/jobs/x/config.xml      audit a single file
  OJenkinsX --home ./jhome --format sarif -o out.sarif
  OJenkinsX --home ./jhome --min-severity high --fail-on high
  OJenkinsX --list-rules | --explain CFG-1 | --demo

exit codes: 0 ok, 1 error, 2 --fail-on threshold hit, 3 demo verification failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OJenkinsX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OJenkinsX — offline Jenkins controller configuration auditor (read-only)")
    parser.add_argument("--home", metavar="DIR", help="JENKINS_HOME directory to audit")
    parser.add_argument("--config", metavar="FILE",
                        help="audit a single file (config.xml, job, credentials, yaml, groovy, war, jpi)")
    parser.add_argument("--scan", action="store_true", help="run every module (default with --home)")
    parser.add_argument("--jobs", action="store_true", help="only jobs/pipelines (+ script approvals)")
    parser.add_argument("--plugins", action="store_true", help="only plugins and core version")
    parser.add_argument("--modules", metavar="LIST",
                        help="comma list of modules: " + ",".join(MODULES))
    parser.add_argument("--min-severity", choices=SEVERITIES[:-1], help="hide findings below this level")
    parser.add_argument("--fail-on", choices=SEVERITIES[:-1],
                        help="exit 2 if any finding is at or above this severity")
    parser.add_argument("--format", choices=list(EXPORTERS), help="output format (default: terminal)")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--score", action="store_true", help="print score/grade summary only")
    parser.add_argument("--list-rules", action="store_true", help="list all rules")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. JKX-CFG-001)")
    parser.add_argument("--demo", action="store_true", help="self-test on temp weak/hardened homes")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact terminal output")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version", version=f"OJenkinsX {__version__}")
    args = parser.parse_args(argv)

    if args.no_color:
        set_no_color(True)
    if args.list_rules:
        if args.format in ("json",) or args.json:
            return _emit(json.dumps(RULES, indent=2), args.output)
        if args.output:
            return _emit(rules_as_text(), args.output)
        render_rule_list()
        return 0
    if args.explain:
        return 0 if render_explain(args.explain) else 1
    if args.demo:
        return run_demo(verbose=True)

    fmt = "json" if args.json else ("sarif" if args.sarif else args.format)
    floor = args.min_severity or str(CONFIG.get("min_severity", "info"))
    if floor not in SEVERITIES:
        floor = "info"

    if args.config:
        try:
            rep = audit_file(Path(args.config))
        except FileNotFoundError as e:
            print(f"[ERROR] {e}", file=sys.stderr); return 1
    elif args.home:
        home = Path(args.home).expanduser()
        if not home.is_dir():
            print(f"[ERROR] not a directory: {home}", file=sys.stderr); return 1
        mods: Optional[List[str]] = None
        if args.modules:
            mods = [m.strip() for m in args.modules.split(",") if m.strip()]
            bad = [m for m in mods if m not in MODULES]
            if bad:
                parser.error(f"unknown module(s): {', '.join(bad)}")
        elif not args.scan and (args.jobs or args.plugins):
            mods = []
            if args.jobs:
                mods += ["jobs", "scripts"]
            if args.plugins:
                mods += ["plugins", "war"]
        if not (home / "config.xml").is_file():
            print(f"[warn] {home}/config.xml not found — partial audit", file=sys.stderr)
        live = sys.stdout.isatty() and not fmt and not args.output
        rep = run_audit(home, mods, progress=live)
    else:
        parser.print_help()
        return 0

    rc = 0
    if fmt or args.output:
        ext_fn = EXPORTERS.get(fmt or "txt", EXPORTERS["txt"])[1]
        rc = _emit(ext_fn(rep, floor), args.output)
    elif args.score:
        print_header(f"OJenkinsX — {rep['target']}")
        render_grade(rep)
        top = top_actions(rep, 5)
        if top:
            section("Top Priority Fixes")
            for i, f in enumerate(top, 1):
                print(f"  │ {i}. {sev_label(f['severity'])} {f['rule']} {f['title']}")
    else:
        render_report(rep, min_sev=floor, verbose=not args.quiet)
    if args.fail_on:
        hits = [f for f in rep["findings"] if sev_at_least(f["severity"], args.fail_on)
                and f["severity"] != "pass"]
        if args.fail_on == "info":
            hits = [f for f in hits if f["severity"] != "info"] or hits
        if hits:
            print(f"[FAIL] {len(hits)} finding(s) at or above '{args.fail_on}'", file=sys.stderr)
            rc = 2
    return rc
