from __future__ import annotations

import re
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .identity_constants import __version__
from .audit_engine import Audit
from .colour_design_system import C, color, no_color
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, _SEV_RANK
from .generic_helpers import read_text_capped
from .manifest_readers import manifest_from_zip
from .module_credentials import check_credentials_root, check_secret_elements, scan_secrets
from .module_fs_hygiene import scan_fs
from .module_global_config import check_core_root, scan_core
from .module_init_groovy import check_init_text, scan_init
from .module_jcasc import check_casc_text, scan_casc
from .module_jenkins_core import check_core_version, detect_core_version, scan_war
from .module_jobs import check_job_root, scan_jobs
from .module_location import check_location_root, scan_location
from .module_plugins import check_plugins, scan_plugins
from .module_script_approvals import check_script_approval_root, scan_scripts
from .module_users import check_user_root, scan_users
from .safe_xml import _XML_DECL_RE
from .ui_primitives import progress_bar, stamp

# ═══════════════════════════════════════════════════════════════
# ORCHESTRATION, SCORING
# ═══════════════════════════════════════════════════════════════


MODULES: Dict[str, Tuple[str, Callable[[Audit], None]]] = {
    "core":     ("Global config.xml",        scan_core),
    "location": ("Location / URL",           scan_location),
    "secrets":  ("Credentials & secrets/",   scan_secrets),
    "users":    ("Users & API tokens",       scan_users),
    "jobs":     ("Jobs & pipelines",         scan_jobs),
    "scripts":  ("Script approvals",         scan_scripts),
    "plugins":  ("Plugins",                  scan_plugins),
    "war":      ("Jenkins core version",     scan_war),
    "casc":     ("JCasC jenkins.yaml",       scan_casc),
    "init":     ("init.groovy.d",            scan_init),
    "fs":       ("Filesystem permissions",   scan_fs),
}

def _letter(score: float) -> str:
    for th, g in ((97, "A+"), (90, "A"), (80, "B"), (70, "C"), (55, "D"), (40, "E")):
        if score >= th:
            return g
    return "F"

def grade_color(g: str) -> str:
    c = {"A+": C.GREEN, "A": C.GREEN, "B": C.CYAN, "C": C.YELLOW, "D": C.ORANGE}.get(g, C.RED)
    return color(g, c + C.BOLD)

def compute_score(findings: List[Dict[str, str]]) -> Dict[str, Any]:
    per_cat: Dict[str, int] = {}
    for f in findings:
        per_cat[f["category"]] = per_cat.get(f["category"], 0) + _SEV_PENALTY.get(f["severity"], 0)
    capped = {c: min(v, CATEGORIES.get(c, ("", 20))[1]) for c, v in per_cat.items()}
    score = max(0, 100 - sum(capped.values()))
    g = _letter(score)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}
    order = ["F", "E", "D", "C", "B", "A", "A+"]
    if counts["critical"] and order.index(g) > order.index("E"):
        g = "E"
    elif counts["high"] >= 3 and order.index(g) > order.index("D"):
        g = "D"
    elif counts["high"] and order.index(g) > order.index("B"):
        g = "B"
    if g == "A+" and counts["medium"]:
        g = "A"
    return {"score": score, "grade": g, "counts": counts, "penalties": capped}

def _sort_findings(fs: List[Dict[str, str]]) -> List[Dict[str, str]]:
    return sorted(fs, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["location"]))

def finalize(a: Audit, target: str, modules: List[str], t0: float) -> Dict[str, Any]:
    fs = _sort_findings(a.findings)
    sc = compute_score(fs)
    return {
        "tool": "OJenkinsX", "version": __version__, "generated": stamp(),
        "target": target, "modules": modules, "findings": fs, "inventory": a.inventory,
        "score": sc["score"], "grade": sc["grade"], "counts": sc["counts"],
        "penalties": sc["penalties"], "files_scanned": a.files_scanned,
        "duration": round(time.time() - t0, 3),
    }

def run_audit(home: Path, modules: Optional[List[str]] = None,
              progress: bool = False) -> Dict[str, Any]:
    t0 = time.time()
    home = home.expanduser()
    a = Audit(home)
    mods = modules or list(MODULES)
    # core must run first so admins / version candidates are known
    order = [m for m in MODULES if m in mods]
    if ("users" in order or "war" in order) and "core" not in order:
        sub = Audit(home)
        cfg = home / "config.xml"
        if cfg.is_file():
            r = sub.load_xml(cfg)
            if r is not None:
                check_core_root(sub, r, "config.xml")
        a.inventory["admins"] = sub.inventory.get("admins", [])
        a.inventory["core_version_candidates"] = sub.inventory.get("core_version_candidates", [])
    for i, m in enumerate(order, 1):
        if progress and not no_color():
            sys.stdout.write("\r" + progress_bar(i, len(order), label=MODULES[m][0].ljust(26)))
            sys.stdout.flush()
        try:
            MODULES[m][1](a)
        except (OSError, RecursionError) as e:
            a.add("JKX-XML-002", m, detail=f"module {m} failed: {e}")
    if progress and not no_color():
        sys.stdout.write("\r" + " " * 70 + "\r")
    return finalize(a, str(home), order, t0)

def detect_file_kind(p: Path, text: str) -> str:
    n = p.name.lower()
    if n.endswith((".yaml", ".yml")):
        return "casc"
    if n.endswith((".groovy", ".groovy.override")):
        return "init"
    if n == "credentials.xml":
        return "credentials"
    if n == "scriptapproval.xml":
        return "scripts"
    if "jenkinslocationconfiguration" in n:
        return "location"
    m = re.search(r"<\s*([A-Za-z_][\w.\-]*)", _XML_DECL_RE.sub("", text, count=1))
    root = m.group(1) if m else ""
    if root == "hudson":
        return "core"
    if root == "user":
        return "user"
    if root in ("project", "flow-definition", "maven2-moduleset", "matrix-project") or \
       root.endswith(("Folder", "WorkflowMultiBranchProject", "OrganizationFolder", "FreeStyleProject")):
        return "job"
    if n.endswith((".jpi", ".hpi")):
        return "plugin"
    if n.endswith(".war"):
        return "war"
    return "unknown"

def audit_file(path: Path) -> Dict[str, Any]:
    """Audit a single configuration file (config.xml, job, credentials, yaml, groovy, war, jpi)."""
    t0 = time.time()
    p = path.expanduser()
    a = Audit(None)
    if not p.is_file():
        raise FileNotFoundError(f"file not found: {p}")
    if p.suffix.lower() in (".war", ".jpi", ".hpi"):
        kind = "war" if p.suffix.lower() == ".war" else "plugin"
        text = ""
    else:
        text = read_text_capped(p) or ""
        kind = detect_file_kind(p, text)
    loc = str(p)
    if kind in ("casc", "init"):
        a.files_scanned += 1
        (check_casc_text if kind == "casc" else check_init_text)(a, text, loc)
    elif kind == "war":
        v, src = detect_core_version(a, p)
        if v:
            check_core_version(a, v, src)
    elif kind == "plugin":
        mf = manifest_from_zip(p)
        check_plugins(a, {p.stem: {"name": p.stem, "file": p.name, "short": mf.get("Short-Name", p.stem),
                                   "version": mf.get("Plugin-Version", ""), "disabled": False}},
                      str(p.parent) + "/")
    else:
        root = a.load_xml(p)
        if root is not None:
            if kind == "core":
                a.inventory["global"] = check_core_root(a, root, loc)
            elif kind == "credentials":
                check_credentials_root(a, root, loc)
            elif kind == "scripts":
                check_script_approval_root(a, root, loc)
            elif kind == "location":
                check_location_root(a, root, loc)
            elif kind == "user":
                check_user_root(a, root, loc, p.parent.name)
            elif kind == "job":
                check_job_root(a, root, loc, p.parent.name)
            else:
                check_secret_elements(a, root, loc)
    return finalize(a, str(p), [kind], t0)
