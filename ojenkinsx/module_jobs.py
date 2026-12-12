from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .audit_engine import Audit
from .config import CONFIG
from .generic_helpers import find_secrets, mask, mask_in_text
from .module_credentials import check_secret_elements
from .safe_xml import local, txt

# ═══════════════════════════════════════════════════════════════
# MODULE — JOBS & PIPELINES
# ═══════════════════════════════════════════════════════════════


_PIPE_SHELL_RE = re.compile(
    r"(?:curl|wget|fetch)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:/bin/|/usr/bin/(?:env\s+)?)?(?:ba|z|k|da)?sh\b"
    r"|(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b"
    r"|(?:iex|Invoke-Expression)\b[^\n]*(?:DownloadString|iwr|Invoke-WebRequest)", re.I)
_TLS_OFF_RE = re.compile(
    r"(?:\bcurl\b[^\n]*\s(?:-k|--insecure)\b|--no-check-certificate|GIT_SSL_NO_VERIFY\s*=\s*(?:1|true)"
    r"|http\.sslVerify\s+false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"
    r"|-Dcom\.sun\.net\.ssl\.checkRevocation=false)", re.I)
_PRIV_RE = re.compile(r"(?:^|[\s;&|(])sudo\s|chmod\s+(?:-R\s+)?0?777\b", re.M)
_CONTROLLER_LABEL_RE = re.compile(
    r"""(?:agent\s*\{\s*label\s+['"](?:master|built-in)['"]|node\s*\(\s*['"](?:master|built-in)['"]\s*\))""")
_PIPELINE_PARAM_RE = re.compile(r"""\b(?:string|text)\s*\(\s*name\s*:\s*['"](\w+)['"]""")

_SCRIPT_TAGS = {"command", "script", "groovyscript", "scripttext", "scriptsource"}

def iter_job_configs(jobs_dir: Path, limit: int) -> Iterable[Tuple[str, Path]]:
    """Yield (job full name, config.xml) recursing folders and multibranch branches."""
    stack: List[Tuple[str, Path]] = [("", jobs_dir)]
    n = 0
    while stack:
        prefix, d = stack.pop()
        try:
            entries = sorted(d.iterdir(), reverse=True)
        except OSError:
            continue
        for jd in entries:
            if not jd.is_dir() or jd.is_symlink():
                continue
            cfg = jd / "config.xml"
            name = f"{prefix}{jd.name}"
            if cfg.is_file():
                n += 1
                if n > limit:
                    return
                yield name, cfg
            for sub in ("jobs", "branches"):
                if (jd / sub).is_dir():
                    stack.append((name + "/", jd / sub))

def _unquoted_param_use(cmd: str, param: str) -> Optional[str]:
    """Return the offending line if $param / ${param} appears outside double quotes."""
    rx = re.compile(r"\$\{?" + re.escape(param) + r"\b\}?")
    for line in cmd.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        stripped = re.sub(r'"(?:[^"\\]|\\.)*"', '""', s)
        stripped = re.sub(r"'[^']*'", "''", stripped)
        if rx.search(stripped):
            return s[:160]
    return None

def _groovy_interpolated_sh(script: str, params: List[str]) -> Optional[str]:
    for m in re.finditer(r'\b(?:sh|bat|powershell)\s*\(?\s*(?:script\s*:\s*)?"([^"\n]*)"', script):
        body = m.group(1)
        for prm in params:
            if re.search(r"\$\{\s*(?:params\.)?" + re.escape(prm) + r"\s*\}", body) or \
               re.search(r"\$params\." + re.escape(prm) + r"\b", body):
                return m.group(0)[:160]
    for m in re.finditer(r'\b(?:sh|bat|powershell)\s*\(?\s*"""(.*?)"""', script, re.S):
        for prm in params:
            if re.search(r"\$\{\s*(?:params\.)?" + re.escape(prm) + r"\s*\}", m.group(1)):
                return ('sh """…${' + prm + '}…"""')
    return None

def check_job_root(a: Audit, root: ET.Element, loc: str, name: str) -> Dict[str, Any]:
    kind = local(root.tag).rsplit(".", 1)[-1]
    j: Dict[str, Any] = {"name": name, "type": kind, "findings": 0}
    before = len(a.findings)
    scripts: List[Tuple[str, str]] = []  # (kind, text)
    for e in root.iter():
        t = local(e.tag)
        if t.lower() in _SCRIPT_TAGS and (e.text or "").strip():
            scripts.append((t, e.text or ""))
    params: List[str] = []
    for pd in root.iter():
        t = local(pd.tag)
        if t.endswith(("StringParameterDefinition", "TextParameterDefinition")):
            pn = txt(pd, "name", "")
            if pn:
                params.append(pn)
        elif t.endswith("PasswordParameterDefinition"):
            dv = txt(pd, "defaultValue", "")
            if dv:
                a.add("JKX-JOB-007", loc, f"{name}: {txt(pd, 'name', '?')} default={mask(dv)}")
    for _k, s in scripts:
        params.extend(_PIPELINE_PARAM_RE.findall(s))
    params = sorted(set(params))
    j["params"] = params

    for k, s in scripts:
        if _PIPE_SHELL_RE.search(s):
            m = _PIPE_SHELL_RE.search(s)
            a.add("JKX-JOB-001", loc, f"{name}: " + mask_in_text(m.group(0) if m else "")[:140])
        for pname, ev, ln in find_secrets(s):
            a.add("JKX-JOB-002", loc, f"{name}: {pname} at <{k}> line {ln}: {ev}")
        if _TLS_OFF_RE.search(s):
            m = _TLS_OFF_RE.search(s)
            a.add("JKX-JOB-010", loc, f"{name}: {(m.group(0) if m else '').strip()[:80]}")
        if _PRIV_RE.search(s):
            m = _PRIV_RE.search(s)
            a.add("JKX-JOB-011", loc, f"{name}: {(m.group(0) if m else '').strip()[:60]}")
        if _CONTROLLER_LABEL_RE.search(s):
            a.add("JKX-JOB-006", loc, f"{name}: pipeline targets built-in node")
        if k.lower() == "command":
            for prm in params:
                off = _unquoted_param_use(s, prm)
                if off:
                    a.add("JKX-JOB-003", loc, f"{name}: ${prm} unquoted → {mask_in_text(off)[:100]}")
        else:
            off = _groovy_interpolated_sh(s, params)
            if off:
                a.add("JKX-JOB-003", loc, f"{name}: Groovy-interpolated param → {mask_in_text(off)[:100]}")

    check_secret_elements(a, root, loc, plain_rule="JKX-JOB-002")

    for d in root.iter():
        t = local(d.tag)
        if t.endswith("CpsFlowDefinition") or d.get("class", "").endswith("CpsFlowDefinition"):
            if txt(d, "sandbox", "false").lower() != "true":
                a.add("JKX-JOB-004", loc, f"{name}: <sandbox>{txt(d, 'sandbox', 'absent')}</sandbox>")
        if "SystemGroovy" in t:
            a.add("JKX-JOB-005", loc, f"{name}: {t.rsplit('.', 1)[-1]}")
        if "TrustEveryone" in (d.get("class", "") + t):
            a.add("JKX-JOB-012", loc, f"{name}: ForkPullRequestDiscoveryTrait$TrustEveryone")
        if t == "url" and (d.text or "").strip().lower().startswith(("http://", "git://")):
            a.add("JKX-JOB-008", loc, f"{name}: {mask_in_text((d.text or '').strip())[:100]}")
    node = txt(root, "assignedNode", "")
    if node.strip().lower() in ("master", "built-in", "built-in-node"):
        a.add("JKX-JOB-006", loc, f"{name}: assignedNode={node}")
    tok = txt(root, "authToken", "")
    if tok:
        a.add("JKX-JOB-009", loc, f"{name}: authToken={mask(tok)}")
    j["findings"] = len(a.findings) - before
    return j

def scan_jobs(a: Audit) -> None:
    jd = a.path("jobs")
    jobs: List[Dict[str, Any]] = []
    if jd is not None and jd.is_dir():
        for name, cfg in iter_job_configs(jd, int(CONFIG.get("max_jobs", 5000))):
            root = a.load_xml(cfg)
            if root is not None:
                jobs.append(check_job_root(a, root, a.loc(cfg), name))
    a.inventory["jobs"] = jobs
    if jobs:
        types: Dict[str, int] = {}
        for j in jobs:
            types[j["type"]] = types.get(j["type"], 0) + 1
        a.add("JKX-JOB-013", "jobs/", f"{len(jobs)} job(s): "
              + ", ".join(f"{k}×{v}" for k, v in sorted(types.items()))[:200])
