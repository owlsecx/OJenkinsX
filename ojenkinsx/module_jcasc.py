from __future__ import annotations

import re
from pathlib import Path
from typing import List

from .audit_engine import Audit
from .generic_helpers import find_secrets, mask
from .knowledge_base import _ENCRYPTED_RE

# ═══════════════════════════════════════════════════════════════
# MODULE — CONFIGURATION AS CODE (jenkins.yaml)
# ═══════════════════════════════════════════════════════════════


_YAML_SECRET_RE = re.compile(
    r"^(\s*(?:-\s+)?)(password|secret|privateKey|passphrase|token|apiToken|clientSecret|"
    r"secretKey|accessKey|secretAccessKey|bindPassword|managerPasswordSecret)\s*:\s*(.*)$")

def _yaml_scalar(v: str) -> str:
    v = v.split(" #", 1)[0].strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    return v

def check_casc_text(a: Audit, text: str, loc: str) -> None:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^\s*authorizationStrategy\s*:\s*(\S*)", line)
        if m:
            val = _yaml_scalar(m.group(1)) if m.group(1) else ""
            if not val:
                for nxt in lines[i + 1:i + 4]:
                    if nxt.strip():
                        val = nxt.strip().rstrip(":").strip()
                        break
            if val.startswith(("unsecured", "loggedInUsersCanDoAnything")):
                a.add("JKX-CAS-001", f"{loc}:{i+1}", f"authorizationStrategy: {val}")
        if re.search(r"(?i)(Overall/Administer|Overall/RunScripts)\S*:\s*anonymous", s) or \
           re.search(r"(?i)anonymous\S*\s*:\s*.*Overall/Administer", s):
            a.add("JKX-CAS-001", f"{loc}:{i+1}", s[:120])
        if re.match(r"^\s*-?\s*name\s*:\s*['\"]?anonymous", line):
            window = " ".join(lines[i:i + 6])
            if re.search(r"Overall/(Administer|RunScripts)", window):
                a.add("JKX-CAS-001", f"{loc}:{i+1}", "anonymous granted Overall/Administer")
        m = _YAML_SECRET_RE.match(line)
        if m:
            raw = m.group(3).strip()
            if raw in ("|", ">", "|-", ">-"):
                nxt = lines[i + 1].strip() if i + 1 < len(lines) else ""
                raw = nxt
            val = _yaml_scalar(raw)
            if val and not val.startswith(("${", "{AQAA")) and val.lower() not in ("null", "~", "''", '""') \
                    and not _ENCRYPTED_RE.match(val):
                ev = "PEM block (masked)" if "PRIVATE KEY" in val else mask(val)
                a.add("JKX-CAS-002", f"{loc}:{i+1}", f"{m.group(2)}: {ev}")
        if re.match(r"^\s*allowsSignup\s*:\s*true\b", line):
            a.add("JKX-CAS-003", f"{loc}:{i+1}", "allowsSignup: true")
        m = re.match(r"^\s*numExecutors\s*:\s*(\d+)", line)
        if m and int(m.group(1)) > 0:
            a.add("JKX-CAS-004", f"{loc}:{i+1}", f"numExecutors: {m.group(1)}")
        if re.match(r"^\s*markupFormatter\s*:\s*['\"]?rawHtml", line) or \
           (re.match(r"^\s*markupFormatter\s*:\s*$", line) and i + 1 < len(lines)
                and "rawHtml" in lines[i + 1]):
            a.add("JKX-CAS-005", f"{loc}:{i+1}", "markupFormatter: rawHtml")
        if re.match(r"^\s*crumbIssuer\s*:\s*['\"]?(none|null|~)?['\"]?\s*$", line) and \
           re.search(r"(none|null|~)", line):
            a.add("JKX-CAS-006", f"{loc}:{i+1}", s[:80])
        m = re.match(r"^\s*slaveAgentPort\s*:\s*(\d+)", line)
        if m and int(m.group(1)) > 0:
            a.add("JKX-CAS-007", f"{loc}:{i+1}", f"slaveAgentPort: {m.group(1)}")
    for pname, ev, ln in find_secrets(text):
        if pname in ("Private key block", "AWS access key", "GitHub token", "Slack token",
                     "GitLab token", "Google API key"):
            a.add("JKX-CAS-002", f"{loc}:{ln}", f"{pname}: {ev}")

def scan_casc(a: Audit) -> None:
    if a.home is None:
        return
    files: List[Path] = []
    for pat in ("jenkins.yaml", "jenkins.yml", "casc_configs/*.yaml", "casc_configs/*.yml",
                "casc/*.yaml", "casc/*.yml"):
        files.extend(sorted(a.home.glob(pat)))
    a.inventory["casc_files"] = [a.loc(f) for f in files]
    for f in files:
        t = a.load_text(f)
        if t is not None:
            check_casc_text(a, t, a.loc(f))
