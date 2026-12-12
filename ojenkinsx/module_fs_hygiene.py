from __future__ import annotations

from typing import List

from .audit_engine import Audit
from .generic_helpers import group_other_writable, mode_of, perm_str

# ═══════════════════════════════════════════════════════════════
# MODULE — FILESYSTEM HYGIENE
# ═══════════════════════════════════════════════════════════════


def scan_fs(a: Audit) -> None:
    if a.home is None:
        return
    for p in (a.home, a.home / "config.xml", a.home / "credentials.xml"):
        if p.exists() and group_other_writable(p):
            a.add("JKX-FS-001", a.loc(p) if p != a.home else "JENKINS_HOME",
                  f"mode {perm_str(mode_of(p))}")
    uc = a.home / "userContent"
    if uc.is_dir() and not a.inventory.get("resource_root"):
        risky: List[str] = []
        for p in uc.rglob("*"):
            if p.is_file() and p.suffix.lower() in (".html", ".htm", ".js", ".svg", ".xhtml"):
                risky.append(a.loc(p))
                if len(risky) >= 5:
                    break
        if risky:
            a.add("JKX-FS-002", "userContent/", ", ".join(risky))
