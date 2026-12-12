from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Tuple

from .audit_engine import Audit
from .config import CONFIG
from .generic_helpers import core_vulnerable, is_lts, parse_version, read_text_capped, rel, version_lt
from .knowledge_base import CORE_CVES
from .manifest_readers import manifest_from_zip, parse_manifest

# ═══════════════════════════════════════════════════════════════
# MODULE — JENKINS CORE (jenkins.war)
# ═══════════════════════════════════════════════════════════════


_WAR_CANDIDATES = ["jenkins.war", "war/META-INF/MANIFEST.MF"]
_SYSTEM_WARS = ["/usr/share/java/jenkins.war", "/usr/share/jenkins/jenkins.war",
                "/usr/lib/jenkins/jenkins.war", "/opt/jenkins/jenkins.war"]

def detect_core_version(a: Audit, war: Optional[Path] = None) -> Tuple[str, str]:
    cands: List[Path] = []
    if war is not None:
        cands.append(war)
    if a.home is not None:
        cands += [a.home / c for c in _WAR_CANDIDATES]
        if CONFIG.get("default_home") and a.home == Path(CONFIG["default_home"]).expanduser():
            cands += [Path(x) for x in _SYSTEM_WARS]
    for c in cands:
        if c.is_file():
            mf = manifest_from_zip(c) if c.suffix == ".war" else parse_manifest(read_text_capped(c) or "")
            v = mf.get("Jenkins-Version") or mf.get("Implementation-Version", "")
            if parse_version(v):
                a.files_scanned += 1
                return v, rel(a.home, c)
    for src, v in a.inventory.get("core_version_candidates", []):
        if parse_version(v):
            return v, src
    return "", ""

def check_core_version(a: Audit, version: str, src: str) -> None:
    a.inventory["core_version"] = version
    a.add("JKX-WAR-003", src, f"Jenkins {version} ({'LTS' if is_lts(version) else 'weekly'})")
    for cve, sev, title, fw, fl in CORE_CVES:
        if core_vulnerable(version, fw, fl):
            a.add("JKX-WAR-001", src, f"{version} < {fw} / LTS {fl}: {title}",
                  severity=sev, cve=cve, title=f"Jenkins core vulnerable to {cve}")
    base = str(CONFIG.get("eol_baseline", "2.504.1"))
    if version_lt(version, base):
        a.add("JKX-WAR-002", src, f"{version} older than support baseline {base}")

def scan_war(a: Audit) -> None:
    v, src = detect_core_version(a)
    if v:
        check_core_version(a, v, src)
