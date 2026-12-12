from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from .audit_engine import Audit
from .safe_xml import txt

# ═══════════════════════════════════════════════════════════════
# MODULE — LOCATION CONFIGURATION
# ═══════════════════════════════════════════════════════════════


def check_location_root(a: Audit, root: ET.Element, loc: str) -> None:
    url = txt(root, "jenkinsUrl", "")
    a.inventory["jenkins_url"] = url
    if not url:
        a.add("JKX-LOC-002", loc, "<jenkinsUrl> empty")
    elif url.lower().startswith("http://"):
        host = re.sub(r"^http://([^/:]+).*$", r"\1", url, flags=re.I)
        sev = "low" if host in ("localhost", "127.0.0.1", "[::1]") else None
        a.add("JKX-LOC-001", loc, url, severity=sev)

def scan_location(a: Audit) -> None:
    p = a.path("jenkins.model.JenkinsLocationConfiguration.xml")
    if p is None:
        return
    if not p.is_file():
        a.add("JKX-LOC-002", a.loc(p), "file missing")
    else:
        root = a.load_xml(p)
        if root is not None:
            check_location_root(a, root, a.loc(p))
    rd = a.path("jenkins.security.ResourceDomainConfiguration.xml")
    has_rd = False
    if rd is not None and rd.is_file():
        r = a.load_xml(rd)
        has_rd = r is not None and bool(txt(r, "url", ""))
    a.inventory["resource_root"] = has_rd
    if not has_rd:
        a.add("JKX-LOC-003", "jenkins.security.ResourceDomainConfiguration.xml", "no resource root URL")
