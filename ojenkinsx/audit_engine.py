from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional

from .finding_model import _SEV_PENALTY
from .generic_helpers import read_text_capped, rel
from .rule_catalogue import RULES
from .safe_xml import UnsafeXML, safe_parse_xml

# ═══════════════════════════════════════════════════════════════
# AUDIT ENGINE
# ═══════════════════════════════════════════════════════════════


class Audit:
    """Collects findings and inventory for one JENKINS_HOME (or one file)."""

    def __init__(self, home: Optional[Path]) -> None:
        self.home = home
        self.findings: List[Dict[str, str]] = []
        self.inventory: Dict[str, Any] = {}
        self.files_scanned = 0
        self._seen: set = set()

    def add(self, rule: str, location: str, evidence: str = "", detail: str = "",
            severity: Optional[str] = None, cve: Optional[str] = None,
            title: Optional[str] = None) -> None:
        meta = RULES[rule]
        key = (rule, location, evidence, title or "")
        if key in self._seen:
            return
        self._seen.add(key)
        sev = severity if severity in _SEV_PENALTY else meta["severity"]
        self.findings.append({
            "rule": rule,
            "severity": sev,
            "category": meta["category"],
            "title": title or meta["title"],
            "location": location,
            "evidence": evidence,
            "detail": detail,
            "cwe": meta["cwe"],
            "cve": cve if cve is not None else meta["cve"],
            "mitre": meta["mitre"],
            "fix": meta["fix"],
        })

    def path(self, *parts: str) -> Optional[Path]:
        if self.home is None:
            return None
        return self.home.joinpath(*parts)

    def loc(self, p: Path) -> str:
        return rel(self.home, p)

    def load_xml(self, p: Path) -> Optional[ET.Element]:
        text = read_text_capped(p)
        if text is None:
            if p.exists():
                self.add("JKX-XML-002", self.loc(p), detail="unreadable or larger than max_file_mb")
            return None
        self.files_scanned += 1
        try:
            return safe_parse_xml(text)
        except UnsafeXML as e:
            self.add("JKX-XML-001", self.loc(p), detail=str(e))
        except ET.ParseError as e:
            self.add("JKX-XML-002", self.loc(p), detail=f"XML parse error: {e}")
        return None

    def load_text(self, p: Path) -> Optional[str]:
        t = read_text_capped(p)
        if t is not None:
            self.files_scanned += 1
        return t
