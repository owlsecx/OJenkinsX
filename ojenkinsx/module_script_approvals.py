from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import List, Optional, Tuple

from .audit_engine import Audit
from .knowledge_base import DANGEROUS_SIGNATURES

# ═══════════════════════════════════════════════════════════════
# MODULE — SCRIPT APPROVALS
# ═══════════════════════════════════════════════════════════════


_SIG_RES = [(re.compile(p), r, why) for p, r, why in DANGEROUS_SIGNATURES]

def classify_signature(sig: str) -> Optional[Tuple[str, str]]:
    for rx, rule, why in _SIG_RES:
        if rx.search(sig):
            return rule, why
    return None

def check_script_approval_root(a: Audit, root: ET.Element, loc: str) -> None:
    approved: List[str] = []
    for holder in ("approvedSignatures", "aclApprovedSignatures"):
        h = root.find(holder)
        if h is not None:
            approved.extend((s.text or "").strip() for s in h if (s.text or "").strip())
    for sig in approved:
        c = classify_signature(sig)
        if c:
            a.add(c[0], loc, f"{sig[:150]}  ({c[1]})")
    hashes_el = root.find("approvedScriptHashes")
    hashes = [(s.text or "").strip() for s in hashes_el] if hashes_el is not None else []
    hashes = [h for h in hashes if h]
    if hashes:
        a.add("JKX-SCR-003", loc, f"{len(hashes)} whole-script approval(s)")
        sha1 = [h for h in hashes if re.fullmatch(r"[0-9a-f]{40}", h)]
        if sha1:
            a.add("JKX-SCR-005", loc, f"{len(sha1)} SHA-1 hash(es)")
    pend = 0
    for holder in ("pendingScripts", "pendingSignatures", "pendingClasspathEntries"):
        h = root.find(holder)
        if h is not None:
            pend += len(list(h))
    if pend:
        a.add("JKX-SCR-004", loc, f"{pend} pending approval(s)")
    a.inventory["script_approval"] = {"signatures": len(approved), "hashes": len(hashes),
                                      "pending": pend}

def scan_scripts(a: Audit) -> None:
    p = a.path("scriptApproval.xml")
    if p is not None and p.is_file():
        root = a.load_xml(p)
        if root is not None:
            check_script_approval_root(a, root, a.loc(p))
