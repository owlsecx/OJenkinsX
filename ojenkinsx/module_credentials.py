from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Dict, Optional, Tuple

from .audit_engine import Audit
from .generic_helpers import group_other_readable, mask, mode_of, perm_str, read_text_capped
from .knowledge_base import _ENCRYPTED_RE, _SECRET_XML_TAGS
from .safe_xml import _DTD_RE, local, txt

# ═══════════════════════════════════════════════════════════════
# MODULE — CREDENTIALS & SECRETS
# ═══════════════════════════════════════════════════════════════


def _cred_owner(parents: Dict[ET.Element, ET.Element], el: ET.Element) -> str:
    cur: Optional[ET.Element] = el
    while cur is not None:
        cid = txt(cur, "id", "")
        if cid:
            return f"{local(cur.tag).rsplit('.', 1)[-1]} id={cid}"
        cur = parents.get(cur)
    return local(el.tag)

def check_secret_elements(a: Audit, root: ET.Element, loc: str,
                          plain_rule: str = "JKX-SEC-001") -> Tuple[int, int]:
    """Classify secret-bearing XML elements. Returns (encrypted, plaintext)."""
    parents = {c: p for p in root.iter() for c in p}
    enc = plain = 0
    for e in root.iter():
        tag = local(e.tag)
        if tag.lower() not in _SECRET_XML_TAGS:
            continue
        val = (e.text or "").strip()
        if not val or val.startswith("${"):
            continue
        if _ENCRYPTED_RE.match(val):
            enc += 1
            continue
        if parents.get(e) is not None and "PasswordParameterDefinition" in local(parents[e].tag):
            continue
        plain += 1
        owner = _cred_owner(parents, e)
        if "BEGIN" in val and "PRIVATE KEY" in val:
            a.add("JKX-SEC-006", loc, f"{owner}: <{tag}> PEM block (masked)")
        else:
            a.add(plain_rule, loc, f"{owner}: <{tag}>{mask(val)}")
    return enc, plain

def check_credentials_root(a: Audit, root: ET.Element, loc: str) -> None:
    creds = [e for e in root.iter() if txt(e, "id", "") and
             re.search(r"(?i)credential|Impl$", local(e.tag))]
    enc, plain = check_secret_elements(a, root, loc)
    kinds: Dict[str, int] = {}
    for c in creds:
        k = local(c.tag).rsplit(".", 1)[-1]
        kinds[k] = kinds.get(k, 0) + 1
    a.inventory["credentials"] = {"count": len(creds), "encrypted_values": enc,
                                  "plaintext_values": plain, "kinds": kinds}
    if creds:
        a.add("JKX-SEC-002", loc,
              f"{len(creds)} credential(s), {enc} encrypted value(s): "
              + ", ".join(f"{k}×{v}" for k, v in sorted(kinds.items()))[:220])

def scan_secrets(a: Audit) -> None:
    cx = a.path("credentials.xml")
    if cx is not None and cx.is_file():
        root = a.load_xml(cx)
        if root is not None:
            check_credentials_root(a, root, a.loc(cx))
        if group_other_readable(cx):
            a.add("JKX-SEC-007", a.loc(cx), f"mode {perm_str(mode_of(cx))}")
    sd = a.path("secrets")
    if sd is None:
        return
    if not sd.is_dir():
        a.add("JKX-SEC-008", "secrets/")
    else:
        m = mode_of(sd)
        if m is not None and m & 0o077:
            a.add("JKX-SEC-005", "secrets/", f"mode {perm_str(m)}")
        for name, rule in (("master.key", "JKX-SEC-003"), ("hudson.util.Secret", "JKX-SEC-004")):
            f = sd / name
            if f.is_file():
                a.files_scanned += 1
                if group_other_readable(f):
                    a.add(rule, a.loc(f), f"mode {perm_str(mode_of(f))}")
        a.inventory["secret_files"] = sorted(x.name for x in sd.iterdir() if x.is_file())[:50]
    # PEM blocks or plaintext secrets in other top-level XML files
    if a.home is not None:
        for p in sorted(a.home.glob("*.xml")):
            if p.name in ("credentials.xml", "config.xml") or not p.is_file():
                continue
            t = read_text_capped(p)
            if t and "PRIVATE KEY-----" in t and not _DTD_RE.search(t):
                a.add("JKX-SEC-006", a.loc(p), "PEM private key block (masked)")
