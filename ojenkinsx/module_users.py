from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any, Dict, List

from .audit_engine import Audit
from .config import CONFIG
from .generic_helpers import mask
from .safe_xml import first_tag, iter_tag, local, txt

# ═══════════════════════════════════════════════════════════════
# MODULE — USERS
# ═══════════════════════════════════════════════════════════════


def check_user_root(a: Audit, root: ET.Element, loc: str, dirname: str) -> Dict[str, Any]:
    uid = txt(root, "id", "") or dirname.split("_")[0]
    u: Dict[str, Any] = {"id": uid, "legacy_token": False, "tokens": 0, "hash": "none"}
    for e in iter_tag(root, "jenkins.security.ApiTokenProperty"):
        legacy = txt(e, "apiToken", "")
        if legacy:
            u["legacy_token"] = True
            a.add("JKX-USR-001", loc, f"user={uid} apiToken={mask(legacy)}")
        u["tokens"] = sum(1 for t in e.iter() if local(t.tag).endswith("HashedToken"))
    if u["tokens"] > 5:
        a.add("JKX-USR-004", loc, f"user={uid} tokens={u['tokens']}")
    ph = first_tag(root, "passwordHash")
    if ph is not None and (ph.text or "").strip():
        h = (ph.text or "").strip()
        u["hash"] = "bcrypt" if h.startswith("#jbcrypt:") else "other"
        if not h.startswith("#jbcrypt:"):
            a.add("JKX-USR-003", loc, f"user={uid} hash={mask(h, 2)}")
        if uid.lower() == "admin":
            a.add("JKX-USR-005", loc, "local user 'admin'")
    return u

def scan_users(a: Audit) -> None:
    ud = a.path("users")
    users: List[Dict[str, Any]] = []
    if ud is not None and ud.is_dir():
        for d in sorted(ud.iterdir()):
            cfg = d / "config.xml"
            if d.is_dir() and cfg.is_file():
                root = a.load_xml(cfg)
                if root is not None:
                    users.append(check_user_root(a, root, a.loc(cfg), d.name))
    a.inventory["users"] = users
    admins = a.inventory.get("admins", [])
    thr = int(CONFIG.get("admin_threshold", 3))
    if len(admins) > thr:
        a.add("JKX-USR-002", "config.xml", f"{len(admins)} admins (> {thr}): " + ", ".join(admins[:10]))
    if users:
        a.add("JKX-USR-006", "users/", f"{len(users)} user(s); admins={len(admins)}; "
              f"legacy tokens={sum(1 for u in users if u['legacy_token'])}")
