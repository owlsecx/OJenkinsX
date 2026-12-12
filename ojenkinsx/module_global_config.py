from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List

from .audit_engine import Audit
from .safe_xml import iter_tag, txt

# ═══════════════════════════════════════════════════════════════
# MODULE — GLOBAL config.xml
# ═══════════════════════════════════════════════════════════════


_LEGACY_PROTOCOLS = {"JNLP-connect", "JNLP2-connect", "JNLP3-connect", "CLI-connect", "CLI2-connect"}

_DANGEROUS_PERMS = {
    "hudson.model.Hudson.Administer":           "Overall/Administer",
    "hudson.model.Hudson.RunScripts":           "Overall/RunScripts",
    "hudson.model.Hudson.ConfigureUpdateCenter":"Overall/ConfigureUpdateCenter",
    "hudson.model.Hudson.UploadPlugins":        "Overall/UploadPlugins",
    "hudson.model.Item.Configure":              "Job/Configure",
    "hudson.model.Item.Create":                 "Job/Create",
    "hudson.model.Computer.Configure":          "Agent/Configure",
    "hudson.model.Computer.Create":             "Agent/Create",
    "com.cloudbees.plugins.credentials.CredentialsProvider.View": "Credentials/View",
}

def parse_matrix(strategy: ET.Element) -> Dict[str, set]:
    """Return {sid: {permission ids}} from old- and new-style matrix-auth XML."""
    grants: Dict[str, set] = {}
    for p in iter_tag(strategy, "permission"):
        t = (p.text or "").strip()
        if not t:
            continue
        if t.startswith(("USER:", "GROUP:")):
            t = t.split(":", 1)[1]
        if ":" in t:
            perm, sid = t.rsplit(":", 1)
            grants.setdefault(sid, set()).add(perm)
    # matrix-auth 3.x: <entry><user name="x"><permissions><permission>..</permission>
    for kind in ("user", "group"):
        for e in iter_tag(strategy, kind):
            name = e.get("name")
            if not name:
                continue
            for p in iter_tag(e, "permission"):
                perm = (p.text or "").strip()
                if perm and ":" not in perm:
                    grants.setdefault(name, set()).add(perm)
    return grants

def check_core_root(a: Audit, root: ET.Element, loc: str) -> Dict[str, Any]:
    s: Dict[str, Any] = {}
    use_sec = txt(root, "useSecurity", "true").lower()
    s["useSecurity"] = use_sec
    if use_sec == "false":
        a.add("JKX-CFG-001", loc, "<useSecurity>false</useSecurity>")

    realm = root.find("securityRealm")
    realm_cls = realm.get("class", "") if realm is not None else ""
    s["securityRealm"] = realm_cls or "(none)"
    if realm is None or "SecurityRealm$None" in realm_cls or not realm_cls:
        a.add("JKX-CFG-002", loc, f"securityRealm={realm_cls or 'absent'}")
    if realm is not None and "HudsonPrivateSecurityRealm" in realm_cls:
        if txt(realm, "disableSignup", "true").lower() == "false":
            a.add("JKX-CFG-012", loc, "<disableSignup>false</disableSignup>")

    strat = root.find("authorizationStrategy")
    strat_cls = strat.get("class", "") if strat is not None else ""
    s["authorizationStrategy"] = strat_cls or "(none)"
    admins: List[str] = []
    if strat is None or "Unsecured" in strat_cls:
        a.add("JKX-CFG-003", loc, f"authorizationStrategy={strat_cls or 'absent'}")
    elif "FullControlOnceLoggedIn" in strat_cls:
        a.add("JKX-CFG-004", loc, strat_cls.rsplit(".", 1)[-1])
        if txt(strat, "denyAnonymousReadAccess", "true").lower() == "false":
            a.add("JKX-CFG-005", loc, "denyAnonymousReadAccess=false")
    elif "Matrix" in strat_cls or "RoleBased" in strat_cls:
        grants = parse_matrix(strat)
        s["matrix_sids"] = len(grants)
        for sid, perms in sorted(grants.items()):
            dangerous = sorted(_DANGEROUS_PERMS[p] for p in perms if p in _DANGEROUS_PERMS)
            if sid.lower() == "anonymous":
                if dangerous:
                    a.add("JKX-CFG-013", loc, f"anonymous → {', '.join(dangerous)}")
                elif "hudson.model.Hudson.Read" in perms:
                    a.add("JKX-CFG-005", loc, "anonymous → Overall/Read")
            elif sid.lower() == "authenticated":
                if "hudson.model.Hudson.Administer" in perms or "hudson.model.Hudson.RunScripts" in perms:
                    a.add("JKX-CFG-013", loc, f"authenticated → {', '.join(dangerous)}",
                          severity="high", detail="every logged-in user is an administrator")
            elif "hudson.model.Hudson.Administer" in perms:
                admins.append(sid)
    for e in iter_tag(root, "allowAnonymousRead"):
        if (e.text or "").strip().lower() == "true":
            a.add("JKX-CFG-005", loc, "allowAnonymousRead=true")
    a.inventory["admins"] = sorted(set(a.inventory.get("admins", []) + admins))

    crumb = root.find("crumbIssuer")
    s["crumbIssuer"] = crumb.get("class", "set") if crumb is not None else "(disabled)"
    if crumb is None:
        a.add("JKX-CFG-006", loc, "no <crumbIssuer> element")
    elif txt(crumb, "excludeClientIPFromCrumb", "false").lower() == "true":
        a.add("JKX-CFG-018", loc, "excludeClientIPFromCrumb=true")

    enabled: set = set()
    for holder in iter_tag(root, "enabledAgentProtocols"):
        for child in list(holder):
            if (child.text or "").strip():
                enabled.add((child.text or "").strip())
    legacy = sorted(enabled & _LEGACY_PROTOCOLS)
    s["agentProtocols"] = ", ".join(sorted(enabled)) or "(defaults)"
    if legacy:
        a.add("JKX-CFG-007", loc, ", ".join(legacy))

    port = txt(root, "slaveAgentPort", "")
    s["slaveAgentPort"] = port or "(default)"
    if port.lstrip("-").isdigit() and int(port) > 0:
        a.add("JKX-CFG-008", loc, f"slaveAgentPort={port}",
              detail="50000 is the default scanned port" if port == "50000" else "")

    if txt(root, "disableRememberMe", "false").lower() != "true":
        a.add("JKX-CFG-009", loc, "disableRememberMe is not true")

    mf = root.find("markupFormatter")
    mf_cls = mf.get("class", "") if mf is not None else ""
    s["markupFormatter"] = mf_cls.rsplit(".", 1)[-1] or "(default plain text)"
    if "RawHtmlMarkupFormatter" in mf_cls:
        a.add("JKX-CFG-010", loc, mf_cls.rsplit(".", 1)[-1])

    ne = txt(root, "numExecutors", "")
    s["numExecutors"] = ne or "(default 2)"
    if (ne.isdigit() and int(ne) > 0):
        a.add("JKX-CFG-011", loc, f"numExecutors={ne}")

    mons: List[str] = []
    for holder in iter_tag(root, "disabledAdministrativeMonitors"):
        mons.extend((child.text or "").strip() for child in list(holder))
    bad = [m for m in mons if re.search(r"(?i)security|csrf|warning|kill|agent", m)]
    if bad:
        a.add("JKX-CFG-014", loc, ", ".join(x.rsplit(".", 1)[-1] for x in bad)[:200])

    ver = txt(root, "version", "")
    if ver:
        a.inventory.setdefault("core_version_candidates", []).append(("config.xml", ver))
    s["version"] = ver or "?"
    return s

def scan_core(a: Audit) -> None:
    p = a.path("config.xml")
    if p is None or not p.is_file():
        a.add("JKX-XML-002", "config.xml", detail="global config.xml not found — is this JENKINS_HOME?")
        return
    root = a.load_xml(p)
    if root is None:
        return
    summary = check_core_root(a, root, a.loc(p))
    a.inventory["global"] = summary
    a.add("JKX-CFG-020", a.loc(p),
          f"realm={summary['securityRealm'].rsplit('.', 1)[-1]}; "
          f"authz={summary['authorizationStrategy'].rsplit('.', 1)[-1]}; "
          f"executors={summary['numExecutors']}; port={summary['slaveAgentPort']}")

    ks = a.path("secrets", "slave-to-master-security-kill-switch")
    if ks is not None and ks.is_file():
        if (a.load_text(ks) or "").strip().lower() == "true":
            a.add("JKX-CFG-015", a.loc(ks), "kill switch = true")

    cli = a.path("jenkins.CLI.xml")
    if cli is not None and cli.is_file():
        r = a.load_xml(cli)
        if r is not None and txt(r, "enabled", "true").lower() == "true":
            a.add("JKX-CFG-016", a.loc(cli), "<enabled>true</enabled>")

    atp = a.path("jenkins.security.ApiTokenPropertyConfiguration.xml")
    if atp is not None and atp.is_file():
        r = a.load_xml(atp)
        if r is not None:
            flags = [k for k in ("tokenGenerationOnCreationEnabled", "creationOfLegacyTokenEnabled")
                     if txt(r, k, "false").lower() == "true"]
            if flags:
                a.add("JKX-CFG-017", a.loc(atp), ", ".join(f"{f}=true" for f in flags))

    iap = a.path("secrets", "initialAdminPassword")
    if iap is not None and iap.is_file():
        a.add("JKX-CFG-019", a.loc(iap), "file present (content not read)")

    lev = a.path("jenkins.install.InstallUtil.lastExecVersion")
    if summary["useSecurity"] == "false" and lev is not None and not lev.exists():
        a.add("JKX-CFG-021", "jenkins.install.InstallUtil.lastExecVersion", "missing")
    if lev is not None and lev.is_file():
        v = (a.load_text(lev) or "").strip()
        if v:
            a.inventory.setdefault("core_version_candidates", []).append((a.loc(lev), v))
