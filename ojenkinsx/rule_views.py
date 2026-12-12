from __future__ import annotations

import re
from typing import Optional

from .colour_design_system import C, color
from .finding_model import CATEGORIES, sev_label
from .knowledge_base import CORE_CVES, DANGEROUS_SIGNATURES, PLUGIN_VULNS, SECRET_PATTERNS
from .rule_catalogue import RULES, _RULE_ALIASES
from .ui_primitives import err, info, print_header, section, table, wrap_print

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE VIEWS
# ═══════════════════════════════════════════════════════════════


def resolve_rule(rid: str) -> Optional[str]:
    r = rid.strip().upper()
    if r in RULES:
        return r
    if re.fullmatch(r"[A-Z]{2,3}-\d{1,3}", r):
        a, b = r.split("-")
        cand = f"JKX-{a}-{int(b):03d}"
        return cand if cand in RULES else None
    return _RULE_ALIASES.get(rid.strip().lower())

def render_rule_list() -> None:
    print_header(f"Rule Catalogue — {len(RULES)} rules")
    rows = [[rid, sev_label(r["severity"]), CATEGORIES[r["category"]][0][:22], r["title"][:52],
             r["cwe"] or "—"] for rid, r in RULES.items()]
    table(["RULE", "SEVERITY", "CATEGORY", "TITLE", "CWE"], rows, max_col=56)
    print()
    info(f"{len(CORE_CVES)} core CVE entries, {len(PLUGIN_VULNS)} plugin advisories, "
         f"{len(DANGEROUS_SIGNATURES)} dangerous Groovy signatures, "
         f"{len(SECRET_PATTERNS)} secret patterns.")

def rules_as_text() -> str:
    out = [f"{'RULE':<12} {'SEVERITY':<9} {'CATEGORY':<9} {'CWE':<9} TITLE"]
    for rid, r in RULES.items():
        out.append(f"{rid:<12} {r['severity']:<9} {r['category']:<9} {r['cwe'] or '-':<9} {r['title']}")
    return "\n".join(out)

def render_explain(rid: str) -> bool:
    key = resolve_rule(rid)
    if not key:
        err(f"Unknown rule '{rid}'. Use --list-rules.")
        return False
    r = RULES[key]
    print_header(f"{key} — {r['title']}")
    print(f"  │ {color('Severity :', C.DIM)} {sev_label(r['severity'])}")
    print(f"  │ {color('Category :', C.DIM)} {CATEGORIES[r['category']][0]}")
    print(f"  │ {color('CWE      :', C.DIM)} {r['cwe'] or '—'}")
    print(f"  │ {color('CVE      :', C.DIM)} {r['cve'] or '—'}")
    print(f"  │ {color('ATT&CK   :', C.DIM)} {r['mitre'] or '—'}")
    section("Why it matters")
    wrap_print(r["desc"], 6, C.WHITE)
    section("Remediation")
    wrap_print(r["fix"], 6, C.GREEN)
    if key == "JKX-WAR-001":
        section("Core CVE table")
        table(["CVE", "SEV", "FIXED", "LTS", "TITLE"],
              [[c, s, fw, fl, t[:50]] for c, s, t, fw, fl in CORE_CVES])
    if key == "JKX-PLG-001":
        section("Plugin advisory table")
        table(["PLUGIN", "FIXED", "CVE", "SEV", "TITLE"],
              [[p, v, c, s, t[:44]] for p, v, c, s, t in PLUGIN_VULNS])
    if key in ("JKX-SCR-001", "JKX-SCR-002"):
        section("Signature patterns")
        for pat, rule, why in DANGEROUS_SIGNATURES:
            if rule == key:
                print(f"  │ {color(pat, C.CYAN)}  {color(why, C.DIM)}")
    return True
