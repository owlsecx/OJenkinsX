from __future__ import annotations

import re

from .audit_engine import Audit
from .generic_helpers import find_secrets, group_other_writable, mask, mask_in_text, mode_of, perm_str

# ═══════════════════════════════════════════════════════════════
# MODULE — init.groovy.d
# ═══════════════════════════════════════════════════════════════


_INIT_WEAKEN = [
    (r"SecurityRealm\.NO_AUTHENTICATION", "security realm removed"),
    (r"AuthorizationStrategy\.UNSECURED", "unsecured authorization"),
    (r"FullControlOnceLoggedInAuthorizationStrategy", "logged-in users can do anything"),
    (r"setAllowAnonymousRead\s*\(\s*true", "anonymous read enabled"),
    (r"setCrumbIssuer\s*\(\s*null", "CSRF protection disabled"),
    (r"setUseSecurity\s*\(\s*false", "security disabled"),
    (r"setDisableRememberMe\s*\(\s*false", "remember-me enabled"),
    (r"JNLP[23]?-connect|CLI2?-connect", "legacy agent protocol enabled"),
    (r"RawHtmlMarkupFormatter", "raw HTML markup"),
    (r"setDisableSignup\s*\(\s*false|HudsonPrivateSecurityRealm\s*\(\s*true", "self sign-up allowed"),
    (r"AdminWhitelistRule[^\n]*setMasterKillSwitch\s*\(\s*true|setMasterKillSwitch\s*\(\s*true",
     "agent→controller security disabled"),
]
_INIT_WEAKEN_RES = [(re.compile(p), why) for p, why in _INIT_WEAKEN]
_INIT_ACCOUNT_RE = re.compile(r"""createAccount\s*\(\s*['"]([^'"]+)['"]\s*,\s*['"]([^'"]+)['"]""")
_INIT_EXEC_RE = re.compile(r"""['"][^'"\n]+['"]\s*\.execute\s*\(|\]\s*\.execute\s*\(|Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder""")

def check_init_text(a: Audit, text: str, loc: str) -> None:
    for m in _INIT_ACCOUNT_RE.finditer(text):
        ln = text.count("\n", 0, m.start()) + 1
        a.add("JKX-INI-001", f"{loc}:{ln}", f"createAccount('{m.group(1)}', {mask(m.group(2))})")
    for pname, ev, ln in find_secrets(text):
        a.add("JKX-INI-001", f"{loc}:{ln}", f"{pname}: {ev}", title="Hardcoded secret in init script")
    for rx, why in _INIT_WEAKEN_RES:
        m = rx.search(text)
        if m:
            ln = text.count("\n", 0, m.start()) + 1
            a.add("JKX-INI-002", f"{loc}:{ln}", why)
    m = _INIT_EXEC_RE.search(text)
    if m:
        ln = text.count("\n", 0, m.start()) + 1
        a.add("JKX-INI-003", f"{loc}:{ln}", mask_in_text(m.group(0))[:80])

def scan_init(a: Audit) -> None:
    if a.home is None:
        return
    files = [a.home / "init.groovy"] if (a.home / "init.groovy").is_file() else []
    idir = a.home / "init.groovy.d"
    if idir.is_dir():
        files += sorted(p for p in idir.iterdir() if p.is_file() and
                        p.suffix in (".groovy", ".override") or p.name.endswith(".groovy.override"))
        if group_other_writable(idir):
            a.add("JKX-INI-004", "init.groovy.d/", f"mode {perm_str(mode_of(idir))}")
    a.inventory["init_scripts"] = [a.loc(f) for f in files]
    for f in files:
        if group_other_writable(f):
            a.add("JKX-INI-004", a.loc(f), f"mode {perm_str(mode_of(f))}")
        t = a.load_text(f)
        if t is not None:
            check_init_text(a, t, a.loc(f))
    if files:
        a.add("JKX-INI-005", "init.groovy.d/", f"{len(files)} script(s)")
