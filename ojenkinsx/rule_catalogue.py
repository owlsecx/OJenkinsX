from __future__ import annotations

from typing import Dict, List

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE
# ═══════════════════════════════════════════════════════════════


def _r(cat: str, sev: str, title: str, cwe: str, mitre: str, fix: str,
       desc: str, cve: str = "") -> Dict[str, str]:
    return {"category": cat, "severity": sev, "title": title, "cwe": cwe,
            "mitre": mitre, "fix": fix, "desc": desc, "cve": cve}

RULES: Dict[str, Dict[str, str]] = {
    # ── global config.xml ───────────────────────────────────────
    "JKX-CFG-001": _r("core", "critical", "Security disabled (useSecurity=false)",
        "CWE-306", "T1190",
        "Enable security: Manage Jenkins → Security → choose a security realm and "
        "an authorization strategy; set <useSecurity>true</useSecurity>.",
        "With useSecurity=false every visitor is an administrator and can run "
        "arbitrary Groovy on the controller through the script console."),
    "JKX-CFG-002": _r("core", "high", "No security realm configured",
        "CWE-287", "T1078",
        "Configure HudsonPrivateSecurityRealm, LDAP, SAML or OIDC instead of "
        "hudson.security.SecurityRealm$None.",
        "Without a security realm nobody can authenticate, which usually goes "
        "together with an unsecured authorization strategy."),
    "JKX-CFG-003": _r("core", "critical", "Authorization strategy: Unsecured",
        "CWE-862", "T1190",
        "Switch to Matrix-based or Role-based authorization and grant Overall/"
        "Administer only to named administrators.",
        "AuthorizationStrategy$Unsecured lets anyone (including anonymous users) "
        "do anything, including running scripts on the controller."),
    "JKX-CFG-004": _r("core", "high", "Authorization: 'Logged-in users can do anything'",
        "CWE-269", "T1078",
        "Replace FullControlOnceLoggedInAuthorizationStrategy with matrix/role "
        "based authorization following least privilege.",
        "Every authenticated account — including self-registered or SSO users — "
        "becomes a full administrator able to execute code on the controller."),
    "JKX-CFG-005": _r("core", "high", "Anonymous read access enabled",
        "CWE-200", "T1213",
        "Set denyAnonymousReadAccess=true / remove allowAnonymousRead, and revoke "
        "Overall/Read from anonymous.",
        "Anonymous read exposes job names, build logs, SCM URLs, parameters and "
        "often secrets that leaked into console output."),
    "JKX-CFG-006": _r("core", "high", "CSRF protection (crumb issuer) disabled",
        "CWE-352", "T1189",
        "Enable 'Prevent Cross Site Request Forgery exploits' with the "
        "DefaultCrumbIssuer (mandatory since Jenkins 2.222).",
        "Without a crumb issuer a malicious web page visited by an administrator "
        "can trigger builds, change configuration or run scripts."),
    "JKX-CFG-007": _r("core", "high", "Deprecated agent / CLI remoting protocols enabled",
        "CWE-319", "T1557",
        "Remove JNLP-connect, JNLP2-connect, JNLP3-connect, CLI-connect and "
        "CLI2-connect from <enabledAgentProtocols>; keep JNLP4-connect only.",
        "Legacy protocols are unencrypted or weakly encrypted and the remoting "
        "CLI protocols were the vector for several unauthenticated RCEs.",
        "CVE-2017-1000353"),
    "JKX-CFG-008": _r("core", "low", "Inbound agent TCP port fixed and open",
        "CWE-1327", "T1133",
        "Set slaveAgentPort to -1 if no inbound (JNLP) agents are used, or "
        "firewall the fixed port to agent networks only.",
        "A fixed inbound agent port is reachable by anyone able to route to the "
        "controller and is a well-known scanning target (50000/tcp)."),
    "JKX-CFG-009": _r("core", "low", "'Remember me' on login allowed",
        "CWE-613", "T1539",
        "Set <disableRememberMe>true</disableRememberMe>.",
        "Long-lived remember-me cookies extend the window in which a stolen "
        "browser session can be replayed."),
    "JKX-CFG-010": _r("core", "medium", "Raw HTML markup formatter (stored XSS)",
        "CWE-79", "T1189",
        "Use the 'Safe HTML' (OWASP Markup Formatter) or plain-text formatter.",
        "RawHtmlMarkupFormatter renders job/view descriptions unescaped; anyone "
        "with Job/Configure can plant JavaScript that runs in an admin session."),
    "JKX-CFG-011": _r("core", "medium", "Builds execute on the controller (numExecutors > 0)",
        "CWE-250", "T1059",
        "Set the built-in node's executors to 0 and run builds on agents.",
        "Builds on the built-in node run as the Jenkins process user and can "
        "read JENKINS_HOME, including secrets/master.key and credentials.xml."),
    "JKX-CFG-012": _r("core", "high", "Self sign-up allowed (allowsSignup=true)",
        "CWE-284", "T1136",
        "Disable 'Allow users to sign up' in the Jenkins' own user database realm.",
        "Anyone reaching the login page can create an account and inherit every "
        "permission granted to 'authenticated'."),
    "JKX-CFG-013": _r("core", "critical", "Dangerous matrix grant to anonymous/authenticated",
        "CWE-732", "T1078.001",
        "Remove Overall/Administer, Run Scripts, Job/Configure and Overall/Read "
        "from anonymous; grant admin permissions only to named users/groups.",
        "Matrix entries such as hudson.model.Hudson.Administer:anonymous give the "
        "whole network administrator rights."),
    "JKX-CFG-014": _r("core", "low", "Security administrative monitors silenced",
        "CWE-778", "T1562.001",
        "Re-enable security warnings / monitors in Manage Jenkins → System.",
        "Disabled monitors hide update-site security warnings and CSRF / agent "
        "security alerts from administrators."),
    "JKX-CFG-015": _r("core", "high", "Agent → controller access control disabled",
        "CWE-284", "T1210",
        "Delete secrets/slave-to-master-security-kill-switch or set it to false.",
        "With the kill switch active a compromised agent can read and write "
        "arbitrary files on the controller."),
    "JKX-CFG-016": _r("core", "medium", "Jenkins CLI over HTTP/WebSocket enabled",
        "CWE-749", "T1059",
        "Disable the CLI (jenkins.CLI enabled=false) unless needed; patch to ≥ "
        "2.442 / LTS 2.426.3.",
        "The CLI endpoint was the vector of CVE-2024-23897 (arbitrary file read "
        "→ RCE via @file argument expansion).", "CVE-2024-23897"),
    "JKX-CFG-017": _r("core", "medium", "Legacy API token creation enabled",
        "CWE-522", "T1528",
        "In jenkins.security.ApiTokenPropertyConfiguration disable "
        "tokenGenerationOnCreationEnabled and creationOfLegacyTokenEnabled.",
        "Legacy API tokens are stored recoverable on disk and auto-generated "
        "tokens exist for users who never asked for one."),
    "JKX-CFG-018": _r("core", "low", "Crumb tied to IP disabled (excludeClientIPFromCrumb)",
        "CWE-352", "T1189",
        "Keep excludeClientIPFromCrumb=false unless a proxy requires it.",
        "Excluding the client IP makes stolen crumbs replayable from anywhere."),
    "JKX-CFG-019": _r("core", "medium", "Setup wizard leftover (initialAdminPassword present)",
        "CWE-798", "T1078.001",
        "Delete secrets/initialAdminPassword after completing setup and make sure "
        "the initial admin password has been changed.",
        "The file contains the bootstrap admin password in plaintext."),
    "JKX-CFG-020": _r("core", "info", "Global configuration inventory",
        "", "", "No action — informational.",
        "Summary of the controller's security-relevant global settings."),
    "JKX-CFG-021": _r("core", "medium", "Install state / setup wizard skipped",
        "CWE-1188", "T1190",
        "Complete the setup wizard or harden via JCasC; do not run with "
        "-Djenkins.install.runSetupWizard=false and default security.",
        "jenkins.install.InstallUtil.lastExecVersion missing with security off "
        "indicates the wizard (and its default hardening) was bypassed."),
    # ── location ────────────────────────────────────────────────
    "JKX-LOC-001": _r("location", "medium", "Jenkins root URL uses plain HTTP",
        "CWE-319", "T1557",
        "Serve Jenkins over HTTPS (reverse proxy or --httpsPort) and set the "
        "root URL to https://.",
        "Session cookies, API tokens and credentials entered in forms travel in "
        "cleartext."),
    "JKX-LOC-002": _r("location", "low", "Jenkins root URL not configured",
        "CWE-16", "",
        "Set the Jenkins URL in Manage Jenkins → System.",
        "Without a root URL Jenkins cannot enforce resource-domain separation and "
        "emits links built from Host headers."),
    "JKX-LOC-003": _r("location", "low", "Resource root URL not configured",
        "CWE-79", "T1189",
        "Configure a separate resource root URL (jenkins.security.Resource"
        "DomainConfiguration) on a different origin.",
        "Serving user content (workspaces, archived artifacts) from the main "
        "origin allows HTML artifacts to run scripts in the Jenkins origin."),
    # ── credentials & secrets ───────────────────────────────────
    "JKX-SEC-001": _r("secrets", "critical", "Plaintext secret stored in credentials",
        "CWE-256", "T1552.001",
        "Re-enter the credential through the UI or JCasC with ${ENV} so Jenkins "
        "stores it encrypted, then rotate it — assume it is compromised.",
        "A password/secret/token element in credentials.xml is not in Jenkins' "
        "encrypted {AQAAAB…} form."),
    "JKX-SEC-002": _r("secrets", "info", "Controller-stored credentials inventory",
        "", "T1552.001",
        "Prefer an external secret store (Vault, AWS SM) and folder-scoped creds.",
        "Count of credentials stored encrypted on the controller; anyone who can "
        "read master.key + hudson.util.Secret can decrypt them offline."),
    "JKX-SEC-003": _r("secrets", "high", "secrets/master.key readable by group/others",
        "CWE-732", "T1552.004",
        "chown jenkins:jenkins secrets/master.key && chmod 600 secrets/master.key",
        "master.key is the root key that unwraps hudson.util.Secret and thus every "
        "stored credential."),
    "JKX-SEC-004": _r("secrets", "high", "secrets/hudson.util.Secret readable by group/others",
        "CWE-732", "T1552.004",
        "chmod 600 secrets/hudson.util.Secret (and other files in secrets/).",
        "Combined with master.key this file decrypts all credentials offline."),
    "JKX-SEC-005": _r("secrets", "medium", "secrets/ directory permissions too open",
        "CWE-276", "T1552.004",
        "chmod 700 $JENKINS_HOME/secrets",
        "Other local users can enumerate and potentially read secret material."),
    "JKX-SEC-006": _r("secrets", "critical", "Plaintext private key stored in configuration",
        "CWE-321", "T1552.004",
        "Store SSH keys as encrypted credentials and rotate the exposed key.",
        "A PEM private key block was found in clear text inside a Jenkins "
        "configuration file."),
    "JKX-SEC-007": _r("secrets", "medium", "credentials.xml readable by group/others",
        "CWE-276", "T1552.001",
        "chmod 600 credentials.xml",
        "Encrypted credentials plus a readable master.key are equivalent to "
        "plaintext."),
    "JKX-SEC-008": _r("secrets", "info", "secrets/ directory missing",
        "", "", "Verify that the right JENKINS_HOME was supplied.",
        "No secrets/ directory — either a partial copy or an unusual layout."),
    # ── users ───────────────────────────────────────────────────
    "JKX-USR-001": _r("users", "medium", "User holds a legacy API token",
        "CWE-522", "T1528",
        "Revoke legacy tokens (Manage Jenkins → Security → API Token → legacy "
        "token usage) and issue new hashed tokens.",
        "Legacy API tokens are stored reversibly-encrypted and never expire."),
    "JKX-USR-002": _r("users", "medium", "Too many administrators",
        "CWE-269", "T1078",
        "Reduce Overall/Administer to a small, named break-glass group.",
        "Every administrator can run arbitrary code on the controller; each one "
        "is a full-compromise account."),
    "JKX-USR-003": _r("users", "high", "Local user password not bcrypt-hashed",
        "CWE-916", "T1110.002",
        "Reset the password through the UI so it is stored as #jbcrypt.",
        "passwordHash lacks the #jbcrypt: prefix — legacy or hand-edited hash."),
    "JKX-USR-004": _r("users", "low", "Many API tokens on a single user",
        "CWE-262", "T1528",
        "Review and revoke unused API tokens; prefer short-lived tokens.",
        "Each token is a long-lived, non-interactive credential."),
    "JKX-USR-005": _r("users", "low", "Default 'admin' account in use",
        "CWE-1392", "T1078.001",
        "Create named administrator accounts and disable/rename 'admin'.",
        "The predictable admin username is the first password-spraying target."),
    "JKX-USR-006": _r("users", "info", "User inventory", "", "",
        "No action — informational.", "Users discovered under users/."),
    # ── jobs ────────────────────────────────────────────────────
    "JKX-JOB-001": _r("jobs", "high", "Build step pipes remote download into a shell",
        "CWE-494", "T1105",
        "Download to a file, verify checksum/signature, then execute; pin URLs "
        "to HTTPS and specific versions.",
        "curl|bash / wget|sh executes whatever the remote server returns at "
        "build time on the executor."),
    "JKX-JOB-002": _r("jobs", "critical", "Hardcoded secret in job configuration",
        "CWE-798", "T1552.001",
        "Move the value into a Jenkins credential and bind it with "
        "withCredentials / credentials binding; rotate the exposed secret.",
        "A token, key or password literal is embedded in the job XML / pipeline "
        "script and is readable by anyone with Job/ExtendedRead."),
    "JKX-JOB-003": _r("jobs", "high", "Build parameter interpolated unquoted into shell",
        "CWE-78", "T1059.004",
        "Quote parameters (\"$PARAM\"), validate with choice/regex parameters and "
        "avoid Groovy string interpolation in sh steps.",
        "A string/text parameter is expanded unquoted or via Groovy ${params.X} "
        "interpolation, allowing command injection by anyone with Job/Build."),
    "JKX-JOB-004": _r("jobs", "high", "Pipeline Groovy sandbox disabled",
        "CWE-693", "T1059",
        "Enable 'Use Groovy Sandbox' (<sandbox>true</sandbox>).",
        "Unsandboxed pipeline scripts run with full controller privileges once "
        "approved; anyone with Job/Configure can request arbitrary code."),
    "JKX-JOB-005": _r("jobs", "high", "System Groovy build step",
        "CWE-94", "T1059",
        "Replace system Groovy with sandboxed pipeline steps or a reviewed "
        "shared library.",
        "hudson.plugins.groovy.SystemGroovy runs inside the controller JVM."),
    "JKX-JOB-006": _r("jobs", "medium", "Job pinned to the built-in (controller) node",
        "CWE-250", "T1059",
        "Assign the job to an agent label.",
        "Build steps run with access to JENKINS_HOME and its secrets."),
    "JKX-JOB-007": _r("jobs", "medium", "Password parameter with a default value",
        "CWE-798", "T1552.001",
        "Remove the default; use a credentials parameter instead.",
        "The default value is stored (encrypted or plaintext) in config.xml and "
        "exposed to anyone who can configure the job."),
    "JKX-JOB-008": _r("jobs", "low", "SCM over unauthenticated transport (http:// or git://)",
        "CWE-319", "T1195.002",
        "Use https:// or ssh:// remotes.",
        "Source fetched over plaintext can be tampered with in transit."),
    "JKX-JOB-009": _r("jobs", "medium", "Remote build trigger token set",
        "CWE-1391", "T1078",
        "Remove authToken or use API-token-authenticated triggers / webhooks "
        "with secrets.",
        "Anyone knowing the static token can trigger builds (Build Token Root "
        "or anonymous Job/Build)."),
    "JKX-JOB-010": _r("jobs", "low", "TLS verification disabled in build step",
        "CWE-295", "T1557",
        "Remove curl -k / --insecure / GIT_SSL_NO_VERIFY / verify=False.",
        "Artifacts and dependencies can be swapped by a network attacker."),
    "JKX-JOB-011": _r("jobs", "medium", "Privilege escalation in build step (sudo / chmod 777)",
        "CWE-250", "T1548.003",
        "Give the build user only the rights it needs; avoid sudo in CI.",
        "Passwordless sudo on executors turns any build into root."),
    "JKX-JOB-012": _r("jobs", "high", "Pull requests from forks trusted",
        "CWE-829", "T1195.002",
        "Use 'From users with Admin or Write permission' (TrustPermission) or "
        "'Nobody' for fork PR Jenkinsfile trust.",
        "TrustEveryone lets any GitHub user run an arbitrary Jenkinsfile with "
        "access to the job's credentials."),
    "JKX-JOB-013": _r("jobs", "info", "Job inventory", "", "",
        "No action — informational.", "Jobs discovered under jobs/."),
    # ── script approvals ────────────────────────────────────────
    "JKX-SCR-001": _r("scripts", "critical", "Dangerous Groovy signature approved",
        "CWE-94", "T1059",
        "Revoke the approval in Manage Jenkins → In-process Script Approval and "
        "refactor the script to a trusted shared library.",
        "Approved signatures such as Runtime.exec, String.execute, "
        "Jenkins.getInstance or File I/O let sandboxed scripts escape the "
        "sandbox.", "CVE-2019-1003000"),
    "JKX-SCR-002": _r("scripts", "medium", "Sensitive Groovy signature approved",
        "CWE-94", "T1059",
        "Review the approval; prefer pipeline steps over raw Java APIs.",
        "Signatures such as System.getenv, Class.forName or reflection broaden "
        "what sandboxed scripts may do."),
    "JKX-SCR-003": _r("scripts", "low", "Whole-script approvals present",
        "CWE-1188", "T1059",
        "Periodically clear approvedScriptHashes and re-approve only current "
        "scripts.",
        "Approved script hashes accumulate and silently allow old unsandboxed "
        "scripts to run."),
    "JKX-SCR-004": _r("scripts", "info", "Pending script approvals", "", "",
        "Review pending approvals carefully — reject anything you don't recognise.",
        "Scripts or signatures waiting for administrator approval."),
    "JKX-SCR-005": _r("scripts", "medium", "SHA-1 script approval hashes",
        "CWE-328", "",
        "Upgrade Script Security and convert approvals to SHA-512.",
        "Legacy SHA-1 approvals are weaker and flagged by Jenkins itself."),
    # ── plugins ─────────────────────────────────────────────────
    "JKX-PLG-001": _r("plugins", "high", "Plugin version with known vulnerability",
        "CWE-1104", "T1190",
        "Update the plugin to at least the fixed version listed.",
        "Version is below the fixed release of a published Jenkins security "
        "advisory (built-in offline table)."),
    "JKX-PLG-002": _r("plugins", "info", "Disabled plugin present", "", "",
        "Uninstall disabled plugins you do not need.",
        "Disabled plugins remain on disk and are re-enabled easily."),
    "JKX-PLG-003": _r("plugins", "low", "High-risk scripting plugin installed",
        "CWE-94", "T1059",
        "Uninstall if unused, restrict who can configure it.",
        "Plugins that execute Groovy (Scriptler, Groovy, Active Choices, Job DSL) "
        "broaden the code-execution surface."),
    "JKX-PLG-004": _r("plugins", "info", "Plugin inventory", "", "",
        "No action — informational.", "Installed plugins and versions."),
    "JKX-PLG-005": _r("plugins", "low", "Plugin archive without readable manifest",
        "CWE-1104", "",
        "Reinstall the plugin from the update center.",
        "Version could not be determined; vulnerability status unknown."),
    # ── core ────────────────────────────────────────────────────
    "JKX-WAR-001": _r("war", "critical", "Jenkins core version affected by known CVE",
        "CWE-1104", "T1190",
        "Upgrade Jenkins core to the latest LTS.",
        "The detected core version is below the fix for a published advisory."),
    "JKX-WAR-002": _r("war", "medium", "Jenkins core outside the support baseline (EOL)",
        "CWE-1104", "T1190",
        "Upgrade to a current LTS release; configure eol_baseline in settings.",
        "Older core lines no longer receive security fixes."),
    "JKX-WAR-003": _r("war", "info", "Jenkins core version", "", "",
        "No action — informational.", "Detected core version and its source."),
    # ── JCasC ───────────────────────────────────────────────────
    "JKX-CAS-001": _r("casc", "critical", "JCasC: unsecured authorization / anonymous admin",
        "CWE-862", "T1190",
        "Use globalMatrix / roleBased with explicit admin users in jenkins.yaml.",
        "jenkins.yaml configures unsecured or 'loggedInUsersCanDoAnything' "
        "authorization, or grants Overall/Administer to anonymous."),
    "JKX-CAS-002": _r("casc", "critical", "JCasC: plaintext secret in jenkins.yaml",
        "CWE-798", "T1552.001",
        "Reference secrets as ${VAR} resolved from env, files or a vault.",
        "A password/secret/token key holds a literal value."),
    "JKX-CAS-003": _r("casc", "high", "JCasC: self sign-up enabled",
        "CWE-284", "T1136", "Set allowsSignup: false.",
        "Anyone can self-register an account."),
    "JKX-CAS-004": _r("casc", "medium", "JCasC: builds on controller (numExecutors > 0)",
        "CWE-250", "T1059", "Set numExecutors: 0.",
        "Builds run on the controller with access to JENKINS_HOME."),
    "JKX-CAS-005": _r("casc", "medium", "JCasC: raw HTML markup formatter",
        "CWE-79", "T1189", "Use markupFormatter: plainText or safe HTML.",
        "Unescaped descriptions enable stored XSS."),
    "JKX-CAS-006": _r("casc", "high", "JCasC: CSRF protection disabled",
        "CWE-352", "T1189", "Remove 'crumbIssuer: none' / keep the default issuer.",
        "Cross-site request forgery against administrators becomes possible."),
    "JKX-CAS-007": _r("casc", "low", "JCasC: inbound agent port fixed",
        "CWE-1327", "T1133", "Use slaveAgentPort: -1 unless inbound agents are needed.",
        "Exposes the JNLP port."),
    # ── init.groovy.d ───────────────────────────────────────────
    "JKX-INI-001": _r("init", "critical", "init script creates account with hardcoded password",
        "CWE-798", "T1136.001",
        "Read the password from a file/env injected at deploy time and rotate it.",
        "createAccount(\"user\", \"literal\") bakes a credential into the image."),
    "JKX-INI-002": _r("init", "high", "init script weakens security",
        "CWE-1188", "T1562.001",
        "Remove the statement; configure security explicitly (JCasC).",
        "Calls such as setSecurityRealm(NONE), AuthorizationStrategy.UNSECURED, "
        "setCrumbIssuer(null) or setSlaveAgentPort(...) with legacy protocols."),
    "JKX-INI-003": _r("init", "medium", "init script executes OS commands",
        "CWE-78", "T1059",
        "Move provisioning to configuration management outside Jenkins.",
        "String.execute() / Runtime.exec / ProcessBuilder at controller boot."),
    "JKX-INI-004": _r("init", "high", "init script writable by group/others",
        "CWE-732", "T1037",
        "chmod 600 / 644 and chown to the Jenkins admin user.",
        "Anyone who can write here gets code execution in the controller JVM on "
        "the next restart (persistence)."),
    "JKX-INI-005": _r("init", "info", "init.groovy.d inventory", "", "",
        "No action — informational.", "Startup scripts discovered."),
    # ── filesystem / parser ─────────────────────────────────────
    "JKX-FS-001": _r("fs", "medium", "JENKINS_HOME or config.xml writable by group/others",
        "CWE-732", "T1222",
        "chmod 750 $JENKINS_HOME and 640 config files, owned by the jenkins user.",
        "Local users can rewrite security configuration."),
    "JKX-FS-002": _r("fs", "high", "Build workspace/userContent serves executable content",
        "CWE-434", "T1505.003",
        "Remove .html/.js/.svg from userContent or configure a resource root URL.",
        "Files under userContent/ are served from the Jenkins origin."),
    "JKX-XML-001": _r("parser", "info", "Unsafe XML refused (DTD / entity declaration)",
        "CWE-611", "",
        "Inspect the file manually; Jenkins never writes DOCTYPEs.",
        "OJenkinsX refuses to parse files declaring DTDs or entities (XXE / "
        "billion-laughs protection). A DOCTYPE in JENKINS_HOME is suspicious."),
    "JKX-XML-002": _r("parser", "info", "File could not be parsed", "", "",
        "Check the file for corruption or truncation.",
        "The XML/YAML document was malformed or exceeded the size cap."),
}

_RULE_ALIASES: Dict[str, str] = {k.lower(): k for k in RULES}

def rule_ids_by_category(cat: str) -> List[str]:
    return [k for k, v in RULES.items() if v["category"] == cat]
