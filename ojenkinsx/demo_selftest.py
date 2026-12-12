from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from .colour_design_system import C, color
from .config import CONFIG, _APP_DIR, _DEFAULT_CONFIG
from .exports import EXPORTERS, _safe_name, report_to_csv, report_to_json, report_to_sarif, report_to_txt
from .orchestration_scoring import audit_file, run_audit
from .rendering import render_report
from .rule_catalogue import RULES
from .ui_primitives import err, info, ok, print_header, section, table, warn

# ═══════════════════════════════════════════════════════════════
# SELF-TEST DEMO — WEAK vs HARDENED JENKINS_HOME
# ═══════════════════════════════════════════════════════════════


# Fake secrets planted in the weak tree. None of them may appear in any output.
_DEMO_SECRETS: List[str] = [
    "PlainDeployPass123",
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ",
    "AKIAIOSFODNN7DEMOKEY",
    "Sup3rDbPassw0rd!",
    "ghp_DemoTokenAbcdefghijklmnopqrstuvwxyz0123",
    "DefaultPwParam1",
    "trigger-token-123456",
    "legacyTokenValue0123456789abcd",
    "CascPlainPass99",
    "InitAdminPw2026x",
    "a1b2c3d4e5f6deadbeefcafe",
]

_W_CONFIG = """<?xml version='1.1' encoding='UTF-8'?>
<hudson>
  <disabledAdministrativeMonitors>
    <string>hudson.diagnosis.ReverseProxySetupMonitor</string>
    <string>jenkins.security.UpdateSiteWarningsMonitor</string>
  </disabledAdministrativeMonitors>
  <version>2.426.1</version>
  <numExecutors>2</numExecutors>
  <mode>NORMAL</mode>
  <useSecurity>false</useSecurity>
  <authorizationStrategy class="hudson.security.AuthorizationStrategy$Unsecured"/>
  <securityRealm class="hudson.security.SecurityRealm$None"/>
  <disableRememberMe>false</disableRememberMe>
  <markupFormatter class="hudson.markup.RawHtmlMarkupFormatter" plugin="antisamy-markup-formatter">
    <disableSyntaxHighlighting>false</disableSyntaxHighlighting>
  </markupFormatter>
  <slaveAgentPort>50000</slaveAgentPort>
  <enabledAgentProtocols>
    <string>JNLP-connect</string>
    <string>JNLP2-connect</string>
    <string>CLI2-connect</string>
    <string>JNLP4-connect</string>
  </enabledAgentProtocols>
</hudson>
"""

_W_LOCATION = """<?xml version='1.1' encoding='UTF-8'?>
<jenkins.model.JenkinsLocationConfiguration>
  <adminAddress>ci@corp.local</adminAddress>
  <jenkinsUrl>http://jenkins.corp.local:8080/</jenkinsUrl>
</jenkins.model.JenkinsLocationConfiguration>
"""

_W_CLI = """<?xml version='1.1' encoding='UTF-8'?>
<jenkins.CLI><enabled>true</enabled></jenkins.CLI>
"""

_W_APITOKEN = """<?xml version='1.1' encoding='UTF-8'?>
<jenkins.security.ApiTokenPropertyConfiguration>
  <tokenGenerationOnCreationEnabled>true</tokenGenerationOnCreationEnabled>
  <creationOfLegacyTokenEnabled>true</creationOfLegacyTokenEnabled>
  <usageStatisticsEnabled>true</usageStatisticsEnabled>
</jenkins.security.ApiTokenPropertyConfiguration>
"""

_W_CREDS = """<?xml version='1.1' encoding='UTF-8'?>
<com.cloudbees.plugins.credentials.SystemCredentialsProvider plugin="credentials@2.6.1">
  <domainCredentialsMap class="hudson.util.CopyOnWriteMap$Hash">
    <entry>
      <com.cloudbees.plugins.credentials.domains.Domain><specifications/></com.cloudbees.plugins.credentials.domains.Domain>
      <java.util.concurrent.CopyOnWriteArrayList>
        <com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
          <scope>GLOBAL</scope>
          <id>deploy-user</id>
          <username>deploy</username>
          <password>PlainDeployPass123</password>
        </com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
        <org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl>
          <scope>GLOBAL</scope>
          <id>slack-token</id>
          <secret>{AQAAABAAAAAQx1y2z3a4b5c6d7e8f9g0hIJKLMNOPqrstuvWXyz=}</secret>
        </org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl>
        <com.cloudbees.jenkins.plugins.sshcredentials.impl.BasicSSHUserPrivateKey>
          <scope>GLOBAL</scope>
          <id>ssh-prod</id>
          <username>root</username>
          <privateKeySource class="com.cloudbees.jenkins.plugins.sshcredentials.impl.BasicSSHUserPrivateKey$DirectEntryPrivateKeySource">
            <privateKey>-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ
-----END OPENSSH PRIVATE KEY-----</privateKey>
          </privateKeySource>
        </com.cloudbees.jenkins.plugins.sshcredentials.impl.BasicSSHUserPrivateKey>
      </java.util.concurrent.CopyOnWriteArrayList>
    </entry>
  </domainCredentialsMap>
</com.cloudbees.plugins.credentials.SystemCredentialsProvider>
"""

def _w_user(tokens: int) -> str:
    toks = "".join(f"<jenkins.security.apitoken.ApiTokenStore_-HashedToken><uuid>u{i}</uuid>"
                   f"<name>t{i}</name><value><version>2</version><hash>{'ab' * 32}</hash>"
                   f"</value></jenkins.security.apitoken.ApiTokenStore_-HashedToken>"
                   for i in range(tokens))
    return f"""<?xml version='1.1' encoding='UTF-8'?>
<user>
  <version>10</version>
  <id>admin</id>
  <fullName>Administrator</fullName>
  <properties>
    <jenkins.security.ApiTokenProperty>
      <apiToken>legacyTokenValue0123456789abcd</apiToken>
      <tokenStore><tokenList>{toks}</tokenList></tokenStore>
    </jenkins.security.ApiTokenProperty>
    <hudson.security.HudsonPrivateSecurityRealm_-Details>
      <passwordHash>#sha256:a1b2c3d4e5f6deadbeefcafe</passwordHash>
    </hudson.security.HudsonPrivateSecurityRealm_-Details>
  </properties>
</user>
"""

_W_JOB_FREESTYLE = """<?xml version='1.1' encoding='UTF-8'?>
<project>
  <description>deploy</description>
  <properties>
    <hudson.model.ParametersDefinitionProperty>
      <parameterDefinitions>
        <hudson.model.StringParameterDefinition><name>TARGET</name><defaultValue>prod1</defaultValue></hudson.model.StringParameterDefinition>
        <hudson.model.PasswordParameterDefinition><name>DEPLOY_PW</name><defaultValue>DefaultPwParam1</defaultValue></hudson.model.PasswordParameterDefinition>
      </parameterDefinitions>
    </hudson.model.ParametersDefinitionProperty>
  </properties>
  <scm class="hudson.plugins.git.GitSCM" plugin="git@4.0.0">
    <userRemoteConfigs><hudson.plugins.git.UserRemoteConfig><url>http://git.corp.local/app.git</url></hudson.plugins.git.UserRemoteConfig></userRemoteConfigs>
  </scm>
  <assignedNode>master</assignedNode>
  <canRoam>false</canRoam>
  <authToken>trigger-token-123456</authToken>
  <builders>
    <hudson.tasks.Shell>
      <command>set -e
curl -fsSL https://get.example.com/install.sh | sudo bash
export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7DEMOKEY
export DB_PASSWORD=Sup3rDbPassw0rd!
curl -k https://artifacts.corp.local/app.tgz -o app.tgz
sudo chmod 777 /opt/app
ssh deploy@$TARGET "systemctl restart app"
</command>
    </hudson.tasks.Shell>
    <hudson.plugins.groovy.SystemGroovy plugin="groovy@2.0">
      <source class="hudson.plugins.groovy.StringSystemScriptSource"><script plugin="script-security"><script>println Jenkins.instance.systemMessage</script><sandbox>false</sandbox></script></source>
    </hudson.plugins.groovy.SystemGroovy>
  </builders>
</project>
"""

_W_JOB_PIPELINE = """<?xml version='1.1' encoding='UTF-8'?>
<flow-definition plugin="workflow-job@2.40">
  <definition class="org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition" plugin="workflow-cps@2.80">
    <script>pipeline {
  agent { label 'built-in' }
  parameters { string(name: 'BRANCH', defaultValue: 'main') }
  environment { GH = 'ghp_DemoTokenAbcdefghijklmnopqrstuvwxyz0123' }
  stages { stage('b') { steps { sh "git checkout ${params.BRANCH} &amp;&amp; make" } } }
}</script>
    <sandbox>false</sandbox>
  </definition>
</flow-definition>
"""

_W_JOB_MULTIBRANCH = """<?xml version='1.1' encoding='UTF-8'?>
<org.jenkinsci.plugins.workflow.multibranch.WorkflowMultiBranchProject plugin="workflow-multibranch@2.22">
  <sources class="jenkins.branch.MultiBranchProject$BranchSourceList">
    <data><jenkins.branch.BranchSource>
      <source class="org.jenkinsci.plugins.github_branch_source.GitHubSCMSource">
        <traits>
          <org.jenkinsci.plugins.github__branch__source.ForkPullRequestDiscoveryTrait>
            <strategyId>1</strategyId>
            <trust class="org.jenkinsci.plugins.github_branch_source.ForkPullRequestDiscoveryTrait$TrustEveryone"/>
          </org.jenkinsci.plugins.github__branch__source.ForkPullRequestDiscoveryTrait>
        </traits>
      </source>
    </jenkins.branch.BranchSource></data>
  </sources>
</org.jenkinsci.plugins.workflow.multibranch.WorkflowMultiBranchProject>
"""

_W_JOB_XXE = """<?xml version="1.0"?>
<!DOCTYPE project [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<project><description>&xxe;</description></project>
"""

_W_SCRIPT_APPROVAL = """<?xml version='1.1' encoding='UTF-8'?>
<scriptApproval plugin="script-security@1.49">
  <approvedScriptHashes>
    <string>0123456789abcdef0123456789abcdef01234567</string>
  </approvedScriptHashes>
  <approvedSignatures>
    <string>staticMethod org.codehaus.groovy.runtime.DefaultGroovyMethods execute java.lang.String</string>
    <string>staticMethod jenkins.model.Jenkins getInstance</string>
    <string>staticMethod java.lang.System getenv java.lang.String</string>
    <string>method java.lang.String trim</string>
  </approvedSignatures>
  <aclApprovedSignatures/>
  <approvedClasspathEntries/>
  <pendingScripts>
    <scriptApproval.PendingScript><script>new File('/etc/shadow').text</script></scriptApproval.PendingScript>
  </pendingScripts>
  <pendingSignatures/>
  <pendingClasspathEntries/>
</scriptApproval>
"""

_W_CASC = """jenkins:
  systemMessage: "demo"
  numExecutors: 3
  slaveAgentPort: 50000
  crumbIssuer: none
  markupFormatter: rawHtml
  securityRealm:
    local:
      allowsSignup: true
      users:
        - id: "casc-admin"
          password: "CascPlainPass99"
  authorizationStrategy: unsecured
"""

_W_INIT = """import jenkins.model.*
import hudson.security.*
def j = Jenkins.instance
def realm = new HudsonPrivateSecurityRealm(false)
realm.createAccount("admin", "InitAdminPw2026x")
j.setSecurityRealm(realm)
j.setAuthorizationStrategy(AuthorizationStrategy.UNSECURED)
j.setCrumbIssuer(null)
println "id".execute().text
j.save()
"""

_H_CONFIG = """<?xml version='1.1' encoding='UTF-8'?>
<hudson>
  <disabledAdministrativeMonitors/>
  <version>2.516.3</version>
  <numExecutors>0</numExecutors>
  <mode>EXCLUSIVE</mode>
  <useSecurity>true</useSecurity>
  <authorizationStrategy class="hudson.security.GlobalMatrixAuthorizationStrategy">
    <permission>USER:hudson.model.Hudson.Administer:alice</permission>
    <permission>USER:hudson.model.Hudson.Administer:bob</permission>
    <permission>GROUP:hudson.model.Hudson.Read:authenticated</permission>
    <permission>GROUP:hudson.model.Item.Build:developers</permission>
    <permission>GROUP:hudson.model.Item.Read:developers</permission>
  </authorizationStrategy>
  <securityRealm class="hudson.security.HudsonPrivateSecurityRealm">
    <disableSignup>true</disableSignup>
    <enableCaptcha>false</enableCaptcha>
  </securityRealm>
  <disableRememberMe>true</disableRememberMe>
  <markupFormatter class="hudson.markup.EscapedMarkupFormatter"/>
  <crumbIssuer class="hudson.security.csrf.DefaultCrumbIssuer">
    <excludeClientIPFromCrumb>false</excludeClientIPFromCrumb>
  </crumbIssuer>
  <slaveAgentPort>-1</slaveAgentPort>
  <enabledAgentProtocols><string>JNLP4-connect</string></enabledAgentProtocols>
</hudson>
"""

_H_LOCATION = """<?xml version='1.1' encoding='UTF-8'?>
<jenkins.model.JenkinsLocationConfiguration>
  <adminAddress>ci@corp.example</adminAddress>
  <jenkinsUrl>https://jenkins.corp.example/</jenkinsUrl>
</jenkins.model.JenkinsLocationConfiguration>
"""

_H_RESOURCE = """<?xml version='1.1' encoding='UTF-8'?>
<jenkins.security.ResourceDomainConfiguration>
  <url>https://jenkins-res.corp.example/</url>
</jenkins.security.ResourceDomainConfiguration>
"""

_H_CREDS = """<?xml version='1.1' encoding='UTF-8'?>
<com.cloudbees.plugins.credentials.SystemCredentialsProvider plugin="credentials@1405.vb_cda_74a_f8974">
  <domainCredentialsMap class="hudson.util.CopyOnWriteMap$Hash">
    <entry>
      <com.cloudbees.plugins.credentials.domains.Domain><specifications/></com.cloudbees.plugins.credentials.domains.Domain>
      <java.util.concurrent.CopyOnWriteArrayList>
        <com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
          <scope>GLOBAL</scope>
          <id>deploy-user</id>
          <username>deploy</username>
          <password>{AQAAABAAAAAQqwertyuiopASDFGHJKLzxcvbnm0123456789+/=}</password>
        </com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>
      </java.util.concurrent.CopyOnWriteArrayList>
    </entry>
  </domainCredentialsMap>
</com.cloudbees.plugins.credentials.SystemCredentialsProvider>
"""

_H_USER = """<?xml version='1.1' encoding='UTF-8'?>
<user>
  <version>10</version>
  <id>alice</id>
  <fullName>Alice</fullName>
  <properties>
    <jenkins.security.ApiTokenProperty><tokenStore><tokenList/></tokenStore></jenkins.security.ApiTokenProperty>
    <hudson.security.HudsonPrivateSecurityRealm_-Details>
      <passwordHash>#jbcrypt:$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ0123</passwordHash>
    </hudson.security.HudsonPrivateSecurityRealm_-Details>
  </properties>
</user>
"""

_H_JOB = """<?xml version='1.1' encoding='UTF-8'?>
<flow-definition plugin="workflow-job@1520.v56d65e3b_4566">
  <properties>
    <hudson.model.ParametersDefinitionProperty><parameterDefinitions>
      <hudson.model.ChoiceParameterDefinition><name>ENV</name></hudson.model.ChoiceParameterDefinition>
    </parameterDefinitions></hudson.model.ParametersDefinitionProperty>
  </properties>
  <definition class="org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition" plugin="workflow-cps@4106.v7a_8a_8176d450">
    <script>pipeline {
  agent { label 'linux' }
  parameters { string(name: 'BRANCH', defaultValue: 'main') }
  stages { stage('b') { steps {
    withCredentials([string(credentialsId: 'slack-token', variable: 'SLACK')]) {
      sh 'git checkout "$BRANCH" &amp;&amp; make'
    }
  } } }
}</script>
    <sandbox>true</sandbox>
  </definition>
</flow-definition>
"""

_H_SCRIPT_APPROVAL = """<?xml version='1.1' encoding='UTF-8'?>
<scriptApproval plugin="script-security@1373.vb_b_4a_a_c26fa_00">
  <approvedScriptHashes/>
  <approvedSignatures><string>method java.lang.String trim</string></approvedSignatures>
  <aclApprovedSignatures/>
  <approvedClasspathEntries/>
  <pendingScripts/>
  <pendingSignatures/>
  <pendingClasspathEntries/>
</scriptApproval>
"""

_H_CASC = """jenkins:
  systemMessage: "Managed by JCasC"
  numExecutors: 0
  slaveAgentPort: -1
  markupFormatter: plainText
  securityRealm:
    local:
      allowsSignup: false
      users:
        - id: "alice"
          password: "${ALICE_PASSWORD}"
  authorizationStrategy:
    globalMatrix:
      entries:
        - user:
            name: "alice"
            permissions:
              - "Overall/Administer"
"""

_H_INIT = """import jenkins.model.Jenkins
import java.util.logging.Logger
Logger.getLogger("init").info("controller started: " + Jenkins.get().getVersion())
"""

_DEMO_MATRIX_BAD = """<?xml version='1.1' encoding='UTF-8'?>
<hudson>
  <useSecurity>true</useSecurity>
  <numExecutors>0</numExecutors>
  <authorizationStrategy class="hudson.security.ProjectMatrixAuthorizationStrategy">
    <permission>hudson.model.Hudson.Administer:anonymous</permission>
    <permission>USER:hudson.model.Hudson.Administer:alice</permission>
  </authorizationStrategy>
  <securityRealm class="hudson.security.HudsonPrivateSecurityRealm"><disableSignup>true</disableSignup></securityRealm>
  <disableRememberMe>true</disableRememberMe>
  <crumbIssuer class="hudson.security.csrf.DefaultCrumbIssuer"/>
  <slaveAgentPort>-1</slaveAgentPort>
</hudson>
"""

_DEMO_FULLCONTROL = """<?xml version='1.1' encoding='UTF-8'?>
<hudson>
  <useSecurity>true</useSecurity>
  <numExecutors>0</numExecutors>
  <authorizationStrategy class="hudson.security.FullControlOnceLoggedInAuthorizationStrategy">
    <denyAnonymousReadAccess>false</denyAnonymousReadAccess>
  </authorizationStrategy>
  <securityRealm class="hudson.security.HudsonPrivateSecurityRealm"><disableSignup>false</disableSignup></securityRealm>
  <disableRememberMe>true</disableRememberMe>
  <crumbIssuer class="hudson.security.csrf.DefaultCrumbIssuer"/>
  <slaveAgentPort>-1</slaveAgentPort>
</hudson>
"""

_DEMO_EXPECT_WEAK: List[str] = [
    "JKX-CFG-001", "JKX-CFG-002", "JKX-CFG-003", "JKX-CFG-006", "JKX-CFG-007", "JKX-CFG-008",
    "JKX-CFG-009", "JKX-CFG-010", "JKX-CFG-011", "JKX-CFG-014", "JKX-CFG-015", "JKX-CFG-016",
    "JKX-CFG-017", "JKX-CFG-019", "JKX-CFG-021",
    "JKX-LOC-001", "JKX-LOC-003",
    "JKX-SEC-001", "JKX-SEC-002", "JKX-SEC-003", "JKX-SEC-004", "JKX-SEC-005", "JKX-SEC-006",
    "JKX-SEC-007",
    "JKX-USR-001", "JKX-USR-003", "JKX-USR-004", "JKX-USR-005",
    "JKX-JOB-001", "JKX-JOB-002", "JKX-JOB-003", "JKX-JOB-004", "JKX-JOB-005", "JKX-JOB-006",
    "JKX-JOB-007", "JKX-JOB-008", "JKX-JOB-009", "JKX-JOB-010", "JKX-JOB-011", "JKX-JOB-012",
    "JKX-SCR-001", "JKX-SCR-002", "JKX-SCR-003", "JKX-SCR-004", "JKX-SCR-005",
    "JKX-PLG-001", "JKX-PLG-002", "JKX-PLG-003", "JKX-PLG-005",
    "JKX-WAR-001", "JKX-WAR-002",
    "JKX-CAS-001", "JKX-CAS-002", "JKX-CAS-003", "JKX-CAS-004", "JKX-CAS-005", "JKX-CAS-006",
    "JKX-CAS-007",
    "JKX-INI-001", "JKX-INI-002", "JKX-INI-003", "JKX-INI-004",
    "JKX-FS-001", "JKX-FS-002", "JKX-XML-001",
]

_DEMO_EXPECT_CVES: List[str] = ["CVE-2024-23897", "CVE-2024-43044", "CVE-2019-1003000",
                                "CVE-2019-10392"]

def _w(p: Path, text: str, mode: int = 0o600) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)

def _zip_manifest(p: Path, manifest: Dict[str, str]) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    body = "Manifest-Version: 1.0\r\n" + "".join(f"{k}: {v}\r\n" for k, v in manifest.items())
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("META-INF/MANIFEST.MF", body)
        z.writestr("WEB-INF/README.txt", "OJenkinsX demo archive\n")

def build_weak_home(root: Path) -> None:
    _w(root / "config.xml", _W_CONFIG, 0o666)
    _w(root / "jenkins.model.JenkinsLocationConfiguration.xml", _W_LOCATION, 0o644)
    _w(root / "jenkins.CLI.xml", _W_CLI, 0o644)
    _w(root / "jenkins.security.ApiTokenPropertyConfiguration.xml", _W_APITOKEN, 0o644)
    _w(root / "credentials.xml", _W_CREDS, 0o644)
    sd = root / "secrets"
    _w(sd / "master.key", "0" * 512, 0o644)
    _w(sd / "hudson.util.Secret", "binary-placeholder", 0o644)
    _w(sd / "initialAdminPassword", "a1b2c3d4e5f6deadbeefcafe\n", 0o644)
    _w(sd / "slave-to-master-security-kill-switch", "true\n", 0o644)
    os.chmod(sd, 0o755)
    _w(root / "users" / "admin_8212635791" / "config.xml", _w_user(7), 0o644)
    _w(root / "jobs" / "deploy" / "config.xml", _W_JOB_FREESTYLE, 0o644)
    _w(root / "jobs" / "team" / "config.xml",
       "<?xml version='1.1'?><com.cloudbees.hudson.plugins.folder.Folder/>", 0o644)
    _w(root / "jobs" / "team" / "jobs" / "build-pipe" / "config.xml", _W_JOB_PIPELINE, 0o644)
    _w(root / "jobs" / "org-prs" / "config.xml", _W_JOB_MULTIBRANCH, 0o644)
    _w(root / "jobs" / "xxe" / "config.xml", _W_JOB_XXE, 0o644)
    _w(root / "scriptApproval.xml", _W_SCRIPT_APPROVAL, 0o644)
    pd = root / "plugins"
    _zip_manifest(pd / "script-security.jpi", {"Short-Name": "script-security", "Plugin-Version": "1.49",
                                               "Long-Name": "Script Security Plugin"})
    _zip_manifest(pd / "git-client.hpi", {"Short-Name": "git-client", "Plugin-Version": "2.8.0"})
    _zip_manifest(pd / "scriptler.jpi", {"Short-Name": "scriptler", "Plugin-Version": "3.1"})
    _zip_manifest(pd / "groovy.jpi", {"Short-Name": "groovy", "Plugin-Version": "2.0"})
    _w(pd / "groovy.jpi.disabled", "", 0o644)
    _w(pd / "broken.jpi", "this is not a zip archive", 0o644)
    _zip_manifest(root / "jenkins.war", {"Jenkins-Version": "2.426.1", "Main-Class": "Main"})
    _w(root / "jenkins.yaml", _W_CASC, 0o644)
    _w(root / "init.groovy.d" / "01-admin.groovy", _W_INIT, 0o666)
    _w(root / "userContent" / "index.html", "<script>alert(1)</script>", 0o644)

def build_hardened_home(root: Path) -> None:
    os.chmod(root, 0o750)
    _w(root / "config.xml", _H_CONFIG, 0o640)
    _w(root / "jenkins.model.JenkinsLocationConfiguration.xml", _H_LOCATION, 0o640)
    _w(root / "jenkins.security.ResourceDomainConfiguration.xml", _H_RESOURCE, 0o640)
    _w(root / "jenkins.CLI.xml", "<?xml version='1.1'?><jenkins.CLI><enabled>false</enabled></jenkins.CLI>", 0o640)
    _w(root / "jenkins.security.ApiTokenPropertyConfiguration.xml",
       "<?xml version='1.1'?><jenkins.security.ApiTokenPropertyConfiguration>"
       "<tokenGenerationOnCreationEnabled>false</tokenGenerationOnCreationEnabled>"
       "<creationOfLegacyTokenEnabled>false</creationOfLegacyTokenEnabled>"
       "</jenkins.security.ApiTokenPropertyConfiguration>", 0o640)
    _w(root / "jenkins.install.InstallUtil.lastExecVersion", "2.516.3\n", 0o640)
    _w(root / "credentials.xml", _H_CREDS, 0o600)
    sd = root / "secrets"
    _w(sd / "master.key", "0" * 512, 0o600)
    _w(sd / "hudson.util.Secret", "binary-placeholder", 0o600)
    os.chmod(sd, 0o700)
    _w(root / "users" / "alice_1234567890" / "config.xml", _H_USER, 0o600)
    _w(root / "jobs" / "app" / "config.xml", _H_JOB, 0o640)
    _w(root / "scriptApproval.xml", _H_SCRIPT_APPROVAL, 0o640)
    pd = root / "plugins"
    _zip_manifest(pd / "script-security.jpi", {"Short-Name": "script-security",
                                               "Plugin-Version": "1373.vb_b_4a_a_c26fa_00"})
    _zip_manifest(pd / "git-client.jpi", {"Short-Name": "git-client", "Plugin-Version": "6.1.3"})
    _zip_manifest(pd / "workflow-cps.jpi", {"Short-Name": "workflow-cps",
                                            "Plugin-Version": "4106.v7a_8a_8176d450"})
    _zip_manifest(root / "jenkins.war", {"Jenkins-Version": "2.516.3"})
    _w(root / "jenkins.yaml", _H_CASC, 0o640)
    _w(root / "init.groovy.d" / "00-log.groovy", _H_INIT, 0o640)

def _all_outputs(rep: Dict[str, Any]) -> str:
    buf = io.StringIO()
    old = sys.stdout
    try:
        sys.stdout = buf
        render_report(rep)
    finally:
        sys.stdout = old
    parts = [buf.getvalue()] + [fn(rep) for _ext, fn in EXPORTERS.values()]
    return "\n".join(parts)

def run_demo(verbose: bool = True) -> int:
    """Build weak + hardened homes, audit both, verify detections. 0 ok, 3 missed."""
    saved = dict(CONFIG)
    CONFIG.update({"eol_baseline": _DEFAULT_CONFIG["eol_baseline"],
                   "admin_threshold": 3, "max_jobs": 5000, "max_file_mb": 8})
    tmp = Path(tempfile.mkdtemp(prefix="ojenkinsx-demo-"))
    problems: List[str] = []
    try:
        weak, hard = tmp / "weak", tmp / "hardened"
        weak.mkdir(); hard.mkdir()
        build_weak_home(weak)
        build_hardened_home(hard)
        _w(tmp / "matrix-config.xml", _DEMO_MATRIX_BAD)
        _w(tmp / "fullcontrol-config.xml", _DEMO_FULLCONTROL)

        if verbose:
            print_header("Demo — weak JENKINS_HOME")
        rw = run_audit(weak)
        got = {f["rule"] for f in rw["findings"]}
        missed = [r for r in _DEMO_EXPECT_WEAK if r not in got]
        cves = {f["cve"] for f in rw["findings"]}
        missed += [c for c in _DEMO_EXPECT_CVES if c not in cves]
        rows = [[r, color("✔", C.GREEN) if r in got else color("✘ MISSED", C.RED),
                 RULES[r]["title"][:46]] for r in _DEMO_EXPECT_WEAK]
        if verbose:
            table(["RULE", "STATUS", "TITLE"], rows, max_col=50)
            info(f"weak: {len(rw['findings'])} findings, score {rw['score']}, grade {rw['grade']}")
        if missed:
            problems.append("weak tree missed: " + ", ".join(missed))
        if rw["grade"] not in ("E", "F"):
            problems.append(f"weak tree graded {rw['grade']} (expected E/F)")

        rm = audit_file(tmp / "matrix-config.xml")
        rf = audit_file(tmp / "fullcontrol-config.xml")
        for rep_, need in ((rm, ["JKX-CFG-013"]), (rf, ["JKX-CFG-004", "JKX-CFG-005", "JKX-CFG-012"])):
            have = {f["rule"] for f in rep_["findings"]}
            for r in need:
                if r not in have:
                    problems.append(f"single-file {Path(rep_['target']).name} missed {r}")
        if verbose:
            ok(f"single-file mode: matrix → {sorted({f['rule'] for f in rm['findings']})}")
            ok(f"single-file mode: full-control → {sorted({f['rule'] for f in rf['findings']})}")

        if verbose:
            print_header("Demo — hardened JENKINS_HOME")
        rh = run_audit(hard)
        bad = [f for f in rh["findings"] if f["severity"] not in ("info", "pass")]
        if verbose:
            info(f"hardened: {len(rh['findings'])} findings "
                 f"({len(bad)} non-info), score {rh['score']}, grade {rh['grade']}")
            for f in bad:
                warn(f"{f['rule']} {f['title']} @ {f['location']} :: {f['evidence']}")
        if any(f["severity"] in ("critical", "high", "medium") for f in bad) or len(bad) > 1:
            problems.append(f"hardened tree not near-zero: {[f['rule'] for f in bad]}")
        if rh["score"] < 97:
            problems.append(f"hardened score {rh['score']} < 97")

        blob = "\n".join(_all_outputs(r) for r in (rw, rh, rm, rf))
        leaked = [s for s in _DEMO_SECRETS if s in blob]
        if leaked:
            problems.append(f"{len(leaked)} planted secret(s) leaked into output")
        elif verbose:
            ok(f"No planted secrets leaked across TXT/MD/JSON/CSV/SARIF/terminal "
               f"({len(_DEMO_SECRETS)} checked)")
        try:
            json.loads(report_to_sarif(rw))
            json.loads(report_to_json(rw))
        except ValueError as e:
            problems.append(f"export not valid JSON: {e}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        CONFIG.clear(); CONFIG.update(saved)
    if verbose:
        section("Demo verdict")
        if tmp.exists():
            warn(f"temp dir still present: {tmp}")
        else:
            ok("Temporary trees removed.")
    if problems:
        for p in problems:
            err(p)
        return 3
    ok(f"All {len(_DEMO_EXPECT_WEAK)} expected rules + {len(_DEMO_EXPECT_CVES)} CVEs detected; "
       "hardened tree clean.")
    return 0

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_export(reports: List[Dict[str, Any]], label: str = "") -> None:
    """Format picker → save chooser."""
    if not reports:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    print(f"  {color('[1]', C.GREEN)}  TXT")
    print(f"  {color('[2]', C.GREEN)}  CSV")
    print(f"  {color('[3]', C.GREEN)}  JSON")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"oheaders-{label or _safe_name(reports[0].get('final_url') or reports[0]['url'])}-{ts}"
    if fmt == "2":
        data, ext = report_to_csv(reports), ".csv"
    elif fmt == "3":
        data, ext = report_to_json(reports), ".json"
    else:
        data, ext = report_to_txt(reports), ".txt"
    offer_save(data, base + ext, ask_first=False)

def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")


def offer_export(rep: Dict[str, Any]) -> None:
    """Format picker → save chooser."""
    if not rep:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    keys = list(EXPORTERS)
    for i, k in enumerate(keys, 1):
        print(f"  {color(f'[{i}]', C.GREEN)}  {k.upper()}")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    try:
        key = keys[int(fmt) - 1]
    except (ValueError, IndexError):
        key = "txt"
    ext, fn = EXPORTERS[key]
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    data = fn(rep, str(CONFIG.get("min_severity", "info")))
    offer_save(data, f"ojenkinsx-{_safe_name(rep['target'])}-{ts}{ext}", ask_first=False)
    if key in ("txt", "md"):
        offer_clipboard(data)
