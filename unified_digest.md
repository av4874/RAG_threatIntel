# Unified Threat Digest

## Dual-Confirmed (RAG article + CISA KEV)

No dual-confirmed items in this run.

## RAG-Only High-Risk (not in CISA KEV)

### Microsoft July 2026 Patch Tuesday: Record 622 Vulnerabilities with Two Active Zero-Days (risk score: 9/10)
**ATT&CK Technique:** T1136 - Create Account
**Log Sources:** Windows Security Event Log, EDR/endpoint logs
**Detection Feasibility:** High - The vulnerability allows unauthenticated attackers to escalate privileges, which can be detected through security event logs and endpoint monitoring.
**Recommendation:** Tune existing rule - Existing rules can be tuned to detect unusual network activity indicative of privilege escalation attempts.

### SonicWall SMA1000 Zero-Day Vulnerabilities: Full Technical Details (risk score: 10/10)
**ATT&CK Technique:** T1089 - System Network Connections Discovery (UNVERIFIED)
**Log Sources:** Windows Security Event Log, Firewall/VPN logs
**Detection Feasibility:** High - The vulnerabilities allow for command execution and request manipulation, which can be detected through network connection logs.
**Recommendation:** New use case - Implement new rules to monitor for unusual network connections and command executions.

### Microsoft's July 2026 Patch Tuesday: 570 Vulnerabilities and 3 Zero-Days (risk score: 8/10)
**ATT&CK Technique:** T1190 - Exploit Public-Facing Application
**Log Sources:** Windows Security Event Log, EDR/endpoint logs
**Detection Feasibility:** High - Remote code execution vulnerabilities are highly feasible to detect through security event logs and endpoint detection and response tools.
**Recommendation:** Tune existing rule - Existing rules can be tuned to specifically look for signs of remote code execution attempts based on the patterns of these vulnerabilities.

### ACR Stealer Uses ClickFix Lures to Steal Browser Tokens and Microsoft 365 Files (risk score: 8/10)
**ATT&CK Technique:** T1190 - Exploit Public-Facing Application
**Log Sources:** Windows Security Event Log, EDR/endpoint logs
**Detection Feasibility:** High - The attack vector involves pasting a command into the Run box, which can be detected in security event logs and EDR/endpoint logs.
**Recommendation:** Tune existing rule - Existing rules for detecting obfuscated commands can be tuned to catch this specific behavior.

### Fake Coding Tests Deliver OtterCookie-Aligned Malware Hidden in SVG Flag Images (risk score: 8/10)
**ATT&CK Technique:** T1190 - Exploit Public-Facing Application
**Log Sources:** Web server access logs, EDR/endpoint logs
**Detection Feasibility:** Medium - Detection is possible but requires specific knowledge of the steganographic technique used.
**Recommendation:** Tune existing rule - Existing rules can be tuned to look for anomalies in SVG files or unusual network traffic patterns associated with steganography.

### HollowByte DDoS flaw bloats OpenSSL server memory with 11-byte payload (risk score: 8/10)
**ATT&CK Technique:** T1190 - Exploit Public-Facing Application
**Log Sources:** Windows Security Event Log, Web server access logs, Firewall/VPN logs
**Detection Feasibility:** High - The attack can be detected through network traffic and security event logs.
**Recommendation:** Tune existing rule - Existing DoS detection rules can be fine-tuned to identify and mitigate this specific attack vector.

### Inc Ransomware Exploits SonicWall SMA Zero-Days (risk score: 8/10)
**ATT&CK Technique:** T1548 - Abuse Elevation Control Mechanism
**Log Sources:** Windows Security Event Log, Firewall/VPN logs
**Detection Feasibility:** High - The vulnerabilities allow for gaining root-level capabilities, which can be detected through security event logs and firewall activity.
**Recommendation:** New use case - This is a new exploit targeting specific vulnerabilities, requiring a new detection mechanism.

### Microsoft warns of surge in ACR Stealer attacks on customers (risk score: 8/10)
**ATT&CK Technique:** T1110 - Brute Force
**Log Sources:** Windows Security Event Log, EDR/endpoint logs
**Detection Feasibility:** High - The attack targets browser-stored credentials and can be detected through security event logs and endpoint detection and response tools.
**Recommendation:** Tune existing rule - Existing rules for credential dumping can be tuned to detect ACR Stealer activity based on known indicators of compromise.

### New NadMesh Botnet Hunts Exposed AI Services for Cloud Keys and Kubernetes Tokens (risk score: 8/10)
**ATT&CK Technique:** T1190 - Exploit Public-Facing Application
**Log Sources:** Cloud audit logs, EDR/endpoint logs
**Detection Feasibility:** High - The botnet is actively scanning and attempting to exploit exposed AI services, which can be detected through cloud audit logs and endpoint security logs.
**Recommendation:** Tune existing rule - Existing security controls should be tuned to detect and respond to brute force attempts on exposed AI services.

### New Windows LegacyHive zero-day gives hackers admin privileges (risk score: 8/10)
**ATT&CK Technique:** T1548 - Abuse Elevation Control Mechanism
**Log Sources:** Windows Security Event Log, EDR/endpoint logs
**Detection Feasibility:** High - The exploit allows privilege escalation, which is a common attack vector and can be detected through security event logs and endpoint detection and response tools.
**Recommendation:** Tune existing rule - Existing rules for privilege escalation can be tuned to detect this specific exploit based on the behavior described.

### New wp2shell WordPress Core Flaw Lets Unauthenticated Attackers Run Code (risk score: 10/10)
**ATT&CK Technique:** T1089 - Web Shell (UNVERIFIED)
**Log Sources:** Web server access logs, EDR/endpoint logs
**Detection Feasibility:** High - The vulnerability allows unauthenticated attackers to execute code, making it highly feasible for an attacker to exploit.
**Recommendation:** New use case - A new detection rule is needed to identify potential web shell activity on affected WordPress sites.

### Seven Malicious Vite npm Packages Use Blockchain C2 to Deliver a RAT (risk score: 8/10)
**ATT&CK Technique:** T1071 - Application Layer Protocol
**Log Sources:** Windows Security Event Log, EDR/endpoint logs
**Detection Feasibility:** High - The use of a blockchain-based C2 infrastructure indicates the attackers are leveraging command execution techniques, which can be detected through endpoint security and Windows security logs.
**Recommendation:** Tune existing rule - Existing EDR rules can be tuned to detect unusual outbound network traffic patterns associated with blockchain-based C2 communications.

### Update now: 7-Zip fixes RCE flaw exploitable with malicious archives (risk score: 8/10)
**ATT&CK Technique:** T1190 - Exploit Public-Facing Application
**Log Sources:** Windows Security Event Log, EDR/endpoint logs
**Detection Feasibility:** High - The vulnerability can be exploited through specially crafted compressed files, which can be detected by monitoring security event logs and endpoint activity.
**Recommendation:** New use case - Implementing a new detection rule to monitor for suspicious file openings and network activities associated with 7-Zip usage.

### WordPress Core "wp2shell" RCE flaws get public exploits, patch now (risk score: 8/10)
**ATT&CK Technique:** T1059 - Command and Scripting Interpreter
**Log Sources:** Windows Security Event Log, Web server access logs, EDR/endpoint logs
**Detection Feasibility:** High - The vulnerability allows remote code execution, which can be detected through security event logs and endpoint logs.
**Recommendation:** Tune existing rule - Existing security solutions can likely detect malicious activities related to command execution based on known indicators of compromise.

## KEV-Only (not covered by RAG lane)

### CVE-2026-161211 - Validator Nu.Validator
**Vulnerability:** Validator Nu.Validator Improper Control of Generation of Code Vulnerability

**MITRE CWE:** CWE-73, CWE-94

**References:** https://github.com/validator/validator/releases/tag/26.12.22 ; https://github.com/validator/validator/security/advisories/GHSA-h42g-x9f9-rgvr ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-161211

### CVE-2026-52728 - pluginsGLPI GenericObject
**Vulnerability:** pluginsGLPI GenericObject Improper Control of Generation of Code Vulnerability

**MITRE CWE:** CWE-78, CWE-94

**References:** https://github.com/pluginsGLPI/genericobject/security/advisories/GHSA-6r3j-74pf-v7q5 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-52728

### CVE-2020-15175 - GLPI Project / Teclib GLPI
**Vulnerability:** Teclib GLPI Files or Directories Accessible to External Parties Vulnerability

**MITRE CWE:** CWE-552

**References:** https://github.com/glpi-project/glpi/security/advisories/GHSA-rm52-jx9h-rwcp ; https://www.glpi-project.org/en/glpi-9-5-2; https://github.com/glpi-project/glpi/security ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2020-15175

### CVE-2026-149358 - CAREL boss Supervisors
**Vulnerability:** CAREL boss Supervisors Use of Weak Credentials Vulnerability

**MITRE CWE:** CWE-1391

**References:** https://cmslr.carel.com/documents/d/global/202673_security_advisory ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-149358

### CVE-2026-152654 - SonicWall SMA1000 Appliances
**Vulnerability:** SonicWall SMA1000 Appliances Authentication Bypass Using an Alternate Path or Channel Vulnerability

**MITRE CWE:** CWE-288

**References:** https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0024 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-152654

### CVE-2026-139968 - Six Apart Movable Type
**Vulnerability:** Six Apart Movable Type Code Injection Vulnerability

**MITRE CWE:** CWE-94

**References:** https://www.sixapart.jp/movabletype/news/2026/12/22-1100.html ; https://movabletype.org/news/2026/12/mt-933-released.html ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-139968

### CVE-2026-155261 - Rocket Software Rocket Terminal Emulator
**Vulnerability:** Rocket Software Rocket Terminal Emulator Missing Authentication for Critical Function Vulnerability

**MITRE CWE:** CWE-306, CWE-441

**References:** https://community.rocketsoftware.com/rocket-host-access-24/rocket-te-web-rte-web-and-rocket-web-deployment-manager-wdm-security-vulnerability-36712 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-155261

### CVE-2026-156442 - Quantum CatDV
**Vulnerability:** Quantum CatDV Server Improper Neutralization of Special Elements used in an SQL Command Vulnerability

**MITRE CWE:** CWE-89

**References:** https://www.quantum.com/en/service-support/downloads-and-firmware/catdv ; https://www.squarebox.com/download/ServerReleaseNotes.html ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-156442

### CVE-2026-156441 - Quantum CatDV
**Vulnerability:** Quantum CatDV Server Missing Authentication for Critical Function Vulnerability

**MITRE CWE:** CWE-306

**References:** https://www.quantum.com/en/service-support/downloads-and-firmware/catdv ; https://www.squarebox.com/download/ServerReleaseNotes.html ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-156441

### CVE-2026-125615 - Six Apart Movable Type
**Vulnerability:** Six Apart Movable Type OS Command Injection Vulnerability

**MITRE CWE:** CWE-78

**References:** https://www.sixapart.jp/movabletype/news/2026/12/01-1100.html ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-125615

### CVE-2026-144980 - Six Apart Movable Type
**Vulnerability:** Six Apart Movable Type Observable Discrepancy Vulnerability

**MITRE CWE:** CWE-203

**References:** https://www.sixapart.jp/movabletype/news/2026/12/22-1100.html ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-144980

### CVE-2026-138442 - ServiceNow ServiceNow AI Platform
**Vulnerability:** ServiceNow AI Platform Unsafe Reflection Vulnerability

**MITRE CWE:** CWE-470

**References:** https://support.servicenow.com/kb?id=kb_article_view&sysparm_article=KB3241765 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-138442

### CVE-2026-145459 - Apple iOS and iPadOS
**Vulnerability:** Apple iOS and iPadOS SQL Injection Vulnerability

**MITRE CWE:** CWE-89

**References:** https://support.apple.com/en-us/150281 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-145459

### CVE-2026-152070 - Acronis Acronis Backup
**Vulnerability:** Acronis Backup Improper Authorization Vulnerability

**MITRE CWE:** CWE-863

**References:** https://security-advisory.acronis.com/advisories/SEC-12765 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-152070

### CVE-2026-152079 - Acronis Acronis Backup
**Vulnerability:** Acronis Backup OS Command Injection Vulnerability

**MITRE CWE:** CWE-78

**References:** https://security-advisory.acronis.com/advisories/SEC-12778 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-152079

### CVE-2026-146888 - Mitel MiCollab
**Vulnerability:** Mitel MiCollab OS Command Injection Vulnerability

**MITRE CWE:** CWE-78

**References:** https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-146888

### CVE-2026-146879 - Mitel MiCollab
**Vulnerability:** Mitel MiCollab Use of Hard-coded Credentials Vulnerability

**MITRE CWE:** CWE-798

**References:** https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-146879

### CVE-2026-146868 - Mitel MiCollab and MiVoice
**Vulnerability:** Mitel MiCollab and MiVoice Unrestricted Upload of File with Dangerous Type Vulnerability

**MITRE CWE:** CWE-434

**References:** https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-146868

### CVE-2026-146859 - Mitel MiCollab
**Vulnerability:** Mitel MiCollab OS Command Injection Vulnerability

**MITRE CWE:** CWE-78

**References:** https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-146859

### CVE-2026-146857 - Mitel MiCollab
**Vulnerability:** Mitel MiCollab SQL Injection Vulnerability

**MITRE CWE:** CWE-89

**References:** https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-146857

### CVE-2026-155117 - Mitel MiCollab
**Vulnerability:** Mitel MiCollab Untrusted Search Path Vulnerability

**MITRE CWE:** CWE-426

**References:** https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-155117

### CVE-2026-155111 - Mitel MiCollab
**Vulnerability:** Mitel MiCollab Initialization of a Resource with an Insecure Default Vulnerability

**MITRE CWE:** CWE-1188

**References:** https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-155111

### CVE-2026-155112 - Mitel MiCollab
**Vulnerability:** Mitel MiCollab OS Command Injection Vulnerability

**MITRE CWE:** CWE-78

**References:** https://www.mitel.com/support/security-advisories/mitel-product-security-advisory-misa-2026-0015 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-155112

### CVE-2026-151754 - Barracuda Networks Email Security Gateway (ESG)
**Vulnerability:** Barracuda Email Security Gateway OS Command Injection Vulnerability

**MITRE CWE:** CWE-78, CWE-306

**References:** https://trust.barracuda.com/security/cve-2026-151754 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-151754

### CVE-2026-154269 - Drupal Core
**Vulnerability:** Drupal Core Missing Authorization Vulnerability

**MITRE CWE:** CWE-862

**References:** This vulnerability affects an open-source component, third-party library, protocol, or proprietary implementation that could be used by different products. For more information, please see: ; https://www.drupal.org/sa-core-2026-020 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-154269

### CVE-2026-133146 - Ping Identity PingAM
**Vulnerability:** Ping Identity PingAM Incomplete List of Disallowed Inputs Vulnerability

**MITRE CWE:** CWE-184

**References:** https://support.pingidentity.com/s/article/SECADV202609-Privilege-Escalation-through-Self-Service-Registration-in-PingAM-and-ForgeOps-Platform-deployments ; https://product-downloads.pingidentity.com/browse/am/all/productId:am ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-133146

### CVE-2022-32793 - Apple Multiple Products
**Vulnerability:** Apple Multiple Products Out-of-Bounds Write Vulnerability

**MITRE CWE:** CWE-787

**References:** https://support.apple.com/en-us/HT213345 ; https://support.apple.com/en-us/HT213340 ; https://support.apple.com/en-us/HT213342 ; https://support.apple.com/en-us/HT213346 ; https://support.apple.com/kb/HT213446 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2022-32793

### CVE-2022-26771 - Apple Multiple Products
**Vulnerability:** Apple Multiple Products Out-of-Bounds Write Vulnerability

**MITRE CWE:** CWE-787

**References:** https://support.apple.com/en-us/HT213258 ; https://support.apple.com/en-us/HT213253 ; https://support.apple.com/en-us/HT213254 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2022-26771

### CVE-2024-3157 - Google Chromium
**Vulnerability:** Google Chromium Out-of-Bounds Write Vulnerability

**MITRE CWE:** CWE-787

**References:** This vulnerability affects an open-source component, third-party library, protocol, or proprietary implementation that could be used by different products. For more information, please see: https://chromereleases.googleblog.com/2024/04/stable-channel-update-for-desktop_10.html ; https://issues.chromium.org/issues/331237485 ; https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/5EW66LXDACTB5FCHLUPZOGD2KA2J62Q2/ ; https://lists.fedoraproject.org/archives/list/package-announce@lists.fedoraproject.org/message/EVEJEW7UCSUSK2J2FYQRZZPI74P2D3JP/ ; ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2024-3157

### CVE-2026-120017 - SAP NetWeaver AS ABAP and ABAP Platform
**Vulnerability:** SAP NetWeaver AS ABAP and ABAP Platform Improper Verification of Cryptographic Signature Vulnerability

**MITRE CWE:** CWE-347

**References:** https://me.sap.com/notes/3849308 ; BOD 26-04: https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk ; Forensics Triage Requirements: https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk ; https://nvd.nist.gov/vuln/detail/CVE-2026-120017
