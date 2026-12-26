# Incident Report: NHS "Medicare Kit" Credential Harvesting

<p align="left">
  <img src="https://img.shields.io/badge/Status-Investigated-00AEEF?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Severity-Medium-FF8C00?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Vector-Email-9b59ff?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-T1566.002_(Spearphishing_Link)-4B0082?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Platform-Google_Cloud_Storage-F3E8FF?style=flat-square&labelColor=black">
</p>

## 🔺 Executive Summary
This case involves a mass-phishing campaign impersonating the UK National Health Service (NHS), attempting to lure victims with a fabricated "Free Medicare Kit". The threat actor exhibits poor cultural localization (mixing UK NHS branding with US Medicare terminology) but employs advanced evasion techniques. The campaign abuses legitimate Google Cloud Storage infrastructure to host the malicious payload and utilizes compromised third-party domains to route bounce messages, effectively bypassing standard email gateway filters.

## 🔺 Email & Header Triage
-   **Subject:** `[REDACTED_USER]`, Claim Your Free Medicare Kit
-   **From:** 'NHS App-Rewards' `<MptNSXgN@pOhaKxwEv.fr>`
-   **To:** Victim Address (Redacted)
-   **Return-Path:** `<return26312@8qa3zei20lh9mtp26312...dentdevils-eastsussex.com>`

- **Spoofing & Evasion Indicators:**
  *   **Brand Mismatch:** The sender claims to be the NHS but uses a randomized French domain (`.fr`).
  *   **Infrastructure Hijacking:** The `Return-Path` points to a compromised legitimate UK business domain (`dentdevils-eastsussex.com`), heavily obfuscated with a Domain Generation Algorithm (DGA) pattern to handle bounce tracking without triggering spam blocks.

## 🔺 MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
| :--- | :--- | :--- | :--- |
| Initial Access | Phishing: Spearphishing Link | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Embedded HTML links leading to an external credential harvesting page |
| Resource Development | Compromise Infrastructure | [T1584](https://attack.mitre.org/techniques/T1584/) | Legitimate UK business domain (`dentdevils-eastsussex[.]com`) abused in `Return-Path` |
| Resource Development | Stage Capabilities: Upload Malware / Payload | [T1608](https://attack.mitre.org/techniques/T1608/) | HTML lure hosted inside a public Google Cloud Storage bucket (`usbeach26`) |
| Credential Access | Input Capture: Web Portal Capture | [T1056.003](https://attack.mitre.org/techniques/T1056/003/) | Targeted harvesting of user PII/credentials via fake reward portal |

## 🔺 Indicators of Compromise (IOCs)
Extracted artefacts identified during triage (defanged for safe handling):

| IOC Type | IOC Value | Source | Description | Risk Level |
| :--- | :--- | :--- | :--- | :--- |
| **Sender Email** | `MptNSXgN@pOhaKxwEv[.]fr` | Email Header | Randomised sender address impersonating NHS App-Rewards | High |
| **Return-Path Domain** | `*.dentdevils-eastsussex[.]com` | Email Header | Compromised UK domain with DGA-style subdomain routing bounces | High |
| **Payload URL** | `hxxps://storage[.]googleapis[.]com/usbeach26/USbeach26sales[.]html` | Email Body (HTML) | Phishing HTML payload hosted on Google Cloud Storage | High |
| **Cloud Bucket** | `storage[.]googleapis[.]com/usbeach26/` | URL Path | Specific attacker-controlled GCS bucket path | High |
| **Tracking Fragment** | `#?Z289MSZzMT0...` | URL Fragment | Base64-encoded string used to track individual victim clicks | Medium |

## 🔺 URL & Infrastructure Analysis
The email body contains no malicious attachments, relying entirely on embedded HTML links to drive traffic to a credential harvesting portal. 


-   **Defanged (CyberChef):** `hxxps://storage[.]googleapis[.]com/usbeach26/USbeach26sales[.]html`

* **📸 HTML Source Analysis:**
![Malicious URL in source code](./images/html-source.png)

> **Analytical Note (Trusted Cloud HTTPS):** Hosting payloads on `storage[.]googleapis[.]com` allows attackers to inherit Google's valid TLS certificate (HTTPS padlock) and high domain reputation. Because HTTPS only encrypts traffic in transit and does not validate the intent of user-uploaded cloud content, basic browser warnings and root-domain blocklists are bypassed.

* **Tactical Observations:**
  *   **Legitimate Cloud Abuse:** The payload is hosted on `storage.googleapis.com`. Threat actors abuse Google Cloud to inherit its positive domain reputation, rendering root-domain blocking impossible for defenders.
  *   **Base64 Victim Tracking:** The URL fragment following `#?` contains a Base64-encoded string. This is a tracking mechanism used to identify which specific victim clicked the link, allowing the attacker to validate active email addresses.
  *   **The "Unsubscribe" Trap:** Both the primary "CLAIM YOUR REWARD" button and the "unsubscribe here" footer link point to the exact same malicious payload. This double-trap exploits both user greed and user frustration.

## 🔺 Defensive Recommendations
1.  **Granular Web Blocking:** Do not block `googleapis.com`. Instead, block the specific URI path `storage.googleapis.com/usbeach26/` at the web proxy or firewall level.
2.  **Email Gateway Rules:** Implement pattern matching rules to quarantine inbound emails containing the DGA pattern `*.dentdevils-eastsussex.com` in the Return-Path.
3.  **Threat Hunting:** Query proxy and DNS logs for any internal traffic requesting the `usbeach26` Google Cloud storage bucket to identify users who may have clicked the link.
4. **Enforce Phishing-Resistant MFA:** Migrate users away from SMS OTP and basic push notifications (susceptible to interception and MFA fatigue) toward **FIDO2 / WebAuthn / Passkeys**, which cryptographically bind authentication to the genuine origin domain.
5. **Cloud Abuse Takedown:** Report the malicious bucket URL (`usbeach26`) to Google Cloud Trust & Safety to disrupt the hosting infrastructure for other targets.

---
🔺Let's connect

[![Magda Dominguez LinkedIn](https://img.shields.io/badge/Magda_Dominguez-Connect_on_LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white&labelColor=000000)](https://www.linkedin.com/in/magda-d-infosec)