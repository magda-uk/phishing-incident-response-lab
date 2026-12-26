# Incident Report: M365 Business Email Compromise (BEC) & Malicious Forwarding Rule

<p align="left">
  <img src="https://img.shields.io/badge/Status-Contained-success?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Severity-Critical-8B0000?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Type-Simulated_UAL_Lab-4B0082?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Vector-Compromised_Credential-blue?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-T1114.003_(Email_Forwarding_Rule)-4B0082?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Artefact-UAL_Audit_Logs-orange?style=flat-square&labelColor=black">
</p>

## ▫️ Executive Summary
This simulated post-compromise investigation models a **Business Email Compromise (BEC)** within a Microsoft 365 environment. Following a successful credential compromise, the threat actor accessed the victim's mailbox and established persistence by creating a malicious inbox rule. The rule was designed to automatically forward financial communications to an external ProtonMail address while hiding the intercepted emails in an unused folder ("RSS Feeds") to evade user detection.

## ▫️ Incident Timeline
Analysis of the Microsoft 365 Unified Audit Log (UAL) revealed the following sequence of events:

| Time (UTC) | Event Operation | Workload | Details |
| :--- | :--- | :--- | :--- |
| **2026-10-09 01:14:22** | `UserLoggedIn` | `AzureActiveDirectory` | Successful sign-in to Microsoft Entra ID from an anomalous IP address (`185[.]150[.]12[.]3`). |
| **2026-10-09 01:22:10** | `New-InboxRule` | `Exchange` | Threat actor accessed Exchange Online and created a hidden inbox rule named `...` to intercept financial emails. |

**📸 Evidence: UAL JSON Export**

![M365 Audit Log Evidence](./images/ual-log-evidence.png)

> *Raw JSON extract from the Unified Audit Log confirming the anomalous login and the creation of the hidden forwarding rule.*

- **📄 Raw Artefact:** [View M365 Audit Logs (JSON)](./artifacts/m365-audit-log.json)

## ▫️ MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
| :--- | :--- | :--- | :--- |
| Initial Access / Persistence | Valid Accounts: Cloud Accounts | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) | Successful Entra ID login (`UserLoggedIn`) from an anomalous external IP |
| Collection | Email Collection: Email Forwarding Rule | [T1114.003](https://attack.mitre.org/techniques/T1114/003/) | `New-InboxRule` configured with `ForwardTo` pointing to an external ProtonMail account |
| Defense Evasion | Hide Artifacts: Email Hiding Rules | [T1564.008](https://attack.mitre.org/techniques/T1564/008/) | Rule disguised as `...`, setting `MarkAsRead: True` and `MoveToFolder: RSS Feeds` |

## ▫️ Indicators of Compromise (IOCs)
Extracted artefacts from the UAL export (defanged for safe handling):

| Type | Indicator | Details | Risk |
| :--- | :--- | :--- | :--- |
| **IP Address** | `185[.]150[.]12[.]3` | Unauthorised source IP used for initial access and mailbox manipulation. | **High** |
| **Email Address** | `pagos-proveedores@protonmail[.]com` | External address configured as the data exfiltration destination (`ForwardTo`). | **High** |
| **Rule Name** | `...` | Malicious rule name designed to blend in and remain unnoticed by the user. | **Medium** |
| **Keywords** | `factura`, `invoice`, `pago`, `urgente`, `swift`, `iban`, `transfer` | Triggers used in the `SubjectContainsWords` parameter to target financial data. | **Medium** |

## ▫️ Rule Behaviour Analysis
The threat actor implemented a classic **Man-in-the-Mailbox** evasion technique. According to the extracted JSON parameters:
1. **Targeting:** Scans incoming emails for high-value financial keywords in both Spanish and English.
2. **Exfiltration:** Automatically forwards matching messages to the attacker's external ProtonMail account.
3. **Evasion:** Immediately marks matched emails as read (`MarkAsRead: True`) and moves them out of the inbox (`MoveToFolder: RSS Feeds`), ensuring the legitimate user never sees vendor invoices or fraudulent replies.

## ▫️ Containment & Response Actions

- [x] **Revoke Active Sessions:** Forced sign-out across all devices via Microsoft Entra ID to sever the attacker's active refresh tokens and sessions.
- [x] **Reset Credentials & Upgrade MFA:** Enforced an immediate password reset for the compromised account (`mdxxx@empresa-victima.com`), revoked legacy MFA methods, and enforced re-registration using **Phishing-Resistant MFA (FIDO2 / WebAuthn / Passkeys)** to mitigate credential replay and MFA fatigue attacks.
- [x] **Rule Remediation:** Manually deleted the malicious inbox rule (`...`) via Exchange Admin Center and audited for any other suspicious transport rules or OAuth app consents.
- [x] **IP Blocking:** Added the malicious IP (`185[.]150[.]12[.]3`) to corporate firewall and Entra ID Conditional Access named location blocklists.
- [x] **Impact Assessment:** Initiated an eDiscovery / Content Search in Microsoft Purview to determine exactly which emails were forwarded to the external ProtonMail address between `01:22:10Z` and containment.

## ▫️ Long-Term Preventive Hardening
- **Restrict Automatic External Forwarding:** Configure the Exchange Online Outbound Spam Filter Policy to block automatic external email forwarding tenant-wide (allowing exceptions only via documented change control).
- **SIEM / Defender Alerting:** Create high-priority detection rules in Microsoft Sentinel / Defender for Office 365 triggering on `New-InboxRule` or `Set-InboxRule` operations containing `ForwardTo`, `RedirectTo`, or `MoveToFolder` parameters targeting low-visibility folders (`RSS Feeds`, `Deleted Items`, `Conversation History`).

---

### 📝 Report Metadata
`> analyst: Magdalena Dominguez (CISMP | SC-900)`  
`> status: case closed - contained & remediated`  
`> repository: phishing-incident-response-lab`  

[![Magda Dominguez LinkedIn](https://img.shields.io/badge/Magda_Dominguez-Connect_on_LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white&labelColor=000000)](https://www.linkedin.com/in/magda-d-infosec)