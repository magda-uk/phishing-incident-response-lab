# Incident Report: TV Licensing Phishing via Compromised EDU & Amazon SES
<p align="left">
  <img src="https://img.shields.io/badge/Status-Investigated-00AEEF?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Severity-Medium-FF8C00?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Vector-Email-9b59ff?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-T1566.002_(Spearphishing_Link)-4B0082?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Platform-Amazon_SES-FF9900?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Evasion-Google_Share_Redirect-1a0066?style=flat-square&labelColor=black">
</p>

## ▫️ Executive Summary
This incident involves a multi-wave credential harvesting and payment fraud campaign targeting UK residents by impersonating "TV Licensing". While an initial wave relied on a disposable `.shop` domain, the attacker escalated their delivery infrastructure 24 hours later by abusing a compromised high-reputation educational account (`unal[.]edu[.]co`) relayed through legitimate **Amazon Simple Email Service (SES)** infrastructure. Both waves converge on the same evasion mechanism: wrapping the final phishing destination behind a trusted Google redirector (`google[.]com/share.google`) to bypass Secure Email Gateway (SEG) URL reputation filters.

## ▫️ Email & Header Triage (Wave 2  Primary Sample)
- **Subject:** `We're unable to verify your payment method #RX93Q9`
- **From:** `"TVLicensing.co.uk [2847217]" <Info_sikie@unal[.]edu[.]co>`
- **To:** `[REDACTED_EMAIL]`
- **Date:** `Fri, 02 Oct 2026 19:24:49 +0000`
- **Return-Path:** `<010001a0fe138d40-dffcd81d-83a3-4474-a799-d72e345b087e-000000@amazonses[.]com>`
- **Message-ID:** `<010001a0fe138d40-dffcd81d-83a3-4474-a799-d72e345b087e-000000@email.amazonses.com>`
- **Originating IP:** `54[.]240[.]48[.]25` (Amazon SES relay)

- **📸 Sender Discrepancy & Cloud Abuse:**

  ![Header mismatch showing EDU domain](./images/tv-license.png)

- **Spoofing & Evasion Indicators:**
  - **Educational Domain Hijacking:** The sender address belongs to the National University of Colombia (`unal[.]edu[.]co`). Threat actors actively target `.edu` accounts because email gateways assign them elevated baseline trust scores.
  - **Brand & Geographic Mismatch:** The Display Name (`TVLicensing.co.uk`) directly contradicts both the Colombian academic domain and the UK-specific billing lure.
  - **Cloud Infrastructure Abuse:** The `Return-Path`, `Message-ID`, and originating IP (`54[.]240[.]48[.]25`) confirm authenticated relay through **Amazon SES**, ensuring SPF/DKIM pass rates and maximising inbox deliverability without warming up attacker-owned SMTP servers.

## ▫️ Multi-Wave Infrastructure Comparison (24-Hour Escalation)

Bulk triage via `automation/triage.py` correlated a second TV Licensing sample received ~24 hours earlier. Despite switching sender infrastructure completely, both emails share the same `google[.]com/share.google` redirector TTP:

| Attribute | Wave 1 (Disposable Infrastructure) | Wave 2 (Reputation-Hijacked Infrastructure) |
| :--- | :--- | :--- |
| **Timestamp** | `01 Oct 2026 18:38:10 +0900` | `02 Oct 2026 19:24:49 +0000` |
| **Subject** | `Your TV Licence renewal is overdue-OHFHGSJB` | `We're unable to verify your payment method #RX93Q9` |
| **From** | `TV Licensing48567961 <TVLICENSING5157516@qvlcmjyq[.]ozbt[.]shop>` | `"TVLicensing.co.uk [2847217]" <Info_sikie@unal[.]edu[.]co>` |
| **Return-Path** | `TVLICENSING5157516@qvlcmjyq[.]ozbt[.]shop` | `010001a0fe138d40-...@amazonses[.]com` |
| **Originating IP** | `193[.]123[.]70[.]31` | `54[.]240[.]48[.]25` (Amazon SES) |
| **Payload Redirector** | `hxxps://www[.]google[.]com/share.google?q=LCj5MONnPsmH4ubaq` | `hxxps://google[.]com/share.google?q=cO0RuwC4PCFWTWCgU?email=[REDACTED_EMAIL]&case=715532` |

**📸 Wave 1 Automated Triage Output (`.shop` + Google Share):**

  ![Wave 1 automated JSON triage output](./images/triage-output-wave1.png)

## ▫️ URL & Redirector Analysis

Automated extraction recovered the exact phishing chain hidden behind the email CTA button:

- **Trusted-Domain Redirect Abuse (`share.google`):** Instead of linking directly to a newly registered phishing domain, the attacker routes victims through `google[.]com/share.google?q=<token>`. Because the root domain (`google[.]com`) is globally allowlisted and carries a valid TLS certificate, static URL reputation checks return a false negative.
- **Victim Tracking & Form Pre-Population:** Wave 2 appends `?email=[REDACTED_EMAIL]&case=715532` to the redirect query string. Phishing kits use these parameters to track which recipients clicked the lure and automatically pre-fill the victim's email address on the cloned TV Licensing payment page, increasing perceived legitimacy.

> **Analytical Note (Trusted Infrastructure Paradox):** This campaign stacks three legitimate trust anchors a `.edu` domain, Amazon SES delivery, and a `google[.]com` HTTPS redirector. Defending against this pattern requires inspecting the *final post-redirect destination* and display-name alignment rather than relying on domain or IP reputation alone.

 **📸 Wave 2 Automated Triage Output (Amazon SES / `.edu.co` + Google Share):**

  ![JSON IoC extraction](./images/triage-output.png)

## ▫️ MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
| :--- | :--- | :--- | :--- |
| Resource Development | Compromise Accounts: Email Accounts | [T1586.002](https://attack.mitre.org/techniques/T1586/002/) | Hijacked university mailbox (`Info_sikie@unal[.]edu[.]co`) used as sender. |
| Resource Development | Acquire Infrastructure: Web Services | [T1583.006](https://attack.mitre.org/techniques/T1583/006/) | Abuse of Amazon SES for delivery and `google[.]com/share.google` for redirection. |
| Initial Access | Phishing: Spearphishing Link | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Urgent failed-payment lure directing victims to an external redirector link. |
| Credential Access | Input Capture: Web Portal Capture | [T1056.003](https://attack.mitre.org/techniques/T1056/003/) | Cloned TV Licensing portal targeting PII and payment card details. |

## ▫️ Indicators of Compromise (IoCs)

All indicators are defanged for safe handling and SIEM/proxy hunting:

| IOC Type | IOC Value | Wave | Context | Risk Level |
| :--- | :--- | :--- | :--- | :--- |
| **Sender Email** | `Info_sikie@unal[.]edu[.]co` | Wave 2 | Compromised academic mailbox | High |
| **Return-Path** | `010001a0fe138d40-dffcd81d-83a3-4474-a799-d72e345b087e-000000@amazonses[.]com` | Wave 2 | Abused Amazon SES bounce/relay identifier | Medium |
| **IP Address** | `54[.]240[.]48[.]25` | Wave 2 | Shared Amazon SES sending IP *(do not block globally)* | Low (Shared) |
| **URL (Redirector)** | `hxxps://google[.]com/share.google?q=cO0RuwC4PCFWTWCgU` | Wave 2 | Abused Google Share redirector with victim email tracking | High |
| **Sender Email** | `TVLICENSING5157516@qvlcmjyq[.]ozbt[.]shop` | Wave 1 | Disposable attacker-controlled `.shop` subdomain | High |
| **Domain** | `qvlcmjyq[.]ozbt[.]shop` | Wave 1 | Unrelated sending domain spoofing TV Licensing | High |
| **IP Address** | `193[.]123[.]70[.]31` | Wave 1 | Originating IP for initial `.shop` wave | High |
| **URL (Redirector)** | `hxxps://www[.]google[.]com/share.google?q=LCj5MONnPsmH4ubaq` | Wave 1 | Abused Google Share redirector | High |

## ▫️ Defensive Recommendations
1. **Display Name Impersonation Rules:** Deploy SEG transport rules to quarantine external emails whose Display Name matches `TV Licensing` or `TVLicensing` when the envelope sender does not belong to `*.tvlicensing.co.uk`.
2. **Granular Blocking (Avoid Shared-Infra Disruption):** Do **not** block `amazonses[.]com`, `54[.]240[.]48[.]25`, or `google[.]com` at the root level. Block the specific compromised mailbox (`Info_sikie@unal[.]edu[.]co`), the disposable Wave 1 domain (`qvlcmjyq[.]ozbt[.]shop`), and the exact `share.google?q=` token paths at the web proxy.
3. **Time-of-Click URL Detonation:** Configure SEG Safe Links / URL rewriting to follow redirect chains (such as `share.google` links) and detonate the *final landing page* in a sandbox before granting user access.
4. **Abuse Reporting & Takedown:** Report `Info_sikie@unal[.]edu[.]co` to UNAL IT security, submit the SES headers/Message-ID to **AWS Trust & Safety**, and flag both `share.google` tokens to **Google Safe Browsing**.
5. **Phishing-Resistant MFA & Payment Awareness:** Enforce **FIDO2 / WebAuthn / Passkeys** across corporate and high-value portals to neutralise credential replay, and train users never to enter payment details via links embedded in unsolicited billing-failure emails.

## ▫️ Let's connect

[![Magda Dominguez LinkedIn](https://img.shields.io/badge/Magda_Dominguez-Connect_on_LinkedIn-0A66C2?style=for-the-badge&logo=linkedin&logoColor=white&labelColor=000000)](https://www.linkedin.com/in/magda-d-infosec)