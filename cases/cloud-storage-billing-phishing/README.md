# Incident Report: "Cloud Storage" Billing Phishing & MIME/DMARC Evasion

<p align="left">
  <img src="https://img.shields.io/badge/Status-Investigated-00AEEF?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Severity-High-critical?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Vector-Email-0052cc?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Auth-SPF%2FDKIM_PASS_(DMARC_Evaded)-1a0066?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-T1566.002_(Phishing_Link)-4B0082?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Platform-Google_Cloud_Storage-F3E8FF?style=flat-square&labelColor=black">
</p>

## ▫️ Executive Summary
This investigation analyses an evasive mass-phishing campaign impersonating a generic **Cloud Storage** provider to trigger urgency over imminent data loss (*"Your Photos & Videos Are at Risk of Permanent Deletion! — 48.9 GB / 50 GB used"*). The lure pushes victims to click a billing-update button hosted on **Google Cloud Storage** (`storage[.]googleapis[.]com`) to harvest credentials and payment card details.

From a Blue Team perspective, this sample stands out for stacking multiple **parser-breaking and authentication-evasion techniques**: passing SPF and DKIM via an attacker subdomain while using a **non-existent TLD (`.lvn`)** in the `From` header to bypass DMARC evaluation, injecting forged Google trust headers (`X-Google-Sender-Delegation`), corrupting MIME headers (`multipart/digest` + bogus `Content-Transfer-Encoding: BuLhME0aue`), and appending heavy multi-language Bayesian poisoning and hash-busting HTML comments.

---

## ▫️ Email & Header Triage

**Key Header Metadata (Redacted & Defanged):**
- **Date (Observed by Google MX):** `Tue, 15 Dec 2026 10:31:01 -0800 (PST)`
- **Subject:** `🔴 IMMEDIATE ACTION REQUIRED: Your Photos & Videos Are at Risk of Permanent Deletion!`
- **From (Visible):** `[REDACTED_USER] <alert-526-466525@vcfbh[.]lvn>`
- **Sender:** `[REDACTED_USER]@526.466525.JicF.sb043.echohome[.]biz[.]id`
- **Return-Path:** `<526-466525@sb043.echohome[.]biz[.]id>`
- **To (Forged Bulk Placeholder):** `me@aol[.]com`
- **Originating IP (Actual Last Hop):** `37[.]59[.]229[.]131` (HELO: `sb043[.]cfd` | rDNS: `cse-gps-ggv.totalenergies[.]fr`)
- **Transport Encryption:** `TLS 1.0` (`ECDHE-ECDSA-AES128-SHA`) — deprecated protocol indicative of an unmanaged or rogue mail server.

### Header Forgery & Cross-Artefact Campaign Correlation
Inspection of the raw headers exposed deliberate **header injection** designed to mislead analysts and legacy spam filters:
- **Forged Trust & Routing Headers:** The attacker injected fake internal-looking headers including `X-Google-Sender-Delegation: [REDACTED]@gmail.com Trusted Sender`, `X-Original-Sender: <[REDACTED]@gmail.com>`, `Delivered-To: me@gmail.com`, `X-Originating-IP: 217[.]18[.]210[.]147`, and `X-Google-Original-Message-ID: <-@vevida[.]net>`.
- **Campaign ID Leakage in Forged `Received` Hop:** A fabricated `Received` header pretending to originate from `efianalytics[.]com` (`216[.]244[.]76[.]116`) contains an impossible timezone (`+0000 (PDT)` in December) and accidentally embeds the attacker's click-tracking query string inside the SMTP `id` field (`?act=cl&pid=20670_md&uid=2&vid=1257438&ofid=744&lid=526&cid=466525`).
- **Forensic Correlation (`526` / `466525`):** The campaign identifiers `lid=526` and `cid=466525` repeat verbatim across the `Return-Path`, the DKIM signing domain, the visible `From` address, the forged `Received` header, and the final Google Cloud Storage payload URL—confirming automated bulk-phishing kit generation.
- **Suspicious Reverse DNS (`totalenergies[.]fr`):** The actual sending IP (`37[.]59[.]229[.]131`) resolves via PTR to `cse-gps-ggv.totalenergies[.]fr` while presenting `HELO sb043[.]cfd`, indicating either a compromised server or a stale PTR record left on a recycled VPS IP.

---

## ▫️ Email Authentication Analysis

| Control | Result | Assessment |
| :--- | :--- | :--- |
| **SPF** | Pass | Sending IP `37[.]59[.]229[.]131` is authorised in the DNS SPF record of `sb043.echohome[.]biz[.]id`. |
| **DKIM** | Pass | Signed by `d=526.466525.JicF.sb043.echohome[.]biz[.]id` (`s=mail`) using deprecated `rsa-sha1` alongside a legacy `DomainKey-Signature`. |
| **DMARC** | None / Evaded | Not enforced: the visible `From` domain (`vcfbh[.]lvn`) uses a **non-existent Top-Level Domain (`.lvn`)**, preventing DNS policy lookup and bypassing alignment enforcement. |

**Analyst Assessment:**
This sample demonstrates how attackers exploit edge cases between **SPF/DKIM validation** and **DMARC alignment**. By authenticating their own `.biz.id` infrastructure while placing an unresolvable `.lvn` domain in the `From` header (and echoing the victim's own local-part `[REDACTED_USER]` as the display name), the message clears basic SPF/DKIM checks without triggering a DMARC rejection policy.

---

## ▫️ MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
| :--- | :--- | :--- | :--- |
| **Resource Development** | Acquire Infrastructure: Web Services | [T1583.006](https://attack.mitre.org/techniques/T1583/006/) | Abuse of Google Cloud Storage (`storage[.]googleapis[.]com/manesiwd/`) to host phishing landing pages. |
| **Initial Access** | Phishing: Spearphishing Link | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Urgent "Photos & Videos at Risk of Permanent Deletion" billing lure linking to an external cloud bucket. |
| **Defense Evasion** | Obfuscated Files or Information | [T1027](https://attack.mitre.org/techniques/T1027/) | Malformed MIME (`multipart/digest`, bogus `Content-Transfer-Encoding: BuLhME0aue`), multi-language Bayesian poisoning, and randomised XML hash-busting comments. |
| **Defense Evasion** | Masquerading | [T1036](https://attack.mitre.org/techniques/T1036/) | Generic "Cloud Storage" branding, victim username spoofed in display name, and forged `X-Google-Sender-Delegation` headers. |
| **Credential Access** | Input Capture: Web Portal Capture | [T1056.003](https://attack.mitre.org/techniques/T1056/003/) | Billing/subscription review portal designed to harvest credentials and payment details. |

---

## ▫️ Indicators of Compromise (IOCs)
Extracted artefacts from raw headers and HTML source (defanged for safe handling):

| IOC Type | IOC Value | Source | Description | Risk Level |
| :--- | :--- | :--- | :--- | :--- |
| **Originating IPv4** | `37[.]59[.]229[.]131` | `Received` / `Received-SPF` | Actual sending server IP (HELO `sb043[.]cfd`, stale/hijacked PTR `cse-gps-ggv.totalenergies[.]fr`) | High |
| **Sending / DKIM Domain** | `*.sb043.echohome[.]biz[.]id` | `Return-Path` / `DKIM` | Attacker-controlled domain passing SPF & `rsa-sha1` DKIM | High |
| **HELO Domain** | `sb043[.]cfd` | `Received` Header | SMTP EHLO/HELO hostname presented by sending server | High |
| **Forged Sender Domain** | `vcfbh[.]lvn` / `W4Umdp1[.]lvn` | `From` / `Message-ID` | Non-existent `.lvn` TLD used to evade DMARC policy checks | Medium |
| **Payload URL (CTA)** | `hxxps://storage[.]googleapis[.]com/manesiwd/manesiwd[.]html?act=cl&pid=20670_md&uid=2&vid=1257438&ofid=744&lid=526&cid=466525` | HTML Body (`Review Billing`) | Primary phishing landing page hosted on GCS with victim tracking parameters | High |
| **Payload URL (Trap)** | `hxxps://storage[.]googleapis[.]com/manesiwd/manesiwd[.]htmll?act=un&pid=20670_md&uid=2&vid=1257438&ofid=744&lid=526&cid=466525` | HTML Body (`Unsubscribe`) | Secondary "Unsubscribe" trap pointing to the same GCS bucket (`.htmll`, `act=un`) | High |
| **Cloud Bucket Path** | `storage[.]googleapis[.]com/manesiwd/` | URL Path | Specific attacker-controlled Google Cloud Storage bucket | High |
| **Forged Hop IPs (Noise)** | `216[.]244[.]76[.]116` / `217[.]18[.]210[.]147` | Forged `Received` / `X-Originating-IP` | Decoy IPs injected into forged headers (do not confuse with real origin) | Low (Decoy) |

---

## ▫️ Payload & Multi-Layer Evasion Deep Dive

### 1. Google Cloud Storage Hosting & "Unsubscribe" Double-Trap
Both the primary red CTA button (**"Review Billing & Update"**) and the footer **"Unsubscribe"** link point to the same Google Cloud Storage bucket (`manesiwd`), differentiating user action via query parameters (`act=cl` vs `act=un` on `manesiwd[.]htmll`). Clicking either confirms an active mailbox and routes the victim into the attacker's funnel.

> **Analytical Note (Trusted Cloud HTTPS):** Hosting phishing lures on `storage[.]googleapis[.]com` allows attackers to inherit Google's valid TLS certificate (HTTPS padlock) and high domain reputation. Because HTTPS only encrypts traffic in transit and never validates user-uploaded cloud content, browser security warnings and root-domain blocklists are bypassed.

### 2. MIME & Parser-Breaking Obfuscation
- **Abuse of `multipart/digest`:** Typically reserved for grouping multiple forwarded RFC 822 messages, `multipart/digest` is misused here to wrap HTML parts and confuse inspection engines.
- **Invalid `Content-Transfer-Encoding`:** The first MIME part declares `Content-Transfer-Encoding: BuLhME0aue` (a random string). While strict security parsers may fail or skip decoding, permissive webmail clients fall back to rendering the raw HTML normally.
- **Malformed Closing Boundary:** The message terminates with `------=_Part_987654321--FF` (trailing junk bytes `FF`).

### 3. Bayesian Poisoning, Hash Busting & Hidden Trust Strings
Beyond the visible HTML document (`</html>`), the attacker appended three layers of anti-filter noise:
- **`<ObjecT>` Tag Text Stuffing:** Contains scraped benign prose in English and French (forum archives, Xfinity notices, AmigoExpress customer service replies, and Université de Bourgogne student election text) to dilute spam-classifier scores.
- **Commented Hash-Busting Matrix:** A massive HTML comment (`<!-- ... -->`) embeds a French job application template (*"Alberto Butts"*), hundreds of randomised fake XML tags (`<julfxloq05><iew74v2zge>...` delimited by `[14_14_Aa]`), and a scraped *"Voter Information"* HTML table with randomised tag names—ensuring every outbound email has a unique cryptographic hash.
- **Hidden Second MIME Part:** A `quoted-printable` part wrapped in `<object style="display:none;">` injects `"This message was sent from a trusted sender"` alongside zero-opacity `1px` whitespace padding to manipulate content heuristics.

---

## ▫️ Impact Assessment
If a recipient clicks the billing update link and submits details on the hosted page:
- **Financial Fraud:** Compromise of credit/debit card details and unauthorised recurring charges under the pretext of renewing a 250 GB cloud storage plan.
- **Account Takeover (ATO):** If the victim reuses their cloud account or email password on the spoofed portal, attackers gain direct access to personal photos, backups, and linked corporate/personal services.
- **Target Validation:** Unique tracking parameters (`vid=1257438`, `lid=526`, `cid=466525`) confirm the inbox is active and responsive to urgency lures.

---

## ▫️ Defensive Recommendations
1. **Granular Cloud URL Blocking:** Block the specific URI path `storage[.]googleapis[.]com/manesiwd/` at the web proxy and Secure Web Gateway (SWG). *Do not block the root domain `storage[.]googleapis[.]com` to avoid disrupting legitimate cloud services.*
2. **SEG Hardening Against Invalid TLDs & MIME Anomalies:** Configure email gateway policies to reject or quarantine inbound mail with unresolvable/non-IANA `From` TLDs (such as `.lvn`), unrecognised `Content-Transfer-Encoding` values, deprecated `rsa-sha1` DKIM signatures, or mismatched `From` / `Return-Path` domains lacking valid DMARC alignment.
3. **IP & Domain Blocking:** Block sending domain `*.echohome[.]biz[.]id`, HELO `sb043[.]cfd`, and originating IP `37[.]59[.]229[.]131` (after confirming no legitimate business traffic with `totalenergies[.]fr`).
4. **Threat Hunting & Containment:** Query proxy/SIEM logs for outbound requests to `storage[.]googleapis[.]com/manesiwd/`. If any user submitted credentials, immediately revoke active sessions, force a password reset, and advise card cancellation if billing details were entered.
5. **Enforce Phishing-Resistant MFA:** Migrate users from SMS OTP and basic push approvals toward **FIDO2 / WebAuthn / Passkeys**, binding authentication cryptographically to genuine origin domains so cloned cloud storage portals cannot replay credentials.
6. **Cloud Abuse Reporting:** Report the `manesiwd` bucket to Google Cloud Trust & Safety and Google Safe Browsing for rapid takedown.

---

## ▫️ Attack Timeline

```text
Attacker Provisions sb043.echohome[.]biz[.]id
& Sends via 37[.]59[.]229[.]131 (TLS 1.0 / HELO sb043[.]cfd)
       │
       ▼
Injects Forged Google Trust Headers, Invalid .lvn From TLD,
Bogus Content-Transfer-Encoding & Multi-Language Bayesian Poisoning
       │
       ▼
Passes SPF & rsa-sha1 DKIM / Evades DMARC Lookup (.lvn)
       │
       ▼
Delivered to Inbox ("Photos & Videos at Risk of Permanent Deletion!")
       │
       ▼
Victim Clicks "Review Billing & Update" (or "Unsubscribe" Trap)
       │
       ▼
Routed to Google Cloud Storage Bucket (storage[.]googleapis[.]com/manesiwd/)
Inheriting Valid Google HTTPS Certificate
       │
       ▼
Credential & Payment Card Harvesting
```
---

> **Author:** Magda Dominguez  
> **Focus:** Blue Team Operations | SOC Investigations | Logistics-to-SOC Analytical Mindset  
> 
> [![LinkedIn](https://img.shields.io/badge/Connect-LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white&labelColor=111827)](https://www.linkedin.com/in/magda-d-infosec) [![GitHub](https://img.shields.io/badge/Portfolio-GitHub-1A1B27?style=flat-square&logo=github&logoColor=white&labelColor=111827)](https://github.com/magda-uk)