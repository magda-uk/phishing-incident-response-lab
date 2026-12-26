# Incident Report: "Cloud Storage" Billing Phishing . Multi-Wave Rotation & MIME/DMARC Evasion

<p align="left">
  <img src="https://img.shields.io/badge/Status-Investigated-00AEEF?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Severity-High-critical?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Vector-Email-0052cc?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Auth-SPF%2FDKIM_PASS_(DMARC_Evaded)-1a0066?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-T1566.002_(Phishing_Link)-4B0082?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Platform-Google_Cloud_Storage-F3E8FF?style=flat-square&labelColor=black">
</p>

## ▫️ Executive Summary
This investigation analyses an evasive, multi-wave phishing campaign impersonating a generic **Cloud Storage** provider to trigger urgency over imminent data loss (*"Your Photos & Videos Are at Risk of Permanent Deletion! 48.9 GB / 50 GB used"*). The lure pushes victims to click a billing-update button hosted on **Google Cloud Storage** (`storage[.]googleapis[.]com`) to harvest credentials and payment card details.

Across **two delivery waves received 35 minutes apart** on the same target mailbox (`18:31 GMT` and `19:06 GMT`), the threat actor rotated sending servers (`sb043` → `sb044`), IPs, non-existent `From` TLDs (`.lvn` → `.gxq`), and body encodings (plaintext HTML → full Base64) while retaining identical campaign tracking IDs (`526-466525`). The campaign stacks multiple **parser-breaking and authentication-evasion techniques**: forged Google delegation headers that fooled Gmail's UI into displaying `sent by: Trusted Sender`, corrupted MIME declarations (`multipart/digest` + randomised `Content-Transfer-Encoding`), and heavy multi-language Bayesian poisoning.

---

## ▫️ Campaign Evolution: Wave 1 vs. Wave 2

| Attribute | Wave 1 (`sb043`) | Wave 2 (`sb044`) |
| :--- | :--- | :--- |
| **Delivery Time (GMT)** | `15 Dec 2026, 18:31` (`10:31 PST`) | `15 Dec 2026, 19:06` *(+35 min)* |
| **Header `Date` (Forged/Queued)** | `14:22:57 +0000` *(~4h 08m lag)* | `16:06:35 +0000` *(Delivered after 10,777s)* |
| **Visible `From`** | `[REDACTED_USER] <alert-526-466525@vcfbh[.]lvn>` | `[REDACTED_USER] <alert-526-466525@ihmqz[.]gxq>` |
| **Non-Existent TLD** | `.lvn` | `.gxq` |
| **Sending Domain (`Return-Path`)** | `sb043.echohome[.]biz[.]id` | `sb044.pesonaedukasiprima[.]biz[.]id` |
| **Originating IPv4** | `37[.]59[.]229[.]131` (HELO `sb043[.]cfd`) | `5[.]196[.]246[.]179` |
| **Message-ID** | `<86236-[REDACTED_USER]@W4Umdp1[.]lvn>` | `<36417-[REDACTED_USER]@7Coi2pD[.]gxq>` |
| **List-Unsubscribe** | `hxxp://W4Umdp1[.]lvn/LEAVE=To` | `hxxp://7Coi2pD[.]gxq/LEAVE=To` |
| **SPF / DKIM / DMARC** | `SPF: PASS` / `DKIM: PASS` (`rsa-sha1`) / `DMARC: None` | `SPF: PASS` / `DKIM: FAIL` / `DMARC: FAIL` |
| **Content-Transfer-Encoding** | `BuLhME0aue` (Bogus string — Raw HTML) | `NRQ7v9qE5c` (Bogus string — Base64 HTML) |
| **Shared Campaign IDs** | `lid=526` / `cid=466525` (`alert-526-466525@`) | `lid=526` / `cid=466525` (`alert-526-466525@`) |

**Rendered Email Lure (Shared Template Across Both Waves):**

![Cloud Storage Phishing Lure](./images/cloud-storage-body.png)

> **OPSEC / LLM Artefact Note:** Both waves render a stray ```` ```html ```` Markdown code fence at the top-left of the message (which even appears Base64-encoded as `YGBgaHRtbA0K...` at the start of Wave 2's payload). This strongly indicates the phishing HTML template was generated with or copied from an LLM without stripping the formatting wrapper.

---

## ▫️ Email & Header Triage

### Header Forgery, UI Spoofing & Campaign Correlation
Inspection of both waves exposed deliberate **header injection** designed to mislead victims, analysts, and legacy spam filters:
- **Gmail UI Trust Spoofing (`X-Google-Sender-Delegation`):** Both waves injected `X-Google-Sender-Delegation: [REDACTED]@gmail.com Trusted Sender` alongside `To: me@aol.com` and `X-Originating-IP: 217[.]18[.]210[.]147`. As shown in Wave 2's header card below, Gmail's client UI parsed this forged delegation header and displayed **`sent by: Trusted Sender`** directly under the sender address.

* ![Gmail UI Displaying Forged Trusted Sender](./images/wave2-gmail-trusted-sender.png)

- **Campaign ID Leakage in Forged `Received` Hop (Wave 1):** A fabricated `Received` header pretending to originate from `efianalytics[.]com` (`216[.]244[.]76[.]116`) contains an impossible timezone (`+0000 (PDT)` in December) and accidentally embeds the click-tracking query string inside the SMTP `id` field (`?act=cl&pid=20670_md&uid=2&vid=1257438&ofid=744&lid=526&cid=466525`).
- **Forensic Correlation (`526` / `466525`):** The identifiers `lid=526` and `cid=466525` persist across both waves—spanning `Return-Path`, DKIM signing domains, `From` addresses, the forged `Received` hop, and the Google Cloud Storage payload URL—proving both emails originated from the same automated phishing kit.
- **Suspicious Reverse DNS & Deprecated TLS (Wave 1):** `37[.]59[.]229[.]131` connected over deprecated `TLS 1.0` (`ECDHE-ECDSA-AES128-SHA`) presenting `HELO sb043[.]cfd`, while resolving via PTR to `cse-gps-ggv.totalenergies[.]fr`—indicative of a compromised host or a stale PTR left on a recycled VPS IP.

---

## ▫️ Email Authentication Analysis

| Wave | Control | Result | Assessment |
| :--- | :--- | :--- | :--- |
| **Wave 1** | **SPF** | Pass | IP `37[.]59[.]229[.]131` is authorised in `sb043.echohome[.]biz[.]id`'s DNS SPF record. |
| **Wave 1** | **DKIM** | Pass | Signed by `526.466525.JicF.sb043.echohome[.]biz[.]id` (`s=mail`) using deprecated `rsa-sha1` plus legacy `DomainKey-Signature`. |
| **Wave 1** | **DMARC** | None / Evaded | Visible `From` domain (`vcfbh[.]lvn`) uses a **non-existent TLD (`.lvn`)**, preventing DNS policy lookup and alignment enforcement. |
| **Wave 2** | **SPF** | Pass | Rotated IP `5[.]196[.]246[.]179` is authorised in `sb044.pesonaedukasiprima[.]biz[.]id`'s SPF record. |
| **Wave 2** | **DKIM** | Fail | Signature failed for `526.466525.GGzk.sb044.pesonaedukasiprima[.]biz[.]id`—reflecting broken DKIM provisioning during rapid server rotation. |
| **Wave 2** | **DMARC** | Fail | Alignment failed across the non-existent `.gxq` `From` domain (`ihmqz[.]gxq`) and the `.biz.id` sending domain. |

**Wave 2 Original Message Authentication Summary (Gmail):**

![Wave 2 Original Message Authentication](./images/wave2-auth-original.png)

**Analyst Assessment:**
Comparing both waves illustrates two sides of attacker infrastructure management: in **Wave 1**, the actor cleared both SPF and DKIM while neutralising DMARC through an unresolvable `.lvn` TLD. Thirty-five minutes later in **Wave 2**, rapid infrastructure rotation to `sb044` broke DKIM signing, resulting in `DKIM: FAIL` and `DMARC: FAIL` despite `SPF: PASS`—helping Google's filters classify the message as spam.

---

## ▫️ MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
| :--- | :--- | :--- | :--- |
| **Resource Development** | Acquire Infrastructure: Web Services | [T1583.006](https://attack.mitre.org/techniques/T1583/006/) | Abuse of Google Cloud Storage (`storage[.]googleapis[.]com/manesiwd/`) to host phishing landing pages. |
| **Resource Development** | Acquire Infrastructure: Domains | [T1583.001](https://attack.mitre.org/techniques/T1583/001/) | Rapid rotation across `.biz.id` sending domains (`sb043.echohome[.]biz[.]id` → `sb044.pesonaedukasiprima[.]biz[.]id`). |
| **Initial Access** | Phishing: Spearphishing Link | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Urgent "Photos & Videos at Risk of Permanent Deletion" billing lure linking to an external cloud bucket. |
| **Defense Evasion** | Obfuscated Files or Information | [T1027](https://attack.mitre.org/techniques/T1027/) | Malformed MIME (`multipart/digest`, bogus `Content-Transfer-Encoding`), Base64 body encoding (Wave 2), multi-language Bayesian poisoning, and randomised XML hash-busting. |
| **Defense Evasion** | Masquerading | [T1036](https://attack.mitre.org/techniques/T1036/) | Generic "Cloud Storage" branding, victim username spoofed in display name, and forged `X-Google-Sender-Delegation` headers rendering as `Trusted Sender`. |
| **Credential Access** | Input Capture: Web Portal Capture | [T1056.003](https://attack.mitre.org/techniques/T1056/003/) | Billing/subscription review portal designed to harvest credentials and payment details. |

---

## ▫️ Indicators of Compromise (IOCs)
Extracted artefacts across **Wave 1** and **Wave 2** (defanged for safe handling):

| IOC Type | IOC Value | Wave / Source | Description | Risk Level |
| :--- | :--- | :--- | :--- | :--- |
| **Originating IPv4** | `37[.]59[.]229[.]131` | Wave 1 (`Received` / `SPF`) | Sending server IP (HELO `sb043[.]cfd`, stale/hijacked PTR `cse-gps-ggv.totalenergies[.]fr`) | High |
| **Originating IPv4** | `5[.]196[.]246[.]179` | Wave 2 (`SPF`) | Rotated sending server IP passing SPF for `sb044` | High |
| **Sending Domain** | `*.sb043.echohome[.]biz[.]id` | Wave 1 (`Return-Path` / `DKIM`) | Attacker-controlled domain passing SPF & `rsa-sha1` DKIM | High |
| **Sending Domain** | `*.sb044.pesonaedukasiprima[.]biz[.]id` | Wave 2 (`Return-Path` / `DKIM`) | Rotated attacker domain passing SPF (DKIM failed) | High |
| **HELO Domain** | `sb043[.]cfd` | Wave 1 (`Received`) | SMTP HELO hostname presented by Wave 1 server | High |
| **Invalid-TLD Domains** | `vcfbh[.]lvn`, `W4Umdp1[.]lvn`, `ihmqz[.]gxq`, `7Coi2pD[.]gxq` | Wave 1 & 2 (`From` / `Message-ID`) | Non-existent TLDs (`.lvn`, `.gxq`) used to evade DMARC checks | Medium |
| **Payload URL (CTA)** | `hxxps://storage[.]googleapis[.]com/manesiwd/manesiwd[.]html?act=cl&pid=20670_md&uid=2&vid=1257438&ofid=744&lid=526&cid=466525` | Wave 1 (`Review Billing`) | Primary phishing landing page hosted on GCS with victim tracking parameters | High |
| **Payload URL (Trap)** | `hxxps://storage[.]googleapis[.]com/manesiwd/manesiwd[.]htmll?act=un&pid=20670_md&uid=2&vid=1257438&ofid=744&lid=526&cid=466525` | Wave 1 (`Unsubscribe`) | Secondary "Unsubscribe" trap pointing to the same GCS bucket (`.htmll`, `act=un`) | High |
| **Cloud Bucket Path** | `storage[.]googleapis[.]com/manesiwd/` | URL Path | Specific attacker-controlled Google Cloud Storage bucket | High |
| **Forged Hop IPs (Noise)** | `216[.]244[.]76[.]116` / `217[.]18[.]210[.]147` | Forged `Received` / `X-Originating-IP` | Decoy IPs injected into forged headers (identical `217[.]18[.]210[.]147` across both waves) | Low (Decoy) |

---

## ▫️ Payload & Multi-Layer Evasion Deep Dive

### 1. Google Cloud Storage Hosting & Automated Triage Stress Test
Both the primary red CTA button (**"Review Billing & Update"**) and the footer **"Unsubscribe"** link point to the same Google Cloud Storage bucket (`manesiwd`), differentiating clicks via query parameters (`act=cl` vs `act=un` on `manesiwd[.]htmll`). Clicking either confirms an active mailbox and funnels the victim into the harvesting workflow.

![Automated Triage Script Output for Wave 1](./images/wave1-triage-json.png)

> ⚡ **Automation Note:** Despite the malformed `multipart/digest` container and bogus `Content-Transfer-Encoding: BuLhME0aue`, the repository's custom `automation/triage.py` pipeline successfully extracted both Google Cloud Storage URLs from Wave 1. Testing this sample also revealed parser blind spots to improve in future script iterations (extracting originating IPv4 addresses from `Received` headers and filtering decoy emails hidden in HTML comments such as `Bookermbailey@gmail[.]com`).

> **Analytical Note (Trusted Cloud HTTPS):** Hosting phishing lures on `storage[.]googleapis[.]com` allows attackers to inherit Google's valid TLS certificate (HTTPS padlock) and high domain reputation. Because HTTPS only encrypts traffic in transit and never validates user-uploaded cloud content, browser security warnings and root-domain blocklists are bypassed.

### 2. MIME & Parser-Breaking Obfuscation (Wave 1 → Wave 2 Shift)
- **Abuse of `multipart/digest`:** Typically reserved for grouping forwarded RFC 822 messages, `multipart/digest` is misused across both waves with the exact same static boundary (`----=_Part_987654321`) to confuse inspection engines.
- **Randomised `Content-Transfer-Encoding` + Base64 Shift:** Wave 1 declared `Content-Transfer-Encoding: BuLhME0aue` over plaintext HTML, whereas Wave 2 rotated to `Content-Transfer-Encoding: NRQ7v9qE5c` and encoded the entire HTML body in **Base64**—forcing gateways to decode non-standard encodings while permissive email clients still render the page.
- **Malformed Closing Boundary:** Wave 1 terminates with `------=_Part_987654321--FF` (trailing junk bytes `FF`).

* ![Wave 2 Forged Headers, Malformed MIME and Base64 Body](./images/wave2-mime-base64.png)

### 3. Bayesian Poisoning, Hash Busting & Hidden Trust Strings
Beyond the visible HTML document, the kit appends multi-layer anti-filter noise:
- **`<ObjecT>` Tag Text Stuffing (Wave 1):** Embeds scraped benign prose in English and French (Xfinity forum notices, AmigoExpress replies, and Université de Bourgogne election text) after `</html>` to dilute spam scores.
- **Commented Hash-Busting Matrix (Wave 1):** A massive HTML comment embeds a French job application template (*"Alberto Butts"*), hundreds of randomised XML tags (`<julfxloq05><iew74v2zge>...` delimited by `[14_14_Aa]`), and a scraped *"Voter Information"* HTML table with randomised tag names to guarantee a unique hash per email.
- **Hidden Second MIME Part (Wave 1 & Wave 2):** A `quoted-printable` HTML part wrapped in `<object style="display:none;">` injects `"This message was sent from a trusted sender"` alongside zero-opacity `1px` non-breaking space padding (`?=C2=A0`) and the *"Alberto Butts"* template to manipulate statistical classifiers.

* ![Hidden Second MIME Part with Trusted Sender String and Padding](./images/wave2-hidden-object.png)

---

## ▫️ Impact Assessment
If a recipient clicks the billing update link and submits details on the hosted page:
- **Financial Fraud:** Compromise of credit/debit card details and unauthorised recurring charges under the pretext of renewing a 250 GB cloud storage plan.
- **Account Takeover (ATO):** If the victim reuses their cloud account or email password on the spoofed portal, attackers gain direct access to personal photos, backups, and linked services.
- **Target Validation:** Unique tracking parameters (`vid=1257438`, `lid=526`, `cid=466525`) confirm the inbox is active and responsive to urgency lures.

---

## ▫️ Defensive Recommendations
1. **Granular Cloud URL Blocking:** Block the specific URI path `storage[.]googleapis[.]com/manesiwd/` at the web proxy and Secure Web Gateway (SWG). *Do not block the root domain `storage[.]googleapis[.]com` to avoid disrupting legitimate cloud services.*
2. **SEG Hardening Against Invalid TLDs & MIME Anomalies:** Configure email gateway policies to reject or quarantine inbound mail with unresolvable/non-IANA `From` TLDs (`.lvn`, `.gxq`), unrecognised `Content-Transfer-Encoding` values, deprecated `rsa-sha1` DKIM signatures, or forged `X-Google-Sender-Delegation` headers arriving from external relays.
3. **IP & Domain Blocking:** Block sending domains `*.echohome[.]biz[.]id`, `*.pesonaedukasiprima[.]biz[.]id`, HELO `sb043[.]cfd`, and originating IPs `5[.]196[.]246[.]179` and `37[.]59[.]229[.]131` (after confirming no legitimate business traffic with `totalenergies[.]fr`).
4. **Threat Hunting & Containment:** Query proxy/SIEM logs for outbound requests to `storage[.]googleapis[.]com/manesiwd/`. If any user submitted credentials, immediately revoke active sessions, force a password reset, and advise card cancellation if billing details were entered.
5. **Enforce Phishing-Resistant MFA:** Migrate users from SMS OTP and basic push approvals toward **FIDO2 / WebAuthn / Passkeys**, binding authentication cryptographically to genuine origin domains so cloned cloud storage portals cannot replay credentials.
6. **Cloud Abuse Reporting:** Report the `manesiwd` bucket to Google Cloud Trust & Safety and Google Safe Browsing for rapid takedown.

---

## ▫️ Attack Timeline

```text
Wave 1 (18:31 GMT): Sent via sb043.echohome[.]biz[.]id (37[.]59[.]229[.]131)
├─ Forged X-Google-Sender-Delegation + Invalid .lvn From TLD
├─ Passes SPF & rsa-sha1 DKIM / Evades DMARC Lookup
└─ Plaintext HTML + Bogus Encoding (BuLhME0aue) + Bayesian Poisoning
       │
       ▼  (+35 Minutes — Rapid Infrastructure Rotation)
Wave 2 (19:06 GMT): Sent via sb044.pesonaedukasiprima[.]biz[.]id (5[.]196[.]246[.]179)
├─ Same Campaign IDs (526-466525) + Invalid .gxq From TLD
├─ Passes SPF / Fails DKIM & DMARC (Misconfigured Rotation)
├─ Full Base64 HTML + Bogus Encoding (NRQ7v9qE5c) + Hidden <object> Part
└─ Gmail UI Displays Forged "sent by: Trusted Sender" (Quarantined to Spam)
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