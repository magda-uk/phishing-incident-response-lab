# Incident Report: Motor Finance Review Phishing
##  Advanced SEG Evasion & Bayesian Poisoning
<p align="left">
  
  <img src="https://img.shields.io/badge/Vector-Email-0052cc?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Severity-High-8b0000?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Auth-SPF%2FDKIM%2FDMARC_PASS-1a0066?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-T1566.002_(Phishing_Link)-4A0028?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Artefact-Raw_EML_%26_MIME-1a0066?style=flat-square&labelColor=black">
</p>

## ▫️Executive Summary
This investigation analyses a sophisticated phishing campaign targeting UK recipients with a topical **Motor Finance / PCP mis-selling claim** lure (`YOUR AGREEMENT QUALIFIES...`). Rather than spoofing a legitimate brand's domain or abusing cloud storage, the threat actor operates their own fully authenticated infrastructure (`filmfestivalsdays[.]com`) to pass **SPF, DKIM, and DMARC** checks legitimately.

To bypass Secure Email Gateways (SEGs) and automated triage parsers, the email layers five distinct evasion techniques: subject-line whitespace padding, hidden cybersecurity documentation (Bayesian poisoning), forged enterprise marketing headers, nested/empty ("phantom") MIME parts, and HTML `<INPUT type="image">` redirects with Base64-encoded tracking parameters.

---

## ▫️Email Triage & Evasion Indicators

**Key Header Metadata:**
- **Subject:** `YOUR AGREEMENT QUALIFIES... [hundreds of spaces] [뉴스레터]미래차 전환 물꼬 텄지만 체질 개선은 과제…자동차 학점(월 일]`
- **From:** `Motor Finance Review <_____________________8RTDSZ7L6@filmfestivalsdays[.]com>`
- **To:** `"[REDACTED]@gmail.com" <[REDACTED]@gmail.com@VSgvwiQVkaVGTJSwX.__Random_anm[,s].se>`
- **Return-Path:** `<retrun@news.filmfestivalsdays[.]com>`
- **Originating IP:** `74[.]117[.]197[.]29`
- **Date:** `Wed, 03 Jun 2026 13:39:45 -0400`

- **Rendered Email Lure (Inbox View):**

  ![Motor Finance Email Body](./images/motor-finance-body.png)

**Spoofing & UI Evasion Indicators:**
- **Subject-Line Whitespace Padding:** The subject begins with an urgent English hook, followed by hundreds of blank spaces that push a Korean automotive newsletter headline completely off-screen in the victim's inbox. Spam filters read the entire string (diluting the spam score), while the user only sees the clean English lure.
- **Display Name & Underscore Obfuscation:** The `From` local part starts with 21 underscores (`_____________________8RTDSZ7L6@`). On mobile devices and narrow email clients, this pushes the unrelated domain (`filmfestivalsdays[.]com`) out of view, leaving only the trusted-sounding display name (`Motor Finance Review`).
- **Malformed Recipient Headers:** The `To`, `CC`, and `BCC` fields contain broken mail-merge syntax (`__Random_anm[,s].se`) and random strings, confirming automated bulk-mailing software.

---

## ▫️Email Authentication Analysis

- **Raw Email Headers & Authentication Results:**

  ![Raw Email Headers](./images/motor-finance-headers.png)

| Control | Result | Assessment |
| :--- | :--- | :--- |
| **SPF** | Pass | Originating IP `74[.]117[.]197[.]29` is explicitly authorized in `news.filmfestivalsdays[.]com`'s DNS records. |
| **DKIM** | Pass | Cryptographic signature (`s=selector1`) is valid for `filmfestivalsdays[.]com`. |
| **DMARC** | Pass | Strict alignment (`p=REJECT; sp=REJECT`) passed because the `From` domain matches the authenticated sending domain. |

**Analyst Assessment:**
This case is a textbook demonstration of why **passing SPF, DKIM, and DMARC does not equal a safe email**.

Authentication protocols only verify *who* sent the email and that it wasn't altered in transit—they do not verify *intent*. Because the attacker owns `filmfestivalsdays[.]com`, they configured valid DNS records to achieve a 100% green authentication pass, bypassing basic spoofing defences.

> **Related Threat Intelligence:** While this campaign achieves green authentication checks via an attacker-owned domain, adversaries also exploit trusted cloud relays to spoof major brands with passing SPF, DMARC, and ARC verdicts see the **[SoftSeal M365 Authentication Bypass Brief](../../threat-intel/softseal-m365-auth-bypass.md)** for a comparative breakdown.

---

## ▫️MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
| :--- | :--- | :--- | :--- |
| **Resource Development** | Acquire Infrastructure: Domains | [T1583.001](https://attack.mitre.org/techniques/T1583/001/) | Attacker controls `filmfestivalsdays[.]com` with valid SPF, DKIM, and DMARC (`p=REJECT`) records. |
| **Initial Access** | Phishing: Spearphishing Link | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Clickable image-based lures routing victims to `ra130.php` redirectors under a UK Motor Finance claim pretext. |
| **Defense Evasion** | Obfuscated Files or Information | [T1027](https://attack.mitre.org/techniques/T1027/) | Hidden `<NOSCRIPT>` Bayesian poisoning, Base64-encoded URL parameters, and nested/phantom MIME boundaries. |
| **Defense Evasion** | Masquerading | [T1036](https://attack.mitre.org/techniques/T1036/) | Impersonation of "Motor Finance Review" and injection of forged Klaviyo, Salesforce, and Substack headers. |

---

## ▫️Indicators of Compromise (IOCs)

| IOC Type | IOC Value | Source | Description | Risk Level |
| :--- | :--- | :--- | :--- | :--- |
| **Originating IPv4** | `74[.]117[.]197[.]29` | `Received` / `Received-SPF` | Dedicated sending server IP for the campaign | High |
| **Sending Domain** | `filmfestivalsdays[.]com` | `From` / `Message-ID` | Attacker-controlled root domain hosting redirectors | High |
| **Return-Path** | `retrun@news.filmfestivalsdays[.]com` | `Return-Path` Header | Bulk-mailing bounce address (contains typo `retrun`) | Medium |
| **Malicious URL** | `hxxp://filmfestivalsdays[.]com/ra130.php/cGxlaGw=/?o=MWQ9...` | HTML Body (`<a HREF>`) | Primary PHP redirector with Base64 victim tracking | High |
| **Malicious URL** | `hxxp://filmfestivalsdays[.]com/ra130.php/Z2t2Y3JkZA==/?h=MWQ9...` | HTML Body (`<a HREF>`) | Secondary PHP redirector with Base64 victim tracking | High |
| **Remote Asset** | `hxxp://filmfestivalsdays[.]com/20t6b1h414k4/1.jpg` | HTML Body (`<INPUT>`) | Image-based phishing lure hosted on attacker server | Medium |

---

## ▫️Payload & Deep-Dive Evasion Analysis



### 1. Bayesian Poisoning (Hidden MITRE CWE Text)
![Hidden NOSCRIPT Bayesian Poisoning](./images/motor-finance-bayesian-poisoning.png)

Modern spam filters use statistical models (like Bayesian classifiers) to score an email's vocabulary. To artificially lower their spam score, the attacker hid a block of legitimate **MITRE CWE cybersecurity documentation** (`View-1000 Research Concepts`, `CWE-693 Protection Mechanism Failure`) inside a `<NOSCRIPT>` tag and a zero-dimension `div` (`height: 0; width: 0%`) styled with white text. The victim never sees it, but the spam filter reads neutral, technical prose and classifies the email as less suspicious.

### 2. "Frankenstein" Forged ESP Headers
![Forged ESP Headers](./images/motor-finance-forged-headers.png)

To mimic legitimate enterprise newsletters, the attacker manually injected fake `X-` headers from **four unrelated platforms** into the same email:
- **Klaviyo:** `X-Kmail-Ops`, `X-Kmail-Account`, `X-Report-Abuse: ... abuse@klaviyo.com`
- **Salesforce Marketing Cloud:** `X-SFMC-Stack: 7`
- **Substack:** `References: <3fdea6f9e8991ca0e7973370f55ebc90@substack.com>`
- **The New York Times:** `X-cid: nyt.24451196`

### 3. Nested & "Phantom" MIME Parts
![Phantom Empty MIME Attachments](./images/motor-finance-phantom-mime.png)

A MIME (Multipurpose Internet Mail Extensions) part is a building block inside an email that separates HTML, plain text, and attachments using boundary strings. Here, the attacker:
- Nested a `multipart/alternative` container (`NextPart_333`) *inside* another `multipart/alternative` container (`NextPart_331`) with no `text/plain` fallback.
- Appended **three zero-byte "phantom" attachments** (`image/jpg`, `application/pdf`, `application/xml`) with spoofed `Content-ID`s (`<postalblog@usps>`, `@google.com`, and a misspelled `@outlouk.com`). These carry no actual file data and exist solely to confuse automated attachment scanners and parsers.

### 4. Image-Input Redirectors & Parser Blind Spots
![Image-Input Redirector Links](./images/motor-finance-input-links.png)
Instead of standard `<img>` tags, the attacker wrapped clickable lures inside HTML form tags (`<INPUT type="image" SRC="...">`) pointing to `ra130.php` with Base64-encoded query strings. During initial automated triage, these nested MIME and HTML quirks caused basic regex extraction to return zero URLs—highlighting why **manual raw `.eml` inspection remains essential** when an email looks suspicious despite clean automated output.

> **Analytical Note (Redirect Chains & HTTPS):** Although the initial link uses `hxxp://`, server-side PHP redirectors (`ra130.php`) commonly forward victims to downstream HTTPS claims portals displaying a valid TLS padlock. HTTPS only encrypts submitted PII in transit—it never validates that a claims portal is authorised or legitimate.

---

## ▫️Impact Assessment
If a recipient clicks the image-based lure, they are redirected through `ra130.php` (which validates the active inbox via the Base64 tracking token) to a fraudulent claims portal:
- **Sensitive PII Harvesting:** Victims are prompted to enter full names, dates of birth, addresses, and vehicle/finance agreement numbers.
- **Financial Fraud:** Harvested identity data can be resold on cybercrime forums or used for identity theft and unauthorized credit applications.
- **Secondary Targeting:** Clicking the unique Base64 link confirms the email address is active and responsive to financial lures, increasing future phishing volume.

---

## ▫️Defensive Recommendations
1. **Domain & IP Blocking:** Block `filmfestivalsdays[.]com` (and all subdomains) at the Secure Email Gateway (SEG) and Secure Web Gateway (SWG). Block originating IP `74[.]117[.]197[.]29` after verifying it is not a shared legitimate relay.
2. **Tenant-Wide Email Purge:** Search and hard-delete all emails matching the sender domain `*@*filmfestivalsdays[.]com` or the subject prefix `YOUR AGREEMENT QUALIFIES...`.
3. **Threat Hunting:** Query proxy and DNS logs for outbound HTTP requests to `filmfestivalsdays[.]com/ra130.php` to identify any endpoints that clicked the lure.
4. **Content-Based Detection Rules:** Tune SEG heuristics to flag emails containing zero-dimension hidden `<div>` blocks, excessive subject-line whitespace padding, or conflicting ESP headers (e.g., Klaviyo and Salesforce headers appearing in the same message).
5. **Redirect Detonation & Parser Hardening:** Enable time-of-click URL rewriting/detonation to inspect final redirect destinations behind PHP scripts, and extend custom triage scripts (`ioc_extractor.py`) to recursively unpack nested MIME parts and parse `INPUT` / `SRC` HTML attributes.
---

## ▫️Attack Timeline

```text
Attacker Registers filmfestivalsdays[.]com
& Configures Valid SPF / DKIM / DMARC
       │
       ▼
Crafts Evasive .eml Payload
(Forged ESP Headers + Hidden MITRE CWE Text + Phantom MIME Parts)
       │
       ▼
Mass Distribution via 74[.]117[.]197[.]29
       │
       ▼
Passes Gateway Auth Checks (SPF/DKIM/DMARC = PASS)
& Evades Basic Spam Classifiers
       │
       ▼
Email Delivered to Inbox
("Motor Finance Review" — Underscore-Padded Sender)
       │
       ▼
Victim Clicks <INPUT type="image"> Lure
       │
       ▼
Redirected via ra130.php (Base64 Tracking Validated)
       │
       ▼
Fraudulent Claims Portal (PII / Financial Harvesting)
```
---
> **Author:** Magda Dominguez  
> **Focus:** Blue Team Operations | SOC Investigations | Logistics-to-SOC Analytical Mindset  
> 
> [![LinkedIn](https://img.shields.io/badge/Connect-LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white&labelColor=111827)](https://www.linkedin.com/in/magda-d-infosec) [![GitHub](https://img.shields.io/badge/Portfolio-GitHub-1A1B27?style=flat-square&logo=github&logoColor=white&labelColor=111827)](https://github.com/magda-uk)