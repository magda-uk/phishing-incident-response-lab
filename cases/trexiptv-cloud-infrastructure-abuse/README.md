# 🟠 Incident Report: TREXIPTV Cloud Infrastructure Abuse
<p align="left">
  <img src="https://img.shields.io/badge/Status-Investigated-00AEEF?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Severity-Medium-FF8C00?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Vector-Email-9b59ff?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-T1566.002_(Spearphishing_Link)-4A0028?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Evasion-GCS_%26_MIME_Spoofing-1a0066?style=flat-square&labelColor=black">
</p>

## 🔸 Executive Summary
This investigation details a Spanish-language lure masquerading as an IPTV streaming service ("TREXIPTV"). The threat actor employs layered Secure Email Gateway (SEG) evasion tactics: hosting HTML payloads on legitimate **Google Cloud Storage** (`storage[.]googleapis[.]com`), abusing a spoofed `multipart/report` bounce container with a decoy plain-text body, injecting a bogus `Content-Transfer-Encoding: 8bit+` header, and relaying through an authenticated OVHcloud VPS over deprecated `TLS 1.0`. Automated bulk triage via `automation/triage.py` also correlated this sample to the same mailer/tracking kit observed 12 days earlier in the **Mercadona Foodbox** campaign.

---

## 🔸 Email Metadata & Header Analysis

| Attribute | Details | Analysis / Notes |
| :--- | :--- | :--- |
| **Subject** | `[REDACTED_USER] - Acceso inmediato a deportes, cine y series con TREXIPTV` | Social engineering lure prepending the target's email handle (`[REDACTED_USER]`) to feign personal relevance. |
| **From** | `'TREXIPTV' <info@zttvctsh[.]utraluxaccess[.]uk[.]com>` | Randomised subdomain (`zttvctsh`) likely rotated frequently to burn through disposable infrastructure before blocklisting. |
| **To** | `[REDACTED_EMAIL]` | Recipient address redacted automatically by `triage.py`. |
| **Originating IP** | `141[.]95[.]160[.]209` (`vps-c94f47f7.vps.ovh.net`) | OVHcloud VPS used for mass mailing; transmitted over deprecated `TLS 1.0`. |
| **Authentication** | `SPF: PASS`, `DKIM: PASS` (`rsa-sha1`) | Authenticated attacker-controlled domain (`utraluxaccess[.]uk[.]com`) using deprecated SHA-1 DKIM signing. |
| **Return-Path** | `<2141-284045@utraluxaccess[.]uk[.]com>` | Numeric pair (`2141` / `284045`) mirrors values embedded in the URL `#` tracking fragments below. |
| **Message-ID** | `<34ce3q42r5.mrqnk6aego.ut9958p6n3.javamail.tomcat@pdr8-services-05v.prod.g5gd4xsbtv[.]org>` | Suggests JavaMail/Tomcat mass-mailing infrastructure—or a forged template—using an obfuscated `.org` domain. |
| **MIME Anomalies** | `multipart/report` + `Content-Transfer-Encoding: 8bit+` | Masquerades as a delivery-status bounce while using an unrecognised `8bit+` encoding header flagged by `eml_parser.py`. |
| **Date** | `Mon, 26 Oct 2026 03:57:42 +0000.2141-284045` | Automated dispatch outside standard European business hours, with campaign/recipient tokens appended after the timezone. |

**📸 Raw Routing & Authentication Headers (`TLS 1.0`, `rsa-sha1`, Spoofed HELO):**

![Raw routing and authentication headers showing non-existent HELO TLD, OVH IP, TLS 1.0, and rsa-sha1 DKIM](./images/headers-routing-auth.png)


*<sub>**Key (`headers-routing-auth.png`):** **Magenta** marks the spoofed HELO (`oknjhvg.pokjh.lkj`), OVH IP (`141[.]95[.]160[.]209`), deprecated `TLS 1.0`, and weak `rsa-sha1` DKIM signing. **Blue** ties the `Return-Path` ID (`2141-284045`) to the tracking tokens shown below.</sub>*

---

## 🔸 Indicators of Compromise (IoCs)

### Malicious URLs (Payload Hosting)
All links abuse `storage[.]googleapis[.]com` to inherit Google's domain reputation and valid TLS certificate:

- `hxxps://storage[.]googleapis[.]com/25102026/172949190.html#4EGHpG142976pvgt328eozgoskzhm2141EHZEIWOIEAHTRHY284045LORI183392H25`
- `hxxps://storage[.]googleapis[.]com/25102026/172949190.html#4rBdHy142976Rofi328uxlgqgtqmv2141SBLAIHVLSYYYCUA284045JPET183392a25`
- `hxxps://storage[.]googleapis[.]com/26082026/sportivaonlinexyz.html#5spMct142976TVXr328fpxhvjpihm2141TNVSJFWZPYLUMSL284045PQLP183392g25`

### Network & Domain Indicators
| IOC Type | IOC Value | Context | Risk Level |
| :--- | :--- | :--- | :--- |
| **IP Address** | `141[.]95[.]160[.]209` | OVHcloud VPS sending host (`TLS 1.0`) | High |
| **Domain** | `utraluxaccess[.]uk[.]com` | Authenticated sender/bounce root domain | High |
| **Sender Email** | `info@zttvctsh[.]utraluxaccess[.]uk[.]com` | Randomised-subdomain display sender | High |
| **Return-Path** | `2141-284045@utraluxaccess[.]uk[.]com` | Campaign/recipient ID bounce address | High |
| **Domain** | `g5gd4xsbtv[.]org` | Obfuscated `Message-ID` infrastructure domain | Medium |

### False Positives Filtered (Benign Artefacts)
Earlier manual/regex triage runs captured standard XHTML namespace declarations (`http://www.w3.org/1999/xhtml`, `http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd`). These are benign markup references and are now automatically stripped by `automation/ioc_extractor.py`.

 **📸 Automated Triage Output:**

  ![Automated JSON triage output showing 8bit+ anomaly, OVH IP, and Return-Path ID correlation](./images/triage-output.png)
  *<sub>**Key:** **Magenta** highlights automated evasion/infrastructure detections (`8bit+` anomaly and routing IPv4). **Blue** correlates the `Return-Path` ID (`2141-284045`) with the identical values embedded inside the GCS URL `#` tracking fragments.</sub>*

---

## 🔸 Attack Vector & Triage Notes

1. **Cloud Infrastructure Abuse:** Hosting HTML lures on `storage[.]googleapis[.]com` prevents enterprises from blocking the root domain outright without disrupting legitimate business workflows.
2. **Client-Side Tracking via URL Fragments:** The alphanumeric string after `#` acts as a tracking identifier parsed client-side by JavaScript in the `.html` page—meaning it is never sent in HTTP request logs to the hosting bucket itself, while still allowing the attacker's kit to validate active recipients and correlate clicks back to the `Return-Path` ID (`2141` / `284045`).
3. **Date-Stamped Bucket Structure:** Paths `/25102026/` (25 Oct 2026, one day prior to dispatch) and `/26082026/` (26 Aug 2026) indicate organised, recurring campaign staging rather than a one-off lure.
4. **MIME Report Spoofing, `8bit+` Header & Plain-Text Decoy:** Declaring `Content-Type: multipart/report; report-type=delivery-status` with unrelated decoy text (*"Top Stories of the Day: Sep 0, 2019"*) alongside an invalid `Content-Transfer-Encoding: 8bit+` value targets content filters and brittle MIME parsers.
5. **Malformed Headers & Automated Macro Tokens:** The raw `.eml` exhibits a non-existent HELO TLD (`oknjhvg.pokjh.lkj`), a corrupted internal `Received` timestamp (`;328 2141`), an appended suffix on `Date` (`+0000.2141-284045`), and MIME boundaries reusing the sending IP (`141[.]95[.]160[.]209`) and OVH rDNS (`vps-c94f47f7.vps.ovh.net`). All five tokens in the decoy `text/plain` identifier (`142976-328-2141-284045-25-[REDACTED_USER]`) map sequentially into the GCS URL `#` fragments, confirming automated campaign tracking.
6. **"Unsubscribe" Double-Trap:** The footer opt-out link (`darte de baja aquí`) routes to a second GCS-hosted HTML payload (`/26082026/sportivaonlinexyz.html`), likely used to validate active inboxes or trigger the same phishing flow.

**📸 Footer "Unsubscribe" Double-Trap (GCS Redirect):**

 ![HTML footer showing unsubscribe link pointing to a second Google Cloud Storage payload](./images/unsubscribe-double-trap.png)
*<sub>**Key (`unsubscribe-double-trap.png`):** **Magenta** highlights the fake opt-out text (`darte de baja aquí`) pointing to a second GCS payload (`/26082026/sportivaonlinexyz.html`). **Blue** marks the embedded `2141` / `284045` tracking IDs inside the URL `#` fragment.</sub>*


> **Analytical Note (HTTPS Does Not Equal Trust):** A valid TLS certificate on `storage[.]googleapis[.]com` only encrypts the connection in transit; it provides zero guarantee that the hosted HTML file is benign.


  **📸 Raw MIME Evasion, Corrupted Headers & Decoy Body:**

![Raw .eml excerpt showing malformed headers, spoofed multipart/report, decoy text, and 8bit+ anomaly](./images/mime-evasion-decoy.png)
*<sub>**Key (`mime-evasion-decoy.png`):** **Magenta** marks MIME/header anomalies (`multipart/report` spoofing, glued boundary line, impossible `Sep 0, 2019` decoy, and non-standard `8bit+` encoding). **Blue** highlights injected tracking tokens (`328`, `2141`, `284045`, `142976`, `25`) embedded across `Received`, `Date`, and the `text/plain` body.</sub>*

---

## 🔸 Cross-Campaign Correlation (Threat Intelligence)

Bulk triage with `automation/triage.py` identified strong structural overlap between this sample and the **Mercadona Foodbox** email received 12 days earlier:

| Fingerprint | Mercadona Foodbox (`14 Oct 2026`) | TREXIPTV (`26 Oct 2026`) |
| :--- | :--- | :--- |
| **Originating IP** | `141[.]94[.]247[.]208` | `141[.]95[.]160[.]209` (`vps.ovh.net`) |
| **`Content-Transfer-Encoding`** | `8bit+` *(non-standard)* | `8bit+` *(non-standard)* |
| **`Return-Path` Format** | `372-332273@lkgame-auto[.]com` | `2141-284045@utraluxaccess[.]uk[.]com` |
| **GCS `#` Fragment Structure** | `...owwm`**`372`**`FBEETYGWFTJCMSY`**`332273`**`SQCE...` | `...kzhm`**`2141`**`EHZEIWOIEAHTRHY`**`284045`**`LORI...` |
| **Additional Evasion** | `X-Google-Sender-Delegation` header | `multipart/report` bounce spoofing + `TLS 1.0` |
| **`Message-ID` Style** | `@convertkit-mail2.com` *(ESP lookalike)* | `javamail.tomcat@pdr8-services-05v.prod.g5gd4xsbtv[.]org` |

*Assessment:* With moderate-to-high confidence, both campaigns likely stem from the same bulk-mailing/affiliate framework (reusing the `8bit+` header quirk, `<list_id>-<contact_id>` bounce convention, and identical GCS fragment encoding) across adjacent `141.94.x.x` / `141.95.x.x` IP space. Note that `141[.]94[.]247[.]208` ASN ownership should be confirmed via WHOIS/AbuseIPDB during enrichment.

---

## 🔸 MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
| :--- | :--- | :--- | :--- |
| Resource Development | Acquire Infrastructure: Web Services | [T1583.006](https://attack.mitre.org/techniques/T1583/006/) | Abuse of `storage[.]googleapis[.]com` to stage HTML payloads in date-stamped paths. |
| Initial Access | Phishing: Spearphishing Link | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | Streaming-service lure directing recipients to external GCS-hosted HTML pages. |
| Defense Evasion | Obfuscated Files or Information | [T1027](https://attack.mitre.org/techniques/T1027/) | Decoy `text/plain` content and non-standard `Content-Transfer-Encoding: 8bit+` header. |
| Defense Evasion | Masquerading | [T1036](https://attack.mitre.org/techniques/T1036/) | Spoofed `multipart/report` bounce container and randomised sender subdomains. |

---

## 🔸 Containment & Remediation Recommendations

- **Email Purge & Hunting:** Search and hard-purge messages matching sender `*@*.utraluxaccess[.]uk[.]com`, `Message-ID` root `*@*.prod.g5gd4xsbtv[.]org`, or originating IP `141[.]95[.]160[.]209`. Add a transport detection rule flagging non-standard `Content-Transfer-Encoding: 8bit+` headers to catch related waves from the same kit.
- **Granular Network Blocking:** Block the exact GCS paths (`/25102026/172949190.html` and `/26082026/sportivaonlinexyz.html`) on the secure web gateway—without blocking `storage[.]googleapis[.]com` globally—and inspect proxy/DNS logs for pre-containment clicks.
- **Abuse Reporting:** Submit the malicious bucket URLs to **Google Cloud Abuse / Safe Browsing** and report originating IP `141[.]95[.]160[.]209` (with raw headers) to **OVHcloud Abuse**.
- **Isolated Detonation (Lab Only):** Fetch the HTML files only inside an isolated sandbox (e.g., ANY.RUN) to identify the final redirect/credential-harvesting endpoint or C2 POST destination.
- **Identity Hardening:** Enforce **Phishing-Resistant MFA (FIDO2 / WebAuthn / Passkeys)** to mitigate credential reuse if users submit corporate passwords on cloned sign-in pages linked from these lures.


---
> **Author:** Magda Dominguez  
> **Focus:** Blue Team Operations | SOC Investigations | Logistics-to-SOC Analytical Mindset  
> 
> [![LinkedIn](https://img.shields.io/badge/Connect-LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white&labelColor=111827)](https://www.linkedin.com/in/magda-d-infosec) [![GitHub](https://img.shields.io/badge/Portfolio-GitHub-1A1B27?style=flat-square&logo=github&logoColor=white&labelColor=111827)](https://github.com/magda-uk)