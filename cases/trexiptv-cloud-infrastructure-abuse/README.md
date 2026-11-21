# 🟠 Incident Report: TREXIPTV Cloud Infrastructure Abuse
<p align="left">
  <img src="https://img.shields.io/badge/Severity-Medium-FF8C00?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Evasion-GCS_%26_MIME_Spoofing-1a0066?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-T1566.002_(Phishing_Link)-4A0028?style=flat-square&labelColor=black">
</p>



## 🔸 Executive Summary
This investigation details a Spanish-language phishing campaign masquerading as a streaming service ("TREXIPTV"). The threat actor employs modern Secure Email Gateway (SEG) evasion techniques by hosting malicious HTML payloads on legitimate Google Cloud Storage (`storage.googleapis.com`) infrastructure. The attack utilizes randomized subdomains and automated Java/Tomcat mass-mailing servers to execute the campaign at scale while bypassing traditional IP reputation filters.

---

## 🔸 Email Metadata & Header Analysis

| Attribute | Details | Analysis / Notes |
| :--- | :--- | :--- |
| **Subject** | `[REDACTED] - Acceso inmediato a deportes, cine y series con TREXIPTV` | Social engineering lure utilizing the target's email handle (`phibiebufe`) to feign legitimacy. |
| **From** | `'TREXIPTV' <info@zttvctsh.utraluxaccess[.]uk[.]com>` | Highly randomized subdomain (`zttvctsh`). Threat actors frequently rotate these to burn through disposable infrastructure before blocklisting occurs. |
| **Originating IP** | `141[.]95[.]160[.]209` (`vps-c94f47f7.vps.ovh.net`) | OVHcloud VPS abused for mass-mailing; transmitted over deprecated `TLS 1.0`. |
| **Authentication** | `SPF: PASS`, `DKIM: PASS` (`rsa-sha1`) | Fully authenticated sender domain (`utraluxaccess[.]uk[.]com`) using deprecated SHA-1 DKIM signing. |
| **Return-Path** | `<2141-284045@utraluxaccess[.]uk[.]com>` | Numeric string likely corresponds to campaign tracking or internal affiliate IDs. |
| **Message-ID** | `<34ce3q42r5.mrqnk6aego.ut9958p6n3.javamail.tomcat@pdr8-services-05v.prod.g5gd4xsbtv[.]org>` | Indicates the use of an automated Java/Tomcat server for mass-mailing, routed through a heavily obfuscated `.org` domain. |
| **Date** | `Mon, 26 Oct 2026 03:57:42 -0000` | Automated dispatch outside standard European business hours. |

---

## 🔸 Indicators of Compromise (IoCs)

### Malicious URLs (Payload Hosting)
The campaign heavily abuses the `storage.googleapis.com` domain to inherit Google's high trust score, allowing the emails to bypass standard URL reputation checks.

*   `hxxps://storage[.]googleapis[.]com/25102026/172949190.html#4EGHpG142976pvgt328eozgoskzhm2141EHZEIWOIEAHTRHY284045LORI183392H25`
*   `hxxps://storage[.]googleapis[.]com/25102026/172949190.html#4rBdHy142976Rofi328uxlgqgtqmv2141SBLAIHVLSYYYCUA284045JPET183392a25`
*   `hxxps://storage[.]googleapis[.]com/26082026/sportivaonlinexyz.html#5spMct142976TVXr328fpxhvjpihm2141TNVSJFWZPYLUMSL284045PQLP183392g25`

### Suspicious Domains
*   `utraluxaccess[.]uk[.]com` (Sender root domain)
*   `g5gd4xsbtv[.]org` (Mailing infrastructure root domain)

### False Positives (Benign Artefacts)
*Automated triage tools often flag these during extraction; they are standard namespace declarations and should be whitelisted in this context.*
*   `http://www.w3.org/1999/xhtml`
*   `http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd`

---

## 🔸 Attack Vector & Triage Notes

1.  **Cloud Infrastructure Abuse:** The core evasion tactic is the reliance on `storage.googleapis.com`. Because enterprises rely heavily on Google infrastructure, outright blocking this domain at the firewall/proxy level is impossible without causing massive business disruption. 
2.  **Campaign Tracking via URL Fragments:** The long alphanumeric strings appended after the hash `#` in the URLs (e.g., `#4EGHpG...`) act as tracking identifiers. When a victim clicks the link, client-side JavaScript within the `.html` payload parses this fragment to track which specific email address clicked the link, allowing the attacker to validate active inboxes.
3.  **Folder Structure Insights:** The URI paths (`/25102026/` and `/26082026/`) strongly suggest the threat actor organizes their Google Cloud Storage buckets by campaign date (October 25, 2026, and August 26, 2026), indicating a persistent, ongoing operation rather than a one-off attack.
4. **MIME Report Spoofing & Plain-Text Decoy:** The email declares `Content-Type: multipart/report; report-type=delivery-status` to masquerade as a bounce notification, while its `text/plain` section contains unrelated decoy text (*"Top Stories of the Day: Sep 0, 2019"*) to evade content-based spam filters.

---

## 🔸 Containment & Remediation Recommendations

*   **Email Purge:** Initiate a search and hard-purge across the email tenant for the sender domain `*@*.utraluxaccess[.]uk[.]com` and the specific Message-ID root `*@*.prod.g5gd4xsbtv[.]org`.
*   **Network Blocking:** Add the specific full URL paths (excluding the `#` tracking fragments) to the Web Gateway blocklist. Do **not** block `storage.googleapis.com` globally.
*   **Threat Hunting:** Query proxy and DNS logs for outbound requests to `sportivaonlinexyz.html` or `172949190.html` to identify any users who may have clicked the links prior to containment.
*   **Detonation (Lab Only):** Extract the HTML files in an isolated sandbox (e.g., ANY.RUN) to analyze the final credential harvesting page or payload drop, and extract the ultimate command-and-control (C2) or POST request destination.

---
> **Author:** Magda Dominguez  
> **Focus:** Blue Team Operations | SOC Investigations | Logistics-to-SOC Analytical Mindset  
> 
> [![LinkedIn](https://img.shields.io/badge/Connect-LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white&labelColor=111827)](https://www.linkedin.com/in/magda-d-infosec) [![GitHub](https://img.shields.io/badge/Portfolio-GitHub-1A1B27?style=flat-square&logo=github&logoColor=white&labelColor=111827)](https://github.com/magda-uk)