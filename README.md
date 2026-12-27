# 📩 Phishing Incident Response Lab (Email Triage & Artefacts)
<p align="left">
  <img src="https://img.shields.io/badge/Operations-Blue_Team-0052CC?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Automation-Python_3-3776AB?style=flat-square&logo=python&logoColor=white&labelColor=black">
  <img src="https://img.shields.io/badge/Status-Active_Development-28a745?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Documentation-Markdown-000000?style=flat-square&logo=markdown&logoColor=white&labelColor=black">
</p>

This repository serves as a dedicated laboratory for analysing phishing campaigns, malicious artefacts, and end-to-end incident response workflows. It is designed to demonstrate practical, real-world Blue Team skills focused on email security, threat actor infrastructure analysis, and safe triage methodologies.

Phishing remains a primary initial access vector, but it is often just the first step in a broader attack chain (incorporating Spoofing, Credential Harvesting, MFA Fatigue, and Cloud Account Takeover). This lab moves beyond theory, applying strict SOC evidence-handling procedures to investigate live, real-world malicious emails alongside simulated post-compromise cloud log scenarios.

## 🟨 Incident Triage Dashboard

The core of this repository consists of detailed, step-by-step incident reports, categorised by threat severity to demonstrate a full spectrum of SOC analysis—from critical credential harvesting to benign commercial spam.

- 🚨 **[Case: M365 Business Email Compromise (BEC) & Malicious Forwarding Rule](./cases/bec-forwarding-rules/README.md)** <img src="https://img.shields.io/badge/Severity-Critical-8B0000?style=flat-square&labelColor=black" align="center"> <img src="https://img.shields.io/badge/Type-Simulated_UAL_Lab-4B0082?style=flat-square&labelColor=black" align="center">

  Post-compromise cloud investigation using simulated Microsoft 365 Unified Audit Logs (UAL). Reconstructs the attack timeline from an anomalous Entra ID sign-in (`UserLoggedIn`) to persistence via a hidden Exchange inbox rule (`New-InboxRule`) targeting financial keywords, complete with an IoC table and containment actions.

- 🔴 **[Case: Santander / inFakt Invoice Campaign](./cases/santander-invoice-phishing/README.md)** <img src="https://img.shields.io/badge/Severity-High-critical?style=flat-square&labelColor=black" align="center">

  Full investigation of a mass-targeted credential harvesting campaign. Includes email header analysis, extraction of malicious routing hops, external domain IoCs (`limes-plus[.]com`), and safe static analysis of a fraudulent PDF invoice used for social engineering.

- 🔴 **[Case: Mercadona Brand Impersonation & Advanced Evasion](./cases/mercadona-phishing-evasion/README.md)** <img src="https://img.shields.io/badge/Severity-High-critical?style=flat-square&labelColor=black" align="center">

  Investigation of a persistent phishing campaign utilising advanced Secure Email Gateway (SEG) evasion tactics. Demonstrates analysis of Bayesian Poisoning (hidden HTML text padding), full-body Base64 encoding, infrastructure rotation (Hetzner to OVH), and the abuse of Google Cloud Storage for payload hosting.

- 🔴 **[Case: Motor Finance Review (Authenticated Phishing & MIME Evasion)](./cases/motor-finance-mime-evasion/README.md)** <img src="https://img.shields.io/badge/Severity-High-critical?style=flat-square&labelColor=black" align="center">

  Investigation of a UK Motor Finance claim lure sent from a fully authenticated attacker domain (`filmfestivalsdays[.]com`) passing SPF, DKIM, and strict DMARC (`p=REJECT`). Highlights forged enterprise ESP headers (Klaviyo, Salesforce, Substack), zero-byte "phantom" MIME attachments, subject/sender UI padding, and hidden MITRE CWE Bayesian poisoning.

- 🔴 **[Case: Cloud Storage Billing Phishing (Multi-Wave Rotation, DMARC & MIME Evasion)](./cases/cloud-storage-billing-phishing/README.md)** <img src="https://img.shields.io/badge/Severity-High-critical?style=flat-square&labelColor=black" align="center">

  Multi-wave analysis (`sb043` → `sb044`, +35 min rotation) of a cloud-storage deletion lure abusing Google Cloud Storage (`storage[.]googleapis[.]com/manesiwd/`) and an "Unsubscribe" double-trap. Highlights DMARC evasion via non-existent TLDs (`.lvn` / `.gxq`), forged `X-Google-Sender-Delegation` headers spoofing Gmail's UI (`Trusted Sender`), bogus `Content-Transfer-Encoding` with Base64 switching, and multi-language Bayesian poisoning.

- 🔴 **[Case: Client-Side Credential Harvester (HTML/JS & AppSec Analysis)](./cases/fake-login-js-analysis/README.md)** <img src="https://img.shields.io/badge/Severity-High-critical?style=flat-square&labelColor=black" align="center"> <img src="https://img.shields.io/badge/Type-Simulated_AppSec_Lab-4B0082?style=flat-square&labelColor=black" align="center">

  Static analysis of a defanged JavaScript credential harvesting snippet (`fetch()` exfiltration and post-theft redirection). Breaks down legitimate vs. malicious authentication flows, debunks the HTTPS padlock misconception, and bridges SOC containment with AppSec defences (FIDO2/WebAuthn, open-redirect validation, and session hardening).

- 🟠 **[Case: NHS / Medicare Credential Harvesting](./cases/nhs-medicare-credential-harvesting/README.md)** <img src="https://img.shields.io/badge/Severity-Medium-FF8C00?style=flat-square&labelColor=black" align="center">

  Detailed credential harvesting investigation targeting victims with a fake "Free Medicare Kit" lure. Analyses advanced evasion techniques, including the abuse of legitimate Google Cloud Storage (`storage[.]googleapis[.]com`) for payload hosting, DGA return-path routing, and manual extraction of Base64-tracked URLs hidden within HTML attributes.

- 🟠 **[Case: TV Licensing / Amazon SES Evasion](./cases/TV%20Licensing%20Phishing%20via%20Amazon/README.md)** <img src="https://img.shields.io/badge/Severity-Medium-FF8C00?style=flat-square&labelColor=black" align="center">

  Analysis of a credential harvesting campaign spoofing TV Licensing. Demonstrates advanced email filter bypass techniques through the hijacking of a high-reputation educational domain (`unal[.]edu[.]co`) combined with the abuse of legitimate Amazon SES routing infrastructure.

- 🟠 **[Case: TREXIPTV (GCS Hosting & URL Fragment Tracking)](./cases/trexiptv-cloud-infrastructure-abuse/README.md)** <img src="https://img.shields.io/badge/Severity-Medium-FF8C00?style=flat-square&labelColor=black" align="center">

  Analysis of a Spanish-language streaming lure abusing Google Cloud Storage (`storage[.]googleapis[.]com`) to host HTML payloads organised in date-stamped buckets. Highlights automated Java/Tomcat mass-mailing infrastructure, client-side victim tracking via URL `#` fragments, and filtering of benign XML namespace false positives (`w3.org`).

- 🟢 **[Case: Optics Email Marketing (Grayware)](./cases/commercial-grayware-glasses/README.md)** <img src="https://img.shields.io/badge/Severity-Low_/_Spam-28a745?style=flat-square&labelColor=black" align="center">

  Routine triage of a bulk email campaign. Demonstrates the ability to quickly filter out false positives and non-malicious commercial grayware by identifying legitimate marketing platforms (Mautic) and clean routing infrastructure, preventing alert fatigue.

- 🟢 **[Case: Advance-Fee Fraud (419 Scam) Campaign](./cases/advance-fee-fraud/README.md)** <img src="https://img.shields.io/badge/Severity-Low-28a745?style=flat-square&labelColor=black" align="center">

  Triage of a mass-mailing social engineering campaign. Highlights threat actor infrastructure rotation, manual extraction of mismatched `Reply-To` headers, and demonstrates how legitimate Google infrastructure is abused to falsely pass SPF, DKIM, and DMARC authentication checks.

## 📡 Threat Intelligence Briefs

Focused analyses of emerging real-world email evasion techniques and infrastructure abuses relevant to SOC triage:

- **[SoftSeal: M365 Email Authentication Bypass (ADV260002)](./threat-intel/softseal-m365-auth-bypass.md)** <img src="https://img.shields.io/badge/Topic-SPF%2FDMARC%2FARC_Bypass-4B0082?style=flat-square&labelColor=black" align="center">

  Technical breakdown of the late-2026 SoftSeal campaign (Guardio Labs) abusing M365 `HybridOnPrem` connectors and Enhanced Filtering to spoof 100+ brands. Documents forensic header hunting clues (`CIP:` vs `H:`, `X-OriginatorOrg` mismatch, `SFP:1501`) and Microsoft's hardening guidance.

- **[Multi-Campaign Clustering: GCS, `8bit+` Mailer Kit & Redirector Abuse](./threat-intel/campaign-clustering-gcs-evasion.md)** ![Topic: Campaign Clustering](https://img.shields.io/badge/Topic-Campaign_Clustering-4B0082?style=flat-square&labelColor=000000)

  Cross-case CTI brief correlating bulk-triaged samples into three clusters: the `8bit+`/OVH kit (*Mercadona Foodbox* + *TREXIPTV*), the shared `adb23topofferwww` GCS bucket (*Mercadona* + *NHS/Medicare*), and the `share.google` redirector chain (*TV Licensing* Waves 1 & 2)plus emerging Nov–Dec 2026 template recycling leads.

## 🐍 Python Automation Engine (Bulk Triage)

To streamline initial triage and eliminate repetitive manual work, this laboratory includes a zero-dependency Python toolkit ([`automation/`](./automation/README.md)) engineered to handle real-world email evasion techniques in bulk:

- **`eml_parser.py`**: Safely parses raw `.eml` files in binary mode, extracting core and routing headers (`Received`, `Received-SPF`, `Authentication-Results`), computing local **SHA-256** hashes for attachments, flagging structural anomalies (`multipart/digest`, `X-Google-Sender-Delegation`, bogus `Content-Transfer-Encoding`), and recovering malformed MIME or hidden Base64 payloads.
- **`ioc_extractor.py`**: Extracts globally routable IPv4 addresses, URLs, and email addresses while stripping HTML comment noise (Bayesian poisoning) and benign namespace domains. Enforces **OPSEC by default** through automatic victim PII redaction (`[REDACTED_EMAIL]`, `[REDACTED_USER]`) and IoC defanging (`hxxp`, `[.]`).
- **`triage.py`**: CLI orchestrator (`--raw`, `--no-redact`) that processes the `raw_emails/` queue sequentially and exports timestamped, sanitised JSON reports to `artifacts/triage_report_YYYYMMDD_HHMMSS.json` (gitignored; see [`artifacts/triage_report.example.json`](./artifacts/triage_report.example.json) for a sanitised schema reference).

## 🌐 Companion Project: Threat Intelligence Automation

To scale this lab into an end-to-end SecOps workflow, originating IPs extracted from these cases are fed into my companion repository: **[Threat Intelligence Triage Automation](https://github.com/magda-uk/threat-intel-extractor)**.

A Python script enriches the IoCs in bulk via the **AbuseIPDB API** and exports the dataset to **Power BI** for geographic threat mapping highlighting the *"0% Risk Score" paradox* caused by attackers abusing trusted cloud providers (Hetzner, OVH, Oracle, Google, Amazon SES).

## 🔰 Key Defensive Takeaways (SOC + AppSec)

Across both real-world triage cases and simulated labs, three recurring security principles guide the remediation steps in this repository:

- **Passing Email Auth ≠ Legitimacy:** Authenticated attacker domains (*Motor Finance*) and shared cloud relay abuses (*SoftSeal / ADV260002*) prove that `SPF/DKIM/DMARC = pass` is only one triage signal—always correlate headers (`X-OriginatorOrg`, `Reply-To`, routing hops) with payload context.
- **HTTPS Does Not Verify Trust:** Valid TLS certificates on lookalike domains or abused cloud buckets (`storage[.]googleapis[.]com`) only encrypt traffic in transit; they do not authenticate intent.
- **Defence in Depth (Identity & Code):** Pair email filtering with **Phishing-Resistant MFA (FIDO2 / WebAuthn)** and secure application design—strict **open-redirect allowlists**, login **rate limiting**, strong password hashing (`Argon2`/`bcrypt`), and `HttpOnly`/`Secure` session cookies.

## ⬛ Tools & Safe Handling

All artefacts are analysed strictly in isolated environments-never executed locally-with raw `.eml` files and malicious attachments quarantined via `.gitignore`.

| Phase | Tools Used |
| :--- | :--- |
| **Bulk Triage & Automation** | Custom Python 3 toolkit (`eml_parser.py`, `ioc_extractor.py`, `triage.py`) |
| **Header & DNS Validation** | Raw `.eml` inspection, MxToolbox (SPF, DKIM, DMARC) |
| **Deobfuscation** | CyberChef (Base64, URL decoding, HTML inspection) |
| **Reputation & Sandboxing** | VirusTotal, AbuseIPDB, ANY.RUN, Hybrid Analysis, Joe Sandbox |

## 🟨 Repository Structure

```text
phishing-incident-response-lab/
├── artifacts/                       # Centralised bulk triage output (live reports gitignored)
│   ├── README.md                    # Output schema & OPSEC policy
│   └── triage_report.example.json   # Sanitised schema reference
├── automation/                      # Custom Python triage toolkit (eml_parser, ioc_extractor, triage)
├── cases/                           # Consolidated incident reports (see Dashboard above)
│   └── <case-name>/
│       ├── README.md                # Full incident report & triage findings
│       ├── images/                  # Redacted evidence & header screenshots
│       └── *.json                   # Optional: synthetic audit/telemetry logs (simulated cases)
├── raw_emails/                      # Local quarantine for live .eml files (gitignored)
└── threat-intel/                    # Threat Intelligence briefs on emerging evasion TTPs
    ├── README.md                    # Threat Intel directory index
    └── softseal-m365-auth-bypass.md
```

## 🟩 Connect with me

> **Author:** Magda Dominguez  
> **Focus:** Blue Team Operations | SOC Investigations | Logistics-to-SOC Analytical Mindset  
> 
> [![LinkedIn](https://img.shields.io/badge/Connect-LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white&labelColor=111827)](https://www.linkedin.com/in/magda-d-infosec) [![GitHub](https://img.shields.io/badge/Portfolio-GitHub-1A1B27?style=flat-square&logo=github&logoColor=white&labelColor=111827)](https://github.com/magda-uk)