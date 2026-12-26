# Phishing Triage & IoC Extraction Pipeline (`automation/`)

<p align="left">
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white&labelColor=black">
  <img src="https://img.shields.io/badge/Dependencies-Standard_Library_Only-2EA44F?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/OPSEC-Auto--Redaction_%26_Defanging-00AEEF?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Use_Case-SOC_Bulk_Triage-4B0082?style=flat-square&labelColor=black">
</p>

## ▪️ Overview
A lightweight, zero-dependency Python pipeline built to accelerate **SOC Tier 1 / Tier 2 bulk email triage**. It ingests raw `.eml` files from `raw_emails/`, detects structural MIME and header evasion techniques, extracts clean Indicators of Compromise (IoCs), hashes attachments locally, and exports a sanitised JSON report to `artifacts/`.

Every major feature in this pipeline was engineered directly from real-world blind spots encountered while investigating the phishing campaigns documented in `cases/` including malformed MIME containers (*Motor Finance*), bogus `Content-Transfer-Encoding` with hidden Base64 payloads (*Cloud Storage*), and HTML comment Bayesian poisoning.

---

## ▪️ Architecture

| Module | Responsibility |
| :--- | :--- |
| **`eml_parser.py`** | Reads `.eml` files in binary mode (`rb`), extracts core and routing/authentication headers (`Received`, `Received-SPF`, `Authentication-Results`, `X-Originating-IP`), walks nested MIME parts, calculates attachment SHA-256 hashes, flags structural anomalies, and recovers payloads hidden behind corrupt encodings or broken MIME boundaries. |
| **`ioc_extractor.py`** | Extracts globally routable IPv4 addresses from routing headers (filtering out timestamps, rDNS reversed IPs, and software versions), strips HTML comments (`<!-- ... -->`), unescapes HTML entities, removes benign namespace URLs (`w3.org`, Microsoft schemas) and SMTP Message-ID noise, and enforces OPSEC redaction and defanging. |
| **`triage.py`** | CLI orchestrator for bulk triage. Processes all `.eml` files in `raw_emails/`, supports optional local redaction lists, sanitises output filenames/keys, and writes timestamped JSON reports to `artifacts/`. |

---

## ▪️ Key Capabilities & Evasion Handling

- **Resilient MIME & Base64 Recovery:** Flags non-standard `Content-Transfer-Encoding` values (e.g., `BuLhME0aue`, `NRQ7v9qE5c`, `8bit+`), heuristically decodes Base64 HTML payloads camouflaged behind bogus encoding headers, and falls back to raw body extraction when broken MIME structures would otherwise return an empty body.
- **Structural Anomaly Detection:** Automatically records evasion indicators in the `anomalies` array, including:
  - Abuse of `multipart/digest` containers.
  - Presence of `X-Google-Sender-Delegation` headers (used to spoof Gmail's `Trusted Sender` UI).
  - Unrecognised `Content-Transfer-Encoding` headers and fallback MIME parsing.
- **High-Signal IoC Extraction:**
  - Validates public IPv4 addresses with `ipaddress.is_global` and strict token boundaries to prevent false positives from dates, MTA versions, and reversed PTR hostnames.
  - Strips HTML comments before scanning to ignore Bayesian poisoning decoy emails and links.
- **Safe Attachment Hashing:** Computes `SHA-256` hashes and byte sizes in memory without writing or executing payloads on disk.
- **OPSEC by Default:** Automatically derives victim mailbox addresses and usernames from `Delivered-To`, `Envelope-To`, `X-Original-Sender`, and `To` headers to replace PII with `[REDACTED_EMAIL]` and `[REDACTED_USER]`—including inside report keys and URL query parameters—and defangs all IoCs (`hxxp`, `[.]`).

---

## ▪️ Usage

Run from the repository root (requires **Python 3.10+**, no `pip install` needed):

```bash
# Default mode: defanged IoCs + automatic victim PII redaction
python automation/triage.py

# Local analysis only: preserve clickable URLs and raw IPs/emails
python automation/triage.py --raw

# Disable automatic PII redaction (local investigation only)
python automation/triage.py --no-redact
```
### Optional Custom Redaction List
To redact additional local aliases, domains, or recipient strings without hardcoding PII into source control, create a gitignored file at `automation/redactions.txt` (one term per line; lines starting with `#` are ignored):

```text
# Local-only redaction terms (never commit this file)
personal.alias@example.com
my_username
```

---

## ▪️ Output Schema

Reports are written to `artifacts/triage_report_YYYYMMDD_HHMMSS.json` (gitignored to prevent accidental PII exposure). See [`artifacts/triage_report.example.json`](../artifacts/triage_report.example.json) for a full sanitised sample.

| Field | Description |
| :--- | :--- |
| **`metadata`** | Sanitised core headers (`Subject`, `From`, `Reply-To`, `To`, `Date`, `Return-Path`, `Message-ID`). |
| **`anomalies`** | List of structural, header-spoofing, and MIME evasion indicators detected during parsing. |
| **`attachments`** | Array of attachment objects containing `filename`, `content_type`, `size_bytes`, and `sha256`. |
| **`iocs`** | Deduplicated, sorted lists of public `ipv4` addresses, `urls`, and `emails`. |

---

#
> **Author:** Magda Dominguez  
> **Focus:** Blue Team Operations | SOC Investigations | Logistics-to-SOC Analytical Mindset  
>
> [![LinkedIn](https://img.shields.io/badge/Connect-LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white&labelColor=111827)](https://www.linkedin.com/in/magda-d-infosec) [![GitHub](https://img.shields.io/badge/Portfolio-GitHub-1A1B27?style=flat-square&logo=github&logoColor=white&labelColor=111827)](https://github.com/magda-uk)