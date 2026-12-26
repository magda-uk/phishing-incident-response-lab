# Case Study: Client-Side Credential Harvester Analysis (HTML/JS & AppSec Defences)

<p align="left">
  <img src="https://img.shields.io/badge/Severity-High-red?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Type-Simulated_AppSec_Lab-4B0082?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/Focus-Blue_Team_%2B_AppSec-0052CC?style=flat-square&labelColor=black">
  <img src="https://img.shields.io/badge/MITRE_ATT%26CK-T1056.003_(Web_Portal_Capture)-orange?style=flat-square&labelColor=black">
</p>

## 🔸 Executive Summary

While email triage stops malicious lures at the inbox, understanding what happens *after* a victim clicks a link is essential for both SOC analysts and application security teams. This simulated case analyses the client-side JavaScript behind a cloned login portal targeting developer accounts (e.g., `github.com.example-login[.]invalid`).

Static inspection reveals how the fraudulent form intercepts plaintext credentials via an asynchronous `POST` request to an external attacker-controlled endpoint, suppresses errors, and silently redirects the user to the genuine login page—leaving the victim unaware that theft has occurred.

- **📄 Raw Artefact:** [View Defanged JavaScript Sample](./artifacts/fake-login-snippet.js)

---

## 🔸 Static Code Analysis: Legitimate vs. Malicious Login Flow

The visual HTML/CSS of a cloned login page is often identical to the legitimate brand. The security boundary lies in **where the client transmits the authentication payload**:

| Characteristic | Legitimate Login Flow | Phishing Harvester (`fake-login-snippet.js`) |
| :--- | :--- | :--- |
| **Target Endpoint** | Same-origin backend (e.g., `fetch("/api/login")`) | Hardcoded external attacker server (`collector.example-login[.]invalid`) |
| **Error Handling** | Displays authentication feedback to user | Empty `catch` block suppresses network errors to maintain stealth |
| **Post-Submit Action** | Validates hash, issues `HttpOnly`/`Secure` session cookie | Forces `window.location.href` redirect to legitimate portal (`?error=session_expired`) |
| **Collected Telemetry** | Credentials required for auth only | Plaintext credentials + `navigator.userAgent` + timestamp for replay/credential stuffing |

### Key Analytical Note: The HTTPS Padlock Myth
Phishing pages frequently display a valid **HTTPS padlock**. Free automated Certificate Authorities allow threat actors to issue legitimate TLS certificates for lookalike domains within minutes. **HTTPS only guarantees encryption in transit—not domain trustworthiness.** On a phishing site, TLS merely ensures stolen credentials are encrypted on their way to the attacker's database.

---

## 🔸 Extracted Indicators of Compromise (IOCs)

| Type | Indicator (Defanged) | Context / Behaviour | Risk |
| :--- | :--- | :--- | :--- |
| **Lookalike Subdomain** | `github.com.example-login[.]invalid` | Brand keyword placed in subdomain; root domain belongs to attacker. | **High** |
| **Exfiltration URL** | `hxxps://collector.example-login[.]invalid/api/v1/harvest` | External `POST` destination receiving plaintext JSON credentials. | **High** |
| **Redirect Bait** | `https://github.com/login?error=session_expired` | Legitimate URL used post-harvest to rationalise a second login prompt. | **Low (Context)** |

---

## 🔸 SOC Response vs. AppSec Architectural Defences

Mitigating credential harvesting requires combining rapid incident response with resilient application design:

### 1. Immediate SOC Containment (If Credentials Were Submitted)
- [x] **Revoke Active Sessions:** Terminate all refresh tokens and active sessions immediately.
- [x] **Force Credential Rotation:** Reset the compromised password and audit for password reuse across corporate portals, email, and cloud accounts.
- [x] **Audit API Keys & Repositories:** Check for newly created Personal Access Tokens (PATs), SSH keys, or unauthorised repository/code modifications.
- [x] **Block Infrastructure:** Sinkhole the lookalike root domain (`example-login[.]invalid`) at DNS/proxy level and hunt SIEM proxy logs for other users who sent `POST` requests to the same endpoint.

### 2. AppSec & Developer Hardening (Preventive Controls)
- **Phishing-Resistant MFA:** Replace SMS OTP and basic push notifications (vulnerable to interception and MFA fatigue) with **FIDO2 / WebAuthn / Passkeys**, which cryptographically bind authentication to the genuine origin domain—rendering cloned domains unable to replay credentials.
- **Prevent Open Redirects:** Strictly validate post-login and password-reset redirect parameters against an internal domain allowlist so legitimate URLs cannot be abused as redirectors to phishing clones.
- **Hardened Authentication Endpoints:** Enforce aggressive **rate limiting** against credential stuffing, hash passwords with salted **Argon2** or **bcrypt**, and protect session tokens using `HttpOnly`, `Secure`, and `SameSite` cookie flags.
- **Email Authentication Chain:** Enforce **SPF, DKIM, and DMARC (`p=reject`)** to reduce direct domain spoofing alongside domain monitoring for lookalike registrations.

---

## 🔸 References

- **freeCodeCamp:** [*How Phishing Attacks Actually Work (And How Developers Can Spot Them)*](https://www.freecodecamp.org/news/) by Reetain Raina (24 Nov 2026)
- **MITRE ATT&CK:** [T1056.003 – Input Capture: Web Portal Capture](https://attack.mitre.org/techniques/T1056/003/)
- **NIST:** Phishing-Resistant Authentication & Email Security Guidance

---


> **Author:** Magda Dominguez  
> **Focus:** Blue Team Operations | SOC Investigations | Logistics-to-SOC Analytical Mindset  
> 
> [![LinkedIn](https://img.shields.io/badge/Connect-LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white&labelColor=111827)](https://www.linkedin.com/in/magda-d-infosec) [![GitHub](https://img.shields.io/badge/Portfolio-GitHub-1A1B27?style=flat-square&logo=github&logoColor=white&labelColor=111827)](https://github.com/magda-uk)