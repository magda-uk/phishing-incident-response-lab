# Threat Intelligence Brief: Multi-Campaign Clustering & Cloud/MIME Evasion Patterns
![Type: Campaign Clustering](https://img.shields.io/badge/Type-Campaign_Clustering-4B0082?style=flat-square&labelColor=000000)
![Status: Active Tracking](https://img.shields.io/badge/Status-Active_Tracking-28a745?style=flat-square&labelColor=000000)
![Primary TTP: GCS and Redirect Abuse](https://img.shields.io/badge/Primary_TTP-GCS_%26_Redirect_Abuse-1a0066?style=flat-square&labelColor=000000)
![MITRE ATT&CK: T1583.006 and T1566.002](https://img.shields.io/badge/MITRE_ATT%26CK-T1583.006_%26_T1566.002-4A0028?style=flat-square&labelColor=000000)

## ◼️ Executive Summary

Bulk triage across the real-world `.eml` samples collected in this laboratory (`automation/triage.py`) reveals that seemingly unrelated brand lures ranging from Spanish retail and IPTV streaming to UK healthcare and TV licensing.Frequently reuse **shared delivery infrastructure, identical MIME parser anomalies, and repeatable tracking templates**.

Rather than treating each email as an isolated alert, this brief clusters the lab's observed activity into **three evidence-backed infrastructure/TTP clusters**, highlights **cross-case evasion overlaps**, and documents an **emerging Nov–Dec 2026 Spam-folder wave** exhibiting cross-brand template recycling (including a Spanish insurer lure carrying a recycled *Medicare Kit* subject line).

> **Analytical Standard:** Links are graded using explicit confidence qualifiers. Shared commodity evasion tactics alone (e.g., abusing `storage[.]googleapis[.]com` or bogus MIME headers) indicate *playbook overlap*, whereas identical header quirks, shared buckets, and matching tracking encodings support *campaign or framework clustering*.

---

## ◼️ Cluster Map (High-Level Overview)

```mermaid
%%{init: {
  "theme": "base",
  "themeVariables": {
    "background": "#000000",
    "primaryColor": "#000000",
    "primaryTextColor": "#ffffff",
    "primaryBorderColor": "#6f42c1",
    "secondaryColor": "#111827",
    "secondaryTextColor": "#ffffff",
    "tertiaryColor": "#0d1117",
    "tertiaryTextColor": "#ffffff",
    "textColor": "#ffffff",
    "lineColor": "#8b949e",
    "edgeLabelBackground": "#111827"
  }
}}%%
flowchart LR
    subgraph C1["Cluster 1: 8bit+ Bulk-Mailer Kit"]
        M1["Mercadona Foodbox<br/>14 Oct 2026"]
        T1["TREXIPTV (ES)<br/>26 Oct 2026"]
    end

    subgraph C2["Cluster 2: adb23topofferwww GCS Bucket"]
        M2["Mercadona Evasion Case"]
        N1["NHS / Medicare Kit"]
        BD["Boots / Dior Samples<br/>(verify local refs)"]
    end

    subgraph C3["Cluster 3: share.google Redirector"]
        TV1["TV Licensing Wave 1<br/>01 Oct 2026 (.shop)"]
        TV2["TV Licensing Wave 2<br/>02 Oct 2026 (.edu.co + SES)"]
    end

    subgraph P["Pending Triage (Spam Folder Leads)"]
        SP["DHL® / Adeslas® / El Corte Inglés®<br/>TREXIPTV (FR) / Mercadona<br/>(28 Nov – 26 Dec 2026)"]
    end

    M1 -- "8bit+ / Return-Path ID / GCS # pattern" --> T1
    M2 -- "Shared bucket + DGA + Base64 #?Z289" --> N1
    N1 -. "Verify local artefacts" .- BD
    TV1 -- "24h infra escalation -> same redirector" --> TV2
    N1 -. "Adeslas® 19 Dec subject collision<br/>('¡Tu Kit Medicare')" .-> SP
    T1 -. "TREXIPTV (FR) 22 Dec<br/>(pending .eml)" .-> SP

    classDef nodeDark fill:#000000,stroke:#6f42c1,stroke-width:1.5px,color:#ffffff;
    classDef nodePending fill:#000000,stroke:#9e2a5c,stroke-width:1.5px,stroke-dasharray: 4 3,color:#f3f4f6;

    class M1,T1,M2,N1,BD,TV1,TV2 nodeDark;
    class SP nodePending;

    style C1 fill:#0d1117,stroke:#6f42c1,stroke-width:1.5px,color:#ffffff
    style C2 fill:#0d1117,stroke:#6f42c1,stroke-width:1.5px,color:#ffffff
    style C3 fill:#0d1117,stroke:#6f42c1,stroke-width:1.5px,color:#ffffff
    style P fill:#1a0710,stroke:#4A0028,stroke-width:2px,color:#f3f4f6
```

---

## ◼️ Cluster 1: The `8bit+` Bulk-Mailer Framework (Moderate–High Confidence)

**Linked Cases:** [Mercadona Brand Impersonation](../cases/mercadona-phishing-evasion/README.md) (*Foodbox* wave, `14 Oct 2026`) & [TREXIPTV Cloud Infrastructure Abuse](../cases/trexiptv-cloud-infrastructure-abuse/README.md) (`26 Oct 2026`).

| Shared Fingerprint | Mercadona Foodbox (`14 Oct 2026`) | TREXIPTV (`26 Oct 2026`) |
| :--- | :--- | :--- |
| **Originating IPv4** | `141[.]94[.]247[.]208` *(ASN pending WHOIS/AbuseIPDB confirmation)* | `141[.]95[.]160[.]209` (`vps-c94f47f7.vps.ovh.net`) |
| **`Content-Transfer-Encoding`** | `8bit+` *(non-standard header quirk)* | `8bit+` *(non-standard header quirk)* |
| **`Return-Path` Pattern** | `372-332273@lkgame-auto[.]com` | `2141-284045@utraluxaccess[.]uk[.]com` |
| **GCS `#` Fragment Format** | `...owwm`**`372`**`FBEETYGWFTJCMSY`**`332273`**`SQCE...` | `...kzhm`**`2141`**`EHZEIWOIEAHTRHY`**`284045`**`LORI...` |
| **`Message-ID` Style** | `@convertkit-mail2.com` *(ESP lookalike)* | `javamail.tomcat@pdr8-services-05v.prod.g5gd4xsbtv[.]org` |
| **Distinctive Evasion** | `X-Google-Sender-Delegation` header | `multipart/report` bounce spoofing, `TLS 1.0`, corrupted `Date` & HELO |

**Assessment:** The exact convergence of a rare non-standard header (`8bit+`), identical `<list_id>-<contact_id>` bounce syntax, and matching GCS `#` fragment encoding (embedding both numeric IDs separated by 15 uppercase letters) across adjacent `141.94.x.x` / `141.95.x.x` IP space points with **moderate-to-high confidence** to the same bulk-mailing or affiliate framework—even though the brand lure, language, and decoy headers rotate between sends.

---

## ◼️ Cluster 2: Shared `adb23topofferwww` GCS Bucket (Moderate–High Confidence)

**Linked Cases:** [Mercadona Brand Impersonation](../cases/mercadona-phishing-evasion/README.md), [NHS / Medicare Credential Harvesting](../cases/nhs-medicare-credential-harvesting/README.md), and additional retail lures noted during bulk triage *(Boots / Dior: exact filenames and timestamps pending local cross-check before adding verbatim IoCs)*.

- **Shared Payload Bucket:** Samples reference `storage[.]googleapis[.]com/adb23topofferwww/`, indicating centralised payload staging across multiple brand personas.
- **Sender & Bounce Pattern:** Randomised sender domains using `.fr` and `.us` TLDs paired with DGA-style `Return-Path` routing.
- **Tracking Scheme:** Client-side URL fragment/query obfuscation using a consistent Base64 prefix (`#?Z289...`) alongside HTML padding / Bayesian poisoning to skew content-based spam scoring.

**Assessment:** Hosting unrelated lures (supermarket rewards, NHS/Medicare kits, and retail offers) inside a single named GCS bucket strongly supports **shared operator staging** or a single Phishing-as-a-Service (PhaaS) delivery pipeline.

---

## ◼️ Cluster 3: `google[.]com/share.google` Redirector Chain (Moderate–High Confidence)

**Linked Case:** [TV Licensing Phishing via Compromised EDU & Amazon SES](../cases/TV%20Licensing%20Phishing%20via%20Amazon/README.md) (Wave 1 & Wave 2).

| Attribute | Wave 1 (`01 Oct 2026`) | Wave 2 (`02 Oct 2026`) |
| :--- | :--- | :--- |
| **Sender Infrastructure** | `TVLICENSING5157516@qvlcmjyq[.]ozbt[.]shop` (`193[.]123[.]70[.]31`) | `Info_sikie@unal[.]edu[.]co` via Amazon SES (`54[.]240[.]48[.]25`) |
| **Redirect Mechanism** | `hxxps://www[.]google[.]com/share.google?q=LCj5MONnPsmH4ubaq` | `hxxps://google[.]com/share.google?q=cO0RuwC4PCFWTWCgU?email=[REDACTED_EMAIL]&case=715532` |
| **Key Shift** | Disposable `.shop` sender | Compromised `.edu.co` mailbox + trusted ESP (`amazonses[.]com`) |

**Assessment:** Despite rotating completely from disposable infrastructure to a hijacked university account relayed via Amazon SES within ~24 hours, both waves rely on the same trusted-domain Google Share redirector—illustrating **layered reputation hijacking** (`.edu` + Amazon SES + `google[.]com`).

---

## ◼️ Cross-Case Evasion Overlaps (Playbook Indicators)

Other documented cases share notable *tactical* overlaps with the clusters above. These overlaps are useful for detection engineering, even where attribution to the same operator remains **unconfirmed**:

- **`storage[.]googleapis[.]com` + "Unsubscribe" Double-Trap:** Observed in both **TREXIPTV** (`/26082026/sportivaonlinexyz.html`) and **[Cloud Storage Billing Phishing](../cases/cloud-storage-billing-phishing/README.md)** (`manesiwd/`).
- **Forged `X-Google-Sender-Delegation`:** Observed in **Mercadona Foodbox** (Cluster 1) and **Cloud Storage Billing Phishing** (`sb043` → `sb044`), alongside non-standard `Content-Transfer-Encoding` manipulation.
- **DMARC & Authentication Bypass Variants:** Ranges from non-existent TLDs (`.lvn` / `.gxq` in *Cloud Storage Billing*) and authenticated attacker domains (`filmfestivalsdays[.]com` in **[Motor Finance Review](../cases/motor-finance-mime-evasion/README.md)**) to enterprise connector abuse (**[SoftSeal / ADV260002](./softseal-m365-auth-bypass.md)**)—reinforcing that `SPF/DKIM/DMARC = pass` alone cannot classify a message as benign.

---

## ◼️ Emerging Lead: Nov–Dec 2026 Spam-Folder Activity *(Pending `.eml` Extraction)*

Observation of the test inbox's Spam folder between **28 Nov and 26 Dec 2026** shows persistent targeting of the same recipient handle (`[REDACTED_USER]`) using **Display Name trademark symbols (`®`)**, **letter-spacing obfuscation**, and **brand/language rotation**:

| Received Date | Display Brand | Observed Subject Pattern *(Redacted)* | Clustering Relevance |
| :--- | :--- | :--- | :--- |
| `28 Nov – 5 Dec 2026` | `Mercadona` / `MERCADONA®` | `[REDACTED_USER] ... Felicidades! Tu Caja ...` / `Última oportunidad` | Continues Mercadona lure rotation *(28 Nov sample nears 30-day Gmail auto-delete)*. |
| `18 & 21 Dec 2026` | `Adeslas®` | `[REDACTED_USER] - Has sido seleccionado...` | Spanish health-insurer brand rotation. |
| `19 Dec 2026` | `Adeslas®` | `Re: ( [REDACTED_USER] ) ¡Tu Kit Medicare ...` | **High-signal template collision:** mixes Spanish insurer *Adeslas®* with the *Medicare Kit* lure seen in Cluster 2. |
| `19 Dec 2026` | `El Corte Inglés ®'` | `[REDACTED_USER] - Has ganado un Calend...` | Seasonal Spanish retail lure. |
| `22 Dec 2026` | `T R E X IPTV®` | `[REDACTED_USER] - Tout votre divertissem...` | Same IPTV brand as Cluster 1, pivoting to **French** with spaced-out Display Name. |
| `23 & 26 Dec 2026` | `DHL®` | `[REDACTED_USER], no se pudo entregar su ...` | Pivot to parcel-delivery failure lure in Spanish. |

*Next Investigative Step:* Export raw `.eml` files from these messages before Gmail's 30-day auto-purge and run `automation/triage.py` to test whether they match **Cluster 1** (`8bit+` + `Return-Path` ID format), **Cluster 2** (`adb23topofferwww` + `#?Z289`), or newly rotated infrastructure.

---

## ◼️ MITRE ATT&CK Summary (Cross-Cluster)

| Tactic | Technique | ID | Observed Across |
| :--- | :--- | :--- | :--- |
| Resource Development | Acquire Infrastructure: Web Services | [T1583.006](https://attack.mitre.org/techniques/T1583/006/) | Clusters 1, 2, 3 & *Cloud Storage Billing* (`storage[.]googleapis[.]com`, Amazon SES, `share.google`) |
| Resource Development | Compromise Accounts: Email Accounts | [T1586.002](https://attack.mitre.org/techniques/T1586/002/) | Cluster 3 Wave 2 (`unal[.]edu[.]co`) |
| Initial Access | Phishing: Spearphishing Link | [T1566.002](https://attack.mitre.org/techniques/T1566/002/) | All three clusters |
| Defense Evasion | Obfuscated Files or Information | [T1027](https://attack.mitre.org/techniques/T1027/) | Cluster 1 (`8bit+`, decoy body), Cluster 2 (Bayesian padding, Base64) |
| Defense Evasion | Masquerading | [T1036](https://attack.mitre.org/techniques/T1036/) | Cluster 1 (`multipart/report`), Nov–Dec wave (`®` symbols, spaced brand names) |

---

## ◼️ Detection & Hunting Ideas (Behavioural, Not Just Static IoCs)

Because attacker domains, sending IPs, and buckets rotate rapidly, durable SOC detections should target **structural quirks and delivery behaviours**:

```text
1. Malformed MIME / Header Transport Rule (Cluster 1):
   Header "Content-Transfer-Encoding" matches regex: ^(8bit|7bit|base64|quoted-printable)[^a-zA-Z0-9\s]
   -> Catches "8bit+" and similar non-standard encoding anomalies.

2. Shared Cloud Storage Phishing Pattern (Clusters 1 & 2):
   URL host == "storage.googleapis.com"
   AND path matches: /\d{8}/[a-z0-9_-]+\.html(#|$)
   -> Flag for time-of-click sandbox detonation rather than blocking the root domain globally.

3. Trusted Redirector Abuse (Cluster 3):
   URL matches: ^https?://(www\.)?google\.com/share\.google\?q=
   -> Follow redirect chain in isolated sandbox; quarantine if query string injects victim email (?email=).

4. Cross-Header Spoofing & Auth-Independent Triage:
   - Flag external mail carrying "X-Google-Sender-Delegation" from non-Google relays.
   - Flag Display Names containing high-risk brands + "®" or letter-spacing (e.g., T R E X) when envelope domain mismatches official brand domains.
   - Pair email filtering with Phishing-Resistant MFA (FIDO2 / WebAuthn / Passkeys) so stolen credentials fail at sign-in.
```

---

## ◼️ Open Enrichment Tasks
- Confirm ASN and AbuseIPDB reputation for `141[.]94[.]247[.]208` via [`threat-intel-extractor`](https://github.com/magda-uk/threat-intel-extractor) to verify whether Cluster 1 operates entirely within OVHcloud IP space.
- Cross-check local Boots/Dior `.eml` artefacts against `storage[.]googleapis[.]com/adb23topofferwww/` before publishing any additional IoCs in Cluster 2.
- Archive and triage the Dec 2026 **Adeslas® / Medicare**, **TREXIPTV (FR)**, and **DHL®** `.eml` files locally prior to automatic Spam expiry.

---
> **Author:** Magda Dominguez  
> **Focus:** Blue Team Operations | SOC Investigations | Logistics-to-SOC Analytical Mindset  
> 
> [![LinkedIn](https://img.shields.io/badge/Connect-LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white&labelColor=111827)]([https://www.linkedin.com/in/magda-d-infosec](https://www.linkedin.com/in/magda-d-infosec)) [![GitHub](https://img.shields.io/badge/Portfolio-GitHub-1A1B27?style=flat-square&logo=github&logoColor=white&labelColor=111827)](https://github.com/magda-uk)