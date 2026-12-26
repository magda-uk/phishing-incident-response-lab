# Threat Intelligence Brief: Multi-Campaign Clustering & Cloud/MIME Evasion Patterns
![Type: Campaign Clustering](https://img.shields.io/badge/Type-Campaign_Clustering-4B0082?style=flat-square&labelColor=000000)
![Status: Active Tracking](https://img.shields.io/badge/Status-Active_Tracking-28a745?style=flat-square&labelColor=000000)
![Primary TTP: GCS and Redirect Abuse](https://img.shields.io/badge/Primary_TTP-GCS_%26_Redirect_Abuse-1a0066?style=flat-square&labelColor=000000)
![MITRE ATT&CK: T1583.006 and T1566.002](https://img.shields.io/badge/MITRE_ATT%26CK-T1583.006_%26_T1566.002-4A0028?style=flat-square&labelColor=000000)

## ◼️ Executive Summary

Bulk triage across the real-world `.eml` samples collected in this laboratory (`automation/triage.py`) reveals that seemingly unrelated brand lures-ranging from Spanish retail and IPTV streaming to UK healthcare and TV licensing-frequently reuse **shared delivery infrastructure, identical MIME parser anomalies, and repeatable tracking templates**.

Rather than treating each email as an isolated alert, this brief consolidates the lab's observed activity into **three evidence-backed infrastructure/TTP clusters**, highlights **cross-case evasion overlaps**, and integrates the **Nov–Dec 2026 Spam-folder triage** confirming cross-brand template recycling across Cluster 1 (9 samples) and Cluster 2 (6 samples, including a Spanish insurer lure carrying a recycled *Medicare Kit* subject line).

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
    subgraph C1["Cluster 1: 8bit+ Bulk-Mailer Kit (High Confidence · 9 Samples)"]
        M1["Mercadona Foodbox & Fidelidad<br/>14 Oct & 28 Nov 2026<br/>(convertkit-mail2 + xacto/)"]
        T1["TREXIPTV (ES) & Mercadona Caja<br/>26 Oct & 05 Dec 2026<br/>(ID: 2141-284045)"]
        AE["Adeslas & El Corte Inglés<br/>18–21 Dec 2026<br/>(ahsandomainhelp/ + dmnusfclick/)"]
        T2["ＴＲＥＸIPTV® (FR)<br/>22 Dec 2026<br/>(0 anomalies · ID: 2141-284045)"]
        DHL["DHL® (Bridge)<br/>23 Dec 2026<br/>(pdr8-services-05v + Delegation + 8bit+)"]
    end

    subgraph C2["Cluster 2: s3=GLB Affiliate Kit & adb23topofferwww (High Confidence · 6 Samples)"]
        N1["NHS / Medicare Kit<br/>28 Sep 2026<br/>(usbeach26/ · s2=121705580)"]
        M2["Mercadona W1, W2 & W3<br/>03 Oct, 09 Oct & 02 Dec 2026<br/>(adb23topofferwww · s2=89814222)"]
        BD["Boots / Dior (Bridge)<br/>07 Nov 2026<br/>(adb23topofferwww + imgur · s2=121766046)"]
        AD["Adeslas Medicare Kit<br/>19 Dec 2026<br/>(localbuckismod1/ · s2=89814222)"]
    end

    subgraph C3["Cluster 3: share.google Redirector (Moderate–High Confidence)"]
        TV1["TV Licensing Wave 1<br/>01 Oct 2026 (.shop)"]
        TV2["TV Licensing Wave 2<br/>02 Oct 2026 (.edu.co + Amazon SES)"]
    end

    M1 -- "Delegation + 8bit+" --> DHL
    DHL -- "pdr8-services-05v + 8bit+" --> T1
    T1 -- "ID 2141-284045 + dmnusfclick/" --> AE
    AE -- "ahsandomainhelp/ + ID 2141-284045" --> T2

    N1 -- "usbeach26/ reused in W3" --> M2
    M2 -- "adb23topofferwww + s3=GLB" --> BD
    BD -- "imgur + SMTPIN_ADDED_MISSING" --> N1
    M2 -- "Same victim ID s2=89814222" --> AD

    TV1 -- "24h infra escalation -> same redirector" --> TV2

    classDef nodeDark fill:#000000,stroke:#6f42c1,stroke-width:1.5px,color:#ffffff;
    classDef nodeBridge fill:#1a0710,stroke:#9e2a5c,stroke-width:1.5px,color:#f3f4f6;

    class M1,T1,AE,T2,N1,M2,AD,TV1,TV2 nodeDark;
    class DHL,BD nodeBridge;

    style C1 fill:#0d1117,stroke:#6f42c1,stroke-width:1.5px,color:#ffffff
    style C2 fill:#0d1117,stroke:#6f42c1,stroke-width:1.5px,color:#ffffff
    style C3 fill:#0d1117,stroke:#6f42c1,stroke-width:1.5px,color:#ffffff
```

---
## ◼️ Cluster 1: The `8bit+` Bulk-Mailer Framework (High Confidence · 9 Samples)

**Linked Cases & Samples:** [Mercadona Brand Impersonation](../cases/mercadona-phishing-evasion/README.md) (*Foodbox* `14 Oct`, *Fidelidad* `28 Nov`, *Caja* `05 Dec`), [TREXIPTV Cloud Infrastructure Abuse](../cases/trexiptv-cloud-infrastructure-abuse/README.md) (`26 Oct`), and local Nov–Dec `.eml` triage exports (**Adeslas** `18 & 21 Dec`, **El Corte Inglés** `19 Dec`, **ＴＲＥＸIPTV® FR** `22 Dec`, and **DHL®** `23 Dec`).

| Sample (`Date`) | Originating IPv4 | `Return-Path` ID | `Message-ID` / Evasion Notes | GCS Paths (`#4` CTA / `#5` Opt-Out) |
| :--- | :--- | :--- | :--- | :--- |
| **Mercadona Foodbox** (`14 Oct 2026`) | `141[.]94[.]247[.]208` (`AS16276`, OVH SAS, FR · VT `1` susp) | `372-332273` | `@convertkit-mail2.com` · `Delegation` + `8bit+` | `xacto/storage.datavero.htm` |
| **TREXIPTV (ES)** (`26 Oct 2026`) | `141[.]95[.]160[.]209` | `2141-284045` | `javamail.tomcat@pdr8-services-05v...` · `8bit+` | `25102026/172949190.html` / `26082026/sportivaonlinexyz.html` |
| **Mercadona Fidelidad** (`28 Nov 2026`) | `51[.]195[.]117[.]97` | `593-317459` | `@convertkit-mail2.com` · `Delegation` + `8bit+` | `xacto/storage.datavero.htm` |
| **Mercadona Caja** (`05 Dec 2026`) | `45[.]148[.]103[.]43` | `2141-284045` | `javamail.tomcat@pdr8-services-05v...` · `8bit+` | `dmnusfclick/fotografasvestuvemsshop.html` / `dmnusfclick.html` |
| **Adeslas Kit Médico** (`18 Dec 2026`) | `178[.]63[.]237[.]151` | `2141-284045` | `javamail.tomcat@pdr8-services-05v...` · `8bit+` | `ahsandomainhelp/ahsandomainhelp.html` / `dmnusfclick.html` |
| **El Corte Inglés** (`19 Dec 2026`) | `178[.]104[.]185[.]22` | `2141-284045` | `javamail.tomcat@pdr8-services-05v...` · `8bit+` | `ahsandomainhelp/ahsandomainhelp.html` / `dmnusfclick.html` |
| **Adeslas Kit Médico** (`21 Dec 2026`) | `178[.]63[.]237[.]151` | `2141-284045` | `javamail.tomcat@pdr8-services-05v...` · `8bit+` | `ahsandomainhelp/ahsandomainhelp.html` / `dmnusfclick.html` |
| **ＴＲＥＸIPTV® (FR)** (`22 Dec 2026`) | `91[.]107[.]214[.]207` | `2141-284045` | `SMTPIN_ADDED_MISSING` · `0` anomalies (fullwidth `From`) | `ahsandomainhelp/ahsandomainhelp.html` / `hsnstorg/31102026vtpi.html` |
| **DHL® (Bridge)** (`23 Dec 2026`) | `45[.]82[.]13[.]142` | `1183-46136` | `javamail.tomcat@pdr8-services-05v...` · `Delegation` + `8bit+` | `sisomalis/Spain.html` / `cocodrillo/thannina.html` |

**Assessment:** Nine samples across five brands and two languages converge on the same mailer kit—reusing recipient ID `2141-284045` across *TREXIPTV (ES/FR)*, *Mercadona*, *Adeslas*, and *El Corte Inglés*, sharing GCS staging buckets (`ahsandomainhelp/`, `dmnusfclick/`, `xacto/`), and bridging the `convertkit-mail2.com` + `Delegation` + `8bit+` branch with the `pdr8-services-05v` branch via **DHL®**.

---

## ◼️ Cluster 2: `s3=GLB` Affiliate Kit & `adb23topofferwww` GCS Bucket (High Confidence)

**Linked Cases & Samples:** [Mercadona Brand Impersonation](../cases/mercadona-phishing-evasion/README.md) (`03 & 09 Oct 2026`), [NHS / Medicare Credential Harvesting](../cases/nhs-medicare-credential-harvesting/README.md) (`28 Sep 2026`), and local triage sample **Boots Beauty / Dior Advent Calendar** (`07 Nov 2026`).

| Sample (`Date`) | Originating IPv4 | GCS Asset / Payload Path | Decoded `#?` Base64 Tracking String |
| :--- | :--- | :--- | :--- |
| **NHS / Medicare** (`28 Sep 2026`) | `78[.]47[.]200[.]105` | `usbeach26/USbeach26sales.html` *(+ `imgur[.]com`)* | `go=1&s1=2378548&s2=121705580&s3=GLB` *(and `go=2`)* |
| **Mercadona W1** (`03 Oct 2026`) | `46[.]224[.]34[.]207` | `adb23topofferwww/product.webp` → `salesflow25/eranewmar.html` | `go=1&s1=2382743&s2=89814222&s3=GLB` |
| **Mercadona W2** (`09 Oct 2026`) | `91[.]107[.]248[.]62` | `adb23topofferwww/product.webp` → `salesflow25/eranewmar.html` | `go=1&s1=2388476&s2=89814222&s3=GLB` |
| **Boots / Dior** (`07 Nov 2026`) | `54[.]37[.]235[.]3` | `adb23topofferwww/product%20(1).webp` → `ustrac26/dealustrac2627.html` *(+ `imgur[.]com`)* | `go=1&s1=2416901&s2=121766046&s3=GLB` *(and `go=2`)* |

- **Bridge Sample:** The **Boots / Dior** email directly bridges the Spanish and UK lures—reusing the `adb23topofferwww` GCS asset bucket from *Mercadona* alongside the `imgur[.]com` hosting, missing `Message-ID` (`SMTPIN_ADDED_MISSING`), and dual `go=1` / `go=2` links seen in *NHS / Medicare*.
- **Consistent Infrastructure Pattern:** Every sample pairs a randomised `.fr` or `.us` sender address with a multi-level DGA `Return-Path` (`return<5-digits>@...`), sequential `s1` campaign IDs, and the shared `s3=GLB` affiliate tag.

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


### 1. Malformed MIME / Header Transport Rule (Cluster 1):
   `Header "Content-Transfer-Encoding"` matches regex: `^(8bit|7bit|base64|quoted-printable)[^a-zA-Z0-9\s]`
   -> Catches "8bit+" and similar non-standard encoding anomalies.
   

### 2. Shared Cloud Storage Phishing Pattern (Clusters 1 & 2):
   `URL host == "storage.googleapis.com"`
   AND `path matches: /\d{8}/[a-z0-9_-]+\.html(#|$)`
   -> Flag for time-of-click sandbox detonation rather than blocking the root domain globally.

### 3. Trusted Redirector Abuse (Cluster 3):
   `URL matches: ^https?://(www\.)?google\.com/share\.google\?q=`
   -> Follow redirect chain in isolated sandbox; quarantine if query string injects victim email `(?email=)`.

### 4. Cross-Header Spoofing & Auth-Independent Triage:
   - Flag external mail carrying `"X-Google-Sender-Delegation"` from non-Google relays.
   - Flag Display Names containing high-risk brands + `"®"` or letter-spacing `(e.g., T R E X)` when envelope domain mismatches official brand domains.
   - Pair email filtering with Phishing-Resistant MFA `(FIDO2 / WebAuthn / Passkeys)` so stolen credentials fail at sign-in.


---
## ◼️ Open Enrichment Tasks
- Cross-brand December `.eml` exports: Adeslas, El Corte Inglés, French TREXIPTV, and DHL, as well as the Boots/Dior bridge sample have now been ingested and mapped into Clusters 1 and 2.
- Enrichment completed for **18 IPs** via [`threat-intel-extractor`](https://github.com/magda-uk/threat-intel-extractor) (`triage_report.csv`): confirmed `141[.]94[.]247[.]208` as **OVH SAS (`AS16276`, FR)** and mapped recurring hosting across **Hetzner (`AS24940`, 8 IPs)**, **OVH SAS (`AS16276`, 3 IPs)**, and **Global Connectivity Solutions LLP (`AS215540`, 2 IPs: CA/NL)**.
- Deduplicate the local `raw_emails/` copy of the `23 Dec 2026` DHL sample (`- Copy.eml`) and optionally triage any remaining `26 Dec 2026` DHL arrival if needed for timeline completeness.

---
> **Author:** Magda Dominguez  
> **Focus:** Blue Team Operations | SOC Investigations | Logistics-to-SOC Analytical Mindset  
> 
> [![LinkedIn](https://img.shields.io/badge/Connect-LinkedIn-0A66C2?style=flat-square&logo=linkedin&logoColor=white&labelColor=111827)](https://www.linkedin.com/in/magda-d-infosec) [![GitHub](https://img.shields.io/badge/Portfolio-GitHub-1A1B27?style=flat-square&logo=github&logoColor=white&labelColor=111827)](https://github.com/magda-uk)