# 📡 Threat Intelligence Briefs

Concise technical analyses of emerging email evasion techniques, cloud mail-relay abuses, and vendor security advisories relevant to Tier 1/2 SOC triage.

- **[SoftSeal: M365 Email Authentication Bypass (ADV260002)](./softseal-m365-auth-bypass.md)**  *Dec 2026* | Guardio Labs disclosure covering `HybridOnPrem` connector abuse, SPF/DMARC/ARC bypass mechanics, and forensic header hunting clues.

- **[Multi-Campaign Clustering: GCS, `8bit+` Mailer Kit & Redirector Abuse](./campaign-clustering-gcs-evasion.md)** ![Topic: Campaign Clustering](https://img.shields.io/badge/Topic-Campaign_Clustering-4B0082?style=flat-square&labelColor=000000)

  Cross-case CTI brief correlating bulk-triaged samples into three clusters: the `8bit+`/OVH kit (*Mercadona Foodbox* + *TREXIPTV*), the shared `adb23topofferwww` GCS bucket (*Mercadona* + *NHS/Medicare*), and the `share.google` redirector chain (*TV Licensing* Waves 1 & 2)plus emerging Nov–Dec 2026 template recycling leads.
