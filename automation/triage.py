import argparse
from datetime import datetime
import json
import os
from eml_parser import parse_eml
from ioc_extractor import build_redaction_targets, extract_iocs, redact_text


def load_extra_redactions(path: str) -> set[str]:
    """Load optional local PII redaction terms (file should be gitignored)."""
    if not os.path.exists(path):
        return set()
    with open(path, "r", encoding="utf-8") as f:
        return {line.strip() for line in f if line.strip() and not line.strip().startswith("#")}


def main():
    parser = argparse.ArgumentParser(description="Bulk .eml phishing triage and IoC extractor.")
    parser.add_argument("--raw", action="store_true", help="Disable defanging (local analysis only).")
    parser.add_argument("--no-redact", action="store_true", help="Disable automatic victim PII redaction.")
    args = parser.parse_args()

    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    raw_emails_dir = os.path.join(base_dir, "raw_emails")
    artifacts_dir = os.path.join(base_dir, "artifacts")
    redactions_file = os.path.join(base_dir, "automation", "redactions.txt")

    os.makedirs(artifacts_dir, exist_ok=True)

    if not os.path.exists(raw_emails_dir):
        print(f"[-] Error: Directory '{raw_emails_dir}' does not exist.")
        return

    email_files = sorted(f for f in os.listdir(raw_emails_dir) if f.endswith(".eml"))
    if not email_files:
        print(f"[-] No .eml files found in {raw_emails_dir}.")
        return

    extra_redactions = load_extra_redactions(redactions_file)
    defang = not args.raw
    redact = not args.no_redact

    print(f"[*] STARTING BULK TRIAGE: {len(email_files)} emails in queue (defang={defang}, redact={redact})...\n")

    master_report = {}

    for file_name in email_files:
        file_path = os.path.join(raw_emails_dir, file_name)
        print(f">>> Processing: {file_name}")

        try:
            email_data = parse_eml(file_path)
            if email_data:
                clean_metadata, extracted_iocs = extract_iocs(
                    email_data,
                    defang=defang,
                    redact=redact,
                    extra_redactions=extra_redactions,
                )
                report_key = file_name
                if redact:
                    emails_to_redact, locals_to_redact = build_redaction_targets(
                        email_data.get("recipient_hints", []),
                        extra_redactions,
                    )
                    report_key = redact_text(file_name, emails_to_redact, locals_to_redact)    

                    master_report[report_key] = {
                        "metadata": clean_metadata,
                        "anomalies": email_data["anomalies"],
                        "attachments": email_data["attachments"],
                        "iocs": extracted_iocs,
                    }
                
        except Exception as e:
            print(f"[-] Skipping '{file_name}' due to read error: {e}")
            continue

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_filename = f"triage_report_{timestamp}.json"
    report_path = os.path.join(artifacts_dir, report_filename)

    with open(report_path, "w", encoding="utf-8") as json_file:
        json.dump(master_report, json_file, indent=4, ensure_ascii=False)

    print(f"\n[+] TRIAGE COMPLETE! Report saved to: {report_path}")


if __name__ == "__main__":
    main()