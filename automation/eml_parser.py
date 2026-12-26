import base64
import email
from email import policy
import hashlib
import os
import re

STANDARD_ENCODINGS = {"", "7bit", "8bit", "binary", "quoted-printable", "base64"}
BASE64_RE = re.compile(r"^[A-Za-z0-9+/=\s]+$")


def _try_decode_hidden_base64(text: str) -> str | None:
    """Attempt Base64 decoding when an attacker uses a bogus Content-Transfer-Encoding."""
    compact = re.sub(r"\s+", "", text)
    if len(compact) < 40 or not BASE64_RE.match(compact):
        return None

    # Pad if truncated
    padding = (-len(compact)) % 4
    try:
        decoded_bytes = base64.b64decode(compact + ("=" * padding), validate=False)
        decoded_text = decoded_bytes.decode("utf-8", errors="ignore")
    except Exception:
        return None

    # Accept decoded output only if it looks like real HTML/text content
    markers = ("<html", "<body", "<table", "<div", "<a ", "<form", "<input", "http://", "https://")
    if any(m in decoded_text.lower() for m in markers):
        return decoded_text
    return None


def _extract_part_text(part, anomalies: list[str]) -> str:
    """Safely extract text from a MIME part, handling malformed encodings."""
    raw_cte = (part.get("Content-Transfer-Encoding") or "").strip()
    cte = raw_cte.lower()
    charset = part.get_content_charset() or "utf-8"

    if cte not in STANDARD_ENCODINGS:
        anomalies.append(f"Unrecognised Content-Transfer-Encoding: {raw_cte}")

    payload = part.get_payload(decode=True)
    if payload is None:
        raw_payload = part.get_payload()
        if isinstance(raw_payload, str):
            text = raw_payload
        else:
            return ""
    else:
        text = payload.decode(charset, errors="ignore")

    # Handle attackers who encode the body in Base64 while declaring a bogus CTE (e.g. NRQ7v9qE5c)
    if cte not in STANDARD_ENCODINGS:
        decoded_b64 = _try_decode_hidden_base64(text)
        if decoded_b64:
            anomalies.append(f"Decoded Base64 payload hidden behind bogus CTE: {raw_cte}")
            return decoded_b64

    return text


def parse_eml(file_path: str) -> dict | None:
    if not os.path.exists(file_path):
        print(f"[-] Error: File {file_path} not found")
        return None

    print(f"[*] Analysing: {file_path}\n" + "-" * 40)

    with open(file_path, "rb") as f:
        raw_bytes = f.read()
        msg = email.message_from_bytes(raw_bytes, policy=policy.default)

    # 1. Core Metadata Headers
    headers_to_extract = ["Subject", "From", "Reply-To", "To", "Date", "Return-Path", "Message-ID"]
    extracted_data = {
        "headers": {},
        "routing_headers": [],
        "recipient_hints": [],
        "anomalies": [],
        "body": "",
        "attachments": [],
    }

    for header in headers_to_extract:
        val = msg.get(header)
        if val is not None:
            extracted_data["headers"][header] = str(val).strip()
        elif header != "Reply-To":
            extracted_data["headers"][header] = "Not found"

    # 2. Routing, Authentication & Recipient Headers (for IPv4 extraction and OPSEC redaction)
    for h_name in ("Received", "Received-SPF", "Authentication-Results", "ARC-Authentication-Results", "X-Originating-IP"):
        for val in msg.get_all(h_name, []):
            extracted_data["routing_headers"].append(f"{h_name}: {val}")

    for h_name in ("Delivered-To", "Envelope-To", "X-Original-Sender", "To"):
        for val in msg.get_all(h_name, []):
            extracted_data["recipient_hints"].append(str(val))

    # 3. Structural Header Anomalies
    top_content_type = (msg.get_content_type() or "").lower()
    if top_content_type == "multipart/digest":
        extracted_data["anomalies"].append("Suspicious Content-Type: multipart/digest")
    if msg.get("X-Google-Sender-Delegation"):
        extracted_data["anomalies"].append("Presence of X-Google-Sender-Delegation header (potential UI spoofing)")

    # 4. Walk MIME Parts Recursively (including nested message/rfc822 and malformed bodies)
    for part in msg.walk():
        content_type = (part.get_content_type() or "").lower()
        content_disposition = str(part.get("Content-Disposition") or "").lower()
        filename = part.get_filename()

        if part.is_multipart():
            if content_type == "multipart/digest" and "Suspicious Content-Type: multipart/digest" not in extracted_data["anomalies"]:
                extracted_data["anomalies"].append("Nested Content-Type: multipart/digest")
            continue

        # Attachment logging + SHA-256 hash
        if "attachment" in content_disposition or filename:
            att_payload = part.get_payload(decode=True) or b""
            sha256_hash = hashlib.sha256(att_payload).hexdigest() if att_payload else None
            extracted_data["attachments"].append({
                "filename": filename or "unnamed_attachment",
                "content_type": content_type,
                "size_bytes": len(att_payload),
                "sha256": sha256_hash,
            })
            # Also inspect inline/attached HTML lures for embedded phishing URLs
            if content_type in ("text/html", "text/plain"):
                extracted_data["body"] += "\n" + _extract_part_text(part, extracted_data["anomalies"])
            continue

        # Body extraction (plain, html, or nested rfc822 text fallback)
        if content_type.startswith("text/") or content_type == "message/rfc822":
            extracted_data["body"] += "\n" + _extract_part_text(part, extracted_data["anomalies"])

    # 5. Fallback for severely malformed MIME boundaries returning empty body
    if not extracted_data["body"].strip():
        raw_text = raw_bytes.decode("utf-8", errors="ignore")
        parts_split = re.split(r"\r?\n\r?\n", raw_text, maxsplit=1)
        if len(parts_split) == 2:
            extracted_data["body"] = parts_split[1]
            extracted_data["anomalies"].append("Fallback raw body extraction used (malformed MIME structure)")

    extracted_data["anomalies"] = sorted(set(extracted_data["anomalies"]))

    print(f"[+] Subject: {extracted_data['headers'].get('Subject')}")
    print(f"[+] Attachments: {len(extracted_data['attachments'])} | Anomalies: {len(extracted_data['anomalies'])} | Body: {len(extracted_data['body'])} chars")

    return extracted_data


if __name__ == "__main__":
    test_file = "raw_emails/test.eml"
    if os.path.exists(test_file):
        parse_eml(test_file)