import html
import ipaddress
import re
from urllib.parse import urlparse

IPV4_RE = re.compile(r"(?<![\d.\w/-])(?:\d{1,3}\.){3}\d{1,3}(?![\d.\w/-])")
URL_RE = re.compile(r"""(?i)\b(?:https?://|www\.)[^\s<>"'`]+""")
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+\b")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)

BENIGN_URL_DOMAINS = {
    "w3.org",
    "www.w3.org",
    "schemas.microsoft.com",
    "schemas.openxmlformats.org",
    "purl.org",
}

GENERIC_LOCAL_PARTS = {
    "me", "info", "admin", "support", "sales", "alert", "alerts",
    "noreply", "no-reply", "contact", "billing", "security", "service",
    "return", "bounce", "bounces", "mail", "hello", "postmaster",
}


def defang_ip(ip: str) -> str:
    return ip.replace(".", "[.]")


def defang_email(addr: str) -> str:
    if "@" not in addr:
        return addr
    local, domain = addr.rsplit("@", 1)
    return f"{local}@{domain.replace('.', '[.]')}"


def defang_url(url: str) -> str:
    defanged = re.sub(r"(?i)^https://", "hxxps://", url)
    defanged = re.sub(r"(?i)^http://", "hxxp://", defanged)

    # Defang dots inside the hostname while keeping path/query readable
    parsed = urlparse(url if "://" in url else f"http://{url}")
    if parsed.hostname:
        defanged = defanged.replace(parsed.hostname, parsed.hostname.replace(".", "[.]"), 1)
    return defanged


def build_redaction_targets(recipient_hints: list[str], extra_redactions: set[str] | None = None) -> tuple[set[str], set[str]]:
    """Derive victim email addresses and safe local-parts from Delivered-To/Envelope-To headers."""
    emails_to_redact = set()
    locals_to_redact = set()

    for hint in recipient_hints:
        for match in EMAIL_RE.findall(hint):
            clean = match.rstrip(".").lower()
            local, _ = clean.rsplit("@", 1)
            # Skip obvious decoy placeholders like me@aol.com / me@gmail.com
            if local in GENERIC_LOCAL_PARTS:
                continue
            emails_to_redact.add(clean)
            if len(local) >= 5:
                locals_to_redact.add(local)

    if extra_redactions:
        for item in extra_redactions:
            item = item.strip().lower()
            if not item or item.startswith("#"):
                continue
            if "@" in item:
                emails_to_redact.add(item)
                local, _ = item.rsplit("@", 1)
                if len(local) >= 5 and local not in GENERIC_LOCAL_PARTS:
                    locals_to_redact.add(local)
            elif len(item) >= 5:
                locals_to_redact.add(item)

    return emails_to_redact, locals_to_redact


def redact_text(value: str, emails_to_redact: set[str], locals_to_redact: set[str]) -> str:
    """Replace personal victim emails and usernames with safe redaction tokens."""
    if not isinstance(value, str):
        return value

    result = value
    for addr in sorted(emails_to_redact, key=len, reverse=True):
        result = re.sub(re.escape(addr), "[REDACTED_EMAIL]", result, flags=re.IGNORECASE)
    for local in sorted(locals_to_redact, key=len, reverse=True):
        result = re.sub(re.escape(local), "[REDACTED_USER]", result, flags=re.IGNORECASE)
    return result


def extract_iocs(
    email_data: dict,
    defang: bool = True,
    redact: bool = True,
    extra_redactions: set[str] | None = None,
) -> tuple[dict, dict]:
    """
    Extract cleaned IoCs (public IPv4s, URLs, emails) from parsed .eml data.
    Returns (cleaned_metadata, iocs_dict).
    """
    headers = dict(email_data.get("headers", {}))
    routing_text = "\n".join(email_data.get("routing_headers", []))
    raw_body = email_data.get("body", "")

    emails_to_redact, locals_to_redact = (
        build_redaction_targets(email_data.get("recipient_hints", []), extra_redactions)
        if redact
        else (set(), set())
    )

    # 1. Public IPv4 extraction from routing/auth headers
    ipv4_set = set()
    for candidate in IPV4_RE.findall(routing_text):
        try:
            ip_obj = ipaddress.IPv4Address(candidate)
            if ip_obj.is_global:
                ipv4_set.add(str(ip_obj))
        except ValueError:
            continue

    # 2. Strip HTML comments (removes Bayesian poisoning decoys) and decode HTML entities
    clean_body = HTML_COMMENT_RE.sub(" ", raw_body)
    clean_body = html.unescape(clean_body)

    # 3. URL extraction & noise filtering
    url_set = set()
    for match in URL_RE.findall(clean_body):
        cleaned = match.rstrip(".,;:!?)]}'\"")
        parsed = urlparse(cleaned if "://" in cleaned else f"http://{cleaned}")
        host = (parsed.hostname or "").lower()
        if host in BENIGN_URL_DOMAINS:
            continue
        if redact:
            cleaned = redact_text(cleaned, emails_to_redact, locals_to_redact)
        url_set.add(defang_url(cleaned) if defang else cleaned)

    # 4. Email extraction (excludes Message-ID to eliminate noise)
    header_email_sources = "\n".join(
        str(headers.get(k, "")) for k in ("From", "Reply-To", "Return-Path", "To")
    )
    email_scan_text = f"{header_email_sources}\n{clean_body}"

    email_set = set()
    for match in EMAIL_RE.findall(email_scan_text):
        cleaned = match.rstrip(".")
        lower_addr = cleaned.lower()
        # Filter out leaked Google/SMTP Message-IDs
        if "smtpin_added_missing" in lower_addr or lower_addr.endswith("@mx.google.com"):
            continue
        if redact and lower_addr in emails_to_redact:
            continue
        if redact:
            cleaned = redact_text(cleaned, emails_to_redact, locals_to_redact)
        email_set.add(defang_email(cleaned) if defang else cleaned)

    # 5. Redact and defang metadata safely
    sanitised_metadata = {}
    for k, v in headers.items():
        val = redact_text(str(v), emails_to_redact, locals_to_redact) if redact else str(v)
        if defang and k in ("From", "Reply-To", "Return-Path", "To"):
            for addr in EMAIL_RE.findall(val):
                val = val.replace(addr, defang_email(addr))
        sanitised_metadata[k] = val

    iocs = {
        "ipv4": sorted(defang_ip(ip) if defang else ip for ip in ipv4_set),
        "urls": sorted(url_set),
        "emails": sorted(email_set),
    }

    return sanitised_metadata, iocs
