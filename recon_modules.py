import hashlib
import ipaddress
import json
import logging
import re
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

try:
    import certifi
except ImportError:
    certifi = None

logger = logging.getLogger("sift")

DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$"
)
EMAIL_LOCAL_REGEX = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$")
BLOCKED_TLDS = {
    "local",
    "internal",
    "localhost",
    "lan",
    "home",
    "arpa",
    "onion",
    "invalid",
    "test",
}

MAX_RAW_INPUT_LEN = 512
MAX_DOH_BYTES = 256 * 1024
MAX_OSINT_BYTES = 128 * 1024

DISPOSABLE_DOMAINS = {
    "mailinator.com",
    "guerrillamail.com",
    "10minutemail.com",
    "tempmail.com",
    "temp-mail.org",
    "yopmail.com",
    "throwawaymail.com",
    "getnada.com",
    "dispostable.com",
    "sharklasers.com",
    "trashmail.com",
    "mohmal.com",
    "maildrop.cc",
}

ROLE_EMAIL_PREFIXES = {
    "admin",
    "administrator",
    "support",
    "info",
    "contact",
    "sales",
    "billing",
    "security",
    "abuse",
    "postmaster",
    "hostmaster",
    "webmaster",
    "noreply",
    "no-reply",
    "hr",
    "help",
}

HIGH_VALUE_SUB_KEYWORDS = (
    "admin",
    "vpn",
    "ssh",
    "rdp",
    "bastion",
    "internal",
    "intranet",
    "corp",
    "sso",
    "auth",
    "login",
    "oauth",
    "portal",
    "jenkins",
    "gitlab",
    "grafana",
    "kibana",
    "vault",
    "db",
    "sql",
    "panel",
    "cpanel",
    "dashboard",
)
DEV_SUB_KEYWORDS = ("dev", "staging", "stage", "test", "qa", "uat", "sandbox", "beta", "demo")
API_SUB_KEYWORDS = ("api", "graphql", "gateway", "webhook", "ws", "rpc")
MAIL_SUB_KEYWORDS = ("mail", "smtp", "imap", "pop", "mx", "webmail", "autodiscover")

SECURITY_HEADER_CHECKS = (
    ("strict-transport-security", "HSTS", 20),
    ("content-security-policy", "CSP", 25),
    ("x-frame-options", "X-Frame-Options", 15),
    ("x-content-type-options", "X-Content-Type-Options", 15),
    ("referrer-policy", "Referrer-Policy", 15),
    ("permissions-policy", "Permissions-Policy", 10),
)


def is_valid_domain(domain: str) -> bool:
    if not domain or not DOMAIN_REGEX.fullmatch(domain):
        return False
    tld = domain.rsplit(".", 1)[-1]
    return tld not in BLOCKED_TLDS


def is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return (
            ip_obj.is_global
            and not ip_obj.is_multicast
            and not ip_obj.is_unspecified
            and not ip_obj.is_private
            and not ip_obj.is_loopback
            and not ip_obj.is_link_local
            and not ip_obj.is_reserved
        )
    except ValueError:
        return False


def resolve_public_ip(host: str, fallback: str = "N/A") -> str:
    try:
        ip = socket.gethostbyname(host)
    except OSError:
        return fallback
    if not is_public_ip(ip):
        return "REDACTED (PRIVATE)"
    return ip


def clean_domain(raw: str) -> str:
    if not isinstance(raw, str):
        return ""
    text = raw.strip()
    if not text or len(text) > MAX_RAW_INPUT_LEN:
        return ""

    if "://" in text:
        scheme = text.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            return ""
        candidate = text
    else:
        head = text.split("/", 1)[0]
        if ":" in head and not re.fullmatch(r"[a-zA-Z0-9.-]+:\d{1,5}", head):
            return ""
        candidate = f"http://{text}"

    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return ""

    host = (parsed.hostname or "").strip(".").lower()
    if not host:
        return ""

    if host.startswith("www.") and host.count(".") >= 2:
        host = host[4:]

    return host


def parse_target(raw: str) -> dict:
    """Parse raw user input into either a validated email or domain target."""
    if not isinstance(raw, str):
        return {"valid": False, "mode": "", "domain": "", "email": ""}
    text = raw.strip()
    if not text or len(text) > MAX_RAW_INPUT_LEN:
        return {"valid": False, "mode": "", "domain": "", "email": ""}

    if "@" in text and "://" not in text and "/" not in text and text.count("@") == 1:
        local_raw, dom_raw = text.split("@", 1)
        local = local_raw.strip().lower()
        domain = dom_raw.strip(".").lower()
        if (
            EMAIL_LOCAL_REGEX.fullmatch(local)
            and not local.startswith(".")
            and not local.endswith(".")
            and ".." not in local
            and is_valid_domain(domain)
        ):
            return {
                "valid": True,
                "mode": "email",
                "domain": domain,
                "email": f"{local}@{domain}",
            }
        return {"valid": False, "mode": "", "domain": "", "email": ""}

    domain = clean_domain(text)
    if is_valid_domain(domain):
        return {"valid": True, "mode": "domain", "domain": domain, "email": ""}

    return {"valid": False, "mode": "", "domain": "", "email": ""}


def mask_email(email: str) -> str:
    if "@" not in email:
        return email
    local, domain = email.split("@", 1)
    prefix = local[:1] if local else "*"
    return f"{prefix}***@{domain}"


def safe_get_bounded(
    session: requests.Session,
    url: str,
    params: dict | None,
    timeout: int,
    max_bytes: int,
    headers: dict | None = None,
    allow_redirects: bool = True,
) -> tuple[int, bytes, dict]:
    with session.get(
        url,
        params=params,
        headers=headers,
        timeout=timeout,
        stream=True,
        allow_redirects=allow_redirects,
    ) as resp:
        content_len = resp.headers.get("Content-Length")
        if content_len and content_len.isdigit() and int(content_len) > max_bytes:
            raise ValueError(f"Upstream response too large ({content_len} bytes)")

        buf = bytearray()
        for chunk in resp.iter_content(chunk_size=16384):
            if not chunk:
                continue
            buf.extend(chunk)
            if len(buf) > max_bytes:
                break
        return resp.status_code, bytes(buf[:max_bytes]), dict(resp.headers)


def doh_query(session: requests.Session, name: str, rrtype: str) -> dict:
    """Query DNS-over-HTTPS safely with Google DNS primary and Cloudflare fallback."""
    endpoints = (
        ("https://dns.google/resolve", {"name": name, "type": rrtype}, {}),
        (
            "https://cloudflare-dns.com/dns-query",
            {"name": name, "type": rrtype},
            {"Accept": "application/dns-json"},
        ),
    )
    for url, params, hdrs in endpoints:
        try:
            code, raw_bytes, _ = safe_get_bounded(
                session,
                url,
                params=params,
                timeout=5,
                max_bytes=MAX_DOH_BYTES,
                headers=hdrs,
                allow_redirects=False,
            )
            if code == 200 and raw_bytes:
                data = json.loads(raw_bytes.decode("utf-8", errors="replace"))
                if isinstance(data, dict):
                    return data
        except Exception as exc:
            logger.warning("DoH lookup (%s %s) failed via %s: %s", rrtype, name, url, exc)
    return {}


def _extract_txt_strings(doh_json: dict) -> list[str]:
    out = []
    for ans in doh_json.get("Answer", []) or []:
        if not isinstance(ans, dict) or ans.get("type") != 16:
            continue
        raw_val = str(ans.get("data", "")).strip()
        if raw_val.startswith('"') and raw_val.endswith('"'):
            raw_val = raw_val[1:-1]
        raw_val = raw_val.replace('" "', "")
        if raw_val:
            out.append(raw_val)
    return out


def analyze_email_posture(
    session: requests.Session,
    domain: str,
    email: str = "",
) -> dict:
    """Audit domain email spoofing controls (MX/SPF/DMARC/DNSSEC) + public email OSINT."""
    mx_json = doh_query(session, domain, "MX")
    txt_json = doh_query(session, domain, "TXT")
    dmarc_json = doh_query(session, f"_dmarc.{domain}", "TXT")

    mx_records = []
    for ans in mx_json.get("Answer", []) or []:
        if isinstance(ans, dict) and ans.get("type") == 15:
            val = str(ans.get("data", "")).strip().rstrip(".")
            if val:
                mx_records.append(val)

    txt_records = _extract_txt_strings(txt_json)
    spf_records = [t for t in txt_records if t.lower().startswith("v=spf1")]
    spf_record = spf_records[0] if spf_records else ""

    dmarc_records = [
        t for t in _extract_txt_strings(dmarc_json) if t.lower().startswith("v=dmarc1")
    ]
    dmarc_record = dmarc_records[0] if dmarc_records else ""

    dmarc_policy = "NONE / MISSING"
    if dmarc_record:
        m = re.search(r"\bp=(none|quarantine|reject)\b", dmarc_record.lower())
        dmarc_policy = m.group(1).upper() if m else "CUSTOM"

    spf_status = "MISSING"
    if spf_record:
        low = spf_record.lower()
        if "+all" in low:
            spf_status = "PERMISSIVE (+all)"
        elif "-all" in low:
            spf_status = "STRICT (-all)"
        elif "~all" in low:
            spf_status = "SOFTFAIL (~all)"
        elif "?all" in low:
            spf_status = "NEUTRAL (?all)"
        else:
            spf_status = "PRESENT"

    # Calculate spoofing risk
    if not mx_records and not spf_record and not dmarc_record:
        spoofing_risk = "MEDIUM (NO MAIL / UNPROTECTED)"
    elif "+all" in spf_record.lower():
        spoofing_risk = "CRITICAL (+all SPF)"
    elif not dmarc_record or dmarc_policy == "NONE":
        spoofing_risk = "HIGH (DMARC WEAK/MISSING)"
    elif not spf_record:
        spoofing_risk = "MEDIUM (SPF MISSING)"
    elif dmarc_policy in ("QUARANTINE", "REJECT"):
        spoofing_risk = "LOW (PROTECTED)"
    else:
        spoofing_risk = "MEDIUM"

    dnssec_enabled = bool(mx_json.get("AD") or txt_json.get("AD"))

    result = {
        "mx_records": mx_records[:8],
        "spf": spf_record or "None",
        "spf_status": spf_status,
        "dmarc": dmarc_record or "None",
        "dmarc_policy": dmarc_policy,
        "dnssec": dnssec_enabled,
        "spoofing_risk": spoofing_risk,
        "email_target": None,
    }

    if email:
        local = email.split("@", 1)[0]
        base_local = local.split("+", 1)[0]
        is_disposable = domain in DISPOSABLE_DOMAINS
        is_role = base_local in ROLE_EMAIL_PREFIXES

        sha256_hash = hashlib.sha256(email.encode("utf-8")).hexdigest()
        gravatar_status = "Not Found"
        gravatar_profile = ""
        try:
            g_code, g_raw, _ = safe_get_bounded(
                session,
                f"https://www.gravatar.com/{sha256_hash}.json",
                params=None,
                timeout=4,
                max_bytes=MAX_OSINT_BYTES,
                allow_redirects=False,
            )
            if g_code == 200 and g_raw:
                g_js = json.loads(g_raw.decode("utf-8", errors="replace"))
                entries = g_js.get("entry") if isinstance(g_js, dict) else None
                if isinstance(entries, list) and entries:
                    entry = entries[0]
                    display_name = str(entry.get("displayName", "")).strip()
                    gravatar_status = f"Found ({display_name})" if display_name else "Found"
                    gravatar_profile = str(entry.get("profileUrl", "")).strip()
        except Exception as exc:
            logger.warning("Gravatar check failed: %s", exc)

        pgp_status = "Not Found"
        try:
            p_code, _, _ = safe_get_bounded(
                session,
                f"https://keys.openpgp.org/vks/v1/by-email/{email}",
                params=None,
                timeout=4,
                max_bytes=64 * 1024,
                allow_redirects=False,
            )
            if p_code == 200:
                pgp_status = "Public PGP Key Found"
        except Exception as exc:
            logger.warning("OpenPGP lookup failed: %s", exc)

        result["email_target"] = {
            "email": email,
            "is_disposable": is_disposable,
            "is_role_based": is_role,
            "gravatar": gravatar_status,
            "gravatar_url": gravatar_profile,
            "openpgp": pgp_status,
        }

    return result


def audit_web_security(session: requests.Session, domain: str, resolved_ip: str) -> dict:
    """Inspect TLS cert and HTTP security headers strictly over verified public IPs."""
    info = {
        "tls_version": "N/A",
        "tls_issuer": "N/A",
        "tls_expires": "N/A",
        "tls_days_left": None,
        "http_status": None,
        "headers_present": [],
        "headers_missing": [name for _, name, _ in SECURITY_HEADER_CHECKS],
        "score": 0,
        "grade": "N/A",
    }

    if not is_public_ip(resolved_ip):
        return info

    # 1. TLS Inspection directly against verified public IP (no DNS rebinding)
    try:
        cafile = certifi.where() if certifi else None
        ctx = ssl.create_default_context(cafile=cafile)
        with socket.create_connection((resolved_ip, 443), timeout=4) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=domain) as ssock:
                info["tls_version"] = ssock.version() or "N/A"
                cert = ssock.getpeercert()
                if cert:
                    issuer_parts = dict(x[0] for x in cert.get("issuer", ()) if x)
                    info["tls_issuer"] = (
                        issuer_parts.get("organizationName")
                        or issuer_parts.get("commonName")
                        or "N/A"
                    )
                    not_after = cert.get("notAfter")
                    if not_after:
                        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                            tzinfo=timezone.utc
                        )
                        days_left = (exp_dt - datetime.now(timezone.utc)).days
                        info["tls_expires"] = exp_dt.strftime("%Y-%m-%d")
                        info["tls_days_left"] = days_left
    except Exception as exc:
        logger.warning("TLS check failed for %s: %s", domain, exc)

    # 2. Passive HTTP Security Headers (no redirects to prevent SSRF bypass)
    try:
        with session.head(
            f"https://{domain}/",
            timeout=5,
            allow_redirects=False,
        ) as resp:
            info["http_status"] = resp.status_code
            lower_headers = {k.lower(): v for k, v in resp.headers.items()}
            present = []
            missing = []
            score = 0
            for hdr_key, hdr_label, weight in SECURITY_HEADER_CHECKS:
                if hdr_key in lower_headers:
                    present.append(hdr_label)
                    score += weight
                else:
                    missing.append(hdr_label)

            if info["tls_days_left"] is not None and info["tls_days_left"] < 0:
                score = max(0, score - 25)
            elif info["tls_version"] in ("TLSv1.2", "TLSv1.3"):
                score = min(100, score + 10)

            info["headers_present"] = present
            info["headers_missing"] = missing
            info["score"] = min(100, score)

            if info["score"] >= 85:
                info["grade"] = "A"
            elif info["score"] >= 70:
                info["grade"] = "B"
            elif info["score"] >= 50:
                info["grade"] = "C"
            elif info["score"] >= 30:
                info["grade"] = "D"
            else:
                info["grade"] = "F"
    except Exception as exc:
        logger.warning("HTTP header audit failed for %s: %s", domain, exc)

    return info


def classify_subdomain(sub: str, root_domain: str) -> str:
    prefix = sub[: -len(root_domain)].rstrip(".") if sub.endswith(root_domain) else sub
    tokens = [tok for tok in re.split(r"[.-]+", prefix.lower()) if tok]
    if any(tok in HIGH_VALUE_SUB_KEYWORDS for tok in tokens):
        return "HIGH-VALUE"
    if any(tok in DEV_SUB_KEYWORDS for tok in tokens):
        return "DEV/STAGING"
    if any(tok in API_SUB_KEYWORDS for tok in tokens):
        return "API"
    if any(tok in MAIL_SUB_KEYWORDS for tok in tokens):
        return "MAIL"
    return "STANDARD"


def build_findings_summary(
    domain: str,
    email_posture: dict,
    web_sec: dict,
    subdomains: list[dict],
) -> list[dict]:
    findings = []

    spoof_risk = email_posture.get("spoofing_risk", "")
    if spoof_risk.startswith(("CRITICAL", "HIGH")):
        findings.append(
            {
                "severity": "HIGH",
                "title": "Email Spoofing Risk Detected",
                "detail": f"DMARC policy is {email_posture.get('dmarc_policy')} and SPF is {email_posture.get('spf_status')} for {domain}.",
            }
        )
    elif spoof_risk.startswith("MEDIUM"):
        findings.append(
            {
                "severity": "MEDIUM",
                "title": "Incomplete Email Authentication",
                "detail": f"SPF={email_posture.get('spf_status')}, DMARC={email_posture.get('dmarc_policy')}.",
            }
        )
    else:
        findings.append(
            {
                "severity": "INFO",
                "title": "Email Anti-Spoofing Enforced",
                "detail": f"SPF={email_posture.get('spf_status')}, DMARC={email_posture.get('dmarc_policy')}.",
            }
        )

    high_val_subs = [s["host"] for s in subdomains if s.get("tag") == "HIGH-VALUE"]
    dev_subs = [s["host"] for s in subdomains if s.get("tag") == "DEV/STAGING"]
    if high_val_subs:
        findings.append(
            {
                "severity": "MEDIUM",
                "title": f"{len(high_val_subs)} High-Value Subdomain(s) Exposed in CT/DNS",
                "detail": ", ".join(high_val_subs[:5]) + ("..." if len(high_val_subs) > 5 else ""),
            }
        )
    if dev_subs:
        findings.append(
            {
                "severity": "MEDIUM",
                "title": f"{len(dev_subs)} Dev/Staging Subdomain(s) Discovered",
                "detail": ", ".join(dev_subs[:5]) + ("..." if len(dev_subs) > 5 else ""),
            }
        )

    days_left = web_sec.get("tls_days_left")
    if days_left is not None and days_left < 0:
        findings.append(
            {
                "severity": "HIGH",
                "title": "Expired TLS Certificate",
                "detail": f"Certificate expired on {web_sec.get('tls_expires')}.",
            }
        )
    elif days_left is not None and days_left <= 14:
        findings.append(
            {
                "severity": "MEDIUM",
                "title": "TLS Certificate Expiring Soon",
                "detail": f"Only {days_left} day(s) remaining (expires {web_sec.get('tls_expires')}).",
            }
        )

    missing_hdrs = web_sec.get("headers_missing") or []
    if web_sec.get("grade") in ("D", "F"):
        findings.append(
            {
                "severity": "MEDIUM",
                "title": f"Weak Web Security Headers (Grade {web_sec.get('grade')})",
                "detail": f"Missing: {', '.join(missing_hdrs[:4])}.",
            }
        )
    elif web_sec.get("grade") in ("A", "B"):
        findings.append(
            {
                "severity": "INFO",
                "title": f"Strong Web Security Posture (Grade {web_sec.get('grade')})",
                "detail": f"TLS {web_sec.get('tls_version')} • Present: {', '.join(web_sec.get('headers_present') or [])}.",
            }
        )

    email_target = email_posture.get("email_target")
    if email_target:
        if email_target.get("is_disposable"):
            findings.append(
                {
                    "severity": "MEDIUM",
                    "title": "Disposable / Temporary Email Domain",
                    "detail": f"{domain} is a known disposable email provider.",
                }
            )
        if email_target.get("openpgp") == "Public PGP Key Found":
            findings.append(
                {
                    "severity": "INFO",
                    "title": "Public OpenPGP Key Published",
                    "detail": "Verified key record found on keys.openpgp.org.",
                }
            )

    return findings
