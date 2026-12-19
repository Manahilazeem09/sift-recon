import json
import logging
import os
import re
import socket
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path

import requests
import whois
from flask import Flask, jsonify, request, send_file
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from recon_modules import (
    analyze_email_posture,
    audit_web_security,
    build_findings_summary,
    classify_subdomain,
    is_public_ip,
    is_valid_domain,
    mask_email,
    parse_target,
    resolve_public_ip,
    safe_get_bounded,
)

BASE_DIR = Path(__file__).resolve().parent

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("sift")

app = Flask(
    __name__,
    static_folder=str(BASE_DIR / "static"),
    static_url_path="/static",
)
app.config["JSON_SORT_KEYS"] = False

SIFT_HOST = os.environ.get("SIFT_HOST", "127.0.0.1")
SIFT_PORT = int(os.environ.get("SIFT_PORT", "5000"))

ALLOWED_ORIGINS = [
    f"http://127.0.0.1:{SIFT_PORT}",
    f"http://localhost:{SIFT_PORT}",
]
ALLOWED_HOSTS = {
    f"127.0.0.1:{SIFT_PORT}",
    f"localhost:{SIFT_PORT}",
    "127.0.0.1",
    "localhost",
}

CORS(
    app,
    resources={
        r"/api/*": {
            "origins": ALLOWED_ORIGINS,
            "methods": ["GET"],
            "allow_headers": ["Content-Type", "X-Sift-Authorized"],
        }
    },
)

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["120 per hour"],
    storage_uri="memory://",
)

MAX_WHOIS_BYTES = 256 * 1024
MAX_RAW_WHOIS_CHARS = 50_000
MAX_CRTSH_BYTES = 4 * 1024 * 1024
MAX_HACKERTARGET_BYTES = 512 * 1024
MAX_SUBDOMAINS = 60
DNS_BATCH_TIMEOUT_SEC = 6.0

CACHE_TTL_SECONDS = 300
CACHE_MAX_ENTRIES = 128
_cache_lock = threading.Lock()
_scan_cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()

HTTP_SESSION = requests.Session()
HTTP_SESSION.headers.update({"User-Agent": "SiftRecon/2.0"})
DNS_EXECUTOR = ThreadPoolExecutor(max_workers=12, thread_name_prefix="sift-dns")


def fmt_single(val) -> str:
    if isinstance(val, list):
        items = [str(x).strip() for x in val if x is not None and str(x).strip()]
        return ", ".join(items) if items else "N/A"
    if val is None or str(val).strip() == "":
        return "N/A"
    return str(val).strip()


def fmt_unique_list(val) -> list[str]:
    if isinstance(val, list):
        out = []
        for item in val:
            s = str(item).strip().lower()
            if s and s not in out:
                out.append(s)
        return out
    if val:
        s = str(val).strip().lower()
        return [s] if s else []
    return []


def _recv_bounded(sock: socket.socket, max_bytes: int) -> bytes:
    chunks = []
    total = 0
    while total < max_bytes:
        chunk = sock.recv(min(4096, max_bytes - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


def raw_socket_whois(domain: str) -> str:
    """Fallback raw WHOIS query over port 43 with strict size and SSRF guards."""
    try:
        tld = domain.rsplit(".", 1)[-1]
        if not tld.isalnum():
            return ""

        with socket.create_connection(("whois.iana.org", 43), timeout=6) as s:
            s.sendall((tld + "\r\n").encode("ascii"))
            iana_resp = _recv_bounded(s, MAX_WHOIS_BYTES).decode(errors="ignore")

        refer = ""
        for line in iana_resp.splitlines():
            if line.lower().startswith("refer:"):
                candidate = line.split(":", 1)[1].strip().lower()
                if is_valid_domain(candidate):
                    refer = candidate
                break

        target_srv = refer if refer else f"whois.nic.{tld}"
        if not is_valid_domain(target_srv):
            return iana_resp.strip()[:MAX_RAW_WHOIS_CHARS]

        resolved = socket.gethostbyname(target_srv)
        if not is_public_ip(resolved):
            logger.warning("Blocked non-public WHOIS referral host: %s (%s)", target_srv, resolved)
            return ""

        with socket.create_connection((resolved, 43), timeout=7) as s2:
            s2.sendall((domain + "\r\n").encode("ascii"))
            decoded = _recv_bounded(s2, MAX_WHOIS_BYTES).decode(errors="ignore").strip()

        text = decoded if decoded else iana_resp.strip()
        return text[:MAX_RAW_WHOIS_CHARS]
    except Exception as exc:
        logger.warning("Raw WHOIS lookup failed for %s: %s", domain, exc)
        return ""


def rdap_lookup(domain: str) -> dict:
    info = {}
    try:
        status_code, raw_bytes, _ = safe_get_bounded(
            HTTP_SESSION,
            f"https://rdap.org/domain/{domain}",
            params=None,
            timeout=8,
            max_bytes=512 * 1024,
            allow_redirects=True,
        )
        if status_code != 200:
            return info

        js = json.loads(raw_bytes.decode("utf-8", errors="replace"))
        if not isinstance(js, dict):
            return info

        statuses = [str(s) for s in js.get("status", []) if s]
        info["status"] = ", ".join(statuses) or None

        ns = [
            str(n.get("ldhName", "")).lower()
            for n in js.get("nameservers", [])
            if isinstance(n, dict) and n.get("ldhName")
        ]
        if ns:
            info["nameservers"] = ", ".join(ns)

        for ev in js.get("events", []):
            if not isinstance(ev, dict):
                continue
            act = ev.get("eventAction", "")
            dt = str(ev.get("eventDate", ""))
            if act == "registration" and dt:
                info["created"] = dt[:19]
            elif act == "last changed" and dt:
                info["updated"] = dt[:19]
            elif act == "expiration" and dt:
                info["expires"] = dt[:19]

        for ent in js.get("entities", []):
            if not isinstance(ent, dict):
                continue
            roles = ent.get("roles", [])
            if isinstance(roles, list) and "registrar" in roles:
                vcard_arr = ent.get("vcardArray")
                if (
                    isinstance(vcard_arr, list)
                    and len(vcard_arr) >= 2
                    and isinstance(vcard_arr[1], list)
                ):
                    for item in vcard_arr[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn" and item[3]:
                            info["registrar"] = str(item[3])
                            break
    except Exception as exc:
        logger.warning("RDAP lookup failed for %s: %s", domain, exc)
    return info


def resolve_host(sub: str, root_domain: str) -> dict:
    return {
        "host": sub,
        "ip": resolve_public_ip(sub, fallback="UNRESOLVED"),
        "tag": classify_subdomain(sub, root_domain),
    }


def fetch_subdomains(domain: str) -> list[dict]:
    found: set[str] = set()

    try:
        status_code, raw_bytes, _ = safe_get_bounded(
            HTTP_SESSION,
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            timeout=12,
            max_bytes=MAX_CRTSH_BYTES,
        )
        if status_code == 200 and raw_bytes:
            entries = json.loads(raw_bytes.decode("utf-8", errors="replace"))
            if isinstance(entries, list):
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    name_val = entry.get("name_value", "")
                    for line in str(name_val).splitlines():
                        sub = line.strip().lower().removeprefix("*.")
                        if (sub.endswith("." + domain) or sub == domain) and is_valid_domain(sub):
                            found.add(sub)
    except Exception as exc:
        logger.warning("crt.sh lookup failed for %s: %s", domain, exc)

    try:
        status_code, raw_bytes, _ = safe_get_bounded(
            HTTP_SESSION,
            "https://api.hackertarget.com/hostsearch/",
            params={"q": domain},
            timeout=10,
            max_bytes=MAX_HACKERTARGET_BYTES,
        )
        if status_code == 200 and raw_bytes:
            body = raw_bytes.decode("utf-8", errors="replace").strip()
            lower_body = body.lower()
            is_api_error = (
                not body
                or bool(re.match(r"^error(?:\s|:|$)", lower_body))
                or "error check your search parameter" in lower_body
                or "api count exceeded" in lower_body
            )
            if not is_api_error:
                for line in body.splitlines():
                    parts = line.split(",")
                    if len(parts) >= 2:
                        sub = parts[0].strip().lower()
                        if (sub.endswith("." + domain) or sub == domain) and is_valid_domain(sub):
                            found.add(sub)
    except Exception as exc:
        logger.warning("HackerTarget lookup failed for %s: %s", domain, exc)

    targets = sorted(found)[:MAX_SUBDOMAINS]
    if not targets:
        return []

    futures = {DNS_EXECUTOR.submit(resolve_host, sub, domain): sub for sub in targets}
    done, not_done = wait(futures.keys(), timeout=DNS_BATCH_TIMEOUT_SEC)

    resolved_map: dict[str, dict] = {}
    for fut in done:
        sub = futures[fut]
        try:
            resolved_map[sub] = fut.result()
        except Exception:
            resolved_map[sub] = {
                "host": sub,
                "ip": "UNRESOLVED",
                "tag": classify_subdomain(sub, domain),
            }

    for fut in not_done:
        fut.cancel()
        sub = futures[fut]
        resolved_map[sub] = {
            "host": sub,
            "ip": "TIMEOUT",
            "tag": classify_subdomain(sub, domain),
        }

    # Sort HIGH-VALUE and DEV/STAGING first so critical surface isn't missed.
    priority = {"HIGH-VALUE": 0, "DEV/STAGING": 1, "API": 2, "MAIL": 3, "STANDARD": 4}
    rows = [resolved_map[sub] for sub in targets]
    rows.sort(key=lambda r: (priority.get(r["tag"], 5), r["ip"] in ("UNRESOLVED", "TIMEOUT"), r["host"]))
    return rows


def _cache_get(cache_key: str) -> dict | None:
    now = time.monotonic()
    with _cache_lock:
        entry = _scan_cache.get(cache_key)
        if not entry:
            return None
        ts, payload = entry
        if now - ts > CACHE_TTL_SECONDS:
            _scan_cache.pop(cache_key, None)
            return None
        _scan_cache.move_to_end(cache_key)
        return payload


def _cache_set(cache_key: str, payload: dict) -> None:
    now = time.monotonic()
    with _cache_lock:
        _scan_cache[cache_key] = (now, payload)
        _scan_cache.move_to_end(cache_key)
        while len(_scan_cache) > CACHE_MAX_ENTRIES:
            _scan_cache.popitem(last=False)


@app.before_request
def enforce_host_header():
    if app.testing:
        return None
    host = request.headers.get("Host", "").strip().lower()
    if host not in ALLOWED_HOSTS:
        logger.warning("Blocked request with disallowed Host header: %s", host)
        return jsonify({"error": "Forbidden host"}), 403
    return None


@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'; "
        "form-action 'none'"
    )
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


@app.errorhandler(429)
def ratelimit_handler(_e):
    return jsonify({"error": "Rate limit exceeded. Maximum 10 requests per minute allowed."}), 429


@app.errorhandler(404)
def not_found_handler(_e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Endpoint not found"}), 404
    return "Not Found", 404


@app.errorhandler(405)
def method_not_allowed_handler(_e):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Method not allowed"}), 405
    return "Method Not Allowed", 405


@app.errorhandler(500)
def internal_error_handler(exc):
    logger.exception("Unhandled server error: %s", exc)
    if request.path.startswith("/api/"):
        return jsonify({"error": "Internal server error"}), 500
    return "Internal Server Error", 500


@app.route("/api/domain", methods=["GET"])
@limiter.limit("10 per minute")
def domain_recon():
    if request.headers.get("X-Sift-Authorized", "").strip().lower() != "true":
        return jsonify({"error": "Authorization confirmation required before scanning."}), 403

    raw_target = request.args.get("target", "")
    parsed = parse_target(raw_target)
    if not parsed["valid"]:
        return jsonify({"error": "Invalid or disallowed domain/email target"}), 400

    mode = parsed["mode"]
    domain = parsed["domain"]
    email = parsed["email"]
    cache_key = f"{mode}:{email or domain}"

    audit_target = mask_email(email) if mode == "email" else domain
    logger.info("SCAN mode=%s target=%s client=%s", mode, audit_target, get_remote_address())

    cached = _cache_get(cache_key)
    if cached is not None:
        resp = jsonify(cached)
        resp.headers["X-Cache"] = "HIT"
        return resp

    resolved_ip = resolve_public_ip(domain, fallback="N/A")

    registrar = "N/A"
    org = "N/A"
    country = "N/A"
    created = "N/A"
    updated = "N/A"
    expires = "N/A"
    nameservers = "N/A"
    status = "N/A"
    raw_text = ""

    try:
        w = whois.whois(domain)
        registrar = fmt_single(getattr(w, "registrar", None))
        org = fmt_single(w.get("org") if hasattr(w, "get") else getattr(w, "org", None))
        country = fmt_single(w.get("country") if hasattr(w, "get") else getattr(w, "country", None))
        created = fmt_single(getattr(w, "creation_date", None))
        updated = fmt_single(getattr(w, "updated_date", None))
        expires = fmt_single(getattr(w, "expiration_date", None))
        ns_list = fmt_unique_list(getattr(w, "name_servers", None))
        if ns_list:
            nameservers = ", ".join(ns_list)
        st_list = fmt_unique_list(getattr(w, "status", None))
        if st_list:
            status = ", ".join(st_list[:4])
        if getattr(w, "text", None):
            raw_text = str(w.text).strip()[:MAX_RAW_WHOIS_CHARS]
    except Exception as exc:
        logger.warning("python-whois failed for %s: %s", domain, exc)

    if "N/A" in (registrar, created, updated, expires, nameservers, status):
        rd = rdap_lookup(domain)
        if registrar == "N/A" and rd.get("registrar"):
            registrar = rd["registrar"]
        if created == "N/A" and rd.get("created"):
            created = rd["created"]
        if updated == "N/A" and rd.get("updated"):
            updated = rd["updated"]
        if expires == "N/A" and rd.get("expires"):
            expires = rd["expires"]
        if nameservers == "N/A" and rd.get("nameservers"):
            nameservers = rd["nameservers"]
        if status == "N/A" and rd.get("status"):
            status = rd["status"]

    if not raw_text:
        raw_text = raw_socket_whois(domain)

    if not raw_text:
        raw_text = json.dumps(
            {
                "domain": domain,
                "resolved_ip": resolved_ip,
                "registrar": registrar,
                "org": org,
                "country": country,
                "created": created,
                "updated": updated,
                "expires": expires,
                "nameservers": nameservers,
                "status": status,
            },
            indent=2,
        )

    whois_data = {
        "domain": domain,
        "resolved_ip": resolved_ip,
        "registrar": registrar,
        "org": org,
        "country": country,
        "created": created,
        "updated": updated,
        "expires": expires,
        "nameservers": nameservers,
        "status": status,
        "raw": raw_text,
    }

    # Run subdomain discovery, email posture audit, and web TLS/headers audit in parallel.
    sub_fut = DNS_EXECUTOR.submit(fetch_subdomains, domain)
    email_fut = DNS_EXECUTOR.submit(analyze_email_posture, HTTP_SESSION, domain, email)
    web_fut = DNS_EXECUTOR.submit(audit_web_security, HTTP_SESSION, domain, resolved_ip)

    subs = sub_fut.result()
    email_posture = email_fut.result()
    web_security = web_fut.result()
    findings = build_findings_summary(domain, email_posture, web_security, subs)

    high_value_count = sum(1 for s in subs if s.get("tag") == "HIGH-VALUE")
    resolved_count = sum(1 for s in subs if s.get("ip") not in ("UNRESOLVED", "TIMEOUT"))

    payload = {
        "version": "2.0",
        "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "mode": mode,
        "target": email if mode == "email" else domain,
        "domain": domain,
        "whois": whois_data,
        "email_posture": email_posture,
        "web_security": web_security,
        "findings": findings,
        "subdomains": subs,
        "total_subdomains": len(subs),
        "high_value_subdomains": high_value_count,
        "resolved_subdomains": resolved_count,
    }
    _cache_set(cache_key, payload)

    resp = jsonify(payload)
    resp.headers["X-Cache"] = "MISS"
    return resp


@app.route("/", methods=["GET"])
def home():
    return send_file(BASE_DIR / "sift.html")


if __name__ == "__main__":
    app.run(host=SIFT_HOST, port=SIFT_PORT, debug=False, threaded=True)
