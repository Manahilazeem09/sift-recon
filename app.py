import ipaddress
import json
import logging
import os
import re
import socket
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path
from urllib.parse import urlsplit

import requests
import whois
from flask import Flask, jsonify, request, send_file
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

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
        }
    },
)

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["120 per hour"],
    storage_uri="memory://",
)

DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$"
)
BLOCKED_TLDS = {"local", "internal", "localhost", "lan", "home", "arpa", "onion", "invalid", "test"}

MAX_RAW_INPUT_LEN = 512
MAX_WHOIS_BYTES = 256 * 1024
MAX_RAW_WHOIS_CHARS = 50_000
MAX_RDAP_BYTES = 512 * 1024
MAX_CRTSH_BYTES = 4 * 1024 * 1024
MAX_HACKERTARGET_BYTES = 512 * 1024
MAX_SUBDOMAINS = 60
DNS_BATCH_TIMEOUT_SEC = 6.0

CACHE_TTL_SECONDS = 300
CACHE_MAX_ENTRIES = 128
_cache_lock = threading.Lock()
_domain_cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()

# Reuse HTTP connections and bound DNS worker threads globally across requests.
HTTP_SESSION = requests.Session()
HTTP_SESSION.headers.update({"User-Agent": "SiftRecon/1.1"})
DNS_EXECUTOR = ThreadPoolExecutor(max_workers=10, thread_name_prefix="sift-dns")


def is_valid_domain(domain: str) -> bool:
    if not domain or not DOMAIN_REGEX.fullmatch(domain):
        return False
    tld = domain.rsplit(".", 1)[-1]
    return tld not in BLOCKED_TLDS


def clean_domain(raw: str) -> str:
    if not isinstance(raw, str):
        return ""
    text = raw.strip()
    if not text or len(text) > MAX_RAW_INPUT_LEN:
        return ""

    # Reject non-HTTP(S) schemes like file://, ftp://, javascript:, data:, mailto:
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


def _safe_get_bounded(url: str, params: dict | None, timeout: int, max_bytes: int) -> tuple[int, bytes]:
    with HTTP_SESSION.get(
        url,
        params=params,
        timeout=timeout,
        stream=True,
        allow_redirects=True,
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
        return resp.status_code, bytes(buf[:max_bytes])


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

        # Prevent SSRF against internal/loopback hosts via spoofed referrals.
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
        status_code, raw_bytes = _safe_get_bounded(
            f"https://rdap.org/domain/{domain}",
            params=None,
            timeout=8,
            max_bytes=MAX_RDAP_BYTES,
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


def resolve_host(sub: str) -> dict:
    return {"host": sub, "ip": resolve_public_ip(sub, fallback="UNRESOLVED")}


def fetch_subdomains(domain: str) -> list[dict]:
    found: set[str] = set()

    try:
        status_code, raw_bytes = _safe_get_bounded(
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
        status_code, raw_bytes = _safe_get_bounded(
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

    futures = {DNS_EXECUTOR.submit(resolve_host, sub): sub for sub in targets}
    done, not_done = wait(futures.keys(), timeout=DNS_BATCH_TIMEOUT_SEC)

    resolved_map: dict[str, str] = {}
    for fut in done:
        sub = futures[fut]
        try:
            res = fut.result()
            resolved_map[sub] = res["ip"]
        except Exception:
            resolved_map[sub] = "UNRESOLVED"

    for fut in not_done:
        fut.cancel()
        resolved_map[futures[fut]] = "TIMEOUT"

    return [{"host": sub, "ip": resolved_map.get(sub, "UNRESOLVED")} for sub in targets]


def _cache_get(domain: str) -> dict | None:
    now = time.monotonic()
    with _cache_lock:
        entry = _domain_cache.get(domain)
        if not entry:
            return None
        ts, payload = entry
        if now - ts > CACHE_TTL_SECONDS:
            _domain_cache.pop(domain, None)
            return None
        _domain_cache.move_to_end(domain)
        return payload


def _cache_set(domain: str, payload: dict) -> None:
    now = time.monotonic()
    with _cache_lock:
        _domain_cache[domain] = (now, payload)
        _domain_cache.move_to_end(domain)
        while len(_domain_cache) > CACHE_MAX_ENTRIES:
            _domain_cache.popitem(last=False)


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
    raw_target = request.args.get("target", "")
    domain = clean_domain(raw_target)
    if not is_valid_domain(domain):
        return jsonify({"error": "Invalid or disallowed domain target"}), 400

    cached = _cache_get(domain)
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

    # Only query RDAP if any core field is still missing.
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

    subs = fetch_subdomains(domain)

    payload = {
        "domain": domain,
        "whois": whois_data,
        "subdomains": subs,
        "total_subdomains": len(subs),
    }
    _cache_set(domain, payload)

    resp = jsonify(payload)
    resp.headers["X-Cache"] = "MISS"
    return resp


@app.route("/", methods=["GET"])
def home():
    return send_file(BASE_DIR / "sift.html")


if __name__ == "__main__":
    app.run(host=SIFT_HOST, port=SIFT_PORT, debug=False, threaded=True)
