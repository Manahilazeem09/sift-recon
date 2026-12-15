import json
import re
import socket
from concurrent.futures import ThreadPoolExecutor

import requests
import whois
from flask import Flask, jsonify, request, send_file
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
CORS(
    app,
    resources={
        r"/api/*": {
            "origins": ["http://127.0.0.1:5000", "http://localhost:5000"]
        }
    },
)
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    storage_uri="memory://",
)

DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$"
)


def is_valid_domain(domain: str) -> bool:
    return bool(domain and DOMAIN_REGEX.fullmatch(domain))


def clean_domain(raw: str) -> str:
    d = raw.strip().lower()
    if d.startswith(("http://", "https://")):
        d = re.sub(r"^https?://", "", d)
        d = d.split("/")[0].split(":")[0]
    else:
        d = d.rstrip("/")
    if d.startswith("www.") and d.count(".") >= 2:
        d = d[4:]
    return d


def fmt_single(val):
    if isinstance(val, list):
        items = [str(x).strip() for x in val if x is not None and str(x).strip()]
        return ", ".join(items) if items else "N/A"
    if val is None or str(val).strip() == "":
        return "N/A"
    return str(val).strip()


def fmt_unique_list(val):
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


def raw_socket_whois(domain: str) -> str:
    """Fallback raw WHOIS query over port 43 if needed."""
    try:
        tld = domain.split(".")[-1]
        server = "whois.iana.org"
        with socket.create_connection((server, 43), timeout=6) as s:
            s.sendall((tld + "\r\n").encode())
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        iana_resp = data.decode(errors="ignore")
        refer = ""
        for line in iana_resp.splitlines():
            if line.lower().startswith("refer:"):
                refer = line.split(":", 1)[1].strip()
                break
        target_srv = refer if refer else f"whois.nic.{tld}"
        with socket.create_connection((target_srv, 43), timeout=7) as s2:
            s2.sendall((domain + "\r\n").encode())
            out = b""
            while True:
                chunk = s2.recv(4096)
                if not chunk:
                    break
                out += chunk
        decoded = out.decode(errors="ignore").strip()
        return decoded if decoded else iana_resp.strip()
    except Exception:
        return ""


def rdap_lookup(domain: str) -> dict:
    info = {}
    try:
        r = requests.get(f"https://rdap.org/domain/{domain}", timeout=8)
        if r.status_code == 200:
            js = r.json()
            info["status"] = ", ".join(js.get("status", [])) or None
            ns = [n.get("ldhName", "").lower() for n in js.get("nameservers", []) if n.get("ldhName")]
            if ns:
                info["nameservers"] = ", ".join(ns)
            for ev in js.get("events", []):
                act = ev.get("eventAction", "")
                dt = ev.get("eventDate", "")
                if act == "registration" and dt:
                    info["created"] = dt[:19]
                elif act == "last changed" and dt:
                    info["updated"] = dt[:19]
                elif act == "expiration" and dt:
                    info["expires"] = dt[:19]
            for ent in js.get("entities", []):
                roles = ent.get("roles", [])
                if "registrar" in roles:
                    vcard = ent.get("vcardArray", [None, []])[1]
                    for item in vcard:
                        if item[0] == "fn" and item[3]:
                            info["registrar"] = str(item[3])
    except Exception:
        pass
    return info


def resolve_host(sub: str) -> dict:
    ip = "UNRESOLVED"
    try:
        ip = socket.gethostbyname(sub)
    except Exception:
        pass
    return {"host": sub, "ip": ip}


def fetch_subdomains(domain: str):
    found = set()
    try:
        r = requests.get(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            timeout=12,
            headers={"User-Agent": "SiftRecon/1.0"},
        )
        if r.status_code == 200:
            for entry in r.json():
                name_val = entry.get("name_value", "")
                for line in str(name_val).splitlines():
                    sub = line.strip().lower().lstrip("*.")
                    if (sub.endswith("." + domain) or sub == domain) and is_valid_domain(sub):
                        found.add(sub)
    except Exception:
        pass

    try:
        r2 = requests.get(
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            timeout=10,
            headers={"User-Agent": "SiftRecon/1.0"},
        )
        if r2.status_code == 200:
            body = r2.text.strip()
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
    except Exception:
        pass

    targets = sorted(found)[:80]
    if not targets:
        return []
    with ThreadPoolExecutor(max_workers=min(20, len(targets))) as executor:
        return list(executor.map(resolve_host, targets))


@app.errorhandler(429)
def ratelimit_handler(e):
    return jsonify({"error": "Rate limit exceeded. Maximum 10 requests per minute allowed."}), 429


@app.route("/api/domain", methods=["GET"])
@limiter.limit("10 per minute")
def domain_recon():
    raw_target = request.args.get("target", "")
    domain = clean_domain(raw_target)
    if not is_valid_domain(domain):
        return jsonify({"error": "Invalid domain target"}), 400

    resolved_ip = "N/A"
    try:
        resolved_ip = socket.gethostbyname(domain)
    except Exception:
        pass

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
            raw_text = str(w.text).strip()
    except Exception:
        pass

    # RDAP fallback for missing key fields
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

    # Raw socket WHOIS fallback if raw_text is still empty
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

    return jsonify({
        "domain": domain,
        "whois": whois_data,
        "subdomains": subs,
        "total_subdomains": len(subs),
    })

@app.route("/")
def home():
    return send_file("sift.html")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)