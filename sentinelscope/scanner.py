"""Core checks. Standard library only. Authorized targets only."""
from __future__ import annotations
import json, re, socket, ssl, urllib.request, urllib.error
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from urllib.parse import urlparse

@dataclass
class Finding:
    id: str; title: str; severity: str; detail: str; recommendation: str

SEV_SCORE = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}

def _normalize_headers(headers):
    """Lowercase header names; keep every Set-Cookie value as a list."""
    out = {}
    items = headers.items() if hasattr(headers, "items") else []
    for key, value in items:
        name = key.lower()
        if name == "set-cookie":
            if isinstance(value, list):
                out.setdefault(name, []).extend(value)
            else:
                out.setdefault(name, []).append(value)
        else:
            out[name] = value
    # email.message.Message keeps duplicates accessible via get_all.
    get_all = getattr(headers, "get_all", None)
    if get_all is not None:
        cookies = get_all("Set-Cookie") or []
        if cookies:
            out["set-cookie"] = list(cookies)
    return out

def fetch(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": "SentinelScope/1.1 (authorized security audit)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, _normalize_headers(r.headers), r.read(65536)
    except urllib.error.HTTPError as e:
        return e.code, _normalize_headers(e.headers), e.read(65536)

def check_headers(headers):
    h = _normalize_headers(headers); out = []
    csp = h.get("content-security-policy", "")
    has_frame_ancestors = "frame-ancestors" in csp.lower()
    rules = [
        ("strict-transport-security", "HSTS missing", "high", "Add Strict-Transport-Security: max-age=31536000; includeSubDomains"),
        ("content-security-policy", "Content-Security-Policy missing", "high", "Add a restrictive CSP to mitigate XSS and injection."),
        ("x-content-type-options", "X-Content-Type-Options missing", "medium", "Add X-Content-Type-Options: nosniff"),
        ("x-frame-options", "Clickjacking protection missing", "medium", "Add X-Frame-Options: DENY or frame-ancestors in CSP."),
        ("referrer-policy", "Referrer-Policy missing", "low", "Add Referrer-Policy: strict-origin-when-cross-origin"),
        ("permissions-policy", "Permissions-Policy missing", "low", "Restrict camera, microphone and geolocation by default."),
    ]
    for name, title, sev, rec in rules:
        if name == "x-frame-options" and has_frame_ancestors:
            continue  # CSP frame-ancestors is a valid clickjacking defense
        if name not in h:
            out.append(Finding(f"header-{name}", title, sev, f"{name} header not present.", rec))
    if "server" in h:
        out.append(Finding("info-server", "Server banner disclosed", "low", h["server"], "Remove or genericize the Server header."))
    if "x-powered-by" in h:
        out.append(Finding("info-powered-by", "Technology disclosed", "low", h["x-powered-by"], "Remove X-Powered-By."))
    return out

def check_cookies(headers):
    h = _normalize_headers(headers); out = []
    raw = h.get("set-cookie", [])
    cookies = raw if isinstance(raw, list) else [raw]
    for cookie in cookies:
        if not cookie:
            continue
        parts = cookie.split(";")
        name = parts[0].split("=", 1)[0].strip() or "cookie"
        attrs = {part.split("=", 1)[0].strip().lower() for part in parts[1:]}
        for flag, sev in [("secure", "high"), ("httponly", "medium"), ("samesite", "medium")]:
            if flag not in attrs:
                out.append(Finding(f"cookie-{flag}", f"Cookie missing {flag}", sev,
                                   f"Cookie '{name}' lacks the {flag} attribute.",
                                   f"Set the {flag} attribute on session cookies."))
    return out

def check_cors(headers):
    h = _normalize_headers(headers)
    acao = h.get("access-control-allow-origin", "")
    if acao.strip() == "*":
        creds = h.get("access-control-allow-credentials", "").lower() == "true"
        sev = "critical" if creds else "medium"
        return [Finding("cors-wildcard", "Wildcard CORS policy", sev,
                        "Access-Control-Allow-Origin: *" + (" with credentials" if creds else ""),
                        "Allow only trusted origins; never combine * with credentials.")]
    return []

def check_tls(host, port=443):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert(); version = ss.version()
        out = []
        if version in ("TLSv1", "TLSv1.1", "SSLv3"):
            out.append(Finding("tls-old", "Outdated TLS version", "high", version, "Require TLS 1.2 or newer."))
        exp = cert.get("notAfter")
        if exp:
            dt = datetime.strptime(exp, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (dt - datetime.now(timezone.utc)).days
            if days < 0:
                out.append(Finding("tls-expired", "TLS certificate expired", "critical", exp, "Renew the certificate immediately."))
            elif days < 30:
                out.append(Finding("tls-expiring", "TLS certificate expiring soon", "medium", f"{days} days left", "Renew before expiry; automate renewal."))
        return out, {"version": version, "expires": exp}
    except Exception as e:
        return [Finding("tls-error", "TLS handshake failed", "high", str(e), "Verify certificate chain and TLS configuration.")], {}

def _looks_like_exposed(path, body, headers):
    """Content check so SPA fallbacks (HTTP 200 HTML) are not false positives."""
    if not body:
        return False
    text = body[:8192].decode("utf-8", "replace")
    low = text.lower()
    is_html = low.lstrip().startswith(("<!doctype", "<html"))
    if path == "/.env":
        return not is_html and any("=" in line and not line.strip().startswith("#")
                                   for line in text.splitlines())
    if path == "/.git/config":
        return "[core]" in low or "repositoryformatversion" in low
    if path == "/.git/HEAD":
        return text.strip().startswith("ref:") or bool(re.fullmatch(r"[0-9a-f]{40}", text.strip()))
    if path == "/backup.zip":
        return body[:4] == b"PK\x03\x04"
    if path == "/phpinfo.php":
        return "phpinfo" in low or "php version" in low
    if path == "/server-status":
        return "server status" in low or "server version" in low
    return not is_html

def check_paths(base):
    out = []
    for path, sev in [("/.env", "critical"), ("/.git/config", "critical"), ("/.git/HEAD", "high"),
                      ("/backup.zip", "high"), ("/phpinfo.php", "high"), ("/server-status", "medium")]:
        try:
            status, headers, body = fetch(base + path, timeout=6)
            if status == 200 and _looks_like_exposed(path, body, headers):
                out.append(Finding(f"exposed{path}", f"Sensitive file exposed: {path}", sev,
                                   f"{path} returned HTTP 200 with matching content.", "Block public access and rotate any leaked secrets."))
        except Exception:
            pass
    return out

def scan(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    p = urlparse(url); base = f"{p.scheme}://{p.netloc}"
    status, headers, _ = fetch(url)
    findings = check_headers(headers) + check_cookies(headers) + check_cors(headers)
    tls_info = {}
    if p.scheme == "https":
        f, tls_info = check_tls(p.hostname, p.port or 443); findings += f
    else:
        findings.append(Finding("no-https", "Site served over plain HTTP", "critical", url, "Redirect all traffic to HTTPS."))
    findings += check_paths(base)
    score = max(0, 100 - sum(SEV_SCORE[f.severity] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return {"target": url, "status": status, "tls": tls_info, "score": score, "grade": grade,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "findings": [asdict(f) for f in findings]}
