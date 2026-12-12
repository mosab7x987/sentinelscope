"""Core checks. Standard library only. Authorized targets only."""
from __future__ import annotations
import json, socket, ssl, urllib.request, urllib.error
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from urllib.parse import urlparse

@dataclass
class Finding:
    id: str; title: str; severity: str; detail: str; recommendation: str

SEV_SCORE = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}

def fetch(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": "SentinelScope/1.0 (authorized security audit)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read(65536)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read(65536)

def check_headers(headers):
    h = {k.lower(): v for k, v in headers.items()}; out = []
    rules = [
        ("strict-transport-security", "HSTS missing", "high", "Add Strict-Transport-Security: max-age=31536000; includeSubDomains"),
        ("content-security-policy", "Content-Security-Policy missing", "high", "Add a restrictive CSP to mitigate XSS and injection."),
        ("x-content-type-options", "X-Content-Type-Options missing", "medium", "Add X-Content-Type-Options: nosniff"),
        ("x-frame-options", "Clickjacking protection missing", "medium", "Add X-Frame-Options: DENY or frame-ancestors in CSP."),
        ("referrer-policy", "Referrer-Policy missing", "low", "Add Referrer-Policy: strict-origin-when-cross-origin"),
        ("permissions-policy", "Permissions-Policy missing", "low", "Restrict camera, microphone and geolocation by default."),
    ]
    for name, title, sev, rec in rules:
        if name not in h:
            out.append(Finding(f"header-{name}", title, sev, f"{name} header not present.", rec))
    if "server" in h:
        out.append(Finding("info-server", "Server banner disclosed", "low", h["server"], "Remove or genericize the Server header."))
    if "x-powered-by" in h:
        out.append(Finding("info-powered-by", "Technology disclosed", "low", h["x-powered-by"], "Remove X-Powered-By."))
    return out

def check_cookies(headers):
    raw = headers.get("Set-Cookie", ""); out = []
    if raw:
        low = raw.lower()
        for flag, sev in [("secure", "high"), ("httponly", "medium"), ("samesite", "medium")]:
            if flag not in low:
                out.append(Finding(f"cookie-{flag}", f"Cookie missing {flag}", sev,
                                   "A Set-Cookie header lacks this attribute.", f"Set the {flag} attribute on session cookies."))
    return out

def check_cors(headers):
    acao = headers.get("Access-Control-Allow-Origin", "")
    if acao.strip() == "*":
        creds = headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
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

def check_paths(base):
    out = []
    for path, sev in [("/.env", "critical"), ("/.git/config", "critical"), ("/.git/HEAD", "high"),
                      ("/backup.zip", "high"), ("/phpinfo.php", "high"), ("/server-status", "medium")]:
        try:
            status, _, body = fetch(base + path, timeout=6)
            if status == 200 and len(body) > 0:
                out.append(Finding(f"exposed{path}", f"Sensitive file exposed: {path}", sev,
                                   f"{path} returned HTTP 200.", "Block public access and rotate any leaked secrets."))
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
