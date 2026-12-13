"""Core checks. Standard library only. Authorized targets only."""
from __future__ import annotations
import json, re, socket, ssl, urllib.request, urllib.error
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

@dataclass
class Finding:
    id: str; title: str; severity: str; detail: str; recommendation: str

SEV_SCORE = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
# Sent as the Origin of one extra GET to test whether the server reflects
# arbitrary origins in Access-Control-Allow-Origin. It never resolves.
PROBE_ORIGIN = "https://sentinelscope-probe.example"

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

def fetch(url, timeout=10, extra_headers=None, max_bytes=65536):
    headers = {"User-Agent": "SentinelScope/1.2 (authorized security audit)"}
    headers.update(extra_headers or {})
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, _normalize_headers(r.headers), r.read(max_bytes)
    except urllib.error.HTTPError as e:
        return e.code, _normalize_headers(e.headers), e.read(max_bytes)

def check_headers(headers):
    """Presence of the core headers. Values are graded by check_csp(),
    check_hsts() and check_policy_headers()."""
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

def parse_csp(value):
    """Parse a CSP header into {directive: [sources]}. Per spec the first
    occurrence of a repeated directive wins and later ones are ignored."""
    directives = {}
    for part in (value or "").split(";"):
        tokens = part.split()
        if tokens and tokens[0].lower() not in directives:
            directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return directives

def check_csp(headers):
    """Grade the CSP value. A missing CSP is reported by check_headers()."""
    h = _normalize_headers(headers); out = []
    if "content-security-policy" not in h:
        if "content-security-policy-report-only" in h:
            out.append(Finding("csp-report-only", "CSP is report-only (not enforced)", "low",
                               "Only Content-Security-Policy-Report-Only is present; violations are reported, not blocked.",
                               "Enforce the policy with Content-Security-Policy once reports are clean."))
        return out
    d = parse_csp(h["content-security-policy"])
    # Fetch directives fall back to default-src; base-uri/frame-ancestors do not.
    script = d.get("script-src", d.get("default-src"))
    style = d.get("style-src", d.get("default-src"))
    obj = d.get("object-src", d.get("default-src"))
    if script is not None:
        # Browsers ignore 'unsafe-inline' when a nonce/hash is present.
        mitigated = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
                        or s == "'strict-dynamic'" for s in script)
        if "'unsafe-inline'" in script and not mitigated:
            out.append(Finding("csp-unsafe-inline-script", "CSP allows inline scripts", "high",
                               "script sources include 'unsafe-inline', which largely defeats CSP XSS protection.",
                               "Remove 'unsafe-inline'; use nonces or hashes for inline scripts."))
        if "'unsafe-eval'" in script:
            out.append(Finding("csp-unsafe-eval", "CSP allows eval()", "high",
                               "script sources include 'unsafe-eval'.",
                               "Remove 'unsafe-eval' and refactor eval-like code."))
        if "*" in script:
            out.append(Finding("csp-wildcard-script", "CSP allows scripts from any origin", "high",
                               "script sources include the * wildcard.",
                               "Allowlist specific trusted script origins instead of *."))
        elif "https:" in script or "http:" in script:
            out.append(Finding("csp-scheme-script", "CSP allows scripts from any site over a scheme", "medium",
                               "script sources include a bare https:/http: scheme source.",
                               "Allowlist specific trusted script origins instead of a scheme."))
        if "data:" in script:
            out.append(Finding("csp-data-script", "CSP allows data: scripts", "medium",
                               "script sources include data:, usable to inject script payloads.",
                               "Remove data: from script sources."))
    if style is not None and "'unsafe-inline'" in style:
        out.append(Finding("csp-unsafe-inline-style", "CSP allows inline styles", "low",
                           "style sources include 'unsafe-inline'.",
                           "Prefer nonces/hashes or external stylesheets."))
    if "default-src" not in d:
        out.append(Finding("csp-no-default-src", "CSP has no default-src", "medium",
                           "Directives not listed explicitly are unrestricted without a default-src fallback.",
                           "Add a restrictive default-src, e.g. default-src 'self'."))
    if obj is None:
        out.append(Finding("csp-no-object-src", "CSP does not restrict object-src", "medium",
                           "Neither object-src nor default-src is set, so plugins/objects are unrestricted.",
                           "Add object-src 'none' unless plugins are required."))
    elif "*" in obj:
        out.append(Finding("csp-wildcard-object", "CSP allows objects from any origin", "medium",
                           "Effective object-src includes the * wildcard.",
                           "Set object-src 'none' unless plugins are required."))
    if "base-uri" not in d:
        out.append(Finding("csp-no-base-uri", "CSP has no base-uri", "low",
                           "Without base-uri an injected <base> tag can redirect relative URLs.",
                           "Add base-uri 'self' (or 'none')."))
    elif "*" in d["base-uri"]:
        out.append(Finding("csp-wildcard-base-uri", "CSP base-uri allows any origin", "medium",
                           "base-uri includes the * wildcard.",
                           "Restrict base-uri to 'self' or 'none'."))
    if "*" in d.get("frame-ancestors", []):
        out.append(Finding("csp-wildcard-frame-ancestors", "CSP allows framing by any site", "high",
                           "frame-ancestors includes the * wildcard, so clickjacking protection is void.",
                           "Restrict frame-ancestors to 'none' or trusted origins."))
    return out

def check_hsts(headers):
    """Grade the HSTS value. A missing header is reported by check_headers()."""
    h = _normalize_headers(headers); out = []
    value = h.get("strict-transport-security")
    if value is None:
        return out
    tokens = [p.strip().lower() for p in value.split(";") if p.strip()]
    names = {t.split("=", 1)[0].strip() for t in tokens}
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value.lower())
    max_age = int(match.group(1)) if match else None
    if max_age is None:
        out.append(Finding("hsts-no-max-age", "HSTS has no valid max-age", "medium",
                           f"Strict-Transport-Security: {value}",
                           "Set max-age=31536000 (one year)."))
    elif max_age == 0:
        out.append(Finding("hsts-disabled", "HSTS disabled with max-age=0", "high",
                           "max-age=0 tells browsers to forget the HSTS policy.",
                           "Set max-age=31536000; includeSubDomains."))
    elif max_age < 15552000:  # 180 days
        out.append(Finding("hsts-short-max-age", "HSTS max-age is short", "medium",
                           f"max-age={max_age} ({max_age // 86400} days); short windows leave downgrade gaps.",
                           "Raise max-age to at least 31536000 (one year)."))
    elif max_age < 31536000:
        out.append(Finding("hsts-max-age-under-year", "HSTS max-age under one year", "low",
                           f"max-age={max_age} ({max_age // 86400} days).",
                           "Raise max-age to 31536000 (one year), required for preload."))
    if "includesubdomains" not in names:
        out.append(Finding("hsts-no-include-subdomains", "HSTS does not cover subdomains", "low",
                           "includeSubDomains is absent; subdomains can still be reached over HTTP.",
                           "Add includeSubDomains after verifying every subdomain serves HTTPS."))
    if "preload" not in names:
        out.append(Finding("hsts-no-preload", "HSTS preload not requested", "info",
                           "The preload directive is absent, so first visits are not protected by the preload list.",
                           "Consider preload once max-age>=31536000 and includeSubDomains are in place."))
    elif max_age is None or max_age < 31536000 or "includesubdomains" not in names:
        out.append(Finding("hsts-preload-requirements", "HSTS preload requirements not met", "low",
                           "preload requires max-age>=31536000 and includeSubDomains; the directive alone has no effect.",
                           "Meet the preload requirements or drop the directive."))
    return out

_SENSITIVE_FEATURES = {"camera", "microphone", "geolocation", "payment", "usb",
                       "serial", "bluetooth", "display-capture", "publickey-credentials-get"}

def check_policy_headers(headers):
    """COOP/COEP/CORP presence and value, plus value grading for
    Referrer-Policy, Permissions-Policy, X-Content-Type-Options and
    X-Frame-Options (their absence is reported by check_headers())."""
    h = _normalize_headers(headers); out = []
    isolation = [
        ("cross-origin-opener-policy", "COOP", {"same-origin": None, "same-origin-allow-popups": "info",
         "unsafe-none": "medium"}, "Set Cross-Origin-Opener-Policy: same-origin."),
        ("cross-origin-embedder-policy", "COEP", {"require-corp": None, "credentialless": None,
         "unsafe-none": "medium"}, "Set Cross-Origin-Embedder-Policy: require-corp or credentialless."),
        ("cross-origin-resource-policy", "CORP", {"same-origin": None, "same-site": None,
         "cross-origin": "medium"}, "Set Cross-Origin-Resource-Policy: same-origin (or same-site)."),
    ]
    for name, label, values, rec in isolation:
        value = h.get(name)
        if value is None:
            out.append(Finding(f"header-{name}", f"{label} missing", "low",
                               f"{name} header not present; cross-origin isolation is not declared.", rec))
            continue
        token = value.split(";")[0].strip().lower()
        if token not in values:
            out.append(Finding(f"{label.lower()}-invalid", f"{label} value not recognized", "low",
                               f"{name}: {value}", rec))
        elif values[token]:
            out.append(Finding(f"{label.lower()}-weak", f"{label} set to a weak value", values[token],
                               f"{name}: {token} gives little or no cross-origin isolation.", rec))
    referrer = h.get("referrer-policy")
    if referrer is not None:
        # A comma list is allowed; the last recognized token wins.
        known = {"no-referrer", "no-referrer-when-downgrade", "origin",
                 "origin-when-cross-origin", "same-origin", "strict-origin",
                 "strict-origin-when-cross-origin", "unsafe-url"}
        tokens = [t.strip().lower() for t in referrer.split(",") if t.strip().lower() in known]
        if not tokens:
            out.append(Finding("referrer-policy-invalid", "Referrer-Policy value not recognized", "low",
                               f"Referrer-Policy: {referrer}",
                               "Use strict-origin-when-cross-origin or stricter."))
        elif tokens[-1] == "unsafe-url":
            out.append(Finding("referrer-policy-unsafe-url", "Referrer-Policy leaks full URLs", "medium",
                               "unsafe-url sends the full URL, including path and query, to every origin.",
                               "Use strict-origin-when-cross-origin or stricter."))
        elif tokens[-1] == "no-referrer-when-downgrade":
            out.append(Finding("referrer-policy-weak", "Referrer-Policy is weak", "low",
                               "no-referrer-when-downgrade sends full URLs to same-scheme origins.",
                               "Use strict-origin-when-cross-origin or stricter."))
        elif tokens[-1] in ("origin", "origin-when-cross-origin"):
            out.append(Finding("referrer-policy-origin", "Referrer-Policy sends origin cross-site", "info",
                               f"Referrer-Policy: {tokens[-1]} discloses the origin to cross-site destinations.",
                               "Consider strict-origin-when-cross-origin."))
    permissions = h.get("permissions-policy")
    if permissions is not None:
        if not permissions.strip():
            out.append(Finding("permissions-policy-empty", "Permissions-Policy is empty", "low",
                               "The header is present but restricts nothing.",
                               "Restrict camera, microphone and geolocation by default."))
        else:
            open_features = []
            for feature, allowlist in re.findall(r"([a-z][a-z0-9-]*)\s*=\s*(\([^)]*\)|\*|self|none)", permissions.lower()):
                if feature in _SENSITIVE_FEATURES and "*" in allowlist:
                    open_features.append(feature)
            if open_features:
                out.append(Finding("permissions-policy-wildcard", "Permissions-Policy opens sensitive features to any origin",
                                   "medium", "Wildcard allowlist for: " + ", ".join(sorted(open_features)) + ".",
                                   "Restrict these features to self or specific trusted origins."))
    xcto = h.get("x-content-type-options")
    if xcto is not None and xcto.strip().lower() != "nosniff":
        out.append(Finding("xcto-invalid", "X-Content-Type-Options is not nosniff", "medium",
                           f"X-Content-Type-Options: {xcto}; browsers may MIME-sniff responses.",
                           "Set X-Content-Type-Options: nosniff."))
    xfo = h.get("x-frame-options")
    if xfo is not None and xfo.strip().upper() not in ("DENY", "SAMEORIGIN"):
        out.append(Finding("xfo-invalid", "X-Frame-Options value is ineffective", "low",
                           f"X-Frame-Options: {xfo}; only DENY and SAMEORIGIN are honored by modern browsers.",
                           "Use DENY/SAMEORIGIN or CSP frame-ancestors."))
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

def check_cors(headers, probe_origin=None):
    """Grade CORS response headers. Pass probe_origin (the Origin sent with
    the request) to detect servers that reflect arbitrary origins."""
    h = _normalize_headers(headers); out = []
    acao = h.get("access-control-allow-origin", "").strip()
    if not acao:
        return out
    creds = h.get("access-control-allow-credentials", "").strip().lower() == "true"
    if acao == "*":
        sev = "critical" if creds else "medium"
        out.append(Finding("cors-wildcard", "Wildcard CORS policy", sev,
                           "Access-Control-Allow-Origin: *" + (" with credentials" if creds else ""),
                           "Allow only trusted origins; never combine * with credentials."))
    elif acao == "null":
        out.append(Finding("cors-null-origin", "CORS allows the null origin", "high" if creds else "medium",
                           "Access-Control-Allow-Origin: null" + (" with credentials" if creds else "") +
                           "; sandboxed frames and local files send Origin: null.",
                           "Never allowlist the null origin; validate against trusted origins."))
    elif probe_origin and acao == probe_origin:
        out.append(Finding("cors-reflected-origin", "CORS reflects arbitrary origins",
                           "critical" if creds else "high",
                           f"Server echoed the probe Origin {probe_origin} in Access-Control-Allow-Origin"
                           + (" with credentials, so any site can read authenticated responses." if creds else "."),
                           "Validate Origin against an allowlist of trusted origins instead of reflecting it."))
    if acao != "*" and "origin" not in h.get("vary", "").lower():
        out.append(Finding("cors-no-vary-origin", "CORS response lacks Vary: Origin", "low",
                           "Origin-specific Access-Control-Allow-Origin without Vary: Origin can be cached and served to other origins.",
                           "Add Vary: Origin to CORS responses."))
    return out

def _cert_datetime(value):
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None

def evaluate_tls(version, cert, cipher=None, now=None):
    """Pure TLS grading from an established connection's negotiated version,
    peer certificate dict (ssl getpeercert() shape) and cipher tuple.
    No network access, so it is unit-testable offline. Note it can only see
    the negotiated parameters, not whether the server would also accept
    older protocols from a different client."""
    now = now or datetime.now(timezone.utc)
    cert = cert or {}; out = []
    if version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        out.append(Finding("tls-old", "Outdated TLS version", "high", version, "Require TLS 1.2 or newer."))
    if cipher:
        name = cipher[0] if isinstance(cipher, (tuple, list)) else str(cipher)
        bits = cipher[2] if isinstance(cipher, (tuple, list)) and len(cipher) > 2 else None
        weak = any(t in name.upper() for t in ("RC4", "DES-CBC", "3DES", "NULL", "EXPORT", "MD5", "ADH", "AECDH"))
        if weak or (bits is not None and bits < 128):
            out.append(Finding("tls-weak-cipher", "Weak TLS cipher negotiated", "high",
                               f"{name}" + (f" ({bits} bits)" if bits else ""),
                               "Disable weak ciphers; offer only modern AEAD suites."))
    expires = _cert_datetime(cert.get("notAfter"))
    if expires is not None:
        days = (expires - now).days
        if days < 0:
            out.append(Finding("tls-expired", "TLS certificate expired", "critical",
                               cert["notAfter"], "Renew the certificate immediately."))
        elif days < 7:
            out.append(Finding("tls-expiring", "TLS certificate expires within a week", "high",
                               f"{days} days left", "Renew now; automate renewal."))
        elif days < 30:
            out.append(Finding("tls-expiring", "TLS certificate expiring soon", "medium",
                               f"{days} days left", "Renew before expiry; automate renewal."))
    starts = _cert_datetime(cert.get("notBefore"))
    if starts is not None and starts > now:
        out.append(Finding("tls-not-yet-valid", "TLS certificate not yet valid", "high",
                           cert["notBefore"], "Check the certificate validity window and server clock."))
    if cert.get("issuer") and cert.get("issuer") == cert.get("subject"):
        out.append(Finding("tls-self-signed", "TLS certificate appears self-signed", "low",
                           "Issuer equals subject (heuristic); browsers will not trust it unless it is a private CA.",
                           "Use a publicly trusted certificate for public sites."))
    return out

def check_tls(host, port=443, timeout=10):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert(); version = ss.version(); cipher = ss.cipher()
        info = {"version": version, "expires": cert.get("notAfter"),
                "cipher": cipher[0] if cipher else None}
        return evaluate_tls(version, cert, cipher), info
    except Exception as e:
        return [Finding("tls-error", "TLS handshake failed", "high", str(e), "Verify certificate chain and TLS configuration.")], {}

_ACTIVE_TAGS = {"script", "link", "iframe", "form", "object", "embed"}
_RESOURCE_ATTRS = {"script": "src", "link": "href", "img": "src", "iframe": "src",
                   "form": "action", "video": "src", "audio": "src", "source": "src",
                   "track": "src", "embed": "src", "object": "data", "input": "src"}

class _ResourceParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.resources = []  # (tag, url, integrity, rel)
    def handle_starttag(self, tag, attrs):
        attr = _RESOURCE_ATTRS.get(tag)
        if attr is None:
            return
        values = dict(attrs)
        if values.get(attr):
            self.resources.append((tag, values[attr], values.get("integrity"),
                                   (values.get("rel") or "").lower()))

def _valid_integrity(value):
    return any(re.fullmatch(r"sha(256|384|512)-[A-Za-z0-9+/]+={0,2}(\?\S*)?", token)
               for token in (value or "").split())

def check_html(body, page_url):
    """Static HTML checks: mixed content on HTTPS pages and missing or
    malformed Subresource Integrity on cross-origin scripts/stylesheets.
    Only markup present in the fetched HTML is seen; resources injected by
    JavaScript at runtime are not."""
    if not body:
        return []
    text = body.decode("utf-8", "replace") if isinstance(body, (bytes, bytearray)) else body
    parser = _ResourceParser()
    try:
        parser.feed(text)
    except Exception:
        pass  # grade whatever was collected before the parse error
    page = urlparse(page_url); out = []; seen = set()
    for tag, url, integrity, rel in parser.resources:
        if url.strip().lower().startswith(("data:", "blob:", "javascript:", "#", "mailto:", "tel:")):
            continue
        absolute = urljoin(page_url, url.strip())
        parsed = urlparse(absolute)
        if parsed.scheme not in ("http", "https"):
            continue
        def add(finding):
            key = (finding.id, absolute)
            if key not in seen:
                seen.add(key); out.append(finding)
        if page.scheme == "https" and parsed.scheme == "http":
            active = tag in _ACTIVE_TAGS
            add(Finding("mixed-content-active" if active else "mixed-content-passive",
                        "Active mixed content" if active else "Passive mixed content",
                        "high" if active else "medium",
                        f"<{tag}> loads over plain HTTP on an HTTPS page: {absolute}",
                        "Serve every subresource over HTTPS."))
        external = bool(parsed.netloc) and parsed.netloc != page.netloc
        is_script = tag == "script"
        is_stylesheet = tag == "link" and "stylesheet" in rel.split()
        if external and (is_script or is_stylesheet):
            kind = "script" if is_script else "stylesheet"
            if not integrity:
                add(Finding(f"sri-missing-{kind}", f"Cross-origin {kind} without Subresource Integrity",
                            "medium" if is_script else "low",
                            f"<{tag}> {absolute} has no integrity attribute; a compromised CDN could alter it undetected.",
                            "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\", or self-host the file."))
            elif not _valid_integrity(integrity):
                add(Finding("sri-malformed", "Subresource Integrity value looks malformed", "low",
                            f"<{tag}> {absolute} integrity=\"{integrity}\" is not a sha256/384/512 hash; browsers may block the resource.",
                            "Use a valid integrity hash computed from the exact file bytes."))
    return out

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

def scan(url, tls=True, cors_probe=True):
    """Scan one page. tls=False skips the TLS handshake check;
    cors_probe=False skips the extra GET carrying a probe Origin header."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    p = urlparse(url); base = f"{p.scheme}://{p.netloc}"
    status, headers, body = fetch(url, max_bytes=262144)
    findings = (check_headers(headers) + check_csp(headers) + check_hsts(headers)
                + check_policy_headers(headers) + check_cookies(headers)
                + check_html(body, url))
    if cors_probe:
        try:
            _, probe_headers, _ = fetch(url, extra_headers={"Origin": PROBE_ORIGIN})
            findings += check_cors(probe_headers, probe_origin=PROBE_ORIGIN)
        except Exception:
            findings += check_cors(headers)
    else:
        findings += check_cors(headers)
    tls_info = {}
    if p.scheme == "https":
        if tls:
            f, tls_info = check_tls(p.hostname, p.port or 443); findings += f
    else:
        findings.append(Finding("no-https", "Site served over plain HTTP", "critical", url, "Redirect all traffic to HTTPS."))
    findings += check_paths(base)
    score = max(0, 100 - sum(SEV_SCORE[f.severity] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return {"target": url, "status": status, "tls": tls_info, "score": score, "grade": grade,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "findings": [asdict(f) for f in findings]}
