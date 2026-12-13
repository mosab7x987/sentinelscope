"""Core checks. Standard library only. Authorized targets only."""
from __future__ import annotations
import json, re, socket, ssl, urllib.request, urllib.error, zlib
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from datetime import datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from . import SCHEMA_VERSION, __version__
from .cert_analysis import analyze_certificate, analyze_chain
from .dns_checks import DEFAULT_DOH_URL, check_dns
from .findings import Finding, SEV_SCORE, SEVERITY_ORDER, grade_for_score  # re-exported
# Sent as the Origin of one extra GET to test whether the server reflects
# arbitrary origins in Access-Control-Allow-Origin. It never resolves.
PROBE_ORIGIN = "https://sentinelscope-probe.example"

# --- Resource limits -------------------------------------------------------
# Every network read is bounded; nothing is fetched without a timeout
# and a byte cap. Defaults and hard caps (see README "Resource limits"):
#   timeout          per-request seconds, --timeout / config `timeout`
#   max_body_bytes   main page body cap, --max-body-bytes / config key
#   max_urls         batch size, --max-urls (hard cap MAX_URLS_HARD)
#   concurrency      parallel targets, --concurrency (hard cap below)
# Fixed caps that are deliberately not configurable: the CORS probe and
# exposed-file probes read at most SMALL_BODY_MAX bytes (only headers /
# a content sniff are needed), a sitemap download at most
# SITEMAP_MAX_BYTES and its gzip expansion at most
# SITEMAP_DECOMPRESSED_MAX, a DoH answer at most 256 KiB (dns_checks),
# redirect chains stop after MAX_REDIRECTS hops, and HTML findings are
# capped so a pathological page cannot produce an unbounded report.
TIMEOUT_DEFAULT = 10
TIMEOUT_MAX = 60            # per-request timeout ceiling, seconds
MAX_BODY_DEFAULT = 262144   # 256 KiB of the main page body
MAX_BODY_MIN = 1024
MAX_BODY_HARD = 16777216    # 16 MiB ceiling for --max-body-bytes
SMALL_BODY_MAX = 65536      # CORS probe / exposed-file probe body cap
SITEMAP_MAX_BYTES = 2097152         # 2 MiB sitemap download cap
SITEMAP_DECOMPRESSED_MAX = 16777216  # 16 MiB gzip expansion cap
MAX_HTML_RESOURCES = 10000  # subresource tags examined per page
MAX_HTML_FINDINGS = 200     # distinct HTML findings listed per page


def _validate_limits(timeout, max_body_bytes):
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
            or not 0 < timeout <= TIMEOUT_MAX:
        raise ValueError(f"timeout must be a number of seconds in "
                         f"(0, {TIMEOUT_MAX}], got {timeout!r}")
    if isinstance(max_body_bytes, bool) \
            or not isinstance(max_body_bytes, int) \
            or not MAX_BODY_MIN <= max_body_bytes <= MAX_BODY_HARD:
        raise ValueError(f"max_body_bytes must be an integer between "
                         f"{MAX_BODY_MIN} and {MAX_BODY_HARD}, "
                         f"got {max_body_bytes!r}")


def _header_text(value):
    """Coerce a header value to text. Network headers are always str;
    this only hardens the library API against None/bytes/numbers."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("latin-1", "replace")
    return value if isinstance(value, str) else str(value)


# Headers whose repeated occurrences are NOT comma-joined:
# - set-cookie: each occurrence is a separate cookie (list).
# - content-security-policy / -report-only: each occurrence is a
#   separate policy and browsers enforce all of them (list; check_csp
#   grades the intersection).
# - strict-transport-security: RFC 6797 says a UA processes only the
#   first STS header field, so the first occurrence wins.
_LIST_HEADERS = {"set-cookie", "content-security-policy",
                 "content-security-policy-report-only"}
_FIRST_WINS_HEADERS = {"strict-transport-security"}


def _normalize_headers(headers):
    """Lowercase header names and resolve repeated headers.

    Accepts a dict (a list value means the header occurred repeatedly)
    or an email.message.Message from a real response (items() yields
    every occurrence). Repeated fields are comma-joined per HTTP field
    combination rules, except the headers in _LIST_HEADERS (kept as a
    list) and _FIRST_WINS_HEADERS (first occurrence wins). A single
    occurrence stays a plain string, so existing callers are unchanged.
    """
    occurrences = {}
    items = headers.items() if hasattr(headers, "items") else []
    for key, value in items:
        name = _header_text(key).strip().lower()
        if not name:
            continue
        values = value if isinstance(value, (list, tuple)) else [value]
        occurrences.setdefault(name, []).extend(_header_text(v) for v in values)
    # email.message.Message keeps duplicates accessible via get_all;
    # items() already yielded them, but prefer get_all for Set-Cookie
    # so folded/continued values match what the parser saw.
    get_all = getattr(headers, "get_all", None)
    if get_all is not None:
        cookies = get_all("Set-Cookie") or []
        if cookies:
            occurrences["set-cookie"] = [_header_text(c) for c in cookies]
    out = {}
    for name, values in occurrences.items():
        if name in _LIST_HEADERS:
            out[name] = values if len(values) > 1 else values[0]
        elif name in _FIRST_WINS_HEADERS:
            out[name] = values[0]
        else:
            out[name] = ", ".join(values)
    return out


def _header_values(headers, name):
    """All values of a possibly-list header, as a list of strings."""
    value = headers.get(name)
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


MAX_REDIRECTS = 10       # hard stop while following a chain
LONG_CHAIN = 5           # more hops than this is reported (low)
_REDIRECT_CODES = {301, 302, 303, 307, 308}

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # surface the 3xx response instead of following it

def _decompress(body, headers, cap):
    """Decode a gzip/deflate body (the only encodings we advertise), capped
    so a small compressed payload cannot expand without bound. A truncated
    stream yields whatever decoded before the cut."""
    encoding = (headers.get("content-encoding") or "").strip().lower()
    if not body or encoding in ("", "identity"):
        return body
    try:
        if encoding in ("gzip", "x-gzip"):
            return zlib.decompressobj(31).decompress(body, cap)
        if encoding == "deflate":
            try:
                return zlib.decompressobj().decompress(body, cap)
            except zlib.error:
                return zlib.decompressobj(-15).decompress(body, cap)
    except zlib.error:
        return body
    return body  # e.g. br: not advertised, left as-is (HTML checks see noise)

def _request_once(url, timeout, extra_headers, max_bytes):
    headers = {"User-Agent": f"SentinelScope/{__version__} (authorized security audit)",
               "Accept-Encoding": "gzip, deflate"}
    headers.update(extra_headers or {})
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as r:
            status, raw_headers, body = r.status, r.headers, r.read(max_bytes)
    except urllib.error.HTTPError as e:
        status, raw_headers, body = e.code, e.headers, e.read(max_bytes)
    normalized = _normalize_headers(raw_headers)
    return status, normalized, _decompress(body, normalized, max_bytes)

def fetch_with_redirects(url, timeout=TIMEOUT_DEFAULT, extra_headers=None,
                         max_bytes=SMALL_BODY_MAX):
    """GET following redirects manually so the chain can be reported.
    Returns (status, headers, body, chain, final_url); chain is a list of
    {"url", "status", "location"} hops. Stops at MAX_REDIRECTS hops, on a
    loop, or before a non-http(s) Location (never fetched)."""
    chain, visited, current = [], [url], url
    while True:
        status, headers, body = _request_once(current, timeout, extra_headers, max_bytes)
        location = headers.get("location")
        if status not in _REDIRECT_CODES or not location:
            return status, headers, body, chain, current
        nxt = urljoin(current, location.strip())
        chain.append({"url": current, "status": status, "location": nxt})
        if (len(chain) >= MAX_REDIRECTS or nxt in visited
                or urlparse(nxt).scheme not in ("http", "https")):
            return status, headers, body, chain, current
        visited.append(nxt); current = nxt

def fetch(url, timeout=TIMEOUT_DEFAULT, extra_headers=None,
          max_bytes=SMALL_BODY_MAX):
    status, headers, body, _chain, _final = fetch_with_redirects(
        url, timeout=timeout, extra_headers=extra_headers, max_bytes=max_bytes)
    return status, headers, body

def evaluate_redirects(chain):
    """Grade a redirect chain (pure, offline-testable). Each hop is a dict
    with url/status/location; relative locations are resolved."""
    out = []
    if not chain:
        return out
    hops = [(h["url"], urljoin(h["url"], h["location"])) for h in chain
            if isinstance(h, dict) and h.get("url") and h.get("location")]
    if not hops:
        return out
    downgrades = [f"{src} -> {dst}" for src, dst in hops
                  if urlparse(src).scheme == "https" and urlparse(dst).scheme == "http"]
    if downgrades:
        out.append(Finding("redirect-https-downgrade", "Redirect downgrades HTTPS to HTTP", "high",
                           "; ".join(downgrades),
                           "Redirect only to HTTPS URLs; an HTTP hop exposes the request to interception and tampering."))
    foreign = [dst for _src, dst in hops if urlparse(dst).scheme not in ("http", "https")]
    if foreign:
        out.append(Finding("redirect-non-http", "Redirect to a non-HTTP(S) URL", "medium",
                           "; ".join(foreign),
                           "Redirect only to http(s) URLs; other schemes behave unpredictably in clients."))
    sequence = [hops[0][0]] + [dst for _src, dst in hops]
    if len(set(sequence)) != len(sequence):
        repeated = next(u for u in sequence if sequence.count(u) > 1)
        out.append(Finding("redirect-loop", "Redirect loop", "medium",
                           f"The chain revisits {repeated}; clients abort with a too-many-redirects error.",
                           "Break the loop so the chain ends at a 200 response."))
    elif len(chain) >= MAX_REDIRECTS:
        out.append(Finding("redirect-too-many", "Too many redirects", "medium",
                           f"Chain still redirecting after {MAX_REDIRECTS} hops; following stopped there.",
                           "Shorten the chain to at most a couple of hops."))
    elif len(chain) > LONG_CHAIN:
        out.append(Finding("redirect-long-chain", "Long redirect chain", "low",
                           f"{len(chain)} redirect hops before the final response.",
                           "Collapse the chain; each hop adds latency and another place to misconfigure."))
    return out

def check_headers(headers):
    """Presence of the core headers. Values are graded by check_csp(),
    check_hsts() and check_policy_headers()."""
    h = _normalize_headers(headers); out = []
    # A frame-ancestors directive only counts with a non-empty source
    # list in an enforcing policy; "frame-ancestors;" alone (or the
    # words inside another directive's value) restricts nothing.
    has_frame_ancestors = any(
        parse_csp(policy).get("frame-ancestors")
        for policy in _header_values(h, "content-security-policy"))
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
    """Grade the CSP value(s). A missing CSP is reported by check_headers().

    Repeated Content-Security-Policy headers are separate policies and
    browsers enforce all of them, so a weakness is only effective when
    every policy allows it: an 'unsafe-inline' in one policy that a
    second policy blocks is not flagged, and a directive missing from
    one policy but restricted by another is not flagged either. With a
    single policy this reduces to the plain per-directive grading.
    """
    h = _normalize_headers(headers); out = []
    policies = _header_values(h, "content-security-policy")
    if not policies:
        if _header_values(h, "content-security-policy-report-only"):
            out.append(Finding("csp-report-only", "CSP is report-only (not enforced)", "low",
                               "Only Content-Security-Policy-Report-Only is present; violations are reported, not blocked.",
                               "Enforce the policy with Content-Security-Policy once reports are clean."))
        return out
    parsed = [parse_csp(policy) for policy in policies]

    def effective(directive, fallback=True):
        """Per-policy effective source lists; None = unrestricted there."""
        lists = []
        for d in parsed:
            if directive in d:
                lists.append(d[directive])
            elif fallback and "default-src" in d:
                lists.append(d["default-src"])
            else:
                lists.append(None)
        return lists

    def allowed_everywhere(directive, token, fallback=True):
        """True when `token` is usable under every policy (a policy that
        does not restrict the directive at all allows everything)."""
        return all(sources is None or token in sources
                   for sources in effective(directive, fallback))

    def restricted_somewhere(directive, fallback=True):
        return any(sources is not None
                   for sources in effective(directive, fallback))

    script_lists = effective("script-src")
    if restricted_somewhere("script-src"):
        # Browsers ignore 'unsafe-inline' in a policy that carries a
        # nonce/hash/'strict-dynamic'; inline script is only effective
        # when every policy allows it unmitigated.
        def inline_allowed(sources):
            if sources is None:
                return True
            mitigated = any(src.startswith(("'nonce-", "'sha256-", "'sha384-",
                                            "'sha512-"))
                            or src == "'strict-dynamic'" for src in sources)
            return "'unsafe-inline'" in sources and not mitigated
        if all(inline_allowed(sources) for sources in script_lists):
            out.append(Finding("csp-unsafe-inline-script", "CSP allows inline scripts", "high",
                               "script sources include 'unsafe-inline', which largely defeats CSP XSS protection.",
                               "Remove 'unsafe-inline'; use nonces or hashes for inline scripts."))
        if allowed_everywhere("script-src", "'unsafe-eval'"):
            out.append(Finding("csp-unsafe-eval", "CSP allows eval()", "high",
                               "script sources include 'unsafe-eval'.",
                               "Remove 'unsafe-eval' and refactor eval-like code."))
        if allowed_everywhere("script-src", "*"):
            out.append(Finding("csp-wildcard-script", "CSP allows scripts from any origin", "high",
                               "script sources include the * wildcard.",
                               "Allowlist specific trusted script origins instead of *."))
        elif allowed_everywhere("script-src", "https:") or \
                allowed_everywhere("script-src", "http:"):
            out.append(Finding("csp-scheme-script", "CSP allows scripts from any site over a scheme", "medium",
                               "script sources include a bare https:/http: scheme source.",
                               "Allowlist specific trusted script origins instead of a scheme."))
        if allowed_everywhere("script-src", "data:"):
            out.append(Finding("csp-data-script", "CSP allows data: scripts", "medium",
                               "script sources include data:, usable to inject script payloads.",
                               "Remove data: from script sources."))
    if allowed_everywhere("style-src", "'unsafe-inline'") and \
            restricted_somewhere("style-src"):
        out.append(Finding("csp-unsafe-inline-style", "CSP allows inline styles", "low",
                           "style sources include 'unsafe-inline'.",
                           "Prefer nonces/hashes or external stylesheets."))
    if not any("default-src" in d for d in parsed):
        out.append(Finding("csp-no-default-src", "CSP has no default-src", "medium",
                           "Directives not listed explicitly are unrestricted without a default-src fallback.",
                           "Add a restrictive default-src, e.g. default-src 'self'."))
    if not restricted_somewhere("object-src"):
        out.append(Finding("csp-no-object-src", "CSP does not restrict object-src", "medium",
                           "Neither object-src nor default-src is set, so plugins/objects are unrestricted.",
                           "Add object-src 'none' unless plugins are required."))
    elif allowed_everywhere("object-src", "*"):
        out.append(Finding("csp-wildcard-object", "CSP allows objects from any origin", "medium",
                           "Effective object-src includes the * wildcard.",
                           "Set object-src 'none' unless plugins are required."))
    if not restricted_somewhere("base-uri", fallback=False):
        out.append(Finding("csp-no-base-uri", "CSP has no base-uri", "low",
                           "Without base-uri an injected <base> tag can redirect relative URLs.",
                           "Add base-uri 'self' (or 'none')."))
    elif allowed_everywhere("base-uri", "*", fallback=False):
        out.append(Finding("csp-wildcard-base-uri", "CSP base-uri allows any origin", "medium",
                           "base-uri includes the * wildcard.",
                           "Restrict base-uri to 'self' or 'none'."))
    if restricted_somewhere("frame-ancestors", fallback=False) and \
            allowed_everywhere("frame-ancestors", "*", fallback=False):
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
    for cookie in _header_values(h, "set-cookie"):
        if not cookie.strip():
            continue
        parts = cookie.split(";")
        name = parts[0].split("=", 1)[0].strip() or "cookie"
        attrs = {}
        for part in parts[1:]:
            attr, _, value = part.partition("=")
            attr = attr.strip().lower()
            if attr and attr not in attrs:  # first occurrence wins
                attrs[attr] = value.strip()
        for flag, sev in [("secure", "high"), ("httponly", "medium"), ("samesite", "medium")]:
            if flag not in attrs:
                out.append(Finding(f"cookie-{flag}", f"Cookie missing {flag}", sev,
                                   f"Cookie '{name}' lacks the {flag} attribute.",
                                   f"Set the {flag} attribute on session cookies."))
        samesite = attrs.get("samesite")
        if samesite is not None:
            value = samesite.lower()
            if value not in ("strict", "lax", "none"):
                out.append(Finding("cookie-samesite-invalid",
                                   "Cookie SameSite value not recognized", "low",
                                   f"Cookie '{name}' has SameSite={samesite or '(empty)'}; "
                                   "browsers treat an invalid value as Lax, which may not be what was intended.",
                                   "Set SameSite to Strict, Lax or None explicitly."))
            elif value == "none" and "secure" not in attrs:
                out.append(Finding("cookie-samesite-none-insecure",
                                   "Cookie SameSite=None without Secure", "medium",
                                   f"Cookie '{name}' sets SameSite=None without Secure; "
                                   "browsers reject such cookies, so cross-site use silently breaks "
                                   "and the cookie may be dropped entirely.",
                                   "Add Secure alongside SameSite=None, or use SameSite=Lax/Strict."))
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

def check_tls(host, port=443, timeout=TIMEOUT_DEFAULT):
    """Handshake plus leaf-certificate analysis. The handshake verifies the
    chain and hostname against the system trust store; on top of that the
    leaf DER is parsed for SANs, issuer, validity window, signature
    algorithm and key strength (cert_analysis). The presented chain is
    only available through get_verified_chain() on Python 3.13+; when it
    is missing, info records that instead of pretending to audit it."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert(); version = ss.version(); cipher = ss.cipher()
                der = ss.getpeercert(binary_form=True)
                chain_ders = None
                get_chain = getattr(ss, "get_verified_chain", None)
                if get_chain is not None:
                    try:
                        chain_ders = get_chain()
                    except Exception:
                        chain_ders = None
        findings = evaluate_tls(version, cert, cipher)
        cert_findings, cert_info = analyze_certificate(cert=cert, der=der,
                                                       hostname=host)
        findings += cert_findings
        info = {"version": version, "expires": cert.get("notAfter"),
                "cipher": cipher[0] if cipher else None,
                "certificate": cert_info}
        if chain_ders:
            chain_findings, chain_info = analyze_chain(chain_ders)
            findings += chain_findings
            info["chain"] = chain_info
        else:
            info["chain"] = {"length": None,
                             "note": "presented chain not exposed by the "
                                     "stdlib ssl API on this Python; only the "
                                     "leaf certificate was analyzed"}
        return findings, info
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
        if values.get(attr) and len(self.resources) < MAX_HTML_RESOURCES:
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
    truncated = False
    for tag, url, integrity, rel in parser.resources:
        if url.strip().lower().startswith(("data:", "blob:", "javascript:", "#", "mailto:", "tel:")):
            continue
        absolute = urljoin(page_url, url.strip())
        parsed = urlparse(absolute)
        if parsed.scheme not in ("http", "https"):
            continue
        def add(finding):
            nonlocal truncated
            key = (finding.id, absolute)
            if key in seen:
                return
            seen.add(key)
            if len(out) >= MAX_HTML_FINDINGS:
                truncated = True
                return
            out.append(finding)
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
    if truncated:
        out.append(Finding("html-findings-truncated",
                           "HTML findings truncated", "info",
                           f"More than {MAX_HTML_FINDINGS} distinct HTML findings; "
                           "the rest were not listed. The page references very many "
                           "insecure or unpinned subresources.",
                           "Fix the listed subresources and re-scan to see the remainder."))
    return out

def _looks_like_exposed(path, body, headers):
    """Content check so SPA fallbacks (HTTP 200 HTML) are not false positives."""
    if not body:
        return False
    text = body[:8192].decode("utf-8", "replace")
    low = text.lower()
    is_html = low.lstrip().startswith(("<!doctype", "<html"))
    if path == "/.env":
        # A KEY=value line, not just any "=" in prose or a comment.
        return not is_html and any(
            re.match(r"\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=", line)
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

def check_paths(base, timeout=6):
    out = []
    for path, sev in [("/.env", "critical"), ("/.git/config", "critical"), ("/.git/HEAD", "high"),
                      ("/backup.zip", "high"), ("/phpinfo.php", "high"), ("/server-status", "medium")]:
        try:
            status, headers, body = fetch(base + path, timeout=timeout,
                                          max_bytes=SMALL_BODY_MAX)
            if status == 200 and _looks_like_exposed(path, body, headers):
                out.append(Finding(f"exposed{path}", f"Sensitive file exposed: {path}", sev,
                                   f"{path} returned HTTP 200 with matching content.", "Block public access and rotate any leaked secrets."))
        except Exception:
            pass
    return out

_SENSITIVE_PATH = re.compile(
    r"(?:^|/)(?:login|sign-?in|account|admin|dashboard|profile|settings|"
    r"checkout|payment|billing|private|auth|session)(?:/|$|\.)", re.I)
_COMPRESSIBLE = ("text/", "application/json", "application/javascript",
                 "application/xml", "image/svg+xml")

def _cache_directives(value):
    directives = {}
    for part in (value or "").split(","):
        name, _, arg = part.strip().lower().partition("=")
        if name:
            directives[name] = arg.strip().strip('"')
    return directives

def check_cache_compression(headers, url="", body_len=0):
    """Informational notes only (severity info, no score impact): caching
    of apparently sensitive responses, excessive cache lifetimes, and
    uncompressed compressible bodies. "Sensitive" is a heuristic — a
    Set-Cookie response or a login/account-like path — not proof the page
    holds private data, so these are prompts to review, not findings of
    exposure. Compression is judged on the response to our own request,
    which advertises gzip/deflate."""
    h = _normalize_headers(headers); out = []
    directives = _cache_directives(h.get("cache-control"))
    sensitive = bool(h.get("set-cookie")) or bool(_SENSITIVE_PATH.search(urlparse(url).path))
    if sensitive and not directives:
        out.append(Finding("cache-control-missing-sensitive",
                           "No Cache-Control on an apparently sensitive response", "info",
                           "Response sets a cookie or is on a login/account-like path, "
                           "but sends no Cache-Control; shared caches and browsers fall back to heuristics.",
                           "Send Cache-Control: no-store (or private, no-cache) on authenticated/sensitive responses."))
    elif sensitive and not ({"no-store", "private", "no-cache"} & directives.keys()):
        max_age = directives.get("max-age", "")
        if "public" in directives or "s-maxage" in directives or (max_age.isdigit() and int(max_age) > 0):
            out.append(Finding("cache-sensitive-cacheable",
                               "Apparently sensitive response is shared-cacheable", "info",
                               f"Cache-Control: {h.get('cache-control')} allows shared caches to store a "
                               "cookie-setting or login/account-like response.",
                               "Use Cache-Control: no-store or private for sensitive responses."))
    max_age = directives.get("max-age", "")
    if max_age.isdigit() and int(max_age) > 31536000:
        out.append(Finding("cache-max-age-excessive", "Cache-Control max-age over one year", "info",
                           f"max-age={max_age} ({int(max_age) // 86400} days); stale or wrong content "
                           "can be served for that long and is hard to recall.",
                           "Cap max-age at 31536000 and use immutable only for fingerprinted assets."))
    elif (max_age.isdigit() and int(max_age) > 86400
          and "text/html" in h.get("content-type", "").lower()):
        out.append(Finding("cache-html-long-lived", "HTML cached for over a day", "info",
                           f"HTML response with max-age={max_age}; visitors may keep seeing a stale page.",
                           "Keep HTML max-age short (or no-cache) and cache fingerprinted assets instead."))
    content_type = h.get("content-type", "").lower()
    encoding = (h.get("content-encoding") or "").strip().lower()
    if body_len >= 1024 and content_type.startswith(_COMPRESSIBLE):
        if encoding in ("", "identity"):
            out.append(Finding("compression-missing", "Compressible response sent uncompressed", "info",
                               f"{content_type.split(';')[0]} body of {body_len} bytes with no Content-Encoding, "
                               "although the request advertised gzip/deflate.",
                               "Enable gzip or Brotli for text responses."))
        elif "accept-encoding" not in h.get("vary", "").lower():
            out.append(Finding("compression-no-vary", "Compressed response lacks Vary: Accept-Encoding", "info",
                               "Without it a shared cache may serve the compressed variant to clients that cannot decode it.",
                               "Add Vary: Accept-Encoding to compressed responses."))
    return out

MAX_URLS_DEFAULT = 20
MAX_URLS_HARD = 100       # a batch never scans more than this, whatever is asked
CONCURRENCY_DEFAULT = 4   # targets scanned in parallel by default
CONCURRENCY_HARD = 16     # a batch never runs more scans at once than this
MAX_CHILD_SITEMAPS = 5    # sitemap-index children followed

def _gunzip_capped(data, cap):
    """Gzip-decompress at most `cap` bytes; None when the expansion
    exceeds the cap or the stream is corrupt (a small sitemap.gz must
    not expand without bound)."""
    try:
        out = zlib.decompressobj(31).decompress(data, cap + 1)
    except zlib.error:
        return None
    return out if len(out) <= cap else None


def parse_sitemap(data):
    """Extract <loc> URLs from sitemap XML (urlset or sitemapindex),
    namespace-agnostic. Returns [] for unparseable input. Gzipped input
    is accepted, with its expansion capped at SITEMAP_DECOMPRESSED_MAX;
    input that expands past the cap is refused, not truncated."""
    if not isinstance(data, (bytes, bytearray)):
        return []
    data = bytes(data)
    if data[:2] == b"\x1f\x8b":
        data = _gunzip_capped(data, SITEMAP_DECOMPRESSED_MAX)
        if data is None:
            return []
    try:
        root = ET.fromstring(data)
    except (ET.ParseError, ValueError):
        return []
    locs = []
    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1] == "loc" and element.text:
            loc = element.text.strip()
            if loc.startswith(("http://", "https://")):
                locs.append(loc)
    return locs

def fetch_sitemap(url, limit=MAX_URLS_DEFAULT, timeout=TIMEOUT_DEFAULT):
    """Fetch a sitemap and return up to `limit` page URLs. A sitemap index
    is followed one level (at most MAX_CHILD_SITEMAPS children). URLs are
    returned as listed, including other hosts — the caller is responsible
    for only scanning what they are authorized to test. Downloads are
    capped at SITEMAP_MAX_BYTES; a malformed sitemap yields []."""
    _status, _headers, body = fetch(url, timeout=timeout,
                                    max_bytes=SITEMAP_MAX_BYTES)
    raw = body
    if raw[:2] == b"\x1f\x8b":
        raw = _gunzip_capped(raw, SITEMAP_DECOMPRESSED_MAX)
        if raw is None:
            return []
    try:
        root_tag = ET.fromstring(raw).tag.rsplit("}", 1)[-1]
    except (ET.ParseError, ValueError):
        return []
    if root_tag != "sitemapindex":
        return parse_sitemap(body)[:limit]
    pages = []
    for child in parse_sitemap(body)[:MAX_CHILD_SITEMAPS]:
        try:
            _s, _h, child_body = fetch(child, timeout=timeout,
                                       max_bytes=SITEMAP_MAX_BYTES)
            pages += parse_sitemap(child_body)
        except Exception:
            continue  # one broken child sitemap must not sink the rest
        if len(pages) >= limit:
            break
    return pages[:limit]

def severity_at_least(findings, threshold):
    """True if any finding (dicts or Finding objects) is at or above the
    threshold severity. Used for --fail-on CI gating."""
    if threshold not in SEVERITY_ORDER:
        raise ValueError(f"unknown severity: {threshold!r}")
    floor = SEVERITY_ORDER.index(threshold)
    return any(SEVERITY_ORDER.index(f["severity"] if isinstance(f, dict) else f.severity) >= floor
               for f in findings)

def scan_many(urls, max_urls=MAX_URLS_DEFAULT, concurrency=CONCURRENCY_DEFAULT,
              tls=True, cors_probe=True, dns=True, doh_url=DEFAULT_DOH_URL,
              dns_query=None, timeout=TIMEOUT_DEFAULT,
              max_body_bytes=MAX_BODY_DEFAULT):
    """Scan several URLs, up to `concurrency` of them in parallel
    (1 = sequential; hard cap CONCURRENCY_HARD). Duplicates are dropped,
    at most max_urls (clamped to MAX_URLS_HARD) are scanned and the rest
    counted as truncated, and one URL failing is recorded as an error
    entry instead of aborting the batch. Results keep the input order
    regardless of completion order. Returns per-target results plus a
    comparison summary ranked worst-score first (errors last)."""
    if max_urls < 1:
        raise ValueError("max_urls must be at least 1")
    if not 1 <= concurrency <= CONCURRENCY_HARD:
        raise ValueError(f"concurrency must be between 1 and {CONCURRENCY_HARD}")
    _validate_limits(timeout, max_body_bytes)
    limit = min(max_urls, MAX_URLS_HARD)
    unique = list(dict.fromkeys(urls))
    selected, truncated = unique[:limit], len(unique) - min(len(unique), limit)

    def scan_one(url):
        try:
            return scan(url, tls=tls, cors_probe=cors_probe, dns=dns,
                        doh_url=doh_url, dns_query=dns_query,
                        timeout=timeout, max_body_bytes=max_body_bytes)
        except Exception as e:
            return {"target": url, "error": str(e), "score": None,
                    "grade": None, "findings": []}

    workers = min(concurrency, len(selected))
    if workers <= 1:
        results = [scan_one(url) for url in selected]
    else:
        # executor.map yields in input order; scan_one never raises, so
        # one target's failure cannot cancel or reorder the others.
        with ThreadPoolExecutor(max_workers=workers,
                                thread_name_prefix="sentinelscope") as pool:
            results = list(pool.map(scan_one, selected))
    ok = [r for r in results if "error" not in r]
    ranking = sorted(ok, key=lambda r: (r["score"], r["target"]))
    ranking += [r for r in results if "error" in r]
    severity_totals = {sev: sum(r["severity_counts"][sev] for r in ok)
                       for sev in SEVERITY_ORDER}
    summary = {
        "total": len(results), "scanned": len(ok),
        "errors": len(results) - len(ok), "truncated": truncated,
        "limit": limit, "concurrency": concurrency,
        "average_score": round(sum(r["score"] for r in ok) / len(ok), 1) if ok else None,
        "best": None,  # filled below
        "worst": ({"target": ranking[0]["target"], "score": ranking[0]["score"]}
                  if ok else None),
        "severity_totals": severity_totals,
        "ranking": [{"target": r["target"], "score": r["score"], "grade": r["grade"],
                     "findings": len(r["findings"]),
                     "error": r.get("error")} for r in ranking],
    }
    if ok:
        best = max(ok, key=lambda r: r["score"])
        summary["best"] = {"target": best["target"], "score": best["score"]}
    return {"schema_version": SCHEMA_VERSION, "results": results,
            "summary": summary,
            "scanned_at": datetime.now(timezone.utc).isoformat()}

def scan(url, tls=True, cors_probe=True, dns=True, doh_url=DEFAULT_DOH_URL,
         dns_query=None, timeout=TIMEOUT_DEFAULT,
         max_body_bytes=MAX_BODY_DEFAULT):
    """Scan one page. tls=False skips the TLS handshake check;
    cors_probe=False skips the extra GET carrying a probe Origin header;
    dns=False skips the SPF/DMARC/CAA DNS-over-HTTPS checks (doh_url
    chooses the resolver, dns_query injects a query callable for tests).
    DNS checks are skipped automatically for IP-literal/localhost hosts.
    `timeout` bounds every individual request (page, CORS probe,
    exposed-file probes, TLS handshake, each DoH query);
    `max_body_bytes` caps the main page body that is read and graded."""
    _validate_limits(timeout, max_body_bytes)
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    status, headers, body, chain, final_url = fetch_with_redirects(
        url, timeout=timeout, max_bytes=max_body_bytes)
    p = urlparse(final_url); base = f"{p.scheme}://{p.netloc}"
    findings = (evaluate_redirects(chain)
                + check_headers(headers) + check_csp(headers) + check_hsts(headers)
                + check_policy_headers(headers) + check_cookies(headers)
                + check_cache_compression(headers, final_url, len(body))
                + check_html(body, final_url))
    if cors_probe:
        try:
            _, probe_headers, _ = fetch(url, timeout=timeout,
                                        extra_headers={"Origin": PROBE_ORIGIN},
                                        max_bytes=SMALL_BODY_MAX)
            findings += check_cors(probe_headers, probe_origin=PROBE_ORIGIN)
        except Exception:
            findings += check_cors(headers)
    else:
        findings += check_cors(headers)
    tls_info = {}
    if p.scheme == "https":
        if tls:
            f, tls_info = check_tls(p.hostname, p.port or 443,
                                    timeout=timeout); findings += f
    elif not any(f.id == "redirect-https-downgrade" for f in findings):
        # An http URL that upgraded to https never lands here; an https URL
        # downgraded to http is already reported by evaluate_redirects().
        findings.append(Finding("no-https", "Site served over plain HTTP", "critical", final_url, "Redirect all traffic to HTTPS."))
    findings += check_paths(base, timeout=timeout)
    if dns:
        dns_findings, dns_info = check_dns(p.hostname, endpoint=doh_url,
                                           query=dns_query, timeout=timeout)
        findings += dns_findings
    else:
        dns_info = {"skipped": "disabled (--no-dns)"}
    score = max(0, 100 - sum(SEV_SCORE[f.severity] for f in findings))
    grade = grade_for_score(score)
    counts = {sev: sum(1 for f in findings if f.severity == sev) for sev in SEVERITY_ORDER}
    return {"schema_version": SCHEMA_VERSION,
            "target": url, "final_url": final_url, "redirects": chain,
            "status": status, "tls": tls_info, "dns": dns_info,
            "score": score, "grade": grade,
            "severity_counts": counts,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "findings": [asdict(f) for f in findings]}
