"""Synthetic, hand-labeled benchmark cases for SentinelScope.

Each case feeds a fabricated input (headers, cookie strings, redirect
chains, HTML, DNS records, certificate dicts -- never a live target)
to one pure check function and records the finding ids that *should*
fire, labeled from the relevant spec/guidance and the tool's
documented behavior. Info-level prompts that are documented behavior
(e.g. hsts-no-preload) count as expected when their condition holds;
the benchmark measures detection correctness, not severity opinion.

Some cases are deliberate known gaps: the expected id is what a
stricter checker would report, SentinelScope does not implement it,
and the case therefore counts as a false negative. Those ids appear
in LABELS with a "(not implemented)" note so the recall number
reflects coverage gaps instead of hiding them.

LABELS is the per-category label space: every id the check can emit
(plus the not-implemented gap ids). True negatives are counted
against this space, so TN depends on its size -- precision and recall
are the meaningful numbers. The runner refuses a case whose actual
or expected ids fall outside the label space, which keeps the space
honest as checks evolve.
"""
from datetime import datetime, timezone

from sentinelscope.cert_analysis import analyze_certificate
from sentinelscope.dns_checks import evaluate_caa, evaluate_dmarc, evaluate_spf
from sentinelscope.scanner import (
    PROBE_ORIGIN, _looks_like_exposed, check_cache_compression,
    check_cookies, check_cors, check_csp, check_headers, check_hsts,
    check_html, check_policy_headers, evaluate_redirects, evaluate_tls,
)

LABELS = {
    "headers-presence": {
        "header-strict-transport-security", "header-content-security-policy",
        "header-x-content-type-options", "header-x-frame-options",
        "header-referrer-policy", "header-permissions-policy",
        "info-server", "info-powered-by"},
    "policy-headers": {
        "header-cross-origin-opener-policy",
        "header-cross-origin-embedder-policy",
        "header-cross-origin-resource-policy",
        "coop-invalid", "coop-weak", "coep-invalid", "coep-weak",
        "corp-invalid", "corp-weak",
        "referrer-policy-invalid", "referrer-policy-unsafe-url",
        "referrer-policy-weak", "referrer-policy-origin",
        "permissions-policy-empty", "permissions-policy-wildcard",
        "xcto-invalid", "xfo-invalid"},
    "csp": {
        "csp-report-only", "csp-unsafe-inline-script", "csp-unsafe-eval",
        "csp-wildcard-script", "csp-scheme-script", "csp-data-script",
        "csp-unsafe-inline-style", "csp-no-default-src", "csp-no-object-src",
        "csp-wildcard-object", "csp-no-base-uri", "csp-wildcard-base-uri",
        "csp-wildcard-frame-ancestors",
        "csp-no-form-action",        # known gap: not implemented
        "csp-unsafe-hashes"},        # known gap: not implemented
    "hsts": {
        "hsts-no-max-age", "hsts-disabled", "hsts-short-max-age",
        "hsts-max-age-under-year", "hsts-no-include-subdomains",
        "hsts-no-preload", "hsts-preload-requirements"},
    "cookies": {
        "cookie-secure", "cookie-httponly", "cookie-samesite",
        "cookie-samesite-invalid", "cookie-samesite-none-insecure",
        "cookie-host-prefix"},       # known gap: not implemented
    "cors": {
        "cors-wildcard", "cors-null-origin", "cors-reflected-origin",
        "cors-no-vary-origin"},
    "redirects": {
        "redirect-https-downgrade", "redirect-non-http", "redirect-loop",
        "redirect-too-many", "redirect-long-chain"},
    "html": {
        "mixed-content-active", "mixed-content-passive",
        "sri-missing-script", "sri-missing-stylesheet", "sri-malformed",
        "html-findings-truncated",
        "sri-missing-crossorigin"},  # known gap: not implemented
    "cache-compression": {
        "cache-control-missing-sensitive", "cache-sensitive-cacheable",
        "cache-max-age-excessive", "cache-html-long-lived",
        "compression-missing", "compression-no-vary"},
    "exposed-files": {
        "exposed/.env", "exposed/.git/config", "exposed/.git/HEAD",
        "exposed/backup.zip", "exposed/phpinfo.php", "exposed/server-status"},
    "dns-spf": {
        "dns-spf-missing", "dns-spf-multiple", "dns-spf-ptr",
        "dns-spf-plus-all", "dns-spf-neutral-all", "dns-spf-softfail-all",
        "dns-spf-too-many-lookups"},
    "dns-dmarc": {
        "dns-dmarc-missing", "dns-dmarc-multiple", "dns-dmarc-no-policy",
        "dns-dmarc-policy-none", "dns-dmarc-policy-invalid",
        "dns-dmarc-pct-invalid", "dns-dmarc-pct-partial",
        "dns-dmarc-subdomain-none"},
    "dns-caa": {
        "dns-caa-missing", "dns-caa-malformed", "dns-caa-no-issue"},
    "tls": {
        "tls-old", "tls-weak-cipher", "tls-expired", "tls-expiring",
        "tls-not-yet-valid", "tls-self-signed",
        "tls-no-forward-secrecy"},    # known gap: not implemented
    "cert": {
        "tls-san-missing", "tls-hostname-mismatch", "tls-long-validity",
        "tls-weak-signature", "tls-weak-key"},
}

CASES = []


def case(category, name, run, expected, note=""):
    CASES.append({"category": category, "name": name, "run": run,
                  "expected": set(expected), "note": note})


def ids(findings):
    return [f.id for f in findings]


# --- headers-presence -------------------------------------------------------
STRONG = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=()",
}
case("headers-presence", "no headers at all",
     lambda: ids(check_headers({})),
     {"header-strict-transport-security", "header-content-security-policy",
      "header-x-content-type-options", "header-x-frame-options",
      "header-referrer-policy", "header-permissions-policy"})
case("headers-presence", "all core headers present",
     lambda: ids(check_headers(STRONG)), set())
case("headers-presence", "lowercase header names",
     lambda: ids(check_headers({k.lower(): v for k, v in STRONG.items()})),
     set())
case("headers-presence", "frame-ancestors replaces X-Frame-Options",
     lambda: ids(check_headers(
         {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"})),
     {"header-strict-transport-security", "header-x-content-type-options",
      "header-referrer-policy", "header-permissions-policy"})
case("headers-presence", "empty frame-ancestors restricts nothing",
     lambda: ids(check_headers(
         {"Content-Security-Policy": "default-src 'self'; frame-ancestors;"})),
     {"header-strict-transport-security", "header-x-content-type-options",
      "header-x-frame-options", "header-referrer-policy",
      "header-permissions-policy"})
case("headers-presence", "report-only CSP is not an enforcing CSP",
     lambda: ids(check_headers(
         {k: v for k, v in STRONG.items() if k != "Content-Security-Policy"}
         | {"Content-Security-Policy-Report-Only": "default-src 'self'"})),
     {"header-content-security-policy"})
case("headers-presence", "server and powered-by banners",
     lambda: ids(check_headers({**STRONG, "Server": "Apache/2.4.41",
                                "X-Powered-By": "PHP/7.4"})),
     {"info-server", "info-powered-by"})
case("headers-presence", "generic server banner still disclosed",
     lambda: ids(check_headers({**STRONG, "Server": "cloudflare"})),
     {"info-server"},
     note="Any Server value is flagged, even a generic one; severity is low.")

# --- policy-headers ---------------------------------------------------------
POLICY_GOOD = {
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=()",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}
case("policy-headers", "all policy headers strong",
     lambda: ids(check_policy_headers(POLICY_GOOD)), set())
case("policy-headers", "isolation headers absent",
     lambda: ids(check_policy_headers({})),
     {"header-cross-origin-opener-policy",
      "header-cross-origin-embedder-policy",
      "header-cross-origin-resource-policy"})
case("policy-headers", "unsafe-none isolation values",
     lambda: ids(check_policy_headers({
         **POLICY_GOOD,
         "Cross-Origin-Opener-Policy": "unsafe-none",
         "Cross-Origin-Embedder-Policy": "unsafe-none",
         "Cross-Origin-Resource-Policy": "cross-origin"})),
     {"coop-weak", "coep-weak", "corp-weak"})
case("policy-headers", "coop allow-popups is an info prompt",
     lambda: ids(check_policy_headers({
         **POLICY_GOOD,
         "Cross-Origin-Opener-Policy": "same-origin-allow-popups"})),
     {"coop-weak"})
case("policy-headers", "unrecognized isolation values",
     lambda: ids(check_policy_headers({
         **POLICY_GOOD,
         "Cross-Origin-Opener-Policy": "banana",
         "Cross-Origin-Embedder-Policy": "banana",
         "Cross-Origin-Resource-Policy": "banana"})),
     {"coop-invalid", "coep-invalid", "corp-invalid"})
case("policy-headers", "referrer unsafe-url",
     lambda: ids(check_policy_headers(
         {**POLICY_GOOD, "Referrer-Policy": "unsafe-url"})),
     {"referrer-policy-unsafe-url"})
case("policy-headers", "referrer no-referrer-when-downgrade",
     lambda: ids(check_policy_headers(
         {**POLICY_GOOD, "Referrer-Policy": "no-referrer-when-downgrade"})),
     {"referrer-policy-weak"})
case("policy-headers", "referrer origin is an info prompt",
     lambda: ids(check_policy_headers(
         {**POLICY_GOOD, "Referrer-Policy": "origin"})),
     {"referrer-policy-origin"})
case("policy-headers", "referrer garbage value",
     lambda: ids(check_policy_headers(
         {**POLICY_GOOD, "Referrer-Policy": "banana"})),
     {"referrer-policy-invalid"})
case("policy-headers", "referrer list, last recognized wins (safe last)",
     lambda: ids(check_policy_headers(
         {**POLICY_GOOD, "Referrer-Policy": "unsafe-url, strict-origin"})),
     set())
case("policy-headers", "referrer list, last recognized wins (unsafe last)",
     lambda: ids(check_policy_headers(
         {**POLICY_GOOD, "Referrer-Policy": "strict-origin, unsafe-url"})),
     {"referrer-policy-unsafe-url"})
case("policy-headers", "permissions-policy empty",
     lambda: ids(check_policy_headers(
         {**POLICY_GOOD, "Permissions-Policy": "  "})),
     {"permissions-policy-empty"})
case("policy-headers", "permissions-policy camera wildcard",
     lambda: ids(check_policy_headers(
         {**POLICY_GOOD, "Permissions-Policy": "camera=*, geolocation=(self)"})),
     {"permissions-policy-wildcard"})
case("policy-headers", "permissions-policy self-only sensitive features",
     lambda: ids(check_policy_headers(
         {**POLICY_GOOD,
          "Permissions-Policy": "camera=(self), microphone=(), payment=(self)"})),
     set())
case("policy-headers", "xcto case and whitespace tolerated",
     lambda: ids(check_policy_headers(
         {**POLICY_GOOD, "X-Content-Type-Options": " NOSNIFF "})),
     set())
case("policy-headers", "xcto garbage value",
     lambda: ids(check_policy_headers(
         {**POLICY_GOOD, "X-Content-Type-Options": "banana"})),
     {"xcto-invalid"})
case("policy-headers", "xfo allow-from is ineffective in modern browsers",
     lambda: ids(check_policy_headers(
         {**POLICY_GOOD, "X-Frame-Options": "ALLOW-FROM https://example.com"})),
     {"xfo-invalid"})

# --- csp --------------------------------------------------------------------
CSP_STRONG = ("default-src 'self'; script-src 'self'; object-src 'none'; "
              "base-uri 'self'; frame-ancestors 'none'; form-action 'self'")


def csp(value):
    return lambda: ids(check_csp({"Content-Security-Policy": value}))


case("csp", "strong policy", csp(CSP_STRONG), set())
case("csp", "no CSP header (presence check owns this)",
     lambda: ids(check_csp({})), set())
case("csp", "report-only only",
     lambda: ids(check_csp(
         {"Content-Security-Policy-Report-Only": "default-src 'self'"})),
     {"csp-report-only"})
case("csp", "unsafe-inline, unsafe-eval and wildcard scripts",
     csp("default-src 'self'; script-src 'unsafe-inline' 'unsafe-eval' *; "
         "object-src 'none'; base-uri 'self'; form-action 'self'"),
     {"csp-unsafe-inline-script", "csp-unsafe-eval", "csp-wildcard-script"})
case("csp", "bare https: script source",
     csp("default-src 'self'; script-src https:; object-src 'none'; "
         "base-uri 'self'; form-action 'self'"),
     {"csp-scheme-script"})
case("csp", "data: script source",
     csp("default-src 'self'; script-src 'self' data:; object-src 'none'; "
         "base-uri 'self'; form-action 'self'"),
     {"csp-data-script"})
case("csp", "nonce mitigates unsafe-inline",
     csp("default-src 'self'; script-src 'nonce-abc123' 'unsafe-inline' "
         "'strict-dynamic'; object-src 'none'; base-uri 'self'; "
         "form-action 'self'"),
     set())
case("csp", "hash mitigates unsafe-inline",
     csp("default-src 'self'; script-src 'sha256-abc123=' 'unsafe-inline'; "
         "object-src 'none'; base-uri 'self'; form-action 'self'"),
     set())
case("csp", "unsafe-inline styles only",
     csp("default-src 'self'; style-src 'self' 'unsafe-inline'; "
         "object-src 'none'; base-uri 'self'; form-action 'self'"),
     {"csp-unsafe-inline-style"})
case("csp", "default-src unsafe-inline falls back to script and style",
     csp("default-src 'unsafe-inline'; object-src 'none'; base-uri 'self'; "
         "form-action 'self'"),
     {"csp-unsafe-inline-script", "csp-unsafe-inline-style"})
case("csp", "script-src only, no fallbacks",
     csp("script-src 'self'"),
     {"csp-no-default-src", "csp-no-object-src", "csp-no-base-uri"})
case("csp", "wildcard object-src",
     csp("default-src 'self'; object-src *; base-uri 'self'; form-action 'self'"),
     {"csp-wildcard-object"})
case("csp", "wildcard base-uri",
     csp("default-src 'self'; object-src 'none'; base-uri *; form-action 'self'"),
     {"csp-wildcard-base-uri"})
case("csp", "wildcard frame-ancestors",
     csp("default-src 'self'; object-src 'none'; base-uri 'self'; "
         "frame-ancestors *; form-action 'self'"),
     {"csp-wildcard-frame-ancestors"})
case("csp", "repeated directive: first wins",
     csp("default-src 'self'; script-src 'self'; script-src 'unsafe-inline'; "
         "object-src 'none'; base-uri 'self'; form-action 'self'"),
     set())
case("csp", "two policies: second blocks the first's unsafe-inline",
     lambda: ids(check_csp({"Content-Security-Policy": [
         "default-src 'self'; script-src 'unsafe-inline'; object-src 'none'; "
         "base-uri 'self'; form-action 'self'",
         "default-src 'self'; object-src 'none'; base-uri 'self'; "
         "form-action 'self'"]})),
     set())
case("csp", "two policies: both allow unsafe-inline",
     lambda: ids(check_csp({"Content-Security-Policy": [
         "default-src 'self'; script-src 'unsafe-inline'; object-src 'none'; "
         "base-uri 'self'; form-action 'self'",
         "default-src 'self'; script-src 'unsafe-inline'; object-src 'none'; "
         "base-uri 'self'; form-action 'self'"]})),
     {"csp-unsafe-inline-script"})
case("csp", "empty CSP value",
     csp(""),
     {"csp-no-default-src", "csp-no-object-src", "csp-no-base-uri"})
case("csp", "specific CDN script origin",
     csp("default-src 'self'; script-src 'self' https://cdn.example.net; "
         "object-src 'none'; base-uri 'self'; form-action 'self'"),
     set())
case("csp", "known gap: wildcard subdomain script source",
     csp("default-src 'self'; script-src https://*.example.com; "
         "object-src 'none'; base-uri 'self'; form-action 'self'"),
     {"csp-wildcard-script"},
     note="Known gap: *.example.com script sources are not graded.")
case("csp", "known gap: no form-action directive",
     csp("default-src 'self'; object-src 'none'; base-uri 'self'"),
     {"csp-no-form-action"},
     note="Known gap: form-action absence is not checked (it has no "
          "default-src fallback, so forms can post anywhere).")
case("csp", "known gap: unsafe-hashes",
     csp("default-src 'self'; script-src 'self' 'unsafe-hashes' "
         "'sha256-abc123='; object-src 'none'; base-uri 'self'; "
         "form-action 'self'"),
     {"csp-unsafe-hashes"},
     note="Known gap: 'unsafe-hashes' is not graded.")

# --- hsts -------------------------------------------------------------------
def hsts(value):
    return lambda: ids(check_hsts({"Strict-Transport-Security": value}))


case("hsts", "strong with preload",
     hsts("max-age=31536000; includeSubDomains; preload"), set())
case("hsts", "strong without preload (info prompt)",
     hsts("max-age=31536000; includeSubDomains"), {"hsts-no-preload"})
case("hsts", "max-age=0 disables HSTS",
     hsts("max-age=0; includeSubDomains; preload"),
     {"hsts-disabled", "hsts-preload-requirements"})
case("hsts", "one-day max-age",
     hsts("max-age=86400; includeSubDomains"),
     {"hsts-short-max-age", "hsts-no-preload"})
case("hsts", "200-day max-age",
     hsts("max-age=17280000; includeSubDomains"),
     {"hsts-max-age-under-year", "hsts-no-preload"})
case("hsts", "garbage value",
     hsts("banana"),
     {"hsts-no-max-age", "hsts-no-include-subdomains", "hsts-no-preload"})
case("hsts", "no includeSubDomains",
     hsts("max-age=31536000"), {"hsts-no-include-subdomains", "hsts-no-preload"})
case("hsts", "quoted max-age",
     hsts('max-age="31536000"; includeSubDomains; preload'), set())
case("hsts", "duplicate headers: first wins (strong first)",
     lambda: ids(check_hsts({"Strict-Transport-Security": [
         "max-age=31536000; includeSubDomains; preload", "max-age=0"]})),
     set())
case("hsts", "duplicate headers: first wins (weak first)",
     lambda: ids(check_hsts({"Strict-Transport-Security": [
         "max-age=86400", "max-age=31536000; includeSubDomains; preload"]})),
     {"hsts-short-max-age", "hsts-no-include-subdomains", "hsts-no-preload"})

# --- cookies ----------------------------------------------------------------
def cookies(value):
    return lambda: ids(check_cookies({"Set-Cookie": value}))


case("cookies", "fully flagged cookie",
     cookies("sid=1; Secure; HttpOnly; SameSite=Lax"), set())
case("cookies", "bare cookie",
     cookies("sid=1"),
     {"cookie-secure", "cookie-httponly", "cookie-samesite"})
case("cookies", "SameSite=None without Secure",
     cookies("sid=1; HttpOnly; SameSite=None"),
     {"cookie-secure", "cookie-samesite-none-insecure"})
case("cookies", "SameSite=None with Secure",
     cookies("sid=1; Secure; HttpOnly; SameSite=None"), set())
case("cookies", "SameSite garbage value",
     cookies("sid=1; Secure; HttpOnly; SameSite=Banana"),
     {"cookie-samesite-invalid"})
case("cookies", "SameSite empty value",
     cookies("sid=1; Secure; HttpOnly; SameSite="),
     {"cookie-samesite-invalid"})
case("cookies", "flag words inside the value do not count",
     cookies("sid=secure-httponly-samesite"),
     {"cookie-secure", "cookie-httponly", "cookie-samesite"})
case("cookies", "lowercase attributes",
     cookies("sid=1; secure; httponly; samesite=strict"), set())
case("cookies", "one good cookie, one bare",
     lambda: ids(check_cookies({"Set-Cookie": [
         "a=1; Secure; HttpOnly; SameSite=Lax", "b=2"]})),
     {"cookie-secure", "cookie-httponly", "cookie-samesite"})
case("cookies", "known gap: __Host- prefix without Path=/",
     cookies("__Host-sid=1; Secure; HttpOnly; SameSite=Lax"),
     {"cookie-host-prefix"},
     note="Known gap: __Secure-/__Host- prefix requirements are not checked.")

# --- cors -------------------------------------------------------------------
def cors(headers, probe=True):
    return lambda: ids(check_cors(
        headers, probe_origin=PROBE_ORIGIN if probe else None))


case("cors", "no CORS headers", cors({}), set())
case("cors", "wildcard without credentials",
     cors({"Access-Control-Allow-Origin": "*"}), {"cors-wildcard"})
case("cors", "wildcard with credentials",
     cors({"Access-Control-Allow-Origin": "*",
           "Access-Control-Allow-Credentials": "true"}), {"cors-wildcard"})
case("cors", "null origin with credentials and Vary",
     cors({"Access-Control-Allow-Origin": "null",
           "Access-Control-Allow-Credentials": "true", "Vary": "Origin"}),
     {"cors-null-origin"})
case("cors", "null origin without Vary",
     cors({"Access-Control-Allow-Origin": "null"}),
     {"cors-null-origin", "cors-no-vary-origin"})
case("cors", "probe origin reflected with credentials",
     cors({"Access-Control-Allow-Origin": PROBE_ORIGIN,
           "Access-Control-Allow-Credentials": "true", "Vary": "Origin"}),
     {"cors-reflected-origin"})
case("cors", "probe origin reflected without credentials",
     cors({"Access-Control-Allow-Origin": PROBE_ORIGIN, "Vary": "Origin"}),
     {"cors-reflected-origin"})
case("cors", "specific origin with Vary",
     cors({"Access-Control-Allow-Origin": "https://app.example.com",
           "Vary": "Origin"}),
     set())
case("cors", "specific origin without Vary",
     cors({"Access-Control-Allow-Origin": "https://app.example.com"}),
     {"cors-no-vary-origin"})
case("cors", "other allowlisted origin, not the probe",
     cors({"Access-Control-Allow-Origin": "https://partner.example.com",
           "Access-Control-Allow-Credentials": "true", "Vary": "Origin"}),
     set())

# --- redirects --------------------------------------------------------------
def chain(*hops):
    return [{"url": src, "status": 302, "location": dst}
            for src, dst in hops]


def redirects(hops):
    return lambda: ids(evaluate_redirects(hops))


case("redirects", "no redirects", redirects([]), set())
case("redirects", "single https hop",
     redirects(chain(("https://example.com/a", "https://example.com/b"))),
     set())
case("redirects", "https to http downgrade",
     redirects(chain(("https://example.com/a", "http://example.com/b"))),
     {"redirect-https-downgrade"})
case("redirects", "redirect to ftp scheme",
     redirects(chain(("https://example.com/a", "ftp://example.com/b"))),
     {"redirect-non-http"})
case("redirects", "loop",
     redirects(chain(("https://example.com/a", "https://example.com/b"),
                     ("https://example.com/b", "https://example.com/a"))),
     {"redirect-loop"})
case("redirects", "six-hop chain",
     redirects(chain(*[(f"https://example.com/{i}",
                        f"https://example.com/{i + 1}") for i in range(6)])),
     {"redirect-long-chain"})
case("redirects", "ten-hop chain still redirecting",
     redirects(chain(*[(f"https://example.com/{i}",
                        f"https://example.com/{i + 1}") for i in range(10)])),
     {"redirect-too-many"})
case("redirects", "relative locations",
     redirects(chain(("https://example.com/a", "/b"),
                     ("https://example.com/b", "/c"))),
     set())
case("redirects", "downgrade inside a loop",
     redirects(chain(("https://example.com/a", "http://example.com/b"),
                     ("http://example.com/b", "https://example.com/a"))),
     {"redirect-https-downgrade", "redirect-loop"})

# --- html -------------------------------------------------------------------
PAGE = "https://example.com/"


def html(body):
    return lambda: ids(check_html(body.encode(), PAGE))


case("html", "same-origin https script",
     html('<script src="/app.js"></script>'), set())
case("html", "active mixed content (same-host http script)",
     html('<script src="http://example.com/app.js"></script>'),
     {"mixed-content-active"})
case("html", "passive mixed content (http image)",
     html('<img src="http://example.com/x.png">'),
     {"mixed-content-passive"})
case("html", "cross-origin script without SRI",
     html('<script src="https://cdn.example.net/app.js"></script>'),
     {"sri-missing-script"})
case("html", "cross-origin script with valid SRI",
     html('<script src="https://cdn.example.net/app.js" '
          'integrity="sha384-abcDEF123+/abcDEF123+/abcDEF123+/abcDEF123+/'
          'abcDEF123+/abcDEF123+/abcDEF12=" crossorigin="anonymous"></script>'),
     set())
case("html", "cross-origin stylesheet without SRI",
     html('<link rel="stylesheet" href="https://cdn.example.net/x.css">'),
     {"sri-missing-stylesheet"})
case("html", "malformed SRI value",
     html('<script src="https://cdn.example.net/app.js" '
          'integrity="md5-deadbeef"></script>'),
     {"sri-malformed"})
case("html", "data URI image",
     html('<img src="data:image/png;base64,iVBORw0KGgo=">'), set())
case("html", "protocol-relative cross-origin script",
     html('<script src="//cdn.example.net/app.js"></script>'),
     {"sri-missing-script"})
case("html", "known gap: SRI without crossorigin attribute",
     html('<script src="https://cdn.example.net/app.js" '
          'integrity="sha384-abcDEF123+/abcDEF123+/abcDEF123+/abcDEF123+/'
          'abcDEF123+/abcDEF123+/abcDEF12="></script>'),
     {"sri-missing-crossorigin"},
     note="Known gap: integrity without crossorigin is not flagged.")

# --- cache-compression ------------------------------------------------------
def cache(headers, url="https://example.com/", body_len=0):
    return lambda: ids(check_cache_compression(headers, url, body_len))


case("cache-compression", "sensitive page with no-store",
     cache({"Cache-Control": "no-store"}, "https://example.com/login"), set())
case("cache-compression", "login page without Cache-Control",
     cache({}, "https://example.com/login"),
     {"cache-control-missing-sensitive"})
case("cache-compression", "cookie-setting response publicly cacheable",
     cache({"Set-Cookie": "sid=1", "Cache-Control": "public, max-age=3600"}),
     {"cache-sensitive-cacheable"})
case("cache-compression", "sensitive page private caching",
     cache({"Cache-Control": "private, max-age=3600"},
           "https://example.com/account"),
     set())
case("cache-compression", "max-age over one year",
     cache({"Cache-Control": "public, max-age=63072000",
            "Content-Type": "text/css"}),
     {"cache-max-age-excessive"})
case("cache-compression", "HTML cached over a day",
     cache({"Cache-Control": "public, max-age=172800",
            "Content-Type": "text/html"}),
     {"cache-html-long-lived"})
case("cache-compression", "large text body uncompressed",
     cache({"Cache-Control": "no-store", "Content-Type": "text/html"},
           body_len=5000),
     {"compression-missing"})
case("cache-compression", "gzip without Vary",
     cache({"Cache-Control": "no-store", "Content-Type": "text/html",
            "Content-Encoding": "gzip"}, body_len=5000),
     {"compression-no-vary"})
case("cache-compression", "gzip with Vary",
     cache({"Cache-Control": "no-store", "Content-Type": "text/html",
            "Content-Encoding": "gzip", "Vary": "Accept-Encoding"},
           body_len=5000),
     set())
case("cache-compression", "small body uncompressed is fine",
     cache({"Cache-Control": "no-store", "Content-Type": "text/html"},
           body_len=100),
     set())

# --- exposed-files ----------------------------------------------------------
def exposed(path, body):
    return lambda: [f"exposed{path}"] if _looks_like_exposed(path, body, {}) else []


case("exposed-files", "real .env", exposed("/.env", b"APP_KEY=abc\nDB_HOST=db\n"),
     {"exposed/.env"})
case("exposed-files", "SPA fallback for .env",
     exposed("/.env", b"<!doctype html><html><body>app</body></html>"), set())
case("exposed-files", "prose with an equals sign is not .env",
     exposed("/.env", b"some text = more text\n"), set())
case("exposed-files", "HTML comment mentioning a key is not .env",
     exposed("/.env", b"<!-- KEY=value -->"), set())
case("exposed-files", "known gap: JSON-shaped .env",
     exposed("/.env", b'{"APP_KEY": "abc", "DB_HOST": "db"}'),
     {"exposed/.env"},
     note="Known gap: a JSON body at /.env has no KEY=value line and is "
          "not flagged.")
case("exposed-files", "real .git/config",
     exposed("/.git/config", b"[core]\n\trepositoryformatversion = 0\n"),
     {"exposed/.git/config"})
case("exposed-files", "SPA fallback for .git/config",
     exposed("/.git/config", b"<html><body>app</body></html>"), set())
case("exposed-files", "real .git/HEAD",
     exposed("/.git/HEAD", b"ref: refs/heads/main\n"), {"exposed/.git/HEAD"})
case("exposed-files", "detached HEAD hash",
     exposed("/.git/HEAD", b"0123456789abcdef0123456789abcdef01234567\n"),
     {"exposed/.git/HEAD"})
case("exposed-files", "real backup.zip",
     exposed("/backup.zip", b"PK\x03\x04rest"), {"exposed/backup.zip"})
case("exposed-files", "HTML at backup.zip",
     exposed("/backup.zip", b"<html><body>not a zip</body></html>"), set())
case("exposed-files", "phpinfo page",
     exposed("/phpinfo.php", b"<title>phpinfo()</title>PHP Version 8.2"),
     {"exposed/phpinfo.php"})
case("exposed-files", "server-status page",
     exposed("/server-status", b"<h1>Apache Server Status</h1>"),
     {"exposed/server-status"})

# --- dns-spf ----------------------------------------------------------------
def spf(records):
    return lambda: ids(evaluate_spf(records, "example.com"))


case("dns-spf", "no SPF record", spf([]), {"dns-spf-missing"})
case("dns-spf", "unrelated TXT only",
     spf(["google-site-verification=abc"]), {"dns-spf-missing"})
case("dns-spf", "strict -all", spf(["v=spf1 ip4:192.0.2.1 -all"]), set())
case("dns-spf", "+all allows anyone", spf(["v=spf1 +all"]),
     {"dns-spf-plus-all"})
case("dns-spf", "bare all defaults to +all", spf(["v=spf1 all"]),
     {"dns-spf-plus-all"})
case("dns-spf", "?all neutral", spf(["v=spf1 ?all"]),
     {"dns-spf-neutral-all"})
case("dns-spf", "~all softfail", spf(["v=spf1 mx ~all"]),
     {"dns-spf-softfail-all"})
case("dns-spf", "two SPF records",
     spf(["v=spf1 -all", "v=spf1 mx -all"]), {"dns-spf-multiple"})
case("dns-spf", "deprecated ptr mechanism",
     spf(["v=spf1 ptr -all"]), {"dns-spf-ptr"})
case("dns-spf", "eleven lookup mechanisms",
     spf(["v=spf1 " + " ".join(f"include:_spf{i}.example.com"
                                for i in range(11)) + " -all"]),
     {"dns-spf-too-many-lookups"})
case("dns-spf", "lookup failed: nothing claimed", spf(None), set())
case("dns-spf", "known gap: redirect target not followed",
     spf(["v=spf1 redirect=_spf.example.net"]),
     {"dns-spf-plus-all"},
     note="Known gap (documented): the redirect target's policy is not "
          "fetched; labeled as if it ended in +all.")

# --- dns-dmarc --------------------------------------------------------------
def dmarc(records):
    return lambda: ids(evaluate_dmarc(records, "example.com"))


case("dns-dmarc", "no DMARC record", dmarc([]), {"dns-dmarc-missing"})
case("dns-dmarc", "p=reject", dmarc(["v=DMARC1; p=reject"]), set())
case("dns-dmarc", "p=none monitoring only",
     dmarc(["v=DMARC1; p=none; rua=mailto:d@example.com"]),
     {"dns-dmarc-policy-none"})
case("dns-dmarc", "p=quarantine pct=50",
     dmarc(["v=DMARC1; p=quarantine; pct=50"]), {"dns-dmarc-pct-partial"})
case("dns-dmarc", "pct not a number",
     dmarc(["v=DMARC1; p=reject; pct=abc"]), {"dns-dmarc-pct-invalid"})
case("dns-dmarc", "sp=none exempts subdomains",
     dmarc(["v=DMARC1; p=reject; sp=none"]), {"dns-dmarc-subdomain-none"})
case("dns-dmarc", "two DMARC records",
     dmarc(["v=DMARC1; p=reject", "v=DMARC1; p=none"]),
     {"dns-dmarc-multiple"})
case("dns-dmarc", "no p= tag", dmarc(["v=DMARC1; rua=mailto:d@example.com"]),
     {"dns-dmarc-no-policy"})
case("dns-dmarc", "p= garbage value", dmarc(["v=DMARC1; p=banana"]),
     {"dns-dmarc-policy-invalid"})
case("dns-dmarc", "lookup failed: nothing claimed", dmarc(None), set())

# --- dns-caa ----------------------------------------------------------------
def caa(records):
    return lambda: ids(evaluate_caa(records, "example.com"))


case("dns-caa", "no CAA records", caa([]), {"dns-caa-missing"})
case("dns-caa", "issue restricted",
     caa(['0 issue "letsencrypt.org"']), set())
case("dns-caa", "issuewild restricted",
     caa(['0 issuewild "letsencrypt.org"']), set())
case("dns-caa", "iodef only restricts nothing",
     caa(['0 iodef "mailto:security@example.com"']), {"dns-caa-no-issue"})
case("dns-caa", "malformed record", caa(["garbage record here"]),
     {"dns-caa-malformed"})
case("dns-caa", "lookup failed: nothing claimed", caa(None), set())

# --- tls --------------------------------------------------------------------
NOW = datetime(2026, 12, 13, tzinfo=timezone.utc)
GOOD_CERT = {
    "notBefore": "Jan 01 00:00:00 2026 GMT",
    "notAfter": "Jun 01 00:00:00 2027 GMT",
    "issuer": ((("organizationName", "Example CA"),),),
    "subject": ((("commonName", "example.com"),),),
}


def tls(version, cert=None, cipher=None):
    return lambda: ids(evaluate_tls(
        version, GOOD_CERT if cert is None else cert, cipher, now=NOW))


case("tls", "TLS 1.3, valid cert", tls("TLSv1.3"), set())
case("tls", "TLS 1.0", tls("TLSv1"), {"tls-old"})
case("tls", "TLS 1.1", tls("TLSv1.1"), {"tls-old"})
case("tls", "RC4 cipher",
     tls("TLSv1.2", cipher=("RC4-SHA", "TLSv1.2", 128)),
     {"tls-weak-cipher"})
case("tls", "64-bit cipher",
     tls("TLSv1.2", cipher=("DES-CBC-SHA", "TLSv1.2", 64)),
     {"tls-weak-cipher"})
case("tls", "expired certificate",
     tls("TLSv1.3", cert={**GOOD_CERT,
                          "notAfter": "Jan 01 00:00:00 2026 GMT"}),
     {"tls-expired"})
case("tls", "expires in three days",
     tls("TLSv1.3", cert={**GOOD_CERT,
                          "notAfter": "Dec 16 00:00:00 2026 GMT"}),
     {"tls-expiring"})
case("tls", "expires in twenty days",
     tls("TLSv1.3", cert={**GOOD_CERT,
                          "notAfter": "Jan 02 00:00:00 2027 GMT"}),
     {"tls-expiring"})
case("tls", "not yet valid",
     tls("TLSv1.3", cert={**GOOD_CERT,
                          "notBefore": "Jan 01 00:00:00 2027 GMT",
                          "notAfter": "Jan 01 00:00:00 2028 GMT"}),
     {"tls-not-yet-valid"})
case("tls", "issuer equals subject",
     tls("TLSv1.3", cert={**GOOD_CERT, "issuer": GOOD_CERT["subject"]}),
     {"tls-self-signed"})
case("tls", "known gap: RSA key exchange, no forward secrecy",
     tls("TLSv1.2", cipher=("AES256-SHA", "TLSv1.2", 256)),
     {"tls-no-forward-secrecy"},
     note="Known gap: non-forward-secret cipher suites are not graded.")

# --- cert (simulated getpeercert dicts) -------------------------------------
def cert_case(sans, hostname="example.com"):
    cert = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "Example CA"),),),
        "subjectAltName": tuple(("DNS", name) for name in sans),
        "notBefore": "Jan 01 00:00:00 2026 GMT",
        "notAfter": "Jan 01 00:00:00 2027 GMT",
    }
    return lambda: ids(analyze_certificate(cert=cert, hostname=hostname)[0])


case("cert", "SAN covers hostname", cert_case(["example.com"]), set())
case("cert", "SAN does not cover hostname",
     cert_case(["other.example.com"]), {"tls-hostname-mismatch"})
case("cert", "no SANs at all", cert_case([]), {"tls-san-missing"})
case("cert", "wildcard SAN covers one label",
     cert_case(["*.example.com"], "www.example.com"), set())
case("cert", "wildcard SAN does not cover two labels",
     cert_case(["*.example.com"], "a.b.example.com"),
     {"tls-hostname-mismatch"})
case("cert", "wildcard SAN does not cover the apex",
     cert_case(["*.example.com"], "example.com"),
     {"tls-hostname-mismatch"})
