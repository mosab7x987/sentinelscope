from sentinelscope.scanner import check_headers, check_cookies, check_cors
def test_missing_headers():
    f = check_headers({})
    assert len(f) == 6
def test_good_headers():
    h = {k: "x" for k in ["Strict-Transport-Security","Content-Security-Policy","X-Content-Type-Options","X-Frame-Options","Referrer-Policy","Permissions-Policy"]}
    assert check_headers(h) == []
def test_cookie_flags():
    assert len(check_cookies({"Set-Cookie": "sid=1"})) == 3
    assert check_cookies({"Set-Cookie": "sid=1; Secure; HttpOnly; SameSite=Lax"}) == []
def test_cors_wildcard_credentials_critical():
    f = check_cors({"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"})
    assert f[0].severity == "critical"

def test_frame_ancestors_satisfies_clickjacking():
    from sentinelscope.scanner import check_headers
    h = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"}
    ids = [f.id for f in check_headers(h)]
    assert "header-x-frame-options" not in ids

def test_lowercase_headers_recognized():
    from sentinelscope.scanner import check_headers, check_cors
    h = {k: "x" for k in ["strict-transport-security","content-security-policy",
         "x-content-type-options","x-frame-options","referrer-policy","permissions-policy"]}
    assert check_headers(h) == []
    f = check_cors({"access-control-allow-origin": "*",
                    "access-control-allow-credentials": "true"})
    assert f[0].severity == "critical"

def test_multiple_cookies_each_checked():
    from sentinelscope.scanner import check_cookies
    f = check_cookies({"set-cookie": ["a=1; Secure; HttpOnly; SameSite=Lax", "b=2"]})
    assert len(f) == 3
    assert all("'b'" in x.detail for x in f)

def test_cookie_flag_words_in_value_not_counted():
    from sentinelscope.scanner import check_cookies
    f = check_cookies({"Set-Cookie": "sid=secure-httponly-samesite"})
    assert len(f) == 3

def test_exposed_content_check_rejects_spa_fallback():
    from sentinelscope.scanner import _looks_like_exposed
    spa = b"<!doctype html><html><body><div id=app></div></body></html>"
    assert not _looks_like_exposed("/.env", spa, {})
    assert _looks_like_exposed("/.env", b"APP_KEY=abc\nDB_HOST=localhost\n", {})
    assert not _looks_like_exposed("/backup.zip", spa, {})
    assert _looks_like_exposed("/backup.zip", b"PK\x03\x04rest", {})

# --- v1.2.0: CSP / HSTS / policy headers / CORS reflection / TLS / HTML ---

def _ids(findings):
    return [f.id for f in findings]

def test_csp_strong_policy_clean():
    from sentinelscope.scanner import check_csp
    h = {"Content-Security-Policy": "default-src 'self'; script-src 'self'; "
         "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"}
    assert check_csp(h) == []

def test_csp_unsafe_inline_eval_and_wildcard():
    from sentinelscope.scanner import check_csp
    h = {"Content-Security-Policy": "default-src *; script-src 'unsafe-inline' 'unsafe-eval' *"}
    f = check_csp(h); ids = _ids(f)
    for expected in ("csp-unsafe-inline-script", "csp-unsafe-eval",
                     "csp-wildcard-script", "csp-wildcard-object", "csp-no-base-uri"):
        assert expected in ids, ids
    assert all(x.severity == "high" for x in f if x.id.startswith(("csp-unsafe", "csp-wildcard-script")))

def test_csp_missing_default_object_base():
    from sentinelscope.scanner import check_csp
    ids = _ids(check_csp({"Content-Security-Policy": "script-src 'self'"}))
    assert "csp-no-default-src" in ids
    assert "csp-no-object-src" in ids
    assert "csp-no-base-uri" in ids

def test_csp_nonce_mitigates_unsafe_inline_and_first_directive_wins():
    from sentinelscope.scanner import check_csp, parse_csp
    h = {"Content-Security-Policy": "default-src 'self'; script-src 'nonce-abc123' 'unsafe-inline'; "
         "object-src 'none'; base-uri 'self'"}
    assert "csp-unsafe-inline-script" not in _ids(check_csp(h))
    assert parse_csp("script-src 'self'; script-src *")["script-src"] == ["'self'"]

def test_csp_report_only_flagged_not_enforced():
    from sentinelscope.scanner import check_csp
    f = check_csp({"Content-Security-Policy-Report-Only": "default-src 'self'"})
    assert _ids(f) == ["csp-report-only"]
    assert check_csp({}) == []  # absence is check_headers' job

def test_hsts_strong_value_clean():
    from sentinelscope.scanner import check_hsts
    h = {"Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload"}
    assert check_hsts(h) == []
    assert check_hsts({}) == []

def test_hsts_short_max_age_and_missing_directives():
    from sentinelscope.scanner import check_hsts
    f = check_hsts({"Strict-Transport-Security": "max-age=86400"})
    by_id = {x.id: x.severity for x in f}
    assert by_id["hsts-short-max-age"] == "medium"
    assert by_id["hsts-no-include-subdomains"] == "low"
    assert by_id["hsts-no-preload"] == "info"

def test_hsts_zero_and_unmet_preload_requirements():
    from sentinelscope.scanner import check_hsts
    f = check_hsts({"Strict-Transport-Security": "max-age=0; preload"})
    by_id = {x.id: x.severity for x in f}
    assert by_id["hsts-disabled"] == "high"
    assert by_id["hsts-preload-requirements"] == "low"

def test_isolation_headers_missing_and_weak_values():
    from sentinelscope.scanner import check_policy_headers
    missing = check_policy_headers({})
    assert len(missing) == 3 and all(f.severity == "low" for f in missing)
    weak = check_policy_headers({
        "Cross-Origin-Opener-Policy": "unsafe-none",
        "Cross-Origin-Embedder-Policy": "unsafe-none",
        "Cross-Origin-Resource-Policy": "cross-origin"})
    assert len(weak) == 3 and all(f.severity == "medium" for f in weak)
    good = check_policy_headers({
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-site"})
    assert good == []

def test_referrer_and_permissions_policy_values():
    from sentinelscope.scanner import check_policy_headers
    base = {"Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Embedder-Policy": "credentialless",
            "Cross-Origin-Resource-Policy": "same-origin"}
    f = check_policy_headers({**base, "Referrer-Policy": "unsafe-url",
                              "Permissions-Policy": "camera=*, microphone=(self)"})
    by_id = {x.id: x.severity for x in f}
    assert by_id["referrer-policy-unsafe-url"] == "medium"
    assert by_id["permissions-policy-wildcard"] == "medium"
    # Last recognized Referrer-Policy token wins; restricted features are fine.
    ok = check_policy_headers({**base, "Referrer-Policy": "unsafe-url, strict-origin",
                               "Permissions-Policy": "camera=(), geolocation=(self)"})
    assert ok == []

def test_xcto_and_xfo_weak_values():
    from sentinelscope.scanner import check_policy_headers
    f = check_policy_headers({"X-Content-Type-Options": "sniff",
                              "X-Frame-Options": "ALLOW-FROM https://example.com"})
    ids = _ids(f)
    assert "xcto-invalid" in ids and "xfo-invalid" in ids

def test_cors_reflected_origin_with_and_without_credentials():
    from sentinelscope.scanner import check_cors, PROBE_ORIGIN
    f = check_cors({"Access-Control-Allow-Origin": PROBE_ORIGIN,
                    "Access-Control-Allow-Credentials": "true",
                    "Vary": "Origin"}, probe_origin=PROBE_ORIGIN)
    assert _ids(f) == ["cors-reflected-origin"] and f[0].severity == "critical"
    f = check_cors({"Access-Control-Allow-Origin": PROBE_ORIGIN, "Vary": "Origin"},
                   probe_origin=PROBE_ORIGIN)
    assert f[0].severity == "high"

def test_cors_null_origin_and_missing_vary():
    from sentinelscope.scanner import check_cors, PROBE_ORIGIN
    f = check_cors({"Access-Control-Allow-Origin": "null",
                    "Access-Control-Allow-Credentials": "true"})
    assert "cors-null-origin" in _ids(f)
    f = check_cors({"Access-Control-Allow-Origin": "https://app.example.com"},
                   probe_origin=PROBE_ORIGIN)
    assert _ids(f) == ["cors-no-vary-origin"]
    assert check_cors({"Access-Control-Allow-Origin": "https://app.example.com",
                       "Vary": "Origin"}, probe_origin=PROBE_ORIGIN) == []

def test_evaluate_tls_offline():
    from datetime import datetime, timezone
    from sentinelscope.scanner import evaluate_tls
    now = datetime(2026, 12, 13, tzinfo=timezone.utc)
    good = {"notBefore": "Jan  1 00:00:00 2026 GMT", "notAfter": "Jan  1 00:00:00 2028 GMT",
            "issuer": ((("commonName", "CA"),),), "subject": ((("commonName", "example.com"),),)}
    assert evaluate_tls("TLSv1.3", good, ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256), now=now) == []
    old = evaluate_tls("TLSv1.1", good, ("ECDHE-RSA-AES128-SHA", "TLSv1.1", 128), now=now)
    assert "tls-old" in _ids(old)
    weak = evaluate_tls("TLSv1.2", good, ("RC4-SHA", "TLSv1.2", 128), now=now)
    assert "tls-weak-cipher" in _ids(weak)
    expired = evaluate_tls("TLSv1.2", {**good, "notAfter": "Dec  1 00:00:00 2026 GMT"}, now=now)
    assert expired[0].id == "tls-expired" and expired[0].severity == "critical"
    soon = evaluate_tls("TLSv1.2", {**good, "notAfter": "Dec 16 00:00:00 2026 GMT"}, now=now)
    assert soon[0].id == "tls-expiring" and soon[0].severity == "high"
    month = evaluate_tls("TLSv1.2", {**good, "notAfter": "Jan  1 00:00:00 2027 GMT"}, now=now)
    assert month[0].id == "tls-expiring" and month[0].severity == "medium"
    future = evaluate_tls("TLSv1.2", {**good, "notBefore": "Jan  1 00:00:00 2027 GMT"}, now=now)
    assert "tls-not-yet-valid" in _ids(future)
    self_signed = evaluate_tls("TLSv1.2", {**good, "issuer": good["subject"]}, now=now)
    assert "tls-self-signed" in _ids(self_signed)

def test_html_mixed_content_and_sri():
    from sentinelscope.scanner import check_html
    page = "https://example.com/index.html"
    html = (b'<html><head>'
            b'<script src="http://cdn.example.net/app.js"></script>'
            b'<link rel="stylesheet" href="https://cdn.example.net/site.css">'
            b'</head><body><img src="http://example.com/logo.png">'
            b'<script src="/local.js"></script>'
            b'<script src="https://cdn.example.net/ok.js" '
            b'integrity="sha384-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="></script>'
            b'<script src="https://cdn.example.net/bad.js" integrity="md5-xyz"></script>'
            b'</body></html>')
    f = check_html(html, page); ids = _ids(f)
    assert "mixed-content-active" in ids       # http script
    assert "mixed-content-passive" in ids      # http image
    assert "sri-missing-script" in ids         # http CDN script, no integrity
    assert "sri-missing-stylesheet" in ids
    assert "sri-malformed" in ids
    assert not any("ok.js" in x.detail or "local.js" in x.detail for x in f)
    # Same markup on a plain-HTTP page is not mixed content.
    assert "mixed-content-active" not in _ids(check_html(html, "http://example.com/"))
    assert check_html(b"", page) == []

def test_scan_local_server_cors_reflection_and_flags():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from sentinelscope.scanner import scan
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            if self.path != "/":
                self.send_response(404); self.end_headers(); return
            body = b'<html><body><script src="https://cdn.example.net/x.js"></script></body></html>'
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Security-Policy", "script-src 'unsafe-inline' *")
            origin = self.headers.get("Origin")
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Vary", "Origin")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/"
        ids = [f["id"] for f in scan(url)["findings"]]
        assert "cors-reflected-origin" in ids
        assert "csp-unsafe-inline-script" in ids
        assert "sri-missing-script" in ids
        assert "no-https" in ids
        ids = [f["id"] for f in scan(url, tls=False, cors_probe=False)["findings"]]
        assert "cors-reflected-origin" not in ids
    finally:
        server.shutdown(); server.server_close()

def test_version_is_1_2_0():
    import sentinelscope
    assert sentinelscope.__version__ == "1.2.0"
