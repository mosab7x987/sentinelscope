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

def test_version_is_1_6_0():
    import sentinelscope
    assert sentinelscope.__version__ == "1.6.0"

# --- v1.3.0: batch/sitemap, redirect chains, cache/compression,
# --- --fail-on, SARIF ---

def _local_server(handler):
    import threading
    from http.server import ThreadingHTTPServer
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"

def test_evaluate_redirects_downgrade_loop_long_and_clean():
    from sentinelscope.scanner import evaluate_redirects
    assert evaluate_redirects([]) == []
    upgrade = [{"url": "http://example.com/", "status": 301,
                "location": "https://example.com/"}]
    assert evaluate_redirects(upgrade) == []
    down = [{"url": "https://example.com/", "status": 302,
             "location": "http://example.com/landing"}]
    f = evaluate_redirects(down)
    assert _ids(f) == ["redirect-https-downgrade"] and f[0].severity == "high"
    loop = [{"url": "https://example.com/a", "status": 302, "location": "/b"},
            {"url": "https://example.com/b", "status": 302, "location": "/a"}]
    assert "redirect-loop" in _ids(evaluate_redirects(loop))
    long_chain = [{"url": f"https://example.com/{i}", "status": 302,
                   "location": f"https://example.com/{i + 1}"} for i in range(7)]
    f = evaluate_redirects(long_chain)
    assert _ids(f) == ["redirect-long-chain"] and f[0].severity == "low"
    endless = [{"url": f"https://example.com/{i}", "status": 302,
                "location": f"https://example.com/{i + 1}"} for i in range(10)]
    assert _ids(evaluate_redirects(endless)) == ["redirect-too-many"]
    foreign = [{"url": "https://example.com/", "status": 302,
                "location": "file:///etc/passwd"}]
    assert "redirect-non-http" in _ids(evaluate_redirects(foreign))

def test_scan_follows_and_reports_redirect_chain_and_loop():
    from http.server import BaseHTTPRequestHandler
    from sentinelscope.scanner import scan
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            routes = {"/old": "/mid", "/mid": "/", "/loop-a": "/loop-b",
                      "/loop-b": "/loop-a"}
            if self.path in routes:
                self.send_response(301)
                self.send_header("Location", routes[self.path])
                self.end_headers(); return
            body = b"<html><body>ok</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
    server, base = _local_server(Handler)
    try:
        r = scan(base + "/old", tls=False, cors_probe=False)
        assert [h["status"] for h in r["redirects"]] == [301, 301]
        assert r["final_url"] == base + "/"
        assert "redirect-loop" not in [f["id"] for f in r["findings"]]
        r = scan(base + "/loop-a", tls=False, cors_probe=False)
        assert "redirect-loop" in [f["id"] for f in r["findings"]]
    finally:
        server.shutdown(); server.server_close()

def test_cache_compression_notes_are_info_only():
    from sentinelscope.scanner import check_cache_compression
    # Sensitive (cookie) without Cache-Control.
    f = check_cache_compression({"Set-Cookie": "sid=1", "Content-Type": "text/html"},
                                "https://example.com/", 100)
    assert _ids(f) == ["cache-control-missing-sensitive"]
    # Sensitive path, shared-cacheable.
    f = check_cache_compression({"Cache-Control": "public, max-age=3600"},
                                "https://example.com/account", 100)
    assert _ids(f) == ["cache-sensitive-cacheable"]
    # Properly protected sensitive response: silent.
    assert check_cache_compression({"Cache-Control": "no-store", "Set-Cookie": "sid=1"},
                                   "https://example.com/login", 100) == []
    # Ordinary page without Cache-Control is not nagged.
    assert check_cache_compression({"Content-Type": "text/html"},
                                   "https://example.com/about", 100) == []
    # Excessive lifetime and long-lived HTML.
    f = check_cache_compression({"Cache-Control": "max-age=99999999"},
                                "https://example.com/app.js", 100)
    assert _ids(f) == ["cache-max-age-excessive"]
    f = check_cache_compression({"Cache-Control": "max-age=604800",
                                 "Content-Type": "text/html"},
                                "https://example.com/", 100)
    assert _ids(f) == ["cache-html-long-lived"]
    # Compression: missing on a large text body, fine when present,
    # small/binary bodies ignored, missing Vary noted.
    f = check_cache_compression({"Content-Type": "text/html"},
                                "https://example.com/", 5000)
    assert _ids(f) == ["compression-missing"]
    assert check_cache_compression(
        {"Content-Type": "text/html", "Content-Encoding": "gzip",
         "Vary": "Accept-Encoding"}, "https://example.com/", 5000) == []
    f = check_cache_compression(
        {"Content-Type": "text/html", "Content-Encoding": "gzip"},
        "https://example.com/", 5000)
    assert _ids(f) == ["compression-no-vary"]
    assert check_cache_compression({"Content-Type": "image/png"},
                                   "https://example.com/x.png", 5000) == []
    assert check_cache_compression({"Content-Type": "text/html"},
                                   "https://example.com/", 500) == []
    assert all(x.severity == "info" for x in
               check_cache_compression({"Set-Cookie": "s=1",
                                        "Content-Type": "text/html"},
                                       "https://example.com/login", 5000))

def test_fetch_decompresses_gzip_body():
    import gzip as gz
    from http.server import BaseHTTPRequestHandler
    from sentinelscope.scanner import fetch
    page = b"<html><body>" + b"x" * 2000 + b"</body></html>"
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            body = gz.compress(page)
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
    server, base = _local_server(Handler)
    try:
        status, headers, body = fetch(base + "/")
        assert status == 200 and body == page
    finally:
        server.shutdown(); server.server_close()

def test_parse_sitemap_urlset_index_and_gzip():
    import gzip as gz
    from sentinelscope.scanner import parse_sitemap
    urlset = (b'<?xml version="1.0"?><urlset '
              b'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
              b"<url><loc>https://example.com/a</loc></url>"
              b"<url><loc>https://example.com/b</loc></url>"
              b"<url><loc>ftp://example.com/c</loc></url></urlset>")
    assert parse_sitemap(urlset) == ["https://example.com/a", "https://example.com/b"]
    assert parse_sitemap(gz.compress(urlset)) == parse_sitemap(urlset)
    assert parse_sitemap(b"not xml") == []

def test_scan_many_comparison_error_isolation_and_limit():
    from http.server import BaseHTTPRequestHandler
    from sentinelscope.scanner import scan_many
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            body = b"<html><body>ok</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            if self.path == "/good":
                for name, value in [
                        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload"),
                        ("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'self'"),
                        ("X-Content-Type-Options", "nosniff"),
                        ("X-Frame-Options", "DENY"),
                        ("Referrer-Policy", "strict-origin-when-cross-origin"),
                        ("Permissions-Policy", "camera=()"),
                        ("Cross-Origin-Opener-Policy", "same-origin"),
                        ("Cross-Origin-Embedder-Policy", "require-corp"),
                        ("Cross-Origin-Resource-Policy", "same-origin"),
                        ("Cache-Control", "no-cache")]:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
    server, base = _local_server(Handler)
    try:
        # Port 1 on loopback refuses immediately: the batch must survive it.
        batch = scan_many([base + "/good", "http://127.0.0.1:1/", base + "/bad",
                           base + "/good"],
                          tls=False, cors_probe=False)
        s = batch["summary"]
        assert s["total"] == 3 and s["scanned"] == 2 and s["errors"] == 1
        assert s["ranking"][0]["target"] == base + "/bad"   # worst first
        assert s["ranking"][-1]["error"]                      # errors last
        assert s["best"]["target"] == base + "/good"
        assert s["worst"]["target"] == base + "/bad"
        assert s["severity_totals"]["critical"] == 2          # no-https x2
        limited = scan_many([base + "/a", base + "/b", base + "/c"],
                            max_urls=2, tls=False, cors_probe=False)
        assert limited["summary"]["total"] == 2
        assert limited["summary"]["truncated"] == 1
        assert limited["summary"]["limit"] == 2
    finally:
        server.shutdown(); server.server_close()

def test_sitemap_index_followed_one_level_via_local_server():
    from http.server import BaseHTTPRequestHandler
    from sentinelscope.scanner import fetch_sitemap
    holder = {}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            base = holder["base"]
            pages = {
                "/sitemap.xml": (
                    '<?xml version="1.0"?><sitemapindex '
                    'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    f"<sitemap><loc>{base}/pages.xml</loc></sitemap>"
                    f"<sitemap><loc>{base}/broken.xml</loc></sitemap>"
                    "</sitemapindex>"),
                "/pages.xml": (
                    '<?xml version="1.0"?><urlset '
                    'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                    f"<url><loc>{base}/one</loc></url>"
                    f"<url><loc>{base}/two</loc></url></urlset>"),
                "/broken.xml": "not xml at all",
            }
            body = pages.get(self.path, "").encode()
            self.send_response(200 if body else 404)
            self.send_header("Content-Type", "application/xml")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
    server, base = _local_server(Handler)
    holder["base"] = base
    try:
        assert fetch_sitemap(base + "/sitemap.xml") == [base + "/one", base + "/two"]
        assert fetch_sitemap(base + "/pages.xml", limit=1) == [base + "/one"]
    finally:
        server.shutdown(); server.server_close()

def test_severity_at_least_thresholds():
    from sentinelscope.scanner import severity_at_least, Finding
    findings = [{"severity": "low"}, {"severity": "info"}]
    assert severity_at_least(findings, "info")
    assert severity_at_least(findings, "low")
    assert not severity_at_least(findings, "medium")
    assert severity_at_least([Finding("x", "t", "critical", "d", "r")], "high")
    assert not severity_at_least([], "info")
    try:
        severity_at_least(findings, "bogus")
        raise AssertionError("expected ValueError")
    except ValueError:
        pass

def _sarif_fixture():
    return {"target": "https://example.com/", "final_url": "https://example.com/",
            "score": 50, "grade": "D", "findings": [
                {"id": "cors-wildcard", "title": "Wildcard CORS policy",
                 "severity": "medium", "detail": "Access-Control-Allow-Origin: *",
                 "recommendation": "Allow only trusted origins."},
                {"id": "cors-wildcard", "title": "Wildcard CORS policy",
                 "severity": "critical", "detail": "Access-Control-Allow-Origin: * with credentials",
                 "recommendation": "Allow only trusted origins."},
                {"id": "hsts-no-preload", "title": "HSTS preload not requested",
                 "severity": "info", "detail": "absent", "recommendation": "Consider preload."}]}

def test_sarif_structure_levels_and_rule_dedup():
    import json
    from sentinelscope.report import to_sarif
    doc = json.loads(to_sarif(_sarif_fixture()))
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "SentinelScope" and driver["version"] == "1.6.0"
    rules = {r["id"]: r for r in driver["rules"]}
    assert set(rules) == {"cors-wildcard", "hsts-no-preload"}  # deduplicated
    # Highest severity seen wins for the rule default level.
    assert rules["cors-wildcard"]["defaultConfiguration"]["level"] == "error"
    assert rules["cors-wildcard"]["properties"]["severity"] == "critical"
    assert rules["hsts-no-preload"]["defaultConfiguration"]["level"] == "note"
    assert all(r["shortDescription"]["text"] for r in rules.values())
    results = run["results"]
    assert len(results) == 3
    assert [r["level"] for r in results] == ["warning", "error", "note"]
    for result in results:
        assert result["ruleId"] in rules
        assert result["message"]["text"]
        uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri == "https://example.com/"
        assert result["partialFingerprints"]["sentinelscope/v1"]
    assert run["invocations"][0]["executionSuccessful"] is True

def test_sarif_batch_reports_errors_as_notifications():
    import json
    from sentinelscope.report import to_sarif
    batch = {"results": [_sarif_fixture(),
                         {"target": "http://127.0.0.1:1/", "error": "refused",
                          "score": None, "grade": None, "findings": []}],
             "summary": {}}
    doc = json.loads(to_sarif(batch))
    run = doc["runs"][0]
    assert len(run["results"]) == 3
    invocation = run["invocations"][0]
    assert invocation["executionSuccessful"] is False
    notes = invocation["toolExecutionNotifications"]
    assert len(notes) == 1 and notes[0]["level"] == "error"
    assert "127.0.0.1" in notes[0]["message"]["text"]

def test_html_report_batch_comparison_and_escaping():
    from sentinelscope.report import to_html
    batch = {"results": [
                 {**_sarif_fixture(), "scanned_at": "2026-12-13", "redirects": [
                     {"url": "http://example.com/", "status": 301,
                      "location": "https://example.com/"}]},
                 {"target": "http://127.0.0.1:1/", "error": "<script>x</script>",
                  "score": None, "grade": None, "findings": []}],
             "summary": {"scanned": 1, "errors": 1, "average_score": 50.0,
                         "truncated": 2, "limit": 20,
                         "ranking": [
                             {"target": "https://example.com/", "score": 50,
                              "grade": "D", "findings": 3, "error": None},
                             {"target": "http://127.0.0.1:1/", "score": None,
                              "grade": None, "findings": 0, "error": "refused"}]}}
    page = to_html(batch)
    assert "Comparison (worst first)" in page
    assert "Redirect chain" in page
    assert "2 URL(s) skipped" in page
    assert "<script>x</script>" not in page  # error text is escaped

def test_cli_fail_on_sarif_and_batch_exit_codes():
    import io, json, os, tempfile
    from contextlib import redirect_stdout, redirect_stderr
    from http.server import BaseHTTPRequestHandler
    from sentinelscope.cli import main
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            body = b"<html><body>ok</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
    server, base = _local_server(Handler)
    try:
        def run(argv):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return main(argv)
        url = base + "/"
        # Plain HTTP + missing headers => critical/high findings exist.
        assert run([url, "--i-am-authorized", "--no-cors-probe"]) == 0
        assert run([url, "--i-am-authorized", "--no-cors-probe",
                    "--fail-on", "critical"]) == 1
        assert run([url, "--i-am-authorized", "--no-cors-probe",
                    "--fail-on", "info"]) == 1
        # Batch with one dead target: comparison printed, exit 1, other kept.
        assert run([url, "http://127.0.0.1:1/", "--i-am-authorized",
                    "--no-cors-probe"]) == 1
        assert run([url, base + "/other", "--i-am-authorized",
                    "--no-cors-probe"]) == 0
        # SARIF file written and parseable.
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "out.sarif")
            assert run([url, "--i-am-authorized", "--no-cors-probe",
                        "--sarif", path]) == 0
            with open(path) as fh:
                assert json.load(fh)["version"] == "2.1.0"
        # Usage errors: bad severity / out-of-range limit exit via argparse (2).
        for argv in ([url, "--i-am-authorized", "--fail-on", "bogus"],
                     [url, "--i-am-authorized", "--max-urls", "0"],
                     [url, "--i-am-authorized", "--max-urls", "101"],
                     ["--i-am-authorized"]):
            try:
                run(argv)
                raise AssertionError(f"expected SystemExit for {argv}")
            except SystemExit as e:
                assert e.code == 2
        # Missing authorization still refuses.
        assert run([url]) == 2
    finally:
        server.shutdown(); server.server_close()

def test_cli_sitemap_only_invocation():
    import io
    from contextlib import redirect_stdout, redirect_stderr
    from http.server import BaseHTTPRequestHandler
    from sentinelscope.cli import main
    holder = {}
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            if self.path == "/sitemap.xml":
                body = ('<?xml version="1.0"?><urlset '
                        'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
                        f"<url><loc>{holder['base']}/a</loc></url>"
                        f"<url><loc>{holder['base']}/b</loc></url></urlset>").encode()
                ctype = "application/xml"
            else:
                body, ctype = b"<html><body>ok</body></html>", "text/html"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
    server, base = _local_server(Handler)
    holder["base"] = base
    try:
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            code = main(["--sitemap", base + "/sitemap.xml",
                         "--i-am-authorized", "--no-cors-probe"])
        assert code == 0
        text = out.getvalue()
        assert "Sitemap" in text and "Comparison (worst first)" in text
        assert base + "/a" in text and base + "/b" in text
    finally:
        server.shutdown(); server.server_close()

def test_cli_fail_on_not_met_returns_zero():
    import io
    from contextlib import redirect_stdout, redirect_stderr
    import sentinelscope.cli as cli
    clean = {"target": "https://example.com/", "final_url": "https://example.com/",
             "redirects": [], "score": 100, "grade": "A",
             "findings": [{"id": "hsts-no-preload", "title": "t", "severity": "info",
                           "detail": "d", "recommendation": "r"}]}
    original = cli.scan
    cli.scan = lambda url, **kw: clean
    try:
        def run(argv):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return cli.main(argv)
        assert run(["https://example.com/", "--i-am-authorized",
                    "--fail-on", "low"]) == 0       # only an info finding
        assert run(["https://example.com/", "--i-am-authorized",
                    "--fail-on", "info"]) == 1      # info threshold met
        assert run(["https://example.com/", "--i-am-authorized"]) == 0
    finally:
        cli.scan = original

# --- v1.4.0: --diff, DNS (SPF/DMARC/CAA via DoH), certificate analysis ---

def _finding(fid, severity, detail="d"):
    return {"id": fid, "title": fid, "severity": severity,
            "detail": detail, "recommendation": "fix it"}

def _report(target, score, findings):
    return {"target": target, "final_url": target, "redirects": [],
            "score": score, "grade": "B", "scanned_at": "2026-12-13",
            "findings": findings}

def test_diff_new_fixed_remaining_and_score():
    from sentinelscope.report_diff import compare_reports
    prev = _report("https://example.com/", 70, [
        _finding("header-x-frame-options", "medium"),
        _finding("cookie-secure", "high", "Cookie 'a' lacks secure"),
        _finding("cookie-secure", "high", "Cookie 'a' lacks secure"),  # duplicate
        _finding("hsts-no-preload", "info")])
    curr = _report("https://example.com/", 82, [
        _finding("cookie-secure", "high", "Cookie 'a' lacks secure"),
        _finding("hsts-no-preload", "info"),
        _finding("referrer-policy-weak", "low")])
    diff = compare_reports(prev, curr)
    assert diff["score"] == {"previous": 70, "current": 82, "delta": 12}
    assert diff["summary"]["new"] == 1
    assert diff["summary"]["fixed"] == 2   # header + one duplicate cookie
    assert diff["summary"]["remaining"] == 2
    target = diff["targets"][0]
    assert [f["id"] for f in target["new"]] == ["referrer-policy-weak"]
    assert {f["id"] for f in target["fixed"]} == {"header-x-frame-options", "cookie-secure"}
    assert diff["regression"] is False     # a new low finding is not serious
    # Same single target, URL string differs only by a trailing slash:
    # still compared as one target, not added+removed.
    diff = compare_reports(prev, _report("https://example.com", 70, prev["findings"]))
    assert diff["added_targets"] == [] and diff["removed_targets"] == []
    assert diff["summary"]["remaining"] == 4

def test_diff_regression_rules():
    from sentinelscope.report_diff import compare_reports
    base = _report("https://example.com/", 90, [_finding("x", "low")])
    # New high finding -> regression.
    diff = compare_reports(base, _report("https://example.com/", 88,
                                         [_finding("x", "low"),
                                          _finding("cors-wildcard", "high")]))
    assert diff["regression"] and "cors-wildcard" in diff["regression_reasons"][0]
    # New medium only, small score drop -> no regression.
    diff = compare_reports(base, _report("https://example.com/", 82,
                                         [_finding("x", "low"),
                                          _finding("y", "medium")]))
    assert diff["regression"] is False
    # Score drop of 10+ alone -> regression.
    diff = compare_reports(base, _report("https://example.com/", 79,
                                         [_finding("x", "low")]))
    assert diff["regression"] and "score dropped" in diff["regression_reasons"][0]
    # Severity worsening to high -> regression; improvement is counted.
    prev = _report("https://example.com/", 90,
                   [_finding("a", "medium"), _finding("b", "high")])
    curr = _report("https://example.com/", 90,
                   [_finding("a", "high"), _finding("b", "low")])
    diff = compare_reports(prev, curr)
    assert diff["summary"]["severity_worsened"] == 1
    assert diff["summary"]["severity_improved"] == 1
    assert diff["regression"] is True
    changed = {c["id"]: c for c in diff["targets"][0]["severity_changed"]}
    assert changed["a"]["from"] == "medium" and changed["a"]["to"] == "high"
    # Worsening that stays below high is not a serious regression.
    diff = compare_reports(_report("https://example.com/", 90, [_finding("a", "low")]),
                           _report("https://example.com/", 90, [_finding("a", "medium")]))
    assert diff["regression"] is False

def test_diff_batch_added_removed_and_error_targets():
    from sentinelscope.report_diff import compare_reports
    prev = {"results": [_report("https://a.example/", 80, [_finding("x", "low")]),
                        _report("https://b.example/", 60, [_finding("y", "medium")])],
            "summary": {"average_score": 70.0}}
    curr = {"results": [{"target": "https://a.example/", "error": "refused",
                         "score": None, "grade": None, "findings": []},
                        _report("https://c.example/", 50, [_finding("z", "critical")])],
            "summary": {"average_score": 50.0}}
    diff = compare_reports(prev, curr)
    assert diff["added_targets"] == ["https://c.example/"]
    assert diff["removed_targets"] == ["https://b.example/"]
    assert diff["score"]["delta"] == -20.0
    assert diff["summary"]["new"] == 1       # added target's finding
    assert diff["summary"]["fixed"] == 1     # removed target's finding
    assert diff["regression"] is True
    reasons = " ".join(diff["regression_reasons"])
    assert "now errors" in reasons and "new target" in reasons

def test_diff_load_report_file_validation(tmp_path):
    import json
    from sentinelscope.report_diff import load_report_file
    good = tmp_path / "prev.json"
    good.write_text(json.dumps(_report("https://example.com/", 90, [])))
    assert load_report_file(str(good))["score"] == 90
    for name, content in [("bad.json", "not json"),
                          ("shape.json", json.dumps({"hello": 1})),
                          ("finding.json", json.dumps(_report(
                              "https://example.com/", 90,
                              [{"id": "x", "severity": "bogus"}])))]:
        path = tmp_path / name
        path.write_text(content)
        try:
            load_report_file(str(path))
            raise AssertionError(f"expected ValueError for {name}")
        except ValueError:
            pass
    try:
        load_report_file(str(tmp_path / "missing.json"))
        raise AssertionError("expected ValueError for missing file")
    except ValueError:
        pass

def test_cli_diff_exit_codes_json_embedding_and_no_dns(tmp_path):
    import io, json
    from contextlib import redirect_stdout, redirect_stderr
    import sentinelscope.cli as cli
    prev = _report("https://example.com/", 90, [_finding("hsts-no-preload", "info")])
    prev_path = tmp_path / "prev.json"
    prev_path.write_text(json.dumps(prev))
    calls = []
    def fake_scan(url, **kwargs):
        calls.append(kwargs)
        return _report(url, 90, [_finding("hsts-no-preload", "info")])
    original = cli.scan
    cli.scan = fake_scan
    try:
        def run(argv):
            out = io.StringIO()
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                return cli.main(argv), out.getvalue()
        code, text = run(["https://example.com/", "--i-am-authorized",
                          "--diff", str(prev_path)])
        assert code == 0 and "Diff vs previous report" in text
        assert "0 new, 0 fixed, 1 remaining" in text
        assert calls[-1]["dns"] is True
        # --no-dns and --doh-url reach scan(); diff lands in the JSON report.
        out_json = tmp_path / "out.json"
        code, _ = run(["https://example.com/", "--i-am-authorized", "--no-dns",
                       "--doh-url", "https://doh.example/dns-query",
                       "--diff", str(prev_path), "--json", str(out_json)])
        assert code == 0
        assert calls[-1]["dns"] is False
        assert calls[-1]["doh_url"] == "https://doh.example/dns-query"
        assert json.loads(out_json.read_text())["diff"]["summary"]["remaining"] == 1
        # A new critical finding is a serious regression: exit 1.
        cli.scan = lambda url, **kw: _report(
            url, 60, [_finding("hsts-no-preload", "info"),
                      _finding("no-https", "critical")])
        code, text = run(["https://example.com/", "--i-am-authorized",
                          "--diff", str(prev_path)])
        assert code == 1 and "+ [CRITICAL]" in text
        # Invalid --diff file: exit 2 and no scan is attempted.
        bad = tmp_path / "bad.json"; bad.write_text("{nope")
        cli.scan = fake_scan; before = len(calls)
        code, _ = run(["https://example.com/", "--i-am-authorized",
                       "--diff", str(bad)])
        assert code == 2 and len(calls) == before
    finally:
        cli.scan = original

def test_registrable_domain_guess():
    from sentinelscope.dns_checks import registrable_domain_guess as guess
    assert guess("example.com") == "example.com"
    assert guess("www.example.com") == "example.com"
    assert guess("deep.sub.example.com.") == "example.com"
    assert guess("www.example.co.uk") == "example.co.uk"
    assert guess("example.com.au") == "example.com.au"
    assert guess("127.0.0.1") is None
    assert guess("::1") is None
    assert guess("localhost") is None
    assert guess("app.localhost") is None
    assert guess("co.uk") is None
    assert guess("singlelabel") is None
    assert guess("-bad-.example.com") is None
    assert guess(None) is None

def test_evaluate_spf_variants():
    from sentinelscope.dns_checks import evaluate_spf
    assert evaluate_spf(None, "example.com") == []  # lookup failed: no claim
    f = evaluate_spf([], "example.com")
    assert _ids(f) == ["dns-spf-missing"] and f[0].severity == "medium"
    assert _ids(evaluate_spf(["some verification token"], "example.com")) == ["dns-spf-missing"]
    assert evaluate_spf(["v=spf1 include:_spf.example.com -all"], "example.com") == []
    f = evaluate_spf(["v=spf1 +all"], "example.com")
    assert _ids(f) == ["dns-spf-plus-all"] and f[0].severity == "high"
    assert _ids(evaluate_spf(["v=spf1 all"], "example.com")) == ["dns-spf-plus-all"]
    assert _ids(evaluate_spf(["v=spf1 ?all"], "example.com")) == ["dns-spf-neutral-all"]
    f = evaluate_spf(["v=spf1 ~all"], "example.com")
    assert _ids(f) == ["dns-spf-softfail-all"] and f[0].severity == "low"
    f = evaluate_spf(["v=spf1 -all", "v=spf1 ~all"], "example.com")
    assert "dns-spf-multiple" in _ids(f)
    many = "v=spf1 " + " ".join(f"include:s{i}.example.com" for i in range(11)) + " -all"
    assert _ids(evaluate_spf([many], "example.com")) == ["dns-spf-too-many-lookups"]
    assert "dns-spf-ptr" in _ids(evaluate_spf(["v=spf1 ptr -all"], "example.com"))

def test_evaluate_dmarc_variants():
    from sentinelscope.dns_checks import evaluate_dmarc
    assert evaluate_dmarc(None, "example.com") == []
    f = evaluate_dmarc([], "example.com")
    assert _ids(f) == ["dns-dmarc-missing"] and f[0].severity == "medium"
    assert evaluate_dmarc(["v=DMARC1; p=reject; rua=mailto:d@example.com"],
                          "example.com") == []
    f = evaluate_dmarc(["v=DMARC1; p=none; rua=mailto:d@example.com"], "example.com")
    assert _ids(f) == ["dns-dmarc-policy-none"] and f[0].severity == "low"
    assert _ids(evaluate_dmarc(["v=DMARC1; rua=mailto:d@example.com"],
                               "example.com")) == ["dns-dmarc-no-policy"]
    assert _ids(evaluate_dmarc(["v=DMARC1; p=bogus"], "example.com")) == \
        ["dns-dmarc-policy-invalid"]
    assert _ids(evaluate_dmarc(["v=DMARC1; p=reject; pct=50"], "example.com")) == \
        ["dns-dmarc-pct-partial"]
    assert _ids(evaluate_dmarc(["v=DMARC1; p=reject; sp=none"], "example.com")) == \
        ["dns-dmarc-subdomain-none"]
    f = evaluate_dmarc(["v=DMARC1; p=reject", "v=DMARC1; p=none"], "example.com")
    assert "dns-dmarc-multiple" in _ids(f)

def test_evaluate_caa_and_parse():
    from sentinelscope.dns_checks import evaluate_caa, parse_caa_record
    assert evaluate_caa(None, "example.com") == []
    f = evaluate_caa([], "example.com")
    assert _ids(f) == ["dns-caa-missing"] and f[0].severity == "low"
    assert evaluate_caa(['0 issue "letsencrypt.org"',
                         '0 iodef "mailto:sec@example.com"'], "example.com") == []
    assert evaluate_caa(['0 issue ";"'], "example.com") == []  # no CA may issue
    assert _ids(evaluate_caa(['0 iodef "mailto:sec@example.com"'],
                             "example.com")) == ["dns-caa-no-issue"]
    assert _ids(evaluate_caa(["not a caa record"], "example.com")) == \
        ["dns-caa-malformed"]
    assert parse_caa_record('128 issuewild "ca.example"') == (128, "issuewild", "ca.example")
    raw = bytes([0, 5]) + b"issue" + b"letsencrypt.org"
    hex_form = "\\# %d %s" % (len(raw), raw.hex().upper())
    assert parse_caa_record(hex_form) == (0, "issue", "letsencrypt.org")
    assert parse_caa_record("999 issue \"x\"") is None
    assert parse_caa_record("") is None

def test_doh_query_parsing_and_errors():
    import io, json
    from sentinelscope.dns_checks import doh_query, DnsError
    class Response(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *args): self.close()
    seen = {}
    def opener_for(payload):
        def opener(request):
            seen["url"] = request.full_url
            seen["accept"] = request.get_header("Accept")
            return Response(json.dumps(payload).encode())
        return opener
    payload = {"Status": 0, "Answer": [
        {"type": 5, "data": "alias.example.com."},
        {"type": 16, "data": '"v=spf1 include:_spf.example.com " "-all"'}]}
    records = doh_query("example.com", "TXT", opener=opener_for(payload))
    assert records == ["v=spf1 include:_spf.example.com -all"]  # chunks joined, CNAME skipped
    assert "name=example.com" in seen["url"] and "type=TXT" in seen["url"]
    assert seen["accept"] == "application/dns-json"
    payload = {"Status": 0, "Answer": [{"type": 257, "data": '0 issue "letsencrypt.org"'}]}
    assert doh_query("example.com", "CAA", opener=opener_for(payload)) == \
        ['0 issue "letsencrypt.org"']
    assert doh_query("nope.example", "TXT",
                     opener=opener_for({"Status": 3})) == []          # NXDOMAIN
    assert doh_query("example.com", "TXT",
                     opener=opener_for({"Status": 0})) == []          # no answer
    for payload in ({"Status": 2}, {"Status": 5}):
        try:
            doh_query("example.com", "TXT", opener=opener_for(payload))
            raise AssertionError("expected DnsError")
        except DnsError:
            pass
    def boom(request):
        raise OSError("network unreachable")
    try:
        doh_query("example.com", "TXT", opener=boom)
        raise AssertionError("expected DnsError")
    except DnsError:
        pass

def test_check_dns_mocked_partial_failure_and_skip():
    from sentinelscope.dns_checks import check_dns
    records = {("example.com", "TXT"): ["v=spf1 +all"],
               ("example.com", "CAA"): ['0 issue "letsencrypt.org"']}
    def query(name, record_type):
        if name.startswith("_dmarc."):
            raise RuntimeError("resolver timeout")
        return records[(name, record_type)]
    findings, info = check_dns("www.example.com", query=query)
    ids = _ids(findings)
    assert "dns-spf-plus-all" in ids
    assert "dns-dmarc-missing" not in ids   # failed lookup claims no absence
    assert "dns-lookup-failed" in ids
    assert [f.severity for f in findings if f.id == "dns-lookup-failed"] == ["info"]
    assert info["domain"] == "example.com" and info["dmarc"] is None
    assert "dmarc" in info["errors"]
    # Every lookup failing: one info finding, no exception, no score impact.
    def dead(name, record_type):
        raise RuntimeError("down")
    findings, info = check_dns("example.com", query=dead)
    assert _ids(findings) == ["dns-lookup-failed"]
    assert set(info["errors"]) == {"spf", "dmarc", "caa"}
    # IP hosts skip DNS entirely and never call the query function.
    def forbidden(name, record_type):
        raise AssertionError("query must not be called for IP hosts")
    findings, info = check_dns("127.0.0.1", query=forbidden)
    assert findings == [] and "skipped" in info

def test_scan_dns_integration_and_opt_out():
    from http.server import BaseHTTPRequestHandler
    import sentinelscope.scanner as scanner
    from sentinelscope.findings import Finding
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            body = b"<html><body>ok</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
    server, base = _local_server(Handler)
    original = scanner.check_dns
    scanner.check_dns = lambda host, endpoint=None, query=None, timeout=None: (
        [Finding("dns-spf-missing", "No SPF record", "medium", "d", "r")],
        {"domain": "example.com", "errors": {}})
    try:
        r = scanner.scan(base + "/", tls=False, cors_probe=False)
        assert "dns-spf-missing" in [f["id"] for f in r["findings"]]
        assert r["dns"]["domain"] == "example.com"
        r = scanner.scan(base + "/", tls=False, cors_probe=False, dns=False)
        assert "dns-spf-missing" not in [f["id"] for f in r["findings"]]
        assert "disabled" in r["dns"]["skipped"]
        # Real check_dns against a loopback URL skips without any network.
        scanner.check_dns = original
        r = scanner.scan(base + "/", tls=False, cors_probe=False)
        assert "skipped" in r["dns"]
        assert not any(f["id"].startswith("dns-") for f in r["findings"])
    finally:
        scanner.check_dns = original
        server.shutdown(); server.server_close()

# Self-signed fixtures generated locally with openssl for parser tests
# (not real sites): RSA-2048/SHA-256 with SANs, and RSA-1024/SHA-1 weak.
_GOOD_CERT_B64 = (
    "MIIDkzCCAnugAwIBAgIUf/P4i3ej9lOCL/v4opz7TIxNjnkwDQYJKoZIhvcNAQELBQAwOTEUMBIG"
    "A1UEAwwLZXhhbXBsZS5jb20xFDASBgNVBAoMC0V4YW1wbGUgSW5jMQswCQYDVQQGEwJVUzAeFw0y"
    "NjEyMTMwMjUzNTJaFw0yNzEyMTMwMjUzNTJaMDkxFDASBgNVBAMMC2V4YW1wbGUuY29tMRQwEgYD"
    "VQQKDAtFeGFtcGxlIEluYzELMAkGA1UEBhMCVVMwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK"
    "AoIBAQCd/R6+492BcIAjUVYE/aiSl8lgNcduVK4D1gqgpY6dD7NFU4N8AWL8ObSgVlx9f7Xdaj3B"
    "FpPHh2/kALKonS/gGB2oTfPTBIZKgFUKwoJg8hDsgK4uNM5Epxf7IHXu/n61jHKbAin6ap8tDHQl"
    "PeOlUAE309qV+7XRbn24D0iFa/X0cwSRUdIMqPhCzciCrQG1vAmOUbj80eroH28G/TN+sCFbtubf"
    "BhK+jhTcS8D8XORUmnjWCYBk6W19nSZPbBYssnSx1SvFPa11tPAGizAxtX+na3QCGKy7QUmVJrZl"
    "fvC2C/ecIpLkK2YpOF8rl7X3o/J3HZiiJWk7gDYGGX1FAgMBAAGjgZIwgY8wHQYDVR0OBBYEFGEe"
    "YnKGCX0knJFcfJym7l5RmvMQMB8GA1UdIwQYMBaAFGEeYnKGCX0knJFcfJym7l5RmvMQMA8GA1Ud"
    "EwEB/wQFMAMBAf8wPAYDVR0RBDUwM4ILZXhhbXBsZS5jb22CD3d3dy5leGFtcGxlLmNvbYINKi5l"
    "eGFtcGxlLm9yZ4cEfwAAATANBgkqhkiG9w0BAQsFAAOCAQEACxcFJNPlveDoxpQZMyU/9pGld4M9"
    "DFVrlsWbTZRdfUU0tUX+OAmsZE4/WKH/w2OyFQwFjv7thcuQekHtbZUGCcOSm9rYu0gf4jXQ85IX"
    "KLuyzFq2vn0l5VNDWp6b22uw9BDdADlODgzoajBe3o4GZ1oQMu5mDaLrJ61nIJlT0aCEXCbr+k8g"
    "jnZzNQGS9Ig4c3IEsYOFaIVZ616Y7baaHUwjF4FHJkOyFvkV9GuOCFKK/Ca9Duy1OaVKMKjdnaGl"
    "Vc7J6U/5jqNHQbJNx0zMNf4BphcnnTd8Tah+rJnKQRJn4Hp4mlpkrukXBQtli7D0bJvXUXQ6wPv+"
    "cebPlim8DA==")
_WEAK_CERT_B64 = (
    "MIICLzCCAZigAwIBAgIUYfrHvbgOGqjbSaM2kLwNlYlclnQwDQYJKoZIhvcNAQEFBQAwGzEZMBcG"
    "A1UEAwwQd2Vhay5leGFtcGxlLmNvbTAeFw0yNjEyMTMwMjUzNTJaFw0yOTAzMTcwMjUzNTJaMBsx"
    "GTAXBgNVBAMMEHdlYWsuZXhhbXBsZS5jb20wgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBAN7d"
    "jsrrZwWYwwFDSGcU1hkCs84haNhxS3VT9vvhKrdfMbfFGmOF9mlBbeyhdvi5C3u0rzLRFhenrXjq"
    "bIe4+K8bdExVH5HZvY5gowGyjsUsrnMoweAscpDDggHgtZ2z+Y8GQs+gSEnbBCf+dsoeHcINEhnM"
    "pEAQOT6cH+8IEJqxAgMBAAGjcDBuMB0GA1UdDgQWBBSug3HMoBxci1IQiqJZJyLNApelTTAfBgNV"
    "HSMEGDAWgBSug3HMoBxci1IQiqJZJyLNApelTTAPBgNVHRMBAf8EBTADAQH/MBsGA1UdEQQUMBKC"
    "EHdlYWsuZXhhbXBsZS5jb20wDQYJKoZIhvcNAQEFBQADgYEAQwTT7SFHJx+uU2/yEvIv80vOTKVP"
    "nZXTbdkv4K8kx134FoztbnzZX54bWrbMsZwjlLzgu3IWwtYLrJ7n0k4yT6iwU/ee1FaogG6PXYl3"
    "Ficn4SiXjRyj5/MM3W0iUrtjxypP0l4d8sbJCDeQtbOkQwhwSexsv5u9qR9gTmU2Yt8=")

def test_parse_der_certificate_fixture():
    import base64
    from sentinelscope.cert_analysis import parse_der_certificate, analyze_certificate
    der = base64.b64decode(_GOOD_CERT_B64)
    info = parse_der_certificate(der)
    assert info["subject_attrs"]["CN"] == "example.com"
    assert info["subject_attrs"]["O"] == "Example Inc"
    assert info["issuer"] == info["subject"] and info["self_issued"] is True
    assert info["san_dns"] == ["example.com", "www.example.com", "*.example.org"]
    assert info["san_ips"] == ["127.0.0.1"]
    assert info["validity_days"] == 365 and info["version"] == 3
    assert info["signature_algorithm"] == "sha256WithRSAEncryption"
    assert info["public_key"] == {"algorithm": "RSA",
                                  "algorithm_oid": "1.2.840.113549.1.1.1",
                                  "rsa_bits": 2048}
    findings, info = analyze_certificate(der=der, hostname="www.example.com")
    assert findings == [] and info["hostname_match"] is True
    assert info["matched_san"] == "www.example.com"
    findings, info = analyze_certificate(der=der, hostname="api.example.org")
    assert findings == [] and info["matched_san"] == "*.example.org"
    findings, info = analyze_certificate(der=der, hostname="127.0.0.1")
    assert findings == [] and info["hostname_match"] is True

def test_analyze_certificate_weak_mismatch_and_malformed():
    import base64
    from sentinelscope.cert_analysis import analyze_certificate, parse_der_certificate, DerError
    der = base64.b64decode(_WEAK_CERT_B64)
    findings, info = analyze_certificate(der=der, hostname="weak.example.com")
    by_id = {f.id: f.severity for f in findings}
    assert by_id == {"tls-long-validity": "low", "tls-weak-signature": "high",
                     "tls-weak-key": "high"}
    assert info["public_key"]["rsa_bits"] == 1024
    assert info["signature_algorithm"] == "sha1WithRSAEncryption"
    findings, info = analyze_certificate(der=der, hostname="other.example.com")
    assert "tls-hostname-mismatch" in _ids(findings)
    assert info["hostname_match"] is False and info["matched_san"] is None
    # Malformed DER is reported, never raised into a scan.
    findings, info = analyze_certificate(der=b"\x30\x03\x02\x01\x05",
                                         hostname="example.com")
    assert "parse_error" in info
    for bad in (b"", b"not der", der[:40]):
        try:
            parse_der_certificate(bad)
            raise AssertionError("expected DerError")
        except DerError:
            pass

def test_hostname_matches_and_dict_certificate():
    from sentinelscope.cert_analysis import hostname_matches, analyze_certificate
    assert hostname_matches("example.com", "EXAMPLE.com.")
    assert hostname_matches("*.example.com", "www.example.com")
    assert not hostname_matches("*.example.com", "example.com")
    assert not hostname_matches("*.example.com", "a.b.example.com")
    assert not hostname_matches("*.example.com", "wwwexample.com")
    assert not hostname_matches("", "example.com")
    # getpeercert()-dict shape: SAN present and matching.
    cert = {"subject": ((("commonName", "example.com"),),),
            "issuer": ((("commonName", "Example CA"),),),
            "subjectAltName": (("DNS", "example.com"), ("DNS", "*.example.com")),
            "notBefore": "Jan  1 00:00:00 2026 GMT",
            "notAfter": "Jan  1 00:00:00 2027 GMT",
            "serialNumber": "01", "version": 3}
    findings, info = analyze_certificate(cert=cert, hostname="www.example.com")
    assert findings == [] and info["issuer"] == "CN=Example CA"
    # No SAN at all: CN alone is flagged.
    findings, _ = analyze_certificate(
        cert={**cert, "subjectAltName": ()}, hostname="example.com")
    assert _ids(findings) == ["tls-san-missing"]

def test_analyze_chain_linkage():
    import base64
    from sentinelscope.cert_analysis import analyze_chain
    good = base64.b64decode(_GOOD_CERT_B64)
    weak = base64.b64decode(_WEAK_CERT_B64)
    findings, info = analyze_chain([good, good])  # self-issued: linkage holds
    assert findings == [] and info["length"] == 2
    assert info["root_self_issued"] is True
    findings, info = analyze_chain([good, weak])  # issuer != next subject
    assert _ids(findings) == ["tls-chain-broken"]
    findings, info = analyze_chain([b"junk"])
    assert findings == [] and info["subjects"] == [None]

def test_check_tls_wiring_with_mocked_socket():
    import base64
    import sentinelscope.scanner as scanner
    der = base64.b64decode(_WEAK_CERT_B64)
    cert_dict = {"subject": ((("commonName", "weak.example.com"),),),
                 "issuer": ((("commonName", "weak.example.com"),),),
                 "subjectAltName": (("DNS", "weak.example.com"),),
                 "notBefore": "Jan  1 00:00:00 2026 GMT",
                 "notAfter": "Jan  1 00:00:00 2029 GMT"}
    class FakeTlsSocket:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def getpeercert(self, binary_form=False):
            return der if binary_form else cert_dict
        def version(self): return "TLSv1.3"
        def cipher(self): return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
    class FakeContext:
        def wrap_socket(self, sock, server_hostname=None):
            assert server_hostname == "weak.example.com"
            return FakeTlsSocket()
    class FakeRawSocket:
        def __enter__(self): return self
        def __exit__(self, *args): pass
    orig_ctx, orig_conn = scanner.ssl.create_default_context, scanner.socket.create_connection
    scanner.ssl.create_default_context = lambda: FakeContext()
    scanner.socket.create_connection = lambda addr, timeout=None: FakeRawSocket()
    try:
        findings, info = scanner.check_tls("weak.example.com")
    finally:
        scanner.ssl.create_default_context = orig_ctx
        scanner.socket.create_connection = orig_conn
    ids = _ids(findings)
    for expected in ("tls-weak-signature", "tls-weak-key", "tls-long-validity",
                     "tls-self-signed"):
        assert expected in ids, ids
    assert info["version"] == "TLSv1.3"
    assert info["certificate"]["san_dns"] == ["weak.example.com"]
    assert info["certificate"]["hostname_match"] is True
    # No get_verified_chain on the fake (like Python < 3.13): said honestly.
    assert info["chain"]["length"] is None and "leaf" in info["chain"]["note"]

def test_html_report_diff_section_escaping():
    from sentinelscope.report import to_html
    from sentinelscope.report_diff import compare_reports
    prev = _report("https://example.com/", 90, [])
    curr = _report("https://example.com/", 60,
                   [_finding("no-https", "critical", "<script>x</script>")])
    curr["diff"] = compare_reports(prev, curr)
    page = to_html(curr)
    assert "Diff vs previous report" in page
    assert "Serious regression" in page
    assert "<script>x</script>" not in page

# --- v1.5.0: parallel batch, SVG badge, monitor mode, TOML config,
# --- schema_version, interactive HTML ---

def _fake_result(url, score=90, findings=()):
    counts = {sev: 0 for sev in ("info", "low", "medium", "high", "critical")}
    for f in findings:
        counts[f["severity"]] += 1
    grade = "A" if score >= 90 else "B" if score >= 75 else \
        "C" if score >= 60 else "D" if score >= 40 else "F"
    return {"schema_version": 1, "target": url, "final_url": url,
            "redirects": [], "score": score, "grade": grade,
            "severity_counts": counts, "scanned_at": "2026-12-13",
            "findings": list(findings)}

def test_scan_many_parallel_order_error_isolation_and_limit():
    import threading, time
    import sentinelscope.scanner as scanner
    urls = [f"https://example.com/{i}" for i in range(6)]
    state = {"active": 0, "max_active": 0}
    lock = threading.Lock()
    def fake_scan(url, **kwargs):
        with lock:
            state["active"] += 1
            state["max_active"] = max(state["max_active"], state["active"])
        try:
            index = int(url.rsplit("/", 1)[1])
            time.sleep(0.05 * (6 - index))  # later URLs finish first
            if index == 2:
                raise ConnectionError("refused")
            return _fake_result(url, score=50 + index)
        finally:
            with lock:
                state["active"] -= 1
    original = scanner.scan
    scanner.scan = fake_scan
    try:
        batch = scanner.scan_many(urls, concurrency=3)
    finally:
        scanner.scan = original
    # Input order preserved despite reversed completion order.
    assert [r["target"] for r in batch["results"]] == urls
    assert batch["results"][2]["error"] == "refused"  # isolated, not fatal
    assert batch["summary"]["errors"] == 1
    assert batch["summary"]["scanned"] == 5
    assert batch["summary"]["concurrency"] == 3
    assert batch["schema_version"] == 1
    assert 2 <= state["max_active"] <= 3  # parallel, but capped

def test_scan_many_sequential_and_concurrency_validation():
    import threading, time
    import sentinelscope.scanner as scanner
    state = {"active": 0, "max_active": 0}
    def fake_scan(url, **kwargs):
        state["active"] += 1
        state["max_active"] = max(state["max_active"], state["active"])
        time.sleep(0.01)
        state["active"] -= 1
        return _fake_result(url)
    original = scanner.scan
    scanner.scan = fake_scan
    try:
        batch = scanner.scan_many(["https://a.example/", "https://b.example/"],
                                  concurrency=1)
        assert state["max_active"] == 1
        assert batch["summary"]["average_score"] == 90.0
        for bad in (0, -1, 17):
            try:
                scanner.scan_many(["https://a.example/"], concurrency=bad)
                raise AssertionError(f"expected ValueError for {bad}")
            except ValueError:
                pass
    finally:
        scanner.scan = original

def test_cli_concurrency_flag_passed_and_validated():
    import io
    from contextlib import redirect_stdout, redirect_stderr
    import sentinelscope.cli as cli
    captured = {}
    def fake_scan_many(urls, **kwargs):
        captured.update(kwargs)
        results = [_fake_result(u) for u in urls]
        return {"schema_version": 1, "results": results,
                "summary": {"total": len(urls), "scanned": len(urls),
                            "errors": 0, "truncated": 0, "limit": 20,
                            "concurrency": kwargs["concurrency"],
                            "average_score": 90.0, "best": None, "worst": None,
                            "severity_totals": {},
                            "ranking": [{"target": u, "score": 90, "grade": "A",
                                         "findings": 0, "error": None}
                                        for u in urls]},
                "scanned_at": "2026-12-13"}
    original = cli.scan_many
    cli.scan_many = fake_scan_many
    try:
        def run(argv):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return cli.main(argv)
        urls = ["https://a.example/", "https://b.example/"]
        assert run(urls + ["--i-am-authorized", "--concurrency", "2"]) == 0
        assert captured["concurrency"] == 2
        assert run(urls + ["--i-am-authorized"]) == 0
        assert captured["concurrency"] == 4  # documented default
        for bad in ("0", "17"):
            try:
                run(urls + ["--i-am-authorized", "--concurrency", bad])
                raise AssertionError(f"expected SystemExit for {bad}")
            except SystemExit as e:
                assert e.code == 2
    finally:
        cli.scan_many = original

def test_badge_svg_colors_escaping_and_no_external_resources():
    from sentinelscope.report import badge_svg, to_badge
    expected = {"A": "#15803d", "B": "#65a30d", "C": "#ca8a04",
                "D": "#ea580c", "F": "#b91c1c"}
    for grade, color in expected.items():
        svg = badge_svg(50, grade)
        assert color in svg and f"50/100 · {grade}" in svg
    evil = badge_svg(11, "F", label='<script>alert("x")</script>')
    assert "<script>" not in evil and "&lt;script&gt;" in evil
    assert 'alert("x")' not in evil  # quotes escaped in attributes too
    for svg in (evil, badge_svg(92, "A")):
        assert "<image" not in svg and "href" not in svg and "url(" not in svg
        assert svg.startswith("<svg ")
    assert "100/100" in badge_svg(150, "A")  # clamped, never >100
    assert "no score" in badge_svg(None, None)
    # Batch badges the average with a derived grade; all-error is grey.
    batch = {"results": [], "summary": {"average_score": 82.5}}
    assert "82.5/100 · B" in to_badge(batch)
    dead = {"results": [], "summary": {"average_score": None}}
    assert "no score" in to_badge(dead) and "#6b7280" in to_badge(dead)
    assert "no score" in to_badge({"target": "x", "error": "refused"})

def test_cli_badge_writes_svg_file(tmp_path):
    import io
    from contextlib import redirect_stdout, redirect_stderr
    import sentinelscope.cli as cli
    original = cli.scan
    cli.scan = lambda url, **kw: _fake_result(url, score=72)
    try:
        path = tmp_path / "badge.svg"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = cli.main(["https://example.com/", "--i-am-authorized",
                             "--badge", str(path),
                             "--badge-label", "posture <b>"])
        assert code == 0
        svg = path.read_text()
        assert "72/100 · C" in svg and "posture &lt;b&gt;" in svg
    finally:
        cli.scan = original

def test_monitor_evaluate_and_alert_text():
    from sentinelscope.monitor import evaluate_monitor, format_alert
    clean = _fake_result("https://example.com/", score=90)
    first = evaluate_monitor(None, clean)
    assert first["first_run"] and not first["regression"]
    assert first["update_baseline"]
    errored = {"results": [{"target": "https://example.com/",
                            "error": "refused", "score": None,
                            "grade": None, "findings": []}],
               "summary": {"average_score": None}}
    assert not evaluate_monitor(None, errored)["update_baseline"]
    regressed = _fake_result("https://example.com/", score=60, findings=[
        _finding("no-https", "critical", "plain http")])
    decision = evaluate_monitor(clean, regressed)
    assert decision["regression"] and not decision["update_baseline"]
    alert = format_alert(decision, regressed)
    assert "Score 90 -> 60" in alert
    assert "no-https" in alert and "plain http" in alert
    assert "--monitor-accept" in alert
    ok = evaluate_monitor(clean, _fake_result("https://example.com/", 95))
    assert not ok["regression"] and ok["update_baseline"]

def test_cli_monitor_baseline_alert_lifecycle(tmp_path):
    import copy, io, json
    from contextlib import redirect_stdout, redirect_stderr
    import sentinelscope.cli as cli
    baseline = tmp_path / "state.json"
    alert = tmp_path / "alert.txt"
    reports = []
    original = cli.scan
    cli.scan = lambda url, **kw: copy.deepcopy(reports[-1])
    try:
        def run(extra=()):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return cli.main(["https://example.com/", "--i-am-authorized",
                                 "--monitor", str(baseline),
                                 "--alert", str(alert), *extra])
        # First run: baseline created, no alert, exit 0.
        reports.append(_fake_result("https://example.com/", score=90))
        assert run() == 0
        saved = json.loads(baseline.read_text())
        assert saved["score"] == 90 and saved["schema_version"] == 1
        assert "monitor" not in saved and "diff" not in saved
        assert not alert.exists()
        # Regression: exit 1, alert written, baseline NOT updated.
        reports.append(_fake_result("https://example.com/", score=60,
                                    findings=[_finding("no-https", "critical")]))
        assert run() == 1
        assert "no-https" in alert.read_text()
        assert json.loads(baseline.read_text())["score"] == 90
        # Still regressed: keeps alerting against the old baseline.
        assert run() == 1 and alert.exists()
        # Fixed: exit 0, stale alert removed, baseline updated.
        reports.append(_fake_result("https://example.com/", score=95))
        assert run() == 0
        assert not alert.exists()
        assert json.loads(baseline.read_text())["score"] == 95
        # Regression accepted consciously: alerts + exit 1 this run,
        # but the baseline moves; the next identical run is clean.
        reports.append(_fake_result("https://example.com/", score=60,
                                    findings=[_finding("no-https", "critical")]))
        assert run(["--monitor-accept"]) == 1
        assert alert.exists()
        assert json.loads(baseline.read_text())["score"] == 60
        assert run() == 0 and not alert.exists()
    finally:
        cli.scan = original

def test_cli_monitor_invalid_baseline_and_alert_misuse(tmp_path):
    import io
    from contextlib import redirect_stdout, redirect_stderr
    import sentinelscope.cli as cli
    baseline = tmp_path / "state.json"
    baseline.write_text("not json")
    calls = []
    original = cli.scan
    cli.scan = lambda url, **kw: calls.append(url) or _fake_result(url)
    try:
        def run(argv):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return cli.main(argv)
        # Invalid baseline is refused before scanning (exit 2).
        assert run(["https://example.com/", "--i-am-authorized",
                    "--monitor", str(baseline)]) == 2
        assert calls == []
        for argv in (["https://example.com/", "--i-am-authorized",
                      "--alert", str(tmp_path / "a.txt")],
                     ["https://example.com/", "--i-am-authorized",
                      "--monitor-accept"]):
            try:
                run(argv)
                raise AssertionError(f"expected SystemExit for {argv}")
            except SystemExit as e:
                assert e.code == 2
    finally:
        cli.scan = original

def test_config_load_valid_and_strict_validation(tmp_path):
    from sentinelscope.config import load_config
    good = tmp_path / "good.toml"
    good.write_text(
        'urls = ["https://example.com/", "https://example.com/login"]\n'
        'fail_on = "high"\nmax_urls = 10\nconcurrency = 2\n'
        'no_dns = true\njson = "report.json"\nbadge_label = "posture"\n')
    config = load_config(str(good))
    assert config["urls"][1].endswith("/login")
    assert config["fail_on"] == "high" and config["concurrency"] == 2
    assert config["no_dns"] is True
    bad_cases = [
        'unknown_key = 1\n',                 # unknown key
        'i_am_authorized = true\n',          # deliberately not settable
        'max_urls = true\n',                 # bool is not an int here
        'max_urls = "20"\n',                 # wrong type
        'max_urls = 101\n',                  # out of range
        'concurrency = 17\n',                # out of range
        'fail_on = "bogus"\n',               # unknown severity
        'urls = "https://example.com/"\n',   # not a list
        'urls = []\n',                       # empty list
        'urls = [42]\n',                     # non-string entry
        'no_dns = "yes"\n',                  # not a bool
        'json = ""\n',                       # empty string
        '[nested]\nkey = 1\n',               # tables are not supported
        'this is not toml =\n',              # syntax error
    ]
    for text in bad_cases:
        path = tmp_path / "bad.toml"
        path.write_text(text)
        try:
            load_config(str(path))
            raise AssertionError(f"expected ValueError for {text!r}")
        except ValueError:
            pass
    try:
        load_config(str(tmp_path / "missing.toml"))
        raise AssertionError("expected ValueError for missing file")
    except ValueError:
        pass

def test_cli_config_precedence_and_authorization(tmp_path):
    import io, json
    from contextlib import redirect_stdout, redirect_stderr
    import sentinelscope.cli as cli
    report_path = tmp_path / "out.json"
    config_path = tmp_path / "sentinelscope.toml"
    config_path.write_text(
        'urls = ["https://example.com/"]\n'
        'fail_on = "critical"\nno_dns = true\n'
        f'json = "{report_path}"\n')
    captured = {}
    def fake_scan(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return _fake_result(url, score=80,
                            findings=[_finding("header-x", "high")])
    original = cli.scan
    cli.scan = fake_scan
    try:
        def run(argv):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                return cli.main(argv)
        # Config supplies urls/fail_on/no_dns/json: high < critical -> 0.
        assert run(["--config", str(config_path), "--i-am-authorized"]) == 0
        assert captured["url"] == "https://example.com/"
        assert captured["dns"] is False
        assert json.loads(report_path.read_text())["schema_version"] == 1
        # CLI overrides config: --fail-on high gates, --dns re-enables DNS.
        assert run(["--config", str(config_path), "--i-am-authorized",
                    "--fail-on", "high", "--dns"]) == 1
        assert captured["dns"] is True
        # Authorization is never taken from config: still required.
        assert run(["--config", str(config_path)]) == 2
        # Unreadable config: exit 2 before scanning.
        assert run(["--config", str(tmp_path / "missing.toml"),
                    "--i-am-authorized"]) == 2
    finally:
        cli.scan = original

def test_schema_version_in_json_and_report_loading(tmp_path):
    import json
    from sentinelscope import SCHEMA_VERSION
    from sentinelscope.report import to_json
    from sentinelscope.report_diff import load_report_file
    assert SCHEMA_VERSION == 1
    doc = json.loads(to_json({"target": "https://example.com/",
                              "findings": []}))
    assert doc["schema_version"] == 1  # inserted for hand-built dicts
    path = tmp_path / "report.json"
    for payload, ok in (
            ({"target": "https://example.com/", "findings": []}, True),
            ({"schema_version": 1, "target": "https://example.com/",
              "findings": []}, True),       # current
            ({"schema_version": 2, "target": "https://example.com/",
              "findings": []}, False),      # newer than we understand
            ({"schema_version": "1", "target": "https://example.com/",
              "findings": []}, False)):     # wrong type
        path.write_text(json.dumps(payload))
        if ok:
            assert load_report_file(str(path))["target"].endswith(".com/")
        else:
            try:
                load_report_file(str(path))
                raise AssertionError(f"expected ValueError for {payload}")
            except ValueError:
                pass

def test_scan_local_server_schema_version():
    from http.server import BaseHTTPRequestHandler
    from sentinelscope.scanner import scan
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            body = b"<html><body>ok</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers(); self.wfile.write(body)
    server, base = _local_server(Handler)
    try:
        result = scan(base + "/", tls=False, cors_probe=False, dns=False)
        assert result["schema_version"] == 1
    finally:
        server.shutdown(); server.server_close()

def test_html_report_interactive_filter_search_and_escaping():
    from sentinelscope.report import to_html
    evil = '"><script>alert(1)</script>'
    result = _fake_result("https://example.com/", score=40, findings=[
        _finding("no-https", "critical", evil),
        _finding("header-x-frame-options", "medium", "missing header"),
        _finding("hsts-no-preload", "info", "no preload")])
    page = to_html(result)
    # Filter controls: search box plus a button per severity with counts.
    assert "id=search" in page and "type=search" in page
    for sev in ("all", "critical", "high", "medium", "low", "info"):
        assert f"data-filter={sev}" in page
    assert "All (3)" in page and "(1)" in page
    # Rows carry severity + searchable text for the inline script.
    assert "data-severity='critical'" in page
    assert "data-severity='medium'" in page
    assert "missing header" in page
    assert "addEventListener" in page and "no-matches" in page
    # Escaping everywhere, including inside data-text attributes.
    assert evil not in page and "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    # Self-contained: no external scripts, stylesheets or imports.
    assert "<script src" not in page and "<link" not in page
    assert "@import" not in page and "url(" not in page
