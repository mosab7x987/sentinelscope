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

def test_version_is_1_3_0():
    import sentinelscope
    assert sentinelscope.__version__ == "1.3.0"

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
    assert driver["name"] == "SentinelScope" and driver["version"] == "1.3.0"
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
