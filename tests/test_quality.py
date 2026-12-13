"""v1.6.0 quality tests: confidence model, benchmark integrity, and
edge cases (malformed/duplicate/huge headers, simulated network
failures and timeouts, malformed sitemaps, invalid config, and the
benchmark's false-positive traps). Offline: localhost servers and
fabricated inputs only."""
import gzip
import importlib.util
import json
import pathlib
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sentinelscope.findings import (
    CONFIDENCE_LEVELS, Finding, classify_confidence, finding_confidence)
from sentinelscope.report import to_html, to_json, to_sarif
from sentinelscope.scanner import (
    check_cache_compression, check_cookies, check_cors, check_csp,
    check_headers, check_hsts, check_html, check_policy_headers,
    evaluate_redirects, fetch, parse_sitemap, scan, scan_many)

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _local_server(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def _raw_server(response):
    """One-shot raw TCP server sending `response` bytes verbatim."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        try:
            conn, _ = srv.accept()
            conn.recv(4096)
            if response:
                conn.sendall(response)
            conn.close()
        finally:
            srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return f"http://127.0.0.1:{port}/"


def _assert_raises(exc_types, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except exc_types:
        return
    raise AssertionError(f"{fn} did not raise {exc_types}")


# --- confidence model --------------------------------------------------------

def test_confidence_classification_spot_checks():
    assert classify_confidence("csp-unsafe-eval")[0] == "confirmed"
    assert classify_confidence("cookie-secure")[0] == "confirmed"
    assert classify_confidence("cors-reflected-origin")[0] == "confirmed"
    assert classify_confidence("dns-spf-missing")[0] == "likely"
    assert classify_confidence("tls-self-signed")[0] == "likely"
    assert classify_confidence("xfo-invalid")[0] == "likely"
    assert classify_confidence("cache-sensitive-cacheable")[0] == "needs-review"
    assert classify_confidence("compression-missing")[0] == "needs-review"
    assert classify_confidence("dns-lookup-failed")[0] == "needs-review"
    assert classify_confidence("tls-error")[0] == "needs-review"
    # Unknown ids must not claim certainty by default.
    assert classify_confidence("some-future-check")[0] == "needs-review"
    for finding_id in ("csp-unsafe-eval", "dns-spf-missing",
                       "cache-sensitive-cacheable", "some-future-check"):
        _level, reason, verification = classify_confidence(finding_id)
        assert reason and verification


def test_finding_confidence_defaults_and_override():
    f = Finding("csp-unsafe-eval", "t", "high", "d", "r")
    assert f.confidence == "confirmed" and f.confidence_reason
    assert f.verification
    # An explicit, valid override is kept; an invalid one is replaced.
    f = Finding("csp-unsafe-eval", "t", "high", "d", "r",
                confidence="needs-review", confidence_reason="custom",
                verification="custom check")
    assert f.confidence == "needs-review"
    assert f.confidence_reason == "custom" and f.verification == "custom check"
    f = Finding("csp-unsafe-eval", "t", "high", "d", "r", confidence="surely")
    assert f.confidence == "confirmed"


def test_every_check_emits_confidence_reason_and_verification():
    findings = (
        check_headers({}) + check_policy_headers({})
        + check_csp({"Content-Security-Policy": "script-src 'unsafe-inline' *"})
        + check_hsts({"Strict-Transport-Security": "max-age=0"})
        + check_cookies({"Set-Cookie": "sid=1; SameSite=None"})
        + check_cors({"Access-Control-Allow-Origin": "*"})
        + evaluate_redirects([{"url": "https://example.com/a", "status": 302,
                               "location": "http://example.com/b"}])
        + check_html(b'<script src="http://cdn.example.net/x.js"></script>',
                     "https://example.com/")
        + check_cache_compression({}, "https://example.com/login", 0))
    assert findings
    for f in findings:
        assert f.confidence in CONFIDENCE_LEVELS, f
        assert f.confidence_reason and f.verification and f.recommendation, f


def _report(findings):
    return {"target": "https://example.com/", "final_url": "https://example.com/",
            "score": 50, "grade": "D", "findings": findings}


def test_confidence_in_json_html_and_sarif():
    from dataclasses import asdict
    finding = asdict(Finding("dns-spf-missing", "No SPF", "medium", "d", "r"))
    report = _report([finding])
    loaded = json.loads(to_json(report))
    emitted = loaded["findings"][0]
    assert emitted["confidence"] == "likely"
    assert emitted["confidence_reason"] and emitted["verification"]
    html = to_html(report)
    assert "likely" in html and "Confidence:" in html
    import html as html_module
    assert html_module.escape(emitted["confidence_reason"]) in html
    sarif = json.loads(to_sarif(report))
    props = sarif["runs"][0]["results"][0]["properties"]
    assert props["confidence"] == "likely"
    assert props["confidence_reason"] and props["verification"]


def test_legacy_report_without_confidence_still_renders_and_diffs(tmp_path):
    from sentinelscope.monitor import evaluate_monitor
    from sentinelscope.report_diff import compare_reports, load_report_file
    legacy_finding = {"id": "csp-unsafe-eval", "title": "t",
                      "severity": "high", "detail": "d",
                      "recommendation": "r"}  # pre-1.6.0 shape
    legacy = _report([legacy_finding])
    # Rendering tolerates the missing fields and claims no level.
    assert finding_confidence(legacy_finding)[0] == "needs-review"
    assert "needs-review" in to_html(legacy)
    sarif = json.loads(to_sarif(legacy))
    assert sarif["runs"][0]["results"][0]["properties"]["confidence"] \
        == "needs-review"
    # Loading, diffing and monitoring against a new report: the same
    # (id, detail) is "remaining", not a new+fixed pair, and there is
    # no regression just because confidence fields appeared.
    path = tmp_path / "legacy.json"
    path.write_text(json.dumps(legacy))
    loaded = load_report_file(str(path))
    from dataclasses import asdict
    current = _report([asdict(Finding("csp-unsafe-eval", "t", "high", "d", "r"))])
    diff = compare_reports(loaded, current)
    assert diff["summary"]["remaining"] == 1
    assert diff["summary"]["new"] == 0 and diff["summary"]["fixed"] == 0
    assert not diff["regression"]
    assert not evaluate_monitor(loaded, current)["regression"]


def test_scan_findings_carry_confidence(tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = b"<html><body>ok</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server, base = _local_server(Handler)
    try:
        result = scan(base + "/", tls=False, cors_probe=False, dns=False)
    finally:
        server.shutdown(); server.server_close()
    assert result["findings"]
    for f in result["findings"]:
        assert f["confidence"] in CONFIDENCE_LEVELS
        assert f["confidence_reason"] and f["verification"]


# --- benchmark integrity ------------------------------------------------------

def _load_benchmark_runner():
    spec = importlib.util.spec_from_file_location(
        "run_benchmarks", ROOT / "benchmarks" / "run_benchmarks.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_benchmark_scoring_math_on_tiny_cases():
    runner = _load_benchmark_runner()
    cases = [
        {"category": "x", "name": "tp+fn", "run": lambda: ["a"],
         "expected": {"a", "b"}, "note": ""},
        {"category": "x", "name": "fp", "run": lambda: ["c"],
         "expected": set(), "note": ""},
        {"category": "x", "name": "clean", "run": lambda: [],
         "expected": set(), "note": ""},
    ]
    results = runner.run_benchmarks(cases, {"x": {"a", "b", "c", "d"}})
    overall = results["overall"]
    assert (overall["tp"], overall["fp"], overall["fn"]) == (1, 1, 1)
    # TN: case1 {c,d}, case2 {a,b,d}, case3 {a,b,c,d}
    assert overall["tn"] == 2 + 3 + 4
    assert overall["precision"] == 0.5 and overall["recall"] == 0.5
    assert overall["exact"] == 1


def test_benchmark_label_space_guard():
    runner = _load_benchmark_runner()
    cases = [{"category": "x", "name": "outside", "run": lambda: ["zzz"],
              "expected": set(), "note": ""}]
    _assert_raises(ValueError, runner.run_benchmarks, cases, {"x": {"a"}})


def test_benchmark_full_run_pinned_counts():
    # Pinned so a detection change cannot silently move the published
    # numbers: update benchmarks/BENCHMARKS.md and these counts together.
    runner = _load_benchmark_runner()
    results = runner.run_benchmarks()
    overall = results["overall"]
    assert overall["cases"] == 164
    assert (overall["tp"], overall["fp"], overall["fn"]) == (152, 0, 8)
    assert overall["precision"] == 1.0 and overall["recall"] == 0.95
    assert overall["exact"] == 156
    assert results["false_positives"] == []
    assert {row["id"] for row in results["false_negatives"]} == {
        "csp-wildcard-script", "csp-no-form-action", "csp-unsafe-hashes",
        "cookie-host-prefix", "sri-missing-crossorigin", "exposed/.env",
        "dns-spf-plus-all", "tls-no-forward-secrecy"}


def test_benchmark_false_positive_traps_stay_clean():
    # The tricky negatives, asserted directly as well as via the benchmark.
    assert check_csp({"Content-Security-Policy":
                      "default-src 'self'; script-src 'nonce-x' "
                      "'unsafe-inline' 'strict-dynamic'; object-src 'none'; "
                      "base-uri 'self'"}) == []
    assert check_cookies(
        {"Set-Cookie": "sid=secure-httponly-samesite"}) != []
    assert check_cors({"Access-Control-Allow-Origin":
                       "https://app.example.com", "Vary": "Origin"},
                      probe_origin="https://sentinelscope-probe.example") == []


# --- malformed / duplicate / huge headers ------------------------------------

def test_malformed_header_values_do_not_crash():
    weird = {"Strict-Transport-Security": None,
             "Content-Security-Policy": b"default-src 'self'",
             "X-Content-Type-Options": 42,
             "Referrer-Policy": "",
             "Permissions-Policy": None,
             "Set-Cookie": None,
             "Access-Control-Allow-Origin": None}
    for check in (check_headers, check_policy_headers, check_csp,
                  check_hsts, check_cookies, check_cors):
        findings = check(weird)
        assert isinstance(findings, list)
    assert check_headers(None)  # not a mapping at all: everything missing
    assert check_csp("not-a-dict") == []


def test_huge_header_values_are_bounded_work():
    huge_csp = "default-src 'self'; " + " ".join(
        f"img-src https://cdn{i}.example.net" for i in range(20000))
    start = time.time()
    findings = check_csp({"Content-Security-Policy": huge_csp})
    assert time.time() - start < 5
    assert "csp-no-object-src" not in [f.id for f in findings]
    huge_permissions = ", ".join(f"camera{i}=*" for i in range(20000))
    findings = check_policy_headers(
        {"Permissions-Policy": huge_permissions})
    assert isinstance(findings, list)
    huge_cookie = "sid=" + "x" * 200000
    assert len(check_cookies({"Set-Cookie": huge_cookie})) == 3


def test_duplicate_headers_resolution_rules():
    # HSTS: first occurrence wins (RFC 6797).
    assert check_hsts({"Strict-Transport-Security": [
        "max-age=31536000; includeSubDomains; preload", "max-age=0"]}) == []
    # CSP: policies intersect; second blocks the first's unsafe-inline.
    assert check_csp({"Content-Security-Policy": [
        "default-src 'self'; script-src 'unsafe-inline'; object-src 'none'; "
        "base-uri 'self'",
        "default-src 'self'; object-src 'none'; base-uri 'self'"]}) == []
    # Other repeated fields comma-join; Referrer-Policy's last
    # recognized token then decides.
    findings = check_policy_headers(
        {"Referrer-Policy": ["unsafe-url", "strict-origin"]})
    assert "referrer-policy-unsafe-url" not in [f.id for f in findings]
    # A duplicated XCTO joins to "nosniff, nosniff", which is not the
    # exact token browsers honor, so it is graded invalid.
    findings = check_policy_headers(
        {"X-Content-Type-Options": ["nosniff", "nosniff"]})
    assert "xcto-invalid" in [f.id for f in findings]


def test_duplicate_headers_from_real_response():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; script-src 'unsafe-inline'; "
                             "object-src 'none'; base-uri 'self'")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; object-src 'none'; "
                             "base-uri 'self'")
            self.send_header("Set-Cookie", "a=1; Secure; HttpOnly; SameSite=Lax")
            self.send_header("Set-Cookie", "b=2")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server, base = _local_server(Handler)
    try:
        _status, headers, _body = fetch(base + "/")
    finally:
        server.shutdown(); server.server_close()
    # Intersection: inline scripts are blocked by the second policy.
    assert check_csp(headers) == []
    cookie_findings = check_cookies(headers)
    assert len(cookie_findings) == 3
    assert all("'b'" in f.detail for f in cookie_findings)


def test_cookie_samesite_value_grading():
    def ids(value):
        return [f.id for f in check_cookies({"Set-Cookie": value})]
    assert ids("sid=1; HttpOnly; SameSite=None") == [
        "cookie-secure", "cookie-samesite-none-insecure"]
    assert ids("sid=1; Secure; HttpOnly; SameSite=None") == []
    assert ids("sid=1; Secure; HttpOnly; SameSite=Banana") == [
        "cookie-samesite-invalid"]
    assert ids("sid=1; Secure; HttpOnly; SameSite=") == [
        "cookie-samesite-invalid"]


# --- simulated network failures ----------------------------------------------

def test_fetch_timeout_is_bounded():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            time.sleep(2)
            self.send_response(200)
            self.end_headers()

    server, base = _local_server(Handler)
    try:
        start = time.time()
        _assert_raises(Exception, fetch, base + "/", timeout=0.2)
        assert time.time() - start < 1.5
    finally:
        server.shutdown(); server.server_close()


def test_fetch_connection_refused_and_batch_isolation():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    dead_port = sock.getsockname()[1]
    sock.close()
    _assert_raises(Exception, fetch, f"http://127.0.0.1:{dead_port}/",
                   timeout=2)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = b"ok"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server, base = _local_server(Handler)
    try:
        batch = scan_many([f"http://127.0.0.1:{dead_port}/", base + "/"],
                          tls=False, cors_probe=False, dns=False, timeout=2)
    finally:
        server.shutdown(); server.server_close()
    assert batch["summary"]["errors"] == 1
    assert batch["summary"]["scanned"] == 1
    assert "error" in batch["results"][0]
    assert batch["results"][1]["score"] is not None


def test_fetch_malformed_http_responses():
    for response in (b"NOT HTTP AT ALL\r\n\r\n", b"",
                     b"HTTP/1.1 200 OK\r\nX-Big: " + b"A" * 200000 +
                     b"\r\nContent-Length: 2\r\n\r\nok",
                     b"HTTP/1.1 200 OK\r\n" +
                     b"".join(b"X-H%d: v\r\n" % i for i in range(300)) +
                     b"Content-Length: 2\r\n\r\nok"):
        _assert_raises(Exception, fetch, _raw_server(response), timeout=3)


def test_fetch_body_and_gzip_caps():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/gzip":
                body = gzip.compress(b"x" * (5 * 1024 * 1024))
                self.send_response(200)
                self.send_header("Content-Encoding", "gzip")
            else:
                body = b"x" * (1024 * 1024)
                self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass  # client stopped reading at its byte cap

    server, base = _local_server(Handler)
    try:
        _s, _h, body = fetch(base + "/", max_bytes=1024)
        assert len(body) <= 1024
        # A small compressed payload must not expand past the cap.
        _s, _h, body = fetch(base + "/gzip", max_bytes=65536)
        assert len(body) <= 65536
        result = scan(base + "/", tls=False, cors_probe=False, dns=False,
                      max_body_bytes=1024)
        assert result["score"] is not None
    finally:
        server.shutdown(); server.server_close()


def test_scan_redirect_to_non_http_is_flagged_not_followed():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "ftp://example.com/file")
            self.end_headers()

    server, base = _local_server(Handler)
    try:
        result = scan(base + "/", tls=False, cors_probe=False, dns=False)
    finally:
        server.shutdown(); server.server_close()
    assert "redirect-non-http" in [f["id"] for f in result["findings"]]


def test_evaluate_redirects_tolerates_malformed_hops():
    assert evaluate_redirects([{"url": "https://example.com/"},
                               {"location": "/b"}, "junk", None]) == []
    assert evaluate_redirects(None) == []


# --- sitemap edge cases -------------------------------------------------------

def test_parse_sitemap_malformed_inputs():
    assert parse_sitemap(b"") == []
    assert parse_sitemap(b"not xml at all") == []
    assert parse_sitemap(b"<urlset><url><loc>https://example.com/a") == []
    assert parse_sitemap(None) == []
    assert parse_sitemap("<urlset/>") == []
    assert parse_sitemap(b"\x1f\x8b" + b"garbage") == []
    # Non-http(s) locations are filtered out.
    doc = (b"<urlset><url><loc>javascript:alert(1)</loc></url>"
           b"<url><loc>https://example.com/a</loc></url></urlset>")
    assert parse_sitemap(doc) == ["https://example.com/a"]


def test_parse_sitemap_gzip_bomb_and_entity_expansion():
    bomb = gzip.compress(b"\x00" * (17 * 1024 * 1024))
    assert len(bomb) < 1024 * 1024
    start = time.time()
    assert parse_sitemap(bomb) == []
    assert time.time() - start < 5
    entities = '<!ENTITY a "xxxxxxxxxx">'
    previous = "a"
    for i in range(1, 9):
        entities += f'<!ENTITY a{i} "' + f"&{previous};" * 10 + '">'
        previous = f"a{i}"
    doc = (f'<?xml version="1.0"?><!DOCTYPE r [{entities}]>'
           f"<urlset><url><loc>https://example.com/&a8;</loc></url>"
           f"</urlset>").encode()
    start = time.time()
    assert parse_sitemap(doc) == []
    assert time.time() - start < 5


def test_fetch_sitemap_malformed_and_broken_child():
    from sentinelscope.scanner import fetch_sitemap

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/bad.xml":
                body = b"not xml"
            elif self.path == "/index.xml":
                body = (b"<sitemapindex>"
                        b"<sitemap><loc>{base}/bad.xml</loc></sitemap>"
                        b"<sitemap><loc>{base}/good.xml</loc></sitemap>"
                        b"</sitemapindex>").replace(b"{base}", base.encode())
            else:
                body = (b"<urlset><url><loc>https://example.com/a</loc>"
                        b"</url></urlset>")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server, base = _local_server(Handler)
    try:
        assert fetch_sitemap(base + "/bad.xml") == []
        assert fetch_sitemap(base + "/index.xml") == ["https://example.com/a"]
    finally:
        server.shutdown(); server.server_close()


# --- config and resource limits ----------------------------------------------

def test_config_timeout_and_max_body_bytes(tmp_path):
    from sentinelscope.config import load_config
    good = tmp_path / "good.toml"
    good.write_text("timeout = 2.5\nmax_body_bytes = 65536\n")
    assert load_config(str(good)) == {"timeout": 2.5,
                                      "max_body_bytes": 65536}
    for text in ("timeout = 0\n", "timeout = -1\n", "timeout = 61\n",
                 'timeout = "10"\n', "timeout = true\n",
                 "max_body_bytes = 512\n", "max_body_bytes = 999999999\n",
                 "max_body_bytes = 1.5\n", "max_body_bytes = true\n"):
        bad = tmp_path / "bad.toml"
        bad.write_text(text)
        _assert_raises(ValueError, load_config, str(bad))


def test_cli_limit_validation_and_config_precedence(tmp_path):
    import sentinelscope.cli as cli
    for argv in (["https://example.com", "--i-am-authorized",
                  "--timeout", "0"],
                 ["https://example.com", "--i-am-authorized",
                  "--timeout", "61"],
                 ["https://example.com", "--i-am-authorized",
                  "--max-body-bytes", "10"],
                 ["https://example.com", "--i-am-authorized",
                  "--max-body-bytes", "999999999"]):
        try:
            cli.main(argv)
        except SystemExit as e:
            assert e.code == 2
        else:
            raise AssertionError(f"expected usage error for {argv}")
    # Config supplies the limits; a CLI flag overrides the config.
    config = tmp_path / "sentinelscope.toml"
    config.write_text('urls = ["https://example.com/"]\n'
                      "timeout = 3\nmax_body_bytes = 4096\n")
    seen = {}
    original = cli.scan

    def fake_scan(url, **kwargs):
        seen.update(kwargs)
        return {"target": url, "score": 100, "grade": "A", "findings": [],
                "redirects": []}

    cli.scan = fake_scan
    try:
        assert cli.main(["--config", str(config), "--i-am-authorized"]) == 0
        assert seen["timeout"] == 3 and seen["max_body_bytes"] == 4096
        assert cli.main(["--config", str(config), "--i-am-authorized",
                         "--timeout", "7"]) == 0
        assert seen["timeout"] == 7
    finally:
        cli.scan = original


def test_library_limit_validation():
    for kwargs in ({"timeout": 0}, {"timeout": -1}, {"timeout": 61},
                   {"timeout": "10"}, {"timeout": True},
                   {"timeout": float("nan")}, {"timeout": float("inf")},
                   {"max_body_bytes": 512}, {"max_body_bytes": 10 ** 9},
                   {"max_body_bytes": 1.5}):
        _assert_raises(ValueError, scan, "https://example.com/", **kwargs)
        _assert_raises(ValueError, scan_many, ["https://example.com/"],
                       **kwargs)


def test_html_findings_cap():
    body = "".join(f'<img src="http://cdn{i}.example.net/x.png">'
                   for i in range(300)).encode()
    findings = check_html(body, "https://example.com/")
    ids = [f.id for f in findings]
    assert ids.count("mixed-content-passive") == 200
    assert "html-findings-truncated" in ids
