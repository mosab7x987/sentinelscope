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
