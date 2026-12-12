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
