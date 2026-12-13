![cover](assets/cover.webp)

![SentinelScope](assets/banner.svg)

# 🛡️ SentinelScope

![tests](https://github.com/mosab7x987/sentinelscope/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

**A fast, dependency-free web security posture scanner for authorized audits.**

SentinelScope checks the security configuration of a website you own or are
explicitly authorized to test, then produces a scored report (0–100, grade A–F)
in the terminal, JSON, and a shareable HTML page.

## What it checks

- **Security headers** — HSTS, CSP, X-Content-Type-Options, clickjacking
  protection, Referrer-Policy, Permissions-Policy, banner disclosure
- **Cookies** — Secure, HttpOnly, SameSite attributes on every Set-Cookie header
- **CORS** — wildcard origins, especially combined with credentials (critical)
- **TLS** — protocol version and certificate expiry
- **Exposed sensitive files** — `.env`, `.git/`, backups, `phpinfo.php`
  (content-checked, so SPA fallbacks returning HTTP 200 HTML are not flagged),
  `server-status`
- **Plain HTTP** — flags sites not using HTTPS as critical

Every finding includes a severity and a concrete remediation recommendation.

## Usage

No dependencies. Python 3.10+ standard library only.

```bash
git clone https://github.com/mosab7x987/sentinelscope
cd sentinelscope
python -m sentinelscope https://example.com --i-am-authorized
python -m sentinelscope https://example.com --i-am-authorized --html report.html --json report.json
```

The `--i-am-authorized` flag is required: only scan systems you own or have
written permission to test.

## Sample output

```text
$ python -m sentinelscope https://example.com --i-am-authorized
Target https://example.com  Score 45/100  Grade D  Findings 7
[HIGH    ] HSTS missing - strict-transport-security header not present.
[HIGH    ] Content-Security-Policy missing - content-security-policy header not present.
[MEDIUM  ] X-Content-Type-Options missing - x-content-type-options header not present.
[MEDIUM  ] Clickjacking protection missing - x-frame-options header not present.
[LOW     ] Referrer-Policy missing - referrer-policy header not present.
[LOW     ] Permissions-Policy missing - permissions-policy header not present.
[LOW     ] Server banner disclosed - cloudflare
```

## Roadmap

- [ ] DNS checks: SPF, DKIM, DMARC
- [ ] security.txt validation
- [ ] Subdomain takeover fingerprints
- [ ] SARIF output for CI pipelines
- [ ] Arabic report template

## Tests

```bash
python -m pytest tests -q
```

## Author

**Musab (Erdem Seven X Hex)** — independent security researcher
(Android security, CSRF, prompt injection; HackerOne, Gray Swan, Genbounty).

## License

MIT
