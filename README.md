![cover](assets/cover.webp)

![SentinelScope](assets/banner.svg)

# 🛡️ SentinelScope

![tests](https://github.com/mosab7x987/sentinelscope/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

**A fast, dependency-free web security posture scanner for authorized audits.**

SentinelScope checks the security configuration of a website you own or are
explicitly authorized to test, then produces a scored report (0–100, grade A–F)
in the terminal, JSON, and a shareable HTML page.

## What it checks

- **Security headers, presence and value** — HSTS, CSP, X-Content-Type-Options,
  clickjacking protection, Referrer-Policy, Permissions-Policy, COOP, COEP,
  CORP, banner disclosure. Weak values are graded, not just missing headers:
  `unsafe-url` referrers, wildcard Permissions-Policy features, `unsafe-none`
  isolation policies, a non-`nosniff` X-Content-Type-Options, and similar.
- **Content-Security-Policy analysis** — `unsafe-inline`/`unsafe-eval` in
  script sources (nonce/hash mitigation recognized), `*`/scheme/`data:`
  script sources, missing `default-src`/`object-src`/`base-uri` (with
  `default-src` fallback rules applied), wildcard `frame-ancestors`, and
  report-only policies that are never enforced.
- **HSTS analysis** — missing/short/`0` `max-age`, missing
  `includeSubDomains`, and `preload` absent (info) or claimed without meeting
  the preload requirements.
- **Cookies** — Secure, HttpOnly, SameSite attributes on every Set-Cookie header
- **CORS** — wildcard origins, the `null` origin, missing `Vary: Origin`, and
  reflected arbitrary origins: one extra GET carries a probe `Origin` header
  (`https://sentinelscope-probe.example`, never resolves) and a server that
  echoes it back — especially with credentials — is flagged.
- **TLS** — negotiated protocol version, weak cipher, and certificate
  validity (expired, expiring within 30/7 days, not yet valid, apparently
  self-signed). Grading is a pure function (`evaluate_tls`), unit-tested
  offline.
- **Page HTML** — mixed content on HTTPS pages (active vs passive) and
  cross-origin scripts/stylesheets without Subresource Integrity, or with a
  malformed `integrity` value.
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

A scan makes a handful of GET requests: the page itself, one CORS probe (same
URL with a probe `Origin` header; skip with `--no-cors-probe`), the exposed-file
paths, and one TLS handshake for HTTPS targets (skip with `--no-tls`).

## Sample output

```text
$ python -m sentinelscope https://example.com --i-am-authorized
Target https://example.com  Score 36/100  Grade F  Findings 10
[HIGH    ] HSTS missing - strict-transport-security header not present.
[HIGH    ] Content-Security-Policy missing - content-security-policy header not present.
[MEDIUM  ] X-Content-Type-Options missing - x-content-type-options header not present.
[MEDIUM  ] Clickjacking protection missing - x-frame-options header not present.
[LOW     ] Referrer-Policy missing - referrer-policy header not present.
[LOW     ] Permissions-Policy missing - permissions-policy header not present.
[LOW     ] Server banner disclosed - cloudflare
[LOW     ] COOP missing - cross-origin-opener-policy header not present; cross-origin isolation is not declared.
[LOW     ] COEP missing - cross-origin-embedder-policy header not present; cross-origin isolation is not declared.
[LOW     ] CORP missing - cross-origin-resource-policy header not present; cross-origin isolation is not declared.
```

## Limits (read before trusting a grade)

- **One page, one response.** Only the fetched URL's headers and the first
  256 KiB of its HTML are graded; other pages, redirects' intermediate hops,
  and authenticated views are not seen.
- **Static HTML only.** Mixed-content and SRI checks parse the served markup;
  resources injected by JavaScript at runtime are invisible to them. SRI is
  checked for presence and hash format, not recomputed against the file.
- **TLS sees the negotiated parameters only.** It reports the version/cipher
  this client negotiated; it does not prove the server would reject older
  protocols or weak ciphers from a different client, and it does not audit
  the full chain, OCSP, or key strength.
- **CORS reflection is tested with a single probe origin.** A server that
  reflects only some origins (e.g. any `*.example.com`) can pass this probe
  while still being too permissive.
- **CSP/HSTS grading is heuristic.** It encodes common guidance (fallbacks,
  nonce mitigation, preload rules) but cannot judge whether a policy fits
  your application; a clean result is not proof of XSS safety.
- The score is a posture summary, not a vulnerability assessment.

## Roadmap

- [ ] DNS checks: SPF, DKIM, DMARC
- [ ] security.txt validation
- [ ] Subdomain takeover fingerprints
- [ ] SARIF output for CI pipelines
- [ ] Arabic report template

## Tests

26 tests, standard library only; they run offline (one uses a temporary
localhost server):

```bash
python -m pytest tests -q
```

## Author

**Musab (Erdem Seven X Hex)** — independent security researcher
(Android security, CSRF, prompt injection; HackerOne, Gray Swan, Genbounty).

## License

MIT
