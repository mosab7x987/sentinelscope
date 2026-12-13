![cover](assets/cover.webp)

![SentinelScope](assets/banner.svg)

# 🛡️ SentinelScope

![tests](https://github.com/mosab7x987/sentinelscope/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

**A fast, dependency-free web security posture scanner for authorized audits.**

SentinelScope checks the security configuration of a website you own or are
explicitly authorized to test, then produces a scored report (0–100, grade A–F)
in the terminal, JSON, SARIF, and a shareable HTML page. It can scan several
URLs at once — listed directly or taken from a `sitemap.xml` — and ranks them
worst-first in a comparison summary, compare a scan against a previous JSON
report (`--diff`), and check the domain's SPF/DMARC/CAA DNS records.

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
  self-signed). The leaf certificate's DER is also parsed directly (small
  built-in ASN.1 reader, no dependencies): SANs and hostname coverage
  (wildcard rules included), issuer, validity length over 398 days, weak
  signature algorithms (MD5/SHA-1), and weak keys (RSA under 2048 bits,
  EC under P-256). The parsed certificate details land in the JSON report
  under `tls.certificate`. Grading is pure functions (`evaluate_tls`,
  `analyze_certificate`), unit-tested offline.
- **DNS (SPF, DMARC, CAA)** — via DNS-over-HTTPS (Cloudflare's JSON API by
  default; `--doh-url` to change resolver, `--no-dns` to skip). Missing
  records, SPF `+all`/`?all`/`~all`, duplicate records, more than 10
  lookup-causing SPF mechanisms, DMARC `p=none`/partial `pct=`/`sp=none`,
  and CAA records that restrict no CA are graded. A failed lookup is an
  `info` note and never aborts the scan; absence is not claimed for a
  record type that could not be fetched. IP-literal and localhost targets
  skip DNS automatically.
- **Diff vs a previous report** — `--diff previous.json` reports new,
  fixed, and remaining findings per target, severity changes, and the
  score change (batch average for multi-URL scans), in the terminal and
  embedded in `--json`/`--html` output. A serious regression — a new or
  worsened-to high/critical finding, a target that now errors, or a score
  drop of 10+ — exits `1`, so CI can gate on "did we get worse?" as well
  as on `--fail-on`.
- **Page HTML** — mixed content on HTTPS pages (active vs passive) and
  cross-origin scripts/stylesheets without Subresource Integrity, or with a
  malformed `integrity` value.
- **Exposed sensitive files** — `.env`, `.git/`, backups, `phpinfo.php`
  (content-checked, so SPA fallbacks returning HTTP 200 HTML are not flagged),
  `server-status`
- **Plain HTTP** — flags sites not using HTTPS as critical
- **Redirect chains** — hops are followed manually and listed; an
  HTTPS→HTTP downgrade hop is high, a loop or a chain still redirecting
  after 10 hops is medium, and a chain over 5 hops is low. Redirects to
  non-HTTP(S) schemes are flagged and never followed.
- **Cache & compression notes** — informational only (no score impact):
  no `Cache-Control`, or shared-cacheable caching, on an apparently
  sensitive response (sets a cookie, or a login/account-like path);
  `max-age` over a year, or HTML cached over a day; a compressible body
  of 1 KiB+ sent uncompressed although gzip/deflate was advertised, or
  compressed without `Vary: Accept-Encoding`.

Every finding includes a severity and a concrete remediation recommendation.

## Usage

No dependencies. Python 3.10+ standard library only.

```bash
git clone https://github.com/mosab7x987/sentinelscope
cd sentinelscope
python -m sentinelscope https://example.com --i-am-authorized
python -m sentinelscope https://example.com --i-am-authorized --html report.html --json report.json
# Several URLs at once, with a worst-first comparison summary:
python -m sentinelscope https://example.com https://example.com/login --i-am-authorized
# Or take the URL list from a sitemap (a sitemap index is followed one level):
python -m sentinelscope --sitemap https://example.com/sitemap.xml --i-am-authorized
# CI gating + SARIF for code-scanning dashboards:
python -m sentinelscope https://example.com --i-am-authorized --fail-on high --sarif report.sarif
# Compare against the last saved report (exit 1 on a serious regression):
python -m sentinelscope https://example.com --i-am-authorized --diff previous.json --json report.json
# Skip the DNS checks, or use a different DNS-over-HTTPS resolver:
python -m sentinelscope https://example.com --i-am-authorized --no-dns
python -m sentinelscope https://example.com --i-am-authorized --doh-url https://dns.google/resolve
```

A batch scans at most `--max-urls` URLs (default 20, hard cap 100);
duplicates are dropped, extras are skipped and counted in the summary, and
one URL failing is recorded as an error entry without aborting the rest.
Sitemap URLs are scanned exactly as listed, including other hosts if the
sitemap names them — check the list is in your authorized scope first.

`--fail-on <severity>` (`info|low|medium|high|critical`) makes the exit
code non-zero when any finding is at or above that severity, for CI
pipelines. `--diff FILE` compares against a previous `--json` report
(single or batch; targets matched by URL) and exits `1` on a serious
regression as defined above; the diff is printed and embedded in the new
JSON/HTML report. Exit codes: `0` scan completed, threshold not met, no
serious regression; `1` scan or report error, a batch target failed, the
`--fail-on` threshold was met, or `--diff` found a serious regression;
`2` usage error, missing `--i-am-authorized`, or an unreadable/invalid
`--diff` file (checked before scanning).

`--sarif FILE` writes a SARIF 2.1.0 log: one rule per finding type, one
result per finding located at the scanned URL, severities mapped to
`error`/`warning`/`note`, and failed batch targets as tool execution
notifications.

The `--i-am-authorized` flag is required: only scan systems you own or have
written permission to test.

A scan makes a handful of GET requests: the page itself, one CORS probe (same
URL with a probe `Origin` header; skip with `--no-cors-probe`), the exposed-file
paths, one TLS handshake for HTTPS targets (skip with `--no-tls`), and three
DNS-over-HTTPS queries for SPF/DMARC/CAA (skip with `--no-dns`). Note the
queried domain name is sent to the DoH resolver (Cloudflare by default).

## Sample output

Captured against a local demo server that redirects `/old` to a login page
with strong security headers but no `Cache-Control` and no compression
(full capture in `examples/sample-output.txt`):

```text
$ python -m sentinelscope http://127.0.0.1:8765/old --i-am-authorized --no-cors-probe
Target http://127.0.0.1:8765/old  Score 72/100  Grade C  Findings 4
  Redirect 301: http://127.0.0.1:8765/old -> http://127.0.0.1:8765/login
[LOW     ] Server banner disclosed - BaseHTTP/0.6 Python/3.12.3
[INFO    ] No Cache-Control on an apparently sensitive response - Response sets a cookie or is on a login/account-like path, but sends no Cache-Control; shared caches and browsers fall back to heuristics.
[INFO    ] Compressible response sent uncompressed - text/html body of 1362 bytes with no Content-Encoding, although the request advertised gzip/deflate.
[CRITICAL] Site served over plain HTTP - http://127.0.0.1:8765/login
```

## Limits (read before trusting a grade)

- **One page per URL, one response.** Only the final response's headers and
  the first 256 KiB of its HTML are graded; intermediate redirect hops are
  listed and checked for downgrade/loop/length, but their headers are not
  graded, and authenticated views are not seen. A batch is capped
  (`--max-urls`, hard cap 100) and a sitemap index is followed only one
  level (at most 5 child sitemaps), so a large site is sampled, not covered.
- **Cache/compression notes are heuristics.** "Apparently sensitive" means a
  cookie-setting response or a login/account-like path, not proof of private
  data; they are `info` prompts to review and never affect the score.
  Compression is judged on the response to SentinelScope's own request
  (which advertises gzip/deflate; Brotli-only setups may be misjudged).
- **SARIF locations are URLs, not source lines.** Results point at the
  scanned page; there is no file/line region for code-scanning UIs to show.
- **Static HTML only.** Mixed-content and SRI checks parse the served markup;
  resources injected by JavaScript at runtime are invisible to them. SRI is
  checked for presence and hash format, not recomputed against the file.
- **TLS sees the negotiated parameters and the leaf certificate only.** It
  reports the version/cipher this client negotiated; it does not prove the
  server would reject older protocols or weak ciphers from a different
  client. The stdlib `ssl` API does not expose the presented chain on
  Python < 3.13, so intermediates/root are not audited (the JSON says so
  under `tls.chain`; on 3.13+ `get_verified_chain()` is used if present
  and issuer/subject linkage is checked). Signatures are not verified by
  SentinelScope itself, and revocation (OCSP/CRL) and CT logs are not
  checked. The handshake already verified chain and hostname against the
  system trust store, so a hostname-mismatch finding mainly surfaces
  through the library API, not a live scan.
- **DNS checks guess the registrable domain.** SPF/DMARC/CAA live at the
  apex, which cannot be derived exactly without the Public Suffix List
  (not in the standard library). The last two labels are used, or three
  for a small built-in list of second-level suffixes (`co.uk`, `com.au`,
  …); private suffixes such as `tenant.github.io` will be guessed wrong
  and the parent domain's records graded instead — the queried domain is
  always in the JSON under `dns.domain`, so check it. Only that one name
  is read: SPF `include`/`redirect` targets are not followed (the
  10-lookup count covers the record itself), DMARC organizational-domain
  fallback beyond the guess is not done, CAA tree-climbing from a
  subdomain is not simulated, and DKIM is not checked (its selector is
  not discoverable from DNS alone).
- **Diff identity is (finding id, detail).** The same check firing with a
  different detail — another cookie, another URL, a changed day count —
  shows as one fixed plus one new finding rather than unchanged.
- **CORS reflection is tested with a single probe origin.** A server that
  reflects only some origins (e.g. any `*.example.com`) can pass this probe
  while still being too permissive.
- **CSP/HSTS grading is heuristic.** It encodes common guidance (fallbacks,
  nonce mitigation, preload rules) but cannot judge whether a policy fits
  your application; a clean result is not proof of XSS safety.
- The score is a posture summary, not a vulnerability assessment.

## Roadmap

- [ ] DKIM checks (needs a selector)
- [ ] security.txt validation
- [ ] Subdomain takeover fingerprints
- [ ] Arabic report template

## Tests

58 tests, standard library only; they run offline (several use temporary
localhost servers, DNS is fully mocked, certificate parsing is tested
against locally generated fixture certificates):

```bash
python -m pytest tests -q
```

## Author

**Musab (Erdem Seven X Hex)** — independent security researcher
(Android security, CSRF, prompt injection; HackerOne, Gray Swan, Genbounty).

## License

MIT
