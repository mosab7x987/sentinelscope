![cover](assets/cover.webp)

![SentinelScope](assets/banner.svg)

# 🛡️ SentinelScope

![tests](https://github.com/mosab7x987/sentinelscope/actions/workflows/tests.yml/badge.svg) ![license](https://img.shields.io/badge/license-MIT-green) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![deps](https://img.shields.io/badge/dependencies-zero-brightgreen)

**A fast, dependency-free web security posture scanner for authorized audits.**

SentinelScope checks the security configuration of a website you own or are
explicitly authorized to test, then produces a scored report (0–100, grade A–F)
in the terminal, JSON, SARIF, a self-contained interactive HTML page, and an
SVG score badge. It can scan several URLs at once in parallel — listed
directly or taken from a `sitemap.xml` — and ranks them worst-first in a
comparison summary, compare a scan against a previous JSON report (`--diff`),
monitor a site against a saved baseline and alert only on regression
(`--monitor`), take its common options from a TOML config file (`--config`),
and check the domain's SPF/DMARC/CAA DNS records.

## When to use it — and when not to

Use SentinelScope when you want a fast, dependency-free check of a
site's *security configuration posture*: security headers and their
values, CSP/HSTS quality, cookie flags, CORS, TLS and certificate
basics, SPF/DMARC/CAA, exposed sensitive files, and redirect hygiene —
with a score you can gate CI on, diff against last week, or monitor
for regressions. It runs anywhere Python 3.10+ runs, with no
dependencies to audit.

Do **not** use it as a vulnerability scanner. It does not crawl
authenticated areas, execute JavaScript, fuzz inputs, test
authorization, or prove exploitability. A clean grade means the
configuration it can see looks sound; it is not proof the site is
secure, and a finding is a configuration observation (with a
confidence level, below), not a confirmed vulnerability. For deep
testing use a real DAST/manual review alongside it.

## Quick start

```bash
git clone https://github.com/mosab7x987/sentinelscope
cd sentinelscope
python -m sentinelscope https://example.com --i-am-authorized
python -m sentinelscope https://example.com --i-am-authorized --html report.html --json report.json
```

No dependencies; Python 3.10+ standard library only (the TOML
`--config` file needs 3.11+). Full option list under
[Usage](#usage) below.

## CI example

Fail the build on high-or-worse findings, keep a SARIF report for the
code-scanning dashboard, and catch regressions against the previous
run's JSON:

```bash
python -m sentinelscope https://example.com --i-am-authorized \
  --fail-on high --sarif report.sarif \
  --diff previous-report.json --json report.json
```

Exit code is `1` when the `--fail-on` threshold is met or `--diff`
finds a serious regression, `2` on usage/config errors, `0`
otherwise. For scheduled runs, `--monitor baseline.json --alert
alert.txt` alerts only on regression instead of failing on absolute
severity.

## Responsible use

Only scan systems you own or have explicit written permission to
test; `--i-am-authorized` is required on every run and cannot be set
in a config file. A scan makes a handful of GET requests per URL
(page, one CORS probe, exposed-file paths, one TLS handshake, three
DNS-over-HTTPS queries — each skippable), but batches multiply that:
respect `--max-urls`/`--concurrency`, lower them for fragile targets
or shared hosting, and check that sitemap URLs are inside your
authorized scope before scanning them. The queried domain name is
sent to the DoH resolver (Cloudflare by default) unless `--no-dns`.

## Accuracy, confidence and changelog

Detection accuracy is measured, not asserted:
[`benchmarks/BENCHMARKS.md`](benchmarks/BENCHMARKS.md) reports
precision/recall over 164 synthetic hand-labeled cases, lists the
known-gap false negatives, and states plainly what synthetic numbers
cannot prove. Every finding also carries a confidence level —
`confirmed` (directly observed), `likely` (strong inference) or
`needs-review` (heuristic or incomplete check) — with the reason and
how to verify it, in JSON, HTML, SARIF and terminal output. Release
history is in [`CHANGELOG.md`](CHANGELOG.md).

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
- **Cookies** — Secure, HttpOnly, SameSite attributes on every Set-Cookie
  header, plus SameSite value grading (`SameSite=None` without Secure,
  unrecognized values).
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
- **Monitor mode** — `--monitor baseline.json --alert alert.txt` for
  cron/CI: the first run saves the scan as the baseline; later runs
  compare against it and write an alert **only** on a serious regression
  (same definition as `--diff`), exiting `1`. The baseline is updated
  only after a clean, fully successful run, so a regression keeps
  alerting until it is fixed — or consciously accepted with
  `--monitor-accept`. A clean run removes a stale alert file, so "alert
  file exists" means "the latest run regressed". Without `--alert` the
  alert is printed to stderr. Baseline/alert writes are atomic.
- **Parallel batch** — `--concurrency N` (default 4, hard cap 16,
  `1` = sequential) scans batch targets in parallel. Results and the
  comparison summary keep input order regardless of completion order,
  and one target failing is an isolated error entry, never a cancelled
  batch.
- **SVG score badge** — `--badge badge.svg` writes a locally generated,
  self-contained badge (no external fonts/images/links) showing score
  and grade, colored green/amber/orange/red by grade. A batch badges
  its average score; a scan with no score (every target errored) badges
  grey "no score", never a fake 0. `--badge-label` changes the left text.
- **TOML config** — `--config sentinelscope.toml` supplies the common
  options (`urls`, `fail_on`, `max_urls`, `concurrency`, `timeout`,
  `max_body_bytes`, `no_dns`,
  report paths, `monitor`/`alert`, …); CLI flags override it.
  Validation is strict: unknown keys, wrong types and out-of-range
  values are errors, not silently ignored. `--i-am-authorized` cannot
  be set in the config — it stays an explicit per-run flag. Needs
  Python 3.11+ (`tomllib`); everything else works on 3.10.
- **Versioned JSON** — `--json` output (and monitor baselines) carries
  `"schema_version": 1`. Pre-1.5.0 reports without the field are still
  accepted by `--diff`/`--monitor`; a report claiming a newer schema is
  refused rather than misread.
- **Interactive HTML** — the `--html` report is one self-contained file
  (inline CSS/JS only) with severity filter buttons (with counts) and a
  text search over findings. With JavaScript off, everything is visible.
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

Every finding includes a severity, a concrete remediation recommendation,
and a **confidence level** — `confirmed` (directly observed in the
response/record/certificate), `likely` (strong inference, e.g. a record
absent from one resolver's answer, issuer == subject, an unrecognized
header value browsers probably ignore) or `needs-review` (heuristic
prompt or incomplete check, e.g. cache/compression notes, a failed DNS
lookup) — with the reason for the level and how to verify the finding
yourself. Confidence is assigned centrally by finding id
(`sentinelscope/findings.py`); an unclassified finding type defaults to
`needs-review` rather than claiming certainty. It appears in the JSON
(`confidence`, `confidence_reason`, `verification`), HTML, SARIF
(result properties) and terminal output. Pre-1.6.0 reports without
these fields still load, render and diff (their findings normalize to
`needs-review`); the JSON schema stays version 1 because the fields
are additive.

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
# Monitor mode for cron/CI: baseline on first run, alert file only on regression:
python -m sentinelscope https://example.com --i-am-authorized --monitor baseline.json --alert alert.txt
# Accept a regression as the new baseline (that run still alerts and exits 1):
python -m sentinelscope https://example.com --i-am-authorized --monitor baseline.json --alert alert.txt --monitor-accept
# SVG score badge for a README/dashboard (batch = average score):
python -m sentinelscope https://example.com --i-am-authorized --badge badge.svg
# Common options from a TOML config file (CLI flags override it):
python -m sentinelscope --config sentinelscope.toml --i-am-authorized
# Tune batch parallelism (default 4, cap 16, 1 = sequential):
python -m sentinelscope https://example.com https://example.com/login --i-am-authorized --concurrency 2
# Bound per-request time and page-body size (defaults 10s / 262144 bytes):
python -m sentinelscope https://example.com --i-am-authorized --timeout 3 --max-body-bytes 65536
# Skip the DNS checks, or use a different DNS-over-HTTPS resolver:
python -m sentinelscope https://example.com --i-am-authorized --no-dns
python -m sentinelscope https://example.com --i-am-authorized --doh-url https://dns.google/resolve
```

An example config (every key documented) is in
[`examples/sentinelscope.toml`](examples/sentinelscope.toml); an example
badge for the sample scan below is in
[`examples/badge.svg`](examples/badge.svg).

A batch scans at most `--max-urls` URLs (default 20, hard cap 100);
duplicates are dropped, extras are skipped and counted in the summary, and
one URL failing is recorded as an error entry without aborting the rest.
Targets are scanned `--concurrency` at a time (default 4, hard cap 16);
each individual scan makes several requests, so lower it for fragile
targets or shared hosting, or use `--concurrency 1` for the old
sequential behavior. Results keep input order either way.
Sitemap URLs are scanned exactly as listed, including other hosts if the
sitemap names them — check the list is in your authorized scope first.

`--fail-on <severity>` (`info|low|medium|high|critical`) makes the exit
code non-zero when any finding is at or above that severity, for CI
pipelines. `--diff FILE` compares against a previous `--json` report
(single or batch; targets matched by URL) and exits `1` on a serious
regression as defined above; the diff is printed and embedded in the new
JSON/HTML report. `--monitor FILE` is the stateful version for scheduled
runs: it creates the baseline on the first run, alerts (to `--alert FILE`
or stderr) and exits `1` only on a serious regression, updates the
baseline only after a clean run with no errored targets, and removes a
stale alert file on a clean run — see "Monitor mode" above. `--config
FILE` reads the common options from TOML (flat keys mirroring the CLI
names, e.g. `fail_on = "high"`, `concurrency = 2`, `no_dns = true`,
`urls = [...]`); precedence is CLI flag > config > default, including
`--tls`/`--dns`/`--cors-probe` to switch a config `no_* = true` back
off. Exit codes: `0` scan completed, threshold not met, no
serious regression; `1` scan or report error, a batch target failed, the
`--fail-on` threshold was met, or `--diff`/`--monitor` found a serious
regression; `2` usage error, missing `--i-am-authorized`, or an
unreadable/invalid `--config`, `--diff` or `--monitor` baseline file
(checked before scanning).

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
[LOW     ] Server banner disclosed - BaseHTTP/0.6 Python/3.12.3 (confidence: confirmed)
[INFO    ] No Cache-Control on an apparently sensitive response - Response sets a cookie or is on a login/account-like path, but sends no Cache-Control; shared caches and browsers fall back to heuristics. (confidence: needs-review)
[INFO    ] Compressible response sent uncompressed - text/html body of 1362 bytes with no Content-Encoding, although the request advertised gzip/deflate. (confidence: needs-review)
[CRITICAL] Site served over plain HTTP - http://127.0.0.1:8765/login (confidence: confirmed)
```

## Resource limits

Every network read is bounded by a timeout and a byte cap; nothing is
fetched unbounded. Configurable limits (CLI flag / config key /
default / hard cap):

| Limit | Flag | Config key | Default | Hard cap |
|---|---|---|---:|---:|
| Per-request timeout | `--timeout` | `timeout` | 10 s | 60 s |
| Main page body read | `--max-body-bytes` | `max_body_bytes` | 262144 | 16777216 (min 1024) |
| URLs per batch | `--max-urls` | `max_urls` | 20 | 100 |
| Parallel targets | `--concurrency` | `concurrency` | 4 | 16 |

`--timeout` bounds each individual request: page fetch (per redirect
hop), CORS probe, each exposed-file probe, TLS handshake and each
DNS-over-HTTPS query. It is a per-request bound, not a whole-scan
deadline: a batch of 100 URLs at concurrency 1 with a slow target can
still take a long wall-clock time. Fixed caps that are deliberately
not configurable: CORS-probe and exposed-file bodies 64 KiB (only
headers / a content sniff are needed), sitemap download 2 MiB with
gzip expansion capped at 16 MiB, DoH answers 256 KiB, redirect chains
stop after 10 hops, a sitemap index is followed one level (at most 5
children), HTML subresources examined 10000 per page and distinct
HTML findings listed 200 per page (with an explicit truncation note).
Response headers are bounded by the standard library's HTTP parser
(64 KiB per header line, 100 headers); a response beyond that is a
scan error for that target, not a crash. Decompressed bodies never
expand past the applicable byte cap.

## Architecture

Standard library only, one package, pure checks separated from I/O so
most grading is unit-testable offline:

- `sentinelscope/scanner.py` — fetching (manual redirect following,
  capped reads/decompression), header/CSP/HSTS/policy/cookie/CORS/
  HTML/cache checks, redirect grading, exposed-file probes, sitemap
  parsing, batch scanning, and the `scan()` orchestration.
- `sentinelscope/dns_checks.py` — SPF/DMARC/CAA evaluation as pure
  functions over record lists, plus the DNS-over-HTTPS client with an
  injectable query callable for tests.
- `sentinelscope/cert_analysis.py` — leaf-certificate analysis: a
  small strict ASN.1 DER reader for SANs, issuer, validity, signature
  algorithm and key strength, plus chain linkage when available.
- `sentinelscope/findings.py` — the `Finding` type, severity/score
  tables, and the central confidence classification.
- `sentinelscope/report.py` — JSON, SARIF, interactive HTML and SVG
  badge rendering. `report_diff.py` compares reports (finding
  identity is `(id, detail)`); `monitor.py` is the baseline/alert
  state machine on top of it; `config.py` validates the TOML config;
  `cli.py` wires flags, precedence and exit codes.
- `benchmarks/` — synthetic labeled cases and the scoring runner
  (see [`benchmarks/BENCHMARKS.md`](benchmarks/BENCHMARKS.md));
  `tests/` — offline unit/integration tests using localhost servers
  and mocked DNS.

There is no plugin system, no database and no state between runs
except the monitor baseline file you point it at.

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
- **Monitor alerts use the serious-regression bar.** A score drop under
  10 points, or new medium/low findings, will not alert — that is
  deliberate (no alert fatigue), but it means slow erosion can pass
  unnoticed; pair it with `--fail-on` if you want an absolute floor.
  The baseline only moves after a clean run, so after a genuine,
  accepted change you must run `--monitor-accept` once (or delete the
  baseline) or the alert keeps firing.
- **The badge is a static snapshot.** It shows the score at scan time
  (the batch average for multi-URL scans, which can hide one bad target
  behind good ones) and does not update itself; regenerate it in CI.
- **Config files are flat and partial.** Only the documented keys are
  accepted, with no tables/sections and no environment-variable
  expansion; `--config` needs Python 3.11+ for `tomllib`.
- **Parallel scans multiply request rate.** `--concurrency 4` means up
  to four targets each making their handful of requests at once; a
  rate-limited or fragile target may throttle or error where a
  sequential scan would not. Errored targets are reported, not retried.
- **CORS reflection is tested with a single probe origin.** A server that
  reflects only some origins (e.g. any `*.example.com`) can pass this probe
  while still being too permissive.
- **CSP/HSTS grading is heuristic.** It encodes common guidance (fallbacks,
  nonce mitigation, preload rules) but cannot judge whether a policy fits
  your application; a clean result is not proof of XSS safety.
- **Confidence is a classification, not a probability.** `confirmed`
  means the condition was directly observed on the fetched response;
  it does not mean the finding is exploitable, and `needs-review`
  findings are prompts, not defects. Levels are assigned per finding
  type, not computed from evidence strength per instance.
- **Benchmark numbers are synthetic.** Precision/recall in
  `benchmarks/BENCHMARKS.md` are measured on author-labeled fabricated
  cases, including deliberate known gaps; they are not a real-world
  false-positive rate. Read its limits section before quoting them.
- **Repeated headers follow HTTP rules, with two exceptions.**
  Repeated fields are comma-joined; repeated CSP headers are graded
  as separate policies (intersection), and a repeated HSTS header
  follows RFC 6797 (first wins). A server/CDN that merges or strips
  duplicates differently from the origin can still mislead the grade.
- The score is a posture summary, not a vulnerability assessment.

## Roadmap

- [ ] DKIM checks (needs a selector)
- [ ] security.txt validation
- [ ] Subdomain takeover fingerprints
- [ ] Arabic report template

## Tests

99 tests, standard library only; they run offline (several use temporary
localhost servers, DNS is fully mocked, certificate parsing is tested
against locally generated fixture certificates):

```bash
python -m pytest tests -q
python benchmarks/run_benchmarks.py   # synthetic accuracy benchmark
```

## Author

**Musab (Erdem Seven X Hex)** — independent security researcher
(Android security, CSRF, prompt injection; HackerOne, Gray Swan, Genbounty).

## License

MIT

---

**[Mosab Ammar Al Ahmed — portfolio](https://mosab7x987.github.io/)** · [All six tools](https://github.com/mosab7x987/security-toolkit) · [QLink app](https://mosab7x987.github.io/qlink-download/)
