"""Shared finding type, severity tables and the unified confidence model.

Every finding carries, besides severity, a confidence level saying how
directly the evidence supports the claim:

- ``confirmed``    -- directly observed in the response, record or
  certificate that was fetched (a missing header, a token present in a
  policy, a content-matched exposed file, a reflected CORS origin).
- ``likely``       -- a strong inference from observed data, where a
  legitimate explanation exists but is uncommon (issuer == subject,
  a record absent from one resolver's answer, an unrecognized header
  value whose browser handling is "ignore it").
- ``needs-review`` -- a heuristic prompt or an incomplete check: the
  condition was seen, but whether it matters depends on context the
  scanner cannot see (cache/compression notes, a failed DNS lookup,
  a TLS handshake error that may be the network, not the server).

Confidence is assigned centrally here, by finding id, so every check
module (scanner, DNS, certificate analysis) speaks the same language
and a new check cannot silently ship without a level: unknown ids fall
back to ``needs-review`` rather than claiming certainty. A check may
override the level/reason/verification explicitly when it knows more
than the id alone says.

``confidence_reason`` says why that level was chosen;
``verification`` says how a human can confirm or refute the finding
(the fix itself stays in ``recommendation``). Both are emitted in the
JSON, HTML and SARIF reports. Findings read back from pre-1.6.0
reports have none of these fields; ``finding_confidence()`` normalizes
those to ``needs-review`` with an explicit "recorded before confidence
existed" reason instead of inventing a level for old data.
"""
from __future__ import annotations
from dataclasses import dataclass

CONFIDENCE_LEVELS = ("confirmed", "likely", "needs-review")

# --- Confidence classification by finding id ------------------------------
# Exact-id overrides first, then prefix rules, then the needs-review
# fallback. Reasons are written for the report reader, not the code.

_NEEDS_REVIEW = {
    "cache-control-missing-sensitive":
        "Heuristic: 'sensitive' is inferred from a Set-Cookie header or a "
        "login/account-like path, not from the page content.",
    "cache-sensitive-cacheable":
        "Heuristic: 'sensitive' is inferred from a Set-Cookie header or a "
        "login/account-like path, not from the page content.",
    "cache-max-age-excessive":
        "The max-age value was observed, but a long lifetime is only a "
        "problem if the content can change or be wrong.",
    "cache-html-long-lived":
        "The max-age value was observed, but whether stale HTML hurts "
        "depends on how the page is deployed.",
    "compression-missing":
        "Judged on the response to SentinelScope's own request, which "
        "advertises gzip/deflate; a Brotli-only setup is misjudged here.",
    "compression-no-vary":
        "The missing Vary header was observed, but it only matters if a "
        "shared cache actually sits in front of this response.",
    "dns-lookup-failed":
        "The check could not be completed; nothing about the records "
        "themselves is claimed.",
    "tls-error":
        "The handshake failed, but the cause may be network, firewall or "
        "SNI routing rather than the server's TLS configuration.",
    "hsts-no-preload":
        "Preload is optional; its absence is a prompt to consider it, "
        "not a defect.",
    "referrer-policy-origin":
        "The value was observed; whether disclosing the origin matters "
        "depends on the site.",
    "coop-weak":
        "same-origin-allow-popups is a deliberate trade-off some sites "
        "need for popup-based flows.",
}

_LIKELY = {
    "tls-self-signed":
        "Heuristic: issuer equals subject. A private CA can look the "
        "same; public browsers would not trust either without a "
        "locally installed root.",
    "dns-caa-malformed":
        "The record as returned by the resolver did not parse; a "
        "resolver presentation-format quirk is possible.",
    "sri-malformed":
        "The integrity value does not match the hash grammar; browsers "
        "may ignore it or block the resource depending on the exact "
        "malformation.",
    "csp-report-only":
        "Only a report-only policy was observed on this response; an "
        "enforcing policy could exist on other paths.",
}

# Prefix rules: (prefix, level, reason). First match wins.
_PREFIX_RULES = (
    ("cache-", "needs-review",
     "Cache note based on observed headers; impact depends on context "
     "the scanner cannot see."),
    ("compression-", "needs-review",
     "Compression note based on the response to SentinelScope's own "
     "request; impact depends on the serving setup."),
    ("dns-", "likely",
     "Based on one DNS-over-HTTPS resolver's answer for the guessed "
     "registrable domain; split-horizon DNS or a wrong apex guess can "
     "make this misleading."),
    ("header-", "confirmed",
     "The header was absent from the fetched response."),
    ("cookie-", "confirmed",
     "The Set-Cookie header as received lacks the attribute (or carries "
     "the flagged value)."),
    ("csp-", "confirmed",
     "The token/directive state was read directly from the enforcing "
     "Content-Security-Policy header(s) on this response."),
    ("hsts-", "confirmed",
     "Read directly from the Strict-Transport-Security header on this "
     "response."),
    ("cors-", "confirmed",
     "Read directly from the CORS response headers; reflection was "
     "tested with a probe Origin."),
    ("redirect-", "confirmed",
     "Observed in the redirect chain SentinelScope followed."),
    ("exposed", "confirmed",
     "The path returned HTTP 200 and the body matched the expected "
     "content shape, not an SPA/HTML fallback."),
    ("mixed-content-", "confirmed",
     "The subresource URL in the served HTML uses plain HTTP on an "
     "HTTPS page."),
    ("sri-missing-", "confirmed",
     "The cross-origin tag in the served HTML has no integrity "
     "attribute."),
    ("tls-", "confirmed",
     "Read from the negotiated TLS parameters or the leaf certificate "
     "presented in the handshake."),
    ("coop-", "confirmed",
     "Read directly from the Cross-Origin-Opener-Policy header."),
    ("coep-", "confirmed",
     "Read directly from the Cross-Origin-Embedder-Policy header."),
    ("corp-", "confirmed",
     "Read directly from the Cross-Origin-Resource-Policy header."),
    ("referrer-policy-", "confirmed",
     "Read directly from the Referrer-Policy header."),
    ("permissions-policy-", "confirmed",
     "Read directly from the Permissions-Policy header."),
    ("xcto-", "confirmed",
     "Read directly from the X-Content-Type-Options header."),
    ("xfo-", "confirmed",
     "Read directly from the X-Frame-Options header."),
    ("info-", "confirmed",
     "The banner header was present in the fetched response."),
    ("html-", "confirmed",
     "Counted directly in the served HTML that was fetched."),
    ("no-https", "confirmed",
     "The final URL after redirects is plain HTTP."),
)

# How a human verifies, by the same prefix scheme.
_VERIFICATION_RULES = (
    ("cache-", "Re-request the URL and inspect Cache-Control alongside "
               "whether the response is actually private/authenticated."),
    ("compression-", "Request the URL with Accept-Encoding: gzip, br and "
                     "compare Content-Encoding and Vary."),
    ("dns-", "Query the record type at the reported domain with dig or "
             "another resolver and compare."),
    ("header-", "Re-request the URL (curl -I) and inspect the response "
                "headers; check whether a CDN/proxy strips or adds them."),
    ("coop-", "Re-request the URL (curl -I) and inspect the "
              "cross-origin isolation headers."),
    ("coep-", "Re-request the URL (curl -I) and inspect the "
              "cross-origin isolation headers."),
    ("corp-", "Re-request the URL (curl -I) and inspect the "
              "cross-origin isolation headers."),
    ("referrer-policy-", "Re-request the URL (curl -I) and inspect "
                         "Referrer-Policy."),
    ("permissions-policy-", "Re-request the URL (curl -I) and inspect "
                            "Permissions-Policy."),
    ("xcto-", "Re-request the URL (curl -I) and inspect "
              "X-Content-Type-Options."),
    ("xfo-", "Re-request the URL (curl -I) and inspect X-Frame-Options "
             "and any CSP frame-ancestors."),
    ("cookie-", "Inspect the raw Set-Cookie header in the response "
                "(curl -i) and the code that sets the cookie."),
    ("csp-", "Read the Content-Security-Policy header(s) on the response "
             "and test the page with the policy enforced; check the "
             "browser console for violations."),
    ("hsts-", "Read the Strict-Transport-Security header on an HTTPS "
              "response (curl -I); HSTS on plain HTTP is ignored."),
    ("cors-", "Send the request with an untrusted Origin header and "
              "inspect Access-Control-Allow-Origin/-Credentials."),
    ("redirect-", "Follow the chain with curl -IL and inspect each "
                  "Location header."),
    ("exposed", "Fetch the path yourself and confirm the body is the "
                "real file, then check who else can reach it."),
    ("mixed-content-", "Open the page in a browser and check the console "
                       "for mixed-content warnings."),
    ("sri-", "Inspect the tag in the served HTML; recompute the hash "
             "from the exact file bytes to confirm it matches."),
    ("tls-", "Inspect the certificate and negotiated parameters with "
             "openssl s_client or a browser's certificate viewer."),
    ("info-", "Re-request the URL and inspect the banner header."),
    ("html-", "Inspect the served page source and count the flagged "
              "subresources."),
    ("no-https", "Request the URL and confirm whether it redirects to "
                 "HTTPS."),
)

# Ids whose value grading is an inference about browser handling of an
# unrecognized value, rather than a direct observation of a bad token.
_INVALID_VALUE_IDS = {
    "coop-invalid", "coep-invalid", "corp-invalid",
    "referrer-policy-invalid", "xcto-invalid", "xfo-invalid",
    "cookie-samesite-invalid", "dns-dmarc-policy-invalid",
    "dns-dmarc-pct-invalid",
}


def classify_confidence(finding_id):
    """(level, reason, verification) for a finding id. Unknown ids are
    needs-review: a check that has not been classified must not claim
    certainty by default."""
    verification = next(
        (text for prefix, text in _VERIFICATION_RULES
         if finding_id.startswith(prefix)),
        "Reproduce the check manually against the target and compare.")
    if finding_id in _NEEDS_REVIEW:
        return "needs-review", _NEEDS_REVIEW[finding_id], verification
    if finding_id in _LIKELY:
        return "likely", _LIKELY[finding_id], verification
    if finding_id in _INVALID_VALUE_IDS:
        return ("likely",
                "The value was observed, but the impact is inferred: "
                "browsers generally ignore unrecognized values, so the "
                "protection is probably absent.",
                verification)
    for prefix, level, reason in _PREFIX_RULES:
        if finding_id.startswith(prefix):
            return level, reason, verification
    return ("needs-review",
            "This finding type has no confidence classification yet; "
            "treat it as a prompt to verify manually.",
            verification)


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    detail: str
    recommendation: str
    # Filled from classify_confidence(id) when not given explicitly.
    confidence: str = ""
    confidence_reason: str = ""
    verification: str = ""

    def __post_init__(self):
        level, reason, verification = classify_confidence(self.id)
        if self.confidence not in CONFIDENCE_LEVELS:
            self.confidence = level
        if not self.confidence_reason:
            self.confidence_reason = reason
        if not self.verification:
            self.verification = verification


def finding_confidence(finding):
    """Normalized (level, reason, verification) for a finding dict from
    a report, tolerating pre-1.6.0 reports that have no confidence
    fields and hand-built dicts with partial/invalid values."""
    level = finding.get("confidence")
    if level not in CONFIDENCE_LEVELS:
        return ("needs-review",
                "Recorded before confidence levels existed (or with an "
                "unrecognized value); no level was claimed for it.",
                finding.get("verification") or
                "Re-run the scan to get a classified finding, or verify "
                "manually against the target.")
    _level, reason, verification = classify_confidence(finding.get("id", ""))
    return (level,
            finding.get("confidence_reason") or reason,
            finding.get("verification") or verification)


SEV_SCORE = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}
SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def grade_for_score(score):
    """Letter grade for a 0-100 score (None score -> None grade)."""
    if score is None:
        return None
    return ("A" if score >= 90 else "B" if score >= 75 else
            "C" if score >= 60 else "D" if score >= 40 else "F")
