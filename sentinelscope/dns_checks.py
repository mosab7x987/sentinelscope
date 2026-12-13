"""Optional DNS posture checks (SPF, DMARC, CAA) via DNS-over-HTTPS.

Records are fetched with the JSON DoH API (Cloudflare by default) using
only the standard library. Evaluation is split into pure functions
(evaluate_spf / evaluate_dmarc / evaluate_caa) so it is unit-testable
offline, and check_dns() accepts an injectable query callable so tests
never touch the network.

Honest limits:
- SPF/DMARC/CAA live at the registrable ("apex") domain, which cannot be
  derived exactly without the Public Suffix List (not in the stdlib).
  registrable_domain_guess() uses the last two labels, or three for a
  small built-in list of second-level suffixes (co.uk, com.au, ...).
  Private suffixes (e.g. tenant.github.io) will be guessed wrong and the
  parent domain's records reported instead; the queried domain is always
  recorded in the result so this is visible.
- Only the records at that one name are read: SPF include/redirect
  targets are not followed, DMARC organizational-domain fallback beyond
  the guess above is not done, and CAA tree-climbing from a subdomain is
  not simulated.
- The queried hostname is sent to the DoH resolver (Cloudflare unless
  --doh-url says otherwise). Use --no-dns to skip these checks entirely.
- A failed lookup is reported as info and never aborts the scan; the
  affected record type is simply not graded (absence is not claimed).
"""
from __future__ import annotations
import ipaddress
import json
import re
import urllib.parse
import urllib.request

from . import __version__
from .findings import Finding

DEFAULT_DOH_URL = "https://cloudflare-dns.com/dns-query"
_TYPE_NUMBERS = {"TXT": 16, "CAA": 257}

# Second-level suffixes under which registrable domains have three labels.
_SECOND_LEVEL_SUFFIXES = {
    "ac.uk", "co.uk", "gov.uk", "org.uk", "com.au", "net.au", "org.au",
    "co.nz", "org.nz", "com.br", "com.cn", "com.tw", "co.jp", "co.kr",
    "com.mx", "com.ar", "co.in", "com.sg", "com.hk", "co.za", "com.tr",
    "com.pl", "com.co", "com.pe", "com.ve", "co.il", "com.eg", "com.sa",
    "com.ae", "co.id", "com.my", "com.ph", "com.vn", "com.pk", "com.bd",
}

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")


class DnsError(Exception):
    """A DoH lookup failed (network, HTTP, or DNS error status)."""


def registrable_domain_guess(hostname):
    """Best-effort apex domain for a hostname, or None when DNS checks do
    not apply (IP literal, localhost, single label, invalid name)."""
    if not hostname:
        return None
    host = hostname.strip().rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
        return None  # IP literal: no SPF/DMARC/CAA of its own
    except ValueError:
        pass
    try:
        host = host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return None
    labels = host.split(".")
    if len(labels) < 2 or host == "localhost" or host.endswith(".localhost"):
        return None
    if any(not _LABEL.match(label) or len(label) > 63 for label in labels):
        return None
    if ".".join(labels[-2:]) in _SECOND_LEVEL_SUFFIXES:
        if len(labels) < 3:
            return None  # the host is itself a public suffix, e.g. co.uk
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _parse_txt_data(data):
    """DoH TXT rdata is one or more quoted strings; join the chunks."""
    chunks = re.findall(r'"((?:[^"\\]|\\.)*)"', data or "")
    if chunks:
        return "".join(c.replace('\\"', '"').replace("\\\\", "\\") for c in chunks)
    return (data or "").strip().strip('"')


def doh_query(name, record_type, endpoint=DEFAULT_DOH_URL, timeout=5, opener=None):
    """One DoH JSON query. Returns a list of record strings (TXT chunks
    joined; CAA in presentation format as returned by the resolver).
    NXDOMAIN and empty answers return []; transport/HTTP/DNS errors
    raise DnsError. `opener` is injectable for tests: a callable taking
    a urllib Request and returning a response with .read()."""
    url = endpoint + "?" + urllib.parse.urlencode({"name": name, "type": record_type})
    request = urllib.request.Request(url, headers={
        "Accept": "application/dns-json",
        "User-Agent": f"SentinelScope/{__version__} (authorized security audit)",
    })
    try:
        response = opener(request) if opener else urllib.request.urlopen(request, timeout=timeout)
        with response:
            payload = json.loads(response.read(262144).decode("utf-8", "replace"))
    except DnsError:
        raise
    except Exception as e:  # URLError, HTTPError, timeout, bad JSON, ...
        raise DnsError(f"{record_type} {name}: {e}") from e
    status = payload.get("Status")
    if status == 3:  # NXDOMAIN: the name does not exist
        return []
    if status != 0:
        raise DnsError(f"{record_type} {name}: DNS status {status}")
    wanted = _TYPE_NUMBERS.get(record_type)
    records = []
    for answer in payload.get("Answer") or []:
        if wanted is not None and answer.get("type") != wanted:
            continue  # e.g. a CNAME hop; the resolver includes target records too
        data = answer.get("data", "")
        records.append(_parse_txt_data(data) if record_type == "TXT" else data.strip())
    return records


# --- Pure evaluation -------------------------------------------------------

_SPF_LOOKUP_MECHANISMS = ("include", "a", "mx", "ptr", "exists", "redirect")


def evaluate_spf(records, domain):
    """Grade TXT records at the domain as SPF. `records=None` means the
    lookup failed and nothing is claimed."""
    if records is None:
        return []
    spf = [r.strip() for r in records if r.strip().lower().startswith("v=spf1")
           and (len(r.strip()) == 6 or r.strip()[6] in " \t")]
    if not spf:
        return [Finding("dns-spf-missing", "No SPF record", "medium",
                        f"No v=spf1 TXT record at {domain}; anyone can spoof mail from this domain "
                        "without an SPF check failing.",
                        "Publish an SPF record listing authorized senders, ending in -all.")]
    out = []
    if len(spf) > 1:
        out.append(Finding("dns-spf-multiple", "Multiple SPF records", "medium",
                           f"{len(spf)} v=spf1 records at {domain}; RFC 7208 makes this a "
                           "permanent error and receivers may ignore SPF entirely.",
                           "Merge them into a single SPF record."))
    record = spf[0]
    tokens = record.split()[1:]
    lookups = 0
    for token in tokens:
        low = token.lower()
        mechanism = low.lstrip("+-~?").split(":", 1)[0].split("=", 1)[0].split("/", 1)[0]
        if mechanism in _SPF_LOOKUP_MECHANISMS:
            lookups += 1
        if mechanism == "ptr":
            out.append(Finding("dns-spf-ptr", "SPF uses the deprecated ptr mechanism", "low",
                               f"SPF record: {record}",
                               "Remove ptr; use explicit ip4/ip6 or include mechanisms."))
        if mechanism == "all":
            qualifier = low[0] if low[0] in "+-~?" else "+"
            if qualifier == "+":
                out.append(Finding("dns-spf-plus-all", "SPF allows any sender (+all)", "high",
                                   f"SPF record ends in +all: {record}; every host on the internet "
                                   "is authorized to send mail as this domain.",
                                   "End the record with -all (or ~all while transitioning)."))
            elif qualifier == "?":
                out.append(Finding("dns-spf-neutral-all", "SPF is neutral (?all)", "medium",
                                   f"SPF record ends in ?all: {record}; receivers get no guidance "
                                   "on unauthorized senders.",
                                   "End the record with -all once legitimate senders are listed."))
            elif qualifier == "~":
                out.append(Finding("dns-spf-softfail-all", "SPF only softfails (~all)", "low",
                                   f"SPF record ends in ~all: {record}; unauthorized senders are "
                                   "marked suspicious but usually still delivered.",
                                   "Move to -all once legitimate senders are confirmed."))
    if lookups > 10:
        out.append(Finding("dns-spf-too-many-lookups", "SPF exceeds 10 DNS-lookup mechanisms", "medium",
                           f"{lookups} lookup-causing mechanisms in the record itself (nested "
                           "includes not counted); RFC 7208 caps evaluation at 10 and receivers "
                           "return permerror beyond it.",
                           "Flatten or trim include/a/mx mechanisms to stay within 10 lookups."))
    return out


def evaluate_dmarc(records, domain):
    """Grade TXT records at _dmarc.<domain>. None = lookup failed."""
    if records is None:
        return []
    dmarc = [r.strip() for r in records if r.strip().lower().startswith("v=dmarc1")]
    if not dmarc:
        return [Finding("dns-dmarc-missing", "No DMARC record", "medium",
                        f"No v=DMARC1 TXT record at _dmarc.{domain}; receivers have no policy "
                        "for mail that fails SPF/DKIM alignment.",
                        "Publish a DMARC record, starting with p=none and rua reporting, "
                        "then move to p=quarantine or p=reject.")]
    out = []
    if len(dmarc) > 1:
        out.append(Finding("dns-dmarc-multiple", "Multiple DMARC records", "medium",
                           f"{len(dmarc)} v=DMARC1 records at _dmarc.{domain}; receivers may "
                           "ignore DMARC entirely when more than one is published.",
                           "Keep exactly one DMARC record."))
    tags = {}
    for part in dmarc[0].split(";"):
        key, sep, value = part.strip().partition("=")
        if sep:
            tags[key.strip().lower()] = value.strip().lower()
    policy = tags.get("p")
    if policy is None:
        out.append(Finding("dns-dmarc-no-policy", "DMARC record has no p= policy", "medium",
                           f"DMARC record: {dmarc[0]}",
                           "Add p=quarantine or p=reject (p=none only while monitoring)."))
    elif policy == "none":
        out.append(Finding("dns-dmarc-policy-none", "DMARC policy is p=none (monitoring only)", "low",
                           "p=none asks receivers to take no action on failing mail; it reports "
                           "spoofing but does not stop it.",
                           "Move to p=quarantine, then p=reject, once reports are clean."))
    elif policy not in ("quarantine", "reject"):
        out.append(Finding("dns-dmarc-policy-invalid", "DMARC p= value not recognized", "medium",
                           f"p={policy} in record: {dmarc[0]}",
                           "Use p=none, p=quarantine, or p=reject."))
    pct = tags.get("pct")
    if pct is not None:
        if not pct.isdigit() or not 0 <= int(pct) <= 100:
            out.append(Finding("dns-dmarc-pct-invalid", "DMARC pct= value invalid", "low",
                               f"pct={pct} in record: {dmarc[0]}",
                               "Set pct to an integer between 0 and 100, or omit it (100)."))
        elif int(pct) < 100:
            out.append(Finding("dns-dmarc-pct-partial", "DMARC applies to only part of failing mail", "low",
                               f"pct={pct}: the policy is applied to {pct}% of failing messages; "
                               "the rest is treated as p=none.",
                               "Raise pct to 100 (or omit it) once the policy is enforced."))
    sub = tags.get("sp")
    if sub == "none" and policy in ("quarantine", "reject"):
        out.append(Finding("dns-dmarc-subdomain-none", "DMARC leaves subdomains unprotected (sp=none)", "low",
                           f"p={policy} protects the domain but sp=none exempts subdomains, "
                           "which can still be spoofed.",
                           "Set sp to match p, or omit sp so subdomains inherit the policy."))
    return out


def parse_caa_record(record):
    """Parse one CAA record into (flags, tag, value), or None if malformed.
    Accepts presentation format (`0 issue \"letsencrypt.org\"`) and the
    RFC 3597 generic hex form some resolvers return (`\\# 19 00 05 ...`)."""
    text = (record or "").strip()
    if text.startswith("\\#"):
        try:
            raw = bytes.fromhex("".join(text[2:].split()[1:]))
            flags, tag_len = raw[0], raw[1]
            tag = raw[2:2 + tag_len].decode("ascii")
            value = raw[2 + tag_len:].decode("utf-8", "replace")
            return flags, tag.lower(), value
        except (ValueError, IndexError, UnicodeDecodeError):
            return None
    match = re.fullmatch(r'(\d{1,3})\s+([A-Za-z0-9]+)\s+"([^"]*)"', text)
    if not match:
        match = re.fullmatch(r"(\d{1,3})\s+([A-Za-z0-9]+)\s+(\S+)", text)
    if not match:
        return None
    flags = int(match.group(1))
    if flags > 255:
        return None
    return flags, match.group(2).lower(), match.group(3)


def evaluate_caa(records, domain):
    """Grade CAA records at the domain. None = lookup failed."""
    if records is None:
        return []
    if not records:
        return [Finding("dns-caa-missing", "No CAA record", "low",
                        f"No CAA records at {domain}; any public CA may issue certificates "
                        "for this domain.",
                        "Publish CAA records naming the CAs allowed to issue, e.g. "
                        '0 issue "letsencrypt.org".')]
    out = []
    parsed = [parse_caa_record(r) for r in records]
    if any(p is None for p in parsed):
        bad = [r for r, p in zip(records, parsed) if p is None]
        out.append(Finding("dns-caa-malformed", "CAA record could not be parsed", "low",
                           "Unparseable CAA record(s): " + "; ".join(bad),
                           'Use presentation format, e.g. 0 issue "letsencrypt.org".'))
    tags = {p[1] for p in parsed if p}
    if tags and not ({"issue", "issuewild"} & tags):
        out.append(Finding("dns-caa-no-issue", "CAA records do not restrict issuance", "low",
                           f"CAA tags present: {', '.join(sorted(tags))}; without issue/issuewild "
                           "no CA is restricted.",
                           "Add an issue record naming the CAs allowed to issue."))
    return out


def check_dns(hostname, timeout=5, endpoint=DEFAULT_DOH_URL, query=None):
    """Run SPF/DMARC/CAA checks for a hostname. Returns (findings, info).
    `query(name, record_type) -> list[str]` is injectable for tests; the
    default performs DoH queries. Individual lookup failures are recorded
    in info["errors"] and surfaced as one info finding; they never raise."""
    domain = registrable_domain_guess(hostname)
    if domain is None:
        return [], {"skipped": f"no registrable domain for host {hostname!r} "
                                "(IP literal, localhost, or invalid name)"}
    if query is None:
        def query(name, record_type):
            return doh_query(name, record_type, endpoint=endpoint, timeout=timeout)
    jobs = [("spf", domain, "TXT", evaluate_spf),
            ("dmarc", f"_dmarc.{domain}", "TXT", evaluate_dmarc),
            ("caa", domain, "CAA", evaluate_caa)]
    findings, info = [], {"domain": domain, "hostname": hostname, "errors": {}}
    for key, name, record_type, evaluate in jobs:
        try:
            records = query(name, record_type)
        except Exception as e:  # a DNS failure must not sink the whole scan
            records = None
            info["errors"][key] = str(e)
        info[key] = records
        findings += evaluate(records, domain)
    if info["errors"]:
        failed = ", ".join(sorted(info["errors"]))
        findings.append(Finding(
            "dns-lookup-failed", "Some DNS checks could not be completed", "info",
            f"Lookup failed for: {failed} ({'; '.join(info['errors'].values())}). "
            "Those records were not graded; absence is not claimed.",
            "Re-run when DNS-over-HTTPS is reachable, or check the records manually."))
    return findings, info
