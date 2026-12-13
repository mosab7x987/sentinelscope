"""Deeper TLS leaf-certificate analysis using only the standard library.

ssl's getpeercert() dict exposes subject/issuer/validity/SANs but not the
signature algorithm or public-key type/strength. Those are read here from
the DER bytes (getpeercert(binary_form=True)) with a small, strict ASN.1
DER reader written for this purpose -- no third-party X.509 library.

Honest limits:
- Only the leaf certificate is analyzed. The stdlib SSLSocket API does not
  expose the presented chain on Python < 3.13, so intermediate/root
  certificates, chain length, and path validation cannot be audited here;
  analyze_chain() grades a list of DER certificates when a caller has one
  (and check_tls uses get_verified_chain() opportunistically if present).
- Signature verification, revocation (OCSP/CRL), and CT logging are not
  checked. The handshake itself already verified the chain and hostname
  against the system trust store before any of this runs, so a hostname
  mismatch finding is reachable mainly through the pure API.
- Parsing is defensive: malformed DER yields a parse error in the info
  dict, never an exception escaping into a scan.
"""
from __future__ import annotations
import ipaddress
from datetime import datetime, timezone

from .findings import Finding

_SIGNATURE_ALGORITHMS = {
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.2": "dsa-with-sha256",
}
_WEAK_SIGNATURE_OIDS = {"1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5",
                        "1.2.840.10045.4.1"}  # MD5 / SHA-1 signatures
_KEY_ALGORITHMS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10040.4.1": "DSA",
}
_EC_CURVES = {
    "1.2.840.10045.3.1.1": ("P-192", 192),
    "1.3.132.0.33": ("P-224", 224),
    "1.2.840.10045.3.1.7": ("P-256", 256),
    "1.3.132.0.34": ("P-384", 384),
    "1.3.132.0.35": ("P-521", 521),
    "1.3.132.0.10": ("secp256k1", 256),
}
_NAME_ATTRIBUTES = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
    "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "serialNumber",
    "0.9.2342.19200300.100.1.25": "DC",
}
_MAX_VALIDITY_DAYS = 398  # CA/B Forum maximum for public TLS certificates


class DerError(ValueError):
    pass


def _read_tlv(data, offset):
    """Read one DER TLV. Returns (tag_class, constructed, tag, content,
    next_offset) where content is the raw content octets."""
    if offset >= len(data):
        raise DerError("unexpected end of data")
    first = data[offset]; offset += 1
    tag_class, constructed, tag = first >> 6, bool(first & 0x20), first & 0x1F
    if tag == 0x1F:  # multi-byte tag number
        tag = 0
        while True:
            if offset >= len(data):
                raise DerError("truncated tag")
            byte = data[offset]; offset += 1
            tag = (tag << 7) | (byte & 0x7F)
            if not byte & 0x80:
                break
    if offset >= len(data):
        raise DerError("missing length")
    length_byte = data[offset]; offset += 1
    if length_byte & 0x80:
        count = length_byte & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise DerError("invalid long-form length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    else:
        length = length_byte
    end = offset + length
    if end > len(data):
        raise DerError("content overruns buffer")
    return tag_class, constructed, tag, data[offset:end], end


def _children(content):
    """Split constructed content into [(tag_class, constructed, tag, content)]."""
    out, offset = [], 0
    while offset < len(content):
        tag_class, constructed, tag, child, offset = _read_tlv(content, offset)
        out.append((tag_class, constructed, tag, child))
    return out


def _expect(node, tag, what):
    if node[0] != 0 or node[2] != tag:
        raise DerError(f"expected {what} (tag {tag}), got class {node[0]} tag {node[2]}")
    return node[3]


def _decode_oid(content):
    if not content:
        raise DerError("empty OID")
    arcs = [content[0] // 40, content[0] % 40]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value); value = 0
    if content[-1] & 0x80:
        raise DerError("truncated OID arc")
    return ".".join(str(a) for a in arcs)


def _decode_string(tag, content):
    if tag == 30:  # BMPString
        return content.decode("utf-16-be", "replace")
    if tag == 28:  # UniversalString
        return content.decode("utf-32-be", "replace")
    return content.decode("utf-8", "replace")  # UTF8/Printable/IA5/Teletex approx.


def _parse_name(content):
    """RDNSequence -> (display string, {attribute: value})."""
    attrs, parts = {}, []
    for _cls, _cons, tag, rdn in _children(content):
        if tag != 17:  # SET
            continue
        for _c, _k, _t, atv in _children(rdn):
            pair = _children(atv)
            if len(pair) != 2:
                continue
            oid = _decode_oid(_expect(pair[0], 6, "attribute OID"))
            value = _decode_string(pair[1][2], pair[1][3])
            label = _NAME_ATTRIBUTES.get(oid, oid)
            attrs.setdefault(label, value)
            parts.append(f"{label}={value}")
    return ", ".join(parts), attrs


def _parse_time(tag, content):
    text = content.decode("ascii", "replace").strip()
    try:
        if tag == 23:  # UTCTime YYMMDDHHMMSSZ (years 50-99 are 19xx)
            year = int(text[:2])
            year += 2000 if year < 50 else 1900
            return datetime(year, int(text[2:4]), int(text[4:6]), int(text[6:8]),
                            int(text[8:10]), int(text[10:12]), tzinfo=timezone.utc)
        # GeneralizedTime YYYYMMDDHHMMSSZ
        return datetime(int(text[:4]), int(text[4:6]), int(text[6:8]),
                        int(text[8:10]), int(text[10:12]), int(text[12:14]),
                        tzinfo=timezone.utc)
    except (ValueError, IndexError) as e:
        raise DerError(f"unparseable validity time {text!r}") from e


def _parse_san(content):
    """SubjectAltName extension value (OCTET STRING wrapping a SEQUENCE)."""
    dns_names, ip_addresses = [], []
    sequence = _children(content)
    if len(sequence) != 1:
        return dns_names, ip_addresses
    for tag_class, _cons, tag, value in _children(_expect(sequence[0], 16, "SAN sequence")):
        if tag_class != 2:
            continue
        if tag == 2:  # dNSName IA5String
            dns_names.append(value.decode("ascii", "replace"))
        elif tag == 7:  # iPAddress
            try:
                ip_addresses.append(str(ipaddress.ip_address(value)))
            except ValueError:
                pass
    return dns_names, ip_addresses


def _parse_spki(content):
    """SubjectPublicKeyInfo -> public-key info dict."""
    parts = _children(content)
    if len(parts) != 2:
        raise DerError("malformed subjectPublicKeyInfo")
    algorithm = _children(_expect(parts[0], 16, "algorithm sequence"))
    oid = _decode_oid(_expect(algorithm[0], 6, "key algorithm OID"))
    info = {"algorithm": _KEY_ALGORITHMS.get(oid, oid), "algorithm_oid": oid}
    bit_string = _expect(parts[1], 3, "subjectPublicKey BIT STRING")
    if oid in ("1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10") and len(bit_string) > 1:
        try:  # RSAPublicKey ::= SEQUENCE { modulus INTEGER, exponent INTEGER }
            key_parts = _children(_expect(_children(bit_string[1:])[0], 16, "RSA key"))
            modulus = int.from_bytes(_expect(key_parts[0], 2, "RSA modulus"), "big")
            info["rsa_bits"] = modulus.bit_length()
        except (DerError, IndexError):
            pass
    elif oid == "1.2.840.10045.2.1" and len(algorithm) > 1 and algorithm[1][2] == 6:
        curve_oid = _decode_oid(algorithm[1][3])
        name, bits = _EC_CURVES.get(curve_oid, (curve_oid, None))
        info["ec_curve"] = name
        if bits:
            info["ec_bits"] = bits
    return info


def parse_der_certificate(der):
    """Parse a DER X.509 certificate into a JSON-serializable info dict.
    Raises DerError on malformed input."""
    if not der:
        raise DerError("empty certificate")
    _cls, _cons, tag, content, end = _read_tlv(der, 0)
    if tag != 16 or end != len(der):
        raise DerError("certificate is not a single SEQUENCE")
    top = _children(content)
    if len(top) != 3:
        raise DerError("certificate must have tbsCertificate, algorithm, signature")
    signature_oid = _decode_oid(_expect(_children(_expect(top[1], 16, "signature algorithm"))[0],
                                         6, "signature OID"))
    tbs = _children(_expect(top[0], 16, "tbsCertificate"))
    index = 0
    version = 1
    if tbs and tbs[0][0] == 2 and tbs[0][2] == 0:  # [0] EXPLICIT version
        inner = _children(tbs[0][3])
        if inner:
            version = int.from_bytes(_expect(inner[0], 2, "version"), "big") + 1
        index = 1
    # serial, signature, issuer, validity, subject, spki, [1]/[2] ids, [3] extensions
    serial = int.from_bytes(_expect(tbs[index], 2, "serialNumber"), "big")
    issuer, issuer_attrs = _parse_name(_expect(tbs[index + 2], 16, "issuer"))
    validity = _children(_expect(tbs[index + 3], 16, "validity"))
    not_before = _parse_time(validity[0][2], validity[0][3])
    not_after = _parse_time(validity[1][2], validity[1][3])
    subject, subject_attrs = _parse_name(_expect(tbs[index + 4], 16, "subject"))
    public_key = _parse_spki(_expect(tbs[index + 5], 16, "subjectPublicKeyInfo"))
    san_dns, san_ips, extension_oids, is_ca = [], [], [], None
    for tag_class, _cons, ext_tag, ext_content in tbs[index + 6:]:
        if tag_class != 2 or ext_tag != 3:  # [3] EXPLICIT extensions
            continue
        for _c, _k, _t, extension in _children(_expect(_children(ext_content)[0],
                                                        16, "extensions sequence")):
            fields = _children(extension)
            if len(fields) < 2:
                continue
            oid = _decode_oid(_expect(fields[0], 6, "extension OID"))
            extension_oids.append(oid)
            value = _expect(fields[-1], 4, "extension value OCTET STRING")
            if oid == "2.5.29.17":
                san_dns, san_ips = _parse_san(value)
            elif oid == "2.5.29.19":  # basicConstraints
                inner = _children(_expect(_children(value)[0], 16, "basicConstraints"))
                is_ca = bool(inner and inner[0][2] == 1 and inner[0][3] != b"\x00")
    return {
        "subject": subject, "subject_attrs": subject_attrs,
        "issuer": issuer, "issuer_attrs": issuer_attrs,
        "san_dns": san_dns, "san_ips": san_ips,
        "not_before": not_before.isoformat(), "not_after": not_after.isoformat(),
        "validity_days": (not_after - not_before).days,
        "serial": format(serial, "x"), "version": version,
        "signature_algorithm": _SIGNATURE_ALGORITHMS.get(signature_oid, signature_oid),
        "signature_algorithm_oid": signature_oid,
        "public_key": public_key,
        "extensions": extension_oids, "is_ca": is_ca,
        "self_issued": subject == issuer and bool(subject),
    }


def hostname_matches(pattern, hostname):
    """RFC 6125 matching: exact, or a single left-most wildcard label
    (*.example.com matches www.example.com, not example.com or a.b.example.com)."""
    if not pattern or not hostname:
        return False
    pattern = pattern.strip().rstrip(".").lower()
    hostname = hostname.strip().rstrip(".").lower()
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        if not hostname.endswith(suffix):
            return False
        leftmost = hostname[:-len(suffix)]
        return bool(leftmost) and "." not in leftmost
    return pattern == hostname


def _info_from_dict(cert):
    """Normalize an ssl getpeercert() dict into the parse_der_certificate shape
    (without signature/key details, which the dict does not carry)."""
    def flatten(name):
        attrs, parts = {}, []
        for rdn in name or ():
            for key, value in rdn:
                label = {"commonName": "CN", "organizationName": "O",
                         "organizationalUnitName": "OU", "countryName": "C",
                         "localityName": "L", "stateOrProvinceName": "ST"}.get(key, key)
                attrs.setdefault(label, value)
                parts.append(f"{label}={value}")
        return ", ".join(parts), attrs
    subject, subject_attrs = flatten(cert.get("subject"))
    issuer, issuer_attrs = flatten(cert.get("issuer"))
    san_dns = [v for kind, v in cert.get("subjectAltName") or () if kind == "DNS"]
    san_ips = [v for kind, v in cert.get("subjectAltName") or () if kind == "IP Address"]
    return {"subject": subject, "subject_attrs": subject_attrs,
            "issuer": issuer, "issuer_attrs": issuer_attrs,
            "san_dns": san_dns, "san_ips": san_ips,
            "not_before": cert.get("notBefore"), "not_after": cert.get("notAfter"),
            "serial": cert.get("serialNumber"), "version": cert.get("version"),
            "signature_algorithm": None, "public_key": {},
            "self_issued": bool(subject) and subject == issuer}


def analyze_certificate(cert=None, der=None, hostname=None, now=None):
    """Grade a leaf certificate from a getpeercert() dict and/or DER bytes.
    Returns (findings, info). Pure and offline: fabricated dicts/DER in
    tests, real bytes in check_tls. Expiry itself is graded by
    scanner.evaluate_tls(); this adds SAN/hostname, validity length,
    signature algorithm, and key strength."""
    info, findings = {}, []
    if der:
        try:
            info = parse_der_certificate(der)
        except DerError as e:
            info = {"parse_error": str(e)}
    if cert and not info.get("subject"):
        dict_info = _info_from_dict(cert)
        for key, value in dict_info.items():
            info.setdefault(key, value)
    if not info:
        return findings, info
    san_dns = info.get("san_dns") or []
    san_ips = info.get("san_ips") or []
    if hostname:
        try:
            ipaddress.ip_address(hostname)
            matched = hostname in san_ips
            candidates = san_ips
        except ValueError:
            matched = any(hostname_matches(name, hostname) for name in san_dns)
            candidates = san_dns
        info["hostname"] = hostname
        info["hostname_match"] = matched
        info["matched_san"] = next(
            (name for name in candidates
             if name == hostname or hostname_matches(name, hostname)), None)
        if not san_dns and not san_ips:
            findings.append(Finding(
                "tls-san-missing", "Certificate has no Subject Alternative Names", "medium",
                f"Subject {info.get('subject') or '(empty)'} carries no SAN extension; "
                "modern browsers ignore the CN and reject such certificates.",
                "Reissue with SANs covering every hostname the certificate serves."))
        elif not matched:
            findings.append(Finding(
                "tls-hostname-mismatch", "Certificate does not cover this hostname", "high",
                f"{hostname} is not covered by SANs: {', '.join(candidates) or '(none for this name type)'}.",
                "Reissue the certificate with a SAN for this hostname."))
    days = info.get("validity_days")
    if isinstance(days, int) and days > _MAX_VALIDITY_DAYS:
        findings.append(Finding(
            "tls-long-validity", "Certificate validity period is long", "low",
            f"Valid for {days} days; public CAs are capped at {_MAX_VALIDITY_DAYS} days, "
            "so this is either an old or a privately-issued certificate. Long-lived "
            "certificates stay trusted long after a key compromise.",
            "Use short-lived certificates with automated renewal."))
    if info.get("signature_algorithm_oid") in _WEAK_SIGNATURE_OIDS:
        findings.append(Finding(
            "tls-weak-signature", "Certificate uses a weak signature algorithm", "high",
            f"Signed with {info['signature_algorithm']}; MD5/SHA-1 signatures are "
            "collision-prone and rejected by modern browsers.",
            "Reissue with SHA-256 or stronger."))
    key = info.get("public_key") or {}
    rsa_bits = key.get("rsa_bits")
    if rsa_bits and rsa_bits < 2048:
        findings.append(Finding(
            "tls-weak-key", "Certificate RSA key is too small", "high",
            f"RSA key is {rsa_bits} bits; 2048 is the current minimum baseline.",
            "Reissue with an RSA 2048+ or ECDSA P-256+ key."))
    ec_bits = key.get("ec_bits")
    if ec_bits and ec_bits < 256:
        findings.append(Finding(
            "tls-weak-key", "Certificate EC key is too small", "high",
            f"EC curve {key.get('ec_curve')} is {ec_bits} bits; P-256 is the baseline.",
            "Reissue with ECDSA P-256+ or RSA 2048+."))
    return findings, info


def analyze_chain(ders):
    """Grade a presented chain (leaf first) when DER bytes are available.
    Checks issuer/subject linkage between consecutive certificates; does
    not verify signatures. Returns (findings, info)."""
    infos, findings = [], []
    for der in ders or []:
        try:
            infos.append(parse_der_certificate(der))
        except DerError as e:
            infos.append({"parse_error": str(e)})
    for i in range(len(infos) - 1):
        leaf, issuer = infos[i], infos[i + 1]
        if leaf.get("issuer") and issuer.get("subject") \
                and leaf["issuer"] != issuer["subject"]:
            findings.append(Finding(
                "tls-chain-broken", "Certificate chain linkage is broken", "medium",
                f"Certificate {i} was issued by {leaf['issuer']} but the next "
                f"certificate in the chain is {issuer['subject']}.",
                "Serve the full chain in order: leaf, intermediates, (root optional)."))
    info = {"length": len(infos),
            "subjects": [i.get("subject") for i in infos],
            "issuers": [i.get("issuer") for i in infos]}
    if infos and infos[-1].get("self_issued"):
        info["root_self_issued"] = True
    return findings, info
