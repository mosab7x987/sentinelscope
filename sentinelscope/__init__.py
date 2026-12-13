"""SentinelScope - authorized web security posture scanner."""
__version__ = "1.6.0"
# Version of the JSON report shape (the "schema_version" field in --json
# output and monitor baseline files). Reports written before 1.5.0 have
# no such field and are treated as schema 1 when read back (--diff /
# --monitor); a report claiming a newer schema is refused rather than
# silently misread. The confidence fields added in 1.6.0 are additive
# within schema 1: old reports without them still load (their findings
# normalize to needs-review), and old readers simply ignore the fields.
SCHEMA_VERSION = 1
