"""SentinelScope - authorized web security posture scanner."""
__version__ = "1.5.0"
# Version of the JSON report shape (the "schema_version" field in --json
# output and monitor baseline files). Reports written before 1.5.0 have
# no such field and are treated as schema 1 when read back (--diff /
# --monitor); a report claiming a newer schema is refused rather than
# silently misread.
SCHEMA_VERSION = 1
