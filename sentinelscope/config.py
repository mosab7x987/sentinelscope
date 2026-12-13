"""Optional TOML config file (--config) for the common scan options.

Flat keys only, mirroring the CLI option names with underscores:

    urls = ["https://example.com/", "https://example.com/login"]
    fail_on = "high"
    max_urls = 20
    concurrency = 4
    timeout = 10
    max_body_bytes = 262144
    no_dns = false
    json = "report.json"

Precedence is CLI flag > config value > built-in default, resolved in
cli.py. Validation is strict on purpose: an unknown key, a wrong type,
or an out-of-range value is an error (exit 2), never silently ignored --
a typo'd `fail_on` that quietly did nothing would defeat CI gating.

`i_am_authorized` is deliberately NOT a config key: confirming you may
test the target stays an explicit per-run CLI flag.

Parsing uses tomllib from the standard library, which needs Python
3.11+; on 3.10 --config fails with a clear message and everything else
keeps working.
"""
from __future__ import annotations

from .findings import SEVERITY_ORDER
from .scanner import (CONCURRENCY_HARD, MAX_BODY_HARD, MAX_BODY_MIN,
                      MAX_URLS_HARD, TIMEOUT_MAX)

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None

# key -> kind: "urls" (list of strings), "str", "bool", or ("int", lo, hi)
_KEYS = {
    "urls": "urls",
    "sitemap": "str",
    "max_urls": ("int", 1, MAX_URLS_HARD),
    "timeout": "timeout",
    "max_body_bytes": ("int", MAX_BODY_MIN, MAX_BODY_HARD),
    "concurrency": ("int", 1, CONCURRENCY_HARD),
    "fail_on": "severity",
    "html": "str",
    "json": "str",
    "sarif": "str",
    "badge": "str",
    "badge_label": "str",
    "diff": "str",
    "monitor": "str",
    "alert": "str",
    "doh_url": "str",
    "no_tls": "bool",
    "no_dns": "bool",
    "no_cors_probe": "bool",
}

CONFIG_KEYS = frozenset(_KEYS)


def _validate(path, key, value):
    kind = _KEYS[key]
    where = f"--config file {path}: key {key!r}"
    if kind == "urls":
        if not isinstance(value, list) or not value or \
                not all(isinstance(u, str) and u.strip() for u in value):
            raise ValueError(f"{where} must be a non-empty list of URL strings")
    elif kind == "str":
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{where} must be a non-empty string")
    elif kind == "bool":
        if not isinstance(value, bool):
            raise ValueError(f"{where} must be true or false")
    elif kind == "timeout":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{where} must be a number of seconds")
        if not 0 < value <= TIMEOUT_MAX:
            raise ValueError(f"{where} must be in (0, {TIMEOUT_MAX}] "
                             f"seconds, got {value}")
    elif kind == "severity":
        if value not in SEVERITY_ORDER:
            raise ValueError(f"{where} must be one of "
                             f"{'|'.join(SEVERITY_ORDER)}, got {value!r}")
    else:  # ("int", lo, hi); bool is an int subclass, reject it first
        _tag, lo, hi = kind
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{where} must be an integer")
        if not lo <= value <= hi:
            raise ValueError(f"{where} must be between {lo} and {hi}, "
                             f"got {value}")
    return value


def load_config(path):
    """Read and strictly validate a TOML config file. Returns a dict of
    option name -> value (only the keys present). Raises ValueError with
    a user-facing message on any problem."""
    if tomllib is None:
        raise ValueError("--config needs Python 3.11+ (tomllib is not in "
                         "the 3.10 standard library); pass the options as "
                         "CLI flags instead")
    try:
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
    except OSError as e:
        raise ValueError(f"cannot read --config file {path}: {e}") from e
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"--config file {path} is not valid TOML: {e}") from e
    unknown = sorted(set(data) - CONFIG_KEYS)
    if unknown:
        hint = ("; i_am_authorized cannot be set in a config file, pass "
                "--i-am-authorized on the command line"
                if "i_am_authorized" in unknown else "")
        raise ValueError(f"--config file {path}: unknown key(s) "
                         f"{', '.join(unknown)} (known keys: "
                         f"{', '.join(sorted(CONFIG_KEYS))}){hint}")
    return {key: _validate(path, key, value) for key, value in data.items()}
