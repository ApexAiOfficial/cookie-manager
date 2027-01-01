#!/usr/bin/env python3
"""
Cookie Manager 2.1.3
====================

Safely inspect, edit, export, import, and replay cookies from browsers you
control. Browser extraction is provided by ``browser-cookie3``; HTTP replay is
provided by ``requests``.

Browser extraction is always explicit: choose ``--browser`` or provide an
explicit cookie database. Running the CLI with no arguments only shows help.
This tool never writes cookies into browser profile databases. Exported cookies
can grant account access while valid, so treat every export like a credential.

Examples
--------
Export Firefox cookies for a site::

    cookie-manager --browser firefox --domain example.com \
        --export-json backup.json

Export from another supported browser::

    cookie-manager --browser chrome --domain example.com --list
    cookie-manager --browser brave --domain example.com --list

Load a Firefox-compatible cookie database::

    cookie-manager --cookie-file /path/to/profile/cookies.sqlite \
        --domain example.com --edit

Replay a saved session::

    cookie-manager --load-json backup.json \
        --url https://example.com/account

Requirements
------------
Python 3.9+

Install the project with::

    python -m pip install .
"""

from __future__ import annotations

import argparse
import getpass
import inspect
import ipaddress
import json
import math
import os
import re
import shlex
import sqlite3
import stat
import sys
import tempfile
import time
from collections import OrderedDict
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.cookiejar import Cookie, CookieJar, DefaultCookiePolicy
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence
from urllib.parse import urlsplit
from urllib.request import Request as UrlRequest

APP_NAME = "Cookie Manager"
VERSION = "2.1.3"
JSON_FORMAT = "cookie-manager"
JSON_FORMAT_VERSION = 2
DEFAULT_TIMEOUT = 20.0
DEFAULT_PREVIEW_BYTES = 800
MAX_IMPORT_BYTES = 64 * 1024 * 1024
MAX_COOKIE_RECORDS = 100_000
MAX_COOKIE_EXPIRY = 253_402_300_799  # 9999-12-31 23:59:59 UTC

# browser-cookie3 loaders that read a Firefox ``moz_cookies`` table, with the class
# that locates the default profile for each of them.
FIREFOX_LOADER_CLASSES = {"firefox": "Firefox", "librewolf": "LibreWolf"}
# Firefox 142 raised the cookie database schema to 16 and multiplied every stored
# expiry by 1000: seconds up to schema 15, milliseconds from schema 16. See
# netwerk/cookie/CookiePersistentStorage.cpp, commit 5869af852cd2 (2025-06-24,
# bug 1972757). browser-cookie3 0.20.1 returns the stored number unchanged.
FIREFOX_MILLISECOND_EXPIRY_SCHEMA = 16

BROWSER_NAMES = (
    "chrome",
    "chromium",
    "firefox",
    "edge",
    "opera",
    "opera_gx",
    "brave",
    "vivaldi",
    "librewolf",
    "arc",
    "safari",
    "lynx",
    "w3m",
)

AUTH_COOKIE_RE = re.compile(
    r"(?:^|[_\-.])(?:session|sess|auth|token|access|refresh|sid|jwt|login|sso|user)(?:$|[_\-.])",
    re.IGNORECASE,
)
# browser-cookie3 raises one of these when a Chromium-based browser on Windows has
# encrypted a cookie with a key that only the browser itself can use.
WINDOWS_DECRYPTION_ERRORS = (
    "Unable to get key for cookie decryption",
    "Failed to decrypt the cipher text with DPAPI",
)
TEXT_CONTENT_TYPES = (
    "text/",
    "application/json",
    "application/xml",
    "application/xhtml+xml",
    "application/javascript",
    "application/x-javascript",
)
FORBIDDEN_CUSTOM_HEADERS = {"authorization", "cookie", "host", "content-length"}
TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class CookieManagerError(Exception):
    """Base class for user-facing operational errors."""


class UsageError(CookieManagerError):
    """Raised for invalid CLI option combinations or missing source selection."""


class ValidationError(CookieManagerError):
    """Raised when imported or edited cookie data is invalid."""


class CancelledError(CookieManagerError):
    """Raised when the user cancels an operation."""


@dataclass
class CookieRecord:
    """Portable cookie representation with round-trip metadata.

    ``nameless`` marks a cookie that was set without a name. Following the Netscape
    file convention its content is kept in ``name`` and ``value`` stays empty, so the
    content is a credential and ``display_name`` has to be used for output.
    """

    name: str
    value: str
    domain: str
    path: str = "/"
    secure: bool = False
    expires: Optional[int] = None
    httponly: bool = False
    host_only: bool = True
    rest: dict[str, Any] = field(default_factory=dict)
    nameless: bool = False

    def __post_init__(self) -> None:
        self.nameless = _coerce_bool(self.nameless, "nameless")
        self.name = _normalize_name(self.name, nameless=self.nameless)
        self.value = _normalize_value(self.value)
        if self.nameless and self.value:
            raise ValidationError("A nameless cookie cannot also have a separate value")
        self.host_only = _coerce_bool(self.host_only, "host_only")
        self.domain = _normalize_cookie_domain(self.domain, self.host_only)
        self.path = _normalize_path(self.path)
        self.secure = _coerce_bool(self.secure, "secure")
        self.httponly = _coerce_bool(self.httponly, "httponly")
        self.expires = _normalize_expiry(self.expires)
        self.rest = _normalize_rest(self.rest)

        if self.httponly:
            self.rest["HTTPOnly"] = ""
        else:
            for key in list(self.rest):
                if key.lower() == "httponly":
                    del self.rest[key]

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(name={self.display_name()!r}, "
            f"value={redact_value(self.value)!r}, domain={self.domain!r}, "
            f"path={self.path!r}, secure={self.secure!r}, expires={self.expires!r}, "
            f"httponly={self.httponly!r}, host_only={self.host_only!r}, "
            f"rest={self.rest!r}, nameless={self.nameless!r})"
        )

    def display_name(self, show: bool = False) -> str:
        """Return the name for output, hiding the content of a nameless cookie."""
        if self.nameless and not show:
            return _redacted_nameless(self.name)
        return self.name

    @classmethod
    def from_cookie(cls, cookie: Cookie) -> "CookieRecord":
        rest = dict(getattr(cookie, "_rest", {}) or {})
        httponly = _cookie_is_httponly(cookie, rest)
        domain_specified = bool(
            getattr(cookie, "domain_specified", str(cookie.domain).startswith("."))
        )
        return cls(
            name=cookie.name,
            value="" if cookie.value is None else cookie.value,
            domain=cookie.domain,
            path=cookie.path or "/",
            secure=bool(cookie.secure),
            expires=cookie.expires,
            httponly=httponly,
            host_only=not domain_specified,
            rest=rest,
        )

    @classmethod
    def from_mapping(
        cls,
        raw: Mapping[str, Any],
        *,
        legacy_zero_is_session: bool = False,
    ) -> "CookieRecord":
        if not isinstance(raw, Mapping):
            raise ValidationError("Each cookie must be a JSON object")

        missing = [key for key in ("name", "value", "domain") if key not in raw]
        if missing:
            raise ValidationError(f"Cookie is missing required field(s): {', '.join(missing)}")

        rest = raw.get("rest") or {}
        httponly = raw.get("httponly")
        if httponly is None and isinstance(rest, Mapping):
            httponly = _mapping_httponly_value(rest)

        domain = str(raw["domain"])
        if "host_only" in raw:
            host_only = _coerce_bool(raw["host_only"], "host_only")
        elif "domain_specified" in raw:
            host_only = not _coerce_bool(raw["domain_specified"], "domain_specified")
        else:
            host_only = not domain.startswith(".")

        expires = raw.get("expires")
        if legacy_zero_is_session and expires in (0, 0.0, "0"):
            expires = None

        return cls(
            name=raw["name"],
            value=raw["value"],
            domain=domain,
            path=raw.get("path", "/"),
            secure=raw.get("secure", False),
            expires=expires,
            httponly=False if httponly is None else httponly,
            host_only=host_only,
            rest=dict(rest) if isinstance(rest, Mapping) else {},
            nameless=raw.get("nameless", False),
        )

    @property
    def identity(self) -> tuple[str, str, str, bool]:
        # The content of a nameless cookie is stored in ``name`` but is not a name.
        return (self.name, self.domain.lower(), self.path, self.nameless)

    def is_expired(self, now: Optional[float] = None) -> bool:
        return self.expires is not None and self.expires <= int(now or time.time())

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "name": self.name,
            "value": self.value,
            "domain": self.domain,
            "path": self.path,
            "secure": self.secure,
            "expires": self.expires,
            "httponly": self.httponly,
            "host_only": self.host_only,
        }
        extra_rest = {
            key: value
            for key, value in self.rest.items()
            if key.lower() != "httponly"
        }
        if extra_rest:
            result["rest"] = extra_rest
        if self.nameless:
            result["nameless"] = True
        return result

    def to_cookie(self) -> Cookie:
        rest = dict(self.rest)
        if self.httponly:
            rest["HTTPOnly"] = ""

        return Cookie(
            version=0,
            name=self.name,
            # http.cookiejar sends a cookie without "=" when its value is None.
            value=None if self.nameless else self.value,
            port=None,
            port_specified=False,
            domain=self.domain,
            domain_specified=not self.host_only,
            domain_initial_dot=(not self.host_only and self.domain.startswith(".")),
            path=self.path,
            path_specified=True,
            secure=self.secure,
            expires=self.expires,
            discard=self.expires is None,
            comment=None,
            comment_url=None,
            rest=rest,
            rfc2109=False,
        )


def _redacted_nameless(content: str) -> str:
    return f"<nameless, {len(content)} chars>"


def _normalize_name(value: Any, *, nameless: bool = False) -> str:
    name = str(value)
    if not name:
        raise ValidationError("Cookie name cannot be empty")
    if not TOKEN_RE.fullmatch(name):
        if nameless:
            raise ValidationError("Nameless cookie has unsupported characters in its content")
        raise ValidationError(f"Invalid cookie name: {name!r}")
    return name


def _normalize_value(value: Any) -> str:
    if value is None:
        return ""
    text = str(value)
    if any(ch in text for ch in "\r\n"):
        raise ValidationError("Cookie values cannot contain CR or LF characters")
    return text


def _normalize_cookie_domain(value: Any, host_only: bool) -> str:
    domain = str(value).strip().lower()
    if not domain:
        raise ValidationError("Cookie domain cannot be empty")
    if "://" in domain or any(ch in domain for ch in "/\t\r\n "):
        raise ValidationError(f"Invalid cookie domain: {domain!r}")

    bare = domain.lstrip(".").rstrip(".")
    if not bare:
        raise ValidationError(f"Invalid cookie domain: {domain!r}")

    try:
        address = ipaddress.ip_address(bare)
    except ValueError:
        address = None

    if address is not None:
        if not host_only:
            raise ValidationError("Cookies for IP addresses must be host-only")
        return str(address)

    if ":" in bare:
        raise ValidationError(f"Invalid cookie domain: {domain!r}")

    # Normalize internationalized DNS names while leaving localhost-style
    # development names usable.
    try:
        bare = bare.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValidationError(f"Invalid cookie domain: {domain!r}") from exc

    if host_only:
        return bare
    return "." + bare


def _normalize_path(value: Any) -> str:
    path = "/" if value in (None, "") else str(value)
    if any(ch in path for ch in "\t\r\n"):
        raise ValidationError("Cookie path cannot contain tabs or line breaks")
    if not path.startswith("/"):
        raise ValidationError(f"Cookie path must begin with '/': {path!r}")
    return path


def _normalize_expiry(value: Any) -> Optional[int]:
    if value in (None, "", "session"):
        return None
    if isinstance(value, bool):
        raise ValidationError("Cookie expiry must be a Unix timestamp or null")
    try:
        expiry = int(float(value))
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValidationError(f"Invalid cookie expiry: {value!r}") from exc
    if expiry < 0:
        raise ValidationError("Cookie expiry cannot be negative")
    if expiry > MAX_COOKIE_EXPIRY:
        raise ValidationError(
            f"Cookie expiry exceeds supported maximum ({MAX_COOKIE_EXPIRY})"
        )
    return expiry


def _normalize_rest(value: Any) -> dict[str, Any]:
    if value in (None, {}):
        return {}
    if not isinstance(value, Mapping):
        raise ValidationError("Cookie 'rest' metadata must be an object")

    normalized: dict[str, Any] = {}
    for key, item in value.items():
        key_text = str(key)
        if not key_text or any(ch in key_text for ch in "\r\n"):
            raise ValidationError("Cookie metadata contains an invalid key")
        if isinstance(item, (str, int, float, bool)) or item is None:
            normalized[key_text] = item
        else:
            normalized[key_text] = str(item)
    return normalized


def _coerce_bool(value: Any, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "yes", "y", "1", "on"}:
            return True
        if lowered in {"false", "no", "n", "0", "off", ""}:
            return False
    raise ValidationError(f"{field_name} must be true or false")


def _mapping_httponly_value(rest: Mapping[str, Any]) -> bool:
    """Interpret HttpOnly metadata from JSON while respecting explicit false values."""
    for key, value in rest.items():
        if str(key).lower() != "httponly":
            continue
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)) and value in (0, 1):
            return bool(value)
        if isinstance(value, str):
            lowered = value.strip().lower()
            if lowered in {"false", "no", "n", "0", "off"}:
                return False
            # http.cookiejar represents a present flag with an empty string.
            return True
        return value is not None
    return False


def _cookie_is_httponly(cookie: Cookie, rest: Mapping[str, Any]) -> bool:
    try:
        if cookie.has_nonstandard_attr("HTTPOnly"):
            return True
    except (AttributeError, KeyError):
        pass
    return any(str(key).lower() == "httponly" for key in rest)


def deduplicate(records: Iterable[CookieRecord]) -> tuple[list[CookieRecord], int]:
    """Deduplicate by RFC cookie identity; the last occurrence wins."""
    items: "OrderedDict[tuple[str, str, str], CookieRecord]" = OrderedDict()
    total = 0
    for record in records:
        total += 1
        if record.identity in items:
            del items[record.identity]
        items[record.identity] = record
    unique = list(items.values())
    return unique, total - len(unique)


def normalize_filter_domain(value: str) -> str:
    raw = value.strip()
    if not raw:
        raise ValidationError("Domain filter cannot be empty")

    # Accept bare IPv4/IPv6 literals without requiring URL brackets.
    literal = raw.strip("[]")
    try:
        return str(ipaddress.ip_address(literal))
    except ValueError:
        pass

    try:
        parsed = urlsplit(raw if "://" in raw else "//" + raw)
        host = parsed.hostname
    except ValueError as exc:
        raise ValidationError(f"Invalid domain filter: {value!r}") from exc

    if not host:
        # A plain domain beginning with a dot may not be recognized as a host.
        host = raw.lstrip(".").split("/", 1)[0]
    if not host:
        raise ValidationError(f"Invalid domain filter: {value!r}")

    host = host.lstrip(".").rstrip(".").lower()
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if ":" in host:
        raise ValidationError(f"Invalid domain filter: {value!r}")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValidationError(f"Invalid domain filter: {value!r}") from exc


def _domain_matches_normalized(record: CookieRecord, target: str, mode: str) -> bool:
    cookie_domain = record.domain.lstrip(".").lower()

    if mode == "scope":
        # Include the requested site scope and its child domains.
        return cookie_domain == target or cookie_domain.endswith("." + target)

    if mode == "host":
        # Include only cookies that could be sent to this exact host.
        if cookie_domain == target:
            return True
        return not record.host_only and target.endswith("." + cookie_domain)

    raise ValidationError(f"Unknown domain mode: {mode}")


def domain_matches(record: CookieRecord, target: str, mode: str) -> bool:
    return _domain_matches_normalized(record, normalize_filter_domain(target), mode)


def filter_by_domain(
    records: Iterable[CookieRecord],
    domain: Optional[str],
    mode: str,
) -> list[CookieRecord]:
    if not domain:
        return list(records)
    target = normalize_filter_domain(domain)
    return [record for record in records if _domain_matches_normalized(record, target, mode)]


def remove_expired(
    records: Iterable[CookieRecord],
    *,
    include_expired: bool,
) -> tuple[list[CookieRecord], int]:
    items = list(records)
    if include_expired:
        return items, 0
    kept = [record for record in items if not record.is_expired()]
    return kept, len(items) - len(kept)


def _import_browser_cookie3() -> Any:
    try:
        import browser_cookie3  # type: ignore
    except ImportError as exc:
        raise CookieManagerError(
            "Browser extraction requires browser-cookie3. Install it with: "
            "python -m pip install browser-cookie3==0.20.1"
        ) from exc
    return browser_cookie3


def _import_requests() -> Any:
    try:
        import requests  # type: ignore
    except ImportError as exc:
        raise CookieManagerError(
            "HTTP replay requires requests. Install it with: "
            "python -m pip install 'requests>=2.31,<3'"
        ) from exc
    return requests


def available_browser_loaders(module: Any) -> dict[str, Any]:
    return {
        name: getattr(module, name, None)
        for name in BROWSER_NAMES
        if callable(getattr(module, name, None))
    }


def _table_names(uri: str) -> set[str]:
    # Do not wait for a lock: a running browser can hold it for as long as it runs.
    with closing(sqlite3.connect(uri, uri=True, timeout=0)) as connection:
        return {
            row[0]
            for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }


def infer_cookie_database_family(path: Path) -> str:
    """Infer Firefox vs Chromium schema without reading cookie values."""
    expanded = path.expanduser()
    if not expanded.is_file():
        raise CookieManagerError(f"Cookie database not found: {expanded}")

    base_uri = expanded.resolve().as_uri()
    try:
        try:
            tables = _table_names(base_uri + "?mode=ro")
        except sqlite3.OperationalError:
            # A running Firefox keeps an exclusive lock on the database. Table names do
            # not change while it runs, so they can be read without taking a lock.
            tables = _table_names(base_uri + "?mode=ro&immutable=1")
    except sqlite3.Error as exc:
        raise CookieManagerError(f"Could not inspect cookie database: {exc}") from exc

    if "moz_cookies" in tables:
        return "firefox"
    if "cookies" in tables:
        return "chromium"
    raise CookieManagerError(
        f"{expanded} is not recognized as a Firefox or Chromium cookie database"
    )


def resolve_browser_name(
    browser: Optional[str],
    cookie_file: Optional[str],
    key_file: Optional[str],
) -> str:
    """Resolve an explicitly selected browser or a safely inferable DB family."""
    if browser:
        return browser.lower()
    if key_file:
        raise UsageError("--key-file requires an explicit --browser")
    if not cookie_file:
        raise UsageError(
            "No cookie source selected. Use --browser, --cookie-file, --load-json, "
            "or --load-netscape."
        )

    family = infer_cookie_database_family(Path(cookie_file))
    if family == "firefox":
        return "firefox"
    raise UsageError(
        "The supplied database is Chromium-based. Specify its browser explicitly, "
        "for example --browser chrome, --browser edge, or --browser brave, so the "
        "correct keyring and decryption settings are used."
    )


def _windows_decryption_hint(browser: str, error: Exception) -> Optional[str]:
    """Explain a failed cookie decryption on Windows, where the usual cause is known."""
    if sys.platform != "win32" or not str(error).startswith(WINDOWS_DECRYPTION_ERRORS):
        return None
    reason = str(error).rstrip(".")
    return (
        f"Could not decrypt {browser} cookies: {reason}. The usual cause on Windows is "
        "App-Bound Encryption: Chrome and Edge 127 and later encrypt cookies so that "
        "other applications cannot decrypt them, and Cookie Manager does not bypass it. "
        "Use --browser firefox, or export the cookies with a tool inside the browser and "
        "open that file with --load-netscape or --load-json."
    )


def _firefox_database_path(module: Any, selected: str) -> Optional[str]:
    """Return the default-profile database that browser-cookie3 would open."""
    browser_class = getattr(module, FIREFOX_LOADER_CLASSES[selected], None)
    if browser_class is None:
        return None
    return getattr(browser_class(), "cookie_file", None)


def _sqlite_user_version(path: Optional[str]) -> Optional[int]:
    """Read ``PRAGMA user_version`` from the file header, without locking the database.

    The SQLite file format stores it as a big-endian integer at byte 60. Reading the
    header works while Firefox holds its lock, and it describes the same main database
    file that browser-cookie3 copies.
    """
    if not path:
        return None
    try:
        with open(path, "rb") as handle:
            header = handle.read(64)
    except OSError:
        return None
    if len(header) < 64 or not header.startswith(b"SQLite format 3\x00"):
        return None
    return int.from_bytes(header[60:64], "big")


def _firefox_expiry_seconds(expires: Any, schema_version: Optional[int]) -> Any:
    """Convert a stored Firefox expiry to whole seconds since the Unix epoch."""
    if isinstance(expires, bool) or not isinstance(expires, (int, float)):
        return expires
    if schema_version:
        in_milliseconds = schema_version >= FIREFOX_MILLISECOND_EXPIRY_SCHEMA
    else:
        # No schema version to go by: a number past the year 9999 in seconds can only
        # be milliseconds.
        in_milliseconds = expires > MAX_COOKIE_EXPIRY
    return int(expires // 1000) if in_milliseconds else expires


def load_browser_records(
    *,
    browser: Optional[str],
    cookie_file: Optional[str],
    key_file: Optional[str],
    domain: Optional[str],
    domain_mode: str,
) -> tuple[list[CookieRecord], str]:
    module = _import_browser_cookie3()
    selected = resolve_browser_name(browser, cookie_file, key_file)
    loaders = available_browser_loaders(module)
    loader = loaders.get(selected)
    if loader is None:
        supported = ", ".join(sorted(loaders))
        raise CookieManagerError(
            f"Browser '{selected}' is unavailable in this browser-cookie3 build. "
            f"Available loaders: {supported}"
        )

    signature = inspect.signature(loader)
    kwargs: dict[str, Any] = {}
    if cookie_file:
        if "cookie_file" not in signature.parameters:
            raise CookieManagerError(f"The {selected} loader does not accept --cookie-file")
        kwargs["cookie_file"] = str(Path(cookie_file).expanduser())
    if key_file:
        if "key_file" not in signature.parameters:
            raise CookieManagerError(f"The {selected} loader does not accept --key-file")
        kwargs["key_file"] = str(Path(key_file).expanduser())

    # browser-cookie3 uses SQL substring matching. Scope mode can still use the
    # requested domain as a performance hint because strict filtering follows.
    # Host mode must load broadly to include parent-domain cookies.
    if "domain_name" in signature.parameters:
        upstream_domain = ""
        if domain and domain_mode == "scope":
            upstream_domain = normalize_filter_domain(domain)
        kwargs["domain_name"] = upstream_domain

    is_firefox = selected in FIREFOX_LOADER_CLASSES
    schema_version: Optional[int] = None
    try:
        if is_firefox:
            if "cookie_file" not in kwargs and "cookie_file" in signature.parameters:
                default_database = _firefox_database_path(module, selected)
                if default_database:
                    kwargs["cookie_file"] = default_database
            schema_version = _sqlite_user_version(kwargs.get("cookie_file"))
        jar = loader(**kwargs)
    except Exception as exc:
        hint = _windows_decryption_hint(selected, exc)
        if hint:
            raise CookieManagerError(hint) from exc
        browser_error = getattr(module, "BrowserCookieError", ())
        if browser_error and isinstance(exc, browser_error):
            raise CookieManagerError(str(exc)) from exc
        raise CookieManagerError(
            f"Could not load {selected} cookies: {exc}. Verify the selected browser, "
            "profile path, browser/keyring permissions, and whether another process "
            "has locked the profile."
        ) from exc

    records: list[CookieRecord] = []
    errors: list[str] = []
    for index, cookie in enumerate(jar):
        if is_firefox:
            cookie.expires = _firefox_expiry_seconds(cookie.expires, schema_version)
        try:
            records.append(CookieRecord.from_cookie(cookie))
        except ValidationError as exc:
            errors.append(f"cookie #{index}: {exc}")

    if errors:
        preview = "; ".join(errors[:3])
        suffix = "" if len(errors) <= 3 else f"; plus {len(errors) - 3} more"
        print(f"Warning: skipped {len(errors)} invalid cookies: {preview}{suffix}", file=sys.stderr)

    source = str(Path(cookie_file).expanduser()) if cookie_file else selected
    return records, source


def _validate_import_file(path: Path, *, label: str) -> Path:
    expanded = path.expanduser()
    try:
        size = expanded.stat().st_size
    except FileNotFoundError as exc:
        raise CookieManagerError(f"{label} file not found: {expanded}") from exc
    except OSError as exc:
        raise CookieManagerError(f"Could not inspect {label} file {expanded}: {exc}") from exc
    if not expanded.is_file():
        raise CookieManagerError(f"{label} path is not a regular file: {expanded}")
    if size > MAX_IMPORT_BYTES:
        limit_mib = MAX_IMPORT_BYTES // (1024 * 1024)
        raise ValidationError(
            f"{label} file is too large ({size} bytes); maximum supported size is "
            f"{limit_mib} MiB"
        )
    return expanded


def _validate_record_count(count: int, *, label: str) -> None:
    if count > MAX_COOKIE_RECORDS:
        raise ValidationError(
            f"{label} contains {count} cookies; maximum supported count is "
            f"{MAX_COOKIE_RECORDS}"
        )


def load_json_records(path: Path) -> list[CookieRecord]:
    expanded = _validate_import_file(path, label="JSON")
    try:
        with expanded.open("r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except json.JSONDecodeError as exc:
        raise CookieManagerError(
            f"Invalid JSON in {path}: line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    except RecursionError as exc:
        raise CookieManagerError(f"Invalid JSON in {path}: nesting is too deep") from exc

    legacy_zero_is_session = False
    if isinstance(payload, list):
        raw_records = payload
        # Legacy bare-list exports used expiry 0 for session cookies. Current bare-list
        # exports use null, so treating zero as legacy session state is backward-safe.
        legacy_zero_is_session = True
    elif isinstance(payload, Mapping):
        raw_records = payload.get("cookies")
        if not isinstance(raw_records, list):
            raise ValidationError("JSON envelope must contain a 'cookies' array")
        format_name = payload.get("format")
        if format_name not in (None, JSON_FORMAT):
            raise ValidationError(f"Unsupported JSON cookie format: {format_name!r}")
        format_version = payload.get("format_version", 1)
        try:
            version_number = int(format_version)
        except (TypeError, ValueError) as exc:
            raise ValidationError("Invalid JSON format_version") from exc
        if version_number < 1:
            raise ValidationError("JSON format_version must be at least 1")
        if version_number > JSON_FORMAT_VERSION:
            raise ValidationError(
                f"JSON format version {version_number} is newer than this tool supports"
            )
        legacy_zero_is_session = version_number <= 1
    else:
        raise ValidationError("JSON root must be a cookie array or Cookie Manager envelope")

    _validate_record_count(len(raw_records), label="JSON import")

    records: list[CookieRecord] = []
    for index, raw in enumerate(raw_records):
        try:
            records.append(
                CookieRecord.from_mapping(
                    raw,
                    legacy_zero_is_session=legacy_zero_is_session,
                )
            )
        except ValidationError as exc:
            raise ValidationError(f"Invalid cookie at index {index}: {exc}") from exc
    return records


def load_netscape_records(path: Path) -> list[CookieRecord]:
    expanded = _validate_import_file(path, label="Netscape cookie")
    try:
        lines = expanded.read_text(encoding="utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise CookieManagerError(f"Cookie file is not valid UTF-8: {expanded}") from exc

    if not lines or not any("Cookie File" in line for line in lines[:3]):
        raise ValidationError(
            f"{expanded} does not look like a Netscape cookie file; expected a "
            "'Netscape HTTP Cookie File' header near the top"
        )

    records: list[CookieRecord] = []
    for line_number, original in enumerate(lines, start=1):
        line = original
        httponly = False
        if line.startswith("#HttpOnly_"):
            httponly = True
            line = line[len("#HttpOnly_") :]
        elif not line or line.startswith("#") or line.startswith("$"):
            continue

        fields = line.split("\t")
        if len(fields) != 7:
            raise ValidationError(
                f"Invalid Netscape cookie at line {line_number}: expected 7 tab-separated fields"
            )

        domain, include_subdomains, path_value, secure, expires, name, value = fields
        include_upper = include_subdomains.upper()
        secure_upper = secure.upper()
        if include_upper not in {"TRUE", "FALSE"}:
            raise ValidationError(
                f"Invalid include-subdomains flag at line {line_number}: {include_subdomains!r}"
            )
        if secure_upper not in {"TRUE", "FALSE"}:
            raise ValidationError(f"Invalid secure flag at line {line_number}: {secure!r}")

        nameless = not name
        if nameless:
            # Preserve the historical Netscape convention for nameless entries.
            name, value = value, ""

        try:
            expiry_value: Optional[int] = None if expires in ("", "0") else int(expires)
        except ValueError as exc:
            raise ValidationError(
                f"Invalid expiry at line {line_number}: {expires!r}"
            ) from exc

        try:
            record = CookieRecord(
                name=name,
                value=value,
                domain=domain,
                path=path_value or "/",
                secure=secure_upper == "TRUE",
                expires=expiry_value,
                httponly=httponly,
                host_only=include_upper == "FALSE",
                nameless=nameless,
            )
        except ValidationError as exc:
            raise ValidationError(f"Invalid cookie at line {line_number}: {exc}") from exc
        records.append(record)
        if len(records) > MAX_COOKIE_RECORDS:
            _validate_record_count(len(records), label="Netscape import")

    return records


def _confirm_overwrite(path: Path, force: bool) -> bool:
    if force or (not path.exists() and not path.is_symlink()):
        return True
    if not sys.stdin.isatty():
        raise CookieManagerError(f"Refusing to overwrite {path}; rerun with --force")
    answer = input(f"{path} exists. Overwrite? [y/N]: ").strip().lower()
    return answer in {"y", "yes"}


def atomic_write_text(path: Path, text: str, *, force: bool) -> None:
    target = path.expanduser()
    parent = target.parent
    if not parent.exists():
        raise CookieManagerError(f"Output directory does not exist: {parent}")
    if not parent.is_dir():
        raise CookieManagerError(f"Output parent is not a directory: {parent}")
    if not _confirm_overwrite(target, force):
        raise CancelledError("Export cancelled")

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{target.name}.",
        suffix=".tmp",
        dir=str(parent),
        text=True,
    )
    temporary_path = Path(temporary_name)
    try:
        try:
            os.fchmod(descriptor, stat.S_IRUSR | stat.S_IWUSR)
        except (AttributeError, OSError):
            pass
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temporary_path, stat.S_IRUSR | stat.S_IWUSR)
        except OSError:
            pass
        os.replace(temporary_path, target)
    except Exception:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def permission_summary(path: Path) -> str:
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return "permissions could not be verified"
    if os.name == "posix":
        return f"mode {mode:04o}"
    return "owner-only mode requested; verify Windows ACLs if needed"


def json_export_text(records: Sequence[CookieRecord], *, bare_list: bool) -> str:
    cookies = [record.to_dict() for record in records]
    payload: Any
    if bare_list:
        payload = cookies
    else:
        payload = {
            "format": JSON_FORMAT,
            "format_version": JSON_FORMAT_VERSION,
            "generated_by": f"{APP_NAME} {VERSION}",
            "exported_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "cookie_count": len(cookies),
            "cookies": cookies,
        }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def netscape_export_text(records: Sequence[CookieRecord]) -> str:
    lines = [
        "# Netscape HTTP Cookie File",
        "# https://curl.se/docs/http-cookies.html",
        f"# Generated by {APP_NAME} {VERSION}",
        "# Handle as a credential while sessions remain valid.",
        "",
    ]

    for record in records:
        for label, value in (
            ("domain", record.domain),
            ("path", record.path),
            ("name", record.name),
            ("value", record.value),
        ):
            if any(ch in value for ch in "\t\r\n"):
                raise ValidationError(
                    f"Cookie {record.display_name()!r} has a {label} that cannot be represented "
                    "in Netscape format"
                )

        if record.host_only:
            domain = record.domain.lstrip(".")
            include_subdomains = "FALSE"
        else:
            domain = "." + record.domain.lstrip(".")
            include_subdomains = "TRUE"

        secure = "TRUE" if record.secure else "FALSE"
        expires = "0" if record.expires is None else str(int(record.expires))
        prefix = "#HttpOnly_" if record.httponly else ""
        name, value = ("", record.name) if record.nameless else (record.name, record.value)
        lines.append(
            "\t".join(
                [
                    prefix + domain,
                    include_subdomains,
                    record.path,
                    secure,
                    expires,
                    name,
                    value,
                ]
            )
        )

    return "\n".join(lines) + "\n"


def save_json_records(
    records: Sequence[CookieRecord],
    path: Path,
    *,
    force: bool,
    bare_list: bool,
) -> None:
    atomic_write_text(path, json_export_text(records, bare_list=bare_list), force=force)
    print(
        f"Saved {len(records)} cookies to {path.expanduser()} "
        f"({permission_summary(path.expanduser())})",
        file=sys.stderr,
    )


def _non_netscape_metadata_keys(records: Sequence[CookieRecord]) -> list[str]:
    keys: set[str] = set()
    for record in records:
        for key in record.rest:
            if key.lower() != "httponly":
                keys.add(key)
    return sorted(keys, key=str.lower)


def save_netscape_records(
    records: Sequence[CookieRecord],
    path: Path,
    *,
    force: bool,
) -> None:
    lossy_keys = _non_netscape_metadata_keys(records)
    if lossy_keys:
        preview = ", ".join(lossy_keys[:8])
        suffix = "" if len(lossy_keys) <= 8 else f", plus {len(lossy_keys) - 8} more"
        print(
            "Warning: Netscape format cannot preserve nonstandard cookie metadata; "
            f"dropping: {preview}{suffix}.",
            file=sys.stderr,
        )
    atomic_write_text(path, netscape_export_text(records), force=force)
    print(
        f"Saved {len(records)} cookies to {path.expanduser()} "
        f"({permission_summary(path.expanduser())})",
        file=sys.stderr,
    )


def redact_value(value: str, show: bool = False) -> str:
    if show:
        return value
    if not value:
        return "<empty>"
    return f"<{len(value)} chars>"


def format_expiry(record: CookieRecord) -> str:
    if record.expires is None:
        return "session"
    try:
        rendered = datetime.fromtimestamp(record.expires, tz=timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%SZ"
        )
    except (OverflowError, OSError, ValueError):
        rendered = str(record.expires)
    if record.is_expired():
        return rendered + " expired"
    return rendered


def print_records(records: Sequence[CookieRecord], *, show_values: bool) -> None:
    if not records:
        print("No cookies matched.")
        return

    print(
        f"{'idx':>4}  {'name':<28}  {'domain':<28}  {'path':<12}  "
        f"{'flags':<12}  {'expires':<29}  value"
    )
    print("-" * 132)
    for index, record in enumerate(records):
        flags = "".join(
            [
                "S" if record.secure else "-",
                "H" if record.httponly else "-",
                "O" if record.host_only else "D",
            ]
        )
        print(
            f"{index:4d}  {record.display_name(show_values)[:28]:<28}  {record.domain[:28]:<28}  "
            f"{record.path[:12]:<12}  {flags:<12}  {format_expiry(record)[:29]:<29}  "
            f"{redact_value(record.value, show_values)}"
        )
    print(f"\n{len(records)} cookie(s). Flags: S=Secure, H=HttpOnly, O=host-only, D=domain cookie.")


def parse_custom_headers(values: Sequence[str]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw in values:
        if ":" not in raw:
            raise ValidationError(f"Header must use NAME: VALUE syntax: {raw!r}")
        name, value = raw.split(":", 1)
        name = name.strip()
        value = value.strip()
        if not name or not TOKEN_RE.fullmatch(name):
            raise ValidationError(f"Invalid header name: {name!r}")
        if any(ch in value for ch in "\r\n"):
            raise ValidationError(f"Invalid value for header {name!r}")
        if name.lower() in FORBIDDEN_CUSTOM_HEADERS:
            raise ValidationError(
                f"Header {name!r} is managed by the HTTP client and cannot be overridden"
            )
        headers[name] = value
    return headers


def validate_http_url(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValidationError("Test URL must be an absolute http:// or https:// URL")
    if parsed.username or parsed.password:
        raise ValidationError("Credentials embedded in URLs are not accepted")
    return url


def _strict_cookie_header(cookie_jar: Iterable[Cookie], url: str) -> Optional[str]:
    """Render a Cookie header using strict host-only semantics.

    ``requests`` rebuilds cookie jars during request preparation and redirects using
    ``http.cookiejar``'s liberal Netscape-domain policy, which can send a host-only
    cookie to a subdomain. Re-evaluating the current session jar immediately before
    every send preserves normal path/Secure/expiry rules while enforcing the browser
    expectation that host-only cookies stay on their exact host.
    """

    policy = DefaultCookiePolicy(
        strict_ns_domain=DefaultCookiePolicy.DomainStrictNonDomain
    )
    strict_jar = CookieJar(policy=policy)
    for cookie in cookie_jar:
        strict_jar.set_cookie(cookie)

    request = UrlRequest(url)
    strict_jar.add_cookie_header(request)
    return request.get_header("Cookie")


def create_session(
    records: Sequence[CookieRecord],
    *,
    headers: Optional[Mapping[str, str]] = None,
    user_agent: Optional[str] = None,
) -> Any:
    requests = _import_requests()

    class StrictCookieSession(requests.Session):
        def send(self, request: Any, **kwargs: Any) -> Any:
            # ``PreparedRequest`` may already contain a Cookie header generated by
            # requests' liberal default policy. Replace it immediately before every
            # network send, including redirect hops, using the session's *current* jar
            # so Set-Cookie responses remain available for later requests.
            request.headers.pop("Cookie", None)
            cookie_header = _strict_cookie_header(self.cookies, request.url)
            if cookie_header:
                request.headers["Cookie"] = cookie_header
            return super().send(request, **kwargs)

    session = StrictCookieSession()
    for record in records:
        session.cookies.set_cookie(record.to_cookie())
    if user_agent:
        session.headers["User-Agent"] = user_agent
    if headers:
        session.headers.update(headers)
    return session


def _cookie_names_from_request(cookie_header: Optional[str]) -> list[str]:
    if not cookie_header:
        return []
    names: list[str] = []
    for pair in cookie_header.split(";"):
        name, separator, _ = pair.partition("=")
        name = name.strip()
        if name:
            # Without "=" the text is the content of a nameless cookie, not a name.
            names.append(name if separator else _redacted_nameless(name))
    return names


def _response_charset(content_type: str) -> str:
    match = re.search(r"charset=([^;\s]+)", content_type, flags=re.IGNORECASE)
    return match.group(1).strip('"\'') if match else "utf-8"


def _read_preview(response: Any, limit: int) -> tuple[str, bool]:
    content_type = response.headers.get("Content-Type", "")
    if content_type and not content_type.lower().startswith(TEXT_CONTENT_TYPES):
        return f"<preview omitted for {content_type}>", False

    chunks: list[bytes] = []
    remaining = limit + 1
    for chunk in response.iter_content(chunk_size=min(4096, remaining)):
        if not chunk:
            continue
        chunks.append(chunk[:remaining])
        remaining -= len(chunks[-1])
        if remaining <= 0:
            break
    data = b"".join(chunks)
    truncated = len(data) > limit
    data = data[:limit]
    charset = _response_charset(content_type)
    try:
        text = data.decode(charset, errors="replace")
    except LookupError:
        text = data.decode("utf-8", errors="replace")
    return text, truncated


def test_url(
    records: Sequence[CookieRecord],
    url: str,
    *,
    timeout: float,
    allow_redirects: bool,
    body_preview: bool,
    preview_bytes: int,
    headers: Mapping[str, str],
    user_agent: Optional[str],
    verify_tls: bool,
) -> None:
    requests = _import_requests()
    validate_http_url(url)
    if timeout <= 0:
        raise ValidationError("Timeout must be greater than zero")
    if preview_bytes <= 0:
        raise ValidationError("Preview byte limit must be greater than zero")

    if not verify_tls:
        print(
            "Warning: TLS certificate verification is disabled for this request.",
            file=sys.stderr,
        )

    session = create_session(records, headers=headers, user_agent=user_agent)
    try:
        with session.get(
            url,
            timeout=timeout,
            allow_redirects=allow_redirects,
            stream=True,
            verify=verify_tls,
        ) as response:
            sent_names = _cookie_names_from_request(response.request.headers.get("Cookie"))
            content_type = response.headers.get("Content-Type", "unknown")
            content_length = response.headers.get("Content-Length", "unknown")
            print(f"Status: {response.status_code}")
            print(f"Final URL: {response.url}")
            print(f"Redirects: {len(response.history)}")
            print(f"Content-Type: {content_type}")
            print(f"Content-Length: {content_length}")
            print(
                "Cookies sent: "
                + (", ".join(sent_names) if sent_names else "none matched this request")
            )
            if body_preview:
                preview, truncated = _read_preview(response, preview_bytes)
                print("\n--- Body preview ---")
                print(preview + ("\n…<truncated>" if truncated else ""))
    except requests.RequestException as exc:
        raise CookieManagerError(f"Request failed: {exc}") from exc
    finally:
        session.close()


def likely_auth_cookie_names(records: Sequence[CookieRecord]) -> list[str]:
    names = []
    for record in records:
        if record.nameless:
            continue
        lowered = record.name.lower()
        if (
            AUTH_COOKIE_RE.search(record.name)
            or lowered.startswith(("__secure-", "__host-"))
            or lowered in {"remember_me", "csrftoken", "xsrf-token"}
        ):
            names.append(record.name)
    return sorted(set(names), key=str.lower)


def cookie_prefix_warnings(records: Sequence[CookieRecord]) -> list[str]:
    warnings: list[str] = []
    for record in records:
        if record.nameless:
            continue
        lowered = record.name.lower()
        if lowered.startswith("__host-"):
            problems = []
            if not record.secure:
                problems.append("Secure is false")
            if not record.host_only:
                problems.append("cookie is not host-only")
            if record.path != "/":
                problems.append(f"path is {record.path!r}, not '/'")
            if problems:
                warnings.append(
                    f"{record.name}: invalid __Host- semantics ({'; '.join(problems)})"
                )
        elif lowered.startswith("__secure-") and not record.secure:
            warnings.append(f"{record.name}: invalid __Secure- semantics (Secure is false)")
    return warnings


def print_cookie_prefix_warnings(records: Sequence[CookieRecord]) -> None:
    for warning in cookie_prefix_warnings(records):
        print(f"Warning: {warning}", file=sys.stderr)


def print_security_warning(records: Sequence[CookieRecord]) -> None:
    print(
        "Security warning: exported cookies may grant account access while valid. "
        "Keep exports private, avoid syncing them to public repositories, and delete "
        "them when no longer needed.",
        file=sys.stderr,
    )
    auth_names = likely_auth_cookie_names(records)
    if auth_names:
        preview = ", ".join(auth_names[:10])
        suffix = "" if len(auth_names) <= 10 else f", plus {len(auth_names) - 10} more"
        print(f"Likely authentication/session cookies: {preview}{suffix}", file=sys.stderr)


def parse_expiry_input(value: str, current: Optional[int] = None) -> Optional[int]:
    text = value.strip()
    if not text:
        return current
    if text.lower() in {"session", "none", "null"}:
        return None
    try:
        return _normalize_expiry(text)
    except ValidationError:
        pass

    normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValidationError(
            "Expiry must be 'session', a Unix timestamp, or an ISO-8601 datetime"
        ) from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.timestamp())


def _prompt_bool(label: str, current: Optional[bool] = None) -> bool:
    suffix = " [y/N]: " if current is None else f" [{'Y' if current else 'y'}/{'n' if current else 'N'}]: "
    answer = input(label + suffix).strip().lower()
    if not answer and current is not None:
        return current
    return answer in {"y", "yes", "true", "1", "on"}


def _prompt_cookie(existing: Optional[CookieRecord] = None) -> CookieRecord:
    def prompt_text(
        label: str,
        current: Optional[str] = None,
        *,
        required: bool = False,
        shown: Optional[str] = None,
    ) -> str:
        suffix = f" [{current if shown is None else shown}]" if current is not None else ""
        while True:
            answer = input(f"{label}{suffix}: ").strip()
            if answer:
                return answer
            if current is not None:
                return current
            if not required:
                return ""
            print(f"{label} is required.")

    name = prompt_text(
        "Name",
        existing.name if existing else None,
        required=True,
        shown=existing.display_name() if existing else None,
    )
    nameless = False
    if existing and existing.nameless:
        # The content is held in ``name``; entering a name turns it into the value.
        content = getpass.getpass("Value (hidden; empty keeps current): ") or existing.name
        nameless = name == existing.name
        name, value = (content, "") if nameless else (name, content)
    elif existing:
        new_value = getpass.getpass("Value (hidden; empty keeps current): ")
        value = existing.value if not new_value else new_value
    else:
        value = getpass.getpass("Value (input hidden): ")
    domain = prompt_text("Domain", existing.domain if existing else None, required=True)
    path = prompt_text("Path", existing.path if existing else "/", required=True)
    secure = _prompt_bool("Secure", existing.secure if existing else False)
    httponly = _prompt_bool("HttpOnly", existing.httponly if existing else False)
    host_only = _prompt_bool("Host-only", existing.host_only if existing else True)
    current_expiry = existing.expires if existing else None
    expiry_label = format_expiry(existing) if existing else "session"
    expiry_raw = input(
        f"Expires [current: {expiry_label}; blank keeps, 'session' clears]: "
    )
    expires = parse_expiry_input(expiry_raw, current=current_expiry)

    return CookieRecord(
        name=name,
        value=value,
        domain=domain,
        path=path,
        secure=secure,
        expires=expires,
        httponly=httponly,
        host_only=host_only,
        rest=dict(existing.rest) if existing else {},
        nameless=nameless,
    )


def _parse_editor_index(parts: Sequence[str], records: Sequence[CookieRecord]) -> int:
    if len(parts) >= 2:
        raw = parts[1]
    else:
        raw = input("Index: ").strip()
    try:
        index = int(raw)
    except ValueError as exc:
        raise ValidationError(f"Invalid index: {raw!r}") from exc
    if index < 0 or index >= len(records):
        raise ValidationError(f"Index out of range: {index}")
    return index


def print_editor_help() -> None:
    print(
        """
Commands:
  list, l                    Show cookies
  add, a                     Add a cookie
  edit INDEX, e INDEX        Edit a cookie
  delete INDEX, d INDEX      Delete a cookie
  save-json [PATH], sj       Save JSON
  save-netscape [PATH], sn   Save Netscape cookies.txt
  test URL, t URL            Replay cookies against a URL
  values                     Toggle value visibility
  help, h                    Show this help
  quit, q                    Exit
""".strip()
    )


def interactive_editor(
    records: list[CookieRecord],
    *,
    show_values: bool,
    force: bool,
    bare_json: bool,
    timeout: float,
    allow_redirects: bool,
    preview_bytes: int,
    headers: Mapping[str, str],
    user_agent: Optional[str],
    verify_tls: bool,
) -> list[CookieRecord]:
    dirty = False
    print_editor_help()
    print_records(records, show_values=show_values)

    while True:
        try:
            raw = input("\ncookie-manager> ").strip()
        except EOFError:
            print()
            return records
        except KeyboardInterrupt:
            print()
            raw = "quit"
        if not raw:
            continue
        try:
            parts = shlex.split(raw)
        except ValueError as exc:
            print(f"Command parse error: {exc}")
            continue
        command = parts[0].lower()

        try:
            if command in {"quit", "q", "exit"}:
                if dirty:
                    answer = input("Unsaved changes. Quit anyway? [y/N]: ").strip().lower()
                    if answer not in {"y", "yes"}:
                        continue
                return records

            if command in {"help", "h", "?"}:
                print_editor_help()

            elif command in {"list", "l"}:
                print_records(records, show_values=show_values)

            elif command == "values":
                show_values = not show_values
                print(f"Full value display: {'on' if show_values else 'off'}")

            elif command in {"add", "a"}:
                records.append(_prompt_cookie())
                dirty = True
                print_cookie_prefix_warnings([records[-1]])
                print(f"Added {records[-1].display_name()}")

            elif command in {"edit", "e"}:
                index = _parse_editor_index(parts, records)
                records[index] = _prompt_cookie(records[index])
                dirty = True
                print_cookie_prefix_warnings([records[index]])
                print(f"Updated {records[index].display_name()}")

            elif command in {"delete", "d", "remove", "rm"}:
                index = _parse_editor_index(parts, records)
                removed = records.pop(index)
                dirty = True
                print(f"Deleted {removed.display_name()}")

            elif command in {"save-json", "sj"}:
                output = Path(parts[1]) if len(parts) > 1 else Path(
                    input("JSON path [cookies.json]: ").strip() or "cookies.json"
                )
                save_json_records(records, output, force=force, bare_list=bare_json)
                dirty = False

            elif command in {"save-netscape", "sn"}:
                output = Path(parts[1]) if len(parts) > 1 else Path(
                    input("Netscape path [cookies.txt]: ").strip() or "cookies.txt"
                )
                save_netscape_records(records, output, force=force)
                dirty = False

            elif command in {"test", "t"}:
                url = parts[1] if len(parts) > 1 else input("Test URL: ").strip()
                preview = _prompt_bool("Show body preview", False)
                test_url(
                    records,
                    url,
                    timeout=timeout,
                    allow_redirects=allow_redirects,
                    body_preview=preview,
                    preview_bytes=preview_bytes,
                    headers=headers,
                    user_agent=user_agent,
                    verify_tls=verify_tls,
                )

            else:
                print(f"Unknown command: {command!r}. Type 'help'.")

        except EOFError:
            print("Input closed; cancelled current editor command.", file=sys.stderr)
        except (CookieManagerError, OSError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)


def _positive_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number") from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError("must be a finite number greater than zero")
    return parsed


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return parsed


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Inspect, edit, export, import, and replay cookies from browsers you control."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --browser firefox --domain example.com --export-json backup.json
  %(prog)s --browser chrome --domain example.com --list
  %(prog)s --cookie-file /path/to/firefox/cookies.sqlite --edit
  %(prog)s --load-json backup.json --url https://example.com/account
  %(prog)s --load-netscape cookies.txt --list --show-values

Domain modes:
  scope  Include the named domain and cookies stored for its child domains.
  host   Include only cookies applicable to the exact requested host.
""",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")

    source = parser.add_mutually_exclusive_group()
    source.add_argument("--load-json", metavar="PATH", help="Load a Cookie Manager JSON export")
    source.add_argument(
        "--load-netscape", metavar="PATH", help="Load a Netscape cookies.txt file"
    )

    parser.add_argument(
        "--browser",
        choices=BROWSER_NAMES,
        help="Browser loader to use for explicit browser extraction",
    )
    parser.add_argument(
        "--cookie-file",
        metavar="PATH",
        help="Direct browser cookie database path; Chromium databases require --browser",
    )
    parser.add_argument(
        "--key-file",
        metavar="PATH",
        help="Optional browser key/Local State file; requires --browser",
    )
    parser.add_argument("--domain", help="Strict domain or URL filter")
    parser.add_argument(
        "--domain-mode",
        choices=("scope", "host"),
        default="scope",
        help="Domain filtering semantics (default: scope)",
    )
    parser.add_argument(
        "--include-expired",
        action="store_true",
        help="Keep expired cookies (default: omit them)",
    )

    parser.add_argument("--list", action="store_true", help="List cookies")
    parser.add_argument("--edit", action="store_true", help="Open the interactive editor")
    parser.add_argument("--export-json", metavar="PATH", help="Export JSON")
    parser.add_argument("--export-netscape", metavar="PATH", help="Export Netscape format")
    parser.add_argument(
        "--bare-json-list",
        action="store_true",
        help="Write a legacy bare JSON array instead of a versioned envelope",
    )
    parser.add_argument("--force", action="store_true", help="Overwrite outputs without prompting")
    parser.add_argument(
        "--show-values",
        action="store_true",
        help="Display full cookie values instead of redacting them",
    )
    parser.add_argument(
        "--security-warning",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Show export/edit credential warning (default: enabled)",
    )

    parser.add_argument("--url", help="Replay cookies with an HTTP GET request")
    parser.add_argument(
        "--timeout", type=_positive_float, default=DEFAULT_TIMEOUT, help="HTTP timeout in seconds"
    )
    parser.add_argument(
        "--redirects",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Follow HTTP redirects (default: enabled)",
    )
    parser.add_argument(
        "--body-preview",
        action="store_true",
        help="Print a bounded textual response-body preview",
    )
    parser.add_argument(
        "--preview-bytes",
        type=_positive_int,
        default=DEFAULT_PREVIEW_BYTES,
        help=f"Maximum body-preview bytes (default: {DEFAULT_PREVIEW_BYTES})",
    )
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="NAME:VALUE",
        help="Additional request header; repeat as needed",
    )
    parser.add_argument("--user-agent", help="Optional explicit User-Agent")
    parser.add_argument(
        "--verify-tls",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Verify TLS certificates (default: enabled)",
    )
    parser.add_argument(
        "--debug", action="store_true", help="Show a traceback for unexpected failures"
    )
    return parser


def _validate_source_options(args: argparse.Namespace) -> None:
    import_source = bool(args.load_json or args.load_netscape)
    browser_source = bool(args.browser or args.cookie_file or args.key_file)

    if import_source and browser_source:
        raise UsageError(
            "Browser source options cannot be combined with --load-json or --load-netscape"
        )
    if args.key_file and not args.browser:
        raise UsageError("--key-file requires --browser")
    if not import_source and not browser_source:
        raise UsageError(
            "No cookie source selected. Use --browser, --cookie-file, --load-json, "
            "or --load-netscape."
        )
    if args.bare_json_list and not args.export_json:
        raise UsageError("--bare-json-list requires --export-json")


def run(args: argparse.Namespace) -> int:
    _validate_source_options(args)
    custom_headers = parse_custom_headers(args.header)

    if args.load_json:
        records = load_json_records(Path(args.load_json))
        source = str(Path(args.load_json).expanduser())
    elif args.load_netscape:
        records = load_netscape_records(Path(args.load_netscape))
        source = str(Path(args.load_netscape).expanduser())
    else:
        records, source = load_browser_records(
            browser=args.browser,
            cookie_file=args.cookie_file,
            key_file=args.key_file,
            domain=args.domain,
            domain_mode=args.domain_mode,
        )

    records = filter_by_domain(records, args.domain, args.domain_mode)
    records, duplicate_count = deduplicate(records)
    records, expired_count = remove_expired(
        records,
        include_expired=args.include_expired,
    )
    records.sort(key=lambda item: (item.domain.lower(), item.path, item.name.lower()))

    print(f"Loaded {len(records)} cookie(s) from {source}.", file=sys.stderr)
    if duplicate_count:
        print(f"Deduplicated {duplicate_count} duplicate cookie(s).", file=sys.stderr)
    if expired_count:
        print(
            f"Omitted {expired_count} expired cookie(s); use --include-expired to retain them.",
            file=sys.stderr,
        )

    print_cookie_prefix_warnings(records)

    has_sensitive_action = bool(args.export_json or args.export_netscape or args.edit)
    if args.security_warning and has_sensitive_action and records:
        print_security_warning(records)

    explicit_action = any(
        [
            args.list,
            args.edit,
            args.export_json,
            args.export_netscape,
            args.url,
        ]
    )
    if args.list or not explicit_action:
        print_records(records, show_values=args.show_values)

    if args.export_json:
        save_json_records(
            records,
            Path(args.export_json),
            force=args.force,
            bare_list=args.bare_json_list,
        )

    if args.export_netscape:
        save_netscape_records(records, Path(args.export_netscape), force=args.force)

    if args.url:
        test_url(
            records,
            args.url,
            timeout=args.timeout,
            allow_redirects=args.redirects,
            body_preview=args.body_preview,
            preview_bytes=args.preview_bytes,
            headers=custom_headers,
            user_agent=args.user_agent,
            verify_tls=args.verify_tls,
        )

    if args.edit:
        interactive_editor(
            records,
            show_values=args.show_values,
            force=args.force,
            bare_json=args.bare_json_list,
            timeout=args.timeout,
            allow_redirects=args.redirects,
            preview_bytes=args.preview_bytes,
            headers=custom_headers,
            user_agent=args.user_agent,
            verify_tls=args.verify_tls,
        )

    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if not raw_argv:
        parser.print_help()
        return 0

    args = parser.parse_args(raw_argv)
    try:
        return run(args)
    except UsageError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        print(f"Try '{parser.prog} --help' for usage.", file=sys.stderr)
        if args.debug:
            raise
        return 2
    except CancelledError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except (CookieManagerError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        if args.debug:
            raise
        return 1
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return 130
    except Exception as exc:  # pragma: no cover - defensive CLI boundary
        print(f"Unexpected error: {exc}", file=sys.stderr)
        if args.debug:
            raise
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
