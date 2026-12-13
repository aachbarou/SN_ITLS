"""Input validation and small networking helpers."""

from __future__ import annotations

import ipaddress
import re
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SECOND_LEVEL_SUFFIXES = {
    "ac.uk",
    "co.uk",
    "gov.uk",
    "ltd.uk",
    "me.uk",
    "net.uk",
    "org.uk",
    "plc.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.nz",
    "net.nz",
    "org.nz",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.br",
    "net.br",
    "org.br",
    "com.mx",
    "com.tr",
    "com.sg",
    "com.hk",
    "com.cn",
    "net.cn",
    "org.cn",
    "com.tw",
    "co.kr",
    "co.in",
    "co.za",
    "com.ar",
    "com.co",
    "com.pe",
    "com.eg",
    "com.sa",
    "co.il",
    "com.ua",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def parse_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        return None


def is_ip(value: str) -> bool:
    return parse_ip(value) is not None


def normalize_hostname(value: str) -> str:
    """Normalize a DNS name to lowercase IDNA without a trailing dot."""
    host = value.strip().lower().rstrip(".")
    if not host:
        raise ValueError("empty hostname")
    if parse_ip(host) is not None:
        return host
    if host == "localhost":
        return host
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid IDNA hostname: {value}") from exc
    return host


def validate_hostname(value: str) -> str:
    host = normalize_hostname(value)
    if host == "localhost":
        return host
    if len(host) > 253:
        raise ValueError("hostname exceeds 253 characters")
    labels = host.split(".")
    if len(labels) < 2:
        raise ValueError(f"hostname must contain at least one dot: {value}")
    for label in labels:
        if not label or not _DOMAIN_LABEL.match(label):
            raise ValueError(f"invalid hostname label: {label!r}")
    return host


def validate_target(value: str) -> tuple[str, str]:
    """Return (normalized_target, 'ip'|'domain')."""
    candidate = value.strip()
    if not candidate:
        raise ValueError("empty target")
    ip = parse_ip(candidate)
    if ip is not None:
        return ip, "ip"
    return validate_hostname(candidate), "domain"


def parse_ports(value: str | Iterable[int]) -> list[int]:
    if isinstance(value, str):
        parts = re.split(r"[,\s]+", value.strip())
        values = [part for part in parts if part]
    else:
        values = [str(part) for part in value]
    ports: list[int] = []
    for part in values:
        try:
            port = int(part)
        except ValueError as exc:
            raise ValueError(f"invalid port: {part!r}") from exc
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range: {port}")
        if port not in ports:
            ports.append(port)
    if not ports:
        raise ValueError("at least one port is required")
    return ports


def read_targets(path: str | None, inline: Iterable[str] | None = None) -> list[str]:
    """Read targets from a file ('-' for stdin), inline values, comments allowed."""
    values: list[str] = []
    if path:
        if path == "-":
            source = sys.stdin
            close = False
        else:
            source = Path(path).open("r", encoding="utf-8")
            close = True
        try:
            for line in source:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                values.append(stripped)
        finally:
            if close:
                source.close()
    for item in inline or []:
        stripped = item.strip()
        if stripped and not stripped.startswith("#"):
            values.append(stripped)
    seen: set[str] = set()
    unique: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            unique.append(value)
    return unique


def host_from_url(url: str) -> str | None:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return None
    host = parsed.hostname
    return host.rstrip(".").lower() if host else None


def _registrable_domain(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    suffix = ".".join(labels[-2:])
    if suffix in _SECOND_LEVEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return suffix


def same_site(host_a: str | None, host_b: str | None) -> bool:
    """Conservative registrable-domain comparison used for redirect policy."""
    if not host_a or not host_b:
        return False
    return _registrable_domain(host_a) == _registrable_domain(host_b)


def url_host_for_family(host: str) -> str:
    """Bracket IPv6 literals for URL construction."""
    return f"[{host}]" if ":" in host else host


def is_private_or_special_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return True
    return any(
        (
            ip.is_private,
            ip.is_loopback,
            ip.is_link_local,
            ip.is_multicast,
            ip.is_reserved,
            ip.is_unspecified,
        )
    )


def wildcard_match(pattern: str, hostname: str) -> bool:
    """Match a certificate DNS name, including a single left-most wildcard."""
    pattern = pattern.strip().lower().rstrip(".")
    hostname = hostname.strip().lower().rstrip(".")
    if pattern == hostname:
        return True
    if pattern.startswith("*."):
        suffix = pattern[2:]
        if not hostname.endswith("." + suffix):
            return False
        prefix = hostname[: -(len(suffix) + 1)]
        return bool(prefix) and "." not in prefix
    return False


def classify_reachability(statuses: Iterable[str], dns_failed: bool = False) -> str:
    values = set(statuses)
    if dns_failed:
        return "inconclusive"
    if "open" in values:
        return "reachable"
    if not values:
        return "inconclusive"
    if values <= {"closed"}:
        return "unreachable"
    if "timeout" in values or "filtered" in values or "error" in values:
        return "inconclusive"
    return "unreachable"


def safe_slug(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "_", value.strip())
    return slug.strip("._") or "report"


class RateLimiter:
    """Simple process-local rate limiter for public datasets."""

    def __init__(self, min_interval_seconds: float) -> None:
        self.min_interval = max(0.0, min_interval_seconds)
        self._lock = threading.Lock()
        self._last = 0.0

    def wait(self) -> None:
        with self._lock:
            now = time.monotonic()
            delay = self.min_interval - (now - self._last)
            if delay > 0:
                time.sleep(delay)
            self._last = time.monotonic()
