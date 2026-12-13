"""Official Cloudflare IP range retrieval and membership checks."""

from __future__ import annotations

import ipaddress
import json
import logging
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .config import (
    CLOUDFLARE_IPV4_URL,
    CLOUDFLARE_IPV6_URL,
    DEFAULT_CLOUDFLARE_CACHE_TTL,
    USER_AGENT,
    cache_dir,
)

LOG = logging.getLogger(__name__)


@dataclass
class CloudflareRanges:
    ipv4: list[str] = field(default_factory=list)
    ipv6: list[str] = field(default_factory=list)
    source: list[str] = field(default_factory=list)
    fetched_at: str | None = None
    stale: bool = False
    errors: list[str] = field(default_factory=list)
    _networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        self._networks = []
        for value in [*self.ipv4, *self.ipv6]:
            try:
                self._networks.append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                continue

    def contains(self, ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in network for network in self._networks if network.version == address.version)


def _cache_path() -> Path:
    return cache_dir() / "cloudflare-ranges.json"


def _load_cache(path: Path) -> dict | None:
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _save_cache(path: Path, ranges: CloudflareRanges) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        payload = {
            "timestamp": time.time(),
            "fetched_at": ranges.fetched_at,
            "ipv4": ranges.ipv4,
            "ipv6": ranges.ipv6,
            "source": ranges.source,
        }
        with tmp.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
        tmp.replace(path)
    except OSError as exc:
        LOG.debug("Unable to save Cloudflare range cache: %s", exc)


def _fetch_lines(url: str, timeout: float) -> list[str]:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        raw = response.read(2_000_000)
    lines: list[str] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        ipaddress.ip_network(value, strict=False)
        lines.append(value)
    return lines


def get_cloudflare_ranges(
    timeout: float = 10.0,
    ttl_seconds: int = DEFAULT_CLOUDFLARE_CACHE_TTL,
    force_refresh: bool = False,
) -> CloudflareRanges:
    path = _cache_path()
    cached = _load_cache(path)
    if cached and not force_refresh:
        age = time.time() - float(cached.get("timestamp", 0))
        if age <= ttl_seconds and cached.get("ipv4") and cached.get("ipv6"):
            return CloudflareRanges(
                ipv4=list(cached.get("ipv4", [])),
                ipv6=list(cached.get("ipv6", [])),
                source=list(cached.get("source", [])),
                fetched_at=cached.get("fetched_at"),
            )

    ranges = CloudflareRanges(
        source=[CLOUDFLARE_IPV4_URL, CLOUDFLARE_IPV6_URL],
        fetched_at=datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    )
    try:
        ranges.ipv4 = _fetch_lines(CLOUDFLARE_IPV4_URL, timeout)
        ranges.ipv6 = _fetch_lines(CLOUDFLARE_IPV6_URL, timeout)
        ranges.__post_init__()
        _save_cache(path, ranges)
        return ranges
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        ranges.errors.append(f"{type(exc).__name__}: {exc}")

    if cached and cached.get("ipv4") and cached.get("ipv6"):
        ranges.ipv4 = list(cached.get("ipv4", []))
        ranges.ipv6 = list(cached.get("ipv6", []))
        ranges.source = list(cached.get("source", ranges.source))
        ranges.fetched_at = cached.get("fetched_at")
        ranges.stale = True
        ranges.__post_init__()
    return ranges
