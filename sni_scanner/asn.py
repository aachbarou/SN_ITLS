"""ASN and public allocation lookups without API keys.

ASN origin and organization data is obtained from Team Cymru's public DNS
service. Optional RDAP lookups use the public IANA bootstrap-redirect service.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import ssl
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import dns.exception
import dns.resolver

from .config import USER_AGENT, cache_dir
from .models import ASNInfo

LOG = logging.getLogger(__name__)


def _txt_values(answer: dns.resolver.Answer) -> list[str]:
    values: list[str] = []
    for rdata in answer:
        if hasattr(rdata, "strings"):
            values.append(b"".join(rdata.strings).decode("utf-8", errors="replace"))
        else:
            values.append(str(rdata))
    return values


def _reverse_ipv4(ip: str) -> str:
    return ".".join(reversed(ip.split(".")))


def _reverse_ipv6(ip: str) -> str:
    exploded = ipaddress.ip_address(ip).exploded.replace(":", "")
    return ".".join(reversed(exploded))


def origin_query_name(ip: str) -> str:
    address = ipaddress.ip_address(ip)
    if address.version == 4:
        return f"{_reverse_ipv4(str(address))}.origin.asn.cymru.com"
    return f"{_reverse_ipv6(str(address))}.origin6.asn.cymru.com"


def _parse_origin_line(line: str) -> dict[str, Any] | None:
    parts = [part.strip() for part in line.split("|")]
    if len(parts) < 2 or not parts[0]:
        return None
    asns = [item for item in parts[0].split() if item]
    return {
        "asns": asns,
        "prefix": parts[1] if len(parts) > 1 else None,
        "country": parts[2] if len(parts) > 2 else None,
        "registry": parts[3] if len(parts) > 3 else None,
        "allocated": parts[4] if len(parts) > 4 else None,
    }


def parse_asn_name_line(line: str) -> str | None:
    parts = [part.strip() for part in line.split("|")]
    if len(parts) >= 5 and parts[4]:
        return parts[4]
    return parts[-1] if parts and parts[-1] else None


class ASNLookup:
    def __init__(
        self,
        timeout: float = 3.0,
        cache_path: Path | None = None,
        cache_ttl: int = 7 * 24 * 60 * 60,
    ) -> None:
        self.timeout = timeout
        self.cache_ttl = cache_ttl
        self.cache_path = cache_path or (cache_dir() / "asn-cache.json")
        self._lock = threading.Lock()
        self._query_lock = threading.Lock()
        self._cache: dict[str, dict[str, Any]] = self._load_cache()
        self._resolver = dns.resolver.Resolver(configure=True)
        self._resolver.timeout = timeout
        self._resolver.lifetime = timeout

    def _load_cache(self) -> dict[str, dict[str, Any]]:
        try:
            with self.cache_path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _save_cache(self) -> None:
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.cache_path.with_suffix(".tmp")
            with tmp.open("w", encoding="utf-8") as handle:
                json.dump(self._cache, handle, indent=2, sort_keys=True)
            tmp.replace(self.cache_path)
        except OSError as exc:
            LOG.debug("Unable to save ASN cache: %s", exc)

    def _cached(self, ip: str) -> dict[str, Any] | None:
        with self._lock:
            entry = self._cache.get(ip)
        if not entry:
            return None
        if time.time() - float(entry.get("timestamp", 0)) > self.cache_ttl:
            return None
        data = entry.get("data")
        return data if isinstance(data, dict) else None

    def _store(self, ip: str, data: dict[str, Any]) -> None:
        with self._lock:
            self._cache[ip] = {"timestamp": time.time(), "data": data}
        self._save_cache()

    def _query_txt(self, name: str) -> list[str]:
        with self._query_lock:
            answer = self._resolver.resolve(name, "TXT", lifetime=self.timeout, search=False)
            return _txt_values(answer)

    def _lookup_origin(self, ip: str) -> tuple[dict[str, Any] | None, str | None]:
        try:
            lines = self._query_txt(origin_query_name(ip))
        except (dns.exception.Timeout, dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers) as exc:
            return None, f"{type(exc).__name__}: {exc}"
        except Exception as exc:
            return None, f"{type(exc).__name__}: {exc}"
        parsed = [_parse_origin_line(line) for line in lines]
        parsed = [item for item in parsed if item is not None]
        if not parsed:
            return None, "no origin ASN returned"
        return parsed[0], None

    def _lookup_name(self, asn: str) -> str | None:
        try:
            lines = self._query_txt(f"AS{asn}.asn.cymru.com")
        except Exception:
            return None
        return parse_asn_name_line(lines[0]) if lines else None

    def _rdap_lookup(self, ip: str) -> tuple[dict[str, Any] | None, str | None]:
        url = f"https://rdap.org/ip/{ip}"
        request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json"})
        try:
            with urllib.request.urlopen(request, timeout=max(self.timeout, 5.0)) as response:
                raw = response.read(2_000_000)
            data = json.loads(raw.decode("utf-8", errors="replace"))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            return None, f"{type(exc).__name__}: {exc}"
        orgs: list[str] = []
        for entity in data.get("entities", []) or []:
            vcard = entity.get("vcardArray")
            if not isinstance(vcard, list) or len(vcard) < 2:
                continue
            for field in vcard[1] or []:
                if not isinstance(field, list) or len(field) < 4:
                    continue
                if field[0] in {"fn", "org"} and field[3]:
                    orgs.append(str(field[3]))
        return {
            "name": data.get("name"),
            "handle": data.get("handle"),
            "start_address": data.get("startAddress"),
            "end_address": data.get("endAddress"),
            "country": data.get("country"),
            "orgs": list(dict.fromkeys(orgs)),
            "url": url,
        }, None

    def lookup(self, ip: str, rdap: bool = False) -> ASNInfo:
        cached = self._cached(ip)
        if cached is not None:
            if rdap and cached.get("rdap") is None:
                rdap_data, rdap_error = self._rdap_lookup(ip)
                cached = dict(cached)
                cached["rdap"] = rdap_data
                if rdap_error:
                    existing = cached.get("error")
                    cached["error"] = f"{existing}; RDAP: {rdap_error}" if existing else f"RDAP: {rdap_error}"
                self._store(ip, cached)
            return ASNInfo(**cached)

        origin, error = self._lookup_origin(ip)
        info = ASNInfo(ip=ip, error=error)
        if origin:
            info.asns = list(origin.get("asns") or [])
            info.prefix = origin.get("prefix")
            info.country = origin.get("country")
            info.registry = origin.get("registry")
            info.allocated = origin.get("allocated")
            info.raw = " | ".join(
                str(value)
                for value in (info.asns, info.prefix, info.country, info.registry, info.allocated)
                if value
            )
            if info.asns:
                info.as_name = self._lookup_name(info.asns[0])
        if rdap:
            rdap_data, rdap_error = self._rdap_lookup(ip)
            info.rdap = rdap_data
            if rdap_error:
                if info.error:
                    info.error += f"; RDAP: {rdap_error}"
                else:
                    info.error = f"RDAP: {rdap_error}"
        if origin:
            self._store(ip, info.__dict__.copy())
        return info
