"""Shared defaults and policy text."""

from __future__ import annotations

import os
from pathlib import Path

VERSION = "2.0.0"

DEFAULT_PORTS = (443, 2053, 2083, 2087, 2096, 8443)
DEFAULT_TCP_TIMEOUT = 5.0
DEFAULT_DNS_TIMEOUT = 3.0
DEFAULT_HTTP_TIMEOUT = 8.0
DEFAULT_CONCURRENCY = 20
DEFAULT_MAX_IPS = 4
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_RETRIES = 1
DEFAULT_DISCOVERY_LIMIT = 250
DEFAULT_CLOUDFLARE_CACHE_TTL = 24 * 60 * 60

USER_AGENT = f"sni-scanner/{VERSION} (network diagnostics; no auth bypass)"

CLOUDFLARE_IPV4_URL = "https://www.cloudflare.com/ips-v4"
CLOUDFLARE_IPV6_URL = "https://www.cloudflare.com/ips-v6"

CDN_DISCLAIMER = (
    "CDN identification is based on multiple public signals and confidence scoring. "
    "An IP address, ASN, or official IP range membership alone is not proof that a "
    "domain is hosted by a given CDN."
)

IAM_DISCLAIMER = (
    "Maroc Telecom *6 diagnostics are observational only. Reachability, an open port, "
    "a successful TLS handshake, or a reachability difference between profiles does not "
    "prove that a domain is zero-rated, included in *6, or exempt from billing. "
    "Switching connection interfaces is a manual step, so identical results between "
    "profiles are acceptable and are not by themselves a test failure. "
    "No tunneling, SNI spoofing, or billing circumvention is performed. "
    "Conclusive zero-rating assessment requires authoritative operator evidence."
)

DISCOVERY_DISCLAIMER = (
    "Passive discovery uses legitimate public sources only. Discovered hostnames are "
    "not treated as reachable until DNS and optional TCP/TLS verification succeed. "
    "No brute-force subdomain enumeration or authentication bypass is performed."
)


def cache_dir() -> Path:
    """Return a per-user cache directory."""
    base = os.environ.get("XDG_CACHE_HOME")
    if base:
        return Path(base) / "sni-scanner"
    return Path.home() / ".cache" / "sni-scanner"
