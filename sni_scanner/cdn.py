"""CDN identification using independent DNS, HTTP, TLS, ASN, and RDAP signals."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

from .cloudflare import CloudflareRanges
from .config import CDN_DISCLAIMER
from .models import ASNInfo, CDNResult, CDNSignal, DNSResult, HTTPResult, TLSResult


@dataclass(frozen=True)
class CNAMERule:
    suffix: str
    weight: float
    label: str


@dataclass(frozen=True)
class HeaderRule:
    key: str
    pattern: str | None
    weight: float
    label: str
    strong: bool = True
    prefix: bool = False


@dataclass(frozen=True)
class ProviderRule:
    name: str
    cname_suffixes: tuple[CNAMERule, ...] = ()
    ns_suffixes: tuple[CNAMERule, ...] = ()
    headers: tuple[HeaderRule, ...] = ()
    cert_issuers: tuple[CNAMERule, ...] = ()
    asns: dict[str, float] = field(default_factory=dict)
    rdap_patterns: tuple[CNAMERule, ...] = ()


def _c(suffix: str, weight: float = 0.6) -> CNAMERule:
    return CNAMERule(suffix.lower(), weight, f"DNS CNAME suffix matches {suffix}")


def _n(suffix: str, weight: float = 0.15) -> CNAMERule:
    return CNAMERule(suffix.lower(), weight, f"authoritative NS suffix matches {suffix}")


def _h(key: str, pattern: str | None, weight: float, label: str, strong: bool = True, prefix: bool = False) -> HeaderRule:
    return HeaderRule(key.lower(), pattern.lower() if pattern else None, weight, label, strong, prefix)


def _i(pattern: str, weight: float = 0.12) -> CNAMERule:
    return CNAMERule(pattern.lower(), weight, f"certificate issuer contains {pattern}")


PROVIDER_RULES: tuple[ProviderRule, ...] = (
    ProviderRule(
        name="Cloudflare",
        cname_suffixes=(_c("cloudflare.net", 0.65), _c("cloudflare.com", 0.55), _c("cloudflare-dns.com", 0.55)),
        ns_suffixes=(_n("ns.cloudflare.com", 0.15),),
        headers=(
            _h("cf-ray", None, 0.6, "HTTP header cf-ray is present"),
            _h("cf-cache-status", None, 0.3, "HTTP header cf-cache-status is present"),
            _h("server", "cloudflare", 0.5, "HTTP Server header reports Cloudflare"),
        ),
        asns={"13335": 0.2},
        rdap_patterns=(_i("cloudflare", 0.2),),
    ),
    ProviderRule(
        name="Akamai",
        cname_suffixes=(
            _c("edgekey.net", 0.65),
            _c("akamaiedge.net", 0.65),
            _c("akamai.net", 0.6),
            _c("akamaiedge-staging.net", 0.6),
        ),
        headers=(
            _h("x-akamai-transformed", None, 0.6, "HTTP header x-akamai-transformed is present"),
            _h("akamai-grn", None, 0.6, "HTTP header akamai-grn is present"),
            _h("server", "akamaighost", 0.55, "HTTP Server header reports AkamaiGHost"),
        ),
        cert_issuers=(_i("akamai", 0.15),),
        asns={"20940": 0.2, "16625": 0.1},
        rdap_patterns=(_i("akamai", 0.2),),
    ),
    ProviderRule(
        name="Fastly",
        cname_suffixes=(_c("fastly.net", 0.65), _c("fastlylb.net", 0.65), _c("fastly-edge.com", 0.55)),
        headers=(
            _h("x-fastly-request-id", None, 0.6, "HTTP header x-fastly-request-id is present"),
            _h("x-served-by", None, 0.15, "HTTP header x-served-by is present", strong=False),
            _h("server", "fastly", 0.5, "HTTP Server header reports Fastly"),
            _h("via", "varnish", 0.1, "HTTP Via header mentions Varnish", strong=False),
        ),
        asns={"54113": 0.2},
        rdap_patterns=(_i("fastly", 0.2),),
    ),
    ProviderRule(
        name="Amazon CloudFront",
        cname_suffixes=(_c("cloudfront.net", 0.7),),
        headers=(
            _h("x-amz-cf-id", None, 0.6, "HTTP header x-amz-cf-id is present"),
            _h("x-amz-cf-pop", None, 0.55, "HTTP header x-amz-cf-pop is present"),
            _h("via", "cloudfront", 0.4, "HTTP Via header reports CloudFront"),
        ),
        cert_issuers=(_i("amazon", 0.1),),
        asns={"16509": 0.15},
        rdap_patterns=(_i("amazon", 0.15), _i("amazon.com", 0.15)),
    ),
    ProviderRule(
        name="Google Cloud CDN",
        cname_suffixes=(
            _c("googlehosted.com", 0.6),
            _c("googleusercontent.com", 0.55),
            _c("gvt1.com", 0.45),
        ),
        headers=(
            _h("server", "google frontend", 0.55, "HTTP Server header reports Google Frontend"),
            _h("via", "google", 0.3, "HTTP Via header mentions Google"),
            _h("x-goog-generation", None, 0.25, "HTTP header x-goog-generation is present"),
            _h("x-cloud-trace-context", None, 0.15, "HTTP header x-cloud-trace-context is present", strong=False),
        ),
        cert_issuers=(_i("google", 0.05),),
        asns={"15169": 0.15},
        rdap_patterns=(_i("google", 0.15),),
    ),
    ProviderRule(
        name="Microsoft Azure CDN",
        cname_suffixes=(
            _c("azureedge.net", 0.65),
            _c("azurefd.net", 0.65),
            _c("microsoftazurefd.net", 0.65),
            _c("trafficmanager.net", 0.4),
            _c("azurewebsites.net", 0.3),
        ),
        headers=(
            _h("x-azure-ref", None, 0.6, "HTTP header x-azure-ref is present"),
            _h("x-azure-requestchain", None, 0.5, "HTTP header x-azure-requestchain is present"),
            _h("x-msedge-ref", None, 0.15, "HTTP header x-msedge-ref is present", strong=False),
            _h("server", "microsoft-azure", 0.5, "HTTP Server header reports Microsoft Azure"),
        ),
        cert_issuers=(_i("microsoft", 0.1),),
        asns={"8075": 0.15},
        rdap_patterns=(_i("microsoft", 0.15), _i("azure", 0.15)),
    ),
    ProviderRule(
        name="Bunny CDN",
        cname_suffixes=(_c("b-cdn.net", 0.7), _c("bunnycdn.com", 0.6), _c("bunny.net", 0.5)),
        headers=(
            _h("server", "bunnycdn", 0.55, "HTTP Server header reports BunnyCDN"),
            _h("x-bunny-", None, 0.5, "HTTP x-bunny-* header is present", prefix=True),
        ),
        asns={"200325": 0.2},
        rdap_patterns=(_i("bunny", 0.2),),
    ),
    ProviderRule(
        name="Imperva",
        cname_suffixes=(_c("incapsula.com", 0.65), _c("impervadns.net", 0.55)),
        headers=(
            _h("x-iinfo", None, 0.55, "HTTP header x-iinfo is present"),
            _h("x-cdn", "incapsula", 0.55, "HTTP x-cdn header reports Incapsula"),
            _h("server", "imperva", 0.5, "HTTP Server header reports Imperva"),
        ),
        asns={"19551": 0.2},
        rdap_patterns=(_i("imperva", 0.2), _i("incapsula", 0.2)),
    ),
    ProviderRule(
        name="Sucuri",
        cname_suffixes=(_c("sucuri.net", 0.65),),
        headers=(
            _h("x-sucuri-id", None, 0.6, "HTTP header x-sucuri-id is present"),
            _h("server", "sucuri", 0.5, "HTTP Server header reports Sucuri"),
        ),
        asns={"30148": 0.2},
        rdap_patterns=(_i("sucuri", 0.2),),
    ),
    ProviderRule(
        name="Edgio / Edgecast",
        cname_suffixes=(_c("edgecastcdn.net", 0.65), _c("systemcdn.net", 0.6), _c("llnwd.net", 0.55)),
        headers=(
            _h("server", "edgecast", 0.55, "HTTP Server header reports Edgecast"),
            _h("x-ec-", None, 0.4, "HTTP x-ec-* header is present", prefix=True),
        ),
        asns={"15133": 0.2, "22822": 0.1},
        rdap_patterns=(_i("edgecast", 0.2), _i("edgio", 0.2)),
    ),
    ProviderRule(
        name="KeyCDN",
        cname_suffixes=(_c("kxcdn.com", 0.7),),
        headers=(
            _h("server", "keycdn", 0.55, "HTTP Server header reports KeyCDN"),
            _h("x-cdn", "keycdn", 0.5, "HTTP x-cdn header reports KeyCDN"),
        ),
        rdap_patterns=(_i("keycdn", 0.2),),
    ),
    ProviderRule(
        name="Gcore",
        cname_suffixes=(_c("gcdn.co", 0.65), _c("gcorelabs.net", 0.55)),
        headers=(
            _h("server", "gcore", 0.55, "HTTP Server header reports Gcore"),
            _h("x-gcore-", None, 0.45, "HTTP x-gcore-* header is present", prefix=True),
        ),
        asns={"199524": 0.2},
        rdap_patterns=(_i("gcore", 0.2),),
    ),
    ProviderRule(
        name="StackPath",
        cname_suffixes=(_c("stackpathdns.com", 0.65), _c("netdna-cdn.com", 0.65)),
        headers=(
            _h("server", "stackpath", 0.55, "HTTP Server header reports StackPath"),
            _h("x-sp-", None, 0.4, "HTTP x-sp-* header is present", prefix=True),
        ),
        asns={"12989": 0.2, "20446": 0.15},
        rdap_patterns=(_i("stackpath", 0.2), _i("netdna", 0.2)),
    ),
    ProviderRule(
        name="Vercel",
        cname_suffixes=(_c("vercel-dns.com", 0.65), _c("vercel.app", 0.4)),
        headers=(
            _h("x-vercel-id", None, 0.6, "HTTP header x-vercel-id is present"),
            _h("x-vercel-cache", None, 0.5, "HTTP header x-vercel-cache is present"),
            _h("server", "vercel", 0.5, "HTTP Server header reports Vercel"),
        ),
        asns={"16509": 0.05},
        rdap_patterns=(_i("vercel", 0.2),),
    ),
    ProviderRule(
        name="Netlify",
        cname_suffixes=(_c("netlify.app", 0.5), _c("netlify.com", 0.45)),
        headers=(
            _h("x-nf-request-id", None, 0.6, "HTTP header x-nf-request-id is present"),
            _h("server", "netlify", 0.5, "HTTP Server header reports Netlify"),
        ),
        rdap_patterns=(_i("netlify", 0.2),),
    ),
)


def _suffix_match(value: str, suffix: str) -> bool:
    value = value.lower().rstrip(".")
    suffix = suffix.lower().rstrip(".")
    return value == suffix or value.endswith("." + suffix)


def _header_matches(header_key: str, header_value: str, rule: HeaderRule) -> bool:
    if rule.prefix:
        if not header_key.startswith(rule.key):
            return False
    elif header_key != rule.key:
        return False
    if rule.pattern is None:
        return True
    return rule.pattern in header_value.lower()


def _cloudflare_analysis(
    dns: DNSResult | None,
    asn_infos: Iterable[ASNInfo],
    tls_results: Iterable[TLSResult],
    http_results: Iterable[HTTPResult],
    ranges: CloudflareRanges | None,
) -> dict[str, Any]:
    asn_rows = list(asn_infos)
    tls_rows = list(tls_results)
    http_rows = list(http_results)
    cname_cloudflare = bool(dns and any(_suffix_match(name, "cloudflare.net") or _suffix_match(name, "cloudflare.com") for name in dns.cnames))
    ns_cloudflare = bool(dns and any(_suffix_match(name, "ns.cloudflare.com") for name in dns.ns))
    asn_cloudflare = any("13335" in row.asns for row in asn_rows)
    header_cloudflare = False
    for result in http_rows:
        headers = result.headers
        if "cf-ray" in headers or "cf-cache-status" in headers or "cloudflare" in headers.get("server", "").lower():
            header_cloudflare = True
            break
    range_membership = {row.ip: ranges.contains(row.ip) if ranges else None for row in asn_rows}
    any_range = any(value is True for value in range_membership.values())
    tls_ok = any(row.success for row in tls_rows)
    notes: list[str] = []
    if any_range and not (cname_cloudflare or header_cloudflare):
        notes.append("Official Cloudflare IP range membership alone does not prove the domain is hosted by Cloudflare.")
    if asn_cloudflare and not (cname_cloudflare or header_cloudflare):
        notes.append("Cloudflare ASN 13335 alone does not prove the domain is hosted by Cloudflare.")
    return {
        "asn_cloudflare": asn_cloudflare,
        "ip_in_official_ranges": range_membership,
        "any_ip_in_official_ranges": any_range,
        "cname_cloudflare": cname_cloudflare,
        "ns_cloudflare": ns_cloudflare,
        "http_header_cloudflare": header_cloudflare,
        "tls_handshake_ok": tls_ok,
        "range_source": list(ranges.source) if ranges else [],
        "range_fetched_at": ranges.fetched_at if ranges else None,
        "range_cache_stale": ranges.stale if ranges else None,
        "range_errors": list(ranges.errors) if ranges else [],
        "notes": notes,
    }


def _confidence_label(score: float) -> str:
    if score >= 0.8:
        return "high"
    if score >= 0.6:
        return "medium"
    if score >= 0.4:
        return "low"
    if score > 0:
        return "very_low"
    return "none"


def identify_cdn(
    *,
    hostname: str,
    dns: DNSResult | None = None,
    asn_infos: Iterable[ASNInfo] = (),
    tls_results: Iterable[TLSResult] = (),
    http_results: Iterable[HTTPResult] = (),
    ranges: CloudflareRanges | None = None,
) -> CDNResult:
    asn_rows = list(asn_infos)
    tls_rows = list(tls_results)
    http_rows = list(http_results)
    signals: dict[tuple[str, str, str], CDNSignal] = {}

    def add(provider: str, method: str, weight: float, evidence: str, strong: bool) -> None:
        key = (provider, method, evidence)
        signals[key] = CDNSignal(provider, method, weight, evidence, strong)

    cnames = list(dns.cnames) if dns else []
    nameservers = list(dns.ns) if dns else []
    for rule in PROVIDER_RULES:
        for name in cnames:
            for match in rule.cname_suffixes:
                if _suffix_match(name, match.suffix):
                    add(rule.name, "cname", match.weight, f"{match.label} ({name})", True)
        for name in nameservers:
            for match in rule.ns_suffixes:
                if _suffix_match(name, match.suffix):
                    add(rule.name, "dns_ns", match.weight, f"{match.label} ({name})", False)

        for result in http_rows:
            for key, value in result.headers.items():
                if key.startswith("_"):
                    continue
                for header_rule in rule.headers:
                    if _header_matches(key, value, header_rule):
                        add(
                            rule.name,
                            "http_header",
                            header_rule.weight,
                            f"{header_rule.label} ({key}: {value[:160]})",
                            header_rule.strong,
                        )

        for result in tls_rows:
            issuer = (result.certificate.issuer or "").lower() if result.certificate else ""
            if not issuer:
                continue
            for match in rule.cert_issuers:
                if match.suffix in issuer:
                    add(rule.name, "tls_certificate", match.weight, f"{match.label} ({result.certificate.issuer})", False)

        for asn in asn_rows:
            for asn_value, weight in rule.asns.items():
                if asn_value in asn.asns:
                    org = f" ({asn.as_name})" if asn.as_name else ""
                    add(rule.name, "asn", weight, f"IP {asn.ip} originated by AS{asn_value}{org}", False)

        for asn in asn_rows:
            if not asn.rdap:
                continue
            rdap_text = " ".join(
                str(item)
                for item in (
                    asn.rdap.get("name"),
                    asn.rdap.get("handle"),
                    " ".join(asn.rdap.get("orgs", []) or []),
                )
                if item
            ).lower()
            for match in rule.rdap_patterns:
                if rdap_text and match.suffix in rdap_text:
                    add(rule.name, "rdap", match.weight, f"{match.label} ({rdap_text[:160]})", False)

    if ranges is not None:
        for asn in asn_rows:
            if ranges.contains(asn.ip):
                add(
                    "Cloudflare",
                    "official_ip_range",
                    0.15,
                    f"IP {asn.ip} is within Cloudflare's official published ranges; this alone is not proof of hosting",
                    False,
                )

    grouped: dict[str, list[CDNSignal]] = {}
    for signal in signals.values():
        grouped.setdefault(signal.provider, []).append(signal)

    candidates: list[dict[str, Any]] = []
    for provider, provider_signals in grouped.items():
        score = min(1.0, sum(item.weight for item in provider_signals))
        has_strong = any(item.strong for item in provider_signals)
        if not has_strong:
            score = min(score, 0.35)
        candidates.append(
            {
                "provider": provider,
                "confidence": round(score, 3),
                "confidence_label": _confidence_label(score),
                "has_strong_signal": has_strong,
                "methods": sorted({item.method for item in provider_signals}),
                "evidence": [
                    {
                        "method": item.method,
                        "weight": item.weight,
                        "evidence": item.evidence,
                        "strong": item.strong,
                    }
                    for item in provider_signals
                ],
            }
        )
    candidates.sort(key=lambda item: (item["confidence"], item["has_strong_signal"]), reverse=True)
    top = candidates[0] if candidates else None
    detected = bool(top and top["confidence"] >= 0.5 and top["has_strong_signal"])
    selected = top if detected else None
    evidence = list(signals.values()) if selected is None else [s for s in signals.values() if s.provider == selected["provider"]]
    methods = sorted({item.method for item in evidence})
    cloudflare = _cloudflare_analysis(dns, asn_rows, tls_rows, http_rows, ranges)
    notes: list[str] = list(cloudflare.get("notes", []))
    if not detected and candidates:
        notes.append(
            "Candidate signals were insufficient for identification. IP address, ASN, RDAP ownership, "
            "and official range membership are supporting signals, never sufficient alone."
        )
    if not candidates:
        notes.append("No CDN-specific CNAME, HTTP header, TLS issuer, ASN, or RDAP pattern was observed.")
    return CDNResult(
        provider=selected["provider"] if selected else "Unknown",
        detected=detected,
        confidence=float(selected["confidence"] if selected else (top["confidence"] if top else 0.0)),
        confidence_label=_confidence_label(float(selected["confidence"] if selected else (top["confidence"] if top else 0.0))),
        methods=methods,
        evidence=evidence,
        candidates=candidates,
        cloudflare=cloudflare,
        disclaimer=CDN_DISCLAIMER,
        notes=notes,
    )
