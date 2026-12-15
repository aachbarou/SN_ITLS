"""TLS/SNI probing using only Python's ``ssl`` and ``socket`` modules.

The probe layer is deliberately small and injectable: tests can supply fake
sockets, fake SSL contexts, and a fake certificate decoder, so the unit suite
never opens a network connection or depends on OpenSSL server behavior.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import socket
import ssl
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Sequence

from .models import (
    AUTHORIZATION_NOTICE,
    SEVERITY_ORDER,
    AuditReport,
    CertificateInfo,
    Finding,
    ProbeResult,
    SniSummary,
)

LOG = logging.getLogger(__name__)

DEFAULT_TLS_VERSIONS = ("TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3")
TLS_VERSION_MAP: dict[str, ssl.TLSVersion] = {
    "TLSv1.0": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}
VERSION_ORDER = {label: index for index, label in enumerate(DEFAULT_TLS_VERSIONS)}
WEAK_TLS_VERSIONS = frozenset({"TLSv1.0", "TLSv1.1"})
WEAK_CIPHER_MARKERS = ("RC4", "3DES", "DES", "NULL", "EXPORT", "ANON", "MD5")
LOCAL_POLICY_MARKERS = (
    "NO CIPHERS AVAILABLE",
    "NO_CIPHERS_AVAILABLE",
    "NO PROTOCOLS AVAILABLE",
    "NO_PROTOCOLS_AVAILABLE",
    "UNSUPPORTED_PROTOCOL",
    "UNSUPPORTED PROTOCOL",
    "NO APPROPRIATE CIPHER",
    "NO CIPHER CAN BE SELECTED",
)

LIMITATIONS = (
    "TLS 1.3 cipher suites cannot be individually restricted with Python's "
    "standard-library ssl module; only the negotiated TLS 1.3 suite is reported.",
    "TLS 1.0/1.1 probes may be inconclusive when local OpenSSL policy disables "
    "legacy protocols or ciphers. Inconclusive results are not treated as proof "
    "that the server lacks support.",
    "Cipher enumeration is limited to TLS 1.2 suites exposed by the local "
    "OpenSSL build and only runs when a TLS 1.2 handshake succeeds. TLS "
    "1.0/1.1 suites are reported only as negotiated, not exhaustively.",
    "A successful handshake does not establish application-layer authorization "
    "or correct virtual-host routing.",
    "SNI-dependent differences may be intentional tenant routing; review any "
    "routing finding against the target's documented design.",
    "This tool does not test TLS compression, renegotiation, certificate "
    "revocation, or application protocols.",
)


def _unique(values: Iterable[object]) -> list[object]:
    """Deduplicate while preserving order."""

    return list(dict.fromkeys(values))


def _sort_versions(values: Iterable[str]) -> list[str]:
    return sorted(set(values), key=lambda item: VERSION_ORDER.get(item, 99))


def parse_tls_versions(value: str | Sequence[str]) -> list[str]:
    """Parse comma-separated version aliases into canonical labels."""

    if isinstance(value, str):
        tokens = [item.strip() for item in value.split(",") if item.strip()]
    else:
        tokens = [str(item).strip() for item in value if str(item).strip()]

    aliases = {
        "1.0": "TLSv1.0",
        "tls1.0": "TLSv1.0",
        "tlsv1.0": "TLSv1.0",
        "1.1": "TLSv1.1",
        "tls1.1": "TLSv1.1",
        "tlsv1.1": "TLSv1.1",
        "1.2": "TLSv1.2",
        "tls1.2": "TLSv1.2",
        "tlsv1.2": "TLSv1.2",
        "1.3": "TLSv1.3",
        "tls1.3": "TLSv1.3",
        "tlsv1.3": "TLSv1.3",
    }

    expanded: list[str] = []
    for token in tokens:
        lowered = token.lower()
        if lowered in {"all", "default"}:
            expanded.extend(DEFAULT_TLS_VERSIONS)
        elif lowered == "modern":
            expanded.extend(("TLSv1.2", "TLSv1.3"))
        elif lowered == "legacy":
            expanded.extend(("TLSv1.0", "TLSv1.1"))
        elif lowered in aliases:
            expanded.append(aliases[lowered])
        else:
            raise ValueError(f"unsupported TLS version selector: {token!r}")

    if not expanded:
        raise ValueError("at least one TLS version must be selected")
    return _sort_versions(expanded)


def normalize_sni(value: str) -> str:
    """Validate and normalize a DNS name suitable for a TLS SNI extension."""

    candidate = value.strip().rstrip(".")
    if not candidate:
        raise ValueError("SNI cannot be empty")
    if any(character.isspace() or ord(character) < 32 for character in candidate):
        raise ValueError("SNI cannot contain whitespace or control characters")

    try:
        ascii_name = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"SNI is not a valid IDNA name: {value!r}") from exc

    try:
        ipaddress.ip_address(ascii_name)
    except ValueError:
        pass
    else:
        raise ValueError("SNI must be a DNS name, not an IP address")

    if len(ascii_name) > 253:
        raise ValueError("SNI exceeds the 253-character DNS name limit")

    for label in ascii_name.split("."):
        if not label or len(label) > 63:
            raise ValueError(f"invalid DNS label in SNI: {label!r}")
        if label.startswith("-") or label.endswith("-"):
            raise ValueError(f"DNS labels cannot start or end with '-': {label!r}")
        if not all(character.isalnum() or character == "-" for character in label):
            raise ValueError(f"invalid character in SNI label: {label!r}")

    return ascii_name.lower()


def normalize_target_host(value: str) -> str:
    """Accept an IP literal or DNS hostname as a connection target."""

    candidate = value.strip().rstrip(".")
    if not candidate:
        raise ValueError("target host cannot be empty")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return normalize_sni(candidate)


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _parse_cert_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    formats = ("%b %d %H:%M:%S %Y GMT", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ")
    for fmt in formats:
        try:
            parsed = datetime.strptime(value, fmt)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    return None


def _rdn_to_text(rdn: object) -> str:
    parts: list[str] = []
    if not rdn:
        return ""
    try:
        for entry in rdn:  # type: ignore[union-attr]
            for key, value in entry:
                parts.append(f"{key}={value}")
    except (TypeError, ValueError):
        return ""
    return ", ".join(parts)


def _extract_common_name(rdn: object) -> str | None:
    if not rdn:
        return None
    try:
        for entry in rdn:  # type: ignore[union-attr]
            for key, value in entry:
                if str(key).lower() in {"commonname", "cn"}:
                    return str(value)
    except (TypeError, ValueError):
        return None
    return None


def decode_der_certificate(der: bytes) -> CertificateInfo:
    """Decode a DER certificate using the standard library when available.

    The public ``ssl`` API does not expose a DER decoder. CPython ships an
    internal helper used by ``getpeercert()``; if that helper is unavailable or
    rejects a certificate, the SHA-256 fingerprint is still returned.
    """

    fingerprint = hashlib.sha256(der).hexdigest()
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if not der or decoder is None:
        return CertificateInfo(sha256=fingerprint)

    path = ""
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        with tempfile.NamedTemporaryFile(
            "w", suffix=".pem", delete=False, encoding="ascii"
        ) as handle:
            handle.write(pem)
            path = handle.name
        certificate = decoder(path)
    except Exception as exc:  # The decoder is internal and may reject odd certs.
        LOG.debug("stdlib certificate decode failed: %s", exc)
        return CertificateInfo(sha256=fingerprint)
    finally:
        if path:
            try:
                Path(path).unlink(missing_ok=True)
            except OSError:
                pass

    san_entries = list(certificate.get("subjectAltName", ()) or ())
    sans = [f"{kind}:{value}" for kind, value in san_entries]
    not_before_dt = _parse_cert_datetime(certificate.get("notBefore"))
    not_after_dt = _parse_cert_datetime(certificate.get("notAfter"))
    days_remaining = (
        (not_after_dt - datetime.now(timezone.utc)).days if not_after_dt else None
    )

    return CertificateInfo(
        subject=_rdn_to_text(certificate.get("subject")),
        subject_cn=_extract_common_name(certificate.get("subject")),
        issuer=_rdn_to_text(certificate.get("issuer")),
        sans=sans,
        san_present=bool(san_entries),
        not_before=not_before_dt.isoformat() if not_before_dt else certificate.get("notBefore"),
        not_after=not_after_dt.isoformat() if not_after_dt else certificate.get("notAfter"),
        serial=certificate.get("serialNumber"),
        sha256=fingerprint,
        days_remaining=days_remaining,
    )


def _normalize_dns_identity(value: str) -> str:
    candidate = value.strip().rstrip(".")
    wildcard = candidate.startswith("*.")
    if wildcard:
        candidate = candidate[2:]
    try:
        candidate = candidate.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    candidate = candidate.lower()
    return f"*.{candidate}" if wildcard else candidate


def _wildcard_match(pattern: str, hostname: str) -> bool:
    """RFC 6125-style single left-most wildcard match."""

    normalized_pattern = _normalize_dns_identity(pattern)
    normalized_host = _normalize_dns_identity(hostname)
    if normalized_pattern == normalized_host:
        return True
    if not normalized_pattern.startswith("*."):
        return False
    suffix = normalized_pattern[2:]
    label, separator, remainder = normalized_host.partition(".")
    return bool(label) and separator == "." and remainder == suffix


def certificate_hostname_match(
    sni: str | None, certificate: CertificateInfo | None
) -> tuple[bool | None, str | None]:
    """Compare the requested SNI with certificate SANs, falling back to CN.

    If any SAN extension is present, CN is intentionally ignored. This mirrors
    modern hostname-validation behavior and avoids giving false confidence to
    CN-only legacy configurations.
    """

    if certificate is None:
        return False, "server did not present a certificate"
    if not sni:
        return None, "no SNI supplied; certificate identity was not compared"

    dns_sans = [item.split(":", 1)[1] for item in certificate.sans if item.startswith("DNS:")]
    ip_sans = [
        item.split(":", 1)[1]
        for item in certificate.sans
        if item.startswith("IP Address:") or item.startswith("IP:")
    ]

    try:
        address = ipaddress.ip_address(sni)
    except ValueError:
        address = None

    if address is not None:
        normalized_address = str(address)
        for ip_san in ip_sans:
            try:
                if str(ipaddress.ip_address(ip_san)) == normalized_address:
                    return True, None
            except ValueError:
                continue
        return False, f"certificate has no IP SAN for {normalized_address}"

    if dns_sans:
        for pattern in dns_sans:
            if _wildcard_match(pattern, sni):
                return True, None
        preview = ", ".join(dns_sans[:8])
        return False, f"SNI {sni} is not covered by certificate DNS SANs: {preview}"

    if certificate.san_present:
        return False, "certificate has a SAN extension but no DNS SAN for the requested SNI"

    common_name = certificate.subject_cn
    if common_name and _wildcard_match(common_name, sni):
        return True, None
    if common_name:
        return False, f"SNI {sni} does not match certificate commonName {common_name}"
    return False, "certificate has no DNS SAN or commonName"


class RateLimiter:
    """Simple monotonic-clock rate limiter expressed in probes per second."""

    def __init__(
        self,
        probes_per_second: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if probes_per_second < 0:
            raise ValueError("rate limit cannot be negative")
        self._interval = 0.0 if probes_per_second == 0 else 1.0 / probes_per_second
        self._clock = clock
        self._sleep = sleep
        self._last_probe: float | None = None

    def wait(self) -> float:
        """Sleep as needed and return the number of seconds spent waiting."""

        if self._interval == 0:
            return 0.0
        now = self._clock()
        waited = 0.0
        if self._last_probe is not None:
            remaining = self._interval - (now - self._last_probe)
            if remaining > 0:
                self._sleep(remaining)
                waited = remaining
                now = self._clock()
        self._last_probe = now
        return waited


def default_context_factory(
    verify_chain: bool,
    version_label: str | None,
    cipher: str | None,
) -> ssl.SSLContext:
    """Build a client context for one controlled probe.

    Hostname checking is always disabled here because certificate identity is
    compared separately. When ``verify_chain`` is true, the trust chain is still
    verified with ``CERT_REQUIRED``; otherwise the handshake is diagnostic-only.
    """

    if verify_chain:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_REQUIRED
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    if version_label is not None:
        try:
            version = TLS_VERSION_MAP[version_label]
        except KeyError as exc:
            raise ValueError(f"unsupported TLS version: {version_label!r}") from exc
        context.minimum_version = version
        context.maximum_version = version
        if version in {ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1}:
            # OpenSSL 3 commonly disables legacy ciphers at its default security
            # level. Lower it only for this diagnostic client context so a
            # legacy server result can be observed; the report marks such
            # probes as locally policy-limited when setup still fails.
            try:
                context.set_ciphers("DEFAULT:@SECLEVEL=0")
            except ssl.SSLError:
                pass

    if cipher is not None:
        context.set_ciphers(cipher)
    return context


def default_connection_factory(address: tuple[str, int], timeout: float) -> socket.socket:
    raw = socket.create_connection(address, timeout=timeout)
    raw.settimeout(timeout)
    return raw


def _format_peer_address(peer: object) -> str | None:
    if not isinstance(peer, tuple) or len(peer) < 2:
        return None
    host, port = peer[0], peer[1]
    if not isinstance(host, str):
        return None
    if ":" in host:
        return f"[{host}]:{port}"
    return f"{host}:{port}"


def _get_peer_address(tls_socket: object, raw_socket: object) -> str | None:
    for candidate in (tls_socket, raw_socket):
        getpeername = getattr(candidate, "getpeername", None)
        if getpeername is None:
            continue
        try:
            formatted = _format_peer_address(getpeername())
        except OSError:
            continue
        if formatted:
            return formatted
    return None


def _error_text(exc: BaseException) -> str:
    return str(exc) or type(exc).__name__


def _is_local_policy_error(exc: BaseException) -> bool:
    text = f"{type(exc).__name__} {exc}".upper()
    return any(marker in text for marker in LOCAL_POLICY_MARKERS)


def _looks_like_certificate_error(probe: ProbeResult) -> bool:
    text = f"{probe.error_type or ''} {probe.error or ''}".lower()
    return (
        "sslcertverificationerror" in text
        or "certificate verify failed" in text
        or "certificate_verify_failed" in text
    )


def _is_weak_cipher(name: str | None) -> bool:
    if not name:
        return False
    upper = name.upper()
    return any(marker in upper for marker in WEAK_CIPHER_MARKERS)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class TlsSniAuditor:
    """Run controlled TLS/SNI probes and turn observations into findings."""

    def __init__(
        self,
        host: str,
        port: int = 443,
        *,
        sni_values: Sequence[str] | None = None,
        timeout: float = 5.0,
        tls_versions: str | Sequence[str] | None = None,
        enumerate_ciphers: bool = True,
        verify_chain: bool = True,
        rate_limit: float = 5.0,
        baseline_sni: str | None = None,
        connection_factory: Callable[[tuple[str, int], float], object] | None = None,
        context_factory: Callable[[bool, str | None, str | None], object] | None = None,
        certificate_decoder: Callable[[bytes], CertificateInfo] | None = None,
    ) -> None:
        self.host = normalize_target_host(host)
        if not 1 <= int(port) <= 65535:
            raise ValueError("port must be between 1 and 65535")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        if rate_limit < 0:
            raise ValueError("rate limit cannot be negative")

        self.port = int(port)
        self.timeout = float(timeout)
        self.rate_limit = float(rate_limit)
        self.tls_versions = parse_tls_versions(tls_versions or DEFAULT_TLS_VERSIONS)
        self.enumerate_ciphers = bool(enumerate_ciphers)
        self.verify_chain = bool(verify_chain)
        self.rate_limiter = RateLimiter(rate_limit)
        self._connection_factory = connection_factory or default_connection_factory
        self._context_factory = context_factory or default_context_factory
        self._certificate_decoder = certificate_decoder or decode_der_certificate
        self._clock = time.perf_counter
        self._errors: list[str] = []

        requested_snis = [normalize_sni(item) for item in (sni_values or ())]
        if not requested_snis:
            requested_snis = [None] if _is_ip_literal(self.host) else [self.host]
        self.snis: list[str | None] = list(dict.fromkeys(requested_snis))

        self.baseline_sni = normalize_sni(baseline_sni) if baseline_sni else self.snis[0]
        if self.baseline_sni not in self.snis:
            self.snis.insert(0, self.baseline_sni)

    def audit(self) -> AuditReport:
        """Run all configured probes and return a complete report object."""

        started = self._clock()
        probes: list[ProbeResult] = []

        for sni in self.snis:
            version_results: list[ProbeResult] = []
            for version in self.tls_versions:
                self.rate_limiter.wait()
                result = self._probe(sni, version, kind="version")
                probes.append(result)
                version_results.append(result)

            if self.verify_chain:
                preferred = next(
                    (
                        item
                        for item in version_results
                        if item.success and item.requested_version in {"TLSv1.3", "TLSv1.2"}
                    ),
                    None,
                ) or next((item for item in version_results if item.success), None)
                if preferred is not None:
                    self.rate_limiter.wait()
                    chain_probe = self._probe(
                        sni,
                        preferred.requested_version,
                        kind="chain",
                        verify_chain=True,
                    )
                    probes.append(chain_probe)
                    preferred.chain_verified = chain_probe.success
                    preferred.chain_error = chain_probe.error

            tls12_supported = any(
                item.success and item.requested_version == "TLSv1.2"
                for item in version_results
            )
            if self.enumerate_ciphers and tls12_supported:
                probes.extend(self._enumerate_tls12_ciphers(sni))

        summaries = self._build_sni_summaries(probes)
        findings = self._build_findings(probes, summaries)
        summary = self._build_summary(probes, summaries, findings, started)

        return AuditReport(
            generated_at=_utc_now_iso(),
            target_host=self.host,
            target_port=self.port,
            sni_values=self.snis,
            baseline_sni=self.baseline_sni,
            options={
                "timeout_seconds": self.timeout,
                "rate_limit_probes_per_second": self.rate_limit,
                "tls_versions": self.tls_versions,
                "enumerate_ciphers": self.enumerate_ciphers,
                "verify_chain": self.verify_chain,
            },
            probes=probes,
            sni_summaries=summaries,
            findings=findings,
            summary=summary,
            errors=_unique(self._errors),
            limitations=list(LIMITATIONS),
            authorization_notice=AUTHORIZATION_NOTICE,
            authorization_acknowledged=True,
        )

    def _probe(
        self,
        sni: str | None,
        version_label: str,
        *,
        kind: str,
        requested_cipher: str | None = None,
        verify_chain: bool = False,
    ) -> ProbeResult:
        """Perform exactly one connection and handshake."""

        started = self._clock()
        raw_socket: object | None = None
        tls_socket: object | None = None
        connect_started: float | None = None
        handshake_started: float | None = None
        connect_ms: float | None = None
        handshake_ms: float | None = None
        peer_address: str | None = None
        phase = "context"

        try:
            context = self._context_factory(verify_chain, version_label, requested_cipher)
            phase = "connect"
            connect_started = self._clock()
            raw_socket = self._connection_factory((self.host, self.port), self.timeout)
            try:
                raw_socket.settimeout(self.timeout)  # type: ignore[attr-defined]
            except AttributeError:
                pass
            connect_ms = (self._clock() - connect_started) * 1000.0
            peer_address = _get_peer_address(raw_socket, raw_socket)

            phase = "handshake"
            handshake_started = self._clock()
            tls_socket = context.wrap_socket(raw_socket, server_hostname=sni)  # type: ignore[attr-defined]
            handshake_ms = (self._clock() - handshake_started) * 1000.0

            cipher_info: object = None
            cipher_method = getattr(tls_socket, "cipher", None)
            if cipher_method is not None:
                try:
                    cipher_info = cipher_method()
                except Exception:  # Some fake or lazy sockets may not expose cipher().
                    cipher_info = None

            negotiated_cipher: str | None = None
            cipher_bits: int | None = None
            if isinstance(cipher_info, tuple) and cipher_info:
                if isinstance(cipher_info[0], str):
                    negotiated_cipher = cipher_info[0]
                if len(cipher_info) > 2 and isinstance(cipher_info[2], int):
                    cipher_bits = cipher_info[2]

            version_method = getattr(tls_socket, "version", None)
            negotiated_version = version_method() if version_method is not None else None

            certificate_der: bytes | None = None
            cert_method = getattr(tls_socket, "getpeercert", None)
            if cert_method is not None:
                try:
                    certificate_der = cert_method(binary_form=True)
                except Exception as exc:
                    self._errors.append(f"certificate extraction failed for SNI {sni}: {_error_text(exc)}")

            certificate: CertificateInfo | None = None
            if certificate_der:
                try:
                    certificate = self._certificate_decoder(certificate_der)
                except Exception as exc:
                    self._errors.append(f"certificate decode failed for SNI {sni}: {_error_text(exc)}")

            hostname_match, hostname_reason = certificate_hostname_match(sni, certificate)
            total_ms = (self._clock() - started) * 1000.0
            return ProbeResult(
                kind=kind,
                sni=sni,
                requested_version=version_label,
                requested_cipher=requested_cipher,
                success=True,
                remote_address=_get_peer_address(tls_socket, raw_socket) or peer_address,
                negotiated_version=negotiated_version or version_label,
                negotiated_cipher=negotiated_cipher,
                cipher_bits=cipher_bits,
                certificate=certificate,
                hostname_match=hostname_match,
                hostname_match_reason=hostname_reason,
                chain_verified=True if kind == "chain" else None,
                chain_error=None,
                connect_ms=round(connect_ms, 3) if connect_ms is not None else None,
                handshake_ms=round(handshake_ms, 3) if handshake_ms is not None else None,
                total_ms=round(total_ms, 3),
            )
        except ssl.SSLCertVerificationError as exc:
            if phase == "handshake" and handshake_started is not None:
                handshake_ms = (self._clock() - handshake_started) * 1000.0
            total_ms = (self._clock() - started) * 1000.0
            error = _error_text(exc)
            return ProbeResult(
                kind=kind,
                sni=sni,
                requested_version=version_label,
                requested_cipher=requested_cipher,
                success=False,
                remote_address=peer_address,
                chain_verified=False if kind == "chain" else None,
                chain_error=error if kind == "chain" else None,
                connect_ms=round(connect_ms, 3) if connect_ms is not None else None,
                handshake_ms=round(handshake_ms, 3) if handshake_ms is not None else None,
                total_ms=round(total_ms, 3),
                error_phase=phase,
                error_type=type(exc).__name__,
                error=error,
            )
        except (ssl.SSLError, TimeoutError, OSError) as exc:
            if phase == "handshake" and handshake_started is not None:
                handshake_ms = (self._clock() - handshake_started) * 1000.0
            total_ms = (self._clock() - started) * 1000.0
            return ProbeResult(
                kind=kind,
                sni=sni,
                requested_version=version_label,
                requested_cipher=requested_cipher,
                success=False,
                remote_address=peer_address,
                chain_verified=False if kind == "chain" else None,
                chain_error=_error_text(exc) if kind == "chain" else None,
                connect_ms=round(connect_ms, 3) if connect_ms is not None else None,
                handshake_ms=round(handshake_ms, 3) if handshake_ms is not None else None,
                total_ms=round(total_ms, 3),
                error_phase=phase,
                error_type=type(exc).__name__,
                error=_error_text(exc),
                local_policy_limited=_is_local_policy_error(exc),
            )
        except Exception as exc:
            # Keep one malformed probe from aborting the whole authorized audit.
            total_ms = (self._clock() - started) * 1000.0
            self._errors.append(
                f"unexpected probe error for SNI {sni} / {version_label}: {_error_text(exc)}"
            )
            return ProbeResult(
                kind=kind,
                sni=sni,
                requested_version=version_label,
                requested_cipher=requested_cipher,
                success=False,
                remote_address=peer_address,
                connect_ms=round(connect_ms, 3) if connect_ms is not None else None,
                handshake_ms=round(handshake_ms, 3) if handshake_ms is not None else None,
                total_ms=round(total_ms, 3),
                error_phase=phase,
                error_type=type(exc).__name__,
                error=_error_text(exc),
                local_policy_limited=phase == "context",
            )
        finally:
            for candidate in (tls_socket, raw_socket):
                if candidate is None:
                    continue
                close = getattr(candidate, "close", None)
                if close is None:
                    continue
                try:
                    close()
                except OSError:
                    pass

    def _enumerate_tls12_ciphers(self, sni: str | None) -> list[ProbeResult]:
        """Try each locally available TLS 1.2 suite one at a time.

        TLS 1.3 cipher selection is not configurable through Python's public
        standard-library API, so TLS 1.3 is represented by the negotiated suite
        from the version probe only.
        """

        try:
            discovery_context = self._context_factory(False, "TLSv1.2", None)
            raw_ciphers = discovery_context.get_ciphers()  # type: ignore[attr-defined]
        except Exception as exc:
            self._errors.append(f"TLS 1.2 cipher candidate discovery failed: {_error_text(exc)}")
            return []

        candidates: list[str] = []
        for item in raw_ciphers:
            if not isinstance(item, dict):
                continue
            name = item.get("name")
            protocol = item.get("protocol")
            if not isinstance(name, str) or protocol != "TLSv1.2":
                continue
            upper = name.upper()
            # PSK/SRP suites need pre-shared-key or SRP configuration and would
            # otherwise create misleading local setup failures for normal servers.
            if "PSK" in upper or "SRP" in upper:
                continue
            candidates.append(name)

        results: list[ProbeResult] = []
        for cipher in sorted(set(candidates)):
            self.rate_limiter.wait()
            results.append(
                self._probe(
                    sni,
                    "TLSv1.2",
                    kind="cipher",
                    requested_cipher=cipher,
                    verify_chain=False,
                )
            )
        if not results:
            self._errors.append("no TLS 1.2 cipher candidates were available locally")
        return results

    def _build_sni_summaries(self, probes: list[ProbeResult]) -> list[SniSummary]:
        version_probes = [item for item in probes if item.kind == "version"]
        chain_probes = [item for item in probes if item.kind == "chain"]
        cipher_probes = [item for item in probes if item.kind == "cipher"]
        summaries: list[SniSummary] = []

        for sni in self.snis:
            per_sni_versions = [item for item in version_probes if item.sni == sni]
            per_sni_chain = [item for item in chain_probes if item.sni == sni]
            per_sni_ciphers = [item for item in cipher_probes if item.sni == sni]

            supported = _sort_versions(
                item.negotiated_version or item.requested_version or ""
                for item in per_sni_versions
                if item.success
            )
            rejected = _sort_versions(
                item.requested_version or ""
                for item in per_sni_versions
                if not item.success and not item.local_policy_limited
            )
            inconclusive = _sort_versions(
                item.requested_version or ""
                for item in per_sni_versions
                if not item.success and item.local_policy_limited
            )

            certificate = next(
                (item.certificate for item in per_sni_versions if item.success and item.certificate),
                None,
            )
            hostname_match = next(
                (
                    item.hostname_match
                    for item in per_sni_versions
                    if item.success and item.hostname_match is not None
                ),
                None,
            )
            hostname_reason = next(
                (
                    item.hostname_match_reason
                    for item in per_sni_versions
                    if item.success and item.hostname_match_reason
                ),
                None,
            )
            chain = per_sni_chain[0] if per_sni_chain else None
            observed_ciphers = _unique(
                item.negotiated_cipher
                for item in [*per_sni_versions, *per_sni_ciphers]
                if item.success and item.negotiated_cipher
            )
            accepted_tls12 = _unique(
                item.requested_cipher or item.negotiated_cipher
                for item in per_sni_ciphers
                if item.success and (item.requested_cipher or item.negotiated_cipher)
            )
            cipher_scan_performed = bool(
                self.enumerate_ciphers and "TLSv1.2" in supported
            )

            summaries.append(
                SniSummary(
                    sni=sni,
                    baseline=sni == self.baseline_sni,
                    supported_versions=supported,
                    rejected_versions=rejected,
                    inconclusive_versions=inconclusive,
                    observed_ciphers=observed_ciphers,  # type: ignore[arg-type]
                    accepted_tls12_ciphers=accepted_tls12,  # type: ignore[arg-type]
                    cipher_scan_performed=cipher_scan_performed,
                    certificate=certificate,
                    hostname_match=hostname_match,
                    hostname_match_reason=hostname_reason,
                    chain_verified=chain.success if chain else None,
                    chain_error=chain.error if chain and not chain.success else None,
                )
            )

        baseline = next((item for item in summaries if item.baseline), None)
        baseline_fingerprint = (
            baseline.certificate.sha256
            if baseline and baseline.certificate and baseline.certificate.sha256
            else None
        )
        for item in summaries:
            fingerprint = (
                item.certificate.sha256
                if item.certificate and item.certificate.sha256
                else None
            )
            if baseline_fingerprint and fingerprint:
                item.certificate_changed_from_baseline = fingerprint != baseline_fingerprint

        return summaries

    def _build_findings(
        self, probes: list[ProbeResult], summaries: list[SniSummary]
    ) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[str, str | None, str]] = set()

        def add(code: str, severity: str, title: str, detail: str, sni: str | None = None) -> None:
            key = (code, sni, detail)
            if key in seen:
                return
            seen.add(key)
            findings.append(Finding(code=code, severity=severity, title=title, detail=detail, sni=sni))

        for summary in summaries:
            label = summary.sni or "(no SNI)"
            for version in summary.supported_versions:
                if version in WEAK_TLS_VERSIONS:
                    add(
                        "TLS_WEAK_VERSION",
                        "high",
                        f"Weak TLS version accepted: {version}",
                        f"SNI {label} completed a handshake using {version}.",
                        summary.sni,
                    )

            successful_versions = [
                item
                for item in probes
                if item.kind == "version" and item.sni == summary.sni and item.success
            ]
            if successful_versions and not any(item.certificate for item in successful_versions):
                add(
                    "TLS_NO_CERTIFICATE",
                    "high",
                    "No certificate presented",
                    f"SNI {label} completed a TLS handshake without presenting a certificate.",
                    summary.sni,
                )

            if summary.hostname_match is False and summary.certificate is not None:
                reason = summary.hostname_match_reason or "certificate identity did not match the SNI"
                add(
                    "CERT_HOSTNAME_MISMATCH",
                    "high",
                    "Certificate does not match the requested SNI",
                    f"SNI {label}: {reason}",
                    summary.sni,
                )

            chain_probe = next(
                (item for item in probes if item.kind == "chain" and item.sni == summary.sni),
                None,
            )
            if chain_probe is not None and not chain_probe.success:
                if _looks_like_certificate_error(chain_probe):
                    add(
                        "CERT_CHAIN_UNTRUSTED",
                        "medium",
                        "Certificate chain did not validate",
                        f"SNI {label}: certificate verification failed: {chain_probe.error}",
                        summary.sni,
                    )
                else:
                    add(
                        "CHAIN_CHECK_INCONCLUSIVE",
                        "info",
                        "Certificate chain check was inconclusive",
                        f"SNI {label}: verification probe failed without a certificate "
                        f"validation error: {chain_probe.error}",
                        summary.sni,
                    )

            certificate = summary.certificate
            if certificate is not None and certificate.days_remaining is not None:
                if certificate.days_remaining < 0:
                    add(
                        "CERT_EXPIRED",
                        "high",
                        "Certificate has expired",
                        f"SNI {label}: certificate expired {-certificate.days_remaining} day(s) ago.",
                        summary.sni,
                    )
                elif certificate.days_remaining <= 30:
                    add(
                        "CERT_EXPIRING_SOON",
                        "medium",
                        "Certificate expires soon",
                        f"SNI {label}: certificate expires in {certificate.days_remaining} day(s).",
                        summary.sni,
                    )
                if not certificate.san_present:
                    add(
                        "CERT_NO_SAN",
                        "low",
                        "Certificate has no subject alternative names",
                        f"SNI {label}: certificate relies on legacy CN-based identity.",
                        summary.sni,
                    )

        for probe in probes:
            if not probe.success or not _is_weak_cipher(probe.negotiated_cipher):
                continue
            label = probe.sni or "(no SNI)"
            add(
                "TLS_WEAK_CIPHER",
                "high",
                f"Weak cipher negotiated: {probe.negotiated_cipher}",
                f"SNI {label} negotiated weak cipher {probe.negotiated_cipher}.",
                probe.sni,
            )

        baseline = next((item for item in summaries if item.baseline), None)
        if baseline is not None:
            for summary in summaries:
                if summary is baseline:
                    continue
                label = summary.sni or "(no SNI)"
                baseline_label = baseline.sni or "(no SNI)"
                baseline_versions = set(baseline.supported_versions)
                current_versions = set(summary.supported_versions)
                missing_versions = baseline_versions - current_versions
                missing_versions -= set(summary.inconclusive_versions)
                if (
                    not baseline_versions
                    and not baseline.inconclusive_versions
                    and current_versions
                ):
                    add(
                        "SNI_ROUTING_DIFFERENCE",
                        "low",
                        "SNI-dependent handshake success",
                        f"Baseline SNI {baseline_label} failed every requested TLS "
                        f"version, while SNI {label} succeeded with "
                        f"{', '.join(_sort_versions(current_versions))}. Investigate "
                        "whether this is intended routing or SNI-based filtering.",
                        summary.sni,
                    )
                if missing_versions:
                    complete_failure = not current_versions and not summary.inconclusive_versions
                    add(
                        "SNI_HANDSHAKE_FAILURE" if complete_failure else "SNI_ROUTING_DIFFERENCE",
                        "medium" if complete_failure else "low",
                        "SNI-specific handshake failure"
                        if complete_failure
                        else "SNI-dependent TLS behavior differs from baseline",
                        f"Baseline SNI {baseline_label} supported "
                        f"{', '.join(_sort_versions(baseline_versions))}, while SNI {label} "
                        f"did not support {', '.join(_sort_versions(missing_versions))}. "
                        "This may be intentional tenant routing or filtering; verify it "
                        "against the target's design.",
                        summary.sni,
                    )
                baseline_fingerprint = (
                    baseline.certificate.sha256
                    if baseline.certificate and baseline.certificate.sha256
                    else None
                )
                current_fingerprint = (
                    summary.certificate.sha256
                    if summary.certificate and summary.certificate.sha256
                    else None
                )
                if baseline_fingerprint and current_fingerprint and baseline_fingerprint != current_fingerprint:
                    add(
                        "SNI_CERT_SELECTION_DIFFERS",
                        "info",
                        "Different certificate selected for this SNI",
                        f"SNI {label} returned a certificate with a different SHA-256 "
                        f"fingerprint than baseline SNI {baseline_label}. This is often "
                        "normal virtual-host behavior, but it confirms SNI-based selection.",
                        summary.sni,
                    )

        findings.sort(key=lambda item: (-SEVERITY_ORDER.get(item.severity, -1), item.code, item.sni or ""))
        return findings

    def _build_summary(
        self,
        probes: list[ProbeResult],
        summaries: list[SniSummary],
        findings: list[Finding],
        started: float,
    ) -> dict[str, object]:
        version_probes = [item for item in probes if item.kind == "version"]
        successful_versions = [item for item in version_probes if item.success]
        supported_versions = _sort_versions(
            item.negotiated_version or item.requested_version or ""
            for item in successful_versions
        )
        observed_ciphers = _unique(
            item.negotiated_cipher for item in probes if item.success and item.negotiated_cipher
        )
        weak_ciphers = sorted(
            item for item in observed_ciphers if _is_weak_cipher(item)  # type: ignore[arg-type]
        )
        severity_counts = Counter(item.severity for item in findings)
        severity_counts.update({level: 0 for level in ("info", "low", "medium", "high")})
        highest = max(
            (item.severity for item in findings),
            key=lambda level: SEVERITY_ORDER.get(level, -1),
            default="none",
        )
        probes_by_kind = Counter(item.kind for item in probes)

        return {
            "probes_total": len(probes),
            "probes_successful": sum(1 for item in probes if item.success),
            "probes_failed": sum(1 for item in probes if not item.success),
            "probes_by_kind": dict(probes_by_kind),
            "sni_values_tested": len(summaries),
            "supported_versions": supported_versions,
            "weak_versions_supported": [
                item for item in supported_versions if item in WEAK_TLS_VERSIONS
            ],
            "inconclusive_probes": sum(1 for item in probes if item.local_policy_limited),
            "observed_ciphers": observed_ciphers,
            "weak_ciphers_observed": weak_ciphers,
            "hostname_mismatches": sum(1 for item in summaries if item.hostname_match is False),
            "chain_checks": probes_by_kind.get("chain", 0),
            "chain_failures": sum(
                1
                for item in probes
                if item.kind == "chain" and not item.success and _looks_like_certificate_error(item)
            ),
            "findings_total": len(findings),
            "findings_by_severity": {
                level: severity_counts.get(level, 0)
                for level in ("info", "low", "medium", "high")
            },
            "highest_severity": highest,
            "duration_ms": round((self._clock() - started) * 1000.0, 3),
        }
