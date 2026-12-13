"""Real TLS handshakes with explicit SNI and certificate inspection."""

from __future__ import annotations

import hashlib
import logging
import socket
import ssl
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .events import EventSink, emit_event
from .models import CertificateInfo, TLSResult
from .utils import normalize_hostname, wildcard_match

LOG = logging.getLogger(__name__)


def _tls_version_constant(value: str) -> ssl.TLSVersion | None:
    mapping = {
        "1.2": ssl.TLSVersion.TLSv1_2,
        "tls1.2": ssl.TLSVersion.TLSv1_2,
        "tlsv1.2": ssl.TLSVersion.TLSv1_2,
        "1.3": ssl.TLSVersion.TLSv1_3,
        "tls1.3": ssl.TLSVersion.TLSv1_3,
        "tlsv1.3": ssl.TLSVersion.TLSv1_3,
    }
    return mapping.get(value.strip().lower())


def apply_tls_versions(context: ssl.SSLContext, requested: str) -> None:
    req = requested.strip().lower()
    if req in {"", "auto", "default"}:
        return
    versions = [_tls_version_constant(item.strip()) for item in req.split(",") if item.strip()]
    versions = [item for item in versions if item is not None]
    if not versions:
        raise ValueError(f"unsupported TLS version selection: {requested!r}")
    context.minimum_version = min(versions)
    context.maximum_version = max(versions)


def _rdn_to_text(rdn: Any) -> str:
    if not rdn:
        return ""
    parts: list[str] = []
    for entry in rdn:
        for key, value in entry:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def _parse_cert_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    for fmt in ("%b %d %H:%M:%S %Y GMT", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            parsed = datetime.strptime(value, fmt)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed
        except ValueError:
            continue
    return None


def _sans_from_ssl_dict(cert: dict[str, Any]) -> list[str]:
    sans: list[str] = []
    for kind, value in cert.get("subjectAltName", ()) or ():
        sans.append(f"{kind}:{value}")
    return sans


def _decode_with_cryptography(der: bytes) -> CertificateInfo | None:
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
    except ImportError:
        return None
    try:
        cert = x509.load_der_x509_certificate(der)
        sans: list[str] = []
        try:
            extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            for name in extension.value.get_values_for_type(x509.DNSName):
                sans.append(f"DNS:{name}")
            for address in extension.value.get_values_for_type(x509.IPAddress):
                sans.append(f"IP Address:{address}")
        except x509.ExtensionNotFound:
            pass
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        days = (not_after - datetime.now(timezone.utc)).days
        return CertificateInfo(
            subject=cert.subject.rfc4514_string(),
            issuer=cert.issuer.rfc4514_string(),
            sans=sans,
            not_before=not_before.isoformat(),
            not_after=not_after.isoformat(),
            serial=format(cert.serial_number, "X"),
            version=cert.version.value + 1,
            sha256=hashlib.sha256(der).hexdigest(),
            days_remaining=days,
        )
    except Exception as exc:  # cryptography may reject unusual certificates
        LOG.debug("cryptography certificate decode failed: %s", exc)
        return None


def _decode_with_ssl(der: bytes) -> CertificateInfo | None:
    pem = ssl.DER_cert_to_PEM_cert(der)
    path = ""
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="ascii") as handle:
            handle.write(pem)
            path = handle.name
        decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
        if decoder is None:
            return None
        cert = decoder(path)
    except Exception as exc:
        LOG.debug("stdlib certificate decode failed: %s", exc)
        return None
    finally:
        if path:
            try:
                Path(path).unlink(missing_ok=True)
            except OSError:
                pass
    not_before_dt = _parse_cert_datetime(cert.get("notBefore"))
    not_after_dt = _parse_cert_datetime(cert.get("notAfter"))
    days = (not_after_dt - datetime.now(timezone.utc)).days if not_after_dt else None
    return CertificateInfo(
        subject=_rdn_to_text(cert.get("subject")),
        issuer=_rdn_to_text(cert.get("issuer")),
        sans=_sans_from_ssl_dict(cert),
        not_before=not_before_dt.isoformat() if not_before_dt else cert.get("notBefore"),
        not_after=not_after_dt.isoformat() if not_after_dt else cert.get("notAfter"),
        serial=cert.get("serialNumber"),
        version=cert.get("version"),
        sha256=hashlib.sha256(der).hexdigest(),
        days_remaining=days,
    )


def decode_der_certificate(der: bytes) -> CertificateInfo:
    return _decode_with_cryptography(der) or _decode_with_ssl(der) or CertificateInfo(
        sha256=hashlib.sha256(der).hexdigest()
    )


def _subject_cn(cert: CertificateInfo | None) -> str | None:
    if not cert or not cert.subject:
        return None
    for part in cert.subject.split(","):
        stripped = part.strip()
        if stripped.lower().startswith("commonname=") or stripped.startswith("CN="):
            return part.split("=", 1)[1].strip()
    return None


def certificate_hostname_match(hostname: str | None, cert: CertificateInfo | None) -> tuple[bool | None, str | None]:
    if not hostname or cert is None:
        return None, None
    try:
        normalized = normalize_hostname(hostname)
    except ValueError:
        normalized = hostname.strip().lower().rstrip(".")

    dns_sans = [item.split(":", 1)[1] for item in cert.sans if item.startswith("DNS:")]
    ip_sans = [item.split(":", 1)[1] for item in cert.sans if item.startswith("IP Address:")]

    try:
        import ipaddress

        address = ipaddress.ip_address(normalized)
    except ValueError:
        address = None

    if address is not None:
        if normalized in ip_sans:
            return True, None
        return False, f"certificate has no IP SAN for {normalized}"

    for pattern in dns_sans:
        if wildcard_match(pattern, normalized):
            return True, None
    cn = _subject_cn(cert)
    if cn and wildcard_match(cn, normalized):
        return True, None
    if dns_sans:
        return False, f"SNI {normalized} is not covered by certificate SANs: {', '.join(dns_sans[:8])}"
    if cn:
        return False, f"SNI {normalized} does not match certificate commonName {cn}"
    return False, "certificate contains no DNS subject alternative names or commonName"


def _make_context(verify: bool, requested_version: str) -> ssl.SSLContext:
    if verify:
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    apply_tls_versions(context, requested_version)
    return context


def _handshake_once(
    ip: str,
    port: int,
    server_name: str,
    timeout: float,
    requested_version: str,
    verify: bool,
) -> tuple[ssl.SSLSocket, float]:
    context = _make_context(verify, requested_version)
    started = time.perf_counter()
    raw = socket.create_connection((ip, port), timeout=timeout)
    raw.settimeout(timeout)
    try:
        wrapped = context.wrap_socket(raw, server_hostname=server_name)
    except Exception:
        raw.close()
        raise
    latency = (time.perf_counter() - started) * 1000
    return wrapped, latency


def _successful_result(
    ip: str,
    port: int,
    sni: str | None,
    ssock: ssl.SSLSocket,
    latency_ms: float,
    requested_version: str,
    verified: bool,
    verification_error: str | None = None,
) -> TLSResult:
    cipher = ssock.cipher()
    cert_der = ssock.getpeercert(binary_form=True)
    certificate = decode_der_certificate(cert_der) if cert_der else None
    match, mismatch_reason = certificate_hostname_match(sni, certificate)
    result = TLSResult(
        ip=ip,
        port=port,
        sni=sni,
        success=True,
        tls_version=ssock.version(),
        cipher=cipher[0] if cipher else None,
        alpn=ssock.selected_alpn_protocol(),
        certificate=certificate,
        certificate_verified=verified,
        verification_error=verification_error,
        hostname_match=match,
        mismatch_reason=mismatch_reason,
        handshake_latency_ms=round(latency_ms, 3),
        requested_tls_version=requested_version,
    )
    try:
        ssock.close()
    except OSError:
        pass
    return result


def tls_handshake(
    ip: str,
    port: int = 443,
    sni: str | None = None,
    timeout: float = 5.0,
    tls_version: str = "auto",
    verify: bool = True,
    event_sink: EventSink | None = None,
    target_label: str | None = None,
) -> TLSResult:
    if timeout <= 0:
        raise ValueError("TLS timeout must be positive")
    server_name = sni or ip
    event_target = target_label or sni or ip
    verification_error: str | None = None
    emit_event(
        event_sink,
        "TLS",
        f"TLS handshake to {ip}:{port} (SNI {server_name}, requested {tls_version})",
        target=event_target,
        phase="start",
    )

    if verify:
        try:
            ssock, latency = _handshake_once(ip, port, server_name, timeout, tls_version, verify=True)
            result = _successful_result(ip, port, sni, ssock, latency, tls_version, True)
            _emit_tls_result(event_sink, event_target, result)
            return result
        except ssl.SSLCertVerificationError as exc:
            verification_error = getattr(exc, "verify_message", None) or str(exc)
            LOG.debug("Certificate verification failed for %s via %s: %s", sni, ip, verification_error)
            emit_event(
                event_sink,
                "TLS",
                f"Certificate verification failed; collecting diagnostics without verification: {verification_error}",
                target=event_target,
                level="warning",
            )
        except (ssl.SSLError, OSError, TimeoutError) as exc:
            result = TLSResult(
                ip=ip,
                port=port,
                sni=sni,
                success=False,
                certificate_verified=False,
                verification_error=str(exc),
                requested_tls_version=tls_version,
                error=f"{type(exc).__name__}: {exc}",
            )
            _emit_tls_result(event_sink, event_target, result)
            return result

    try:
        ssock, latency = _handshake_once(ip, port, server_name, timeout, tls_version, verify=False)
        result = _successful_result(
            ip,
            port,
            sni,
            ssock,
            latency,
            tls_version,
            False,
            verification_error,
        )
        _emit_tls_result(event_sink, event_target, result)
        return result
    except (ssl.SSLError, OSError, TimeoutError) as exc:
        result = TLSResult(
            ip=ip,
            port=port,
            sni=sni,
            success=False,
            certificate_verified=False,
            verification_error=verification_error,
            requested_tls_version=tls_version,
            error=f"{type(exc).__name__}: {exc}",
        )
        _emit_tls_result(event_sink, event_target, result)
        return result


def _emit_tls_result(event_sink: EventSink | None, target: str, result: TLSResult) -> None:
    if result.success:
        level = "success" if result.certificate_verified and result.hostname_match is not False else "warning"
        message = (
            f"Protocol: {result.tls_version or 'unknown'} | Cipher: {result.cipher or 'unknown'} | "
            f"verified={result.certificate_verified}"
        )
        emit_event(
            event_sink,
            "TLS",
            message,
            target=target,
            level=level,
            phase="complete",
            elapsed_ms=result.handshake_latency_ms,
        )
        if result.hostname_match is False:
            emit_event(
                event_sink,
                "TLS",
                f"Certificate hostname mismatch: {result.mismatch_reason}",
                target=target,
                level="warning",
            )
    else:
        emit_event(
            event_sink,
            "TLS",
            f"TLS handshake failed: {result.error}",
            target=target,
            level="error",
            phase="error",
            elapsed_ms=result.handshake_latency_ms,
        )


def tls_handshake_versions(
    ip: str,
    port: int,
    sni: str | None,
    timeout: float,
    versions: Iterable[str],
    verify: bool,
    event_sink: EventSink | None = None,
    target_label: str | None = None,
) -> list[TLSResult]:
    results: list[TLSResult] = []
    for version in versions:
        results.append(
            tls_handshake(
                ip,
                port,
                sni,
                timeout,
                version,
                verify,
                event_sink=event_sink,
                target_label=target_label,
            )
        )
    return results
