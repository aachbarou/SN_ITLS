"""Batch HTTPS/TLS connectivity checks for a list of authorized domains."""

from __future__ import annotations

import csv
import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable, Sequence

from . import __version__
from .models import CertificateInfo
from .probe import decode_der_certificate, normalize_sni, normalize_target_host


# Keep this exact order: it is the requested CSV contract.
CSV_FIELDS = (
    "domain",
    "sni_used",
    "resolved_ip",
    "tls_status",
    "tls_version",
    "response_code",
    "timestamp",
)


@dataclass
class BatchResult:
    """One domain's batch HTTPS result.

    ``certificate_subject`` and ``error`` are retained for the human-readable
    summary. The CSV writer intentionally emits only ``CSV_FIELDS``.
    """

    domain: str
    sni_used: str
    resolved_ip: str
    tls_status: str
    tls_version: str
    response_code: int | None
    timestamp: str
    certificate_subject: str = ""
    error: str = ""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def read_targets(path: str | Path) -> list[str]:
    """Read non-empty, non-comment lines from a targets file.

    The file is read as UTF-8 with an optional BOM. Whitespace is stripped and
    blank lines are skipped. Lines beginning with ``#`` are also skipped so the
    file can be documented inline.
    """

    targets: list[str] = []
    with Path(path).open("r", encoding="utf-8-sig") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            targets.append(line)
    return targets


def default_https_context(verify_tls: bool) -> ssl.SSLContext:
    """Create the client context used by batch mode.

    Verification is off by default so certificate subject and negotiated
    protocol can be collected from self-signed/lab endpoints. ``--verify-tls``
    turns on normal certificate-chain and hostname verification.
    """

    if verify_tls:
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        return context

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _host_header(host: str) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def read_http_status(
    tls_socket: object,
    host: str,
    timeout: float,
) -> tuple[int | None, str | None]:
    """Send one minimal GET and return the HTTP status code.

    The ``Host`` header uses the target domain, not the custom SNI. This keeps
    the SNI routing test independent from HTTP virtual-host routing.
    """

    try:
        tls_socket.settimeout(timeout)  # type: ignore[attr-defined]
        request = (
            "GET / HTTP/1.1\r\n"
            f"Host: {_host_header(host)}\r\n"
            f"User-Agent: sni-tls-auditor/{__version__}\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")
        tls_socket.sendall(request)  # type: ignore[attr-defined]
        response = http.client.HTTPResponse(tls_socket, method="GET")  # type: ignore[arg-type]
        response.begin()
        status = response.status
        response.close()
        return status, None
    except Exception as exc:
        return None, f"HTTP request failed: {type(exc).__name__}: {exc}"


def check_https(
    domain: str,
    sni: str | None = None,
    *,
    timeout: float = 5.0,
    verify_tls: bool = False,
    resolver: Callable[..., Sequence[tuple]] | None = None,
    socket_factory: Callable[[int, int, int], object] | None = None,
    context_factory: Callable[[bool], object] | None = None,
    certificate_decoder: Callable[[bytes], CertificateInfo] | None = None,
    http_status_reader: Callable[[object, str, float], tuple[int | None, str | None]] | None = None,
) -> BatchResult:
    """Check one domain over HTTPS on port 443.

    The target domain is used for DNS resolution and the HTTP ``Host`` header.
    When ``sni`` is supplied, it is used only as the TLS server name. All
    resolver/socket/TLS/HTTP collaborators are injectable for unit tests.
    """

    raw_domain = domain.strip()
    timestamp = _utc_now_iso()
    if not raw_domain:
        return BatchResult(
            domain="",
            sni_used="",
            resolved_ip="",
            tls_status="failure",
            tls_version="",
            response_code=None,
            timestamp=timestamp,
            error="empty domain",
        )

    try:
        host = normalize_target_host(raw_domain)
        if sni:
            sni_used = normalize_sni(sni)
            server_hostname: str | None = sni_used
        else:
            sni_used = host
            if _is_ip_literal(host) and not verify_tls:
                server_hostname = None
            else:
                server_hostname = host
    except ValueError as exc:
        return BatchResult(
            domain=raw_domain,
            sni_used=sni or "",
            resolved_ip="",
            tls_status="failure",
            tls_version="",
            response_code=None,
            timestamp=timestamp,
            error=str(exc),
        )

    resolve = resolver or socket.getaddrinfo
    make_socket = socket_factory or socket.socket
    make_context = context_factory or default_https_context
    decode_certificate = certificate_decoder or decode_der_certificate
    read_status = http_status_reader or read_http_status

    try:
        addresses = list(resolve(host, 443, type=socket.SOCK_STREAM))
    except OSError as exc:
        return BatchResult(
            domain=raw_domain,
            sni_used=sni_used,
            resolved_ip="",
            tls_status="failure",
            tls_version="",
            response_code=None,
            timestamp=timestamp,
            error=f"DNS resolution failed: {type(exc).__name__}: {exc}",
        )

    if not addresses:
        return BatchResult(
            domain=raw_domain,
            sni_used=sni_used,
            resolved_ip="",
            tls_status="failure",
            tls_version="",
            response_code=None,
            timestamp=timestamp,
            error="DNS resolution returned no addresses",
        )

    try:
        context = make_context(verify_tls)
    except Exception as exc:
        return BatchResult(
            domain=raw_domain,
            sni_used=sni_used,
            resolved_ip="",
            tls_status="failure",
            tls_version="",
            response_code=None,
            timestamp=timestamp,
            error=f"TLS context setup failed: {type(exc).__name__}: {exc}",
        )

    last_error = ""
    last_ip = ""
    for family, socktype, proto, _canonname, sockaddr in addresses:
        raw_socket: object | None = None
        tls_socket: object | None = None
        last_ip = str(sockaddr[0])
        try:
            raw_socket = make_socket(family, socktype, proto)
            raw_socket.settimeout(timeout)  # type: ignore[attr-defined]
            raw_socket.connect(sockaddr)  # type: ignore[attr-defined]
            tls_socket = context.wrap_socket(raw_socket, server_hostname=server_hostname)  # type: ignore[attr-defined]
            tls_socket.settimeout(timeout)  # type: ignore[attr-defined]
            tls_version = tls_socket.version() or ""  # type: ignore[attr-defined]

            certificate_subject = ""
            try:
                certificate_der = tls_socket.getpeercert(binary_form=True)  # type: ignore[attr-defined]
                if certificate_der:
                    certificate_subject = decode_certificate(certificate_der).subject or ""
            except Exception as exc:
                last_error = f"certificate extraction failed: {type(exc).__name__}: {exc}"

            response_code, http_error = read_status(tls_socket, host, timeout)
            if http_error:
                last_error = http_error
            return BatchResult(
                domain=raw_domain,
                sni_used=sni_used,
                resolved_ip=last_ip,
                tls_status="success",
                tls_version=str(tls_version),
                response_code=response_code,
                timestamp=timestamp,
                certificate_subject=certificate_subject,
                error=last_error,
            )
        except (ssl.SSLError, TimeoutError, OSError) as exc:
            last_error = f"TLS handshake failed: {type(exc).__name__}: {exc}"
        except Exception as exc:
            last_error = f"connection failed: {type(exc).__name__}: {exc}"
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

    return BatchResult(
        domain=raw_domain,
        sni_used=sni_used,
        resolved_ip=last_ip,
        tls_status="failure",
        tls_version="",
        response_code=None,
        timestamp=timestamp,
        error=last_error or "TLS handshake failed",
    )


def write_csv(results: Iterable[BatchResult], path: str | Path) -> Path:
    """Write only the requested CSV columns, preserving their exact order."""

    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for result in results:
            writer.writerow(
                {
                    "domain": result.domain,
                    "sni_used": result.sni_used,
                    "resolved_ip": result.resolved_ip,
                    "tls_status": result.tls_status,
                    "tls_version": result.tls_version,
                    "response_code": result.response_code if result.response_code is not None else "",
                    "timestamp": result.timestamp,
                }
            )
    return output


def render_batch_summary(results: Iterable[BatchResult]) -> str:
    rows = list(results)
    successful = sum(1 for item in rows if item.tls_status == "success")
    lines = [
        "HTTPS/TLS BATCH RESULTS",
        "=" * 78,
        f"Domains tested: {len(rows)} | TLS successes: {successful} | failures: {len(rows) - successful}",
        "",
    ]
    for result in rows:
        lines.append(
            f"{result.domain}  (SNI: {result.sni_used or '-'})"
        )
        lines.append(
            f"  ip={result.resolved_ip or '-'} tls={result.tls_status} "
            f"version={result.tls_version or '-'} http={result.response_code if result.response_code is not None else '-'}"
        )
        if result.certificate_subject:
            lines.append(f"  certificate_subject={result.certificate_subject}")
        if result.error:
            lines.append(f"  error={result.error}")
    return "\n".join(lines).rstrip() + "\n"
