"""HTTP/HTTPS diagnostics with bounded redirect handling."""

from __future__ import annotations

import http.client
import logging
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit

from .config import USER_AGENT
from .events import EventSink, emit_event
from .models import HTTPRedirect, HTTPResult
from .utils import host_from_url, same_site, url_host_for_family

LOG = logging.getLogger(__name__)

_REDIRECT_CODES = {301, 302, 303, 307, 308}


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self,
        host: str,
        port: int,
        *,
        ip: str,
        timeout: float,
        tls_context: ssl.SSLContext | None = None,
        server_hostname: str | None = None,
    ) -> None:
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = ip
        self._tls_context = tls_context
        self._server_hostname = server_hostname

    def connect(self) -> None:
        raw = socket.create_connection((self._pinned_ip, self.port), timeout=self.timeout)
        raw.settimeout(self.timeout)
        if self._tls_context is not None:
            try:
                raw = self._tls_context.wrap_socket(raw, server_hostname=self._server_hostname)
            except Exception:
                raw.close()
                raise
        self.sock = raw


def _url_for(scheme: str, host: str, port: int | None, path: str) -> str:
    default_port = 443 if scheme == "https" else 80
    host_part = url_host_for_family(host)
    if port and port != default_port:
        host_part = f"{host_part}:{port}"
    if not path.startswith("/"):
        path = "/" + path
    return f"{scheme}://{host_part}{path}"


def _context(verify: bool) -> ssl.SSLContext:
    if verify:
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        return context
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _request_once(
    url: str,
    *,
    ip: str | None,
    timeout: float,
    verify_tls: bool,
) -> tuple[dict, str | None]:
    parsed = urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"unsupported URL scheme: {scheme or '(none)'}")
    host = parsed.hostname
    if not host:
        raise ValueError("URL has no hostname")
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    tls_error: str | None = None
    tls_verified: bool | None = None

    def run(context: ssl.SSLContext | None, pinned_ip: str | None) -> tuple[http.client.HTTPResponse, int, float]:
        if pinned_ip:
            conn = _PinnedHTTPConnection(
                host,
                port,
                ip=pinned_ip,
                timeout=timeout,
                tls_context=context,
                server_hostname=host,
            )
        else:
            if context is None:
                conn = http.client.HTTPConnection(host, port, timeout=timeout)
            else:
                conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
        started = time.perf_counter()
        try:
            conn.request(
                "GET",
                path,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept": "*/*",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            response = conn.getresponse()
            body = response.read(65_536)
            elapsed = (time.perf_counter() - started) * 1000
            return response, len(body), elapsed
        finally:
            conn.close()

    context = _context(verify_tls) if scheme == "https" else None
    try:
        response, body_bytes, elapsed = run(context, ip)
        if scheme == "https":
            tls_verified = bool(verify_tls)
    except ssl.SSLCertVerificationError as exc:
        if scheme != "https" or not verify_tls:
            raise
        tls_error = getattr(exc, "verify_message", None) or str(exc)
        tls_verified = False
        # A second unverified connection is used only to collect diagnostic headers.
        response, body_bytes, elapsed = run(_context(False), ip)

    raw_headers = response.getheaders()
    headers: dict[str, str] = {}
    for key, value in raw_headers:
        lower = key.strip().lower()
        if lower in headers:
            headers[lower] = f"{headers[lower]}, {value}"
        else:
            headers[lower] = value
    request_info = {
        "status_code": response.status,
        "reason": response.reason,
        "headers": headers,
        "location": response.getheader("Location"),
        "body_bytes": body_bytes,
        "elapsed_ms": round(elapsed, 3),
        "tls_verified": tls_verified,
        "tls_error": tls_error,
    }
    return request_info, tls_error


def check_http(
    hostname: str,
    *,
    scheme: str = "https",
    port: int | None = None,
    path: str = "/",
    ip: str | None = None,
    timeout: float = 8.0,
    follow: str = "same-site",
    max_redirects: int = 5,
    verify_tls: bool = True,
    event_sink: EventSink | None = None,
    target_label: str | None = None,
) -> HTTPResult:
    if timeout <= 0:
        raise ValueError("HTTP timeout must be positive")
    if follow not in {"none", "same-site", "all"}:
        raise ValueError("follow must be one of: none, same-site, all")
    current_url = _url_for(scheme, hostname, port, path)
    original_host = hostname
    original_ip = ip
    event_target = target_label or hostname
    chain: list[HTTPRedirect] = []
    final_info: dict | None = None
    total_started = time.perf_counter()

    for _ in range(max(0, max_redirects) + 1):
        current_host = host_from_url(current_url)
        pinned_ip = original_ip if current_host == original_host else None
        emit_event(
            event_sink,
            "HTTP",
            f"Sending {scheme.upper()} GET request to {current_url}",
            target=event_target,
            phase="start" if not chain else "progress",
        )
        try:
            info, _ = _request_once(current_url, ip=pinned_ip, timeout=timeout, verify_tls=verify_tls)
        except (OSError, ssl.SSLError, http.client.HTTPException, ValueError, TimeoutError) as exc:
            elapsed = (time.perf_counter() - total_started) * 1000
            emit_event(
                event_sink,
                "HTTP",
                f"Request failed: {type(exc).__name__}: {exc}",
                target=event_target,
                level="error",
                phase="error",
                elapsed_ms=round(elapsed, 3),
            )
            return HTTPResult(
                url=current_url,
                status_code=None,
                headers={},
                redirect_chain=chain,
                response_time_ms=round(elapsed, 3),
                tls_verified=None,
                ip=pinned_ip,
                final_url=current_url,
                error=f"{type(exc).__name__}: {exc}",
            )

        final_info = info
        headers = info["headers"]
        if info.get("tls_error"):
            emit_event(
                event_sink,
                "HTTP",
                f"TLS verification failed; diagnostic response collected without verification: {info['tls_error']}",
                target=event_target,
                level="warning",
            )
        chain.append(
            HTTPRedirect(
                url=current_url,
                status_code=info["status_code"],
                location=info.get("location"),
            )
        )
        location = info.get("location")
        if info["status_code"] not in _REDIRECT_CODES or not location:
            break

        emit_event(
            event_sink,
            "HTTP",
            f"Redirect {info['status_code']} -> {location}",
            target=event_target,
        )

        next_url = urljoin(current_url, location)
        next_host = host_from_url(next_url)
        if follow == "none":
            chain[-1].blocked_reason = "redirects disabled"
            emit_event(event_sink, "HTTP", "Redirect not followed: redirects disabled", target=event_target, level="warning")
            break
        if follow == "same-site" and not same_site(current_host, next_host):
            chain[-1].blocked_reason = "cross-site redirect not followed (use --follow-redirects all to allow)"
            emit_event(
                event_sink,
                "HTTP",
                f"Cross-site redirect blocked: {current_host} -> {next_host}",
                target=event_target,
                level="warning",
            )
            break
        chain[-1].followed = True
        emit_event(event_sink, "HTTP", f"Following redirect to {next_url}", target=event_target)
        current_url = next_url
    else:
        if chain:
            chain[-1].blocked_reason = f"maximum redirects ({max_redirects}) reached"

    elapsed = (time.perf_counter() - total_started) * 1000
    if final_info is None:
        emit_event(event_sink, "HTTP", "No HTTP response", target=event_target, level="error", phase="error")
        return HTTPResult(url=current_url, error="no HTTP response", response_time_ms=round(elapsed, 3))
    headers = dict(final_info["headers"])
    server = headers.get("server") or headers.get("x-powered-by") or headers.get("via")
    result = HTTPResult(
        url=_url_for(scheme, hostname, port, path),
        method="GET",
        status_code=final_info["status_code"],
        reason=final_info["reason"],
        headers=headers,
        redirect_chain=chain,
        server=server,
        response_time_ms=round(elapsed, 3),
        body_bytes=final_info["body_bytes"],
        tls_verified=final_info.get("tls_verified"),
        tls_error=final_info.get("tls_error"),
        ip=original_ip,
        final_url=current_url,
        error=None,
    )
    level = "success" if result.status_code is not None and result.status_code < 400 else "warning"
    emit_event(
        event_sink,
        "HTTP",
        f"Status: {result.status_code} {result.reason or ''} ({result.response_time_ms:.1f} ms, server={result.server or '-'})",
        target=event_target,
        level=level,
        phase="complete",
        elapsed_ms=result.response_time_ms,
    )
    return result
