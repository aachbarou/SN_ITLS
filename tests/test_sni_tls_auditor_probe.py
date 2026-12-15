"""Network-free unit tests for the TLS/SNI probe engine."""

from __future__ import annotations

import ssl

import pytest

from sni_tls_auditor.models import CertificateInfo
from sni_tls_auditor.probe import (
    RateLimiter,
    TlsSniAuditor,
    certificate_hostname_match,
    normalize_sni,
    normalize_target_host,
)


CERT_EXAMPLE = CertificateInfo(
    subject="CN=example.test",
    subject_cn="example.test",
    issuer="CN=Test CA",
    sans=["DNS:example.test", "DNS:*.example.test"],
    san_present=True,
    not_before="2026-01-01T00:00:00+00:00",
    not_after="2027-01-01T00:00:00+00:00",
    sha256="aa" * 32,
    days_remaining=200,
)

CERT_OTHER = CertificateInfo(
    subject="CN=other.test",
    subject_cn="other.test",
    issuer="CN=Test CA",
    sans=["DNS:other.test"],
    san_present=True,
    not_before="2026-01-01T00:00:00+00:00",
    not_after="2027-01-01T00:00:00+00:00",
    sha256="bb" * 32,
    days_remaining=200,
)


class FakeRawSocket:
    def __init__(self) -> None:
        self.timeout: float | None = None
        self.closed = False

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def getpeername(self) -> tuple[str, int]:
        return ("192.0.2.10", 443)

    def close(self) -> None:
        self.closed = True


class FakeTlsSocket:
    def __init__(self, version: str, cipher: str, cert_der: bytes | None) -> None:
        self._version = version
        self._cipher = cipher
        self._cert_der = cert_der
        self.closed = False

    def version(self) -> str:
        return self._version

    def cipher(self) -> tuple[str, str, int]:
        return (self._cipher, self._version, 256)

    def getpeercert(self, binary_form: bool = False) -> bytes | dict[str, object]:
        if binary_form:
            return self._cert_der if self._cert_der is not None else b""
        return {}

    def getpeername(self) -> tuple[str, int]:
        return ("192.0.2.10", 443)

    def close(self) -> None:
        self.closed = True


class FakeContext:
    def __init__(self, factory: "FakeContextFactory", verify_chain: bool, version: str | None, cipher: str | None) -> None:
        self.factory = factory
        self.verify_chain = verify_chain
        self.version = version
        self.cipher = cipher

    def get_ciphers(self) -> list[dict[str, str]]:
        return self.factory.ciphers

    def wrap_socket(self, raw: FakeRawSocket, server_hostname: str | None = None) -> FakeTlsSocket:
        if self.verify_chain and self.factory.fail_chain:
            raise ssl.SSLCertVerificationError("certificate verify failed: self-signed certificate")

        supported = self.factory.versions_for(server_hostname)
        if self.version not in supported:
            raise ssl.SSLError("protocol version not supported")

        if self.cipher is not None and self.cipher not in self.factory.accepted_ciphers:
            raise ssl.SSLError("no shared cipher")

        negotiated_cipher = self.cipher or self.factory.default_cipher_for(
            self.version, server_hostname
        )
        cert = self.factory.certificate_for(server_hostname)
        cert_der = None if self.factory.missing_cert else b"fake-der"
        return FakeTlsSocket(self.version or "TLSv1.3", negotiated_cipher, cert_der)


class FakeContextFactory:
    def __init__(
        self,
        *,
        supported_versions: set[str] | None = None,
        supported_versions_by_sni: dict[str | None, set[str]] | None = None,
        accepted_ciphers: set[str] | None = None,
        ciphers: list[dict[str, str]] | None = None,
        default_cipher_by_version: dict[str, str] | None = None,
        certificate: CertificateInfo = CERT_EXAMPLE,
        certificate_by_sni: dict[str | None, CertificateInfo] | None = None,
        missing_cert: bool = False,
        fail_chain: bool = False,
    ) -> None:
        self.supported_versions = supported_versions or {"TLSv1.2", "TLSv1.3"}
        self.supported_versions_by_sni = supported_versions_by_sni
        self.accepted_ciphers = accepted_ciphers or {
            "ECDHE-RSA-AES256-GCM-SHA384",
            "AES128-SHA256",
        }
        self.ciphers = ciphers or [
            {"name": "ECDHE-RSA-AES256-GCM-SHA384", "protocol": "TLSv1.2"},
            {"name": "AES128-SHA256", "protocol": "TLSv1.2"},
            {"name": "TLS_AES_256_GCM_SHA384", "protocol": "TLSv1.3"},
        ]
        self.default_cipher_by_version = default_cipher_by_version or {
            "TLSv1.0": "RC4-MD5",
            "TLSv1.1": "3DES-EDE-CBC-SHA",
            "TLSv1.2": "ECDHE-RSA-AES256-GCM-SHA384",
            "TLSv1.3": "TLS_AES_256_GCM_SHA384",
        }
        self.certificate = certificate
        self.certificate_by_sni = certificate_by_sni or {}
        self.missing_cert = missing_cert
        self.fail_chain = fail_chain

    def versions_for(self, sni: str | None) -> set[str]:
        if self.supported_versions_by_sni is not None:
            return set(self.supported_versions_by_sni.get(sni, set()))
        return set(self.supported_versions)

    def certificate_for(self, sni: str | None) -> CertificateInfo:
        return self.certificate_by_sni.get(sni, self.certificate)

    def default_cipher_for(self, version: str | None, sni: str | None) -> str:
        return self.default_cipher_by_version.get(version or "TLSv1.3", "UNKNOWN")

    def __call__(self, verify_chain: bool, version: str | None, cipher: str | None) -> FakeContext:
        return FakeContext(self, verify_chain, version, cipher)


class FakeConnectionFactory:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.calls: list[tuple[tuple[str, int], float]] = []

    def __call__(self, address: tuple[str, int], timeout: float) -> FakeRawSocket:
        self.calls.append((address, timeout))
        if self.error is not None:
            raise self.error
        return FakeRawSocket()


def _auditor(
    *,
    sni_values: list[str],
    context_factory: FakeContextFactory,
    tls_versions: list[str] | None = None,
    enumerate_ciphers: bool = False,
    verify_chain: bool = False,
    connection_factory: FakeConnectionFactory | None = None,
    baseline_sni: str | None = None,
) -> TlsSniAuditor:
    return TlsSniAuditor(
        "example.test",
        port=443,
        sni_values=sni_values,
        timeout=1.0,
        tls_versions=tls_versions or ["TLSv1.2", "TLSv1.3"],
        enumerate_ciphers=enumerate_ciphers,
        verify_chain=verify_chain,
        rate_limit=0,
        baseline_sni=baseline_sni,
        connection_factory=connection_factory or FakeConnectionFactory(),
        context_factory=context_factory,
        certificate_decoder=lambda der: CERT_EXAMPLE if der == b"fake-der" else CERT_OTHER,
    )


def test_versions_and_tls12_ciphers_are_enumerated_without_network() -> None:
    context_factory = FakeContextFactory(
        supported_versions={"TLSv1.2", "TLSv1.3"},
        accepted_ciphers={"ECDHE-RSA-AES256-GCM-SHA384"},
    )
    report = _auditor(
        sni_values=["example.test"],
        context_factory=context_factory,
        enumerate_ciphers=True,
    ).audit()

    assert all(probe.remote_address == "192.0.2.10:443" for probe in report.probes)
    summary = report.sni_summaries[0]
    assert summary.supported_versions == ["TLSv1.2", "TLSv1.3"]
    assert summary.accepted_tls12_ciphers == ["ECDHE-RSA-AES256-GCM-SHA384"]
    assert report.summary["probes_by_kind"]["cipher"] == 2
    assert not [item for item in report.findings if item.code == "CERT_HOSTNAME_MISMATCH"]


def test_weak_version_and_cipher_create_findings() -> None:
    context_factory = FakeContextFactory(
        supported_versions={"TLSv1.0", "TLSv1.2"},
        default_cipher_by_version={
            "TLSv1.0": "RC4-MD5",
            "TLSv1.1": "3DES-EDE-CBC-SHA",
            "TLSv1.2": "ECDHE-RSA-AES256-GCM-SHA384",
            "TLSv1.3": "TLS_AES_256_GCM_SHA384",
        },
    )
    report = _auditor(
        sni_values=["example.test"],
        context_factory=context_factory,
        tls_versions=["TLSv1.0", "TLSv1.2"],
    ).audit()

    codes = {finding.code for finding in report.findings}
    assert "TLS_WEAK_VERSION" in codes
    assert "TLS_WEAK_CIPHER" in codes
    assert report.summary["weak_versions_supported"] == ["TLSv1.0"]


def test_certificate_mismatch_is_reported() -> None:
    context_factory = FakeContextFactory(
        supported_versions={"TLSv1.2"},
        certificate=CERT_EXAMPLE,
    )
    report = _auditor(
        sni_values=["wrong.test"],
        context_factory=context_factory,
        tls_versions=["TLSv1.2"],
    ).audit()

    assert report.sni_summaries[0].hostname_match is False
    assert any(finding.code == "CERT_HOSTNAME_MISMATCH" for finding in report.findings)
    assert report.summary["hostname_mismatches"] == 1


def test_missing_certificate_is_reported() -> None:
    context_factory = FakeContextFactory(
        supported_versions={"TLSv1.2"},
        missing_cert=True,
    )
    report = _auditor(
        sni_values=["example.test"],
        context_factory=context_factory,
        tls_versions=["TLSv1.2"],
    ).audit()

    codes = {finding.code for finding in report.findings}
    assert "TLS_NO_CERTIFICATE" in codes
    assert report.sni_summaries[0].certificate is None


def test_chain_verification_failure_is_reported() -> None:
    context_factory = FakeContextFactory(
        supported_versions={"TLSv1.2"},
        fail_chain=True,
    )
    report = _auditor(
        sni_values=["example.test"],
        context_factory=context_factory,
        tls_versions=["TLSv1.2"],
        verify_chain=True,
    ).audit()

    assert report.sni_summaries[0].chain_verified is False
    assert any(finding.code == "CERT_CHAIN_UNTRUSTED" for finding in report.findings)
    assert report.summary["chain_failures"] == 1


def test_sni_dependent_failure_is_reported_as_review_item() -> None:
    context_factory = FakeContextFactory(
        supported_versions_by_sni={
            "example.test": {"TLSv1.2"},
            "blocked.test": set(),
        },
    )
    report = _auditor(
        sni_values=["example.test", "blocked.test"],
        context_factory=context_factory,
        tls_versions=["TLSv1.2"],
        baseline_sni="example.test",
    ).audit()

    codes = {finding.code for finding in report.findings}
    assert "SNI_HANDSHAKE_FAILURE" in codes or "SNI_ROUTING_DIFFERENCE" in codes
    blocked = next(item for item in report.sni_summaries if item.sni == "blocked.test")
    assert blocked.supported_versions == []


def test_connection_errors_are_captured_without_network() -> None:
    context_factory = FakeContextFactory(supported_versions={"TLSv1.2"})
    connection_factory = FakeConnectionFactory(error=ConnectionRefusedError("refused"))
    report = _auditor(
        sni_values=["example.test"],
        context_factory=context_factory,
        tls_versions=["TLSv1.2"],
        connection_factory=connection_factory,
    ).audit()

    probe = report.probes[0]
    assert probe.success is False
    assert probe.error_phase == "connect"
    assert probe.error_type == "ConnectionRefusedError"
    assert connection_factory.calls == [(("example.test", 443), 1.0)]


def test_rate_limiter_uses_monotonic_clock_injection() -> None:
    now = [0.0]
    slept: list[float] = []

    def clock() -> float:
        return now[0]

    def sleep(seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds

    limiter = RateLimiter(2.0, clock=clock, sleep=sleep)
    limiter.wait()
    now[0] = 0.1
    waited = limiter.wait()

    assert waited == pytest.approx(0.4)
    assert slept == [pytest.approx(0.4)]


def test_sni_and_target_validation() -> None:
    assert normalize_sni("Example.TEST.") == "example.test"
    assert normalize_target_host("192.0.2.1") == "192.0.2.1"
    assert normalize_target_host("2001:db8::1") == "2001:db8::1"
    with pytest.raises(ValueError):
        normalize_sni("192.0.2.1")
    with pytest.raises(ValueError):
        normalize_sni("bad host")


def test_wildcard_matching_is_single_label_only() -> None:
    assert certificate_hostname_match("api.example.test", CERT_EXAMPLE) == (True, None)
    matched, reason = certificate_hostname_match("deep.api.example.test", CERT_EXAMPLE)
    assert matched is False
    assert reason is not None


def test_no_sni_does_not_claim_hostname_comparison() -> None:
    matched, reason = certificate_hostname_match(None, CERT_EXAMPLE)
    assert matched is None
    assert reason is not None
