"""Typed data structures shared by the TLS/SNI auditor modules."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


AUTHORIZATION_NOTICE = (
    "AUTHORIZED TARGETS ONLY: This tool sends active TLS handshakes and custom "
    "SNI values. Use it only against hosts you own or have explicit written "
    "permission to test. Unauthorized probing may violate law or policy."
)

# Used for --fail-on thresholds and for choosing the highest observed severity.
SEVERITY_ORDER: dict[str, int] = {"none": -1, "info": 0, "low": 1, "medium": 2, "high": 3}


@dataclass
class CertificateInfo:
    """The certificate fields needed for identity and validity checks."""

    subject: str | None = None
    subject_cn: str | None = None
    issuer: str | None = None
    sans: list[str] = field(default_factory=list)
    san_present: bool = False
    not_before: str | None = None
    not_after: str | None = None
    serial: str | None = None
    sha256: str | None = None
    days_remaining: int | None = None


@dataclass
class ProbeResult:
    """One observed TLS handshake attempt.

    ``kind`` is one of ``version``, ``cipher``, or ``chain``. A ``version``
    probe determines protocol support, a ``cipher`` probe forces one TLS 1.2
    suite, and a ``chain`` probe checks trust-chain validation with hostname
    checking disabled so the SNI identity check remains independent.
    """

    kind: str
    sni: str | None
    requested_version: str | None
    success: bool
    requested_cipher: str | None = None
    remote_address: str | None = None
    negotiated_version: str | None = None
    negotiated_cipher: str | None = None
    cipher_bits: int | None = None
    certificate: CertificateInfo | None = None
    hostname_match: bool | None = None
    hostname_match_reason: str | None = None
    chain_verified: bool | None = None
    chain_error: str | None = None
    connect_ms: float | None = None
    handshake_ms: float | None = None
    total_ms: float | None = None
    error_phase: str | None = None
    error_type: str | None = None
    error: str | None = None
    local_policy_limited: bool = False


@dataclass
class SniSummary:
    """Per-SNI rollup derived from the individual probes."""

    sni: str | None
    baseline: bool = False
    supported_versions: list[str] = field(default_factory=list)
    rejected_versions: list[str] = field(default_factory=list)
    inconclusive_versions: list[str] = field(default_factory=list)
    observed_ciphers: list[str] = field(default_factory=list)
    accepted_tls12_ciphers: list[str] = field(default_factory=list)
    cipher_scan_performed: bool = False
    certificate: CertificateInfo | None = None
    hostname_match: bool | None = None
    hostname_match_reason: str | None = None
    chain_verified: bool | None = None
    chain_error: str | None = None
    certificate_changed_from_baseline: bool | None = None


@dataclass
class Finding:
    """A reviewable configuration observation, not a proof of exploitability."""

    code: str
    severity: str
    title: str
    detail: str
    sni: str | None = None


@dataclass
class AuditReport:
    """Complete audit output, serializable as JSON."""

    generated_at: str
    target_host: str
    target_port: int
    sni_values: list[str | None]
    baseline_sni: str | None
    options: dict[str, Any]
    probes: list[ProbeResult]
    sni_summaries: list[SniSummary]
    findings: list[Finding]
    summary: dict[str, Any]
    errors: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    authorization_notice: str = AUTHORIZATION_NOTICE
    authorization_acknowledged: bool = True
    tool: str = "sni-tls-auditor"
    version: str = "1.0.0"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation with stable top-level keys."""

        return {
            "tool": self.tool,
            "version": self.version,
            "generated_at": self.generated_at,
            "authorization": {
                "acknowledged": self.authorization_acknowledged,
                "notice": self.authorization_notice,
            },
            "target": {"host": self.target_host, "port": self.target_port},
            "sni_values": self.sni_values,
            "baseline_sni": self.baseline_sni,
            "options": self.options,
            "summary": self.summary,
            "sni_summaries": [asdict(item) for item in self.sni_summaries],
            "probes": [asdict(item) for item in self.probes],
            "findings": [asdict(item) for item in self.findings],
            "errors": self.errors,
            "limitations": self.limitations,
        }
