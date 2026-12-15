# TLS/SNI Auditor

`sni_tls_auditor` is a defensive, standard-library-only TLS/SNI auditing tool
for authorized lab, staging, and production systems. It sends real TLS
handshakes to the target you specify, so it is intentionally gated behind an
explicit `--authorized` acknowledgement.

> **Authorized targets only.** Use this tool only on systems you own or have
> explicit written permission to test. It does not exploit services, bypass
> authentication, or attempt to access third-party content. Active TLS probing
> can appear in logs and may trigger monitoring alerts.

## What It Checks

- Custom SNI names against one target host and port.
- Supported TLS versions from TLS 1.0 through TLS 1.3.
- TLS 1.2 cipher suites by attempting each locally available suite one at a
  time.
- Certificate subject, issuer, SANs, validity window, SHA-256 fingerprint, and
  whether the certificate covers the requested SNI.
- Trust-chain validation with hostname checking disabled, so chain trust and
  SNI identity are reported independently.
- Per-probe connect, handshake, and total timing plus classified errors.
- SNI-dependent routing, certificate-selection, and handshake differences
  relative to a baseline SNI.

Results are available as human-readable text or JSON.

## Project Structure

```text
sni_tls_auditor/
  __init__.py                  package version and authorization notice
  __main__.py                  python -m sni_tls_auditor entry point
  cli.py                       argparse CLI and authorization acknowledgement
  batch.py                     batch HTTPS checks and CSV output
  models.py                    typed report and finding structures
  probe.py                     TLS/SNI probing, validation, rate limiting
  reporting.py                 JSON and human-readable rendering
tests/
  test_sni_tls_auditor_batch.py
  test_sni_tls_auditor_cli.py  CLI tests with a stubbed auditor
  test_sni_tls_auditor_probe.py
  test_sni_tls_auditor_reporting.py
docs/
  SNI_TLS_AUDITOR.md            this document
```

The existing `sni_scanner/` package and `scanner.py` entry point are unchanged.
`pyproject.toml` exposes the new `sni-tls-auditor` console script.

## Installation

From this repository:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
```

Run without installing the console script:

```bash
python3 -m sni_tls_auditor --help
```

Or install the entry point:

```bash
pip install -e .
sni-tls-auditor --help
```

## Usage Examples

Test two SNI names against an authorized lab address:

```bash
python3 -m sni_tls_auditor \
  --authorized \
  --sni www.example.test \
  --sni old.example.test \
  --baseline-sni www.example.test \
  192.0.2.10
```

Write a JSON report for CI or later analysis:

```bash
python3 -m sni_tls_auditor \
  --authorized \
  --sni www.example.test \
  --sni old.example.test \
  --baseline-sni www.example.test \
  --format json \
  --output reports/tls-sni.json \
  192.0.2.10
```

Run a smaller, modern-only check with a conservative rate limit:

```bash
python3 -m sni_tls_auditor \
  --authorized \
  --tls-versions modern \
  --no-cipher-scan \
  --no-verify-chain \
  --timeout 2 \
  --rate-limit 2 \
  example.test
```

Use `--tls-versions 1.2,1.3`, `--tls-versions legacy`, or
`--tls-versions all` as needed. A rate limit of `0` disables the delay, but
that is not recommended outside a tightly controlled lab.

## Batch Mode and CSV Output

When the positional target is omitted, or when `--targets-file` is supplied,
the CLI runs batch HTTPS checks on port 443. It reads one domain per line,
skips empty lines and `#` comments, and writes a CSV with exactly these columns:

> The checked-in `targets.txt` may contain public example domains. Replace it
> with systems you own or are explicitly authorized to test before running
> batch mode.

```text
domain,sni_used,resolved_ip,tls_status,tls_version,response_code,timestamp
```

Example row:

```text
example.test,custom.example.test,192.0.2.10,success,TLSv1.3,200,2026-12-15T01:21:06.211239+00:00
```

The optional `--sni` value applies to every domain in the batch. If it is
omitted, each domain is used as its own SNI. The HTTP `Host` header stays set to
the target domain so the TLS SNI test is isolated from HTTP virtual-host
routing. Certificate subject is printed in the console summary; the CSV keeps
the requested seven-column contract.

Read the default `targets.txt` and write `sni_tls_results.csv`:

```bash
python3 -m sni_tls_auditor --authorized
```

Choose an explicit input and output file:

```bash
python3 -m sni_tls_auditor \
  --authorized \
  --targets-file targets.txt \
  --csv-output reports/tls-results.csv
```

Test every domain with one custom SNI:

```bash
python3 -m sni_tls_auditor \
  --authorized \
  --targets-file targets.txt \
  --sni custom.example.test \
  --csv-output reports/custom-sni.csv
```

Enable certificate verification for the batch checks when you want failures
for untrusted or mismatched certificates:

```bash
python3 -m sni_tls_auditor \
  --authorized \
  --targets-file targets.txt \
  --verify-tls \
  --csv-output reports/verified.csv
```

Representative console summary:

```text
HTTPS/TLS BATCH RESULTS
==============================================================================
Domains tested: 2 | TLS successes: 1 | failures: 1

example.test  (SNI: custom.example.test)
  ip=192.0.2.10 tls=success version=TLSv1.3 http=200
  certificate_subject=CN=example.test
old.example.test  (SNI: old.example.test)
  ip=192.0.2.11 tls=failure version=- http=-
  error=TLS handshake failed: SSLError: simulated handshake failure
```

Batch mode always uses port 443, applies `--timeout` and `--rate-limit`, and
accepts at most one `--sni`. `--verify-tls` is off by default so lab and
self-signed endpoints can still yield a certificate subject and HTTP status.

## Sample Output

The following is representative text output from a lab target. The certificate
for the second SNI does not cover the requested name, which indicates an
SNI-routing or certificate-selection problem to review.

```text
==============================================================================
TLS/SNI AUDIT REPORT
==============================================================================
AUTHORIZED TARGETS ONLY: This tool sends active TLS handshakes and custom SNI values. Use it only against hosts you own or have explicit written permission to test. Unauthorized probing may violate law or policy.

Target: 192.0.2.10:443
Generated: 2026-12-15T10:00:00+00:00
Baseline SNI: example.test
SNI values: example.test, old.example.test
Options: timeout=5.0s, rate_limit=5.0/s, tls_versions=TLSv1.2, TLSv1.3, cipher_scan=on, chain_verify=on

SUMMARY
  Probes: 4 total, 4 successful, 0 failed, 0 locally inconclusive
  Supported TLS versions: TLSv1.2, TLSv1.3
  Weak TLS versions accepted: none
  Observed ciphers: ECDHE-RSA-AES256-GCM-SHA384, TLS_AES_256_GCM_SHA384
  Weak ciphers observed: none
  Hostname mismatches: 1
  Certificate chain failures: 0 of 1 checks
  Findings: 2 total (high=1, medium=0, low=0, info=1)
  Highest severity: high
  Duration: 83.00 ms

SNI RESULTS
SNI: example.test (baseline)
  Supported TLS versions: TLSv1.2, TLSv1.3
  Certificate subject: CN=example.test
  Certificate issuer: CN=Lab Internal CA
  SHA-256 fingerprint: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  SANs: DNS:example.test, DNS:*.example.test
  Validity: 2026-01-01T00:00:00+00:00 -> 2027-01-01T00:00:00+00:00 (382 days remaining)
  Hostname match: yes
  Chain verification: verified
  Observed ciphers: ECDHE-RSA-AES256-GCM-SHA384, TLS_AES_256_GCM_SHA384
  Accepted TLS 1.2 ciphers (1): ECDHE-RSA-AES256-GCM-SHA384

SNI: old.example.test
  Supported TLS versions: TLSv1.2
  Certificate subject: CN=default.example.test
  Certificate issuer: CN=Lab Internal CA
  SANs: DNS:default.example.test
  Hostname match: no
  Hostname detail: SNI old.example.test is not covered by certificate DNS
                   SANs: default.example.test

FINDINGS
[HIGH  ] CERT_HOSTNAME_MISMATCH: Certificate does not match the requested SNI
         SNI: old.example.test
         SNI old.example.test: SNI old.example.test is not covered by
         certificate DNS SANs: default.example.test
[INFO  ] SNI_CERT_SELECTION_DIFFERS: Different certificate selected for this SNI
         SNI: old.example.test
         Different certificate selected for this SNI; this is often normal
         virtual-host behavior, but confirms SNI-based selection.

PROBES
  [001] OK   kind=version sni=example.test version=TLSv1.2
        negotiated=TLSv1.2 cipher=ECDHE-RSA-AES256-GCM-SHA384 hostname_match=yes connect=1.80 ms handshake=22.40 ms total=24.20 ms
  [004] OK   kind=version sni=old.example.test version=TLSv1.2
        negotiated=TLSv1.2 cipher=ECDHE-RSA-AES256-GCM-SHA384 hostname_match=no connect=1.10 ms handshake=21.70 ms total=22.80 ms

LIMITATIONS
  - TLS 1.3 cipher suites cannot be individually restricted with Python's
    standard-library ssl module; only the negotiated TLS 1.3 suite is
    reported.
```

JSON output contains the same core fields under stable top-level keys:
`authorization`, `target`, `options`, `summary`, `sni_summaries`, `probes`,
`findings`, `errors`, and `limitations`.

## How Probing Works

1. The target host is resolved by `socket.create_connection()`.
2. For every requested SNI and TLS version, the client context pins
   `minimum_version` and `maximum_version` and performs one handshake.
3. Version probes use `CERT_NONE` so certificate metadata is collected even if
   the chain is untrusted. Identity is checked locally against SANs, then CN
   only when no SAN extension is present.
4. When enabled, one additional per-SNI probe uses the default trust store with
   `CERT_REQUIRED` and `check_hostname=False` to isolate chain trust.
5. When TLS 1.2 succeeds and cipher scanning is enabled, each locally available
   TLS 1.2 suite is forced one at a time.
6. A baseline SNI is compared with the others for version support and
   certificate fingerprint differences.

## Findings and Severity

Findings are configuration observations, not proof of exploitability:

| Code | Meaning |
|---|---|
| `TLS_WEAK_VERSION` | TLS 1.0 or 1.1 completed a handshake. |
| `TLS_WEAK_CIPHER` | A legacy/weak suite such as RC4, 3DES, DES, NULL, EXPORT, anonymous, or MD5 was negotiated. |
| `TLS_NO_CERTIFICATE` | The handshake succeeded without a certificate. |
| `CERT_HOSTNAME_MISMATCH` | The requested SNI is not covered by the certificate identity. |
| `CERT_CHAIN_UNTRUSTED` | The chain did not validate against the local trust store. |
| `CERT_EXPIRED` / `CERT_EXPIRING_SOON` | Validity-window problem. |
| `CERT_NO_SAN` | Certificate relies on a legacy CN identity. |
| `SNI_HANDSHAKE_FAILURE` | One SNI failed all requested versions while the baseline succeeded. |
| `SNI_ROUTING_DIFFERENCE` | Version support differs from the baseline. |
| `SNI_CERT_SELECTION_DIFFERS` | A different certificate was selected for the SNI. |

SNI-dependent behavior can be intentional tenant routing. Review those findings
against the target's documented design before classifying them as defects.

## Exit Codes

- `0`: audit completed; findings may still exist.
- `2`: invalid input, missing `--authorized`, or the `--fail-on` threshold was
  reached.
- `1`: unexpected failure.
- `130`: interrupted.

## Tests

The unit tests inject fake connections, fake SSL contexts, and a fake
certificate decoder. They do not open network connections.

```bash
.venv/bin/python -m pytest tests/test_sni_tls_auditor_probe.py \
  tests/test_sni_tls_auditor_batch.py \
  tests/test_sni_tls_auditor_reporting.py \
  tests/test_sni_tls_auditor_cli.py -q
```

## Legal and Ethical Use

This tool performs active probing. Only use it where you have clear
authorization, such as systems you own, an isolated lab, a staging environment
you administer, or a target covered by a written engagement scope. Do not use
it to enumerate or test third-party infrastructure, evade filtering or access
controls, or infer information you are not permitted to collect.

Keep rate limits and timeouts conservative, coordinate with the system owner
when testing production services, and handle certificate metadata and reports
according to your organization's data-handling policy. If authorization is
unclear, stop and ask for written approval.

If you need to evaluate TLS configuration without active probing, safer
alternatives include reviewing the server configuration and certificate files,
using a local test server, inspecting authorized certificate-transparency
records, and running reproducible checks in a lab that you control.
