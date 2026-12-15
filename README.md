# SN_ITLS — SNI Scanner

**SN_ITLS** is a network connectivity and CDN intelligence toolkit for DNS,
TCP, TLS/SNI, HTTP, ASN, Cloudflare, passive hostname discovery, .... by **aachbaro__plx**.

Version 2 keeps the original Bash scanner (`sni-scanner.sh`) and its CLI intact,
and adds a modular Python implementation under `sni_scanner/` with the
`scanner.py` entry point.

> **Authorized testing only.** Only test domains, IP addresses, and services
> that you own or are explicitly authorized to test. The toolkit performs
> ordinary DNS lookups, TCP connection attempts, TLS handshakes, and HTTP
> requests. It does not tunnel traffic, spoof SNI to bypass restrictions, or
> implement proxy functionality.

> **Project:** [SN_ITLS on GitHub](https://github.com/aachbarou/SN_ITLS)  
> **Author:** aachbaro__plx  
> **Authorship record:** [CERTIFICATE.md](CERTIFICATE.md)

## Certificate of Authorship

The repository includes a recorded certificate of authorship documenting the
original work, maintenance, and project scope of **aachbaro__plx**:

| Field | Details |
|---|---|
| Project | SN_ITLS — SNI Scanner |
| Author / maintainer | aachbaro__plx |
| Repository | <https://github.com/aachbarou/SN_ITLS> |
| Version | 2.0.0 |
| Certificate | [CERTIFICATE.md](CERTIFICATE.md) |

The certificate is an authorship record maintained with the project. It does
not represent third-party accreditation or legal registration.

## Features

- DNS: A, AAAA, CNAME, NS, and MX records; multiple resolvers; per-query
  timing; TTL extraction; IPv4 and IPv6; timeout and error reporting.
- TCP: configurable ports, concurrent connection attempts, retries, latency,
  and `open` / `closed` / `filtered` / `timeout` classification.
- CDN identification: weighted evidence from CNAME, NS, HTTP headers, TLS
  certificate issuer, ASN, RDAP allocation data, and official Cloudflare ranges.
- Cloudflare analysis: ASN 13335, official published IPv4/IPv6 ranges, CNAME,
  HTTP headers, and TLS/SNI connectivity. IP-range membership alone is never
  treated as proof of hosting.
- Passive discovery: Certificate Transparency through `crt.sh` and Cert Spotter,
  DNS CNAME relationships, and user-provided hostname lists. No brute-force
  subdomain enumeration and no authentication bypass.
- TLS/SNI: real handshakes against an explicit IP with an explicit SNI
  hostname, certificate subject/SAN/issuer/validity, negotiated TLS version and
  cipher, chain verification, hostname mismatch detection, and TLS 1.2/1.3.
- Standalone TLS/SNI auditor: single-target and batch HTTPS checks, custom SNI,
  TLS version/cipher enumeration, certificate identity and chain diagnostics,
  text/JSON reports, CSV batch output, timeouts, rate limiting, and an explicit
  authorized-targets gate.
- HTTP: HTTP and HTTPS checks, bounded redirects, status codes, response
  headers, server disclosure, response time, and TLS verification.
- Reports: JSON, CSV, TXT, and self-contained HTML.
- Terminal UI: ASCII startup banner, interactive menu, live event dashboard,
  progress derived from real scanner events, educational explanations, and
  end-of-scan summary panels.
- Logging, configurable concurrency/timeouts, type hints, validation, and
  unit plus local integration tests.
- No hardcoded API keys.

## Architecture

```text
scanner.py                     CLI entry point
sni_scanner/
  cli.py                       argparse commands and orchestration
  orchestrator.py              per-target analysis pipeline
  dns_analysis.py              DNS records, resolvers, TTLs, timings
  port_scan.py                 concurrent asyncio TCP scanner
  asn.py                       Team Cymru DNS ASN lookup + optional RDAP
  cloudflare.py                official Cloudflare range retrieval/cache
  cdn.py                       weighted multi-signal CDN engine
  discovery.py                 passive CT/DNS/user hostname discovery
  tls_analysis.py              TLS/SNI handshakes and certificate parsing
  http_analysis.py             HTTP(S), redirects, headers, verification
  iam.py                       normal-vs-subscription baseline comparison
  events.py                    typed scanner event records and emitter
  reporting.py                 JSON/CSV/TXT/HTML reports
  models.py                    typed result structures
  utils.py                     validation, IP helpers, redirect policy
  ui/
    banner.py                  startup banner and environment details
    menu.py                    interactive menu using real CLI commands
    progress.py                live dashboard and plain non-TTY event sink
    summary.py                 end-of-scan summary from completed results
    explanations.py            optional educational module panels
    console.py                 Rich theme/console construction
sni_tls_auditor/
  cli.py                       single-target and batch CLI modes
  batch.py                     targets.txt HTTPS checks and CSV output
  probe.py                     TLS/SNI handshakes, validation, rate limiting
  reporting.py                 JSON and human-readable audit reports
  models.py                    typed audit report and finding structures
docs/SNI_TLS_AUDITOR.md        auditor usage, CSV contract, legal guidance
sni-scanner.sh                 preserved legacy Bash scanner
tests/                         unit and gated integration tests
examples/                      real generated JSON and HTML reports
CERTIFICATE.md                 recorded certificate of authorship
```

## Installation on Debian / WSL

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git dnsutils openssl curl netcat-openbsd

cd /home/plx/hc/SN_ITLS
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

Run the scanner:

```bash
python3 scanner.py --help
python3 scanner.py --version
python3 scanner.py                 # banner + interactive menu in a terminal
```

Optional editable install:

```bash
pip install -e .
sni-scanner --help
```

## Quick Start

```bash
# Terminal UI: banner plus interactive menu
python3 scanner.py

# Force the menu, including from a configured launcher
python3 scanner.py --menu

# Same dashboard but without ANSI colour
python3 scanner.py --no-color full -f targets.txt
```

```bash
# Scan domains from a file (DNS + TCP)
python3 scanner.py scan -f targets.txt

# DNS analysis
python3 scanner.py dns -d example.com

# CDN identification
python3 scanner.py cdn -d example.com

# TLS/SNI test against an explicit IP
python3 scanner.py tls -d example.com -i 1.2.3.4 -p 443

# TCP port scan
python3 scanner.py ports -d example.com

# HTTP/HTTPS connectivity and headers
python3 scanner.py http -d example.com

# Full analysis
python3 scanner.py full -f targets.txt


# Export JSON or HTML
python3 scanner.py full -f targets.txt --format json --output reports/full.json
python3 scanner.py full -f targets.txt --format html --output reports/full.html
```

Single targets can also be passed positionally:

```bash
python3 scanner.py dns example.com
python3 scanner.py full example.com
```

Use `-f -` to read targets from standard input.

## Terminal Interface

Running `scanner.py` without a command in an interactive terminal prints the
project banner with the real version, platform, and Python version, then opens
the menu:

```text
[1] Full Network Analysis
[2] DNS Intelligence
[3] CDN Detection
[4] TLS / SNI Analyzer
[5] TCP Port Scanner
[6] HTTP Analyzer
[7] Passive Hostname Discovery
[9] View Configuration
[0] Exit
```

Each menu item delegates to the same real CLI command documented in this README.
The menu does not simulate scans or manufacture results.

When a scan starts in a terminal, a live dashboard shows actual emitted events:

```text
SNI SCANNER  ·  LIVE ANALYSIS
TARGET: example.com

SCAN PROGRESS  66.7%
Module        Status
DNS           COMPLETE
ASN           COMPLETE
TCP           RUNNING
TLS           WAITING
HTTP          WAITING
CDN           WAITING

powered by aachbaro__plx

LIVE EVENTS
13:55:19  DNS      A 104.20.23.154 (TTL 231, 92.1 ms)
13:55:19  ASN      104.20.23.154: AS13335 (CLOUDFLARENET)
13:55:20  TCP     104.20.23.154:443 OPEN (18.4 ms)
```

Progress is based on modules that actually started and completed. An event is
never emitted for a module that did not run. When the total work is not known,
the dashboard does not invent a percentage; the final target completion event
sets it to 100%.

At the end of a scan, a `SCAN COMPLETE` panel summarizes only fields present in
the completed report: DNS, CDN provider/confidence, open TCP endpoints, TLS
version/certificate state, HTTP status codes, conclusion, and elapsed time.

Use `--explain` to add educational panels after the summary:

```bash
python3 scanner.py --explain tls -d example.com -p 443
python3 scanner.py full -f targets.txt --explain
```

The explanations describe what each executed module does, why it matters, and
the actual observations from that run. They explicitly avoid presenting CDN or
`*6` inferences as confirmed facts.

### Output streams

- Reports printed without `-o/--output` go to **stdout**.
- The live dashboard, summaries, explanations, and progress messages go to
  **stderr**, so `--format json > report.json` remains valid JSON.
- Redirected or non-TTY stderr automatically switches to a plain event sink.
  By default it prints only warnings and errors. Add `--verbose` to stream all
  events, or `--quiet` to suppress progress and the end summary.
- In a non-interactive environment, running with no command prints the banner
  and CLI help instead of waiting for menu input.

### UI options

| Option | Meaning |
|---|---|
| `--menu` | Show the interactive menu (requires a terminal). |
| `--explain` | Print educational module panels for modules that ran. |
| `--no-color` | Disable ANSI colour while keeping tables and panels. |
| `--verbose` | Increase log/event detail; accepted before or after the command. |
| `--quiet` | Suppress progress, summaries, explanations, and non-errors. |

The original `-v/--verbose` and `-q/--quiet` subcommand options remain available
for backward compatibility.

## Commands

| Command | What it does |
|---|---|
| `scan` | DNS resolution and concurrent TCP port scanning. |
| `dns` | A, AAAA, CNAME, NS, and MX lookups with resolver timing and TTLs. |
| `cdn` | DNS, ASN, RDAP, TLS, HTTP, Cloudflare range, and CDN scoring. |
| `tls` | TLS handshake with explicit SNI and optional explicit destination IP. |
| `ports` | TCP port scanning only. |
| `http` | HTTP/HTTPS status, headers, redirects, server, and timing. |
| `full` | Complete DNS, TCP, ASN, TLS/SNI, HTTP, Cloudflare, and CDN analysis. |
| `iam` | Full analysis plus observational normal-vs-subscription comparison. |
| `discover` | Passive hostname discovery from CT, DNS, and user lists. |

Common options:

| Option | Meaning |
|---|---|
| `-d, --domain` | Target domain; repeatable and comma-separated. |
| `-f, --file` | File containing one domain/IP per line. |
| `-p, --ports` | Comma-separated TCP ports (not used by `tls`, which uses `-p/--port`). |
| `-t, --timeout` | TCP/TLS connect timeout in seconds. |
| `--dns-timeout` | DNS query timeout. |
| `--http-timeout` | HTTP timeout. |
| `--concurrency` | Maximum concurrent operations. |
| `-r, --retries` | TCP connect attempts per endpoint. |
| `--resolver` | Custom DNS resolver IP; repeatable, IPv4 or IPv6. |
| `--max-ips` | Maximum IPs tested per address family. |
| `--format` | `text`, `json`, `csv`, `txt`, or `html`. |
| `-o, --output` | Write the report to a file. |
| `-v, -q` | Increase verbosity or quiet progress output. |
| `--explain` | Show educational explanations for modules that actually ran. |
| `--no-color` | Disable ANSI colour (useful for logs and limited terminals). |
| `--menu` | Open the interactive menu when no command is supplied. |
| `--log-file` | Append logs to a file. |

Default TCP ports:

```text
443, 2053, 2083, 2087, 2096, 8443
```

TCP status meanings:

- `open`: TCP connection completed.
- `closed`: connection refused.
- `filtered`: network/host unreachable, reset, permission error, or similar
  path-level failure.
- `timeout`: connection attempt exceeded the timeout.

## DNS

```bash
python3 scanner.py dns -d example.com

python3 scanner.py dns -d example.com \
  --resolver 1.1.1.1 \
  --resolver 8.8.8.8 \
  --resolver 2606:4700:4700::1111 \
  --dns-timeout 5 \
  --format json --output reports/dns.json
```

Each query records the resolver label, record type, status, elapsed time, TTL,
and any error. `NXDOMAIN`, `no_answer`, `timeout`, `no_nameservers`, and other
resolver errors are reported separately from successful records.

## CDN Identification

The CDN engine never identifies a provider from an IP address or ASN alone.
Signals are combined and weighted:

- DNS CNAME suffixes such as `cloudflare.net`, `edgekey.net`,
  `cloudfront.net`, `fastly.net`, `azureedge.net`, `b-cdn.net`, and others.
- Authoritative NS patterns, for example `ns.cloudflare.com`. NS patterns are
  supporting evidence only.
- HTTP headers such as `cf-ray`, `x-amz-cf-id`, `x-fastly-request-id`,
  `x-akamai-transformed`, `x-azure-ref`, and `x-vercel-id`.
- TLS certificate issuer organization, when it is provider-specific. A shared
  public CA is not treated as CDN proof.
- ASN origin data from Team Cymru's public DNS service.
- Optional RDAP allocation data from the public IANA bootstrap redirect.
- Official Cloudflare IPv4/IPv6 ranges fetched from Cloudflare's published
  `ips-v4` and `ips-v6` endpoints and cached locally for 24 hours.

Confidence labels:

- `high` (>= 0.80)
- `medium` (>= 0.60)
- `low` (>= 0.40)
- `very_low` (> 0)
- `none` (0)

A provider is reported as detected only when the score is at least 0.50 **and**
at least one strong signal exists. ASN, RDAP ownership, and official IP range
membership are capped as supporting evidence, so they cannot identify a CDN by
themselves. Cloudflare-specific details are always included in the `cdn`
command output, including ASN, official range membership, CNAME, HTTP header,
and TLS handshake observations.

Useful options:

```bash
python3 scanner.py cdn -d example.com --rdap
python3 scanner.py cdn -d example.com --no-rdap
python3 scanner.py cdn -d example.com --refresh-cloudflare-ranges
python3 scanner.py cdn -d example.com --no-cloudflare-ranges
```

## TLS / SNI

```bash
# Use system DNS
python3 scanner.py tls -d example.com -p 443

# Explicit hostname/SNI against an explicit IP
python3 scanner.py tls -d example.com -i 1.2.3.4 -p 443

# Test TLS 1.2 and TLS 1.3 separately
python3 scanner.py tls -d example.com -i 1.2.3.4 -p 443 --tls-version both

# Explicit SNI override when only an IP is supplied
python3 scanner.py tls -i 1.2.3.4 --sni example.com -p 443
```

The TLS module connects to the selected IP and sends the selected SNI hostname.
It records:

- handshake success/failure and latency;
- negotiated TLS version, cipher, and ALPN;
- certificate subject, issuer, SANs, serial, validity dates, and SHA-256;
- certificate chain/hostname verification result;
- explicit hostname mismatch reasons.

Certificate verification is attempted first. If chain verification fails, a
second unverified handshake is used only to collect diagnostic certificate
details; the result is clearly marked as unverified. This does not alter the
destination's access controls.

## HTTP

The standalone `http` command checks HTTPS and plain HTTP for a target. `full`
and `iam` also check both schemes, while `cdn` checks HTTPS for header evidence.
The HTTP module records status, reason, headers, server disclosure, response
time, TLS verification, and redirect chains.

```bash
# Defaults: HTTPS on 443 and HTTP on 80
python3 scanner.py http -d example.com

# Custom service ports
python3 scanner.py http -d example.com --https-port 8443 --http-port 8080

# HTTPS only
python3 scanner.py http -d example.com --no-plain-http
```

By default the response body is not printed. Only status, headers, redirect
metadata, timing, and TLS verification state are included in reports.

Redirect policy defaults to `same-site` using a conservative registrable-domain
comparison. Cross-site redirects are not followed unless explicitly allowed:

```bash
python3 scanner.py full -d example.com --follow-redirects none
python3 scanner.py full -d example.com --follow-redirects same-site
python3 scanner.py full -d example.com --follow-redirects all
```

## Passive Hostname Discovery

```bash
# Default sources: crt.sh and DNS CNAME relationships
python3 scanner.py discover -d example.com

# Use Cert Spotter and verify DNS + TCP reachability
python3 scanner.py discover -d example.com \
  --source certspotter \
  --verify \
  --limit 100 \
  --format json --output reports/discovery.json

# Include a user-provided hostname list
python3 scanner.py discover -d example.com \
  --source dns \
  --hostnames hostnames.txt \
  --verify
```

Supported sources:

- `crt.sh`: public Certificate Transparency search.
- `certspotter`: public Cert Spotter API.
- `dns`: CNAME relationships observed while resolving the seed domain.
- `user`: hostnames supplied through `--hostnames` or the seed itself.

Public requests use a conservative rate limit (`--rate-limit`, default 2
seconds), a descriptive user agent, and no authentication bypass. Sources can
be unavailable or rate-limited; those failures appear in the report errors.

Hostname states:

- `discovered`: found in a public source, not yet verified.
- `dns_verified`: resolves through DNS.
- `reachable`: at least one tested TCP endpoint is open.
- `unreachable`: resolves but no tested endpoint is open.
- `unresolved`: no DNS answer.

Discovered hosts are not labeled reachable until verification succeeds.

## Reports

```bash
python3 scanner.py full -f targets.txt --format text
python3 scanner.py full -f targets.txt --format json --output reports/full.json
python3 scanner.py full -f targets.txt --format csv  --output reports/full.csv
python3 scanner.py full -f targets.txt --format txt  --output reports/full.txt
python3 scanner.py full -f targets.txt --format html --output reports/full.html
```

JSON contains structured target results: DNS records, resolved IPs, ASN and
RDAP data, tested ports, TCP results, TLS/SNI handshakes, certificates, HTTP
results, CDN evidence and candidates, Cloudflare analysis, timings, confidence,
timestamp, and diagnostic conclusion.

CSV contains one flattened row per target, including DNS values, ASN, CDN
provider/confidence, tested ports, open endpoints, TLS/certificate fields,
HTTP status, latency, detection confidence, conclusion, and IAM comparison
classification when available.

TXT is human-readable. HTML is self-contained and escapes target-controlled
values.

Real generated examples are available at:

- `examples/example-full-report.json`
- `examples/example-full-report.html`

## Legacy Bash Scanner

The original script remains available and unchanged:

```bash
./sni-scanner.sh
./sni-scanner.sh -f targets.txt -p 443,2053 -t 3 -r 2 -l result.log
./sni-scanner.sh -ip
./sni-scanner.sh -ip 1.2.3.4
```

Legacy options:

| Option | Meaning |
|---|---|
| `-f` | Input file (default `targets.txt`). |
| `-p` | Comma-separated ports. |
| `-t` | Timeout seconds. |
| `-r` | Retry count. |
| `-l` | Log file. |
| `-ip [IP]` | Optional Cloudflare `/cdn-cgi/trace` IP verification. |

The legacy script still requires `bash`, `dig`, `nc`, and `curl`. The new Python
tool does not replace or remove its behavior.

## Tests

```bash
source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q
```

Local tests cover validation, DNS record parsing, TCP classification, CDN
scoring safeguards, TLS handshakes with a local self-signed server, certificate
mismatch detection, HTTP redirect policy, report serialization/escaping, and IAM
comparison guardrails. UI tests cover banner accuracy, event-driven progress,
the plain quiet/verbose sinks, summary and explanation rendering from actual
result fields, CLI parsing, menu delegation, and graceful Ctrl+C handling.

Light public-network integration tests are gated and use `example.com` only:

```bash
SNI_SCANNER_INTEGRATION=1 pytest -q tests/test_integration_network.py
```

## Docker

```bash
docker build -t sni-scanner .

# Legacy Bash scanner
docker run --rm -it sni-scanner

# Python scanner
docker run --rm -it sni-scanner python3 scanner.py full -d example.com --format text
```

## TLS/SNI Auditor

The repository also includes a standalone defensive auditor in
`sni_tls_auditor/` for authorized lab and production checks. It uses only the
Python standard library, requires an explicit `--authorized` acknowledgement,
and sends real TLS handshakes only to the targets you provide.

> **Authorized testing only.** Active TLS probes can trigger monitoring alerts
> and may violate law or policy if used without permission. Test only systems
> you own or are explicitly authorized to assess. The tool does not bypass
> authentication or access controls. Replace the checked-in public domains in
> `targets.txt` with authorized targets before running batch mode.

### Auditor Features

- **Single-target SNI audit:** test one host with one or more SNI values and an
  optional baseline SNI.
- **Batch HTTPS mode:** read one domain per line from `targets.txt` or
  `--targets-file`, skip empty lines and `#` comments, and always connect on
  port 443.
- **Custom SNI:** apply one optional `--sni` value to every domain in batch
  mode, or repeat `--sni` in single-target audit mode.
- **TLS diagnostics:** enumerate TLS 1.0-1.3 support, enumerate locally
  available TLS 1.2 cipher suites, collect the negotiated TLS version/cipher,
  and record connect/handshake/total timing plus classified errors.
- **Certificate checks:** report subject, issuer, SANs, validity window,
  SHA-256 fingerprint, SNI/SAN or SNI/CN match, and trust-chain status.
- **Routing findings:** compare SNI-dependent version support, handshake
  behavior, and certificate fingerprints against a baseline SNI.
- **Batch CSV output:** writes the exact columns
  `domain,sni_used,resolved_ip,tls_status,tls_version,response_code,timestamp`.
  Certificate subject is printed in the console summary.
- **Audit reports:** human-readable text or JSON with a summary, per-SNI
  results, findings, every probe, timing, errors, and limitations.
- **Safety controls:** explicit `--authorized` gate, configurable `--timeout`,
  and `--rate-limit` between probes/domains.

### Batch CSV Format

```text
domain,sni_used,resolved_ip,tls_status,tls_version,response_code,timestamp
```

Example row:

```text
example.test,custom.example.test,192.0.2.10,success,TLSv1.3,200,2026-12-15T01:21:06.211239+00:00
```

Batch mode always uses port 443, applies `--timeout` and `--rate-limit`, and
accepts at most one `--sni`. `--verify-tls` is disabled by default so lab or
self-signed endpoints can still yield a certificate subject and HTTP status.
The HTTP `Host` header remains the target domain, keeping the TLS SNI test
separate from HTTP virtual-host routing.

### Batch Usage

```bash
# Default: read targets.txt and write sni_tls_results.csv
python3 -m sni_tls_auditor --authorized

# Explicit input and output files
python3 -m sni_tls_auditor --authorized \
  --targets-file targets.txt --csv-output reports/tls-results.csv

# Apply one custom SNI to every domain
python3 -m sni_tls_auditor --authorized \
  --targets-file targets.txt --sni custom.example.test \
  --csv-output reports/custom-sni.csv

# Verify certificate chains and hostnames during batch checks
python3 -m sni_tls_auditor --authorized \
  --targets-file targets.txt --verify-tls \
  --csv-output reports/verified.csv
```

### Single-Target Usage

```bash
# Audit two SNI values against one authorized address
python3 -m sni_tls_auditor --authorized --sni www.example.test \
  --sni old.example.test --baseline-sni www.example.test \
  --format json -o reports/tls-sni.json 192.0.2.10

# Modern-only check with conservative pacing
python3 -m sni_tls_auditor --authorized \
  --tls-versions modern --no-cipher-scan --no-verify-chain \
  --timeout 2 --rate-limit 2 example.test

# Installed console entry point
sni-tls-auditor --authorized --version
```

### Auditor Exit Codes

- `0`: audit or batch completed; individual TLS handshakes may still have failed.
- `2`: invalid input, missing `--authorized`, unreadable/empty targets file, or
  the single-target audit `--fail-on` threshold was reached.
- `1`: unexpected failure.
- `130`: interrupted.

Run the network-free auditor tests with:

```bash
.venv/bin/python -m pytest tests/test_sni_tls_auditor_batch.py \
  tests/test_sni_tls_auditor_probe.py \
  tests/test_sni_tls_auditor_reporting.py \
  tests/test_sni_tls_auditor_cli.py -q
```

See [docs/SNI_TLS_AUDITOR.md](docs/SNI_TLS_AUDITOR.md) for the project
structure, full usage, sample output, finding codes, tests, and legal/ethical
guidance.

## Known Limitations

- CDN identification is heuristic. A domain can use a CDN for DNS or a
  front-end while the origin is hosted elsewhere. ASN, RDAP, and IP range data
  are intentionally treated as supporting evidence only.
- Public CT sources can be unavailable, rate-limited, or incomplete. A hostname
  may appear in CT logs long after it stops resolving, or never appear at all.
- Certificate parsing uses the standard-library decoder, with `cryptography`
  used automatically if installed. Unusual certificates may yield partial
  fields.
- IPv6 tests require IPv6 connectivity from the host. `filtered` results from
  an IPv4-only environment do not imply the destination's IPv6 service is bad.
- TCP `filtered` classification is an inference from local socket errors; it
  cannot distinguish every possible intermediate firewall behavior.
- HTTP redirects default to same-site. Cross-site redirects are only followed
  with `--follow-redirects all`.
- Cloudflare range verification requires network access to Cloudflare's public
  range endpoints; stale cached data is labeled in the report.
  reachability results do not prove zero-rating, inclusion, or billing status.
- The live dashboard reflects scanner events, not packet captures or router
  telemetry. Events already received remain visible after Ctrl+C, but a partial
  scan may not produce a complete summary or saved report.
- Terminal panels wrap to the available width. Very narrow terminals may show
  truncated event text; use `--quiet`, `--format json`, or `-o` for stable
  machine-readable output.
- The scanner is not a traffic generator, proxy, tunnel, or billing
  circumvention tool.

## Troubleshooting

- `ModuleNotFoundError: dns`: activate the venv and run
  `pip install -r requirements.txt`.
- DNS failures in WSL: verify `/etc/resolv.conf` and test with
  `dig example.com`; then try `--resolver 1.1.1.1`.
- `Network is unreachable` on IPv6: the host has no IPv6 route. Use IPv4 or
  ignore IPv6 `filtered` rows.
- Certificate verification failure while testing an internal host: confirm the
  certificate chain and SNI. Use `--no-verify-tls` only for diagnostics; the
  report will still mark verification as failed.
- CT source errors: retry later or use `--source dns`/`--source certspotter`.

## Exit Codes

- `0`: completed; individual targets may still be unreachable.
- `2`: input or option validation error.
- `1`: unexpected failure.
- `130`: interrupted.
