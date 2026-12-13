# Certificate of Authorship

This document records the authorship and project ownership of **SN_ITLS / SNI
Scanner**.

| Field | Details |
|---|---|
| Project | SN_ITLS — SNI Scanner |
| Author and maintainer | **aachbaro__plx** |
| GitHub repository | <https://github.com/aachbarou/SN_ITLS> |
| Work scope | Architecture, Python implementation, DNS/TCP/TLS/SNI/HTTP/CDN analysis modules, CLI, terminal UI, reporting, tests, and documentation |
| Project version | 2.0.0 |
| Certificate date | 2026-12-13 |
| Repository baseline | Commit `58b7931` before this certificate and branding update |

## Statement

I, **aachbaro__plx**, created and maintain this upgraded SNI Scanner
implementation in the SN_ITLS repository. The project was developed as an
authorized network diagnostics and CDN intelligence tool, with an emphasis on
observable evidence, safe defaults, documentation, and repeatable tests.

This document is a repository-recorded certificate of authorship. It is not a
third-party accreditation, government certification, or legal registration.
Third-party libraries and the preserved legacy scanner remain subject to their
respective terms and attribution.

## Verification

The work can be inspected directly in the repository:

```bash
git clone https://github.com/aachbarou/SN_ITLS.git
cd SN_ITLS
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -q
python3 scanner.py --version
python3 scanner.py
```

---

**SN_ITLS — powered by aachbaro__plx**
