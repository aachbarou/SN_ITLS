"""Allow ``python -m sni_tls_auditor`` execution."""

from .cli import main


if __name__ == "__main__":
    raise SystemExit(main())
