# Security Policy

## Supported Version

ABOVE 3.0 is the current release line in this repository.

## Reporting a Vulnerability

If you discover a security issue in ABOVE 3.0:

1. Do **not** publish exploit details in a public issue before a fix is available.
2. Contact the maintainer via GitHub: https://github.com/mrdineshpathro
3. Include:
   - affected version/commit
   - reproduction steps
   - impact assessment
   - any suggested remediation

## Security Design Principles

- Passive monitoring only (no active scanning/exploitation)
- Metadata-only analysis by default (no credential extraction)
- Localhost-first web dashboard binding
- Notifications disabled by default
- YAML safe loading (no arbitrary code execution)
- SQLAlchemy parameterized queries
- HTML escaping and CSV formula-injection neutralization in reports
- Prompt-injection filtering for AI inputs derived from network data
- No automatic execution of shell/network actions by AI

## Responsible Use

Use ABOVE only on networks/systems you own or are explicitly authorized to monitor.
