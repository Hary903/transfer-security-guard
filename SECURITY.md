# Security policy

## Scope

This project is intentionally local-only and non-custodial. It must not add exchange API access, wallet custody, transaction submission, remote message collection, or secret storage.

## Reporting a vulnerability

Do not include seed phrases, private keys, passwords, OTP codes, wallet addresses, or sensitive transfer messages in a report. Use GitHub's private security advisory flow when it is available for this repository. If it is not available, open a minimal issue that describes the affected version and reproduction steps without sensitive data.

## Security expectations

- Keep the HTTP server bound to loopback.
- Never fetch or open pasted URLs.
- Escape pasted content before rendering it.
- Treat a missing detection as unknown, never as safe.
